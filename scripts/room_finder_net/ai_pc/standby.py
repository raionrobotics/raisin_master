"""ai_main --standby: everything slow (cameras, YOLO, GDINO / OCR servers, network) comes up once, then every room number typed on stdin
starts a search right away.

  140 / T140   start the search            Enter or s   stop the robot and end the search            q or end of input   stop and quit

Every search is as fresh as a new ai_main + gateway: new room_perception / room_finder objects, a new run folder, and the gateway clears
its map and opens a new log folder (service room_finder/run). The node modules are loaded again for each search with their own
`rclpy.ok`, so their endless threads (detection, GDINO, OCR) end with the search although the process lives on.

stdin is the dead man's switch: robot_pc/room_finder.sh feeds it over ssh, so Ctrl-C or a closed terminal there ends the input, and the
robot is stopped. If the network itself dies, the gateway's watchdog cancels the goal.
Text for the person goes to stdout, the log to stderr."""
import importlib.util
import json
import logging
import os
import queue
import re
import socket
import sys
import threading
import time
import types

import numpy as np

log = logging.getLogger("standby")
OUT = sys.stdout
LINES = queue.Queue()        # what is typed on the robot PC; None = the input ended
READY = threading.Event()    # set when loop() takes over LINES
CLOSERS = []                 # ai_main adds what must be closed (cameras, network) as it opens them


def claim_stdout():
    """keep stdout for tell(): raisin, TensorRT and ultralytics print there too, from now on into the log (stderr). Also starts reading stdin"""
    global OUT
    sys.stdout.flush()
    OUT = os.fdopen(os.dup(1), "w")
    os.dup2(2, 1)
    threading.Thread(target=_read_stdin, daemon=True).start()


def _read_stdin():
    """from the first moment on: on 2026-12-17 stdin was read only once everything was up, so an ai_main that was still waiting for a server
    did not notice that its terminal was gone, and it blocked every later start"""
    for line in sys.stdin:
        line = line.strip()
        if not READY.is_set() and line.lower() in ("q", "quit", "exit"):
            break
        LINES.put(line)
    if READY.is_set():
        LINES.put(None)
    else:
        leave_early()


def leave_early():
    """the input ended before everything was up: nothing walks yet; close what is open (3 s at most) and end"""
    tell("준비하던 중에 종료합니다.")

    def close():
        for f in reversed(CLOSERS):
            try:
                f()
            except Exception as e:  # noqa: BLE001
                log.warning("close: %r" % e)
    t = threading.Thread(target=close, daemon=True)
    t.start()
    t.join(3.0)
    os._exit(0)


def tell(msg):
    try:
        print(msg, file=OUT, flush=True)
    except (OSError, ValueError):      # the terminal is gone; the end of stdin stops the robot
        pass
    log.info(msg)


class Fan:
    """one network subscription for the whole process, handed to whichever node listens now"""

    def __init__(self, route):
        self.ls, self.last, self.t = [], None, 0.0
        route(self._deliver)

    def _deliver(self, msg):
        self.last, self.t = msg, time.time()
        for d in list(self.ls):
            d(msg)

    def attach(self, deliver):
        self.ls.append(deliver)


class Run:
    def __init__(self, target, out):
        self.target, self.out, self.t0 = target, out, time.time()
        self.alive = threading.Event()
        self.alive.set()
        self.perception = self.finder = self.rec_stop = None
        self.threads, self.told, self.t_told, self.hinted = [], 0, time.time(), False


class Standby:
    def __init__(self, a, ws, net, gw, router, rosless, oak, dbg, poses, viz, goal_box, goal_cv):
        self.a, self.ws, self.net, self.gw, self.router, self.rl = a, ws, net, gw, router, rosless
        self.oak, self.dbg, self.poses, self.viz, self.goal_box, self.goal_cv = oak, dbg, poses, viz, goal_box, goal_cv
        self.run = None
        self.params = rosless.Node.param_overrides
        self.nodes = os.path.join(a.mmdev, "nodes")
        # network topics are subscribed once; the cameras' listener lists are emptied after each search instead
        self.fans = {}
        for topic, route in list(router.sub_routes.items()):
            if oak is not None and topic != "/global_costmap/costmap":
                continue
            self.fans[topic] = Fan(route)
            router.sub_routes[topic] = self.fans[topic].attach
        self.map = self.fans["/global_costmap/costmap"]
        with router.lock:
            self.local0 = {k: list(v) for k, v in router.local.items()}      # ai_main's own subscriptions
        self._preload()
        self.q = LINES

    def _preload(self):
        """import torch / ultralytics and build the YOLO engine now; the nodes then get this one from `YOLO(weights)`"""
        import ultralytics
        real, cache = ultralytics.YOLO, {}

        def cached(weights, *args, **kw):
            if weights not in cache:
                cache[weights] = real(weights, *args, **kw)
            return cache[weights]
        ultralytics.YOLO = cached
        from mm_dev.room_finder import camera_rig as cr
        self._load("room_perception", threading.Event())
        self._load("room_finder", threading.Event())
        y = cached(self.params["room_perception"]["yolo_weights"])
        y.predict(np.zeros((cr.COLOR_H, cr.COLOR_W, 3), np.uint8), imgsz=960, verbose=False)

    def _load(self, name, alive):
        spec = importlib.util.spec_from_file_location(name, os.path.join(self.nodes, name + ".py"))
        m = importlib.util.module_from_spec(spec)
        sys.modules[name] = m
        spec.loader.exec_module(m)
        r = types.SimpleNamespace(**vars(m.rclpy))
        r.ok = lambda: alive.is_set() and self.rl.ok()
        m.rclpy = r
        return m

    def _call(self, service, payload=None, timeout=3.0, tries=1):
        msg = ""
        for _ in range(tries):
            ok, msg = self.net.call_string(self.gw, service, json.dumps(payload or {}), timeout)
            if ok:
                return True, msg
        return False, msg

    # ------------------------------------------------------------------ before a search
    def problems(self):
        """what would make a search pointless, in words for the person at the terminal"""
        out, now = [], time.time()
        if self.oak is not None:
            dead = [c for c in self.oak.devices if now - self.oak.last_rx.get(c, 0.0) > 3.0]
            if dead:
                out.append("카메라 영상이 안 들어옵니다: %s" % ", ".join(dead))
        with self.poses.lock:
            off = self.poses.off_hist[-1][0] if self.poses.off_hist else 0.0
        if now - off > 2.0:
            out.append("로봇 위치(/Odometry/base)가 안 들어옵니다: 매핑을 시작했는지 확인하세요")
        if not self.a.dummy_vlm:
            for i in range(3):
                try:
                    socket.create_connection(("api.openai.com", 443), 2.0).close()
                    break
                except OSError:
                    time.sleep(0.3)
            else:
                out.append("AI PC 인터넷이 안 됩니다 (VLM을 못 부름): LTE 공유기를 확인하세요")
        return out

    def start(self, target):
        bad = self.problems()
        if bad:
            for b in bad:
                tell("  ! " + b)
            tell("출발하지 않았습니다. 해결한 뒤 다시 입력하세요.")
            return
        ok, msg = self._call("room_finder/run", {"op": "start", "target": target}, 5.0)
        if not ok:
            tell("  ! 게이트웨이가 새 탐색을 시작하지 못했습니다: %s" % msg)
            return
        t_map = time.time()
        r = self.run = Run(target, os.path.join(self.ws, "log", "room_finder_net", "%s_T%s" % (time.strftime("%Y%m%d_%H%M%S"), target)))
        os.makedirs(r.out, exist_ok=True)
        env = {k: os.environ.get(k, "") for k in ("ROOM_FINDER_VLM", "ROOM_FINDER_BELIEF_VLM", "RF_PARAMS")}
        json.dump({"target": target, "gateway_log": msg, "t_start": r.t0, "env": env}, open(r.out + "/run.json", "w"), indent=1)
        self.viz.update(registry=None, finder=None)
        self.viz.pop("looked", None)
        if self.dbg is not None and self.a.log_debug_hz > 0:
            off = self.poses
            r.rec_stop = self.dbg.record(os.path.join(r.out, "debug_image"), self.a.log_debug_hz,
                                         clock=lambda: None if off.offset is None else time.time() - off.offset)
        if self.oak is not None:
            self.oak.expo_file = open(os.path.join(r.out, "camera_exposure.jsonl"), "a")
        p = {k: dict(v) for k, v in self.params.items()}
        p["room_perception"]["out_dir"] = r.out + "/perception"
        p["room_finder"].update(out_dir=r.out + "/finder", target=target, exit_when_done=False)
        self.rl.Node.param_overrides = p
        before = set(threading.enumerate())
        r.perception = self._load("room_perception", r.alive).RoomPerception()
        # the gateway's map is empty now: a few scans first, so the finder does not choose on a map of nothing
        while time.time() - t_map < 6.0 and not (time.time() - t_map > 2.0 and self.map.t - t_map > 1.0):
            time.sleep(0.05)
        if self.map.t < t_map:
            self.end("지도가 안 들어옵니다 (LiDAR 확인)")
            return
        if not self.q.empty():      # Enter / Ctrl-C while starting
            self.end("출발 전에 취소했습니다")
            return
        r.finder = self._load("room_finder", r.alive).RoomFinder()
        r.threads = [t for t in set(threading.enumerate()) - before if not t.name.startswith("ThreadPool")]
        r.t0 = r.t_told = time.time()
        tell("▶ %s 찾기 시작 (멈추려면 Enter)   기록: %s" % (target, os.path.basename(r.out)))

    # ------------------------------------------------------------------ during a search
    def watch(self):
        r = self.run
        f, now = r.finder, time.time()
        if f.result is not None:
            time.sleep(1.0)         # the finder's last goal (hold position) goes out first
            res = f.result
            self.end("%s %s: %.0f초, %.0f m" % ("✔ 찾았습니다" if res["found"] else "✘ 못 찾았습니다", r.target, res["elapsed_s"], res["path_len_m"]))
            return
        try:
            with open(f.out_dir + "/finder.log") as fh:
                fh.seek(r.told)
                new = fh.read()
                r.told = fh.tell()
            for ln in new.splitlines():
                if "confirmed by plates" in ln or "refute" in ln:
                    tell("  " + ln)
        except OSError:
            pass
        if now - r.t_told > 15.0:
            r.t_told = now
            n = sum(1 for lb in (f.reg or {}).get("labels", []) if lb.get("number"))
            tell("  %4.0f초  %3.0f m  번호판 %d개  → %s" % (now - r.t0, f.path_len, n, (f.item or {}).get("note", "-")))
        if not r.hinted and now - r.t0 > 20.0 and f.path_len < 0.3:
            r.hinted = True
            tell("  ! 로봇이 안 움직입니다: 서 있는지, GUI에서 vel_cmd/autonomy 듣기가 켜져 있는지 확인하세요")

    def end(self, why, leave=False):
        """stop the robot, then take this search apart; the cameras and models stay. leave: the process ends right after"""
        r, self.run = self.run, None
        up, _ = self._call("room_finder/stop", timeout=2.0)
        r.alive.clear()
        for n in (r.finder, r.perception):
            if n is not None:
                n.destroy_node()
        if r.finder is not None:
            r.finder._rl_worker.join(4.0)
        t = time.time()
        with self.goal_cv:
            self.goal_box["msg"] = None
        while up and self.goal_box.get("busy") and time.time() - t < 4.0:
            time.sleep(0.02)
        ok, msg = self._call("room_finder/stop", timeout=2.0, tries=1 if leave else 3)   # again: a goal may have gone out since the first stop
        tell(why)
        if leave:
            return
        if not ok:
            tell("  ! 정지 명령이 안 갔습니다 (%s). 게이트웨이가 10초 안에 목표를 취소합니다" % msg)
        with self.router.lock:
            self.router.local.clear()
            self.router.local.update({k: list(v) for k, v in self.local0.items()})
        for f in self.fans.values():
            f.ls = []
        if self.oak is not None:
            self.oak.listeners.clear()
            with self.oak.buf_lock:
                fh, self.oak.expo_file = self.oak.expo_file, None
            if fh is not None:
                fh.close()
        for pool in (getattr(r.perception, "pool", None), getattr(r.finder, "_pool", None)):
            if pool is not None:
                pool.shutdown(wait=False, cancel_futures=True)
        if r.rec_stop is not None:
            r.rec_stop()
        t = time.time()
        for th in r.threads:        # the YOLO engine is shared: the old detection thread must be out before the next one starts
            th.join(max(0.1, 16.0 - (time.time() - t)))
        left = [th.name for th in r.threads if th.is_alive()]
        if left:
            log.warning("threads of the last search still running: %s" % left)
        self._call("room_finder/run", {"op": "end"})

    # ------------------------------------------------------------------ the terminal
    def prompt(self):
        tell("\n호수를 입력하면 바로 출발합니다 (예: 140). 종료: q")

    def loop(self):
        READY.set()
        bad = self.problems()
        tell("\n준비됐습니다." if not bad else "\n준비됐지만 확인할 것이 있습니다:")
        for b in bad:
            tell("  ! " + b)
        self.prompt()
        while True:
            try:
                line = self.q.get(timeout=0.25)
            except queue.Empty:
                if self.run is not None:
                    self.watch()
                    if self.run is None:
                        self.prompt()
                continue
            if line is None or line.lower() in ("q", "quit", "exit"):
                if self.run is not None:
                    self.end("■ 멈췄습니다", leave=True)
                tell("종료합니다.")
                return
            m = re.match(r"^([A-Za-z]{0,2})\s*-?(\d{2,5})$", line)
            if self.run is not None:
                if m:
                    tell("  지금 %s를 찾는 중입니다. 먼저 Enter로 멈추세요." % self.run.target)
                else:
                    self.end("■ 멈췄습니다 (%s)" % self.run.target)
                    self.prompt()
            elif m:
                self.start((m.group(1) or self.a.prefix).upper() + m.group(2))
                if self.run is None:
                    self.prompt()
            elif line:
                tell("  호수를 숫자로 입력하세요 (예: 140 또는 T140)")
