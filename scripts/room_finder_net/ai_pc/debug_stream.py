"""MJPEG http stream of room_perception's /room_finder/debug_image (left | front | right with the detection boxes, 2 Hz).

  http://<AI PC>:<port>/            page with the live image
  http://<AI PC>:<port>/stream      multipart MJPEG
  http://<AI PC>:<port>/snapshot.jpg

The perception thread only hands over the latest message; JPEG encoding happens on the first http request that needs it.
record() also saves the JPEGs to a folder (port 0 = record only, no http server)."""
import logging
import os
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import numpy as np

log = logging.getLogger("debug_stream")

PAGE = b"""<!doctype html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Room finder detections</title><style>body{margin:0;background:#111;color:#ccc;font:14px sans-serif}
img{display:block;width:100%;height:auto}p{margin:6px 10px}</style></head>
<body><img src="/stream" alt="waiting for /room_finder/debug_image"><p>left | front | right, 2 Hz.
green door, orange sign, magenta plate (GDINO), cyan plate number read by the OCR</p></body></html>"""


class DebugStream:
    def __init__(self, port, host="0.0.0.0", quality=80):
        self.quality = quality
        self.cv = threading.Condition()
        self.msg, self.seq, self.jpg, self.jpg_seq = None, 0, None, -1
        srv = self

        class H(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_GET(self):
                path = self.path.split("?")[0]
                if path == "/":
                    self._send(200, "text/html; charset=utf-8", PAGE)
                elif path == "/snapshot.jpg":
                    seq, jpg = srv.latest(-1, 5.0)
                    self._send(200, "image/jpeg", jpg) if jpg else self._send(503, "text/plain", b"no image yet")
                elif path == "/stream":
                    self.send_response(200)
                    self.send_header("Content-Type", "multipart/x-mixed-replace; boundary=frame")
                    self.send_header("Cache-Control", "no-cache")
                    self.end_headers()
                    seq = -1
                    try:
                        while True:
                            seq, jpg = srv.latest(seq, 10.0)
                            if jpg is None:
                                continue
                            self.wfile.write(b"--frame\r\nContent-Type: image/jpeg\r\nContent-Length: %d\r\n\r\n" % len(jpg))
                            self.wfile.write(jpg + b"\r\n")
                    except (BrokenPipeError, ConnectionResetError):
                        pass
                else:
                    self._send(404, "text/plain", b"not found")

            def _send(self, code, ctype, body):
                self.send_response(code)
                self.send_header("Content-Type", ctype)
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Cache-Control", "no-cache")
                self.end_headers()
                self.wfile.write(body)

        self.httpd = None
        if port:
            self.httpd = ThreadingHTTPServer((host, port), H)
            self.httpd.daemon_threads = True
            threading.Thread(target=self.httpd.serve_forever, daemon=True).start()
            log.info("detection stream: http://%s:%d" % (host, port))

    def record(self, out_dir, hz, clock=None):
        """save the images (at most hz per second) as out_dir/<AI PC time ms>.jpg, listed in out_dir/frames.csv with the AI PC time
        and clock() = the robot PC time (the AI PC clock is not NTP-synced: +55.8 s on 11-10), for lining up with the gateway log.
        Returns a function that ends the recording"""
        os.makedirs(out_dir, exist_ok=True)
        csv_path = os.path.join(out_dir, "frames.csv")
        stop = threading.Event()

        def loop():
            new = not os.path.exists(csv_path)
            with open(csv_path, "a") as csv:
                if new:
                    csv.write("file,t_local,t_robot\n")
                seq, last = -1, 0.0
                while not stop.is_set():
                    seq, jpg = self.latest(seq, 5.0)
                    now = time.time()
                    if jpg is None or stop.is_set() or now - last < 1.0 / hz - 0.05:
                        continue
                    last = now
                    name = "%d.jpg" % int(now * 1000)
                    try:
                        with open(os.path.join(out_dir, name), "wb") as f:
                            f.write(jpg)
                        tr = clock() if clock else None
                        csv.write("%s,%.3f,%s\n" % (name, now, "" if tr is None else "%.3f" % tr))
                        csv.flush()
                    except OSError as e:
                        log.warning("debug image not saved: %r" % e)
                        time.sleep(5.0)
        threading.Thread(target=loop, daemon=True).start()
        log.info("saving the detection images to %s (%.1f Hz)" % (out_dir, hz))
        return stop.set

    def on_image(self, m):
        """router callback (perception thread): keep only the latest message"""
        with self.cv:
            self.msg, self.seq = m, self.seq + 1
            self.cv.notify_all()

    def latest(self, after_seq, timeout):
        """(seq, jpeg) of the newest image newer than after_seq; (after_seq, None) on timeout"""
        import cv2
        end = time.monotonic() + timeout
        with self.cv:
            while self.seq <= after_seq or self.msg is None:
                left = end - time.monotonic()
                if left <= 0:
                    return after_seq, None
                self.cv.wait(left)
            if self.jpg_seq != self.seq:
                m = self.msg
                im = np.frombuffer(m.data, np.uint8).reshape(m.height, m.width, 3)
                ok, buf = cv2.imencode(".jpg", im, [cv2.IMWRITE_JPEG_QUALITY, self.quality])
                if ok:
                    self.jpg, self.jpg_seq = buf.tobytes(), self.seq
            return self.seq, self.jpg

    def close(self):
        if self.httpd is not None:
            self.httpd.shutdown()
