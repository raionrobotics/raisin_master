#!/bin/bash
# The whole room finder from one terminal on the robot PC: the gateway here, and over ssh the servers, cameras and models on the AI PC.
# Once "준비됐습니다" shows, a room number starts a search at once; Enter stops the robot; q (or Ctrl-C) stops it and ends everything.
#   robot_pc/room_finder.sh                    then type e.g. 140
#   INFLATE=0.55 robot_pc/room_finder.sh       another inflation radius (default 0.60)
#   LOOK=narrow robot_pc/room_finder.sh        "looked at" = 2 m circle only (as in the sim), instead of 3 m + 6 m of open floor
#   RF_EXTRA=room_finder.x=1,... robot_pc/room_finder.sh       any other finder parameter on top of standby.sh's list
# Before: robot standing, vel_cmd/autonomy listening and mapping started in the GUI. Needs ssh to the AI PC without a password.
set -u
NET=$(cd "$(dirname "$(readlink -f "$0")")/.." && pwd)
WS=$(cd "$NET/../.." && pwd)
ROBOT_ID=${ROBOT_ID:-KR-RND-2508-001}
IFACE=${IFACE:-enxc84d442343c1}              # robot PC interface to the AI PC
AI=${AI:-raibonav@192.168.1.77}
AI_NET=${AI_NET:-raisin_ws/scripts/room_finder_net}     # on the AI PC, from its home
AI_IFACE=${AI_IFACE:-enP5p3s0}
INFLATE=${INFLATE:-0.60}
RF_EXTRA=${RF_EXTRA:-}
[ "${LOOK:-}" = narrow ] && RF_EXTRA=room_finder.look_radius=2.0,room_finder.look_far=0${RF_EXTRA:+,$RF_EXTRA}
PY=$HOME/room_finder_venv/bin/python
LOG=$WS/log/room_finder_net/standby/$(date +%Y%m%d_%H%M%S)

if (exec 3<>/dev/tcp/127.0.0.1/8081) 2>/dev/null; then
    echo "게이트웨이가 이미 돌고 있습니다(8081 사용 중). 그쪽을 먼저 끄고 다시 실행하세요."
    exit 1
fi
if ! ssh -o BatchMode=yes -o ConnectTimeout=5 "$AI" true; then
    echo "AI PC($AI)에 접속할 수 없습니다. 전원과 랜선을 확인하세요."
    exit 1
fi
mkdir -p "$LOG"
export LD_LIBRARY_PATH=${LD_LIBRARY_PATH:-}
source "$WS/ld_prefix_path.sh" >/dev/null

GW= FW=
cleanup() {
    trap '' INT TERM HUP
    trap - EXIT
    if [ -n "$GW" ] && kill -TERM "$GW" 2>/dev/null; then      # it cancels the robot's goal, then ends
        for _ in $(seq 50); do kill -0 "$GW" 2>/dev/null || break; sleep 0.1; done
        kill -KILL "$GW" 2>/dev/null
    fi
    [ -n "$FW" ] && kill "$FW" 2>/dev/null
    exit
}
trap cleanup EXIT INT TERM HUP

echo "로봇 PC: 게이트웨이를 켭니다 (inflate $INFLATE, 로그: $LOG/gateway.log)"
cd "$NET" || exit 1
setsid "$PY" robot_pc/robot_gateway.py --robot-id "$ROBOT_ID" --iface "$IFACE" --map-bounds -100 -100 100 100 \
    --map-res 0.05 --inflate "$INFLATE" --transient-s 8 --goal-dedup 0.5 --log-dir --log-on-run ${GATEWAY_ARGS:-} </dev/null >"$LOG/gateway.log" 2>&1 &
GW=$!
sleep 1
if ! kill -0 "$GW" 2>/dev/null; then
    echo "게이트웨이가 바로 꺼졌습니다:"; tail -n 8 "$LOG/gateway.log"; GW=; exit 1
fi
# the camera page is served by the AI PC, which the robot's wifi cannot reach: pass its port on (skipped when something already does)
if ! (exec 3<>/dev/tcp/127.0.0.1/8082) 2>/dev/null; then
    setsid "$PY" robot_pc/port_forward.py 8082 "${AI#*@}:8082" </dev/null >"$LOG/port_forward.log" 2>&1 &
    FW=$!
fi
echo "화면(로봇 와이파이): 지도 http://10.42.0.1:8081   카메라 http://10.42.0.1:8082"

# this terminal's input goes straight to ai_main; Ctrl-C ends the ssh, the gateway cancels the goal and ai_main stops too
ssh -o BatchMode=yes -o ServerAliveInterval=2 -o ServerAliveCountMax=3 "$AI" \
    "RF_EXTRA='$RF_EXTRA' RF_PARAMS='${RF_PARAMS:-}' ROOM_FINDER_VLM='${ROOM_FINDER_VLM:-}' bash $AI_NET/ai_pc/standby.sh --robot-id $ROBOT_ID --iface $AI_IFACE"
