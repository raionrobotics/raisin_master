#!/bin/bash
# AI PC side of robot_pc/room_finder.sh (which runs this over ssh): the GDINO and OCR servers plus ai_main --standby.
# stdin = the room numbers typed on the robot PC. Servers that already run are used and left alone; those started here end with it.
#   standby.sh --robot-id <id> --iface <interface to the robot>  [more ai_main arguments]
set -u
NET=$(cd "$(dirname "$(readlink -f "$0")")/.." && pwd)
WS=$(cd "$NET/../.." && pwd)
MMDEV=${MMDEV:-$HOME/ReasonNav/src/mm_dev}
LOG=$WS/log/room_finder_net/standby/$(date +%Y%m%d_%H%M%S)
PY=$HOME/room_finder_venv/bin/python
mkdir -p "$LOG"
export LD_LIBRARY_PATH=${LD_LIBRARY_PATH:-}
source "$WS/ld_prefix_path.sh" >/dev/null

# the finder settings: jin_oldgen + plate_route_check (2026-12-17), but "looked at" = 3 m circle + 6 m of open floor, not its 2 m circle:
# with 2 m the lobby never counted as seen and the robot kept circling in it (2026-12-17 14:52 T140). Set RF_PARAMS / ROOM_FINDER_*VLM in the environment to override
export RF_PARAMS=${RF_PARAMS:-room_finder.belief_sign_steer=true,room_finder.sign_seek=100,room_finder.sign_lock=true,room_finder.unreach_s=15,room_finder.unreach_block_s=90,room_finder.sign_keep_looked=true,room_finder.look_radius=3.0,room_finder.look_far=6.0,room_finder.plate_route_check=true,room_finder.belief_sign_facts=true,room_finder.sign_flow=true,room_finder.gap_penalty=40,room_finder.sign_no_back=true,room_perception.sign_dir_vote=true}
RF_PARAMS=$RF_PARAMS${RF_EXTRA:+,$RF_EXTRA}        # RF_EXTRA: added at the end, so it wins over the list above
export ROOM_FINDER_VLM=${ROOM_FINDER_VLM:-gpt-5.4-mini}
export ROOM_FINDER_BELIEF_VLM=${ROOM_FINDER_BELIEF_VLM:-$ROOM_FINDER_VLM}

# One standby at a time. The lock is held until the servers started here are gone too: on 2026-12-17 a restart right after `q` saw the old
# GDINO server still up, did not start its own, and waited for it for ever once the old one had ended.
running() { pgrep -f "ai_pc/ai_main.py" >/dev/null; }
orphans() {     # ai_main --standby of a standby.sh whose ssh (the robot PC's script) is gone: nobody can type into it any more
    local p pp
    for p in $(pgrep -f "ai_pc/ai_main.py --standby"); do
        pp=$(ps -o ppid= -p "$p" | tr -d ' ')
        if [ "$pp" = 1 ] || [ "$(ps -o ppid= -p "${pp:-0}" 2>/dev/null | tr -d ' ')" = 1 ]; then echo "$p"; fi
    done
}
exec 9>>"${LOG%/*}/.lock"
free() { ! running && flock -n 9; }
if ! free; then
    echo "AI PC: 앞서 켠 것이 꺼지기를 기다립니다 (최대 20초) ..."
    for i in $(seq 40); do
        sleep 0.5
        free && break
        [ "$i" = 12 ] && for p in $(orphans); do echo "AI PC: 터미널이 닫힌 채 남아 있는 것을 끕니다 (PID $p)"; kill "$p"; done
        [ "$i" = 20 ] && for p in $(orphans); do kill -KILL "$p"; done
    done
    sleep 1
fi
if ! free; then
    echo "AI PC에서 다른 ai_main이 돌고 있습니다(다른 터미널이나 직접 실행). 그쪽을 먼저 끄세요:"; pgrep -af "ai_pc/ai_main.py|ai_pc/standby.sh" | grep -vw "$$" | cut -c1-120
    exit 1
fi

PIDS=()
cleanup() {
    trap - EXIT
    if [ ${#PIDS[@]} -gt 0 ]; then       # wait for them: the next start must not take a dying server for a running one
        kill "${PIDS[@]}" 2>/dev/null
        for _ in $(seq 50); do kill -0 "${PIDS[@]}" 2>/dev/null || break; sleep 0.1; done
        kill -KILL "${PIDS[@]}" 2>/dev/null
    fi
    exit
}
trap cleanup EXIT
trap cleanup HUP TERM

up() { (exec 3<>/dev/tcp/127.0.0.1/"$1") 2>/dev/null; }
up 8765 || { HF_HUB_OFFLINE=1 "$PY" "$NET/ai_pc/gdino_trt/gdino_server_trt.py" --engine "$HOME/gdino_trt/gdino_fp16.engine" </dev/null >"$LOG/gdino.log" 2>&1 9>&- & PIDS+=($!); }
up 8767 || { "$HOME/ocr_venv/bin/python" "$NET/ai_pc/ocr_server.py" </dev/null >"$LOG/ocr.log" 2>&1 9>&- & PIDS+=($!); }

echo "AI PC: 카메라 3대, 검출 모델, VLM을 준비합니다 (로그: $LOG)"
cd "$NET" && "$PY" ai_pc/ai_main.py --standby --cameras local --rig ai_pc/rig_real.yaml --mmdev "$MMDEV" --log-debug-hz 2 "$@" 2>"$LOG/ai_main.log" 9>&-
RC=$?
if [ $RC -ne 0 ]; then
    echo "ai_main이 오류로 끝났습니다 (코드 $RC). 마지막 로그:"; tail -n 8 "$LOG/ai_main.log" | cut -c1-200
fi
exit $RC
