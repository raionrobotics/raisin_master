#!/bin/bash
# Run raisin_gui so it sees the nodes started by raisin_docker_node.sh.
# Usage: raisin_docker_gui.sh [workspace]               run the GUI on this computer
#        raisin_docker_gui.sh --container [workspace]   run the GUI in a container on $DISPLAY
#        raisin_docker_gui.sh --down                    remove the GUI container
# The GUI gets its own HOME so your usual GUI settings are left alone.
set -euo pipefail
source "$(dirname "${BASH_SOURCE[0]}")/common.sh"

GUI_HOME=$STATE/gui/home
CONTAINER=${OWNER}_raisin_gui

if [ "${1:-}" = "--down" ]; then
  [ $# -eq 1 ] || die "usage: $0 --down"
  remove_own "$CONTAINER"
  exit 0
fi

IN_CONTAINER=false
if [ "${1:-}" = "--container" ]; then
  IN_CONTAINER=true
  shift
fi
[ $# -le 1 ] || die "usage: $0 [--container] [workspace] | --down"
WS=$(cd "${1:-.}" && pwd)
[ -x "$WS/install/bin/raisin_gui" ] || die "$WS/install/bin/raisin_gui not found; build the workspace first"
[ -f "$WS/ld_prefix_path.sh" ] || die "$WS/ld_prefix_path.sh not found"
GUI_PARAMS=$WS/install/config/raisin_gui/config/params.yaml
[ -f "$GUI_PARAMS" ] || die "$GUI_PARAMS not found"
! grep -q '^network_interface:' "$GUI_PARAMS" || die "$GUI_PARAMS already sets network_interface"
docker network inspect "$NET" > /dev/null 2>&1 || die "network $NET not found; start a node first"
check_network

if $IN_CONTAINER; then
  IFACE=eth0
else
  IFACE=$(docker network inspect -f '{{index .Options "com.docker.network.bridge.name"}}' "$NET")
  [ -n "$IFACE" ] || IFACE=br-$(docker network inspect -f '{{.Id}}' "$NET" | cut -c1-12)
  ip link show "$IFACE" > /dev/null 2>&1 || die "bridge interface $IFACE of network $NET not found on this computer"
fi
mkdir -p "$GUI_HOME/.raisin/raisin_gui"
cp "$GUI_PARAMS" "$GUI_HOME/.raisin/raisin_gui/params.yaml"
printf '\nnetwork_interface:\n  value: [%s]\n  dtype: vector<string>\n' "$IFACE" >> "$GUI_HOME/.raisin/raisin_gui/params.yaml"

if ! $IN_CONTAINER; then
  if [ -f "$KEY" ]; then
    mkdir -p "$GUI_HOME/.raisim"
    ln -sf "$KEY" "$GUI_HOME/.raisim/activation.raisim"
  fi
  cd "$WS"
  export LD_LIBRARY_PATH=${LD_LIBRARY_PATH:-}
  source ./ld_prefix_path.sh > /dev/null
  export XAUTHORITY=${XAUTHORITY:-$HOME/.Xauthority}
  HOME=$GUI_HOME exec ./install/bin/raisin_gui
fi

[ -n "${DISPLAY:-}" ] || die "DISPLAY is not set"
require_machine_id
ensure_image
key_mount "$GUI_HOME"
remove_own "$CONTAINER"
XAUTH=${XAUTHORITY:-$HOME/.Xauthority}
XAUTH_MOUNT=()
if [ -f "$XAUTH" ]; then
  XAUTH=$(readlink -f "$XAUTH")
  touch "$GUI_HOME/.Xauthority"
  XAUTH_MOUNT=(-v "$XAUTH:$GUI_HOME/.Xauthority:ro" -e XAUTHORITY="$GUI_HOME/.Xauthority")
fi
# Xvfb and the containerised Mesa have no multisample GLX visual; EGL avoids a 0x0 window.
run_detached "$CONTAINER" --shm-size 2g -e HOME="$GUI_HOME" -v "$GUI_HOME:$GUI_HOME" "${KEY_MOUNT[@]}" \
  -e DISPLAY="$DISPLAY" -e SDL_VIDEO_X11_FORCE_EGL=1 -v /tmp/.X11-unix:/tmp/.X11-unix "${XAUTH_MOUNT[@]}" \
  -v "$WS:$WS:ro" -w "$WS" \
  "$IMAGE" bash -c "source ./ld_prefix_path.sh > /dev/null && exec ./install/bin/raisin_gui"
echo "GUI started: docker logs -f $CONTAINER"
