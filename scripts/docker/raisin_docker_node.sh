#!/bin/bash
# Run one raisin node in its own container on a shared docker bridge network.
# Usage: raisin_docker_node.sh <name> [workspace]      start (or restart) node <name>
#        raisin_docker_node.sh --down <name>           stop and remove node <name>
# Environment overrides: RAISIN_ROBOT (raibo2), RAISIN_MODULES ([]),
#   RAISIN_DOCKER_NET (raisin_net), RAISIN_DOCKER_IMAGE (raisin-runtime:<Dockerfile hash>).
set -euo pipefail
source "$(dirname "${BASH_SOURCE[0]}")/common.sh"

ROBOT=${RAISIN_ROBOT:-raibo2}
MODULES=${RAISIN_MODULES:-[]}

check_name() {
  [[ "$1" =~ ^[A-Za-z0-9][A-Za-z0-9_-]*$ ]] || die "name must start with a letter or digit and use only letters, digits, '_' or '-': '$1'"
  [ "$1" != gui ] || die "'gui' is the GUI container's name"
}

if [ "${1:-}" = "--down" ]; then
  [ $# -eq 2 ] || die "usage: $0 --down <name>"
  check_name "$2"
  remove_own "${OWNER}_raisin_$2"
  exit 0
fi

[ $# -ge 1 ] && [ $# -le 2 ] || die "usage: $0 <name> [workspace] | --down <name>"
NAME=$1
check_name "$NAME"
[[ "$ROBOT" =~ ^[a-z0-9_]+$ ]] || die "RAISIN_ROBOT must be lower-case letters, digits or '_': '$ROBOT'"
[[ "$MODULES" =~ ^\[([A-Za-z0-9_-]+(,\ *[A-Za-z0-9_-]+)*)?\]$ ]] || die "RAISIN_MODULES must look like [a, b]: '$MODULES'"
WS=$(cd "${2:-.}" && pwd)
BIN=raisin_${ROBOT}_node
[ -x "$WS/install/bin/$BIN" ] || die "$WS/install/bin/$BIN not found; build the workspace first"
[ -f "$WS/ld_prefix_path.sh" ] || die "$WS/ld_prefix_path.sh not found"

PARAM_PATH=$WS/install/config/${ROBOT}_properties/config/params.yaml
[ -f "$PARAM_PATH" ] || die "$PARAM_PATH not found"
for key in robot_nickname network_interface modules; do
  [ "$(grep -c "^${key}:" "$PARAM_PATH")" -eq 1 ] || die "$PARAM_PATH must have exactly one '${key}:' line"
done

require_machine_id
ensure_network
ensure_image

NODE_DIR=$STATE/$NAME
mkdir -p "$NODE_DIR/home"
sed -e "s/^robot_nickname:.*/robot_nickname: \"${NAME}\"/" \
    -e "s/^network_interface:.*/network_interface: [eth0]/" \
    -e "s/^modules:.*/modules: ${MODULES}/" "$PARAM_PATH" > "$NODE_DIR/params.yaml"
key_mount "$NODE_DIR/home"

CONTAINER=${OWNER}_raisin_${NAME}
remove_own "$CONTAINER"
run_detached "$CONTAINER" -e HOME="$NODE_DIR/home" -v "$NODE_DIR/home:$NODE_DIR/home" "${KEY_MOUNT[@]}" \
  -v "$WS:$WS:ro" -v "$NODE_DIR/params.yaml:$PARAM_PATH:ro" -w "$WS" \
  "$IMAGE" bash -c "source ./ld_prefix_path.sh > /dev/null && exec ./install/bin/$BIN"
echo "node $NAME started: docker logs -f $CONTAINER"
