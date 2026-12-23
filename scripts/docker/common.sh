# Shared by raisin_docker_node.sh and raisin_docker_gui.sh (sourced, not run).
DOCKER_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
OWNER=$(id -un)
OWNER_LABEL="raisin_docker.owner=${OWNER}"
NET=${RAISIN_DOCKER_NET:-raisin_net}
# The tag follows Dockerfile.runtime, so an edited Dockerfile builds a new image.
IMAGE=${RAISIN_DOCKER_IMAGE:-raisin-runtime:$(sha256sum "$DOCKER_DIR/Dockerfile.runtime" | cut -c1-12)}
STATE=${XDG_STATE_HOME:-$HOME/.local/state}/raisin_docker
KEY=$HOME/.raisim/activation.raisim

die() { echo "$(basename "$0"): $*" >&2; exit 1; }

# Prints the id of container $1 if this user's scripts started it; fails if docker cannot be asked.
own_container() {
  local ids
  ids=$(docker ps -aq --filter "name=^$1$") || die "docker ps failed"
  [ -z "$ids" ] && return 0
  [ -n "$(docker ps -aq --filter "id=$ids" --filter "label=${OWNER_LABEL}")" ] ||
    die "container $1 exists but was not started by these scripts; not touching it"
  echo "$ids"
}

remove_own() {
  local id
  id=$(own_container "$1")
  if [ -n "$id" ]; then
    docker stop -t 10 "$id" > /dev/null
    docker rm "$id" > /dev/null
  fi
}

check_network() {
  [ "$(docker network inspect -f '{{.Driver}}' "$NET")" = bridge ] || die "network $NET is not a bridge network"
}

ensure_network() {
  docker network inspect "$NET" > /dev/null 2>&1 || docker network create "$NET" > /dev/null
  check_network
}

require_machine_id() {
  [ -f /etc/machine-id ] || die "/etc/machine-id not found; the raisim licence check reads it"
}

ensure_image() {
  docker image inspect "$IMAGE" > /dev/null 2>&1 ||
    docker build -t "$IMAGE" -f "$DOCKER_DIR/Dockerfile.runtime" "$DOCKER_DIR"
}

# Fills KEY_MOUNT with a read-only mount of the raisim key into $1/.raisim. The mount point is
# created first as the user, otherwise docker creates it as root inside the user's state folder.
key_mount() {
  KEY_MOUNT=()
  [ -f "$KEY" ] || return 0
  mkdir -p "$1/.raisim"
  rm -f "$1/.raisim/activation.raisim"
  touch "$1/.raisim/activation.raisim"
  KEY_MOUNT=(-v "$KEY:$1/.raisim/activation.raisim:ro")
}

# Starts container $1 detached with the remaining arguments and fails if it is not running shortly after.
run_detached() {
  local name=$1
  shift
  local id
  require_machine_id
  id=$(docker run -d --init --name "$name" --label "$OWNER_LABEL" --network "$NET" \
    --hostname "$(hostname)" -v /etc/machine-id:/etc/machine-id:ro -u "$(id -u):$(id -g)" "$@")
  sleep 2
  if [ "$(docker inspect -f '{{.State.Running}}' "$id")" != true ]; then
    docker logs --tail 20 "$id" >&2
    die "container $name stopped right after starting"
  fi
}
