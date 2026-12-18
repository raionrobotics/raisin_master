#!/bin/bash
# Example: two nodes (robot1, robot2) and a GUI in containers, run from a built workspace.
# Usage: example_two_nodes.sh up [workspace]    start both nodes and the GUI (GUI in a container on $DISPLAY)
#        example_two_nodes.sh down              remove what "up" started
set -euo pipefail

HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
NODES=(robot1 robot2)

down() {
  local rc=0
  "$HERE/raisin_docker_gui.sh" --down || rc=1
  for n in "${NODES[@]}"; do "$HERE/raisin_docker_node.sh" --down "$n" || rc=1; done
  return $rc
}

case "${1:-}" in
  up)
    WS=${2:-.}
    for c in gui "${NODES[@]}"; do
      if [ -n "$(docker ps -aq --filter "name=^$(id -un)_raisin_${c}$")" ]; then
        echo "$(id -un)_raisin_${c} already exists; run '$0 down' first" >&2
        exit 1
      fi
    done
    trap 'rc=$?; down; exit $rc' ERR
    for n in "${NODES[@]}"; do "$HERE/raisin_docker_node.sh" "$n" "$WS"; done
    "$HERE/raisin_docker_gui.sh" --container "$WS"
    ;;
  down)
    down
    ;;
  *)
    echo "usage: $0 up [workspace] | down" >&2
    exit 1
    ;;
esac
