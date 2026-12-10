#!/bin/bash
# Example: two nodes (robot1, robot2) and a GUI in containers, run from a built workspace.
# Usage: example_two_nodes.sh up [workspace]    start both nodes and the GUI (GUI in a container on $DISPLAY)
#        example_two_nodes.sh down              remove what "up" started
set -euo pipefail

HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
case "${1:-}" in
  up)
    WS=${2:-.}
    trap '"$0" down' ERR
    "$HERE/raisin_docker_node.sh" robot1 "$WS"
    "$HERE/raisin_docker_node.sh" robot2 "$WS"
    "$HERE/raisin_docker_gui.sh" --container "$WS"
    ;;
  down)
    "$HERE/raisin_docker_gui.sh" --down
    "$HERE/raisin_docker_node.sh" --down robot1
    "$HERE/raisin_docker_node.sh" --down robot2
    ;;
  *)
    echo "usage: $0 up [workspace] | down" >&2
    exit 1
    ;;
esac
