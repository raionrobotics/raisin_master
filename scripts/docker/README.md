# Several raisin nodes in Docker on one computer

Each node runs in its own container on the bridge network `raisin_net`, so every node has its own IP
address and no port is shared. Containers use the workspace you already built (mounted read-only);
the image only carries the runtime libraries (`Dockerfile.runtime`, built on first use).

## Two nodes and a GUI

```bash
cd <built raisin workspace>
scripts/docker/example_two_nodes.sh up      # robot1, robot2 and a GUI on $DISPLAY
scripts/docker/example_two_nodes.sh down
```

## One node at a time

```bash
scripts/docker/raisin_docker_node.sh robot1          # name = robot_nickname
scripts/docker/raisin_docker_node.sh robot2
scripts/docker/raisin_docker_gui.sh                  # GUI on this computer, listening on the network's bridge
scripts/docker/raisin_docker_gui.sh --container      # or the GUI in a container on $DISPLAY
scripts/docker/raisin_docker_node.sh --down robot1
```

Running the same name again restarts that node. Each node gets a copy of the robot type's `params.yaml`
with `robot_nickname`, `network_interface: [eth0]` and `modules` replaced; the copy and the node's
HOME live in `~/.local/state/raisin_docker/<name>/`.

| Variable | Default | Meaning |
|---|---|---|
| `RAISIN_ROBOT` | `raibo2` | robot type: runs `install/bin/raisin_<type>_node` with `install/config/<type>_properties/config/params.yaml` |
| `RAISIN_MODULES` | `[]` | `modules` value for the node |
| `RAISIN_DOCKER_NET` | `raisin_net` | docker network name |
| `RAISIN_DOCKER_IMAGE` | `raisin-runtime:<Dockerfile hash>` | runtime image tag (a changed Dockerfile builds a new image) |

## Limits

- Containers are named `<user>_raisin_<name>` and labelled with the user; the scripts only remove
  containers carrying that label.
- Nodes share the host's `/etc/machine-id` and hostname (needed by the raisim licence) and
  `~/.raisim/activation.raisim` is mounted read-only when present.
- A GUI or robot on another computer cannot see these nodes (they sit behind the docker bridge).
- Users on one computer share `raisin_net` and can see each other's nodes; set `RAISIN_DOCKER_NET` to keep apart.
- Anyone in the `docker` group is effectively root; the owner label only prevents mistakes.
