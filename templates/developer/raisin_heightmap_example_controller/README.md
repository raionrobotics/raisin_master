# raisin_heightmap_example_controller

An example controller that runs a locomotion policy trained in
[RaisimGymTorch](https://raisim.com). Use it as a reference to train your own policy and run
it on the robot.

```
robot state + velocity command + height scan ─► MLP ─► joint PD target
```

`resource/random_init/` holds an untrained policy in the RaisimGymTorch output format.
The robot will not walk with it. Replace it with your trained policy.

## Required plugins

The controller loads two plugins (`plugin:` in `config/params.yaml`).

| Plugin | Role |
|---|---|
| `iekf` | Estimates the base state: orientation, velocities and position. |
| `grid_mapping` | Builds the height map `local_grid_map` around the robot. |

## Training environment

Start from `raisimGymTorch/raisimGymTorch/env/envs/rsg_anymal_terrain` in raisim2Lib.
The training code (`runner.py`, PPO) stays as it is. Change only `Environment.hpp` and
`cfg.yaml`:

| Item | rsg_anymal_terrain | For this controller |
|---|---|---|
| Robot | ANYmal | Your robot URDF |
| Nominal joint pose, PD gains | ANYmal values | Same as `config/params.yaml` |
| Observation | 68 entries | Add the velocity command (3) at the start: 71 entries |
| Command | none | Sample (x, y, yaw rate) at each reset |
| Reward | `forwardVel` | Replace with velocity command tracking |
| Action | `nominal + action_std * action` | Same, with `action_std` = `action_scale` in `config/params.yaml` |
| Policy network | MLP [128, 128], leaky ReLU | Same |

`control_dt` (0.01 s) must also match.

## Observation (71)

The order must match the training environment.

| Index | Size | Content |
|---|---|---|
| 0 | 3 | Velocity command: x, y, yaw rate |
| 3 | 3 | Gravity direction in the body frame (third row of the base rotation matrix) |
| 6 | 12 | Joint positions |
| 18 | 3 | Base linear velocity in the body frame |
| 21 | 3 | Base angular velocity in the body frame |
| 24 | 12 | Joint velocities |
| 36 | 35 | Base height above the terrain on a 7 x 5 grid around the base |

The height grid is the one in rsg_anymal_terrain: x in {-0.4, -0.2, 0, 0.2, 0.4, 0.6, 0.8} m,
y in {-0.3, -0.15, 0, 0.15, 0.3} m, turned with the heading only. The value at (x, y) is
`base z - terrain height`. It does not use the feet, so the foot size does not enter it.
Where the map has no terrain, the value is `nominal_base_height`.

The observation is normalized as in RaisimGymTorch: `(obs - mean) / sqrt(var + 1e-8)`.

## Action

| Output | Value |
|---|---|
| Joint position target | `nominal_joint_position + action_scale * action` |
| Joint velocity target | 0 (`dTarget_`) |

The policy runs every `control_dt`. The joint PD loop applies the target.

## Use your trained policy

1. Convert the RaisimGymTorch output. The data folder has `full_<N>.pt`, `mean<N>.csv` and
   `var<N>.csv`.
   ```bash
   python3 resource/pt_to_txt.py raisimGymTorch/data/<task>/<date>/full_1000.pt --out resource/my_policy
   ```
2. Set `policy_dir: my_policy` in `config/params.yaml`.
3. Build and install again.

## Rename before use

The robot node loads only `install/lib/lib<robot>_*_controller.so`, where `<robot>` is the
prefix of the robot node (for example `raisin_<robot>_node`).
Rename the package to `<robot>_<name>_controller` before you build it.
`<name>` must have at least 3 characters. The node skips shorter names.

```bash
NEW=<robot>_my_heightmap_controller   # replace <robot>
cp -r templates/developer/raisin_heightmap_example_controller src/$NEW
cd src/$NEW
mv include/raisin_heightmap_example_controller include/$NEW
mv src/raisin_heightmap_example_controller src/$NEW
for f in $(find . -name 'raisin_heightmap_example_controller.*'); do
  mv "$f" "${f/raisin_heightmap_example_controller/$NEW}"
done
grep -rl raisin_heightmap_example_controller . | xargs sed -i "s/raisin_heightmap_example_controller/$NEW/g"
```

Then build and install from the raisin_master root.

```bash
raisin setup
raisin build -t release -i
```

## Files

| File | Content |
|---|---|
| `config/params.yaml` | Policy period, policy folder, nominal pose, action scale, PD gains, plugins |
| `include/.../*.hpp`, `src/.../*.cpp` | The controller |
| `resource/random_init/actor.txt`, `mean.csv`, `var.csv` | Policy weights and observation statistics |
| `resource/pt_to_txt.py` | Converts the RaisimGymTorch output into these files |
