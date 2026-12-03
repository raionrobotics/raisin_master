"""Convert a RaisimGymTorch policy into the files the controller reads.

From a RaisimGymTorch data folder, reads full_<N>.pt, mean<N>.csv and var<N>.csv, and
writes actor.txt (the actor tensors in state_dict order, 2D weights transposed, all in
one comma separated line), mean.csv and var.csv.

    python3 pt_to_txt.py raisimGymTorch/data/<task>/<date>/full_1000.pt --out my_policy
"""

import argparse
import pathlib
import re
import shutil

import torch


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("checkpoint", type=pathlib.Path, help="full_<N>.pt")
    parser.add_argument("--out", type=pathlib.Path, required=True, help="output folder")
    args = parser.parse_args()

    match = re.fullmatch(r"full_(\d+)\.pt", args.checkpoint.name)
    if not match:
        raise SystemExit("the checkpoint name must be full_<N>.pt")
    iteration = match.group(1)
    folder = args.checkpoint.parent

    state_dict = torch.load(args.checkpoint, map_location="cpu", weights_only=True)[
        "actor_architecture_state_dict"]
    values = []
    for tensor in state_dict.values():
        if tensor.ndim == 2:
            tensor = tensor.transpose(0, 1)
        values += tensor.flatten().tolist()

    args.out.mkdir(parents=True, exist_ok=True)
    (args.out / "actor.txt").write_text(", ".join(str(v) for v in values))
    shutil.copyfile(folder / f"mean{iteration}.csv", args.out / "mean.csv")
    shutil.copyfile(folder / f"var{iteration}.csv", args.out / "var.csv")
    print(f"wrote {args.out}/actor.txt, mean.csv, var.csv")


if __name__ == "__main__":
    main()
