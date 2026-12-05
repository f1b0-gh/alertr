"""Check the first held-out GUIDE site-day against four reference forecasts."""
import argparse
import json
from pathlib import Path

import torch

from kumo import forecast, load_model
from run import sha


INPUT_SHA256 = "51eaa469c0813901d1dd07391be48c8bca278eff92ce6a14b56b9be7b5898e47"
REFERENCE = {"cuda": [30, 16, 11, 40], "cpu": [32, 11, 8, 39]}


def main(args):
    if sha(args.inputs) != INPUT_SHA256:
        raise ValueError("Expected the blinded third-cohort inputs from prepare.py")
    row = json.loads(args.inputs.read_bytes())[2]  # First site, June 10, four shifts in UTC order.
    torch.set_num_threads(2)
    model = load_model(args.weights, args.device)
    with torch.inference_mode():
        capacities = forecast(model, row, args.device)
    if capacities != REFERENCE[args.device]:
        raise ValueError(f"Expected {REFERENCE[args.device]} on {args.device}, got {capacities}")
    print(f"Verified four {args.device} forecasts: {capacities}")


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("inputs", type=Path)
    cli.add_argument("weights", type=Path)
    cli.add_argument("--device", choices=tuple(REFERENCE), required=True)
    main(cli.parse_args())
