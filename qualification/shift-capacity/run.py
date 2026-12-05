"""Forecast capacity with the site's historical ratio for the same shift."""
import argparse
import hashlib
import json
from pathlib import Path

import numpy as np


def sha(path):
    with path.open("rb") as file:
        return hashlib.file_digest(file, "sha256").hexdigest()


def shift_ratio(row):
    features = np.asarray(row["context_x"])
    outcomes = np.asarray(row["context_y"])
    capacities = []
    for query in row["queries"]:
        same_shift = np.all(features[:, 4:6] == query[4:6], axis=1)
        early, late = features[same_shift, 3], outcomes[same_shift]
        early_sum, late_sum = early.sum(), late.sum()
        leave_one_out = (early + 1) * (late_sum - late + 1) / (early_sum - early + 1)
        estimate = (query[3] + 1) * (late_sum + 1) / (early_sum + 1)
        capacities.append(max(0, int(np.ceil(estimate + np.quantile(late - leave_one_out, 0.75)))))
    return capacities


def main(args):
    rows = json.loads(args.inputs.read_bytes())
    runtime = dict(input_sha256=sha(args.inputs), runner_sha256=sha(Path(__file__)), engine="baselines")
    predictions = [{"shift_ratio": shift_ratio(row)} for row in rows]
    args.output.write_text(json.dumps(dict(runtime=runtime, predictions=predictions), allow_nan=False) + "\n")


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("inputs", type=Path)
    cli.add_argument("output", type=Path)
    cli.add_argument("--engine", choices=("baselines",), default="baselines", help=argparse.SUPPRESS)
    main(cli.parse_args())
