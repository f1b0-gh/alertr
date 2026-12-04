"""Issue one three-block forecast at the same cutoff as the total-count forecast."""
import argparse
import hashlib
import json
from pathlib import Path

import numpy as np
import torch
from epicl import EpICLRegressor


DRAWS = 4096
PIN = {
    "kumo-small.safetensors": "db67c0a2bc57c3caeb1f65faa5c766008649a59ab9a3a14bf9cd5cce0102b168",
    "epicl-small/model.safetensors": "dc0263fe715e8acf50de54c52764d79afa5713c1637815ca8a5fe66d068ab1b6",
    "epicl-small/config.json": "9fd68da4945227080e3b53fb7caf8d4d858bc4203e2292a8e5ed9fc37bab7e05",
}


def sha(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def block_rows(shift_rows):
    return np.array([[*shift, block] for shift in shift_rows for block in (0, 1, 2)])


def slots(samples):
    assert samples.shape == (DRAWS, 3) and np.isfinite(samples).all()
    # Do the inverse transform per period, before summation. A negative count is infeasible.
    with np.errstate(over="ignore"):
        totals = np.maximum(0, np.expm1(samples.astype(np.float64))).sum(axis=1)
    upper = np.quantile(totals, 0.75)
    assert np.isfinite(upper)
    return int(np.ceil(upper))


def main(args):
    assert {name: sha(args.weights / name) for name in PIN} == PIN
    raw = json.loads(args.inputs.read_bytes())
    history = json.loads(args.history.read_bytes())
    assert len(raw) == len(history) == 576
    torch.set_num_threads(2)
    model = EpICLRegressor(size="small", device="cuda", weights=str(args.weights),
                           n_estimators=1, random_state=0, n_jobs=2)
    levels = np.arange(1, 1000) / 1000
    predictions = []
    calls = 0
    for i, (row, past) in enumerate(zip(raw, history, strict=True)):
        assert list(map(sum, past)) == row["context_y"]
        model.fit(block_rows(row["context_x"]), np.log1p(np.ravel(past)))
        net = model._net()
        assert all(not p.requires_grad and p.device.type == "cuda" for p in net.parameters())
        forecast = {name: [] for name in ("kumo_independent", "epicl_joint", "epicl_shuffled")}
        for j, shift in enumerate(row["queries"]):
            q = block_rows([shift])
            seed = 19_000 + 4 * i + j
            rng = np.random.default_rng(seed)
            marginals = net.marginals(model.X_, model.y_, model._check(q), 1, 0)
            assert marginals.shape == (3, 999) and np.all(np.diff(marginals, axis=1) >= 0)
            native = marginals * model.y_scale_ + model.y_mean_
            independent = np.column_stack([np.interp(rng.random(DRAWS), levels, quantiles) for quantiles in native])
            joint = model.sample_joint(q, n_samples=DRAWS, noise=True, random_state=seed)
            shuffled = np.column_stack([rng.permutation(draws) for draws in joint.T])
            forecast["kumo_independent"].append(slots(independent))
            forecast["epicl_joint"].append(slots(joint))
            forecast["epicl_shuffled"].append(slots(shuffled))
            calls += 1
        predictions.append(forecast)
        if (i + 1) % 96 == 0:
            print(f"{i + 1}/{len(raw)} site-days", flush=True)
    receipt = dict(calls_per_head=calls, draws_per_shift=DRAWS, gpu=torch.cuda.get_device_name(0),
                   torch=torch.__version__, cuda=torch.version.cuda, input_sha256=sha(args.inputs),
                   history_sha256=sha(args.history), runner_sha256=sha(Path(__file__)), weights=PIN)
    args.output.write_text(json.dumps(dict(runtime=receipt, predictions=predictions), allow_nan=False) + "\n")


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    for name in ("inputs", "history", "weights", "output"):
        cli.add_argument(name, type=Path)
    main(cli.parse_args())
