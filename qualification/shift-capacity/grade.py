"""Price Kumo and the local rule on the same shifts and bootstrap paired organizations."""
import argparse
import json
from pathlib import Path

import numpy as np

from run import sha


HERE = Path(__file__).resolve().parent


def read(name):
    return json.loads((HERE / name).read_bytes())


def test_shifts(values):
    counts = np.asarray(values)
    if counts.shape != (576, 4) or counts.dtype.kind not in "iu" or (counts < 0).any():
        raise ValueError("Expected four nonnegative integer counts for each of 576 site-days")
    return counts.reshape(64, 9, 4)[:, 2:, :]


def main(device):
    kumo_file = "kumo-gpu.json" if device == "cuda" else "kumo-cpu.json"
    source = read("source.json")
    key = read("grading-key.json")
    assert [(r["site"], r["day"]) for r in key] == [(s, d) for s in range(64) for d in range(8, 17)]
    for name, field in (("protocol.md", "protocol_sha256"), ("inputs.json", "inputs_sha256"),
                        ("grading-key.json", "key_sha256")):
        assert sha(HERE / name) == source[field]

    forecasts = {}
    for filename, method in (("cheap.json", "shift_ratio"), (kumo_file, "kumo")):
        result = read(filename)
        assert result["runtime"]["input_sha256"] == source["inputs_sha256"]
        if method == "kumo":
            assert result["runtime"]["engine"] == device and result["runtime"]["calls"] == 2304
        forecasts[method] = test_shifts([r[method] for r in result["predictions"]])
    forecasts["blend_kumo"] = (forecasts["kumo"] + forecasts["shift_ratio"] + 1) // 2

    outcomes = test_shifts([r["actual"] for r in key])
    scale = np.asarray([r["scale"] for r in key]).reshape(64, 9, 1)[:, 2:]
    costs, table = {}, {}
    for name, capacity in forecasts.items():
        unmet = np.maximum(0, outcomes - capacity)
        idle = np.maximum(0, capacity - outcomes)
        costs[name] = ((3 * unmet + idle) / scale).mean(axis=(1, 2))
        table[name] = dict(normalized_cost=float(costs[name].mean()), shortfall=int(unmet.sum()),
                           surplus=int(idle.sum()), full_coverage=float(np.mean(unmet == 0)))

    blend, rule = costs["blend_kumo"], costs["shift_ratio"]
    resample = np.random.default_rng(37).integers(0, 64, (5000, 64))
    bootstrap = 1 - blend[resample].mean(axis=1) / rule[resample].mean(axis=1)
    comparison = dict(lower_cost_fraction=float(1 - blend.mean() / rule.mean()),
                      interval_95=np.quantile(bootstrap, [0.025, 0.975]).tolist(),
                      sites_better_equal_worse=[int((blend < rule).sum()), int((blend == rule).sum()),
                                                int((blend > rule).sum())])
    first = {name: int(values[0, 0, 0]) for name, values in forecasts.items()}
    first.update(openings_after_cutoff=int(outcomes[0, 0, 0]),
                 openings_before_cutoff=int(read("inputs.json")[2]["queries"][0][3]))
    report = dict(sites=64, test_shifts=int(outcomes.size), methods=table,
                  comparisons={"blend_kumo_vs_shift_ratio": comparison}, first_test_shift=first, source=source,
                  receipts={name: sha(HERE / name) for name in ("cheap.json", kumo_file)})
    (HERE / "scores.json").write_text(json.dumps(report, indent=2, allow_nan=False) + "\n")


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--device", choices=("cuda", "cpu"), default="cuda")
    main(cli.parse_args().device)
