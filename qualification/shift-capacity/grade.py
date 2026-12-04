"""Price each forecast on the same test shifts and bootstrap paired organizations."""
import hashlib
import json
from pathlib import Path

import numpy as np


HERE = Path(__file__).resolve().parent


def read(name):
    return json.loads((HERE / name).read_bytes())


def sha(name):
    return hashlib.sha256((HERE / name).read_bytes()).hexdigest()


def test_shifts(values):
    counts = np.asarray(values)
    assert counts.shape == (576, 4)
    return counts.reshape(64, 9, 4)[:, 2:, :]


def main():
    source = read("source.json")
    key = read("grading-key.json")
    assert [r["day"] for r in key] == list(range(8, 17)) * 64
    for name, field in (("protocol.md", "protocol_sha256"), ("inputs.json", "inputs_sha256"),
                        ("block-history.json", "block_history_sha256"), ("grading-key.json", "key_sha256")):
        assert sha(name) == source[field]

    forecasts = {}
    files = ("cheap.json", "epicl-gpu.json", "kumo-gpu.json", "blocks-gpu.json")
    for filename in files:
        result = read(filename)
        assert result["runtime"]["input_sha256"] == source["inputs_sha256"]
        rows = result["predictions"]
        names = ["shift_ratio"] if filename == "cheap.json" else rows[0].keys()
        for name in names:
            forecasts[name] = test_shifts([r[name] for r in rows])
    blocks = read("blocks-gpu.json")["runtime"]
    assert blocks["history_sha256"] == source["block_history_sha256"] and blocks["runner_sha256"] == sha("blocks.py")
    direct_runtime = read("epicl-gpu.json")["runtime"]
    assert blocks["gpu"] and blocks["gpu"] == direct_runtime["gpu"]
    assert direct_runtime["engine"] == read("kumo-gpu.json")["runtime"]["engine"] == "cuda"
    assert blocks["calls_per_head"] == read("kumo-gpu.json")["runtime"]["calls"] == read("epicl-gpu.json")["runtime"]["forward_calls"] == 2304
    for name in list(forecasts):
        if name != "shift_ratio":
            forecasts["blend_" + name] = (forecasts[name] + forecasts["shift_ratio"] + 1) // 2

    outcomes = test_shifts([r["actual"] for r in key])
    scale = np.asarray([r["scale"] for r in key]).reshape(64, 9, 1)[:, 2:]
    costs, table = {}, {}
    for name, capacity in forecasts.items():
        unmet = np.maximum(0, outcomes - capacity)
        idle = np.maximum(0, capacity - outcomes)
        costs[name] = ((3 * unmet + idle) / scale).mean(axis=(1, 2))
        table[name] = dict(normalized_cost=float(costs[name].mean()), shortfall=int(unmet.sum()),
                           surplus=int(idle.sum()), full_coverage=float(np.mean(unmet == 0)))

    resample = np.random.default_rng(37).integers(0, 64, (5000, 64))
    pairs = [("blend_kumo", "blend_epicl"), ("kumo", "epicl"), ("blend_kumo", "shift_ratio"),
             ("blend_epicl", "shift_ratio"), ("blend_epicl_joint", "blend_epicl_shuffled"),
             ("blend_epicl_joint", "blend_kumo_independent"), ("blend_epicl_joint", "blend_epicl"),
             ("blend_kumo_independent", "blend_kumo"), ("blend_epicl_joint", "shift_ratio")]
    comparisons = {}
    for name, compare_to in pairs:
        a, b = costs[name], costs[compare_to]
        bootstrap = 1 - a[resample].mean(axis=1) / b[resample].mean(axis=1)
        comparisons[f"{name}_vs_{compare_to}"] = dict(
            lower_cost_fraction=float(1 - a.mean() / b.mean()),
            interval_95=np.quantile(bootstrap, [0.025, 0.975]).tolist(),
            sites_better_equal_worse=[int((a < b).sum()), int((a == b).sum()), int((a > b).sum())])
    first = {name: int(values[0, 0, 0]) for name, values in forecasts.items()}
    first.update(openings_after_cutoff=int(outcomes[0, 0, 0]), openings_before_cutoff=int(read("inputs.json")[2]["queries"][0][3]))
    report = dict(sites=64, test_shifts=int(outcomes.size), methods=table, comparisons=comparisons,
                  first_test_shift=first, source=source, receipts={name: sha(name) for name in files})
    (HERE / "scores.json").write_text(json.dumps(report, indent=2, allow_nan=False) + "\n")


if __name__ == "__main__":
    main()
