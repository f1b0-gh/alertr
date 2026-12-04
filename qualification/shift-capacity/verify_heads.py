"""Record which pretrained head executes on the first held-out single-shift query."""
import argparse
import json
from pathlib import Path

import numpy as np
import torch
from epicl import EpICLRegressor


def main(args):
    record = json.loads(args.inputs.read_bytes())[2]
    query = np.asarray(record["queries"][:1])
    model = EpICLRegressor(size="small", device="cuda", weights=str(args.weights),
                           n_estimators=1, random_state=0, n_jobs=2)
    model.fit(np.asarray(record["context_x"]), np.log1p(record["context_y"]))
    net = model._net()
    events = []

    def capture(name):
        def hook(module, inputs, output):
            events.append(dict(head=name, shape=list(output.shape), device=str(output.device)))
        return hook

    hooks = [net.net.icl_block.head.register_forward_hook(capture("kumo")),
             net.tail.head.register_forward_hook(capture("epicl"))]
    try:
        native = net.marginals(model.X_, model.y_, model._check(query), 1, 0)
        kumo = native[0, 749] * model.y_scale_ + model.y_mean_
        first = events.copy()
        events.clear()
        epi = model.predict_quantiles(query, [0.75])[0, 0]
    finally:
        for hook in hooks:
            hook.remove()
    assert {r["head"] for r in first} == {"kumo"}, first
    assert {r["head"] for r in events} == {"epicl"}, events
    assert all(r["device"] == "cuda:0" for r in first + events)
    forecast = {name: max(0, int(np.ceil(np.expm1(value)))) for name, value in [("kumo", kumo), ("epicl", epi)]}
    receipt = dict(native_route=first, epicl_route=events, first_test_forecast=forecast,
                   shared_icl_layers=len(net.frozen), all_icl_layers=len(net.net.icl_block.layers),
                   retrained_tail_layers=net.config["unfreeze"], gpu=torch.cuda.get_device_name(0))
    args.output.write_text(json.dumps(receipt, indent=2) + "\n")


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    for name in ("inputs", "weights", "output"):
        cli.add_argument(name, type=Path)
    main(cli.parse_args())
