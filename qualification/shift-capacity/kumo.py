"""Forecast shift capacity with the frozen NVIDIA Kumo-Tabular-S regressor."""
import argparse
import json
from pathlib import Path

import numpy as np
import sdm
import torch
from sdm import TableTensor, Task
from sdm.models import KumoTabular

from run import sha


CHECKPOINT_SHA256 = "fc672f536501d64356036050ac2acea7e46927f7b9ad38366abe048f88e7d423"


def load_model(weights, device):
    if device == "cuda" and not torch.cuda.is_available():
        raise RuntimeError("CUDA requested but no CUDA device is available")
    if sha(weights) != CHECKPOINT_SHA256:
        raise ValueError("Expected the NVIDIA Kumo-Tabular small/regressor.pt checkpoint")
    model = KumoTabular(task=Task.regression, size="small", pretrained=False, device="meta")
    state = torch.load(weights, map_location=device, weights_only=True)
    model.models[Task.regression].load_state_dict(state, assign=True)
    return model.requires_grad_(False).eval()


def forecast(model, row, device):
    def table(values, columns):
        tensor = torch.as_tensor(values, dtype=torch.float32, device=device)
        return TableTensor.from_tensor(tensor, columns)

    columns = [f"x{i}" for i in range(len(row["context_x"][0]))]
    targets = np.log1p(row["context_y"])
    mean, scale = float(targets.mean()), max(float(targets.std()), 1e-12)
    model.fit(x=table(row["context_x"], columns), y=table(((targets - mean) / scale)[:, None], ["y"]),
              num_estimators=1, generator=torch.Generator(device=device).manual_seed(0))
    capacities = []
    for query in row["queries"]:
        quantiles = model.predict(table([query], columns)).numerical
        if quantiles.shape != (1, 999) or quantiles.device.type != device or not quantiles.isfinite().all():
            raise ValueError("Expected 999 finite Kumo quantiles on the requested device")
        q75 = np.float32(quantiles.float().sort().values[0, 749].item())
        capacities.append(max(0, int(np.ceil(np.expm1(q75 * scale + mean)))))
    return capacities


def main(args):
    torch.set_num_threads(2)
    model = load_model(args.weights, args.device)
    rows = json.loads(args.inputs.read_bytes())
    predictions = []
    with torch.inference_mode():
        for row in rows:
            predictions.append({"kumo": forecast(model, row, args.device)})
    runtime = dict(engine=args.device, calls=sum(len(r["kumo"]) for r in predictions),
                   input_sha256=sha(args.inputs), runner_sha256=sha(Path(__file__)),
                   weights_sha256=CHECKPOINT_SHA256, sdm=sdm.__version__, torch=torch.__version__,
                   cuda=torch.version.cuda, gpu=torch.cuda.get_device_name() if args.device == "cuda" else None)
    args.output.write_text(json.dumps(dict(runtime=runtime, predictions=predictions), allow_nan=False) + "\n")
    print(runtime, flush=True)


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("inputs", type=Path)
    cli.add_argument("weights", type=Path, help="NVIDIA Kumo-Tabular small/regressor.pt")
    cli.add_argument("output", type=Path)
    cli.add_argument("--device", choices=("cpu", "cuda"), required=True)
    main(cli.parse_args())
