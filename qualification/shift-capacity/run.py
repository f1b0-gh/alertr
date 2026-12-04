"""One inference per organization and shift, using only observations available at its cutoff."""
import argparse
import hashlib
import json
from pathlib import Path
import time

import numpy as np


def sha(path):
    with path.open("rb") as file:
        return hashlib.file_digest(file,"sha256").hexdigest()


def cheap(rows):
    from sklearn.ensemble import GradientBoostingRegressor
    from sklearn.linear_model import Ridge
    from sklearn.pipeline import make_pipeline
    from sklearn.preprocessing import StandardScaler

    x = np.asarray(rows["context_x"])
    y = np.asarray(rows["context_y"])
    q = np.asarray(rows["queries"])
    z = np.log1p(y)
    ridge = make_pipeline(StandardScaler(), Ridge(alpha=1.0)).fit(x,z)
    boosting = GradientBoostingRegressor(loss="quantile",alpha=0.75,n_estimators=100,max_depth=2,
                                         min_samples_leaf=3,random_state=0).fit(x,y)
    ratio = []
    same_shift = []
    for query in q:
        mask = np.all(x[:,4:6] == query[4:6],axis=1)
        early, late = x[mask,3], y[mask]
        same_shift.append(float(np.quantile(late,0.75)))
        early_sum, late_sum = early.sum(), late.sum()
        leave_one_out = (early+1)*(late_sum-late+1)/(early_sum-early+1)
        estimate = (query[3]+1)*(late_sum+1)/(early_sum+1)
        ratio.append(estimate + np.quantile(late-leave_one_out,0.75))
    return {"historical_shift":same_shift,"adjusted_pacing":3*q[:,3]+np.quantile(y-3*x[:,3],0.75),
            "shift_ratio":ratio, "ridge":np.expm1(ridge.predict(q)+np.quantile(z-ridge.predict(x),0.75)),
            "boosting":boosting.predict(q)}


def run(args):
    input_rows = json.loads(args.inputs.read_bytes())
    assert len(input_rows)==64*9 and all(len(r["queries"])==4 for r in input_rows)
    receipt = {"input_sha256":sha(args.inputs),"runner_sha256":sha(Path(__file__)), "engine":args.engine}
    started=time.perf_counter()
    if args.engine != "baselines":
        import torch
        from epicl import EpICLRegressor
        pins={"epicl-small/config.json":"9fd68da4945227080e3b53fb7caf8d4d858bc4203e2292a8e5ed9fc37bab7e05",
              "epicl-small/model.safetensors":"dc0263fe715e8acf50de54c52764d79afa5713c1637815ca8a5fe66d068ab1b6",
              "kumo-small.safetensors":"db67c0a2bc57c3caeb1f65faa5c766008649a59ab9a3a14bf9cd5cce0102b168"}
        assert all(sha(args.weights/name)==val for name,val in pins.items())
        if args.engine=="cuda":
            assert torch.cuda.is_available()
            receipt["gpu"]=torch.cuda.get_device_name(0)
        receipt.update(weights_sha256=pins,forward_calls=0,torch=torch.__version__,cuda=torch.version.cuda,
                       code_revision="10322713540cfd327ec73c97e2994d26bb582d6c",weights_revision="5d862a60c254652df5278ca0a645c8b3a198e72e")
        torch.set_num_threads(2)
        def verify(_module, inputs, out):
            assert out.device.type == inputs[0].device.type == args.engine
            receipt["forward_calls"] += 1
        model=EpICLRegressor(size="small",n_estimators=1,random_state=0,n_jobs=2,device=args.engine,weights=str(args.weights))
        handle=None
    records=[]
    for i, row in enumerate(input_rows):
        if args.engine=="baselines":
            values=cheap(row)
        else:
            model.fit(np.array(row["context_x"]),np.log1p(row["context_y"]))
            if handle is None:
                net=model._net()
                assert all(not p.requires_grad and p.device.type==args.engine for p in net.parameters())
                handle=net.tail.head.register_forward_hook(verify)
            q=[float(np.expm1(model.predict_quantiles(np.array([x]),[0.75])[0,0])) for x in row["queries"]]
            values={"epicl":q}
        assert all(np.isfinite(v).all() for v in values.values())
        records.append({method:np.maximum(0,np.ceil(v)).astype(int).tolist() for method,v in values.items()})
        if (i+1)%144==0:print("Completed",i+1,"of",len(input_rows),flush=True)
    if args.engine != "baselines":
        handle.remove()
        assert receipt["forward_calls"] == 4*len(records)
    receipt["elapsed_seconds"]=time.perf_counter()-started
    args.output.write_text(json.dumps({"runtime":receipt,"predictions":records},allow_nan=False)+"\n")
    print(receipt,flush=True)


if __name__=="__main__":
    cli=argparse.ArgumentParser(description=__doc__)
    cli.add_argument("inputs",type=Path)
    cli.add_argument("output",type=Path)
    cli.add_argument("--weights",type=Path)
    cli.add_argument("--engine",choices=("cpu","cuda","baselines"),required=True)
    run(cli.parse_args())
