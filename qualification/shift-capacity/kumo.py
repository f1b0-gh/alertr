"""Read the released Kumo-Tabular-S marginal quantiles with its standard inference recipe."""
import argparse
import json
from pathlib import Path
import numpy as np
import torch
from epicl import EpICLRegressor
from run import sha


def main(args):
    torch.set_num_threads(2)
    assert sha(args.weights/'kumo-small.safetensors')=='db67c0a2bc57c3caeb1f65faa5c766008649a59ab9a3a14bf9cd5cce0102b168'
    model=EpICLRegressor(size='small',n_estimators=1,random_state=0,device=args.device,weights=str(args.weights),n_jobs=2)
    out=[]
    rows=json.loads(args.inputs.read_bytes())
    for i,r in enumerate(rows):
        model.fit(np.array(r['context_x']),np.log1p(r['context_y']))
        caps=[]
        for x in r['queries']:
            q=model._net().marginals(model.X_,model.y_,model._check(np.array([x])),1,0)
            assert q.shape==(1,999) and np.isfinite(q).all() and np.all(np.diff(q)>=0)
            val=q[0,749]*model.y_scale_+model.y_mean_
            caps.append(max(0,int(np.ceil(np.expm1(val)))))
        out.append({'kumo':caps})
        if (i+1)%144==0:print(i+1,flush=True)
    args.output.write_text(json.dumps({'runtime':{'engine':args.device,'calls':4*len(rows),
                        'input_sha256':sha(args.inputs),'runner_sha256':sha(Path(__file__))},'predictions':out})+'\n')


if __name__=='__main__':
    cli=argparse.ArgumentParser(description=__doc__)
    for name in ('inputs','weights','output'):cli.add_argument(name,type=Path)
    cli.add_argument('--device',choices=('cpu','cuda'),required=True)
    main(cli.parse_args())
