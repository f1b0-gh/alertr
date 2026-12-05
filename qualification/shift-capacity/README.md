# How many new incidents can the duty team take this shift?

At 01:30 on a 00:00–06:00 shift, the duty lead can still move a reviewer from routine queue cleanup to new incident intake. The forecast gives them a number to compare with the review slots the team has available **until 06:00**. One slot means capacity to accept one newly opened incident for review. The lead supplies the actual capacity and decides whether to reassign work or request backup.

In the first held-out GUIDE shift, seven incidents had opened by 01:30. The site's usual rule suggested reserving 23 more slots. Kumo estimated 30. Averaging the two estimates and rounding up gave a recommendation of **27**. If the team had already planned for 23, the recommendation would prompt the lead to find **four additional slots**. Thirty more incidents actually opened before 06:00. If those four slots were available, three arrivals would exceed capacity, compared with seven under the usual plan. GUIDE records arrivals. The team's starting plan and ability to release four slots are illustrative.

## What the replay measured

The third cohort contained 64 organizations outside the first two studies. Each method made 1,792 held-out decisions on June 10–16, 2024. The cost assigns three units per incident above capacity and one per unused slot. We scaled each site's cost by its initial traffic before averaging. The counts in the table are raw totals.

| Forecast | Incidents above capacity | Unused slots | Reduction in normalized cost vs. rule |
| --- | ---: | ---: | ---: |
| Local rule | 2,428 | 14,506 | Reference |
| Rule + Kumo | 2,186 | 12,674 | 12.0% (95% interval 8.1% to 15.4%) |

Across the cohort, the blend left **242 fewer incidents above planned capacity and 1,832 fewer slots unused**. It improved cost in 55 of 64 sites. All cohorts shared the same calendar week. A team trial could record available slots, each forecast, actual arrivals and queue waits to measure the implications for staffing. [Scores and intervals](scores.json) · [Replay protocol](protocol.md)

## Reproduce the third cohort

Get the Microsoft GUIDE version 2 ZIP with both original CSV files. The archive SHA-256 is `23ea64ee8f950c77142935064b3e515f3be1e17120bc229233d932ed4a079ed3`. Preparation reads only organization, incident ID and timestamp, keeps the first observation per incident and selects volume ranks 129–192 using June 3–4. [Microsoft GUIDE dataset](https://www.kaggle.com/datasets/Microsoft/microsoft-security-incident-prediction) · [Version 2 ZIP](https://www.kaggle.com/api/v1/datasets/download/microsoft/microsoft-security-incident-prediction?datasetVersionNumber=2)

The published scores use the retained Kumo predictions from an NVIDIA L4 running PyTorch 2.10.0+cu128. The standalone runner calls NVIDIA's `KumoTabular.fit` and `predict` with the small regression checkpoint and one estimator. For each shift it reads the 750th of 999 sorted quantiles, undoes the target scaling and rounds up. The runner checks the checkpoint digest and the device of the output. It records the device, library versions, input and weight hashes, and query count in the forecast file. [NVIDIA inference source](https://github.com/NVIDIA/structured-data-models/tree/5d663369ff8ead4a78c910dbb8483d558e46627b) · [NVIDIA checkpoint](https://huggingface.co/nvidia/Kumo-Tabular/blob/bd7fa122b516c7355583873ffcf38f5e79403ebd/small/regressor.pt)

Copy this directory into an empty working directory. With Python 3.12 and `GUIDE_ARCHIVE` set to the ZIP path, run the following there. The accelerator needs the runner, `run.py`, `inputs.json` and the model weights. Keep the grading key local.

```sh
python -m pip install torch==2.10.0 --index-url https://download.pytorch.org/whl/cu128
python -m pip install 'structured-data-models @ git+https://github.com/NVIDIA/structured-data-models.git@5d663369ff8ead4a78c910dbb8483d558e46627b' pandas
curl -fL -o regressor.pt https://huggingface.co/nvidia/Kumo-Tabular/resolve/bd7fa122b516c7355583873ffcf38f5e79403ebd/small/regressor.pt
python prepare.py "$GUIDE_ARCHIVE"
python run.py inputs.json cheap.json
python kumo.py inputs.json regressor.pt kumo-gpu.json --device cuda
python grade.py
```

For a four-shift check before the full replay, run `python verify_kumo.py inputs.json regressor.pt --device cuda` after preparation. The expected capacities of 30, 16, 11 and 40 come from the original L4 forecast file. The published GPU scores were regraded from that file. A fresh L4 run of the standalone implementation is pending.

Compare the methods, paired interval and worked example in `scores.json` against the published values. Forecast files from a new run carry their own runtime receipts. For a CPU replay, use a CPU build of PyTorch and run `python kumo.py inputs.json regressor.pt kumo-cpu.json --device cpu` followed by `python grade.py --device cpu`. The model's preprocessing draws random signs and column order using a generator on the selected device. The first four CPU reference capacities are 32, 11, 8 and 39. Use `--device cpu` with the four-shift check to verify that route.
