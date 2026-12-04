# How many new incidents can the duty team take this shift?

At 01:30 on a 00:00–06:00 shift, the duty lead can still move a reviewer from routine queue cleanup to new incident intake. The proposed forecast gives them a number to compare with the review slots the team has available **until 06:00**. One slot means capacity to accept one newly opened incident for review. The lead supplies the actual capacity and decides whether to reassign work or request backup.

In the first held-out GUIDE shift, seven incidents had opened by 01:30. The site's usual rule suggested reserving 23 more slots. Kumo estimated 30 and EpICL estimated 24. Averaging the rule and each model, rounding up, gave recommendations of **27** and **24**. If the team had already planned for 23, the Kumo recommendation would prompt the lead to find **four additional slots**. Thirty more incidents actually opened before 06:00. If those four slots were available, three arrivals would exceed capacity, compared with seven under the usual plan. GUIDE records arrivals. The team's starting plan and ability to release four slots are illustrative.

## What the replay measured

The third cohort contained 64 organizations outside the first two studies. Each method made 1,792 held-out decisions on June 10–16, 2024. The cost assigns three units per incident above capacity and one per unused slot. We scaled each site's cost by its initial traffic before averaging. The counts in the table are raw totals.

| Forecast | Incidents above capacity | Unused slots | Reduction in normalized cost vs. rule |
| --- | ---: | ---: | ---: |
| Local rule | 2,428 | 14,506 | Reference |
| Rule + Kumo | 2,186 | 12,674 | 12.0% (95% interval 8.1% to 15.4%) |
| Rule + EpICL | 2,167 | 12,783 | 11.7% (95% interval 8.2% to 14.8%) |

Compared with the local rule, Kumo's blend left **242 fewer incidents above planned capacity and 1,832 fewer slots unused**. EpICL's blend left **261 fewer incidents above capacity and 1,723 fewer slots unused**. For a duty lead, the first figure measures how many arriving cases the plan leaves uncovered. The second counts slots the team could keep available for other work. These are totals across different shifts. In a live trial, actual queue waits, staff time and overtime would have to be measured separately.

Each blend improved cost in 55 of 64 sites. The paired interval for Kumo's advantage over EpICL went from 1.0% worse to 1.8% better. All three cohorts shared the same calendar week. GUIDE supplies incident counts, while the staffing schedule, handling times and actual wait for review are unknown. A team trial could record its available slots, each forecast and actual arrivals before using the recommendation to change assignments. This repository publishes an offline replay. [Scores and intervals](scores.json) · [Frozen protocol](protocol.md)

## Why compare two models?

Kumo-Tabular-S returns 999 quantiles for one requested count. Both models can forecast the total volume for the rest of the shift directly. EpICL-S shares the first ten of Kumo's twelve in-context layers and uses two retrained final layers with a probabilistic output. It can draw multiple future counts together, representing the possibility that busy periods in the same shift rise together. An L4 trace verifies which head produced each prediction in the worked example. [Head traces](heads.json) · [NVIDIA Kumo](https://nvidia.github.io/structured-data-models/api/generated/sdm.models.KumoTabular.html) · [EpICL implementation](https://github.com/ElSacho/EpICL/blob/10322713540cfd327ec73c97e2994d26bb582d6c/src/epicl/model.py)

To exercise that difference, we split the remaining 4½ hours into three 90-minute periods. With both block forecasts blended 50:50 with the same local rule, keeping EpICL's draws together avoided 57 incidents above capacity and added 300 unused slots compared with independently shuffling its draws for each period. At the assumed 3-to-1 cost, keeping the dependence increased normalized cost by 0.72% (95% interval 0.25% to 1.21%). Forecasting the total directly with the rule and Kumo is a simple candidate for a team trial.

## Reproduce the third cohort

Get the Microsoft GUIDE version 2 ZIP with both original CSV files. The archive SHA-256 is `23ea64ee8f950c77142935064b3e515f3be1e17120bc229233d932ed4a079ed3`. Preparation reads only organization, incident ID and timestamp, keeps the first observation per incident and selects volume ranks 129–192 using June 3–4. [Microsoft GUIDE dataset](https://www.kaggle.com/datasets/Microsoft/microsoft-security-incident-prediction) · [Download the version 2 ZIP](https://www.kaggle.com/api/v1/datasets/download/microsoft/microsoft-security-incident-prediction?datasetVersionNumber=2)

Copy this directory into an empty working directory and run the commands below there. Set `GUIDE_ARCHIVE` to the ZIP and `EPICL_WEIGHTS` to a directory containing `kumo-small.safetensors`, `epicl-small/config.json` and `epicl-small/model.safetensors`. Use the EpICL source at `10322713540cfd327ec73c97e2994d26bb582d6c` and weights at `5d862a60c254652df5278ca0a645c8b3a198e72e`. The published run used Python 3.12 and PyTorch 2.10.0+cu128 on an NVIDIA L4. The runners also use NumPy, pandas, PyArrow, scikit-learn, SciPy and the EpICL package. [EpICL source](https://github.com/ElSacho/EpICL/tree/10322713540cfd327ec73c97e2994d26bb582d6c) · [Pinned weights](https://huggingface.co/PotoSacho/epicl/tree/5d862a60c254652df5278ca0a645c8b3a198e72e)

```sh
python prepare.py "$GUIDE_ARCHIVE"
python run.py inputs.json cheap.json --engine baselines
python run.py inputs.json epicl-gpu.json --engine cuda --weights "$EPICL_WEIGHTS"
python kumo.py inputs.json "$EPICL_WEIGHTS" kumo-gpu.json --device cuda
python blocks.py inputs.json block-history.json "$EPICL_WEIGHTS" blocks-gpu.json
python verify_heads.py inputs.json "$EPICL_WEIGHTS" heads.json
python grade.py
```

The GPU runners receive only prior counts and features available at the cutoff. The grader joins the future counts locally. Compare the methods and paired comparisons in the regenerated scores with the published scores. Runtime-dependent fields in the forecast files can change their byte hashes. The original source receipt also records the hash of the cached training index used for the initial run. The public preparer reads the corresponding rows directly from the archive.
