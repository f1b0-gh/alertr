# Where models helped in Alertr replays

Alertr’s optional Foundation-Sec ticket lookup recovered some originating work orders that keyword search missed. The most useful results came when a ticket and an operator described the same task in different words. The separate EpICL experiment tested whether a small tabular model could choose which tickets or earlier incidents to show first. A logistic regression matched or exceeded its verified yield on those decisions.

The clearest use for a tabular model was a shift-planning decision. Combining a site's usual volume rule with Kumo's forecast reduced simulated capacity cost by 13.3% on 64 held-out organizations. EpICL reduced it by 11.4% in the same role. [Shift capacity experiment](#reserve-incident-review-capacity-for-the-rest-of-a-shift)

## Find the change ticket behind a service installation

The original Scenar test gave some unrelated tickets a booking date exactly seven days before or after the installation. The replacement corpus uses the installation day for all 256 candidates. Earlier and proposed work still have distinct times in the private registry. The 64 native alerts, four offices, ticket order, 40 accessible origins, 24 missing origins and reference answers remained the same. We generated new responses with the original Foundation-Sec checkpoint and prompt on an NVIDIA L4.

| What the analyst would get | Original dates | All tickets on the installation day |
| --- | ---: | ---: |
| Foundation-Sec recovered the origin with a supporting quote, out of 40 | 20 | 13 |
| BM25 recovered the origin with a verbatim quote, out of 40 | 13 | 9 |
| Foundation-Sec recovered an origin described in different words, out of 24 | 10 | 5 |
| BM25 recovered an origin described in different words, out of 24 | 0 | 0 |
| Foundation-Sec suggested a ticket when the origin was missing, out of 24 | 21 | 22 |

For example, the operator’s handoff for a mail service described preventing a restored message from appearing twice in the index. The originating ticket described deduplicating the catalogue when mail is rehydrated. Foundation-Sec returned that ticket and the relevant passage. BM25 selected another ticket. The handoff was available in this synthetic trial. A bare Windows service event contains less context.

We also gave EpICL and a logistic regression four tickets per alert, holding out each entire office. At the same workload of 31 suggestions using only the host, service and executable from the event, EpICL found four origins and logistic regression found six. In 15 of the 40 slates containing the origin, at least one other candidate had identical values for every feature the rankers could see. With the synthetic handoff included and eight review slots per office, EpICL found six origins in 32 suggestions and logistic regression found eight.

For the original batch-forecasting question, the models estimated how many Foundation-Sec nominations would be wrong in each held-out office. After the date correction, 44 of 57 nominations were wrong. The mean continuous ranked probability score was 0.835 for EpICL, 0.805 for independent per-ticket probabilities and 0.539 for the error rate observed in the other offices. Smaller scores are better. Four offices give a narrow basis for estimating future performance.

## Choose earlier investigations on Microsoft GUIDE

We tested a queue with two review slots every six hours. Given the first 15 minutes of an incident, the retrieval rule suggested a prior investigation from the same organization. We ranked those suggestions using 133 historical examples. A verified hit means that both incidents share at least one recorded MITRE ATT&CK technique. Missing annotations leave some outcomes unknown. Each six-hour review budget pooled suggestions from multiple organizations. A site-specific analyst would see a different queue. The two panels used the same dates, June 15–16, and disjoint incidents.

| Ranker with individual field differences | First panel, 16 slots | Organizations absent from training and the first panel, 16 slots |
| --- | --- | --- |
| Logistic regression | 15 hits, 1 mismatch | 11 hits, 2 mismatches, 3 unknown |
| EpICL | 14 hits, 2 mismatches | 11 hits, 1 mismatch, 4 unknown |
| Raw field agreement, for comparison | 13 hits, 3 unknown | 9 hits, 1 mismatch, 6 unknown |

The first panel yielded 89 eligible suggestions from 256 incidents. The second yielded 98 from 560 incidents across 310 organizations. On the second panel both learned methods found seven confirmed hits using seven summary features. Adding differences in 21 observable fields brought each to eleven. The true yield of raw agreement could be anywhere from nine to fifteen. The outcome records technique overlap. Analysts’ acceptance and time saved were unavailable.

As an exploratory test on those same panels, we used EpICL’s estimate of dependence to choose two suggestions that would maximize the chance of at least one hit. It changed the pair in six of the sixteen windows across the two panels. Both policies produced at least one verified hit in eight of eight windows on the first panel and seven of eight on the second. The evidence favors keeping the simpler ranking for a future analyst trial.

## Reserve incident review capacity for the rest of a shift

After the first 90 minutes of a six-hour shift, a duty lead could use Alertr to estimate how many new incidents their team should have room to review in the remaining four and a half hours. We replayed this decision from the first observed event of each GUIDE incident. The local rule forecast the remaining volume from the early count and the historical ratio for the same site and shift. The pricing assumption charged three units for each incident above capacity and one for each unused slot.

On the initial 64 sites, EpICL alone cost 3.1% more than the local rule. We then fixed an additional policy before scoring 64 other sites on the same seven dates. We averaged the local rule and the model's 75th-percentile capacity forecast, rounding up. Over 1,792 shifts, this cut normalized cost by **11.4% with EpICL** (95% site-bootstrap interval 6.6% to 15.2%) and **13.3% with Kumo-Tabular-S** (7.5% to 17.9%). The rule alone left 3,704 incidents above capacity. The averages with EpICL and Kumo left 3,050 and 3,076 respectively, and both also reduced unused capacity. A separate policy that switched sites entirely to EpICL based on eight prior shifts increased cost by 3.0%.

On a third, lower-volume group of 64 organizations, the direct blends cut cost again, by 12.0% with Kumo and 11.7% with EpICL. The paired 95% interval for Kumo's advantage ranged from 1.0% worse to 1.8% better. Each blend improved cost in 55 of 64 sites. To test EpICL's distinctive capability, we also predicted three successive 90-minute volumes and sampled their sum. With both block forecasts blended 50:50 with the same local rule, keeping EpICL's joint dependence prevented 57 additional shortfalls and added 300 unused slots relative to shuffling its own samples across periods. Under the same 3:1 cost, this increased normalized loss by 0.72% (0.25% to 1.21%).

Kumo-Tabular-S generates 999 quantiles per query. EpICL-S shares its first ten in-context layers, uses two retrained final layers and a probabilistic head that can sample multiple queries jointly. Both can estimate the 75th percentile of the total directly. The direct rule-plus-Kumo approach warrants a shadow trial for queue planning. GUIDE records neither staff availability nor handling time, and all three cohorts cover the same calendar week. The worked example shows how an on-call lead could use the estimate to decide whether to free four additional intake slots. [Worked example, protocol and reproducible scores](shift-capacity/README.md) [Kumo documentation](https://nvidia.github.io/structured-data-models/api/generated/sdm.models.KumoTabular.html) · [EpICL architecture](https://github.com/ElSacho/EpICL/blob/10322713540cfd327ec73c97e2994d26bb582d6c/src/epicl/model.py)

## Reproducibility

The frozen EpICL-small checkpoint ran on an NVIDIA L4 with PyTorch 2.10.0 and CUDA 12.8. The code revision was `10322713540cfd327ec73c97e2994d26bb582d6c` and the weight revision was `5d862a60c254652df5278ca0a645c8b3a198e72e`. The SHA-256 of the corrected blinded Scenar input was `b6c2fbb6f387bea94eec05463add45229cbca93e764cc273b996597e1b67feea`. The same-day ticket replay used an internal Kumo Cyber experiment checkout. The paired generator and its regression test were recorded at revision `6fd034d39bf6ef85bb97432265029e33c12c6860` on `experiment/ticket-link-same-day`. [EpICL source](https://github.com/ElSacho/EpICL) · [Foundation-Sec prompt](../capabilities/change-ticket/prompt.txt)
