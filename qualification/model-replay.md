# Where models helped in Alertr replays

Alertr’s optional Foundation-Sec ticket lookup recovered originating work orders that keyword search missed when a ticket and an operator described the same task in different words. In a separate shift-planning replay, combining a site's usual volume rule with Kumo's forecast reduced simulated capacity cost by 13.3% on 64 held-out organizations. [Shift capacity experiment](#reserve-incident-review-capacity-for-the-rest-of-a-shift)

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

The CPU pilot grades the historical handoff and the deployed host, service and executable inputs separately. The production BM25 rule suggested 5 verified origins out of 40 and 18 tickets when the origin was absent. [CPU qualification and measurements](cpu/README.md)

A logistic regression ranked four candidate tickets per alert, holding out each entire office. Using the host, service and executable from the event, it found six origins in 31 suggestions. In 15 of the 40 slates containing the origin, at least one other candidate had identical values for every feature the ranker could see. With the synthetic handoff included and eight review slots per office, it found eight origins in 32 suggestions.

## Choose earlier investigations on Microsoft GUIDE

We tested a queue with two review slots every six hours. Given the first 15 minutes of an incident, the retrieval rule suggested a prior investigation from the same organization. We ranked those suggestions using 133 historical examples. A verified hit means that both incidents share at least one recorded MITRE ATT&CK technique. Missing annotations leave some outcomes unknown. Each six-hour review budget pooled suggestions from multiple organizations. A site-specific analyst would see a different queue. The two panels used the same dates, June 15–16, and disjoint incidents.

| Ranker with individual field differences | First panel, 16 slots | Organizations absent from training and the first panel, 16 slots |
| --- | --- | --- |
| Logistic regression | 15 hits, 1 mismatch | 11 hits, 2 mismatches, 3 unknown |
| Raw field agreement, for comparison | 13 hits, 3 unknown | 9 hits, 1 mismatch, 6 unknown |

The first panel yielded 89 eligible suggestions from 256 incidents. The second yielded 98 from 560 incidents across 310 organizations. On the second panel logistic regression found seven confirmed hits using seven summary features. Adding differences in 21 observable fields brought its yield to eleven. The true yield of raw agreement could be anywhere from nine to fifteen. The outcome records technique overlap. Analysts’ acceptance and time saved were unavailable.

## Reserve incident review capacity for the rest of a shift

After the first 90 minutes of a six-hour shift, a duty lead could use Alertr to estimate how many new incidents their team should have room to review in the remaining four and a half hours. We replayed this decision from the first observed event of each GUIDE incident. The local rule forecast the remaining volume from the early count and the historical ratio for the same site and shift. The pricing assumption charged three units for each incident above capacity and one for each unused slot.

On the second panel of 64 sites, we averaged the local rule and Kumo-Tabular-S's 75th-percentile forecast, rounding up. This policy was specified before scoring 1,792 shifts. It cut normalized cost by **13.3%** (95% site-bootstrap interval 7.5% to 17.9%). The rule alone left 3,704 incidents above capacity. The blend left 3,076 and also reduced unused capacity.

On the third, lower-volume group of 64 organizations, the blend cut cost by **12.0%** (95% interval 8.1% to 15.4%) and improved cost at 55 sites. The worked example shows how an on-call lead could use the estimate to decide whether to free four additional intake slots. GUIDE records neither staff availability nor handling time, and all cohorts cover the same calendar week. [Worked example, protocol and reproducible scores](shift-capacity/README.md)

## Reproducibility

The SHA-256 of the corrected blinded Scenar input was `b6c2fbb6f387bea94eec05463add45229cbca93e764cc273b996597e1b67feea`. The same-day ticket replay used an internal Kumo Cyber experiment checkout. The paired generator and its regression test were recorded at revision `6fd034d39bf6ef85bb97432265029e33c12c6860` on `experiment/ticket-link-same-day`. [Foundation-Sec prompt](../capabilities/change-ticket/prompt.txt)
