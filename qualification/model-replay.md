# Change-ticket replay results

## Find the change ticket behind a service installation

The original Scenar test gave some unrelated tickets a booking date exactly seven days before or after the installation. The replacement corpus uses the installation day for all 256 candidates. Earlier and proposed work still have distinct times in the private registry. The 64 native alerts, four offices, ticket order, 40 accessible origins, 24 missing origins and reference answers remained the same. We generated new responses with the original Foundation-Sec checkpoint and prompt on an NVIDIA L4.

| Measured outcome | Original dates | All tickets on the installation day |
| --- | ---: | ---: |
| Foundation-Sec recovered the origin with a supporting quote, out of 40 | 20 | 13 |
| BM25 recovered the origin with a verbatim quote, out of 40 | 13 | 9 |
| Foundation-Sec recovered an origin described in different words, out of 24 | 10 | 5 |
| BM25 recovered an origin described in different words, out of 24 | 0 | 0 |
| Foundation-Sec suggested a ticket when the origin was missing, out of 24 | 21 | 22 |

For example, the operator’s handoff for a mail service described preventing a restored message from appearing twice in the index. The originating ticket described deduplicating the catalogue when mail is rehydrated. Foundation-Sec returned that ticket and the relevant passage. BM25 selected another ticket. The handoff was available in this synthetic trial. A bare Windows service event contains less context.

The CPU pilot grades the historical handoff and the deployed host, service and executable inputs separately. The production BM25 rule suggested 5 verified origins out of 40 and 18 tickets when the origin was absent. [CPU qualification and measurements](cpu/README.md)

## Reproducibility

The SHA-256 of the corrected blinded Scenar input was `b6c2fbb6f387bea94eec05463add45229cbca93e764cc273b996597e1b67feea`. The same-day ticket replay used an internal Kumo Cyber experiment checkout. The paired generator and its regression test were recorded at revision `6fd034d39bf6ef85bb97432265029e33c12c6860` on `experiment/ticket-link-same-day`. [Foundation-Sec prompt](../capabilities/change-ticket/prompt.txt)
