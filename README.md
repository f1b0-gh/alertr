# Alertr

Alertr manages Detectr findings and prepares investigations for analysts in Lookout. Its proposed capabilities include grouping related alerts into cases, selecting the top k alerts for review, and closing verified false positives. Each capability needs its own evidence and qualification. Alertr consolidates the results, then publishes the finding assessments, case membership, review priorities and closure decisions to PostgreSQL. Lookout reads those records to show what is verified, what is suggested, and what still needs investigation. [How consolidation and publication work](docs/design.md#consolidation-and-publication)

**Project stage:** repository and design. [Read the Alertr design](docs/design.md)

At ingest, Pipelinr must set `site.id` from a static mapping of the incoming S3 bucket within the tenant. Alertr uses that binding throughout triage and groups findings only when evidence links them to the same operation at that site. [Ingest contract](docs/design.md#site-identity-at-ingest) · [Case membership](docs/design.md#case-membership-within-a-site)

## First capability — finding a related change ticket

For a Windows service installation, the question is *which change ticket could explain this particular job?* The first model selected for evaluation is `fdtn-ai/Foundation-Sec-1.1-8B-Instruct`. It receives the observed host, service and executable, any available deployment context, and a bounded set of candidate ticket texts. It can nominate one ticket and quote its source passage, or abstain. The original trial used four candidates. [GPU-tested prompt](capabilities/change-ticket/prompt.txt)

The intended Lookout label is **Possible related change**. A usable suggestion must refer to a supplied ticket, and its quote must occur verbatim in that ticket. Retain the model revision and source reference alongside the suggestion. Authorization stays unresolved until independent evidence binds a trusted approval to the observed operation, for example through a deployment receipt carrying its work-order ID. Different maintenance jobs can share the same host, service, executable and time window.

## What the first trial established

On 64 fresh synthetic Scenar alerts, 40 had their originating ticket among the candidates. Instruct found 20 of those 40 with a supporting quote, including 10 of the 24 paraphrased tickets. BM25 keyword ranking found 13 of 40 and zero paraphrased tickets. When the originating ticket was missing, Instruct nominated another ticket on 21 of 24 alerts. Its three other responses on those alerts had an invalid format.

These results support evaluating a cited suggestion for analyst review. They also identify an important qualification test for future providers: include cases where the correct ticket is absent and measure wrong links as well as correct ones. Evaluate each provider on the same candidates, lookup budget and evidence cutoff as its deterministic baseline.

The frozen GPU trial used checkpoint revision `243b27655e01c87cc04fdb88632be7cd9e55ac1f` on a Scaleway NVIDIA L4. The full report, method and aggregate receipts are in the sibling `kumo-cyber` repository at Jujutsu revision `b7a22a15252df83cbe320b8dab7d67315e615ac6`. From the Alertr directory, a sibling checkout containing that revision can display the report with the following command.

```sh
(cd ../kumo-cyber && jj file show -r b7a22a15252d evidence/2026-11-30-ticket-link/README.md)
```
