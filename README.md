# Alertr

[Immutable stream delivery](docs/stream-delivery.md) describes the Alertr destination binding, provisioning and replay protocol for durable stream outboxes.

Rust callers can use the [Alertr handoff crate](crates/alertr-handoff) to publish an occurrence and reconcile its original delivery receipt.

A consuming application submits a native Detectr finding to Alertr. Alertr verifies the evidence, consolidates the alert and writes it to **PostgreSQL 19** for Lookout or **Elasticsearch** for Elastic Security. Configure the destination once, in Alertr’s `/etc/alertr/alerts.json`. The submitting application records Alertr’s acknowledgment after publication and uses it to resume interrupted work. [Configure delivery](docs/first-processing.md#choose-the-deployment-siem)

The canonical ECSpect alert preserves Detectr’s finding ID, the site assigned at ingest, and the source evidence. Each component owns the data it produces. Grouping cases, ranking work and closing false positives remain separate capabilities to qualify. [Consolidation and publication](docs/design.md#consolidation-and-publication)

At ingest, the component that admits the source sets `site.id` from a static mapping of the incoming S3 bucket within the tenant. Alertr uses that binding throughout triage and requires any future case grouping to link observations of the same operation at that site. [Ingest contract](docs/design.md#site-identity-at-ingest) · [Case membership](docs/design.md#case-membership-within-a-site)

## Run Alertr

On Linux, install the Rust toolchain, `pkg-config` and the OpenSSL development headers. Build the processor and qualification tool with `cargo build --locked --bins`. Run `target/debug/alertr --help` for the supported commands. PostgreSQL and Elasticsearch delivery use the native Rust processor. The optional change-ticket GPU service runs Python on its CUDA host. The [triage host and reference policy](docs/triage.md) also run in Alertr. [Deployment and handoff](docs/first-processing.md) · [GPU worker](docs/foundation-executor.md)

## First capability — finding a related change ticket

For a Windows service installation, the question is *which change ticket could explain this particular job?* The optional WASI executor calls the GPU service for `fdtn-ai/Foundation-Sec-1.1-8B-Instruct`. It receives the observed host, service and executable, and a bounded set of candidate ticket texts. It can nominate one ticket and quote its source passage, or abstain. The original trial used four candidates. [GPU-tested prompt](capabilities/change-ticket/prompt.txt) · [Enable the optional WASI executor](docs/foundation-executor.md)

The intended Lookout label is **Possible related change**. A usable suggestion must refer to a supplied ticket, and its quote must occur verbatim in that ticket. Retain the model revision and source reference alongside the suggestion. Authorization stays unresolved until independent evidence binds a trusted approval to the observed operation, for example through a deployment receipt carrying its work-order ID. Different maintenance jobs can share the same host, service, executable and time window.

## What the first trial established

On 64 fresh synthetic Scenar alerts, 40 had their originating ticket among the candidates. Instruct found 20 of those 40 with a supporting quote, including 10 of the 24 paraphrased tickets. BM25 keyword ranking found 13 of 40 and zero paraphrased tickets. When the originating ticket was missing, Instruct nominated another ticket on 21 of 24 alerts. Its three other responses on those alerts had an invalid format.

These results support evaluating a cited suggestion for analyst review. They also identify an important qualification test for future providers: include cases where the correct ticket is absent and measure wrong links as well as correct ones. Evaluate each provider on the same candidates, lookup budget and evidence cutoff as its deterministic baseline.

The frozen GPU trial used checkpoint revision `243b27655e01c87cc04fdb88632be7cd9e55ac1f` on a Scaleway NVIDIA L4.
