# Alertr

Alertr turns a Detectr finding into a versioned alert in PostgreSQL or Elasticsearch. It verifies the rule match against the original Windows event and records the source line, its checksum and the ingest-bound site. For example, the sample alert shows that Windows recorded installation of the `AshLogRotate` service on `FILE-01.office.example`, with `C:\Windows\System32\ashlogrotate.exe` as its executable. [Example alert](qualification/alert-example.json) · [Alert fields](docs/first-processing.md#object-and-identity)

Build the CLI from the main revision below. For a first run, choose the destination before registering a source binding. Keep the finding and its original match and raw receipts together for replay. [alertr source, `45c4ccda`](https://github.com/f1b0-gh/alertr/tree/45c4ccda5b118cc5fea388f79d886a51d32332cc)

## Publish an alert

On Linux, install Rust, `pkg-config` and the OpenSSL development headers. The Cargo manifest uses the finding contract at `../detectr/finding-contract`. The Rust tests also use Detectr and its sibling path dependencies. From the Alertr checkout, build the binaries and list the commands.

```sh
cargo build --locked --bins
target/debug/alertr --help
```

1. Configure the destination in `/etc/alertr/alerts.json` and run `alertr init`. A PostgreSQL deployment writes the alert and its Lookout projection. An Elasticsearch deployment writes the current alert to `<index>-alertr`. [Destination configuration](docs/first-processing.md#choose-the-deployment-siem)
2. At acquisition, the trusted caller supplies the tenant, site and versioned S3 object in a binding. Register it with `alertr register-binding --binding binding.json`. [Site binding and replay](docs/raw-bucket-site.md)
3. Submit the Detectr findings, match receipt, raw records, raw receipt, binding and evidence cutoff to `alertr process`. With `--workflow-handoff`, a successful run returns the handoff ID, finding-file digest and committed count. Retrying the same completed handoff recovers its acknowledgment. [Publication command](docs/first-processing.md#publish-findings-from-detectr) · [Delivery tests](qualification/README.md)

## Look up a change ticket

Ticket lookup is off by default. For a Windows service installation, the caller can supply ticket revisions and enable one of three profiles. Alertr takes the observed host, service and executable from the event. It accepts a suggestion only when its ID identifies an eligible ticket and the quoted passage appears in that ticket. The alert records the suggestion as a possible related change and keeps `alertr.authorization` at `unresolved`. [Executor configuration and outcomes](docs/foundation-executor.md)

| Profile | Where it runs | Latest eligible ticket |
| --- | --- | --- |
| `bm25` | Lexical ranking inside Alertr | Available by the event time |
| `cpu` | Foundation-Sec Q4_K_M on a CPU worker via Costr | Available by the event time |
| `cuda` | Foundation-Sec NF4 with BF16 compute on a CUDA worker, directly or via Costr | Available by the evidence cutoff |

On 64 synthetic alerts using those three event fields, BM25 returned the originating ticket with a verified quote in **5 of 40** cases where it was present. The CPU worker returned it in **9 of 40**. Both suggested a different ticket in **18 of 24** cases where the origin was absent. The archived L4 trial used a synthetic handoff and NF4 weights. [Inputs, results and measurements](qualification/cpu/README.md)

For a metered model call, Alertr reserves the consultation in its destination before dispatch. If the answer is lost after a possible send, Alertr publishes a partial alert and reuses the recorded outcome on replay. [Metering and recovery](docs/foundation-executor.md#metered-consultations-through-costr)

## Inspect a revision

The `alertr investigation` commands export cited facts, inspect a supplied Ladyness review and list metered consultation IDs for a specific finding revision. Each command reads the configured destination using an operator-provided tenant, site and audience scope. [Investigation commands](docs/investigation.md)

Alertr can also attach an admitted Detectr decision to an alert, run a sandboxed triage policy for one step, and deliver an immutable stream message. [Guarded decision example](docs/design.md#publishing-an-lsass-access-assessment) · [Triage command](docs/triage.md) · [Stream delivery](docs/stream-delivery.md) · [Rust handoff client](crates/alertr-handoff)

[Rust crate reference](docs/rust-crates.md)
