# Verify the Pipelinr-managed workflow

The `detectr-alertr` qualification processed all four records in the Scenar office batch described below. Two Windows service installations matched. The full canonical alerts retrieved from PostgreSQL 19.0 and Elasticsearch 9.5.6 matched at both revisions. A syscall trace identified Alertr as the only process that opened the destination profile and connected to the selected SIEM. PostgreSQL was stopped during the Elasticsearch run. [Recorded results](workflow-delivery-result.json) · [Qualification harness](../src/bin/alertr-qualify/workflow.rs)

Each destination retained two completed handoffs. Pipelinr kept a job pending after a lost acknowledgment and after a receipt from a different job. A retry recovered the original revisions. Queries for an unrelated tenant and an unregistered site returned zero alerts. The Elasticsearch fixture used an isolated loopback endpoint with authentication disabled. The trace measures process access during delivery.

Build the two Rust executables with `cargo build --locked --bins`. Run from the Alertr checkout, or set `ALERTR_QUALIFICATION_ROOT` to that checkout for the GPU test fixture, schema and source provenance. The binary includes its historical result baselines. The qualifier uses the `alertr` executable beside it, or the absolute path in `ALERTR_BIN`. This historical qualifier reproduces the combined `detectr-alertr` workflow. Set `pipelinr_workspace` to the [predecessor checkout](https://github.com/f1b0-gh/pipelinr/tree/7a1eb1091f6ad1ebde98de2ceb0ca136c62055da) and `pipelinr_binary` to its `pipelinr-siem` executable. Supply the pinned native Detectr binary, its fixtures, and Lookout’s migrations. Current applications use [Alertr’s component interface](../docs/first-processing.md#publish-findings-from-detectr). Run on a host with Docker and `strace`. The harness creates disposable PostgreSQL 19 and Elasticsearch 9.5.6 services on loopback ports. Set `new_private_directory` to a new private run directory outside version control.

```sh
target/debug/alertr-qualify workflow-delivery \
  --workflow "$pipelinr_workspace" --alertr "$alertr_workspace" \
  --detectr "$native/probe" --native "$native" \
  --migrations "$lookout/crates/lookout-store/migrations" \
  --pipelinr "$pipelinr_binary" --out "$new_private_directory"
```

The ticket qualification measures suggestions and abstentions on the Scenar panel. A separate offline script scores incident-volume forecasts on historical GUIDE shifts. [Ticket replay](model-replay.md) · [Offline forecast replay](shift-capacity/README.md)

## First dispatch inputs

The named Jujutsu workspace `first-detectr-dispatch` started at `72c1ae84dea4aed7d9e32bc6cd0e05d2c3dd2b32`. Scenar office 9325011 produced four raw Windows records. The S3 experiment acquired the original version from bucket `incoming-acme-a` on endpoint `qualified-s3` for tenant `acme`. Its first operator map assigned the bucket to `north`. The native Pipelinr verifier authenticated the original raw collection before the projection read its records. [Native qualification result](native-result.json) · [Alertr site binding](../docs/raw-bucket-site.md)

The batch includes all four envelopes. The streaming Sigma selection checks Security Event ID 4697. The two matches preserve their source instants from `SystemTime` through `detectr.timestamp_ns`. Each source event ID is the SHA-256 of compact UTF-8 JSON with the ordered values `["alertr.raw-record/1", tenant, endpoint, receipt_sha256, one_based_line]`. The scorer selected both service installations and neither Sysmon process launch. This finite integration trial used every record and performed zero weight updates. The two scoped ticket texts are authored integration fixtures. They carry no independent work-order evidence.

Use the archived bucket trial root, a Detectr executable supporting `match` and `finding-publications`, and a private output directory. The measured producer invoked those native Rust APIs from the retained Pipelinr build. The output includes the original acquisition binding, the line lookup, both receipts, the native finding array, and two provider requests. Binary, input and output checksums are recorded in the [qualification result](native-result.json).

```sh
target/debug/alertr-qualify native-findings "$archive_run" "$detectr" "$private_output"
```

Run the optional Foundation-Sec service on a GPU host with its pinned local snapshot. Startup checks for native BF16 CUDA support, verifies the prompt and active model files, and checks that every weight and buffer resides on GPU 0. The worker loads the checkpoint once, records the device and model revision, and serves requests serially on IPv4 loopback. Generation uses the pinned chat template, greedy NF4 inference and a maximum of 192 output tokens.

```sh
uv run --no-env-file --script capabilities/change-ticket/worker.py --model-dir "$snapshot" --serve-port 8765
```

The optional WASI executor calls `POST /v1/change-ticket` with `Content-Type: application/json` and an explicit `Content-Length`. The service accepts at most 64 KiB of request data and 8,192 input tokens. HTTP 200 returns a `nomination` with the candidate ID and verified verbatim quote, or two nulls for abstention. Its `execution` records the CUDA device and GPU name, CUDA version, model and revision, prompt digest and weight-update count. Malformed requests receive 400, an unsupported content type receives 415, and oversized inputs receive 413. Invalid generations receive 422. A runtime failure during inference receives 503. A missing CUDA device or invalid checkpoint prevents the service from listening.

For the replay and transport controls, set `ALERTR_WORKER_PYTHON` to a Python interpreter with the GPU worker’s Pydantic dependency installed. These two Rust commands invoke the worker’s test adapter to exercise its production parser and HTTP handler.

The requests built from the synthetic May events produced zero fresh generations. Scaleway reported the existing L4 instance running and its SSH server rejected noninteractive authentication. The separate archive replay ran the worker's reply parser on 64 April L4 generations with their original candidate texts. Sixty-two supplied a candidate ID with a verbatim quote. Two failed the check. This replay measures the citation check only. The historical linkage scores are recorded separately. [Ticket replay results](model-replay.md)

```sh
target/debug/alertr-qualify replay-gpu "$april_native_packets" "$april_raw_generations"
```

## Canonical alert and delivery trial

The `canonical-detectr-alert` Jujutsu workspace started at `3701162536d168554d80d4fce2b4601095106bd8`. The trial reused every envelope and both site-scoped tickets in the batch described above. No split, model fitting or accuracy calculation applies to this integration test. The complete input checksums, compared fields, facility versions, request hashes and output digests accompany the result. [Dual-store result](dual-store-result.json) · [Retrieved example with ingest coordinates excluded](alert-example.json)

The current harness passes Detectr's findings file to Alertr and checks the acknowledgment against the handoff ID, file digest and finding count. It follows the stored receipt to the exact PostgreSQL revisions and compares each alert with the current head and the Elasticsearch mirror. It checks explicit disabled mode, a controlled HTTP 503 for each of the two findings, and recovery of the original acknowledgment after a newer revision. Retrying the provider handoff must leave the request count at two. Out-of-scope tenant and site syncs must deliver zero records.

Use a fresh disposable PostgreSQL database with Lookout migrations and an active tenant/team binding, an empty Elasticsearch mirror index, and the pinned native fixtures. Configure libpq and Alertr's PostgreSQL destination to use the same database. Supply an enabled, pinned executor pointed at an isolated loopback service returning 503 and its private access log. The separate transport test exercises success and failure replies with the production worker handler and fixture execution metadata. [WASI qualification](../docs/foundation-executor.md#verify-the-transport) · [Transport results](wasi-transport-result.json)

```sh
target/debug/alertr-qualify dual-store \
  --native "$native" --destination "$pg_destination" \
  --elastic-config "$elastic_config" --index alertr-alerts-parity \
  --foundation-executor "$unavailable_wasi_config" --provider-access-log "$isolated_503_access_log" \
  --out "$private_output"
```

The native catalogue trial checks the two original Detectr events, both deterministic Alertr alerts, both partial revisions and four single-field negative controls. A separate positive-only dispatch used the selected catalogue declarations and a fresh PostgreSQL database. The native CLI accepted both deterministic alerts, PostgreSQL stored the validation receipt and the emitted alerts matched the original bytes. The published catalogue result identifies the exact scope, dataset configuration and diagnostics of the mixed-control run. [ECSpect structural qualification](catalogue-validation.json)

## Compare the two SIEM destinations

Pass the same findings file to Alertr for each destination. The comparison checks the acknowledgments and the full stored alerts at two revisions. Each run also checks stale predecessors, historical retries and tenant/site isolation. The archived results record the original trial and its inputs. [Historical result](siem-destination-result.json)

Start with two fresh disposable destinations. Provision the Lookout migrations and tenant/team binding in PostgreSQL. Alertr initializes its tables or indices at the start of each run. Set `native` to the directory produced by `alertr-qualify native-findings`. Use a separate output directory for each run. After the PostgreSQL run, stop that disposable container and retain its destination file for the independent reachability check.

```sh
target/debug/alertr-qualify siem-destination run \
  --destination "$pg_destination" --native "$native" --out "$pg_run"
# Stop the qualification PostgreSQL container before the Elasticsearch run.
target/debug/alertr-qualify siem-destination run \
  --destination "$es_destination" --native "$native" --out "$es_run" \
  --unavailable-postgres "$pg_destination" --stopped-pg-container "$pg_container"
target/debug/alertr-qualify siem-destination compare \
  --postgres "$pg_run" --elastic "$es_run" --out "$result"
```

A separate SDK control sent native ECSpect bulk requests to Elasticsearch and compared both retrieved sources with the original canonical alerts. [SDK reproduction](ecspect-elastic/README.md) · [Observed results](ecspect-elastic/result.json)

## Adjacent nanosecond findings

`nanosecond-findings` creates two synthetic Windows service records at Unix nanoseconds `1791540000123456789` and `1791540000123456790`. It calls Detectr's `match` and `finding-publications`, then runs and replays `alertr process` independently against each destination. It compares both complete retrieved alerts with the emitted records and checks each native publication ID, source occurrence, raw line and checksum, receipt and exact observation time. An Elasticsearch `date_nanos` range from the first instant up to the second must return only the first ID.

Use a disposable PostgreSQL database and a disposable loopback Elasticsearch index prefix with ordinary Alertr destination profiles. The command creates the alert schema, registers a synthetic binding, and emits a JSON report. Both destinations must have a fresh `ns-fixture` tenant at the `north` site or contain only a previous run with the identical inputs.

```sh
target/debug/alertr-qualify nanosecond-findings --detectr "$detectr_binary" \
  --postgres "$pg_destination" --elastic "$es_destination"
```

PostgreSQL 19.0 and Elasticsearch 9.5.6 returned both original alert IDs and matching canonical alert digests. The Elasticsearch half-open range selected the first publication. [Readback and digests](nanosecond-findings-result.json)
