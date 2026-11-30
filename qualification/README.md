# Verify the Pipelinr-managed workflow

The `detectr-alertr` qualification processed all four records in the Scenar office batch described below. Two Windows service installations matched. The full canonical alerts retrieved from PostgreSQL 19.0 and Elasticsearch 9.5.6 matched at both revisions. A syscall trace identified Alertr as the only process that opened the destination profile and connected to the selected SIEM. PostgreSQL was stopped during the Elasticsearch run. [Recorded results](workflow-delivery-result.json) · [Qualification harness](test_workflow_delivery.py)

Each destination retained two completed handoffs. Pipelinr kept a job pending after a lost acknowledgment and after a receipt from a different job. A retry recovered the original revisions. Queries for an unrelated tenant and an unregistered site returned zero alerts. The Elasticsearch fixture used an isolated loopback endpoint with authentication disabled. The trace measures process access during delivery.

Use named Jujutsu workspaces, the pinned native Detectr binary, its fixtures, the Pipelinr binary, and Lookout's migrations. Run on a host with Docker and `strace`. The harness creates disposable PostgreSQL 19 and Elasticsearch 9.5.6 services on loopback ports. Set `new_private_directory` to a new private run directory outside version control.

```sh
uv run --locked --no-env-file python qualification/test_workflow_delivery.py \
  --workflow "$pipelinr_workspace" --alertr "$alertr_workspace" \
  --detectr "$native/probe" --native "$native" \
  --migrations "$lookout/crates/lookout-store/migrations" \
  --pipelinr "$pipelinr_binary" --out "$new_private_directory"
```

## First dispatch inputs

The named Jujutsu workspace `first-detectr-dispatch` started at `72c1ae84dea4aed7d9e32bc6cd0e05d2c3dd2b32`. Scenar office 9325011 produced four raw Windows records. The S3 experiment acquired the original version from bucket `incoming-acme-a` on endpoint `qualified-s3` for tenant `acme`. Its first operator map assigned the bucket to `north`. The native Pipelinr verifier authenticated the original raw collection before the projection read its records. [Acquisition evidence](../docs/raw-bucket-site.md)

The batch includes all four envelopes. The streaming Sigma selection checks Security Event ID 4697. The two matches preserve their source instants from `SystemTime` through `detectr.timestamp_ns`. Each source event ID is the SHA-256 of compact UTF-8 JSON with the ordered values `["alertr.raw-record/1", tenant, endpoint, receipt_sha256, one_based_line]`. The scorer selected both service installations and neither Sysmon process launch. This finite integration trial used every record and performed zero weight updates. The two scoped ticket texts are authored integration fixtures. They carry no independent work-order evidence.

Use the archived bucket trial root, a Detectr executable supporting `match` and `finding-publications`, and a private output directory. The measured producer invoked those native Rust APIs from the retained Pipelinr build. The output includes the original acquisition binding, the line lookup, both receipts, the native finding array, and two provider requests. Binary, input and output checksums are recorded in the [qualification result](native-result.json).

```sh
uv run --locked --no-env-file python qualification/native_findings.py "$archive_run" "$detectr" "$private_output"
```

Run the optional Foundation-Sec service on a GPU host with its pinned local snapshot. Startup checks for native BF16 CUDA support, verifies the prompt and active model files, and checks that every weight and buffer resides on GPU 0. The worker loads the checkpoint once, records the device and model revision, and serves requests serially on IPv4 loopback. Generation uses the pinned chat template, greedy NF4 inference and a maximum of 192 output tokens.

```sh
uv run --no-env-file --script capabilities/change-ticket/worker.py --model-dir "$snapshot" --serve-port 8765
```

The optional WASI executor calls `POST /v1/change-ticket` with `Content-Type: application/json` and an explicit `Content-Length`. The service accepts at most 64 KiB of request data and 8,192 input tokens. HTTP 200 returns a `nomination` with the candidate ID and verified verbatim quote, or two nulls for abstention. Its `execution` records the CUDA device and GPU name, CUDA version, model and revision, prompt digest and weight-update count. Malformed requests receive 400, an unsupported content type receives 415, and oversized inputs receive 413. Invalid generations receive 422. A runtime failure during inference receives 503. A missing CUDA device or invalid checkpoint prevents the service from listening.

The requests built from the synthetic May events produced zero fresh generations. Scaleway reported the existing L4 instance running and its SSH server rejected noninteractive authentication. The separate archive replay ran the worker's reply parser on 64 April L4 generations with their original candidate texts. Sixty-two supplied a candidate ID with a verbatim quote. Two failed the check. This replay measures the citation check only. The April linkage scores are reported in [the previous comparison](../README.md).

```sh
uv run --locked --no-env-file python qualification/replay_gpu.py "$april_native_packets" "$april_raw_generations"
```

## Canonical alert and delivery trial

The `canonical-detectr-alert` Jujutsu workspace started at `3701162536d168554d80d4fce2b4601095106bd8`. The trial reused every envelope and both site-scoped tickets in the batch described above. No split, model fitting or accuracy calculation applies to this integration test. The complete input checksums, compared fields, facility versions, request hashes and output digests accompany the result. [Dual-store result](dual-store-result.json) · [Retrieved example with ingest coordinates excluded](alert-example.json)

Pipelinr's native publisher inserted two findings and recognized both on retry. Alertr processed the file and retained Pipelinr publications with the same bound source receipts. The test compared each full alert from dispatch, PostgreSQL JSONB and Elasticsearch `_source`, including its ID, timestamp and site. It checked the default configuration against explicit disabled mode and then repeated the comparison after an enabled WASI guest received a controlled HTTP 503 on each of its two requests. Replaying the original input preserved both newer heads. Out-of-scope tenant and site syncs each delivered zero records.

To repeat, use a fresh disposable PostgreSQL database with Pipelinr and Lookout migrations and a tenant/team grant, an empty Elasticsearch index, and the same native fixtures. Configure libpq and the native publisher to use that database. Supply an enabled, pinned executor pointed at an isolated loopback service returning 503 and its private access log. The reproducer checks the two new HTTP receipts against its dispatch window. The separate transport test exercises success and failure replies with the production worker handler and fixture execution metadata. The live GPU qualification could not authenticate to the registered Scaleway host. This trial recorded zero fresh model generations. [WASI qualification](../docs/foundation-executor.md#verify-the-transport) · [Transport results](wasi-transport-result.json)

```sh
uv run --locked --no-env-file python qualification/test_dual_store.py \
  --native "$native" --pipelinr "$publisher" --destination "$pg_destination" \
  --elastic-config "$elastic_config" --index alertr-alerts-parity \
  --foundation-executor "$unavailable_wasi_config" --provider-access-log "$isolated_503_access_log" \
  --out "$private_output"
```

The native catalogue trial checks the two original Detectr events, both deterministic Alertr alerts, both partial revisions and four single-field negative controls. A separate positive-only dispatch used the selected catalogue declarations and a fresh PostgreSQL database. The native CLI accepted both deterministic alerts, PostgreSQL stored the validation receipt and the emitted alerts matched the original bytes. The published catalogue result identifies the exact scope, dataset configuration and diagnostics of the mixed-control run. [ECSpect structural qualification](catalogue-validation.json)

## Historical comparison with the direct Pipelinr publisher

The same native Pipelinr binary published the same two Scenar findings into each selected backend. Alertr read both finding IDs from custody, applied the ingest binding, and published two successive revisions. The comparison checked the full alert from dispatch against the backend search result at each revision. It also checked exact retries, outdated predecessors and site isolation. The Elasticsearch run verified that the disposable PostgreSQL backend was stopped and unreachable. The result records the workspace revisions, inputs, field definitions, backend versions and document digests. [Result](siem-destination-result.json)

Start with two fresh disposable destinations. Provision Pipelinr's raw tables and Lookout fixtures in PostgreSQL and its custody index in Elasticsearch. Set `native` to the directory produced by `native_findings.py`. Use a separate output directory for each run. After the PostgreSQL run, stop that disposable PostgreSQL container and retain its destination file for the independent reachability check.

```sh
uv run --locked --no-env-file python qualification/test_siem_destination.py run \
  --destination "$pg_destination" --pipelinr "$publisher" --native "$native" --out "$pg_run"
# Stop the qualification PostgreSQL container before the Elasticsearch run.
uv run --locked --no-env-file python qualification/test_siem_destination.py run \
  --destination "$es_destination" --pipelinr "$publisher" --native "$native" --out "$es_run" \
  --unavailable-postgres "$pg_destination" --stopped-pg-container "$pg_container"
uv run --locked --no-env-file python qualification/test_siem_destination.py compare \
  --postgres "$pg_run" --elastic "$es_run" --pipelinr-workspace "$pipelinr_workspace" --out "$result"
```

A separate SDK control sent native ECSpect bulk requests to Elasticsearch and compared both retrieved sources with the original canonical alerts. [SDK reproduction](ecspect-elastic/README.md) · [Observed results](ecspect-elastic/result.json)
