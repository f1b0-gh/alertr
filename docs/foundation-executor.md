# Optional change-ticket lookup

Alertr runs deterministic evidence processing with no model configuration. Omit `--foundation-executor` or use a file containing `{"enabled":false}`. In both cases the processor records `related_change.status = disabled`. The core runs as the Rust `alertr` executable.

## Select a profile

| Executor file | Processing |
| --- | --- |
| `{"enabled":true,"profile":"bm25"}` | Rank locally using the observed host, service and executable. There is no worker or credential to configure. |
| Foundation executor with `"profile":"cpu"` | Verify the Q4_K_M GGUF, llama.cpp engine revision, model revision, prompt digest and CPU device against the bundled profile. |
| Foundation executor with `"profile":"cuda"`, or with the profile field omitted | Run NF4 inference with BF16 compute. Check the model revision, CUDA device and prompt digest and require a reported GPU name and CUDA version. |

Alertr scopes tickets to the ingest tenant and site. For BM25 and CPU the ticket must already be available at the alert observation instant. The existing CUDA profile uses the evidence cutoff.

BM25 tokenizes Unicode alphanumeric runs, lowercases them, and scores unique query terms over the eligible ticket texts with `k1=1.2` and `b=0.75`. A suggestion requires a score of at least 0.5 and a lead of at least 0.25 over the runner-up. Alertr extracts a matching passage from the source and verifies the quote against the nominated revision. These thresholds are fixed in `bm25/1`.

Both Foundation profiles use the pinned Wasmtime executable and WASI HTTP component, a configured endpoint and a bounded deadline. The component receives the observed host, service and executable and up to four eligible IDs and ticket texts. Alertr checks each returned ID and quotation against the supplied candidates before recording a suggestion. The guest runs with an empty environment and no filesystem preopens. The host disables Wasmtime’s on-disk compiler cache so read-only job filesystems can execute the component.

The CPU worker serves `fdtn-ai/Foundation-Sec-1.1-8B-Instruct-Q4_K_M-GGUF` at model revision `83bc51dee5c25c1a239c63bc61750e68af40c65e`. Provision the GGUF file and the matching worker image on a private CPU node. Configure Costr's Foundation route with that exact model name and the worker's authenticated `/v1/change-ticket-metered` endpoint. A CPU nomination or abstention must carry the complete bundled execution record. [CPU execution pins](../capabilities/change-ticket/cpu-profile.json) · [CPU worker](../capabilities/change-ticket/cpu_worker.py)

## Provision the CUDA worker and WASI transport

On the GPU host, provision the pinned `fdtn-ai/Foundation-Sec-1.1-8B-Instruct` snapshot at revision `243b27655e01c87cc04fdb88632be7cd9e55ac1f`. Start the service from the Alertr checkout with its separate GPU dependencies.

```sh
uv run --no-env-file --script capabilities/change-ticket/worker.py \
  --model-dir /srv/models/foundation-sec-instruct --serve-port 8765
```

The service checks native CUDA BF16 support and the model and prompt hashes, then loads and checks every weight and buffer on CUDA device 0 before opening its IPv4 loopback listener. Inference is serialized. Use an authenticated private tunnel for a separate processing host. For example, an operator with a provisioned SSH host alias can forward the remote loopback listener.

```sh
ssh -N -o ExitOnForwardFailure=yes -L 127.0.0.1:8765:127.0.0.1:8765 gpu-host
```

On the Linux Alertr processing host, build the locked Rust guest. Qualification used Rust 1.100.0 and Wasmtime 50.0.2 with WASI 0.3 HTTP and CLI support.

```sh
rustup target add wasm32-wasip3 --toolchain stable
cargo +stable build --manifest-path capabilities/change-ticket/executor/Cargo.toml \
  --locked --release --target wasm32-wasip3
```

Provision the executable and component at trusted paths. After verifying the deployed artifacts, create an operator-owned configuration with their SHA-256 digests. The following example produces the complete JSON file.

```sh
runtime=$(realpath /opt/wasmtime/bin/wasmtime)
component=$(realpath capabilities/change-ticket/executor/target/wasm32-wasip3/release/alertr_foundation_executor.wasm)
jq -n --arg runtime "$runtime" --arg component "$component" \
  --arg runtime_sha256 "$(sha256sum "$runtime" | cut -d' ' -f1)" \
  --arg component_sha256 "$(sha256sum "$component" | cut -d' ' -f1)" \
  '{enabled:true, $runtime, $runtime_sha256, $component, $component_sha256,
    endpoint:"http://127.0.0.1:8765/v1/change-ticket"}' > /etc/alertr/foundation.json
```

Pass `--foundation-executor /etc/alertr/foundation.json --tickets tickets.json` to the processor. Alertr verifies both artifact digests before each invocation. For the CUDA profile the service returns the CUDA device, GPU name, CUDA version, model revision and prompt digest with each successful answer or abstention. Alertr requires CUDA placement and every associated pin for this profile. Accepted answers carry that execution record into the alert. The Wasmtime invocation timeout per finding defaults to 180 seconds and can be set with `--timeout`. The endpoint accepts loopback HTTP or HTTPS. [Alertr processing command](first-processing.md#publish-findings-from-detectr)

## What the analyst sees

| Capability status | Meaning |
| --- | --- |
| `disabled` / `inapplicable` | Execution was disabled, or the alert lacked service-installation facts or eligible tickets. |
| `suggested` | A supplied ticket and a verbatim source passage passed verification. The analyst sees a possible related change and its provenance. |
| `abstained` | The provider returned an explicit empty nomination. |
| `indeterminate` | An earlier metered send may have reached the worker. Alertr publishes a partial alert and reuses this status on replay. |
| `invalid` / `timeout` / `unavailable` | The optional capability could not produce a usable answer. Alertr publishes the verified evidence, marks consolidation partial and keeps authorization unresolved. |

A suggested ticket leaves the original finding ID and its direct-evidence authorization unchanged. The archived L4 run suggested a different ticket in 22 of 24 cases where the originating ticket was absent. [Measured outcomes by profile and input](../qualification/cpu/README.md)

## Verify the transport

Set `ALERTR_WORKER_PYTHON` to a Python interpreter with Pydantic installed for the GPU worker fixture. The qualification command exercises the actual WASI component and GPU service HTTP handler with controlled generation responses. It checks request contents, citation verification, abstention, failure handling and that disabled mode issues zero requests. A separate worker test checks device refusal. These checks do not require model weights.

```sh
target/debug/alertr-qualify wasi \
  --runtime "$runtime" --component "$component"
"$ALERTR_WORKER_PYTHON" -m unittest discover -s capabilities/change-ticket/tests
```

## Metered consultations through Costr

The CPU profile requires a scoped Costr registration. Configure the executor with the pinned runtime and component, the Costr registration endpoint ending in `/v1/consultations`, and `"costr":{"tenant":"acme","site":"north","bearer_file":"/etc/alertr/costr.token"}`. The host reads this private grant for the tenant, agent and Foundation route. The guest receives a short-lived URL bound to that grant and the SHA-256 of the exact request. Keep the worker token separate. Costr returns the Foundation answer to Alertr and reports the attempt, input/output token counts and observed cost to the site OTLP receiver. Lost supplier usage produces an unknown cost.

Use HTTPS between hosts. The optional `costr.ca_file` adds a PEM trust anchor for host registration. The pinned Wasmtime guest uses its built-in web PKI roots. For a private CA, a loopback TLS-forwarding sidecar can verify the remote Costr certificate for both operations. Configure Costr's `public_origin` and Alertr's registration endpoint to use that same local origin. The returned consultation URL must match the registration origin.

Run `alertr init` on the selected destination before enabling metered calls. For each admitted workflow or standalone operation, Alertr reserves a row in `alertr.consultation` (PostgreSQL) or a conditional document in the Alertr state index (Elasticsearch). The logical ID binds tenant, site, operation, finding and attempt ordinal. The task digest binds the exact request, candidate revisions, input set, cutoff and execution pins. The reservation precedes registration and guest dispatch. Finalization stores the verified capability result in the private SIEM state. Recovery of a pending reservation finalizes it as indeterminate. Concurrent publishers use the same immutable outcome.

A workflow uses its admitted handoff ID. For standalone dispatch use `--consultation-operation /private/jobs/JOB.json` and retain that file, configuration and source inputs through recovery. Retry publication with the same operation and attempt ordinal. To authorize another paid consultation explicitly, choose a fresh `--consultation-attempt N` and follow the destination's normal predecessor or new workflow admission rules. Each ordinal can generate a separate Costr attempt. The alert keeps the original event ID and records its logical consultation ID. The private journal has the same retention requirement as publication replay.

Complete pending workflows from the earlier PostgreSQL-backed Costr deployment on their original service before cutover. It alone holds the former receipts. Standalone operation files and incomplete Elasticsearch handoffs created before Alertr's journal are recovered conservatively as indeterminate when no attempt was explicitly requested. Earlier PostgreSQL workflow admissions have no durable marker until publication commits. Drain those admissions on their original deployment.


## Bound a batch and verify publication recovery

`--timeout` caps one finding's optional execution. `--consultation-budget 90` also limits the wall-clock time shared by all Foundation calls in that process. The budget starts before processing the findings and caps pin checks, Costr registration and guest execution. After expiry, eligible unsent findings receive a partial alert with `timeout`. A send that may already have reached the worker is indeterminate. Metered publication reuses the saved outcome on replay. The budget is part of the operation and handoff input binding when supplied. Set the enclosing job deadline high enough to allow deterministic validation and SIEM writes after expiry.

The replay below uses the real stateless Costr server, Alertr, Wasmtime guest, CPU adapter, an OTLP/HTTP Protobuf receiver and a disposable PostgreSQL 16 container. Only generation is controlled. It interrupts publication after a verified answer, drops the worker connection after generation, interrupts settlement, and publishes with the worker stopped. It also stalls registration under a one-second shared budget and checks that all four findings publish. Install Pydantic and `opentelemetry-proto` in the test Python environment. [Recorded replay](../qualification/cpu/stateless-publication.json)

```sh
python3 -B qualification/consultation-replay.py \
  --costr /path/to/costr --alertr /path/to/alertr \
  --runtime /path/to/wasmtime --component /path/to/alertr_foundation_executor.wasm
```
