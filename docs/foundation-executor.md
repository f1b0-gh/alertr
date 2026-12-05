# Optional Foundation-Sec executor

Alertr runs deterministic evidence processing with no model configuration. Omit `--foundation-executor` or use a file containing `{"enabled":false}`. In both cases the processor records `related_change.status = disabled`. The core runs as the Rust `alertr` executable.

When explicitly enabled, Alertr sends eligible requests through a pinned Wasmtime executable and a pinned WASI 0.3 HTTP component. The component calls the Foundation-Sec service on the GPU host. Each request contains the observed host, service and executable and up to four eligible ticket IDs and texts from the same tenant and site, available by the evidence cutoff. The endpoint comes from the operator configuration. The command passes an empty environment and grants the guest no filesystem preopens.

## Provision the two ends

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

Pass `--foundation-executor /etc/alertr/foundation.json --tickets tickets.json` to the processor. Alertr verifies both artifact digests before each invocation. For each successful answer or abstention, the trusted service returns the CUDA device, GPU name, CUDA version, model revision and prompt digest. Alertr rejects answers with missing execution metadata, CPU placement or a different model revision or prompt. Accepted answers carry that execution record into the alert. The Wasmtime invocation timeout per finding defaults to 180 seconds and can be set with `--timeout`. The endpoint accepts loopback HTTP or HTTPS. [Pipelinr and processing command](first-processing.md#process-a-pipelinr-delivery)

## What the analyst sees

| Capability status | Meaning |
| --- | --- |
| `disabled` / `inapplicable` | Execution was disabled, or the alert lacked service-installation facts or eligible tickets. |
| `suggested` | A supplied ticket and a verbatim source passage passed verification. The analyst sees a possible related change and its provenance. |
| `abstained` | The provider returned an explicit empty nomination. |
| `invalid` / `timeout` / `unavailable` | The optional capability could not produce a usable answer. Alertr publishes the verified evidence, marks consolidation partial and keeps authorization unresolved. |

A possible related change has no authority to approve the operation, close the alert or change its identity. The April GPU trial found frequent wrong nominations when the originating ticket was absent. [Trial results](../README.md#what-the-first-trial-established)

## Verify the transport

Set `ALERTR_WORKER_PYTHON` to a Python interpreter with Pydantic installed for the GPU worker fixture. The qualification command exercises the actual WASI component and GPU service HTTP handler with controlled generation responses. It checks request contents, citation verification, abstention, failure handling and that disabled mode issues zero requests. A separate worker test checks device refusal. These checks do not require model weights.

```sh
target/debug/alertr-qualify wasi \
  --runtime "$runtime" --component "$component"
"$ALERTR_WORKER_PYTHON" -m unittest discover -s capabilities/change-ticket/tests
```

## Metered consultations through Costr

For the optional metered route keep the same pinned runtime and component in the executor profile, set its `endpoint` to the trusted Costr registration URL ending in `/v1/consultations`, and add `"costr":{"tenant":"acme","site":"north","bearer_file":"/etc/alertr/costr.token"}`. The host reads this private credential. The optional `costr.ca_file` selects an additional PEM trust anchor. Use HTTPS between hosts. Plain HTTP is accepted only on loopback. Provision the Costr credential for the intended tenant, agent and Foundation route. The guest sees one scoped endpoint and the existing alert/ticket payload.

A workflow uses its admitted handoff ID. For a standalone invocation pass `--consultation-operation /private/jobs/JOB.json` and reuse that same file when recovering the same inputs. Alertr creates the file atomically and checks the retained input digest on retry. The logical call ID binds the operation, tenant, site, finding and attempt ordinal (default 1). The Costr registration also binds the exact payload digest, cutoff, candidate revisions, input set, and model, prompt, component and runtime pins. Changing `--consultation-attempt` explicitly requests another paid call. Preserve the operation file and the original profile during recovery. The capability’s `consultation_id` is part of the final immutable alert, so its original spend remains discoverable through current and historical SIEM revisions.

Start the existing serialized CUDA worker with `--meter-token-file /private/costr-worker.token --usage-journal /private/usage.sqlite` in addition to its model and port options. Costr calls the private `POST /v1/change-ticket-metered` route with its worker bearer and an `Idempotency-Key` attempt ID. The worker reserves the attempt before generation. When the encoded prompt exceeds 8,192 tokens, the metered worker records an invalid outcome with zero input and output tokens because it submitted no tokens for inference. Once generation returns it journals templated input IDs and all sampled output IDs, including the terminating EOS when present, before decoding and nomination validation. Its authenticated reply carries the usage next to the application outcome. The guest still receives only the closed nomination and execution result. The authenticated `GET /v1/usage/{attempt_id}` returns usage and outcome after a lost response. One live worker owns each usage journal. After a restart, the worker reports measured calls that lost their reply as `answer_lost`. A call interrupted before token counts were recorded retains unknown usage. Duplicate attempt submission returns a conflict. The worker journal stores counts and outcomes without request text or quotations. Keep the unmetered worker endpoint inside the trusted service boundary when deploying capped routes.

For a local crash-recovery qualification, run the receipt-backed processor with the compiled service, processor, Wasmtime executable and reference component. The runner loads the controlled-generation fixture into the actual worker, starts a disposable loopback PostgreSQL instance from the locally installed `postgres:16` image and interrupts publication after settlement. It then verifies the recovered revision, the worker journal and the single costr debit. Run with a Python environment containing Pydantic.

```sh
python3 -B qualification/consultation-replay.py \
  --costr /path/to/costr --alertr /path/to/alertr \
  --runtime /path/to/wasmtime --component /path/to/alertr_foundation_executor.wasm
```
