# Foundation-Sec CPU qualification

The corrected Scenar panel contains 64 alerts. Each alert has four candidate tickets on the installation day. The grading key identifies 40 alerts with an accessible originating ticket and 24 with the originating ticket absent. Every reported suggestion must identify a supplied candidate and contain a contiguous, nonblank, case-sensitive quote from that ticket. A wrong suggestion on a present-origin alert and a false suggestion on an absent-origin alert count separately.

| Method and input | Correct with quote / 40 present | Wrong suggestion / 40 present | False suggestion / 24 absent | Abstained, present / absent | Invalid, present / absent | Timed out, present / absent |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Archived BM25, including synthetic handoff | 9 | 29 | 24 | 2 / 0 | 0 / 0 | 0 / 0 |
| Archived Foundation-Sec on L4, NF4, including synthetic handoff | 13 | 22 | 22 | 0 / 0 | 5 / 2 | 0 / 0 |
| Foundation-Sec Q4_K_M on AzPipeline CPU, including the identical synthetic handoff | 5 | 6 | 4 | 0 / 0 | 29 / 20 | 0 / 0 |
| Alertr CPU BM25, host, service and executable | 5 | 21 | 18 | 14 / 6 | 0 / 0 | 0 / 0 |
| Foundation-Sec Q4_K_M on AzPipeline CPU via Costr, host, service and executable | 9 | 11 | 18 | 0 / 0 | 20 / 6 | 0 / 0 |

Each quality arm accounts for all 64 cases. Every invocation completed within its deadline and the service replay returned a response for every call.

The local Alertr BM25 replay achieved 73.37 cases/s and a p95 of 17.85 ms on this workstation. Timing includes launching a debug qualification binary for every already-eligible slate and reading its capability record. The archived rule splits camel case, removes common English words and selects a unique positive score. The production ranker lowercases alphanumeric runs and requires a score of at least 0.5 and a lead of at least 0.25. Candidate text, order, and private origin labels are identical across all five rows. [BM25 measurement](bm25.json) · [Regraded archived predictions](reference.json)

The live AzPipeline worker reserved four vCPUs and 8 GiB. With two clients, Costr registration through redemption reached 2.42 alerts/min and took 53.61 s at p95 across 63 warmed requests. The worker queue accounted for 26.33 s at p95. Worker RSS peaked at 7.96 GiB and the container reached its 8 GiB memory limit with zero OOM events and zero restarts. The first call to the ready service took 29.94 s. Of all 64 calls, 38 returned HTTP 200 and 26 returned HTTP 422 for invalid model output. [Costr run and worker measurements](costr-cpu.json)

Across five separate worker-process starts with two simultaneous local HTTP clients, cold p95 was 64.28 s including model verification and startup. Throughput was 1.93 alerts/min. Queue wait reached 30.19 s at p95 and process RSS peaked at 7.97 GiB. Model files remained in the OS cache between trials. [Cold worker measurements](cpu-cold.json)

With the original handoff, the Q4_K_M CPU worker recovered five origins, all also recovered by the archived L4 run. The GGUF tokenizer reproduced all 64 archived L4 prompt-token ID sequences exactly. It emitted 49 invalid responses. All 64 generations used fewer than the 192-token output limit. The reduced false-suggestion count therefore accompanies many rejected outputs. The serial generator p95 was 27.82 s on the capped four-vCPU node. [Matched-packet CPU measurement](cpu-handoff.json)

## Reproduce the panel

Run from the Alertr checkout with access to the retained synthetic corpus and the original prediction archive. Set `CORPUS` and `ARCHIVE` to their paths. `archive` verifies all 64 canonical user messages against the original per-alert SHA-256 receipts and validates the lexical and L4 prediction files. The private linkage file stays with the grader. Aggregate JSON records separate missing service responses, deadlines, invalid nominations and abstentions. The per-row verification data can represent a quotation using its offset, length and SHA-256 without copying ticket prose.

```sh
Q=qualification/cpu
python3 -B "$Q/replay.py" archive --corpus "$CORPUS" --archive "$ARCHIVE"
cargo build --locked --bin alertr-qualify
python3 -B "$Q/replay.py" bm25 --corpus "$CORPUS" --binary target/debug/alertr-qualify
```

## Reproduce model measurements

Run the blinded generator in the pinned worker image with the mounted GGUF. Only the blinded packets enter the generator. `cpu` sends the original user message containing the synthetic handoff to the same engine, chat template, greedy decoder and quote validator used by the CPU worker. It records process peak RSS, the first request including full model verification and load, and the next 63 warmed requests. For an existing L4, use the identical engine revision compiled with CUDA and add `--device cuda`. The runner checks for a single visible NVIDIA L4 and the loader checks full GPU layer placement. The previously archived L4 used bitsandbytes NF4. It provides a historical quality benchmark across two model formats.

```sh
python -B replay.py cpu --worker-dir /app --model-file "$MODEL_FILE" --threads 4 \
  < packets.ndjson > cpu-blinded.json
python3 -B "$Q/replay.py" grade --corpus "$CORPUS" --run cpu-blinded.json
python -B tokens.py --worker-dir /app --model-file "$MODEL_FILE" < packets.ndjson > token-hashes.json
```

`cold` runs five fresh Python worker processes in turn and submits two real worker HTTP requests concurrently to each. Timing begins before starting each worker and includes SHA-256 verification, binding, queueing and inference. Linux may retain model pages in its filesystem cache between starts. The output includes nearest-rank p95, sample count, throughput, queue wait and peak worker RSS. Run this separately from the warmed throughput trial.

```sh
python -B replay.py cold --worker-dir /app --model-file "$MODEL_FILE" --threads 4 \
  --trials 5 < packets.ndjson
```

For the serving path, forward Costr through the site's authenticated private TLS transport to a loopback HTTP listener. `live.py` uses the Alertr principal for registration, redeems each digest-bound handle once over the same listener, and validates CPU execution metadata and supporting quotes. The first request runs alone. The following 63 use two concurrent clients. Returned times span registration through the final HTTP response. Worker queue times and peak RSS are available in the worker's per-attempt logs. Alert publication latency requires timing the separate Alertr-to-Elasticsearch workflow.

```sh
python3 -B "$Q/live.py" --corpus "$CORPUS" --port "$COSTR_LOOPBACK_PORT" \
  --bearer-file "$ALERTR_BEARER_FILE" --profile capabilities/change-ticket/cpu-profile.json \
  --concurrency 2 > live-result.json
```

Keep the worker's request window exclusive while collecting queue measurements. The log grader checks all 64 distinct attempts and the warm-phase boundary before reporting queue wait and RSS. It accepts Kubernetes container timestamps.

```sh
kubectl logs -n "$NAMESPACE" "$WORKER_POD" -c inference --timestamps | \
  python3 -B "$Q/worker_metrics.py" --live live-result.json
```
