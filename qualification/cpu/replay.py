"""Grade the frozen Scenar panel, or run its blinded inputs through Alertr's CPU methods."""

import argparse
import hashlib
import json
import math
import resource
import subprocess
import sys
import time
from pathlib import Path

PACKETS = "b6c2fbb6f387bea94eec05463add45229cbca93e764cc273b996597e1b67feea"
LINKAGE = "3b44dc002e5abecef3c8a19399a78a63a6440882f177771138e64df2eb0dbe66"
LEXICAL = "2931f43e48219f452dc4c4afd2a3c78f96c3ffccfa39f45583e56f03b58f9a09"
L4 = "96ab94475b6288bb489a158581450202473088ce41e39576428debf0fd38e1ad"
RAW_L4 = "76f5a25cf695d61b836056003e113113458eec9bde7bf6e5840d8b0cc2fb33cc"
L4_RECEIPT = "0fd1ae089a8456248e2cf3522e07f1b54b42c68ec7f729ee34bbb4d6d1c46513"


def canonical(obj):
    return json.dumps(
        obj, sort_keys=True, ensure_ascii=False, separators=(",", ":"), allow_nan=False
    ).encode()


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def require(condition, message):
    if not condition:
        raise ValueError(message)


def pinned_rows(raw, expected):
    require(digest(raw) == expected, "Unexpected artifact digest")
    items = [json.loads(line) for line in raw.splitlines()]
    result = {item["id"]: item for item in items}
    require(len(items) == len(result) == 64, "Expected 64 distinct alert IDs")
    return result


def packets(raw):
    items = pinned_rows(raw, PACKETS)
    result = {k: item["packet"] for k, item in items.items()}
    for packet in result.values():
        ids = [t["id"] for t in packet["tickets"]]
        require(len(ids) == len(set(ids)) == 4, "Expected four distinct candidates")
    return result


def production_packet(packet):
    alert = packet["alert"]
    return {
        "alert": {
            "host": alert["host"],
            "service": alert["service"],
            "executable": alert["image"],
        },
        "tickets": packet["tickets"],
    }


def outcome(packet, status, ticket=None, quote=None):
    if status in {"abstain", "abstained"} or (
        status == "ok" and ticket is None and quote is None
    ):
        return {"status": "abstained"}
    if status != "ok":
        require(
            status in {"invalid", "timeout", "unavailable"},
            "Unexpected nomination status",
        )
        return {"status": status}
    text = next((t["text"] for t in packet["tickets"] if t["id"] == ticket), "")
    if not isinstance(quote, str) or not quote.strip() or quote not in text:
        return {"status": "invalid"}
    return {
        "status": "suggested",
        "ticket": ticket,
        "quote_start": text.index(quote),
        "quote_length": len(quote),
        "quote_sha256": digest(quote.encode()),
    }


def verify_quote(packet, row):
    if row["status"] == "suggested":
        text = next(t["text"] for t in packet["tickets"] if t["id"] == row["ticket"])
        start, length = row["quote_start"], row["quote_length"]
        require(0 <= start < start + length <= len(text), "Citation outside ticket")
        quote = text[start : start + length]
        require(
            quote.strip() and digest(quote.encode()) == row["quote_sha256"],
            "Citation mismatch",
        )


def grade(pairs):
    common = {"abstained": 0, "invalid": 0, "timeout": 0, "unavailable": 0}
    present = {"cases": 0, "correct_with_quote": 0, "wrong_suggestion": 0, **common}
    absent = {"cases": 0, "false_suggestion": 0, **common}
    for target, row in pairs:
        stats = present if target is not None else absent
        stats["cases"] += 1
        status = row["status"]
        require(status == "suggested" or status in common, "Unknown nomination status")
        if status == "suggested":
            if target is None:
                status = "false_suggestion"
            elif target == row["ticket"]:
                status = "correct_with_quote"
            else:
                status = "wrong_suggestion"
        stats[status] += 1
    return {"present": present, "absent": absent}


def durations(values):
    ordered = sorted(values)
    return {
        "n": len(values),
        "p50_seconds": ordered[math.ceil(0.5 * len(ordered)) - 1],
        "p95_seconds": ordered[math.ceil(0.95 * len(ordered)) - 1],
        "max_seconds": ordered[-1],
    }


def archive(args, inputs):
    rows = {}
    foundation = args.archive / "foundation"
    archives = {
        "archived_bm25": (args.archive / "lexical.ndjson", LEXICAL),
        "archived_foundation_l4_nf4": (foundation / "predictions.ndjson", L4),
    }
    raw = pinned_rows((foundation / "raw.ndjson").read_bytes(), RAW_L4)
    require(
        digest((foundation / "receipt.json").read_bytes()) == L4_RECEIPT,
        "L4 receipt mismatch",
    )
    require(inputs.keys() == raw.keys(), "L4 raw IDs mismatch")
    for key, packet in inputs.items():
        require(
            digest(canonical(packet)) == raw[key]["request_sha256"],
            "L4 user-message mismatch",
        )
    for method, (path, sha) in archives.items():
        predictions = pinned_rows(path.read_bytes(), sha)
        require(predictions.keys() == inputs.keys(), "Reference IDs differ")
        results = []
        for key, packet in inputs.items():
            pred = predictions[key].get("bm25", predictions[key])
            results.append(
                {
                    "id": key,
                    **outcome(packet, pred["status"], pred["ticket"], pred["quote"]),
                }
            )
        rows[method] = {
            "input_view": "historical_handoff",
            "predictions_sha256": sha,
            "rows": results,
        }
    return rows


def bm25(args, inputs):
    rows = []
    start = time.perf_counter()
    for key, packet in inputs.items():
        before = time.perf_counter()
        report = json.loads(
            subprocess.check_output(
                [args.binary, "ticket-bm25"],
                input=canonical(production_packet(packet)),
                timeout=30,
            )
        )
        latency = time.perf_counter() - before
        match report["status"]:
            case "suggested":
                suggestion = report["possible_related_change"]
                row = outcome(packet, "ok", suggestion["id"], suggestion["quote"])
            case "abstained":
                row = outcome(packet, "abstained")
            case _:
                raise ValueError("Unexpected BM25 capability result")
        rows.append({"id": key, **row, "seconds": latency})
    return {
        "bm25_production": {
            "input_view": "deployment_fields",
            "binary_sha256": digest(args.binary.read_bytes()),
            "scope": "new qualification CLI process per alert, eligible candidates supplied",
            "rows": rows,
            "serial_alerts_per_second": len(rows) / (time.perf_counter() - start),
            "latency": durations([r["seconds"] for r in rows]),
        }
    }


def cpu(args, inputs):
    # This subprocess receives blinded packets only. Its caller joins private origin labels after return.
    sys.path.insert(0, str(args.worker_dir.resolve(strict=True)))
    import cpu_worker
    import worker

    started = time.monotonic()
    if args.device == "cuda":
        names = subprocess.check_output(
            ["nvidia-smi", "--query-gpu=name", "--format=csv,noheader"], text=True
        )
        require(
            names.strip().splitlines() == ["NVIDIA L4"],
            "Paired GPU trial requires a single visible L4",
        )
    generator = cpu_worker.load_generator(
        args.model_file, args.threads, device=args.device
    )
    loaded = time.monotonic()
    profile = json.loads((args.worker_dir / "cpu-profile.json").read_bytes())
    if args.device == "cuda":
        profile = {**profile, "device": "cuda:0", "gpu": "NVIDIA L4"}
    rows = []
    for key, original in inputs.items():
        packet = (
            original
            if args.view == "historical_handoff"
            else production_packet(original)
        )
        before = time.monotonic()
        # Match the production worker's Pydantic field order for its separate field-only view.
        payload = (
            canonical(packet)
            if args.view == "historical_handoff"
            else worker.parse_request(canonical(packet)).model_dump_json().encode()
        )
        row = {
            "id": key,
            "request_sha256": digest(canonical(packet)),
            "user_message_sha256": digest(payload),
        }
        try:
            generated, n_in, n_out, ended = generator(
                payload.decode(), before + args.timeout
            )
            row.update(input_tokens=n_in, output_tokens=n_out)
            if ended:
                answer = worker.decode_answer(
                    generated, {t["id"]: t["text"] for t in packet["tickets"]}
                )
                row.update(outcome(packet, "ok", answer.ticket, answer.quote))
            else:
                row.update(outcome(packet, "invalid"))
        except worker.InvalidModelOutput:
            row.update(outcome(packet, "invalid"))
        except TimeoutError:
            row.update(outcome(packet, "timeout"))
        row["seconds"] = time.monotonic() - before
        rows.append(row)
        print(f"Scenar {len(rows)}/64", file=sys.stderr, flush=True)
    done = time.monotonic()
    method = "foundation_" + args.device + "_gguf_" + args.view
    return {
        method: {
            "input_view": args.view,
            "profile": profile,
            "scope": "serial local worker generator, excludes HTTP, queue and publication",
            "threads": args.threads,
            "deadline_seconds": args.timeout,
            "rows": rows,
            "cpu_model": next(
                (
                    line.split(":", 1)[1].strip()
                    for line in Path("/proc/cpuinfo").read_text().splitlines()
                    if line.startswith("model name")
                ),
                None,
            ),
            "cpu_quota": Path("/sys/fs/cgroup/cpu.max").read_text().strip()
            if Path("/sys/fs/cgroup/cpu.max").exists()
            else None,
            "worker_code_sha256": digest(
                (args.worker_dir / "cpu_worker.py").read_bytes()
            ),
            "model_verify_and_load_seconds": loaded - started,
            "first_request_including_model_load_seconds": loaded
            - started
            + rows[0]["seconds"],
            "warm_latency": durations([r["seconds"] for r in rows[1:]]),
            "warm_alerts_per_second": (len(rows) - 1)
            / (done - loaded - rows[0]["seconds"]),
            "peak_process_rss_bytes": resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
            * 1024,
        }
    }


def serve_cold(args, token, ready):
    """One clean process per cold trial. The caller kills only this disposable child after joining calls."""
    sys.path.insert(0, str(args.worker_dir.resolve(strict=True)))
    import cpu_worker

    start = time.monotonic()
    generator = cpu_worker.load_generator(args.model_file, args.threads)
    with cpu_worker.CPUServer(
        ("127.0.0.1", 0), token, generator, queue_size=1, timeout=args.timeout
    ) as server:
        ready.send((server.server_port, time.monotonic() - start))
        ready.close()
        server.serve_forever()


def cold_http(args, inputs):
    import contextlib
    import http.client
    import multiprocessing
    import secrets
    from concurrent.futures import ThreadPoolExecutor

    def send(port, token, key, packet):
        with contextlib.closing(
            http.client.HTTPConnection("127.0.0.1", port, timeout=args.timeout + 5)
        ) as conn:
            conn.request(
                "POST",
                "/v1/change-ticket-metered",
                body=canonical(production_packet(packet)),
                headers={
                    "Authorization": "Bearer " + token,
                    "Idempotency-Key": "cold-" + key,
                    "Content-Type": "application/json",
                },
            )
            res = conn.getresponse()
            require(res.status == 200, f"Cold worker returned HTTP {res.status}")
            reply = json.loads(res.read(65_537))
            require(reply["outcome"] in {"ok", "invalid"}, "Unexpected worker outcome")
            queue = res.getheader("Server-Timing", "").removeprefix("queue;dur=")
            return time.monotonic(), float(queue) / 1000

    context = multiprocessing.get_context("fork")
    token = secrets.token_hex(32)
    cases = list(inputs.items())
    elapsed, waits, loads, rss, throughputs = [], [], [], [], []
    for i in range(args.trials):
        reader, writer = context.Pipe(duplex=False)
        worker = context.Process(target=serve_cold, args=(args, token, writer))
        started = time.monotonic()
        worker.start()
        writer.close()
        try:
            require(reader.poll(args.timeout + 60), "Timed out loading cold worker")
            port, load = reader.recv()
            loads.append(load)
            with ThreadPoolExecutor(2) as pool:
                futures = [
                    pool.submit(send, port, token, *item)
                    for item in cases[2 * i : 2 * i + 2]
                ]
                results = [f.result() for f in futures]
            for finished, wait in results:
                elapsed.append(finished - started)
                waits.append(wait)
            throughputs.append(2 / (max(r[0] for r in results) - started))
            status = Path(f"/proc/{worker.pid}/status").read_text().splitlines()
            rss.append(
                next(
                    int(line.split()[1]) * 1024
                    for line in status
                    if line.startswith("VmHWM:")
                )
            )
        finally:
            reader.close()
            worker.terminate()
            worker.join()
        print(f"Cold worker pair {i + 1}/{args.trials}", file=sys.stderr, flush=True)
    return {
        "scope": "two simultaneous loopback HTTP calls per fresh CPU worker process; includes model digest check and load; OS page cache retained",
        "process_starts": len(loads),
        "threads": args.threads,
        "cpu_profile": json.loads((args.worker_dir / "cpu-profile.json").read_bytes()),
        "packets_sha256": PACKETS,
        "cold_latency": durations(elapsed),
        "queue_wait": durations(waits),
        "model_load": durations(loads),
        "peak_process_rss_bytes": max(rss),
        "cold_alerts_per_second": 2
        * len(loads)
        / sum(2 / rate for rate in throughputs),
    }


def score(args, inputs, arms):
    origins = pinned_rows(
        (args.corpus / "private/linkage.ndjson").read_bytes(), LINKAGE
    )
    require(origins.keys() == inputs.keys(), "Label IDs differ")
    summary = {}
    views = {
        "historical_handoff": inputs,
        "deployment_fields": {k: production_packet(p) for k, p in inputs.items()},
    }
    for method, arm in arms.items():
        rows = arm["rows"]
        require(
            len(rows) == 64 and {r["id"] for r in rows} == inputs.keys(),
            "Incomplete arm coverage",
        )
        pairs = []
        for row in rows:
            key = row["id"]
            if "request_sha256" in row:
                require(
                    digest(canonical(views[arm["input_view"]][key]))
                    == row["request_sha256"],
                    "Changed request bytes",
                )
            verify_quote(inputs[key], row)
            pairs.append((origins[key]["target"], row))
        scores = grade(pairs)
        require(
            scores["present"]["cases"] == 40 and scores["absent"]["cases"] == 24,
            "Origin split differs",
        )
        summary[method] = {k: v for k, v in arm.items() if k != "rows"}
        messages = [
            [k, digest(canonical(p))] for k, p in views[arm["input_view"]].items()
        ]
        summary[method].update(
            quality=scores,
            rows_sha256=digest(canonical(rows)),
            ordered_requests_sha256=digest(canonical(messages)),
        )
    return {"packets_sha256": PACKETS, "linkage_sha256": LINKAGE, "arms": summary}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="action", required=True)
    historical = commands.add_parser(
        "archive", help="Regrade archived L4 and BM25 predictions"
    )
    historical.add_argument("--archive", required=True, type=Path)
    lexical = commands.add_parser("bm25", help="Apply the compiled BM25 rule")
    lexical.add_argument("--binary", required=True, type=Path)
    grading = commands.add_parser(
        "grade", help="Check a blinded CPU run against private origin labels"
    )
    grading.add_argument("--run", required=True, type=Path, action="append")
    for command in (historical, lexical, grading):
        command.add_argument("--corpus", required=True, type=Path)
    quant = commands.add_parser(
        "cpu", help="Read sealed packets from stdin and run the pinned CPU engine"
    )
    cold = commands.add_parser(
        "cold", help="Measure repeated cold worker starts over real loopback HTTP"
    )
    cold.add_argument(
        "--trials",
        type=int,
        default=5,
        help="independent worker processes, two calls each",
    )
    for execution in (quant, cold):
        execution.add_argument("--worker-dir", required=True, type=Path)
        execution.add_argument("--model-file", required=True, type=Path)
        execution.add_argument("--threads", default=4, type=int)
        execution.add_argument("--timeout", default=150, type=float)
    quant.add_argument("--device", choices=("cpu", "cuda"), default="cpu")
    quant.add_argument(
        "--view",
        choices=("historical_handoff", "deployment_fields"),
        default="historical_handoff",
    )
    args = parser.parse_args()
    if args.action in {"cpu", "cold"}:
        require(
            args.threads > 0 and args.timeout > 0, "Invalid thread or deadline limit"
        )
        inputs = packets(sys.stdin.buffer.read())
        if args.action == "cold":
            require(
                1 <= args.trials <= 32,
                "Request between 1 and 32 independent cold starts",
            )
            result = cold_http(args, inputs)
        else:
            result = cpu(args, inputs)
    else:
        inputs = packets((args.corpus / "blinded/packets.ndjson").read_bytes())
        if args.action == "grade":
            arms = {}
            for run in args.run:
                new = json.loads(run.read_bytes())
                require(not (arms.keys() & new.keys()), "Duplicate method")
                arms.update(new)
        elif args.action == "archive":
            arms = archive(args, inputs)
        else:
            arms = bm25(args, inputs)
        result = score(args, inputs, arms)
    print(json.dumps(result, indent=2, allow_nan=False))


if __name__ == "__main__":
    main()
