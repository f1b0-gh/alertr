"""Replay the production alert fields through a private, forwarded Costr listener once per case."""

import argparse
import contextlib
import http.client
import json
import time
import uuid
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime
from pathlib import Path
from urllib.parse import urlsplit

from replay import (
    canonical,
    digest,
    durations,
    outcome,
    packets,
    production_packet,
    require,
    score,
)


def post(port, path, body, headers, timeout):
    with contextlib.closing(
        http.client.HTTPConnection("127.0.0.1", port, timeout=timeout)
    ) as conn:
        conn.request(
            "POST",
            path,
            body=body,
            headers={"Content-Type": "application/json", **headers},
        )
        response = conn.getresponse()
        raw = response.read(65_537)
        require(len(raw) <= 65_536, "Oversize reply")
        return response.status, json.loads(raw)


def consultation(args, key, packet):
    raw = canonical(production_packet(packet))
    before = time.monotonic()
    row = {"id": key, "request_sha256": digest(raw)}
    try:
        status, handle = post(
            args.port,
            "/v1/consultations",
            canonical({"request_sha256": digest(raw)}),
            {
                "Authorization": "Bearer " + args.token,
                "X-Costr-Task": args.task,
                "Idempotency-Key": args.task + "-" + key,
            },
            args.timeout,
        )
        require(status == 200, f"Costr registration failed with HTTP {status}")
        path = urlsplit(handle["endpoint"])
        require(
            path.path.startswith("/v1/consultations/")
            and not path.fragment
            and not path.query,
            "Invalid consultation path",
        )
        # Reuse the pinned private listener for redemption. No credentials or delegated URL leave it.
        status, reply = post(
            args.port,
            path.path,
            raw,
            {},
            max(0.001, args.timeout - (time.monotonic() - before)),
        )
        row["redemption_http_status"] = status
        if status == 200:
            require(
                reply["execution"] == args.profile, "CPU execution receipt mismatch"
            )
            nom = reply["nomination"]
            require(set(nom) == {"ticket", "quote"}, "Unexpected nomination fields")
            row.update(outcome(packet, "ok", nom["ticket"], nom["quote"]))
        elif status == 422:
            row.update(outcome(packet, "invalid"))
        elif status in (408, 504):
            row.update(outcome(packet, "timeout"))
        elif status in (429, 502, 503):
            # A 502 does not disclose whether inference executed. Never resend the handle.
            row.update(outcome(packet, "unavailable"))
        else:
            raise ValueError(f"Unexpected Costr redemption HTTP {status}")
    except TimeoutError:
        row.update(outcome(packet, "timeout"))
    except (ConnectionError, http.client.RemoteDisconnected):
        row.update(outcome(packet, "unavailable"))
    row["seconds"] = time.monotonic() - before
    return row


def run(args, inputs):
    items = list(inputs.items())
    started_at = datetime.now(UTC).isoformat()
    start = time.monotonic()
    first = consultation(args, *items[0])
    warm_at = datetime.now(UTC).isoformat()
    warm = time.monotonic()
    with ThreadPoolExecutor(args.concurrency) as pool:
        rows = [first, *pool.map(lambda item: consultation(args, *item), items[1:])]
    elapsed = time.monotonic() - warm
    return {
        "foundation_cpu_costr": {
            "rows": rows,
            "started_at": started_at,
            "warm_started_at": warm_at,
            "finished_at": datetime.now(UTC).isoformat(),
            "task": args.task,
            "input_view": "deployment_fields",
            "scope": "Costr consultation registration and redemption over a forwarded private listener",
            "expected_profile": args.profile,
            "warm_concurrency": args.concurrency,
            "timeout_seconds": args.timeout,
            "first_request_seconds": first["seconds"],
            "warm_latency": durations([r["seconds"] for r in rows[1:]]),
            "warm_alerts_per_second": (len(rows) - 1) / elapsed,
            "total_seconds": time.monotonic() - start,
            "http_status_counts": dict(
                Counter(r.get("redemption_http_status", "no_response") for r in rows)
            ),
        }
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--port", type=int, required=True, help="loopback TCP port forwarded to Costr"
    )
    parser.add_argument("--bearer-file", type=Path, required=True)
    parser.add_argument("--corpus", type=Path, required=True)
    parser.add_argument("--profile", type=Path, required=True)
    parser.add_argument("--concurrency", type=int, default=2)
    parser.add_argument("--timeout", type=float, default=150)
    args = parser.parse_args()
    require(
        args.timeout > 0 and args.concurrency > 0, "Invalid concurrency or deadline"
    )
    args.task = "scenar-cpu-" + uuid.uuid4().hex[:12]
    args.token = args.bearer_file.read_text().strip()
    require(
        args.token and not (args.bearer_file.stat().st_mode & 0o077),
        "Private credential file required",
    )
    args.profile = json.loads(args.profile.read_bytes())
    inputs = packets((args.corpus / "blinded/packets.ndjson").read_bytes())
    print(json.dumps(score(args, inputs, run(args, inputs)), indent=2, allow_nan=False))
