"""Grade an exclusive serving-worker log window for one 64-case live.py run."""

import argparse
import json
import sys
from collections import Counter
from datetime import datetime, timedelta
from pathlib import Path

from replay import durations, require


def summarize(live, lines):
    start, warm, end = [
        datetime.fromisoformat(live[key])
        for key in ("started_at", "warm_started_at", "finished_at")
    ]
    clock_tolerance = timedelta(seconds=2)
    rows = []
    ready = None
    for line in lines:
        timestamp, _, content = line.partition(" ")
        if not content.lstrip().startswith("{"):
            continue
        event = json.loads(content)
        observed = datetime.fromisoformat(timestamp)
        if event.get("event") == "ready" and observed <= end:
            require(observed <= start, "Worker restarted during live replay")
            ready = event
        if (
            event.get("event") == "attempt"
            and start - clock_tolerance <= observed <= end + clock_tolerance
        ):
            rows.append((observed, event))
    rows.sort(key=lambda row: row[0])
    require(
        len(rows) == len({row["attempt_sha256"] for _, row in rows}) == 64,
        "Expected an exclusive interval with 64 distinct worker attempts",
    )
    require(
        rows[0][0] <= warm + clock_tolerance and warm - clock_tolerance < rows[1][0],
        "Client and worker warm phase timestamps disagree",
    )
    waits = [row["queue_ms"] / 1000 for _, row in rows[1:]]
    return {
        "scope": "exclusive worker log interval, warm window spans calls 2 through 64",
        "live_task": live["task"],
        "attempts": len(rows),
        "first_request_queue_seconds": rows[0][1]["queue_ms"] / 1000,
        "warm_queue_wait": durations(waits),
        "peak_process_rss_bytes": max(row["peak_rss_bytes"] for _, row in rows),
        "worker_load_seconds": ready["load_ms"] / 1000 if ready else None,
        "worker_outcomes": dict(Counter(row["outcome"] for _, row in rows)),
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--live", type=Path, required=True)
    args = parser.parse_args()
    run = json.loads(args.live.read_bytes())["arms"]["foundation_cpu_costr"]
    print(json.dumps(summarize(run, sys.stdin), indent=2))
