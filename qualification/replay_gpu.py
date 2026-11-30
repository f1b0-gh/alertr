"""Check the change-ticket worker's reply parser against the sealed April L4 generations."""

import argparse
import hashlib
import json
import runpy
from collections import Counter
from pathlib import Path

HERE = Path(__file__).resolve().parents[1]
PACKETS = "7ee720faeb77b581cd44f030db3bff5d86207f557b86392fd0022b06ff06b60b"
GENERATIONS = "576b3a8de5245b13d4be0d1c7d64cb155805f89c0edfc984c4612da54ce7592e"


def sealed_rows(path, expected):
    data = path.read_bytes()
    if hashlib.sha256(data).hexdigest() != expected:
        raise ValueError("Historical replay input digest mismatch")
    return [json.loads(row) for row in data.splitlines()]


def replay(packets, generations):
    worker = runpy.run_path(str(HERE / "capabilities/change-ticket/worker.py"))
    rows = {r["id"]: r["packet"]["tickets"] for r in sealed_rows(packets, PACKETS)}
    outputs = sealed_rows(generations, GENERATIONS)
    if len(rows) != len(outputs) or rows.keys() != {r["id"] for r in outputs}:
        raise ValueError("Historical request and response IDs differ")
    counts = Counter()
    for output in outputs:
        tickets = {t["id"]: t["text"] for t in rows[output["id"]]}
        if not output["ended_eos"]:
            raise ValueError("Expected complete sealed generation")
        try:
            answer = worker["decode_answer"](output["text"], tickets)
        except worker["InvalidModelOutput"]:
            counts["invalid"] += 1
        else:
            counts["abstained" if answer.ticket is None else "verbatim_nomination"] += 1
    return {
        "rows": len(rows),
        "statuses": counts,
        "packets_sha256": PACKETS,
        "generations_sha256": GENERATIONS,
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("packets", type=Path)
    parser.add_argument("generations", type=Path)
    args = parser.parse_args()
    print(json.dumps(replay(args.packets, args.generations), indent=2))
