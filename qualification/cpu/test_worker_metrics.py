import json
import unittest
from datetime import UTC, datetime, timedelta

import worker_metrics


class WindowTests(unittest.TestCase):
    def test_scopes_queue_to_the_exclusive_warmed_phase(self):
        start = datetime(2026, 12, 9, tzinfo=UTC)
        live = {
            "started_at": start.isoformat(),
            "warm_started_at": (start + timedelta(seconds=1.5)).isoformat(),
            "finished_at": (start + timedelta(seconds=65)).isoformat(),
            "task": "synthetic-only",
        }
        lines = []
        for i in range(64):
            record = {
                "event": "attempt",
                "attempt_sha256": str(i),
                "queue_ms": i,
                "outcome": "ok",
                "peak_rss_bytes": 123 + i,
            }
            lines.append(
                (start + timedelta(seconds=i + 1)).isoformat()
                + " "
                + json.dumps(record)
            )
        stats = worker_metrics.summarize(live, lines)
        self.assertEqual(stats["warm_queue_wait"]["n"], 63)
        self.assertEqual(stats["warm_queue_wait"]["p95_seconds"], 0.06)
        self.assertEqual(stats["peak_process_rss_bytes"], 186)
        with self.assertRaisesRegex(ValueError, "exclusive"):
            worker_metrics.summarize(live, lines + [lines[0]])


if __name__ == "__main__":
    unittest.main()
