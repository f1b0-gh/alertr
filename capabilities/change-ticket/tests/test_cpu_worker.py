"""CPU protocol and scheduling regressions, without downloading the model."""

import contextlib
import http.client
import io
import json
import sys
import threading
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
import cpu_worker as cpu

BODY = b'{"alert":{"host":"h","service":"s","executable":"e"},"tickets":[{"id":"T1","text":"scheduled service"}]}'
ROUTE = "/v1/change-ticket-metered"


@contextlib.contextmanager
def running(generate, queue_size=1, timeout=1.5):
    with cpu.CPUServer(
        ("127.0.0.1", 0), "secret", generate, queue_size, timeout
    ) as srv:
        thread = threading.Thread(target=srv.serve_forever)
        thread.start()
        try:
            yield srv
        finally:
            srv.shutdown()
            thread.join()


def call(srv, credential="secret", path=ROUTE, attempt="attempt1", body=BODY):
    with contextlib.closing(
        http.client.HTTPConnection(*srv.server_address, timeout=4)
    ) as conn:
        conn.request(
            "POST",
            path,
            body=body,
            headers={
                "Content-Type": "application/json",
                "Authorization": "Bearer " + credential,
                "Idempotency-Key": attempt,
            },
        )
        reply = conn.getresponse()
        return reply.status, json.loads(reply.read()), reply.getheader("Server-Timing")


class CPUTest(unittest.TestCase):
    def test_auth_binding_grounding_and_measured_invalid_output(self):
        results = iter(
            [
                ('{"ticket":"T1","quote":"scheduled service"}', 114, 13, True),
                ('{"ticket":"T2","quote":"scheduled service"}', 114, 12, True),
                ('{"ticket":null,"quote":null}', 114, 192, False),
            ]
        )

        def generate(payload, deadline):
            self.assertEqual(json.loads(payload), json.loads(BODY))
            return next(results)

        with running(generate) as srv:
            self.assertEqual(call(srv, credential="other")[0], 401)
            self.assertEqual(call(srv, path="/v1/change-ticket")[0], 404)
            self.assertEqual(call(srv, attempt="bad attempt")[0], 400)
            self.assertEqual(
                call(srv, body=BODY.replace(b'"host":"h"', b'"host":"a","host":"h"'))[
                    0
                ],
                400,
            )
            status, reply, timing = call(srv)
            self.assertEqual(status, 200)
            self.assertRegex(timing, r"^queue;dur=\d+(\.\d+)?$")
            self.assertEqual(reply["attempt_id"], "attempt1")
            self.assertEqual(reply["outcome"], "ok")
            self.assertEqual(
                reply["model"],
                json.loads((ROOT / "cpu-profile.json").read_bytes())["model"],
            )
            self.assertEqual(reply["usage"], {"input_tokens": 114, "output_tokens": 13})
            self.assertEqual(
                reply["answer"]["execution"],
                json.loads((ROOT / "cpu-profile.json").read_bytes()),
            )
            self.assertEqual(
                reply["answer"]["nomination"],
                {"ticket": "T1", "quote": "scheduled service"},
            )
            for i, count in enumerate((12, 192)):
                status, invalid, _ = call(srv, attempt=f"invalid{i}")
                self.assertEqual(
                    (status, invalid["answer"], invalid["outcome"]),
                    (200, None, "invalid"),
                )
                self.assertEqual(
                    invalid["usage"], {"input_tokens": 114, "output_tokens": count}
                )

    def test_saturated_worker_rejects_before_second_generation(self):
        active, release = threading.Event(), threading.Event()

        def generate(payload, deadline):
            active.set()
            release.wait(2)
            return '{"ticket":null,"quote":null}', 100, 8, True

        with (
            running(generate, queue_size=0) as srv,
            ThreadPoolExecutor(max_workers=1) as pool,
        ):
            first = pool.submit(call, srv)
            try:
                self.assertTrue(active.wait(1))
                self.assertEqual(call(srv)[0], 503)
            finally:
                release.set()
            self.assertEqual(first.result()[0], 200)

    def test_over_budget_zero_before_inference_and_unknown_on_native_failure(self):
        outcomes = iter(
            (
                cpu.RequestTooLarge(),
                RuntimeError("private-ticket-canary"),
                TimeoutError(),
            )
        )

        def generate(payload, deadline):
            raise next(outcomes)

        with running(generate) as srv:
            self.assertEqual(
                call(srv)[1]["usage"], {"input_tokens": 0, "output_tokens": 0}
            )
            for code in (503, 504):
                status, reply, _ = call(srv)
                self.assertEqual(status, code)
                self.assertNotIn("usage", reply)
                self.assertNotIn("canary", str(reply))

    def test_an_expired_queue_entry_never_reaches_generation(self):
        active, release = threading.Event(), threading.Event()
        calls = []

        def generate(payload, deadline):
            calls.append(1)
            active.set()
            release.wait(2)
            return '{"ticket":null,"quote":null}', 100, 8, True

        with (
            running(generate, timeout=0.15) as srv,
            ThreadPoolExecutor(max_workers=1) as pool,
        ):
            first = pool.submit(call, srv)
            try:
                self.assertTrue(active.wait(1))
                status, _, timing = call(srv, attempt="queue-test")
                self.assertEqual(status, 504)
                self.assertGreater(float(timing.split("=")[1]), 10)
                self.assertEqual(calls, [1])
            finally:
                release.set()
            first.result()

    def test_late_measured_result_returns_timeout_and_preserves_known_usage(self):
        def generate(payload, deadline):
            time.sleep(max(0, deadline - time.monotonic()) + 0.01)
            return '{"ticket":null,"quote":null}', 100, 8, True

        logs = io.StringIO()
        with contextlib.redirect_stderr(logs), running(generate, timeout=0.1) as srv:
            status, reply, _ = call(srv, attempt="private-attempt")
        self.assertEqual(status, 504)
        self.assertEqual(reply["outcome"], "timeout")
        self.assertEqual(reply["usage"], {"input_tokens": 100, "output_tokens": 8})
        events = [json.loads(line) for line in logs.getvalue().splitlines()]
        self.assertEqual([e["event"] for e in events], ["start", "attempt"])
        self.assertEqual(set(events[0]), {"event", "attempt_sha256"})
        self.assertNotIn("private-attempt", logs.getvalue())
        self.assertNotIn("scheduled service", logs.getvalue())

    def test_local_corruption_rejected_before_backend_import_or_load(self):
        with self.assertRaisesRegex(ValueError, "digest"):
            cpu.load_generator(ROOT / "prompt.txt", threads=1)


if __name__ == "__main__":
    unittest.main()
