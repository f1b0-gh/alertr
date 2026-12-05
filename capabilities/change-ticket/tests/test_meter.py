"""Authenticated usage is recoverable even for an invalid nomination."""

import http.client
import json
import multiprocessing
import os
import runpy
import signal
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

worker = runpy.run_path(str(Path(__file__).resolve().parents[1] / "worker.py"))
request = {
    "alert": {"host": "h", "service": "s", "executable": "e"},
    "tickets": [{"id": "T", "text": "private-ticket"}],
}


def send(address, method, path, token, attempt="attempt-42"):
    client = http.client.HTTPConnection(*address, timeout=3)
    try:
        client.request(
            method,
            path,
            body=json.dumps(request) if method == "POST" else None,
            headers={
                "Content-Type": "application/json",
                "Authorization": f"Bearer {token}",
                "Idempotency-Key": attempt,
            },
        )
        reply = client.getresponse()
        return reply.status, json.loads(reply.read())
    finally:
        client.close()


class MeterTest(unittest.TestCase):
    def test_generated_token_ids_are_counted_before_decoding(self):
        class TokenIds(list):
            def numel(self):
                return len(self)

        class Token(int):
            def item(self):
                return self

        class Tokenizer:
            def decode(self, ids, *, skip_special_tokens):
                self.decoded = list(ids)
                return "answer"

        tokenizer = Tokenizer()
        totals = []
        decode = worker["decode_generated"]
        self.assertEqual(
            decode(
                tokenizer,
                TokenIds([Token(8), Token(10)]),
                10,
                4,
                lambda i, o: totals.append((i, o)),
            ),
            "answer",
        )
        self.assertEqual(tokenizer.decoded, [8])
        with self.assertRaises(worker["InvalidModelOutput"]):
            decode(
                tokenizer,
                TokenIds([Token(8)]),
                10,
                2,
                lambda i, o: totals.append((i, o)),
            )
        self.assertEqual(totals, [(4, 2), (2, 1)])

    def test_oversized_encoded_prompt_settles_without_submitting_inference(self):
        torch, transformers = MagicMock(), MagicMock()
        torch.device.return_value = "cuda:0"
        torch.cuda.get_device_name.return_value = "fixture"
        torch.version.cuda = "fixture"
        tokenizer = transformers.AutoTokenizer.from_pretrained.return_value
        encoded = tokenizer.apply_chat_template.return_value
        encoded.shape = (1, 8193)
        model = transformers.AutoModelForCausalLM.from_pretrained.return_value
        with tempfile.TemporaryDirectory() as name:
            directory = Path(name)
            load = worker["load_generator"]
            with (
                patch.dict(sys.modules, torch=torch, transformers=transformers),
                patch.dict(load.__globals__, verify_files=lambda _directory: None),
            ):
                generate, facts = load(directory)
            with worker["TicketServer"](
                0,
                generate,
                facts,
                meter_token="secret",
                usage_path=directory / "usage.sqlite",
            ) as srv:
                th = threading.Thread(target=srv.serve_forever)
                th.start()
                try:
                    path = "/v1/change-ticket-metered"
                    status, reply = send(srv.server_address, "POST", path, "secret")
                    self.assertEqual(status, 200)
                    self.assertEqual(reply["outcome"], "invalid")
                    self.assertEqual(
                        reply["usage"], {"input_tokens": 0, "output_tokens": 0}
                    )
                    self.assertIsNone(reply["answer"])
                    status, lookup = send(
                        srv.server_address, "GET", "/v1/usage/attempt-42", "secret"
                    )
                    self.assertEqual(status, 200)
                    self.assertEqual(lookup["usage"], reply["usage"])
                    self.assertEqual(lookup["outcome"], "invalid")
                    self.assertEqual(
                        send(srv.server_address, "POST", path, "secret")[0], 409
                    )
                    self.assertEqual(
                        send(srv.server_address, "POST", "/v1/change-ticket", "secret")[
                            0
                        ],
                        413,
                    )
                    self.assertEqual(tokenizer.apply_chat_template.call_count, 2)
                    encoded.to.assert_not_called()
                    model.generate.assert_not_called()
                finally:
                    srv.shutdown()
                    th.join()

    def test_restart_recovers_measured_usage_after_process_death(self):
        facts = {"model": worker["MODEL"]}
        ctx = multiprocessing.get_context("fork")
        with tempfile.TemporaryDirectory() as name:
            journal = Path(name) / "usage.sqlite"

            def serve_once(bound):
                def die_after_counting(_request, report):
                    report(21, 8)
                    os.kill(os.getpid(), signal.SIGKILL)

                with worker["TicketServer"](
                    0,
                    die_after_counting,
                    facts,
                    meter_token="secret",
                    usage_path=journal,
                ) as srv:
                    bound.send(srv.server_address)
                    srv.handle_request()

            receiver, sender = ctx.Pipe(duplex=False)
            with receiver, sender:
                process = ctx.Process(target=serve_once, args=(sender,))
                process.start()
                try:
                    self.assertTrue(receiver.poll(5))
                    address = receiver.recv()
                    with (
                        self.subTest("a second worker cannot recover a live journal"),
                        self.assertRaises(BlockingIOError),
                        worker["TicketServer"](
                            0, None, facts, meter_token="secret", usage_path=journal
                        ),
                    ):
                        pass
                    with self.assertRaises(http.client.RemoteDisconnected):
                        send(address, "POST", "/v1/change-ticket-metered", "secret")
                    process.join(5)
                    self.assertEqual(process.exitcode, -signal.SIGKILL)
                finally:
                    if process.is_alive():
                        process.kill()
                    process.join()
                    process.close()

            with worker["TicketServer"](
                0, None, facts, meter_token="secret", usage_path=journal
            ) as srv:
                th = threading.Thread(target=srv.serve_forever)
                th.start()
                try:
                    status, recovered = send(
                        srv.server_address, "GET", "/v1/usage/attempt-42", "secret"
                    )
                    self.assertEqual(status, 200)
                    self.assertEqual(recovered["outcome"], "answer_lost")
                    self.assertEqual(
                        recovered["usage"], {"input_tokens": 21, "output_tokens": 8}
                    )
                    self.assertEqual(
                        send(
                            srv.server_address,
                            "POST",
                            "/v1/change-ticket-metered",
                            "secret",
                        )[0],
                        409,
                    )
                finally:
                    srv.shutdown()
                    th.join()

    def test_invalid_is_journaled_and_attempt_replay_cannot_generate(self):
        calls = []

        def generate(req, report):
            calls.append(1)
            report(20, 7)
            if len(calls) > 1:
                raise RuntimeError("decoder failed after generating tokens")
            return "invalid output canary"

        with tempfile.TemporaryDirectory() as tmp:
            journal = Path(tmp) / "usage.sqlite"
            with worker["TicketServer"](
                0,
                generate,
                {"model": worker["MODEL"]},
                meter_token="secret",
                usage_path=journal,
            ) as srv:
                th = threading.Thread(target=srv.serve_forever)
                th.start()

                try:
                    path = "/v1/change-ticket-metered"
                    self.assertEqual(
                        send(srv.server_address, "POST", path, "wrong")[0], 401
                    )
                    self.assertEqual(
                        send(srv.server_address, "POST", path, "secret"),
                        (
                            200,
                            {
                                "outcome": "invalid",
                                "attempt_id": "attempt-42",
                                "usage": {"input_tokens": 20, "output_tokens": 7},
                                "model": worker["MODEL"],
                                "answer": None,
                            },
                        ),
                    )
                    self.assertEqual(
                        send(srv.server_address, "POST", path, "secret")[0], 409
                    )
                    self.assertEqual(
                        send(
                            srv.server_address, "GET", "/v1/usage/attempt-42", "secret"
                        )[1]["usage"]["output_tokens"],
                        7,
                    )
                    self.assertEqual(calls, [1])
                    self.assertEqual(
                        send(srv.server_address, "POST", path, "secret", "attempt-43")[
                            0
                        ],
                        503,
                    )
                    lost = send(
                        srv.server_address, "GET", "/v1/usage/attempt-43", "secret"
                    )[1]
                    self.assertEqual(lost["outcome"], "answer_lost")
                    self.assertEqual(
                        lost["usage"], {"input_tokens": 20, "output_tokens": 7}
                    )
                    self.assertNotIn(b"private-ticket", journal.read_bytes())
                    self.assertNotIn(b"invalid output canary", journal.read_bytes())
                finally:
                    srv.shutdown()
                    th.join()
