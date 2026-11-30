"""Exercise the Foundation-Sec service boundary and its cited response contract."""

import http.client
import io
import json
import runpy
import sys
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from threading import Thread
from types import SimpleNamespace
from unittest.mock import patch

WORKER = Path(__file__).resolve().parents[1] / "capabilities/change-ticket/worker.py"
WORKER_CODE = runpy.run_path(str(WORKER))
MAIN = WORKER_CODE["main"]
REQUEST = {
    "alert": {"host": "H", "service": "S", "executable": "E"},
    "tickets": [{"id": "T", "text": "Install S on H"}],
}


class WorkerServiceTests(unittest.TestCase):
    def test_cli_requires_service_port_even_with_valid_stdin(self):
        stdin = io.TextIOWrapper(io.BytesIO(json.dumps(REQUEST).encode()))
        stderr = io.StringIO()
        with (
            patch.object(sys, "argv", ["worker.py"]),
            patch.object(sys, "stdin", stdin),
            redirect_stderr(stderr),
            self.assertRaises(SystemExit) as error,
        ):
            MAIN()
        self.assertEqual(error.exception.code, 2)
        self.assertIn("--serve-port", stderr.getvalue())

    def test_device_refusal_precedes_server_and_model_loading(self):
        for available in (False, True):
            with self.subTest(cuda_available=available):
                cuda = SimpleNamespace(
                    is_available=lambda present=available: present,
                    is_bf16_supported=lambda *, including_emulation: (
                        including_emulation
                    ),
                )
                with (
                    patch.dict(sys.modules, {"torch": SimpleNamespace(cuda=cuda)}),
                    patch.object(sys, "argv", ["worker.py", "--serve-port", "34567"]),
                    self.assertRaisesRegex(RuntimeError, "BF16 CUDA"),
                ):
                    MAIN()

    def test_loopback_service_filters_requests_and_validates_replies(self):
        invalid = (
            "private-model-output",
            '{"ticket":"T","quote":"private-model-output"}',
            '{"ticket":"foreign","quote":"Install S"}',
            '{"ticket":"T","ticket":"T","quote":"Install S"}',
            '{"ticket":null,"quote":"Install S"}',
            '{"ticket":"T","quote":""}',
            WORKER_CODE["InvalidModelOutput"]("Model output did not reach EOS"),
        )
        generations = iter(
            (
                '{"ticket":"T","quote":"Install S"}',
                '{"ticket":null,"quote":null}',
                *invalid,
                RuntimeError("private-device-error"),
            )
        )

        def generate(request):
            self.assertEqual(request.alert.host, "H")
            result = next(generations)
            if isinstance(result, Exception):
                raise result
            return result

        stdout, stderr = io.StringIO(), io.StringIO()
        server_type = WORKER_CODE["TicketServer"]
        execution = {"device": "cuda:0", "gpu": "controlled test metadata"}
        with (
            redirect_stdout(stdout),
            redirect_stderr(stderr),
            server_type(0, generate, execution) as srv,
        ):
            self.assertEqual(srv.server_address[0], "127.0.0.1")
            loop = Thread(target=srv.serve_forever)
            loop.start()
            try:

                def post(path="/v1/change-ticket", data=None, headers=None):
                    client = http.client.HTTPConnection(*srv.server_address, timeout=5)
                    try:
                        client.request(
                            "POST",
                            path,
                            body=json.dumps(REQUEST).encode() if data is None else data,
                            headers={"Content-Type": "application/json"}
                            | (headers or {}),
                        )
                        reply = client.getresponse()
                        return reply.status, json.loads(reply.read())
                    finally:
                        client.close()

                self.assertEqual(post(path="/v1/private-wrong-route")[0], 404)
                self.assertEqual(post(headers={"Content-Type": "text/plain"})[0], 415)
                self.assertEqual(post(data=b"{" + b"x" * 65536)[0], 413)
                self.assertEqual(post(data=b'{"private-bad-json"')[0], 400)
                self.assertEqual(post(data=b"{}")[0], 400)
                self.assertEqual(post(headers={"Transfer-Encoding": "chunked"})[0], 400)
                self.assertEqual(post(headers={"Content-Length": "-1"})[0], 400)
                repeated = REQUEST | {"tickets": REQUEST["tickets"] * 2}
                self.assertEqual(post(data=json.dumps(repeated).encode())[0], 400)
                self.assertEqual(
                    post(),
                    (
                        200,
                        {
                            "nomination": {"ticket": "T", "quote": "Install S"},
                            "execution": execution,
                        },
                    ),
                )
                self.assertEqual(
                    post(),
                    (
                        200,
                        {
                            "nomination": {"ticket": None, "quote": None},
                            "execution": execution,
                        },
                    ),
                )
                for _ in invalid:
                    status, body = post()
                    self.assertEqual(status, 422)
                    self.assertNotIn("private-", json.dumps(body))
                self.assertEqual(post()[0], 503)
            finally:
                srv.shutdown()
                loop.join()
        for value in ("private-", "Install S", '"tickets"'):
            self.assertNotIn(value, stdout.getvalue() + stderr.getvalue())
