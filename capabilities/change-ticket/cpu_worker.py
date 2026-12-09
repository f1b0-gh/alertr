"""Serve the pinned Foundation-Sec GGUF to Costr on a reserved CPU worker."""

import argparse
import contextlib
import ctypes
import hashlib
import ipaddress
import json
import logging
import math
import os
import re
import resource
import socket
import ssl
import stat
import sys
import threading
import time
from http.server import ThreadingHTTPServer
from pathlib import Path

from worker import (
    MAX_REQUEST_BYTES,
    InvalidModelOutput,
    RequestTooLarge,
    TicketHandler,
    decode_answer,
)

ROOT = Path(__file__).parent
PROFILE = json.loads((ROOT / "cpu-profile.json").read_bytes())
MAX_INPUT = 8192
MAX_OUTPUT = 192


def checked_digest(stream, expected):
    if hashlib.file_digest(stream, "sha256").hexdigest() != expected:
        raise ValueError("Artifact digest mismatch")
    stream.seek(0)


def load_generator(model_file: Path, threads: int, *, device="cpu"):
    """Return a serialized-use generator. The optional CUDA mode is for paired offline trials."""
    if device not in ("cpu", "cuda") or not 1 <= threads <= 256:
        raise ValueError("Invalid inference placement")
    with (ROOT / "prompt.txt").open("rb") as stream:
        checked_digest(stream, PROFILE["prompt_sha256"])
        prompt = stream.read().decode().strip()
    with model_file.open("rb") as weights:
        checked_digest(weights, PROFILE["gguf_sha256"])
        import llama_cpp as ll
        from llama_cpp import llama_cpp as native

        commit = native._lib.ggml_commit
        commit.restype = ctypes.c_char_p
        actual = commit().decode("ascii")
        if ll.__version__ != "0.3.16" or actual != PROFILE["engine_revision"]:
            raise ValueError("Incompatible llama.cpp engine revision")

        # Observe startup placement inside the native logger without forwarding arbitrary diagnostics.
        placement = {"cuda": False, "all_layers": False}

        @ll.llama_log_callback
        def observe(level, line, user_data):
            if b"using device CUDA0 (" in line:
                placement["cuda"] = True
            match = re.search(rb"offloaded ([0-9]+)/([0-9]+) layers to GPU", line)
            if match:
                placement["all_layers"] = match[1] == match[2] and int(match[1]) > 0

        ll.llama_log_set(observe, None)
        gpu = device == "cuda"
        try:
            # /proc/self/fd keeps the verified Linux inode bound across path replacement.
            model = ll.Llama(
                model_path=f"/proc/self/fd/{weights.fileno()}",
                n_ctx=MAX_INPUT + MAX_OUTPUT,
                n_batch=128,
                n_ubatch=128,
                n_threads=threads,
                n_threads_batch=threads,
                seed=0,
                n_gpu_layers=-1 if gpu else 0,
                offload_kqv=gpu,
                op_offload=gpu,
                verbose=False,
            )
        finally:
            # Restore the binding's permanent callback. Never forward prompt/decoder diagnostics.
            from llama_cpp import _logger

            _logger.logger.setLevel(logging.CRITICAL + 1)
            ll.llama_log_set(_logger.llama_log_callback, None)
        if gpu and not (placement["cuda"] and placement["all_layers"]):
            raise RuntimeError("Full CUDA layer placement required")
        if not gpu and ll.llama_supports_gpu_offload():
            raise RuntimeError("A CPU-only llama.cpp engine is required")

    return make_generator(model, ll, prompt)


def make_generator(model, ll, prompt):
    def generate(payload: str, deadline: float):
        if not math.isfinite(deadline) or time.monotonic() >= deadline:
            raise TimeoutError()
        if len(payload.encode()) > MAX_REQUEST_BYTES:
            raise RequestTooLarge()
        # Foundation-Sec's pinned chat_template.jinja adds these literal role markers and no BOS.
        chat = f"<|system|>\n{prompt}\n<|user|>\n{payload}\n<|assistant|>\n"
        tokens = model.tokenize(chat.encode(), add_bos=False, special=True)
        if len(tokens) > MAX_INPUT:
            raise RequestTooLarge()

        @ll.ggml_abort_callback
        def expired(_):
            return time.monotonic() >= deadline

        ll.llama_set_abort_callback(model.ctx, expired, None)
        output = []
        try:
            model.reset()  # Recompute the complete prompt for each billable attempt.
            with contextlib.closing(
                model.generate(tokens, temp=0.0, repeat_penalty=1.0)
            ) as samples:
                for token in samples:
                    if time.monotonic() >= deadline:
                        raise TimeoutError()
                    if token == model.token_eos():
                        try:
                            text = model.detokenize(output, special=True).decode(
                                "utf-8"
                            )
                        except UnicodeDecodeError:
                            text = ""  # Measured invalid terminal output.
                        return text, len(tokens), len(output) + 1, True
                    output.append(token)
                    if len(output) == MAX_OUTPUT:
                        return "", len(tokens), len(output), False
            raise RuntimeError("Token stream interrupted")
        except RuntimeError:
            if time.monotonic() >= deadline:
                raise TimeoutError() from None
            raise
        finally:
            # The native context must never retain a pointer to a collected Python callback.
            ll.llama_set_abort_callback(model.ctx, ll.ggml_abort_callback(), None)
            ll.llama_kv_self_clear(model.ctx)
            model.reset()

    return generate


def summary(**fields):
    # Linux ru_maxrss uses KiB. Only constants, timings, counts and opaque hashes enter these logs.
    fields["peak_rss_bytes"] = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss * 1024
    print(json.dumps(fields, separators=(",", ":")), file=sys.stderr, flush=True)


class CPUHandler(TicketHandler):
    def setup(self):
        self.deadline = time.monotonic() + self.server.deadline_seconds
        self.queue_ms = None
        self.attempt_sha256 = None
        self.outcome = "rejected"
        super().setup()

    def handle(self):
        # Cut off slow TLS handshakes, headers and bodies even if bytes keep trickling in.
        def stop_reading():
            with contextlib.suppress(OSError):
                self.connection.shutdown(socket.SHUT_RD)

        self.read_timer = threading.Timer(
            min(10, self.server.deadline_seconds), stop_reading
        )
        self.read_timer.start()
        try:
            super().handle()
        finally:
            self.read_timer.cancel()

    def do_GET(self):
        self.send_error(404)

    def end_headers(self):
        if self.queue_ms is not None:
            self.send_header("Server-Timing", f"queue;dur={self.queue_ms:.3f}")
        super().end_headers()

    def do_POST(self):
        if self.path != "/v1/change-ticket-metered":
            return self.send_error(404)
        if not self.authorized():
            return
        attempts = self.headers.get_all("Idempotency-Key", [])
        if len(attempts) != 1 or not re.fullmatch(
            r"[A-Za-z0-9._-]{1,128}", attempts[0]
        ):
            return self.send_error(400)
        attempt = attempts[0]
        self.attempt_sha256 = hashlib.sha256(attempt.encode()).hexdigest()
        request = self.read_ticket_request()
        if request is None:
            return
        self.read_timer.cancel()
        start = time.monotonic()
        if not self.server.admission.acquire(blocking=False):
            self.queue_ms = 0.0
            return self.send_error(503)
        try:
            held = self.server.engine.acquire(timeout=max(0.0, self.deadline - start))
            self.queue_ms = round((time.monotonic() - start) * 1000, 3)
            if not held:
                self.outcome = "timeout"
                return self.send_error(504)
            try:
                return self.infer(attempt, request)
            finally:
                self.server.engine.release()
        finally:
            self.server.admission.release()

    def infer(self, attempt, request):
        try:
            if time.monotonic() >= self.deadline:
                raise TimeoutError()
            print(
                json.dumps({"event": "start", "attempt_sha256": self.attempt_sha256}),
                file=sys.stderr,
                flush=True,
            )
            text, inputs, outputs, ended = self.server.generate(
                request.model_dump_json(), self.deadline
            )
            if not ended:
                raise InvalidModelOutput()
            nomination = decode_answer(text, {t.id: t.text for t in request.tickets})
            answer = {"nomination": nomination.model_dump(), "execution": PROFILE}
            self.outcome = "ok"
        except RequestTooLarge:
            inputs, outputs, answer, self.outcome = 0, 0, None, "invalid"
        except InvalidModelOutput:
            answer, self.outcome = None, "invalid"
        except TimeoutError:
            self.outcome = "timeout"
            return self.send_error(504)
        except Exception:  # noqa: BLE001 - decoder exceptions can contain ticket text.
            self.outcome = "unavailable"
            return self.send_error(503)
        status = 200
        if time.monotonic() >= self.deadline:
            # Completed native work has known usage even when its answer arrives too late.
            status, answer, self.outcome = 504, None, "timeout"
        self.reply(
            status,
            json.dumps(
                {
                    "attempt_id": attempt,
                    "model": PROFILE["model"],
                    "answer": answer,
                    "outcome": self.outcome,
                    "usage": {"input_tokens": inputs, "output_tokens": outputs},
                }
            ),
        )

    def reply(self, status, body):
        if self.attempt_sha256 is not None:
            summary(
                event="attempt",
                attempt_sha256=self.attempt_sha256,
                status=status,
                outcome=self.outcome,
                queue_ms=self.queue_ms,
            )
        super().reply(status, body)


class CPUServer(ThreadingHTTPServer):
    def __init__(self, address, token, generate, queue_size=2, timeout=150):
        if not 0 <= queue_size <= 64 or not 0 < timeout <= 175:
            raise ValueError("Invalid queue size or deadline")
        self.meter_token = token
        self.generate = generate
        self.deadline_seconds = timeout
        self.admission = threading.BoundedSemaphore(queue_size + 1)
        self.engine = threading.Lock()
        # Reserve a few bounded readers so a saturated queue can answer 503 immediately.
        self.connections = threading.BoundedSemaphore(queue_size + 5)
        super().__init__(address, CPUHandler)

    def process_request(self, request, client_address):
        if not self.connections.acquire(blocking=False):
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except BaseException:
            self.connections.release()
            raise

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self.connections.release()

    def handle_error(self, request, client_address):
        # Client disconnects and inference exceptions can carry sensitive fields.
        pass


def read_credential(path):
    with path.open("rb") as f:
        info = os.fstat(f.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_mode & 0o037:
            raise ValueError("Private worker credential required")
        token = f.read(4098).decode("ascii").removesuffix("\n")
    if not re.fullmatch(r"[!-~]{1,4096}", token):
        raise ValueError("Invalid worker credential")
    return token


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--model-file", required=True, type=Path)
    parser.add_argument("--meter-token-file", required=True, type=Path)
    parser.add_argument("--listen", default="127.0.0.1")
    parser.add_argument("--serve-port", type=int, default=8765)
    parser.add_argument("--threads", type=int, default=4)
    parser.add_argument("--queue-size", type=int, default=2)
    parser.add_argument("--timeout-seconds", type=int, default=150)
    parser.add_argument("--tls-cert-file", type=Path)
    parser.add_argument("--tls-key-file", type=Path)
    args = parser.parse_args()
    tls = None
    if args.tls_cert_file or args.tls_key_file:
        if not (args.tls_cert_file and args.tls_key_file):
            parser.error("Both TLS certificate and key are required")
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls.minimum_version = ssl.TLSVersion.TLSv1_2
        tls.load_cert_chain(args.tls_cert_file, args.tls_key_file)
    elif not ipaddress.IPv4Address(args.listen).is_loopback:
        parser.error("TLS required outside IPv4 loopback")
    token = read_credential(args.meter_token_file)
    start = time.monotonic()
    generate = load_generator(args.model_file, args.threads)
    with CPUServer(
        (args.listen, args.serve_port),
        token,
        generate,
        args.queue_size,
        args.timeout_seconds,
    ) as server:
        if tls:
            server.socket = tls.wrap_socket(
                server.socket, server_side=True, do_handshake_on_connect=False
            )
        summary(event="ready", load_ms=round((time.monotonic() - start) * 1000, 3))
        server.serve_forever()


if __name__ == "__main__":
    try:
        main()
    except Exception:  # noqa: BLE001 - startup errors can include secret paths or values.
        print("CPU change-ticket service unavailable", file=sys.stderr)
        sys.exit(69)
