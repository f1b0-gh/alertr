"""Serve the WASI executor’s change-ticket requests on a native CUDA worker."""
# /// script
# requires-python = ">=3.12,<3.13"
# dependencies = [
#   "pydantic==2.12.5", "torch==2.10.0+cu128", "transformers==4.57.6",
#   "accelerate==1.12.0", "bitsandbytes==0.49.2", "safetensors==0.8.0",
#   "tokenizers==0.22.2",
# ]
# [tool.uv.sources]
# torch = { index = "pytorch-cu128" }
# [[tool.uv.index]]
# name = "pytorch-cu128"
# url = "https://download.pytorch.org/whl/cu128"
# explicit = true
# ///

import argparse
import contextlib
import fcntl
import hashlib
import hmac
import json
import os
import re
import sqlite3
import stat
import sys
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

from pydantic import BaseModel, ConfigDict, Field

MODEL = "fdtn-ai/Foundation-Sec-1.1-8B-Instruct"
REVISION = "243b27655e01c87cc04fdb88632be7cd9e55ac1f"
PROMPT_HASH = "04982db7a9e4e0f30b4941121aae7f0bb671ad71c92a05d1f1e4b3980dc60f35"
MAX_REQUEST_BYTES = 64 * 1024
# SHA-256 of the filename/digest pairs for the sealed active tokenizer, model and generation files.
MANIFEST_HASH = "e97daab11e6d6fca0d4b229298ace3bce2b87670256b92896170b8f652cdff0f"
MODEL_FILES = (
    "chat_template.jinja",
    "config.json",
    "generation_config.json",
    "model-00001-of-00004.safetensors",
    "model-00002-of-00004.safetensors",
    "model-00003-of-00004.safetensors",
    "model-00004-of-00004.safetensors",
    "model.safetensors.index.json",
    "special_tokens_map.json",
    "tokenizer.json",
    "tokenizer_config.json",
)


class Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, hide_input_in_errors=True)


class Alert(Strict):
    host: str = Field(min_length=1, max_length=1024)
    service: str = Field(min_length=1, max_length=1024)
    executable: str = Field(min_length=1, max_length=4096)


class Ticket(Strict):
    id: str = Field(min_length=1, max_length=256)
    text: str = Field(min_length=1, max_length=8192)


class Request(Strict):
    alert: Alert
    tickets: list[Ticket] = Field(min_length=1, max_length=16)


class Answer(Strict):
    ticket: str | None
    quote: str | None


class InvalidModelOutput(ValueError):
    """Generation reached an invalid terminal result."""


def unique_fields(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("Repeated JSON key")
    return result


def decode_answer(text, tickets):
    body = text.strip()
    fence = re.fullmatch(r"```json\r?\n(.+?)\r?\n```", body, re.DOTALL)
    try:
        answer = Answer.model_validate(
            json.loads(fence[1] if fence else body, object_pairs_hook=unique_fields)
        )
    except (ValueError, RecursionError):
        raise InvalidModelOutput("Invalid model response format") from None
    if answer.ticket is None and answer.quote is None:
        return answer
    if (
        answer.ticket not in tickets
        or not answer.quote
        or not answer.quote.strip()
        or answer.quote not in tickets[answer.ticket]
    ):
        raise InvalidModelOutput("Model returned an ungrounded citation")
    return answer


def verify_files(directory):
    pins = {}
    for name in MODEL_FILES:
        with (directory / name).open("rb") as src:
            pins[name] = hashlib.file_digest(src, "sha256").hexdigest()
    canonical = json.dumps(pins, sort_keys=True, separators=(",", ":")).encode()
    if hashlib.sha256(canonical).hexdigest() != MANIFEST_HASH:
        raise ValueError("Checkpoint files differ from the frozen model revision")
    # Transformers recognizes additional optional files by name. Keep the load set closed.
    permitted = set(MODEL_FILES) | {
        "README.md",
        "LICENSE_APACHE2.md",
        "LICENSE_LLAMA31.md",
        "NOTICE.md",
        ".gitattributes",
        ".cache",
    }
    if any(entry.name not in permitted for entry in directory.iterdir()):
        raise ValueError("Checkpoint directory has additional unpinned entries")


def load_generator(model_dir):
    import torch

    if not torch.cuda.is_available() or not torch.cuda.is_bf16_supported(
        including_emulation=False
    ):
        raise RuntimeError("BF16 CUDA device required")
    from transformers import (
        AutoModelForCausalLM,
        AutoTokenizer,
        BitsAndBytesConfig,
        GenerationConfig,
    )

    if model_dir is None:
        from huggingface_hub import snapshot_download

        model_dir = Path(
            snapshot_download(MODEL, revision=REVISION, local_files_only=True)
        )
    verify_files(model_dir)
    prompt = Path(__file__).with_name("prompt.txt").read_bytes()
    if hashlib.sha256(prompt).hexdigest() != PROMPT_HASH:
        raise ValueError("Change-ticket prompt digest mismatch")
    tokenizer = AutoTokenizer.from_pretrained(model_dir, local_files_only=True)
    device = torch.device("cuda:0")
    quant = BitsAndBytesConfig(
        load_in_4bit=True,
        bnb_4bit_quant_type="nf4",
        bnb_4bit_use_double_quant=True,
        bnb_4bit_compute_dtype=torch.bfloat16,
    )
    model = AutoModelForCausalLM.from_pretrained(
        model_dir,
        local_files_only=True,
        use_safetensors=True,
        dtype=torch.bfloat16,
        device_map={"": device},
        quantization_config=quant,
        attn_implementation="sdpa",
    )
    model.eval().requires_grad_(False)
    if any(p.device != device for p in model.parameters()) or any(
        b.device != device for b in model.buffers()
    ):
        raise RuntimeError("Model weights or buffers are outside CUDA")
    eos = tokenizer.eos_token_id
    config = GenerationConfig(
        max_new_tokens=192,
        do_sample=False,
        num_beams=1,
        eos_token_id=eos,
        pad_token_id=eos,
    )
    facts = {
        "model": MODEL,
        "revision": REVISION,
        "device": str(device),
        "gpu": torch.cuda.get_device_name(device),
        "cuda": torch.version.cuda,
        "weight_updates": 0,
        "prompt_sha256": PROMPT_HASH,
    }
    print(json.dumps(facts), file=sys.stderr)

    def generate(request, report=None):
        inputs = tokenizer.apply_chat_template(
            [
                {"role": "system", "content": prompt.decode().strip()},
                {"role": "user", "content": request.model_dump_json()},
            ],
            tokenize=True,
            add_generation_prompt=True,
            return_tensors="pt",
        )
        if inputs.shape[1] > 8192:
            raise RequestTooLarge("Encoded request exceeds the worker token budget")
        ids = inputs.to(device)
        with torch.inference_mode():
            generated = model.generate(
                input_ids=ids,
                attention_mask=torch.ones_like(ids),
                generation_config=config,
                use_model_defaults=False,
            )[0, ids.shape[1] :]
        return decode_generated(tokenizer, generated, eos, ids.shape[1], report)

    return generate, facts


class RequestTooLarge(ValueError):
    """The request exceeds a transport or model input limit."""


def decode_generated(tokenizer, generated, eos, input_count, report):
    # Includes the chat template, generation prompt and every sampled token (including EOS).
    if report is not None:
        report(input_count, generated.numel())
    if generated.numel() == 0 or generated[-1].item() != eos:
        raise InvalidModelOutput("Model output did not reach EOS")
    return tokenizer.decode(generated[:-1], skip_special_tokens=False)


def parse_request(data):
    if len(data) > MAX_REQUEST_BYTES:
        raise RequestTooLarge("Change-ticket request exceeds input budget")
    request = Request.model_validate(json.loads(data, object_pairs_hook=unique_fields))
    if len({t.id for t in request.tickets}) != len(request.tickets):
        raise ValueError("Repeated candidate ticket ID")
    return request


def nominate(request, generate):
    return decode_answer(generate(request), {t.id: t.text for t in request.tickets})


class TicketHandler(BaseHTTPRequestHandler):
    timeout = 10

    def log_message(self, format, *args):
        # The request line can contain sensitive data, even on a rejected path.
        return

    def reply(self, status, body):
        data = body.encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(data)

    def send_error(self, code, message=None, explain=None):
        self.reply(code, json.dumps({"error": self.responses[code][0]}))

    def authorized(self):
        token = self.server.meter_token
        if token is None:
            self.send_error(404)
            return False
        headers = self.headers.get_all("Authorization", [])
        if len(headers) != 1 or not hmac.compare_digest(
            headers[0].encode(), b"Bearer " + token.encode()
        ):
            self.send_error(401)
            return False
        return True

    def do_GET(self):
        match = re.fullmatch(r"/v1/usage/([A-Za-z0-9._-]{1,128})", self.path)
        if match is None:
            return self.send_error(404)
        if not self.authorized():
            return
        attempt = match.group(1)
        with contextlib.closing(sqlite3.connect(self.server.usage_path)) as db:
            row = db.execute(
                "SELECT input_tokens,output_tokens,outcome FROM attempts WHERE id=?",
                (attempt,),
            ).fetchone()
        if row is None:
            return self.send_error(404)
        usage = (
            None
            if row[0] is None
            else {"input_tokens": row[0], "output_tokens": row[1]}
        )
        self.reply(
            200,
            json.dumps(
                {
                    "attempt_id": attempt,
                    "model": MODEL,
                    "usage": usage,
                    "outcome": row[2],
                }
            ),
        )

    def read_ticket_request(self):
        if self.headers.get_content_type() != "application/json":
            return self.send_error(415)
        lengths = self.headers.get_all("Content-Length", [])
        if (
            self.headers.get("Transfer-Encoding") is not None
            or len(lengths) != 1
            or not re.fullmatch(r"[0-9]+", lengths[0])
        ):
            return self.send_error(400)
        digits = lengths[0].lstrip("0") or "0"
        if len(digits) > len(str(MAX_REQUEST_BYTES)) or int(digits) > MAX_REQUEST_BYTES:
            return self.send_error(413)
        size = int(digits)
        data = self.rfile.read(size)
        if len(data) != size:
            return self.send_error(400)
        try:
            return parse_request(data)
        except (ValueError, RecursionError):
            return self.send_error(400)

    def do_POST(self):
        metered = self.path == "/v1/change-ticket-metered"
        if metered:
            if not self.authorized():
                return
            ids = self.headers.get_all("Idempotency-Key", [])
            if len(ids) != 1 or not re.fullmatch(r"[A-Za-z0-9._-]{1,128}", ids[0]):
                return self.send_error(400)
        elif self.path != "/v1/change-ticket":
            return self.send_error(404)
        request = self.read_ticket_request()
        if request is None:
            return
        if metered:
            return self.metered(request, ids[0])
        try:
            answer = nominate(request, self.server.generate)
        except RequestTooLarge:
            return self.send_error(413)
        except InvalidModelOutput:
            return self.send_error(422)
        except Exception:  # noqa: BLE001
            # Native inference libraries can put request contents in arbitrary exceptions.
            return self.send_error(503)
        self.reply(
            200,
            json.dumps(
                {"nomination": answer.model_dump(), "execution": self.server.execution}
            ),
        )

    def metered(self, request, attempt):
        # Commit before the device call. A disconnected client or worker restart cannot regenerate it.
        with contextlib.closing(sqlite3.connect(self.server.usage_path)) as db:
            try:
                with db:
                    db.execute(
                        "INSERT INTO attempts(id,outcome) VALUES(?, 'pending')",
                        (attempt,),
                    )
            except sqlite3.IntegrityError:
                return self.send_error(409)

            def report(inputs, outputs):
                with db:
                    db.execute(
                        "UPDATE attempts SET input_tokens=?,output_tokens=? WHERE id=?",
                        (inputs, outputs, attempt),
                    )

            try:
                text = self.server.generate(request, report)
                nomination = decode_answer(
                    text, {t.id: t.text for t in request.tickets}
                )
                answer = {
                    "nomination": nomination.model_dump(),
                    "execution": self.server.execution,
                }
                outcome = "ok"
            except RequestTooLarge:
                # The encoded prompt was rejected before transfer to the device.
                # Commit zero submitted tokens together with the outcome below.
                db.execute(
                    "UPDATE attempts SET input_tokens=0,output_tokens=0 WHERE id=?",
                    (attempt,),
                )
                answer, outcome = None, "invalid"
            except InvalidModelOutput:
                answer, outcome = None, "invalid"
            except Exception:  # noqa: BLE001 - shield the protocol from device and decoder errors.
                # The generating handler has unwound; no successful reply can follow.
                with db:
                    db.execute(
                        "UPDATE attempts SET outcome='answer_lost' WHERE id=? AND input_tokens IS NOT NULL",
                        (attempt,),
                    )
                return self.send_error(503)
            with db:
                db.execute(
                    "UPDATE attempts SET outcome=? WHERE id=?", (outcome, attempt)
                )
                inputs, outputs = db.execute(
                    "SELECT input_tokens,output_tokens FROM attempts WHERE id=?",
                    (attempt,),
                ).fetchone()
        if inputs is None:
            return self.send_error(503)
        self.reply(
            200,
            json.dumps(
                {
                    "attempt_id": attempt,
                    "answer": answer,
                    "outcome": outcome,
                    "model": MODEL,
                    "usage": {"input_tokens": inputs, "output_tokens": outputs},
                }
            ),
        )


class TicketServer(HTTPServer):
    def __init__(self, port, generate, execution, *, meter_token=None, usage_path=None):
        if (meter_token is None) != (usage_path is None):
            raise ValueError("Both a meter credential and a usage journal are required")
        self.meter_token, self.usage_path = meter_token, usage_path
        self.generate = generate
        self.execution = execution
        self._resources = contextlib.ExitStack()
        with self._resources as opening:
            if usage_path is not None:
                fd = os.open(usage_path, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
                journal = opening.enter_context(os.fdopen(fd, "r+b"))
                info = os.fstat(journal.fileno())
                if not stat.S_ISREG(info.st_mode) or info.st_mode & 0o077:
                    raise ValueError("Private usage journal required")
                fcntl.flock(journal, fcntl.LOCK_EX | fcntl.LOCK_NB)
                with contextlib.closing(sqlite3.connect(usage_path)) as db, db:
                    db.execute(
                        "CREATE TABLE IF NOT EXISTS attempts(id TEXT PRIMARY KEY, input_tokens INTEGER, output_tokens INTEGER, outcome TEXT NOT NULL)"
                    )
                    # The prior owner has exited. Measured calls can settle even if decoding died.
                    db.execute(
                        "UPDATE attempts SET outcome='answer_lost' WHERE outcome='pending' "
                        "AND input_tokens IS NOT NULL AND output_tokens IS NOT NULL"
                    )
            super().__init__(("127.0.0.1", port), TicketHandler)
            self._resources = opening.pop_all()

    def server_close(self):
        try:
            super().server_close()
        finally:
            self._resources.close()

    def handle_error(self, request, client_address):
        print("Change-ticket HTTP connection failed", file=sys.stderr)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--model-dir",
        type=Path,
        help="Local snapshot directory for the pinned model revision",
    )
    parser.add_argument(
        "--serve-port",
        type=int,
        required=True,
        help="Listen on this IPv4 loopback port",
    )
    parser.add_argument(
        "--meter-token-file", type=Path, help="Private Costr worker credential"
    )
    parser.add_argument(
        "--usage-journal", type=Path, help="Private SQLite usage journal"
    )
    args = parser.parse_args()
    meter_token = None
    if args.meter_token_file is not None:
        with args.meter_token_file.open("rb") as f:
            info = os.fstat(f.fileno())
            if not stat.S_ISREG(info.st_mode) or info.st_mode & 0o077:
                parser.error("Private regular meter token file required")
            meter_token = f.read(4097).decode("ascii").rstrip("\n")
        if not re.fullmatch(r"[!-~]{1,4096}", meter_token):
            parser.error("Invalid meter token")
    if (args.usage_journal is None) != (meter_token is None):
        parser.error("--usage-journal and --meter-token-file must be used together")
    if not 1 <= args.serve_port <= 65535:
        parser.error("--serve-port must be between 1 and 65535")
    generate, execution = load_generator(args.model_dir)
    with TicketServer(
        args.serve_port,
        generate,
        execution,
        meter_token=meter_token,
        usage_path=args.usage_journal,
    ) as service:
        service.serve_forever()
    return 0


if __name__ == "__main__":
    try:
        status = main()
    except Exception:  # noqa: BLE001
        # Keep model, driver and parser diagnostics out of operator logs.
        print("Change-ticket service unavailable", file=sys.stderr)
        status = 69
    sys.exit(status)
