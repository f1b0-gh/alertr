"""Audit the exact historical prompt-token sequences with the worker image's GGUF tokenizer."""

import argparse
import hashlib
import json
import sys
import time
from pathlib import Path


class Captured(Exception):
    pass


def run(args):
    sys.path.insert(0, str(args.worker_dir.resolve(strict=True)))
    import cpu_worker
    import llama_cpp

    prompt_bytes = (args.worker_dir / "prompt.txt").read_bytes()
    if hashlib.sha256(prompt_bytes).hexdigest() != cpu_worker.PROFILE["prompt_sha256"]:
        raise ValueError("Unexpected system prompt")
    raw = sys.stdin.buffer.read()
    if (
        hashlib.sha256(raw).hexdigest()
        != "b6c2fbb6f387bea94eec05463add45229cbca93e764cc273b996597e1b67feea"
    ):
        raise ValueError("Unexpected blinded inputs")
    with args.model_file.open("rb") as f:
        cpu_worker.checked_digest(f, cpu_worker.PROFILE["gguf_sha256"])
        model = llama_cpp.Llama(
            model_path=f"/proc/self/fd/{f.fileno()}", vocab_only=True, verbose=False
        )

    class Capture:
        def tokenize(self, *a, **kw):
            tokens = model.tokenize(*a, **kw)
            self.sha = hashlib.sha256(
                json.dumps(tokens, separators=(",", ":")).encode()
            ).hexdigest()
            self.count = len(tokens)
            raise Captured

    capture = Capture()
    generate = cpu_worker.make_generator(
        capture, llama_cpp, prompt_bytes.decode().strip()
    )
    rows = {}
    for line in raw.splitlines():
        row = json.loads(line)
        content = json.dumps(
            row["packet"], sort_keys=True, ensure_ascii=False, separators=(",", ":")
        )
        try:
            generate(content, time.monotonic() + 10)
        except Captured:
            rows[row["id"]] = {
                "prompt_ids_sha256": capture.sha,
                "input_tokens": capture.count,
            }
        else:
            raise RuntimeError("No prompt-token observation")
    return rows


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--worker-dir", required=True, type=Path)
    parser.add_argument("--model-file", required=True, type=Path)
    print(json.dumps(run(parser.parse_args()), sort_keys=True))
