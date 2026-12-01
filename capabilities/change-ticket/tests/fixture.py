"""Expose the GPU worker's real handler and citation parser to the Rust qualifier."""
import json
import runpy
import sys
from pathlib import Path

worker = runpy.run_path(str(Path(__file__).resolve().parents[1] / "worker.py"))


def serve(log):
    answers = iter([
        '{"ticket":"T1","quote":"scheduled service"}',
        '{"ticket":null,"quote":null}',
        '{"ticket":"T999","quote":"wrong"}',
    ])
    execution = {
        "device": "cuda:0", "gpu": "controlled fixture", "cuda": "fixture",
        "model": worker["MODEL"], "revision": worker["REVISION"],
        "weight_updates": 0, "prompt_sha256": worker["PROMPT_HASH"],
    }

    def generate(request):
        with log.open("a", encoding="utf-8") as stream:
            print(request.model_dump_json(), file=stream)
        try:
            return next(answers)
        except StopIteration:
            raise RuntimeError("controlled GPU service failure") from None

    with worker["TicketServer"](0, generate, execution) as server:
        print(json.dumps({"port": server.server_port, "execution": execution}), flush=True)
        server.serve_forever()


def decode(path):
    statuses = []
    for case in json.loads(path.read_bytes()):
        try:
            answer = worker["decode_answer"](case["text"], case["tickets"])
        except worker["InvalidModelOutput"]:
            statuses.append("invalid")
        else:
            statuses.append("abstained" if answer.ticket is None else "verbatim_nomination")
    print(json.dumps(statuses))


if __name__ == "__main__":
    {"serve": serve, "decode": decode}[sys.argv[1]](Path(sys.argv[2]))
