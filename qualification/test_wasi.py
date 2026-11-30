"""Run the pinned WASI guest against the real HTTP handler and controlled answers."""

import argparse
import hashlib
import json
import runpy
import sys
import tempfile
from pathlib import Path
from threading import Thread

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from assess import Ticket, ticket_result
from wasi_executor import load_executor


def verify(actual, expected):
    if actual != expected:
        raise ValueError(
            f"WASI qualification expected {expected!r}, received {actual!r}"
        )


def qualify(runtime, component):
    worker = runpy.run_path(str(ROOT / "capabilities/change-ticket/worker.py"))
    execution = {
        "device": "cuda:0",
        "gpu": "controlled fixture",
        "cuda": "fixture",
        "model": worker["MODEL"],
        "revision": worker["REVISION"],
        "weight_updates": 0,
        "prompt_sha256": worker["PROMPT_HASH"],
    }
    facts = {"host": "FILE-01", "service": "Updater", "executable": "update.exe"}
    ticket = Ticket(
        id="T1",
        revision="v3",
        text="Install the scheduled service.",
        tenant="acme",
        site_id="north",
        available_at="2025-05-12T09:00:00Z",
    )
    inputs = []
    replies = iter(
        [
            '{"ticket":"T1","quote":"scheduled service"}',
            '{"ticket":null,"quote":null}',
            '{"ticket":"T999","quote":"wrong"}',
        ]
    )

    def controlled_generation(request):
        inputs.append(request.model_dump())
        try:
            return next(replies)
        except StopIteration:
            raise RuntimeError("controlled GPU service failure") from None

    with (
        worker["TicketServer"](0, controlled_generation, execution) as server,
        tempfile.TemporaryDirectory() as tmp,
    ):
        thread = Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            path = Path(tmp) / "executor.json"
            path.write_text('{"enabled":false}')
            for executor in (load_executor(None), load_executor(path)):
                verify(
                    ticket_result(executor, facts, [ticket], 30)["status"], "disabled"
                )
            config = {
                "enabled": True,
                "endpoint": f"http://127.0.0.1:{server.server_port}/v1/change-ticket",
            }
            for key, file in (("runtime", runtime), ("component", component)):
                config[key] = str(file.resolve(strict=True))
                with file.open("rb") as stream:
                    config[key + "_sha256"] = hashlib.file_digest(
                        stream, "sha256"
                    ).hexdigest()
            path.write_text(json.dumps(config))
            executor = load_executor(path)
            verify(ticket_result(executor, facts, [], 30)["status"], "inapplicable")
            bad_pin = executor.model_copy(update={"component_sha256": "0" * 64})
            verify(ticket_result(bad_pin, facts, [ticket], 30)["status"], "unavailable")
            verify(inputs, [])
            statuses = []
            for expected in ("suggested", "abstained", "invalid", "unavailable"):
                result = ticket_result(executor, facts, [ticket], 60)
                verify(result["status"], expected)
                if expected in ("suggested", "abstained"):
                    verify(result["execution"], execution)
                if expected == "suggested":
                    verify(
                        result["possible_related_change"]["quote"], "scheduled service"
                    )
                statuses.append(expected)
            expected_request = {
                "alert": facts,
                "tickets": [{"id": ticket.id, "text": ticket.text}],
            }
            verify(inputs, [expected_request] * 4)
            return {
                "runtime_sha256": config["runtime_sha256"],
                "component_sha256": config["component_sha256"],
                "eligible_requests_received": len(inputs),
                "disabled_requests": 0,
                "statuses": statuses,
                "model_generations": 0,
                "response_source": "controlled transport fixture",
            }
        finally:
            server.shutdown()
            thread.join()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--runtime", required=True, type=Path)
    parser.add_argument("--component", required=True, type=Path)
    args = parser.parse_args()
    print(json.dumps(qualify(args.runtime, args.component), indent=2))
