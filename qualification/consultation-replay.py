"""Recover a real Alertr publication after a verified answer and a lost upstream reply."""

import argparse
import contextlib
import copy
import hashlib
import json
import os
import runpy
import secrets
import socket
import subprocess
import sys
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

from opentelemetry.proto.collector.trace.v1.trace_service_pb2 import (
    ExportTraceServiceRequest,
)
from opentelemetry.proto.trace.v1.trace_pb2 import Span

ROOT = Path(__file__).resolve().parents[1]


def encode(value):
    return json.dumps(value, ensure_ascii=False, separators=(",", ":")).encode()


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def write(path, value):
    path.write_bytes(encode(value))
    path.chmod(0o600)
    return path


def prepare(directory, batch_size=1):
    fixture = json.loads((ROOT / "tests/fixtures/assessment.json").read_bytes())
    binding, finding = fixture["binding"], fixture["finding"]
    binding["tenant"] = finding["tenant"] = "acme"
    event = digest(
        encode(["alertr.raw-record/1", "acme", binding["endpoint"], binding["receipt_sha256"], 1])
    )
    match_record = json.loads(fixture["match_receipt"])
    original = match_record["matches"][0]
    rules = (
        [original["rule_id"]]
        if batch_size == 1
        else [f"budget-rule-{i}" for i in range(batch_size)]
    )
    match_record["matches"] = [{**original, "event_id": event, "rule_id": rule} for rule in rules]
    match_bytes = encode(match_record) + b"\n"
    match_digest = digest(match_bytes)
    findings = []
    for rule in rules:
        row = copy.deepcopy(finding)
        candidate = digest(
            encode(
                [
                    "detectr.advice-candidate/1",
                    "acme",
                    match_record["package_sha256"],
                    rule,
                    event,
                    -1,
                ]
            )
        )
        identity = digest(
            encode(["detectr.finding-publication/1", "finding", match_digest, candidate])
        )
        row.update(
            candidate_id=candidate,
            publication_id=identity,
            source_event_id=event,
            receipt_sha256=match_digest,
        )
        row["event"]["rule"]["id"] = rule
        row["event"]["event"]["id"] = identity
        findings.append(row)
    write(directory / "binding.json", binding)
    write(directory / "findings.json", findings)
    write(directory / "raw-receipt.json", fixture["raw_receipt"])
    (directory / "raw").write_text(fixture["raw"])
    (directory / "match.json").write_bytes(match_bytes)
    write(
        directory / "tickets.json",
        [
            {
                "id": "T1",
                "tenant": "acme",
                "site_id": binding["site_id"],
                "available_at": finding["observed_at"],
                "revision": "v2",
                "text": "controlled eligible change",
            }
        ],
    )
    return fixture["cutoff"], binding["site_id"]


@contextlib.contextmanager
def postgres():
    password = secrets.token_hex(24)
    name = "alertr-costr-replay-" + secrets.token_hex(8)
    env = {**os.environ, "POSTGRES_PASSWORD": password}
    subprocess.run(
        [
            "docker",
            "run",
            "--pull=never",
            "-d",
            "--rm",
            "--name",
            name,
            "-p",
            "127.0.0.1::5432",
            "-e",
            "POSTGRES_PASSWORD",
            "postgres:16",
        ],
        env=env,
        check=True,
        stdout=subprocess.DEVNULL,
    )
    try:
        for _ in range(120):
            result = subprocess.run(
                ["docker", "exec", name, "pg_isready", "-h", "127.0.0.1", "-U", "postgres"],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                check=False,
            )
            if result.returncode == 0:
                break
            time.sleep(0.25)
        else:
            raise RuntimeError("fixture database did not start")
        port = (
            subprocess.check_output(["docker", "port", name, "5432/tcp"], text=True)
            .strip()
            .split(":")[-1]
        )
        yield (
            f"host=127.0.0.1 dbname=postgres port={int(port)} user=postgres password={password}",
            name,
        )
    finally:
        subprocess.run(["docker", "rm", "-f", "-v", name], check=True, stdout=subprocess.DEVNULL)


def sql(container, query):
    return subprocess.check_output(
        [
            "docker",
            "exec",
            container,
            "psql",
            "-U",
            "postgres",
            "-At",
            "-v",
            "ON_ERROR_STOP=1",
            "-c",
            query,
        ],
        text=True,
    ).strip()


@contextlib.contextmanager
def serve(server):
    with server:
        thread = threading.Thread(target=server.serve_forever)
        thread.start()
        try:
            yield f"http://127.0.0.1:{server.server_port}"
        finally:
            server.shutdown()
            thread.join()


@contextlib.contextmanager
def controlled_worker(token, drop_reply, attempts):
    sys.path.insert(0, str(ROOT / "capabilities/change-ticket"))
    try:
        worker = runpy.run_module("cpu_worker")
    finally:
        sys.path.pop(0)

    def generate(_payload, _deadline):
        return '{"ticket":"T1","quote":"controlled eligible change"}', 19, 5, True

    class FaultHandler(worker["CPUHandler"]):
        def reply(self, status, body):
            if status == 200:
                attempts.append(json.loads(body)["attempt_id"])
                if drop_reply.is_set():
                    # Inference returned to the worker. Close before sending any HTTP headers.
                    self.connection.shutdown(socket.SHUT_RDWR)
                    self.close_connection = True
                    return
            super().reply(status, body)

    server = worker["CPUServer"](("127.0.0.1", 0), token, generate)
    server.RequestHandlerClass = FaultHandler
    with serve(server) as origin:

        def stop():
            server.shutdown()
            server.server_close()

        yield origin + "/v1/change-ticket-metered", worker["PROFILE"]["model"], stop


@contextlib.contextmanager
def collector():
    batches = []

    class Receiver(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_POST(self):
            if (
                self.path != "/v1/traces"
                or self.headers.get_content_type() != "application/x-protobuf"
            ):
                return self.send_error(400)
            raw = self.rfile.read(int(self.headers["Content-Length"]))
            batches.append(ExportTraceServiceRequest.FromString(raw))
            self.send_response(200)
            self.send_header("Content-Type", "application/x-protobuf")
            self.send_header("Content-Length", "0")
            self.end_headers()

    with serve(HTTPServer(("127.0.0.1", 0), Receiver)) as origin:
        yield origin, batches


def costs(batches, sensitive):
    spans = {}
    for batch in batches:
        raw = batch.SerializeToString()
        assert all(text.encode() not in raw for text in sensitive), "private content in OTLP"
        for resource in batch.resource_spans:
            for scope in resource.scope_spans:
                for span in scope.spans:
                    attrs = {
                        a.key: getattr(a.value, a.value.WhichOneof("value"))
                        for a in span.attributes
                    }
                    spans[span.trace_id, span.span_id] = (span, attrs)
    result = {}
    for span, attrs in spans.values():
        if span.kind != Span.SPAN_KIND_CLIENT:
            continue
        _, parent = spans[span.trace_id, span.parent_span_id]
        call = parent["costr.call.id"]
        assert call not in result, "unexpected second paid attempt"
        assert attrs["gen_ai.agent.id"] == "alertr" and attrs["costr.tenant.id"] == "acme"
        result[call] = attrs
    return result


@contextlib.contextmanager
def meter(directory, binary, worker_url, model, principal, worker_token, otlp):
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    origin = f"http://127.0.0.1:{port}"
    grant = {
        "tenant": "acme",
        "agent": "alertr",
        "agent_version": "v1",
        "token_env": "TEST_USER",
        "route_names": ["foundation"],
    }
    tariff = {
        "version": "fixture-1",
        "currency": "USD",
        "input": 1,
        "cached_input": 1,
        "output": 4,
        "reasoning": 4,
    }
    route = {
        "name": "foundation",
        "kind": "foundation",
        "model": model,
        "endpoint": worker_url,
        "credential_env": "TEST_WORKER",
        "tariff": tariff,
        "max_output": 192,
    }
    config = write(
        directory / "meter.json",
        {
            "listen": f"127.0.0.1:{port}",
            "public_origin": origin,
            "grants": [grant],
            "routes": [route],
        },
    )
    env = dict(
        os.environ,
        TEST_USER=principal,
        TEST_WORKER=worker_token,
        OTEL_EXPORTER_OTLP_TRACES_ENDPOINT=otlp + "/v1/traces",
    )
    with subprocess.Popen([binary, "serve", "--config", config], env=env) as proc:
        try:
            for _ in range(250):
                if proc.poll() is not None:
                    raise RuntimeError("costr exited before serving")
                try:
                    with socket.create_connection(("127.0.0.1", port), timeout=0.25):
                        break
                except OSError:
                    time.sleep(0.1)
            else:
                raise RuntimeError("costr did not start")
            yield origin
        finally:
            proc.terminate()
            proc.wait(timeout=20)


def bounded_batch(directory, dispatch, config, container):
    # Hold the registration response open. A single shared deadline must still leave
    # time to store all findings. No handle or worker inference is issued.
    batch = directory / "batch"
    batch.mkdir()
    cutoff, _ = prepare(batch, 4)
    requests, release = [], threading.Event()

    class SlowRegistration(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_POST(self):
            requests.append(self.path)
            release.wait(timeout=10)
            self.close_connection = True

    with serve(HTTPServer(("127.0.0.1", 0), SlowRegistration)) as origin:
        profile = json.loads(config.read_bytes())
        # Only the registrar can be reached in this trial. Cheap pins isolate its deadline.
        runtime, guest = batch / "runtime", batch / "component"
        runtime.write_bytes(b"#!/bin/sh\nexit 95\n")
        runtime.chmod(0o700)
        guest.write_bytes(b"\0asm\x0d\0\x01\0")
        profile.update(
            endpoint=origin + "/v1/consultations",
            runtime=str(runtime),
            runtime_sha256=digest(runtime.read_bytes()),
            component=str(guest),
            component_sha256=digest(guest.read_bytes()),
        )
        cmd = [
            *dispatch,
            "process",
            "--binding",
            batch / "binding.json",
            "--findings",
            batch / "findings.json",
            "--raw",
            batch / "raw",
            "--raw-receipt",
            batch / "raw-receipt.json",
            "--match-receipt",
            batch / "match.json",
            "--cutoff",
            cutoff,
            "--tickets",
            batch / "tickets.json",
            "--foundation-executor",
            write(batch / "profile.json", profile),
            "--consultation-operation",
            batch / "operation.json",
            "--timeout",
            "60",
            "--consultation-budget",
            "1",
        ]
        start = time.monotonic()
        try:
            output = subprocess.check_output(cmd, timeout=7)
            elapsed = time.monotonic() - start
        finally:
            release.set()
        alerts = [json.loads(row) for row in output.splitlines()]
        assert len(alerts) == 4 and len({a["event"]["id"] for a in alerts}) == 4
        for alert in alerts:
            cap = alert["alertr"]["capabilities"][1]
            assert cap["status"] == "timeout" and alert["alertr"]["outcome"] == "partial"
        assert (
            sql(
                container,
                "SELECT count(*) FROM alertr.current_alert WHERE alert#>>'{alertr,capabilities,1,status}'='timeout'",
            )
            == "4"
        )
        assert subprocess.check_output(cmd, timeout=7) == output
        assert subprocess.run([*cmd[:-1], "2"], capture_output=True, check=False).returncode != 0
        assert requests == ["/v1/consultations"]
    return {
        "budget_seconds": 1,
        "per_finding_timeout_seconds": 60,
        "publication_seconds": round(elapsed, 3),
        "published_timeouts": 4,
        "registrations": len(requests),
        "redemptions": 0,
    }


def verify(args, directory):
    principal, worker_secret = secrets.token_hex(32), secrets.token_hex(32)
    token_file = directory / "operator.token"
    token_file.write_text(principal)
    token_file.chmod(0o600)
    cutoff, site = prepare(directory)
    attempts, drop = [], threading.Event()
    with (
        postgres() as (db, container),
        collector() as (otlp, batches),
        controlled_worker(worker_secret, drop, attempts) as (worker_url, model, stop_worker),
        meter(directory, args.costr, worker_url, model, principal, worker_secret, otlp) as origin,
    ):
        destination = write(
            directory / "pg.json",
            {
                "destination": "postgresql",
                "connection_string": db,
                "timeout_ms": 30000,
                "max_in_flight": 4,
            },
        )
        dispatch = [args.alertr, "--destination", destination]
        subprocess.run([*dispatch, "init"], check=True, stdout=subprocess.DEVNULL)
        subprocess.run(
            [*dispatch, "register-binding", "--binding", directory / "binding.json"],
            check=True,
            stdout=subprocess.DEVNULL,
        )
        artifacts = {
            k: digest(getattr(args, k).read_bytes())
            for k in ("runtime", "component", "alertr", "costr")
        }
        executor = write(
            directory / "executor.json",
            {
                "enabled": True,
                "profile": "cpu",
                "runtime": str(args.runtime),
                "runtime_sha256": artifacts["runtime"],
                "component": str(args.component),
                "component_sha256": artifacts["component"],
                "endpoint": origin + "/v1/consultations",
                "costr": {"tenant": "acme", "site": site, "bearer_file": str(token_file)},
            },
        )
        process = [
            *dispatch,
            "process",
            "--binding",
            directory / "binding.json",
            "--findings",
            directory / "findings.json",
            "--raw",
            directory / "raw",
            "--raw-receipt",
            directory / "raw-receipt.json",
            "--match-receipt",
            directory / "match.json",
            "--cutoff",
            cutoff,
            "--tickets",
            directory / "tickets.json",
            "--foundation-executor",
            executor,
            "--timeout",
            "60",
        ]

        def interrupted(command, target):
            sql(
                container,
                f"""CREATE FUNCTION qualifier_fault() RETURNS trigger LANGUAGE plpgsql AS
                $$BEGIN RAISE EXCEPTION 'qualification fault'; END$$;
                CREATE TRIGGER qualifier_fault {target} FOR EACH ROW EXECUTE FUNCTION qualifier_fault()""",
            )
            try:
                failure = subprocess.run(command, capture_output=True, timeout=90, check=False)
                assert failure.returncode != 0
            finally:
                table = target.split()[-1]
                sql(
                    container,
                    f"DROP TRIGGER qualifier_fault ON {table}; DROP FUNCTION qualifier_fault()",
                )

        def recover(command, expected):
            alert = json.loads(subprocess.check_output(command, timeout=90))
            replay = json.loads(subprocess.check_output(command, timeout=90))
            assert alert == replay, "publication changed on replay"
            cap = next(c for c in alert["alertr"]["capabilities"] if c.get("consultation_id"))
            assert cap["status"] == expected and alert["alertr"]["authorization"] == "unresolved"
            assert json.loads(sql(container, "SELECT alert FROM alertr.current_alert")) == alert
            return alert, cap

        measured_cmd = [*process, "--consultation-operation", directory / "measured.json"]
        interrupted(measured_cmd, "BEFORE INSERT ON alertr.alert")
        assert sql(container, "SELECT count(*) FROM alertr.alert") == "0"
        assert (
            sql(container, "SELECT capability->>'status' FROM alertr.consultation") == "suggested"
        )
        first, measured = recover(measured_cmd, "suggested")
        assert measured["possible_related_change"]["quote"] == "controlled eligible change"
        assert len(attempts) == 1

        drop.set()
        finding = first["event"]["id"]
        previous = write(directory / "previous.json", {finding: first["alertr"]["revision"]})
        lost_cmd = [
            *process,
            "--consultation-operation",
            directory / "lost.json",
            "--predecessors",
            previous,
        ]
        interrupted(lost_cmd, "BEFORE UPDATE ON alertr.consultation")
        assert len(set(attempts)) == len(attempts) == 2, (
            "lost attempt did not reach the worker exactly once"
        )
        assert (
            sql(container, "SELECT count(*) FROM alertr.consultation WHERE capability IS NULL")
            == "1"
        )
        second, lost = recover(lost_cmd, "indeterminate")
        assert second["event"]["id"] == finding and second["alertr"]["outcome"] == "partial"
        assert sql(container, "SELECT count(*) FROM alertr.alert") == "2"
        assert len(attempts) == 2, "recovery dispatched another worker attempt"

        stop_worker()
        previous = write(directory / "after-loss.json", {finding: second["alertr"]["revision"]})
        stopped_cmd = [
            *process,
            "--consultation-operation",
            directory / "stopped.json",
            "--predecessors",
            previous,
        ]
        third, stopped = recover(stopped_cmd, "indeterminate")
        assert third["event"]["id"] == finding and third["alertr"]["outcome"] == "partial"
        assert sql(container, "SELECT count(*) FROM alertr.alert") == "3"
        assert len(attempts) == 2

        budget = bounded_batch(directory, dispatch, executor, container)

    # SIGTERM flushes Costr's OTLP exporter before the receiver exits.
    observed = costs(batches, ["controlled eligible change", principal, worker_secret, worker_url])
    assert set(observed) == {
        measured["consultation_id"],
        lost["consultation_id"],
        stopped["consultation_id"],
    }
    known = observed[measured["consultation_id"]]
    unknown = observed[lost["consultation_id"]]
    assert known["costr.cost.status"] == "known" and known["costr.cost.amount_minor"] == 39
    assert (known["gen_ai.usage.input_tokens"], known["gen_ai.usage.output_tokens"]) == (19, 5)
    assert unknown["costr.cost.status"] == "unknown" and "costr.cost.amount_minor" not in unknown
    assert all(not key.startswith("gen_ai.usage.") for key in unknown)
    offline = observed[stopped["consultation_id"]]
    assert offline["costr.cost.status"] == "unknown" and "costr.cost.amount_minor" not in offline
    return {
        "artifacts_sha256": artifacts,
        "model_source": "CPU worker with controlled generation",
        "store": "Alertr PostgreSQL",
        "batch_budget": budget,
        "event_id": finding,
        "revisions": [alert["alertr"]["revision"] for alert in (first, second, third)],
        "known": {
            "status": measured["status"],
            "usage": [19, 5],
            "amount_minor": 39,
            "currency": "USD",
        },
        "lost": {"status": lost["status"], "cost_status": "unknown", "usage": None},
        "stopped_worker": {
            "status": stopped["status"],
            "cost_status": "unknown",
            "published_and_replayed": True,
        },
        "worker_generations": len(attempts),
        "otlp_attempt_spans": len(observed),
        "interrupted_after_answer": True,
        "interrupted_before_lost_result_settlement": True,
        "replayed_without_new_attempt": True,
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for variant in ("costr", "alertr", "runtime", "component"):
        parser.add_argument(
            "--" + variant, type=lambda s: Path(s).resolve(strict=True), required=True
        )
    parsed = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="alertr-consultation-") as name:
        print(json.dumps(verify(parsed, Path(name)), indent=2))
