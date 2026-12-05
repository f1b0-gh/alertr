"""Recover a real Alertr publication after interrupting it after a settled worker call."""
import argparse
import contextlib
import hashlib
import json
import os
from pathlib import Path
import runpy
import secrets
import socket
import sqlite3
import subprocess
import tempfile
import threading
import time
from urllib.request import Request, urlopen

ROOT = Path(__file__).resolve().parents[1]


def encode(value):
    return json.dumps(value, ensure_ascii=False, separators=(",", ":")).encode()


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def write(path, value):
    path.write_bytes(encode(value))
    path.chmod(0o600)
    return path


def prepare(directory):
    fixture = json.loads((ROOT / "tests/fixtures/assessment.json").read_bytes())
    binding, finding = fixture["binding"], fixture["finding"]
    binding["tenant"] = finding["tenant"] = "acme"
    event = digest(encode(["alertr.raw-record/1", "acme", binding["endpoint"], binding["receipt_sha256"], 1]))
    match_record = json.loads(fixture["match_receipt"])
    match_record["matches"][0]["event_id"] = event
    match_bytes = encode(match_record) + b"\n"
    match_digest = digest(match_bytes)
    candidate = digest(encode(["detectr.advice-candidate/1", "acme", match_record["package_sha256"],
                               finding["event"]["rule"]["id"], event, -1]))
    identity = digest(encode(["detectr.finding-publication/1", "finding", match_digest, candidate]))
    finding.update(candidate_id=candidate, publication_id=identity, source_event_id=event, receipt_sha256=match_digest)
    finding["event"]["event"]["id"] = identity
    write(directory / "binding.json", binding)
    write(directory / "findings.json", [finding])
    write(directory / "raw-receipt.json", fixture["raw_receipt"])
    (directory / "raw").write_text(fixture["raw"])
    (directory / "match.json").write_bytes(match_bytes)
    write(directory / "tickets.json", [dict(id="T1", tenant="acme", site_id=binding["site_id"],
          available_at=finding["observed_at"], revision="v2", text="controlled eligible change")])
    return fixture["cutoff"], binding["site_id"]


@contextlib.contextmanager
def postgres():
    password = secrets.token_hex(24)
    name = "alertr-costr-replay-" + secrets.token_hex(8)
    env = {**os.environ, "POSTGRES_PASSWORD": password}
    subprocess.run(["docker", "run", "--pull=never", "-d", "--rm", "--name", name, "-p", "127.0.0.1::5432",
                    "-e", "POSTGRES_PASSWORD", "postgres:16"], env=env, check=True, stdout=subprocess.DEVNULL)
    try:
        for _ in range(120):
            result = subprocess.run(["docker", "exec", name, "pg_isready", "-h", "127.0.0.1", "-U", "postgres"],
                                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            if result.returncode == 0:
                break
            time.sleep(.25)
        else:
            raise RuntimeError("fixture database did not start")
        port = subprocess.check_output(["docker", "port", name, "5432/tcp"], text=True).strip().split(":")[-1]
        yield f"host=127.0.0.1 dbname=postgres port={int(port)} user=postgres password={password}", name
    finally:
        subprocess.run(["docker", "rm", "-f", "-v", name], check=True, stdout=subprocess.DEVNULL)


def sql(container, query):
    return subprocess.check_output(["docker", "exec", container, "psql", "-U", "postgres", "-At",
                                    "-v", "ON_ERROR_STOP=1", "-c", query], text=True).strip()


@contextlib.contextmanager
def controlled_worker(directory, worker, token):
    facts = {"model": worker["MODEL"], "revision": worker["REVISION"], "device": "cuda:0",
             "cuda": "fixture", "gpu": "controlled qualification", "weight_updates": 0,
             "prompt_sha256": worker["PROMPT_HASH"]}

    def generate(_request, observe):
        observe(19, 5)
        return '{"ticket":"T1","quote":"controlled eligible change"}'

    with worker["TicketServer"](0, generate, facts, meter_token=token, usage_path=directory / "usage.sqlite") as srv:
        thread = threading.Thread(target=srv.serve_forever)
        thread.start()
        try:
            yield f"http://127.0.0.1:{srv.server_port}/v1/change-ticket-metered"
        finally:
            srv.shutdown()
            thread.join()


@contextlib.contextmanager
def meter(directory, binary, db, worker_url, model, principal, worker_token):
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    origin = f"http://127.0.0.1:{port}"
    limits = dict.fromkeys(("daily_money", "monthly_money", "daily_tokens", "monthly_tokens"), 1_000_000)
    grant = dict(tenant="acme", agent="alertr", agent_version="v1", token_env="TEST_USER",
                 route_names=["foundation"], tenant_limits=limits, agent_limits=limits)
    tariff = dict(version="fixture-1", currency="USD", input=1, cached_input=1, output=4, reasoning=4)
    route = dict(name="foundation", kind="foundation", model=model, endpoint=worker_url,
                 credential_env="TEST_WORKER", tariff=tariff, input_ceiling=8192, max_output=192)
    config = write(directory / "meter.json", dict(listen=f"127.0.0.1:{port}", public_origin=origin,
                   database_env="TEST_DB", storage_key_env="TEST_AES", signing_key_env="TEST_SIGN",
                   signing_key_id="fixture", result_ttl_seconds=900, grants=[grant], routes=[route]))
    env = dict(os.environ, TEST_DB=db, TEST_AES=secrets.token_hex(32), TEST_SIGN=secrets.token_hex(32),
               TEST_USER=principal, TEST_WORKER=worker_token)
    with subprocess.Popen([binary, "serve", "--config", config], env=env) as proc:
        try:
            for _ in range(250):
                if proc.poll() is not None:
                    raise RuntimeError("costr exited before serving")
                try:
                    with socket.create_connection(("127.0.0.1", port), timeout=.25):
                        break
                except OSError:
                    time.sleep(.1)
            else:
                raise RuntimeError("costr did not start")
            yield origin
        finally:
            proc.terminate()
            proc.wait(timeout=20)


def verify(args, directory):
    worker = runpy.run_path(str(ROOT / "capabilities/change-ticket/worker.py"))
    principal, worker_secret = secrets.token_hex(32), secrets.token_hex(32)
    token_file = directory / "operator.token"
    token_file.write_text(principal)
    token_file.chmod(0o600)
    cutoff, site = prepare(directory)
    with postgres() as (db, container), controlled_worker(directory, worker, worker_secret) as worker_url, meter(
            directory, args.costr, db, worker_url, worker["MODEL"], principal, worker_secret) as origin:
        destination = write(directory / "pg.json", dict(destination="postgresql", connection_string=db,
                            timeout_ms=30000, max_in_flight=4))
        dispatch = [args.alertr, "--destination", destination]
        subprocess.run([*dispatch, "init"], check=True, stdout=subprocess.DEVNULL)
        subprocess.run([*dispatch, "register-binding", "--binding", directory / "binding.json"],
                       check=True, stdout=subprocess.DEVNULL)
        artifacts = {k: digest(getattr(args, k).read_bytes()) for k in ("runtime", "component", "alertr", "costr")}
        executor = write(directory / "executor.json", dict(enabled=True, runtime=str(args.runtime),
                         runtime_sha256=artifacts["runtime"], component=str(args.component),
                         component_sha256=artifacts["component"], endpoint=origin + "/v1/consultations",
                         costr=dict(tenant="acme", site=site, bearer_file=str(token_file))))
        process = [*dispatch, "process", "--binding", directory / "binding.json", "--findings", directory / "findings.json",
                   "--raw", directory / "raw", "--raw-receipt", directory / "raw-receipt.json", "--match-receipt",
                   directory / "match.json", "--cutoff", cutoff, "--tickets", directory / "tickets.json",
                   "--foundation-executor", executor, "--consultation-operation", directory / "operation.json", "--timeout", "120"]
        sql(container, """CREATE FUNCTION qualifier_fault() RETURNS trigger LANGUAGE plpgsql AS
            $$BEGIN RAISE EXCEPTION 'qualification fault'; END$$;
            CREATE TRIGGER qualifier_fault BEFORE INSERT ON alertr.alert FOR EACH ROW EXECUTE FUNCTION qualifier_fault()""")
        try:
            failure = subprocess.run(process, capture_output=True, timeout=240)
            assert failure.returncode != 0
            assert sql(container, "SELECT count(*) FROM alertr.alert") == "0"
            assert sql(container, "SELECT count(*) FROM costr_receipts WHERE kind='settlement'") == "1"
        finally:
            sql(container, "DROP TRIGGER qualifier_fault ON alertr.alert; DROP FUNCTION qualifier_fault()")
        alert = json.loads(subprocess.check_output(process, timeout=240))
        cap = next(c for c in alert["alertr"]["capabilities"] if c.get("consultation_id"))
        assert cap["status"] == "suggested" and cap["possible_related_change"]["revision"] == "v2"
        with contextlib.closing(sqlite3.connect(directory / "usage.sqlite")) as journal:
            attempts = journal.execute("SELECT id,input_tokens,output_tokens,outcome FROM attempts").fetchall()
        assert len(attempts) == 1
        attempt, input_count, output_count, outcome = attempts[0]
        assert (input_count, output_count, outcome) == (19, 5, "ok")
        req = Request(origin + "/v1/calls/" + cap["consultation_id"], headers={"Authorization": "Bearer " + principal})
        with urlopen(req, timeout=10) as res:
            state = json.load(res)
        receipt = state["receipt"]
        assert state["status"] == "settled" and receipt["amount"] == 39
        assert receipt["evidence"]["provider_request_id"] == attempt
        assert (receipt["usage"]["input"], receipt["usage"]["output"]) == (input_count, output_count)
        return dict(artifacts_sha256=artifacts, model_source="controlled-response fixture",
                    applications=["alertr", "wasmtime", "costr", "worker"], publication_interrupted=True,
                    store="PostgreSQL", status=cap["status"], spend_minor_units=receipt["amount"],
                    currency=receipt["currency"], usage=[input_count, output_count], worker_attempts=len(attempts),
                    revision=alert["alertr"]["revision"], consultation_id=cap["consultation_id"], receipt_id=receipt["id"])


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for variant in ("costr", "alertr", "runtime", "component"):
        parser.add_argument("--" + variant, type=lambda s: Path(s).resolve(strict=True), required=True)
    parsed = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="alertr-consultation-") as name:
        print(json.dumps(verify(parsed, Path(name)), indent=2))
