"""Qualify the Pipelinr/Detectr/Alertr workflow on fresh, loopback-only PG19 and ES9.

Run with uv run --locked qualification/test_workflow_delivery.py --help.
Requires Docker, Jujutsu, strace, the native Scenar fixture, and both executables.
Supply fresh private --out for traces and run state. Only summary.json is public.
"""

import argparse
import json
import os
import re
import secrets
import subprocess
import sys
import time
from contextlib import ExitStack
from pathlib import Path
from typing import Literal
from urllib.error import URLError

import psycopg
from psycopg import sql
from pydantic import BaseModel, ConfigDict
from test_siem_destination import (
    CUTOFFS,
    ElasticTarget,
    PgTarget,
    canonical,
    check,
    postgres_unreachable,
    save,
    search,
    sha,
)

ROOT = Path(__file__).resolve().parents[1]
TEAM = "00000000-0000-0000-0000-000000000020"
INDEX = "workflow-scenar"
# Byte thresholds use available capacity on the disposable node's data volume.
WATERMARKS = {"low": "5gb", "high": "3gb", "flood_stage": "1gb"}
# These are the only path/connection events collected. strace never records file contents.
TRACE_EVENTS = "execve,execveat,open,openat,openat2,connect"


def load(path):
    return json.loads(path.read_bytes())


def docker(*args):
    return subprocess.check_output(["docker", *args], text=True, timeout=600).strip()


def service(stack, name, port, image, options):
    cid = docker(
        "run", "-d", "--name", name, "-p", f"127.0.0.1::{port}", *options, image
    )
    stack.callback(docker, "rm", "-fv", cid)
    port = int(docker("port", cid, str(port) + "/tcp").split(":")[-1])
    return cid, port


def await_ready(probe):
    deadline = time.monotonic() + 900
    while time.monotonic() < deadline:
        try:
            return probe()
        except (psycopg.OperationalError, URLError, ConnectionError, TimeoutError):
            time.sleep(1)
    raise RuntimeError("disposable destination did not become ready")


def pg_version(target):
    with psycopg.connect(target.dsn(), connect_timeout=2) as db:
        return db.execute("SHOW server_version").fetchone()[0]


def profile(path, mode, **values):
    return save(
        path, dict(destination=mode, timeout_ms=120000, max_in_flight=1, **values)
    )


def authority(args, target, binding):
    for operation in (["init"], ["register-binding", "--binding", binding]):
        subprocess.run(
            [
                sys.executable,
                args.alertr / "dispatch.py",
                "--destination",
                target,
                *operation,
            ],
            check=True,
            stdout=subprocess.DEVNULL,
            timeout=300,
        )


def setup_postgres(args, stack, tag):
    password = secrets.token_hex(24)
    secret_file = args.out / "pg-bootstrap.env"
    secret_file.write_text("POSTGRES_PASSWORD=" + password + "\n")
    cid, port = service(
        stack, tag + "-pg", 5432, "postgres:19.0", ["--env-file", secret_file]
    )

    def connection(user, secret):
        return psycopg.conninfo.make_conninfo(
            host="127.0.0.1",
            port=port,
            dbname="postgres",
            user=user,
            password=secret,
            sslmode="disable",
        )

    ta_dsn = connection("postgres", password)
    ta = PgTarget(connection_string=ta_dsn)
    version = await_ready(lambda: pg_version(ta))
    check(version.split()[0] == "19.0", "expected PostgreSQL 19.0")
    admin_path = profile(
        args.out / "pg-authority.json", "postgresql", connection_string=ta_dsn
    )
    authority(args, admin_path, args.native / "binding.json")
    writer_password = secrets.token_hex(24)
    migrations = sorted(args.migrations.glob("*.sql"))
    check(
        any(p.name == "0008_detectr_publications.sql" for p in migrations),
        "missing Lookout projector",
    )
    with psycopg.connect(ta.dsn()) as db:
        for path in migrations:
            db.execute(path.read_text())
        db.execute("INSERT INTO lookout.team (id,name) VALUES (%s,'SOC')", (TEAM,))
        db.execute(
            "INSERT INTO lookout.registry_tenant(tenant,team_id) VALUES ('acme',%s)",
            (TEAM,),
        )
        db.execute(
            sql.SQL("CREATE ROLE alertr_writer LOGIN PASSWORD {}").format(
                sql.Literal(writer_password)
            )
        )
        db.execute("""
            GRANT USAGE ON SCHEMA alertr,lookout TO alertr_writer;
            GRANT SELECT ON alertr.ingest_binding,alertr.current_alert TO alertr_writer;
            GRANT SELECT,INSERT ON alertr.alert,alertr.alert_head,alertr.workflow_receipt TO alertr_writer;
            GRANT UPDATE(revision) ON alertr.alert_head TO alertr_writer;
            GRANT EXECUTE ON FUNCTION lookout.project_detectr(text,text,text) TO alertr_writer;
        """)
    writer_dsn = connection("alertr_writer", writer_password)
    with psycopg.connect(writer_dsn) as db:
        rights = db.execute("""
            SELECT current_user,rolsuper,rolcreaterole,rolcreatedb,rolbypassrls,
                has_table_privilege('lookout.detectr_finding','INSERT'),
                has_table_privilege('alertr.ingest_binding','INSERT'),
                has_function_privilege('lookout.project_detectr(text,text,text)','EXECUTE')
            FROM pg_roles WHERE rolname=current_user
        """).fetchone()
        check(
            rights == ("alertr_writer", False, False, False, False, False, False, True),
            "unexpected workflow database privileges",
        )
    return (
        cid,
        port,
        ta,
        profile(
            args.out / "pg-writer.json", "postgresql", connection_string=writer_dsn
        ),
        version,
        {p.name: sha(p.read_bytes()) for p in migrations},
    )


def raw_projection(ta, expected, empty=False):
    with psycopg.connect(ta.dsn()) as db:
        check(
            db.execute("SELECT to_regclass('public.pipelinr_alerts')").fetchone()
            == (None,),
            "unexpected raw custody table",
        )
        rows = db.execute("""
            SELECT d.finding, a.external_id,a.revision,a.source,d.team_id::text,
                       encode(f.payload_sha256,'hex')
            FROM lookout.detectr_alert_overview d JOIN lookout.alert_reference a
            ON a.id=d.alert_id AND a.team_id=d.team_id
            JOIN lookout.detectr_finding f ON f.alert_id=d.alert_id ORDER BY d.finding->>'publication_id'
        """).fetchall()
        identity = db.execute(
            "SELECT count(*), count(DISTINCT finding_id) FROM alertr.alert"
        ).fetchone()
    check(len(rows) == (0 if empty else 2), "unexpected Lookout reference count")
    for d, candidate, revision, source, team, retained_sha in rows:
        native = expected[d["publication_id"]]
        check(
            retained_sha
            == sha(
                json.dumps(native, separators=(",", ":"), ensure_ascii=False).encode()
            ),
            "Lookout did not retain the native object digest",
        )
        check(
            all(
                d[k] == native[k]
                for k in (
                    "tenant",
                    "candidate_id",
                    "receipt_sha256",
                    "source_event_id",
                    "observed_at",
                )
            ),
            "Lookout source changed",
        )
        check(
            (d["rule_id"], candidate, revision, source, team, d["advice"])
            == (
                native["event"]["rule"]["id"],
                native["candidate_id"],
                native["receipt_sha256"],
                "detectr:acme",
                TEAM,
                [],
            ),
            "incorrect Lookout routing",
        )
    return identity


def no_custody(es):
    indices = es.request("GET", "/_cat/indices?format=json&h=index")
    check(
        {d["index"] for d in indices if not d["index"].startswith(".")}
        == {
            INDEX + suffix
            for suffix in ("-alertr", "-alertr-bindings", "-alertr-state")
        },
        "unexpected index names for Alertr-only delivery",
    )


def exec_job(argv, log, *, rejected=False, trace=False):
    if trace:
        argv = [
            "strace",
            "-ff",
            "-s",
            "2048",
            "-e",
            "trace=" + TRACE_EVENTS,
            "-o",
            str(log) + ".trace",
            *argv,
        ]
    env = {"PATH": os.defpath, "LANG": "C.UTF-8", "PYTHONDONTWRITEBYTECODE": "1"}
    run = subprocess.run(argv, env=env, capture_output=True, timeout=600, check=False)
    log.with_suffix(".stderr").write_bytes(run.stderr)
    log.with_suffix(".stdout").write_bytes(run.stdout)
    check(
        (run.returncode != 0) == rejected,
        f"unexpected workflow exit at {log.name}: {run.returncode}",
    )
    return run.stdout


def check_trace(log, runtime, pipelinr, port):
    traces = [p.read_text() for p in log.parent.glob(log.name + ".trace.*")]
    endpoint = f"htons({port})"

    def launched(text, program):
        return any(
            str(program) in line and "execve" in line for line in text.splitlines()
        )

    (parent,) = [t for t in traces if launched(t, pipelinr)]
    dest = runtime["destination"]

    def opens_destination(t):
        return any(
            "open" in line.split("(")[0] and f'"{dest}"' in line
            for line in t.splitlines()
        )

    (dispatch,) = [t for t in traces if launched(t, runtime["dispatch"])]
    check(
        not opens_destination(parent) and "connect(" not in parent,
        "Pipelinr contacted a store",
    )
    check(
        opens_destination(dispatch) and endpoint in dispatch,
        "Alertr destination access missing",
    )
    check(
        all(
            not opens_destination(t) and endpoint not in t
            for t in traces
            if t != dispatch
        ),
        "another process accessed the destination",
    )
    check(
        any('"match"' in t and "execve" in t for t in traces)
        and any('"finding-publications"' in t and "execve" in t for t in traces),
        "both Detectr commands must run in this attempt",
    )
    return {
        "pipelinr_connect_syscalls": parent.count("connect("),
        "alertr_destination_connect_syscalls": dispatch.count(endpoint),
        "processes_opening_destination": sum(opens_destination(t) for t in traces),
        "processes_connecting_to_destination": sum(endpoint in t for t in traces),
    }


def ack_fault(args, work):
    # Simulate transport loss after the real dispatch returns successfully.
    marker = work / "receipt-fault"
    shim = work / "ack_channel.py"
    shim.write_text(
        "import pathlib, subprocess, sys\n"
        f"run = subprocess.run([sys.executable, {str(args.alertr / 'dispatch.py')!r}, *sys.argv[1:]], stdout=subprocess.PIPE)\n"
        "if run.returncode: sys.exit(run.returncode)\n"
        f"marker = pathlib.Path({str(marker)!r})\n"
        "mode = marker.read_text() if marker.exists() else ''\n"
        "if mode == 'wrong':\n"
        f"    sys.stdout.buffer.write(pathlib.Path({str(work / 'initial/dispatch.json')!r}).read_bytes())\n"
        "elif mode != 'lost': sys.stdout.buffer.write(run.stdout)\n"
    )
    return shim, marker


class DispatchReceipt(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    format: Literal["alertr.workflow-ack/1"]
    handoff_id: str
    findings_sha256: str
    committed: int


def verify_stages(state, artifacts, inputs, output, rejected):
    for folder in ("objects", "staging"):
        check(
            not any((state / folder).iterdir()),
            "workflow state retained component data",
        )
    check((state / "lock").read_bytes() == b"", "unexpected lock contents")
    records = {p.name for p in state.iterdir()} - {"lock", "objects", "staging"}
    admission = load(state / "admission.json")
    handoff_id = admission["handoff_id"]
    check(re.fullmatch(r"[a-f0-9]{64}", handoff_id), "invalid handoff identity")
    check(
        admission == {"format": "pipelinr.detectr-alertr/1", "handoff_id": handoff_id},
        "unexpected fields in admission record",
    )
    names = {"admission.json", "match.json", "publications.json"}
    for stage, name in (
        ("match.json", "match-receipt.json"),
        ("publications.json", "findings.json"),
    ):
        reference = load(state / stage)
        actual = sha((artifacts / handoff_id / name).read_bytes())
        check(
            actual == inputs[name] and reference == {"sha256": actual},
            "native stage differs from the original Scenar qualification",
        )
    if rejected:
        check(
            not output and "dispatch.json" not in records,
            "rejected workflow recorded terminal success",
        )
    else:
        ack = DispatchReceipt.model_validate_json(
            (state / "dispatch.json").read_bytes()
        )
        check(
            (ack.handoff_id, ack.findings_sha256, ack.committed)
            == (handoff_id, inputs["findings.json"], 2),
            "terminal ack disagrees with producer",
        )
        check(
            json.loads(output)
            == {
                "format": "pipelinr.detectr-alertr/1",
                "handoff_id": handoff_id,
                "committed": 2,
                "match_receipt_sha256": inputs["match-receipt.json"],
                "findings_sha256": inputs["findings.json"],
            },
            "unexpected workflow stdout",
        )
        names.add("dispatch.json")
    check(records == names, "unexpected artifact in workflow state")


class TrialEvidence(BaseModel):
    initial: dict
    revised: dict


def run_trial(args, target, profile_path, mode, port, expected, inputs):
    work = args.out / mode
    work.mkdir(mode=0o700)
    disabled = save(work / "executor.json", {"enabled": False})
    artifacts = work / "producer-artifacts"
    runtime = {
        "detectr_artifacts": str(artifacts),
        "detectr": str(args.detectr),
        "detectr_sha256": inputs["detectr_sha256"],
        "python": sys.executable,
        "dispatch": str(args.alertr / "dispatch.py"),
        "foundation_executor": str(disabled),
        "destination": str(profile_path),
    }
    runtime_path = save(work / "runtime.json", runtime)
    job = {
        key: str(args.native / name)
        for key, name in {
            "package": "package.json",
            "batch": "batch.json",
            "binding": "binding.json",
            "raw_receipt": "raw-receipt.json",
            "raw": "raw.ndjson",
            "tickets": "tickets.json",
        }.items()
    }

    def call(
        label,
        state,
        cutoff=CUTOFFS[0],
        *,
        config=runtime_path,
        rejected=False,
        trace=False,
        **changes,
    ):
        jobfile = save(work / (state + ".job.json"), job | {"cutoff": cutoff} | changes)
        output = exec_job(
            [args.pipelinr, "detectr-alertr", config, jobfile, work / state],
            work / label,
            rejected=rejected,
            trace=trace,
        )
        verify_stages(work / state, artifacts, inputs["files"], output, rejected)

    def heads(gen):
        docs = search(target, "acme", "north", gen)
        check(set(docs) == set(expected), "wrong finding IDs")
        for key, doc in docs.items():
            check(
                all(doc.get(k) == v for k, v in expected[key]["event"].items()),
                "native event changed",
            )
            check(
                doc["alertr"]["evidence"]["ingest"]
                == load(args.native / "binding.json")
                and doc["alertr"]["evidence"]["facts"]["windows_event_id"] == "4697"
                and doc["alertr"]["capabilities"][-1]
                == {"capability": "related_change", "status": "disabled"},
                "wrong binding, finding, or optional-capability status",
            )
        return docs

    call("first", "initial", trace=True)
    trace_result = check_trace(work / "first", runtime, args.pipelinr, port)
    initial = heads(1)
    call("replay", "initial")
    check(heads(1) == initial, "exact retry changed initial generation")
    stale = save(work / "bad.json", dict.fromkeys(expected, "a" * 64))
    call("missing", "no-predecessor", CUTOFFS[1], rejected=True)
    call(
        "incorrect",
        "wrong-predecessor",
        CUTOFFS[1],
        rejected=True,
        predecessors=str(stale),
    )
    outside = save(
        work / "other.json",
        load(args.native / "binding.json") | {"site_id": "unregistered-site"},
    )
    call("outside", "outside-site", rejected=True, binding=str(outside))
    outsider = save(
        work / "unrelated.json",
        load(args.native / "binding.json") | {"tenant": "unrelated-tenant"},
    )
    call("unrelated", "outside-tenant", rejected=True, binding=str(outsider))
    check(heads(1) == initial, "refused jobs changed the head")
    previous = save(
        work / "previous.json", {k: d["alertr"]["revision"] for k, d in initial.items()}
    )
    shim, marker = ack_fault(args, work)
    faulty = save(work / "fault-runtime.json", runtime | {"dispatch": str(shim)})

    def revised_call(label, rejected):
        call(
            label,
            "revised",
            CUTOFFS[1],
            config=faulty,
            rejected=rejected,
            predecessors=str(previous),
        )

    marker.write_text("lost")
    revised_call("lost-ack", True)
    revised = heads(2)
    marker.write_text("wrong")
    revised_call("wrong-ack", True)
    marker.unlink()
    revised_call("recovered", False)
    check(
        heads(2) == revised,
        "terminal acknowledgement recovery changed committed documents",
    )
    call("stale", "stale", CUTOFFS[2], rejected=True, predecessors=str(previous))
    call("historical", "historical-retry")
    check(
        heads(2) == revised
        and not search(target, "unrelated-tenant", "north")
        and not search(target, "acme", "unregistered-site"),
        "history replay or scope changed the result",
    )
    return TrialEvidence(initial=initial, revised=revised), trace_result


def revision(path):
    def jj(template):
        return subprocess.check_output(
            [
                "jj",
                "log",
                "--ignore-working-copy",
                "-r",
                "@",
                "--no-graph",
                "-T",
                template,
            ],
            cwd=path,
            text=True,
        )

    return {
        "workspace": jj(
            "working_copies.filter(|w| w.current_workspace()).map(|w| w.name())"
        ),
        "source_revision": jj("parents.first().commit_id()"),
    }


def qualify(args):
    os.umask(0o077)
    args.out.mkdir(mode=0o700, parents=True, exist_ok=False)
    code = {
        "pipelinr_binary_sha256": args.pipelinr,
        "alertr_dispatch_sha256": args.alertr / "dispatch.py",
        "alertr_elastic_store_sha256": args.alertr / "elastic_store.py",
        "measurement_runner_sha256": Path(__file__),
    }
    source_hashes = {k: sha(path.read_bytes()) for k, path in code.items()}
    reference = load(ROOT / "qualification/native-result.json")
    files = {f: sha((args.native / f).read_bytes()) for f in reference["files"]}
    check(
        files == reference["files"]
        and sha(args.detectr.read_bytes()) == reference["detectr_sha256"],
        "Scenar fixture or pinned Detectr executable differs from the native qualification",
    )
    expected = {p["publication_id"]: p for p in load(args.native / "findings.json")}
    check(
        len(expected) == 2 and len(load(args.native / "batch.json")["events"]) == 4,
        "wrong fixture",
    )
    tag = "workflow-proof-" + secrets.token_hex(5)
    with ExitStack() as stack:
        pg_cid, pgport, pg, pgfile, pgver, migrations = setup_postgres(args, stack, tag)
        check(
            raw_projection(pg, expected, empty=True) == (0, 0),
            "expected an empty PG destination",
        )
        pgdocs, pg_trace = run_trial(
            args, pg, pgfile, "postgresql", pgport, expected, reference
        )
        check(
            raw_projection(pg, expected) == (4, 2),
            "unexpected canonical revision count",
        )
        journal_receipts = [
            load(args.out / "postgresql" / state / "dispatch.json")
            for state in ("initial", "revised")
        ]
        with psycopg.connect(pg.dsn()) as db:
            stored_receipts = dict(
                db.execute(
                    "SELECT handoff_id, receipt->'ack' FROM alertr.workflow_receipt"
                ).fetchall()
            )
        check(
            stored_receipts == {r["handoff_id"]: r for r in journal_receipts},
            "PostgreSQL receipt ledger differs from acknowledged operations",
        )
        docker("stop", pg_cid)
        postgres_unreachable(pg, pg_cid)
        allocation_options = []
        for level, value in WATERMARKS.items():
            allocation_options.extend(
                ["-e", f"cluster.routing.allocation.disk.watermark.{level}={value}"]
            )
        _, esport = service(
            stack,
            tag + "-es",
            9200,
            "docker.elastic.co/elasticsearch/elasticsearch:9.5.6",
            [
                "-e",
                "discovery.type=single-node",
                "-e",
                "xpack.security.enabled=false",
                *allocation_options,
                "-e",
                "ES_JAVA_OPTS=-Xms512m -Xmx512m -XX:ActiveProcessorCount=2",
            ],
        )
        es = ElasticTarget(endpoint=f"http://127.0.0.1:{esport}", index=INDEX)
        esver = await_ready(lambda: es.request("GET", "/"))["version"]["number"]
        check(esver == "9.5.6", "wrong Elasticsearch version")
        esfile = profile(
            args.out / "es.json", "elasticsearch", **es.model_dump(exclude_none=True)
        )
        authority(args, esfile, args.native / "binding.json")
        no_custody(es)
        esdocs, es_trace = run_trial(
            args, es, esfile, "elasticsearch", esport, expected, reference
        )
        for state in ("initial", "revised"):
            ack = load(args.out / "elasticsearch" / state / "dispatch.json")
            retained = es.request(
                "GET", f"/{INDEX}-alertr-state/_doc/handoff-{ack['handoff_id']}"
            )["_source"]
            check(
                retained["generation"] == 2
                and retained["validated_with"]["ack"] == ack,
                "Elasticsearch hasn't retained the acknowledged handoff",
            )
        no_custody(es)
        postgres_unreachable(pg, pg_cid)

    check(pgdocs == esdocs, "full canonical documents differ between stores")
    digests = {
        stage: {key: sha(canonical(v)) for key, v in docs.items()}
        for stage, docs in pgdocs.model_dump().items()
    }
    check(
        digests
        == load(ROOT / "qualification/siem-destination-result.json")["sha256_by_stage"],
        "canonical documents differ from the qualified Scenar baseline",
    )
    check(
        source_hashes == {k: sha(path.read_bytes()) for k, path in code.items()},
        "an implementation changed during qualification",
    )
    result = {
        **source_hashes,
        "distributed_harness_sha256": source_hashes["measurement_runner_sha256"],
        "qualification": revision(ROOT),
        "alertr": revision(args.alertr),
        "pipelinr": revision(args.workflow),
        "detectr_binary_sha256": reference["detectr_sha256"],
        "detectr_producer": reference["producer"],
        "native_inputs_sha256": files,
        "projector_migrations_sha256": migrations,
        "scope": {"tenant": "acme", "site_id": "north"},
        "sample": "Scenar office 9325011, four records in one integration batch, two Windows Security 4697 findings",
        "features": [
            "Computer",
            "EventID",
            "EventRecordID",
            "SystemTime",
            "ServiceName",
            "ServiceFileName",
        ],
        "comparison": "Complete canonical documents at generations 1 and 2, scoped backend reads and previous Scenar baseline.",
        "canonical_sha256": digests,
        "cutoffs": CUTOFFS,
        "postgres": {
            "version": pgver,
            "first_delivery_trace": pg_trace,
            "native_lookout_rows": 2,
            "canonical_revisions": 4,
            "canonical_heads": 2,
            "acknowledged_handoffs": len(stored_receipts),
            "runtime_role": "alertr_writer",
            "projector_execute": True,
            "lookout_table_insert": False,
            "ingest_binding_insert": False,
            "pipelinr_custody_table": False,
        },
        "elasticsearch": {
            "version": esver,
            "fixture_disk_watermarks": WATERMARKS,
            "fixture_watermarks_applied": "Docker container startup",
            "acknowledged_handoffs_checked": 2,
            "authentication": "disabled on isolated loopback destination",
            "first_delivery_trace": es_trace,
            "canonical_heads": 2,
            "pipelinr_custody_index": False,
            "postgres_stopped_and_unreachable": True,
        },
        "trace": "Both first deliveries: pinned Detectr match and finding-publications ran. Only Alertr opened the destination file or connected to its port. Pipelinr made zero connect calls.",
        "refused": [
            "missing_predecessor",
            "incorrect_predecessor",
            "stale_predecessor",
            "unregistered_site",
            "unregistered_tenant",
            "terminal_ack_lost_after_commit",
            "terminal_ack_wrong_job_after_commit",
        ],
        "state_contains_operational_receipts_only": True,
        "exact_detectr_outputs_verified": True,
        "recovered_terminal_ack": True,
        "exact_retry_preserved_generation": True,
        "historical_retry_preserved_head": True,
        "wrong_scope_hits": 0,
        "related_change": "disabled",
    }
    save(args.out / "summary.json", result)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for name in (
        "workflow",
        "alertr",
        "detectr",
        "native",
        "pipelinr",
        "migrations",
        "out",
    ):
        parser.add_argument(
            "--" + name, type=lambda s: Path(s).absolute(), required=True
        )
    qualify(parser.parse_args())
