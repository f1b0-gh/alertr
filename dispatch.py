"""Register trusted ingest bindings or process a finite Detectr publication array."""

import argparse
import http.client
import json
import re
import subprocess
import sys
import tempfile
from contextlib import contextmanager
from pathlib import Path
from typing import Literal

import psycopg
from psycopg.types.json import Jsonb

from assess import (
    Binding,
    Contract,
    Finding,
    Sha,
    Ticket,
    compact,
    consolidate,
    instant,
    parse,
    prepare_matches,
    read,
    require,
    sha,
    unique,
    verified_records,
)
from elastic_store import ElasticStore
from prepare_catalogue import DATASET, DATASET_NAME, DATASET_SHA256, SELECTION
from siem_destination import (
    DEFAULT_DESTINATION,
    ElasticsearchDestination,
    read_destination,
)
from wasi_executor import parse_executor


def validation(binary, catalogue, assessments, directory, timeout):
    with tempfile.TemporaryDirectory(dir=directory) as tmp:
        events = Path(tmp) / "events.ndjson"
        events.write_bytes(b"".join(compact(a) + b"\n" for a in assessments))
        run = subprocess.run(
            [
                binary,
                "check-data",
                catalogue,
                "release",
                DATASET,
                SELECTION,
                events,
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            timeout=timeout,
            check=False,
        )
    reports = [parse(line) for line in run.stdout.splitlines()]
    require(
        run.returncode == 0 and len(reports) == len(assessments) + 1,
        "ECSpect refused event batch",
    )
    summary = reports[-1]
    require(
        summary["kind"] == "summary"
        and summary["complete"] is True
        and summary["examined"] == summary["accepted"] == len(assessments)
        and summary["refused"] == 0
        and summary["configuration"]["id"] == DATASET
        and summary["configuration"]["evaluated_sha256"] == DATASET_SHA256
        and summary["dataset"] == DATASET_NAME
        and summary["selection"] == SELECTION,
        "incomplete ECSpect validation",
    )
    for line, report in enumerate(reports[:-1], 1):
        require(
            report["kind"] == "record"
            and report["line"] == line
            and report["valid"] is True
            and report["source_fingerprint"] == summary["source_fingerprint"]
            and report["dataset"] == DATASET_NAME
            and report["selection"] == SELECTION,
            "missing ECSpect record validation",
        )
    return summary


def register(db, binding):
    db.execute(
        """INSERT INTO alertr.ingest_binding
        (tenant,endpoint,bucket,object_key,version_id,site_id,receipt_sha256,binding)
        VALUES (%s,%s,%s,%s,%s,%s,%s,%s) ON CONFLICT DO NOTHING""",
        (
            binding.tenant,
            binding.endpoint,
            binding.bucket,
            binding.object_key,
            binding.version_id,
            binding.site_id,
            binding.receipt_sha256,
            Jsonb(binding.model_dump()),
        ),
    )
    admitted(db, binding)


def admitted(db, binding):
    row = db.execute(
        """SELECT binding FROM alertr.ingest_binding WHERE
        tenant=%s AND endpoint=%s AND receipt_sha256=%s AND site_id=%s""",
        (binding.tenant, binding.endpoint, binding.receipt_sha256, binding.site_id),
    ).fetchone()
    require(
        row and row[0] == binding.model_dump(),
        "binding absent or differs from trusted ingest",
    )


def persist(db, alert, report, previous):
    tenant, site, finding = alert["tenant"], alert["site"]["id"], alert["event"]["id"]
    revision = alert["alertr"]["revision"]
    binding = alert["alertr"]["evidence"]["ingest"]
    db.execute(
        "SELECT pg_advisory_xact_lock(hashtextextended(%s,0))",
        (compact([tenant, finding]).decode(),),
    )
    exists = db.execute(
        "SELECT alert FROM alertr.alert WHERE revision=%s", (revision,)
    ).fetchone()
    if exists:
        require(exists[0] == alert, "revision collision")
        return
    head = db.execute(
        """SELECT site_id, revision, generation FROM alertr.current_alert
                       WHERE tenant=%s AND finding_id=%s""",
        (tenant, finding),
    ).fetchone()
    require(
        (head[:2] if head else None) == ((site, previous) if previous else None),
        "stale predecessor or site conflict",
    )
    generation = head[2] + 1 if head else 1
    db.execute(
        """INSERT INTO alertr.alert
        (tenant,site_id,finding_id,revision,previous_revision,generation,endpoint,receipt_sha256,alert,validated_with)
        VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)""",
        (
            tenant,
            site,
            finding,
            revision,
            previous,
            generation,
            binding["endpoint"],
            binding["receipt_sha256"],
            Jsonb(alert),
            Jsonb(report),
        ),
    )
    db.execute(
        """INSERT INTO alertr.alert_head (tenant,site_id,finding_id,revision) VALUES (%s,%s,%s,%s)
        ON CONFLICT (tenant,finding_id) DO UPDATE SET revision=EXCLUDED.revision""",
        (tenant, site, finding, revision),
    )


MAX_FINDINGS = 4096
MAX_NATIVE_BYTES = 8192
MAX_ARRAY_BYTES = MAX_FINDINGS * (MAX_NATIVE_BYTES + 1) + 2
JSON_WHITESPACE = re.compile(r"[ \t\n\r]*")


class WorkflowAck(Contract):
    format: Literal["alertr.workflow-ack/1"] = "alertr.workflow-ack/1"
    handoff_id: Sha
    findings_sha256: Sha
    committed: int


def native_objects(data):
    """Decode each JSON object while retaining the exact UTF-8 text Lookout hashes."""
    text = data.decode("utf-8").strip(" \t\r\n")
    require(
        text.startswith("[") and text.endswith("]"),
        "expected a Detectr publication array",
    )
    decoder = json.JSONDecoder(object_pairs_hook=unique)
    end = len(text) - 1
    pos = JSON_WHITESPACE.match(text, 1).end()
    count = 0
    while pos < end:
        require(
            text[pos] == "{" and count < MAX_FINDINGS,
            "invalid or oversized finding batch",
        )
        # Bound the parser's allocations even for a malformed oversized object.
        window = text[pos : pos + MAX_NATIVE_BYTES]
        value, chars = decoder.raw_decode(window)
        body = window[:chars]
        require(
            len(body.encode("utf-8")) <= MAX_NATIVE_BYTES, "oversized native finding"
        )
        yield value, body
        count += 1
        pos = JSON_WHITESPACE.match(text, pos + chars).end()
        if pos == end:
            break
        require(text.startswith(",", pos), "expected a JSON array separator")
        pos = JSON_WHITESPACE.match(text, pos + 1).end()
        require(pos < end, "expected a finding after array separator")


def finding_ids(path):
    ids = parse(read(path))
    require(
        isinstance(ids, list)
        and len(ids) <= 4096
        and all(isinstance(v, str) and re.fullmatch(r"[a-f0-9]{64}", v) for v in ids)
        and len(set(ids)) == len(ids),
        "invalid Pipelinr finding IDs",
    )
    return ids


def pipelinr_findings(db, tenant, ids):
    # Keep one finite Detectr batch in input order. Pipelinr also retains advice
    # and unrelated alerts, so never select by time or scan the tenant's history.
    rows = db.execute(
        """SELECT id,payload FROM public.pipelinr_alerts
                       WHERE tenant=%s AND id=ANY(%s) AND octet_length(payload)<=8192""",
        (tenant, ids),
    ).fetchall()
    require(len(rows) == len(ids), "Pipelinr finding missing in this tenant")
    indexed = {}
    for key, payload in rows:
        value = parse(payload)
        require(
            value["publication_id"] == key and value["tenant"] == tenant,
            "Pipelinr identity mismatch",
        )
        indexed[key] = value
    return [indexed[key] for key in ids]


class PostgresStore:
    def __init__(self, db):
        self.db = db

    def init(self):
        self.db.execute((Path(__file__).parent / "schema/postgres.sql").read_text())

    def transaction(self):
        return self.db.transaction()

    def register(self, binding):
        register(self.db, binding)

    def admitted(self, binding):
        admitted(self.db, binding)

    def findings(self, tenant, ids):
        return pipelinr_findings(self.db, tenant, ids)

    def recover_handoff(self, receipt, native):
        row = self.db.execute(
            "SELECT receipt FROM alertr.workflow_receipt WHERE handoff_id=%s",
            (receipt["ack"]["handoff_id"],),
        ).fetchone()
        require(
            row is None or row[0] == receipt,
            "handoff identity already bound to different inputs",
        )
        return row is not None

    def commit_handoff(self, receipt, items, report, previous, native):
        job = receipt["ack"]["handoff_id"]
        with self.transaction():
            self.db.execute(
                "SELECT pg_advisory_xact_lock(hashtextextended(%s,73921))", (job,)
            )
            if self.recover_handoff(receipt, native):
                return
            revisions = {}
            for item in items:
                finding = item["event"]["id"]
                self.persist(item, report, previous.get(finding), native[finding])
                revisions[finding] = item["alertr"]["revision"]
            self.db.execute(
                "INSERT INTO alertr.workflow_receipt(handoff_id,receipt,revisions) "
                "VALUES (%s,%s,%s)",
                (job, Jsonb(receipt), Jsonb(revisions)),
            )

    def persist(self, item, report, previous, native_payload=None):
        if native_payload is not None:
            self.db.execute(
                "SELECT lookout.project_detectr(%s, %s, %s)",
                (item["tenant"], item["event"]["id"], native_payload),
            )
        persist(self.db, item, report, previous)


@contextmanager
def open_store(args):
    if args.pg_service:
        try:
            DEFAULT_DESTINATION.lstat()
        except FileNotFoundError:
            pass
        else:
            raise ValueError(
                "--pg-service conflicts with the installed SIEM destination"
            )
        connection = psycopg.connect(service=args.pg_service)
    else:
        profile = read_destination(args.destination or DEFAULT_DESTINATION)
        if isinstance(profile, ElasticsearchDestination):
            yield ElasticStore(
                profile.client_config(), profile.index, timeout_ms=profile.timeout_ms
            )
            return
        connection = psycopg.connect(
            profile.connection_string.get_secret_value(),
            sslmode="disable",
            connect_timeout=max(2, (profile.timeout_ms + 999) // 1000),
        )
    with connection as db:
        yield PostgresStore(db)


def dispatch(store, args, binding, *, binding_sha256=None):
    native = {}
    with store.transaction():
        store.admitted(binding)
        if args.pipelinr_findings:
            rows = store.findings(binding.tenant, finding_ids(args.pipelinr_findings))
    # Release the PostgreSQL read transaction before any provider invocation.
    if args.workflow_handoff:
        data = read(args.findings, MAX_ARRAY_BYTES)
        digest = sha(data)
        findings = []
        for value, payload in native_objects(data):
            finding = Finding.model_validate(value)
            findings.append(finding)
            native[finding.publication_id] = payload
    else:
        if args.findings:
            rows = parse(read(args.findings))
        require(isinstance(rows, list), "expected a Detectr publication array")
        findings = [Finding.model_validate(v) for v in rows]
    require(
        len(findings) <= MAX_FINDINGS
        and len({f.publication_id for f in findings}) == len(findings),
        "duplicate finding or batch limit exceeded",
    )
    match = prepare_matches(read(args.match_receipt))
    require(len(findings) == len(match[2]), "incomplete Detectr finding batch")
    raw_receipt = read(args.raw_receipt)
    raw = read(args.raw)
    records = verified_records(binding, parse(raw_receipt), raw)
    executor_data = (
        read(args.foundation_executor, 8192) if args.foundation_executor else None
    )
    executor = parse_executor(executor_data) if executor_data is not None else None
    ticket_data = (
        read(args.tickets)
        if args.tickets and (executor or args.workflow_handoff)
        else None
    )
    ticket_rows = parse(ticket_data) if executor and ticket_data is not None else []
    require(isinstance(ticket_rows, list), "expected a candidate ticket array")
    tickets = [Ticket.model_validate(v) for v in ticket_rows]
    predecessor_data = read(args.predecessors) if args.predecessors else None
    previous = parse(predecessor_data) if predecessor_data is not None else {}
    require(
        isinstance(previous, dict)
        and set(previous) <= {f.publication_id for f in findings}
        and all(
            isinstance(v, str) and re.fullmatch(r"[a-f0-9]{64}", v)
            for v in previous.values()
        ),
        "invalid predecessor identity or revision",
    )
    if args.workflow_handoff:
        ack = WorkflowAck(
            handoff_id=args.handoff_id, findings_sha256=digest, committed=len(findings)
        )
        inputs = {
            "binding": binding_sha256 or sha(compact(binding.model_dump(), sort=True)),
            "cutoff": args.cutoff,
            "match_receipt": match[0],
            "raw": sha(raw),
            "raw_receipt": sha(raw_receipt),
            "executor": sha(executor_data) if executor_data is not None else None,
            "tickets": sha(ticket_data) if ticket_data is not None else None,
            "predecessors": sha(predecessor_data)
            if predecessor_data is not None
            else None,
            "ecspect": str(args.ecspect) if args.ecspect else None,
            "catalogue": str(args.catalogue) if args.catalogue else None,
            "timeout": args.timeout,
            "validation_timeout": args.validation_timeout,
        }
        receipt = {
            "tenant": binding.tenant,
            "site_id": binding.site_id,
            "inputs_sha256": sha(compact(inputs, sort=True)),
            "ack": ack.model_dump(),
        }
        with store.transaction():
            if store.recover_handoff(receipt, native):
                return ack
    items = [
        consolidate(
            f,
            binding,
            records,
            match,
            args.cutoff,
            tickets,
            executor,
            args.timeout,
        )
        for f in findings
    ]
    report = {
        "scope": "detectr-v1-source-and-custody",
        "native_catalogue_checked": False,
    }
    if items and args.ecspect:
        report = {
            "scope": "complete-alert",
            "native_catalogue_checked": True,
            "native": validation(
                args.ecspect,
                args.catalogue,
                items,
                args.scratch,
                args.validation_timeout,
            ),
        }

    ordered = sorted(items, key=lambda a: a["event"]["id"])
    if args.workflow_handoff:
        store.commit_handoff(receipt, ordered, report, previous, native)
        return ack
    with store.transaction():
        for item in ordered:
            store.persist(item, report, previous.get(item["event"]["id"]))
    return items


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    target = parser.add_mutually_exclusive_group()
    target.add_argument(
        "--destination",
        type=Path,
        help=f"deployment SIEM configuration (default {DEFAULT_DESTINATION})",
    )
    target.add_argument(
        "--pg-service",
        help="legacy libpq service for installations without a global SIEM configuration",
    )
    subs = parser.add_subparsers(dest="operation", required=True)
    subs.add_parser("init")
    subs.add_parser("register-binding").add_argument(
        "--binding", type=Path, required=True
    )
    run = subs.add_parser("process")
    run.add_argument(
        "--workflow-handoff",
        action="store_true",
        help="commit native workflow findings and return one acknowledgment",
    )
    run.add_argument("--handoff-id", help="Pipelinr workflow job SHA-256")
    for name in (
        "binding",
        "match-receipt",
        "raw-receipt",
        "raw",
    ):
        run.add_argument("--" + name, type=Path, required=True)
    source = run.add_mutually_exclusive_group(required=True)
    source.add_argument(
        "--findings", type=Path, help="Detectr finding-publications JSON array"
    )
    source.add_argument(
        "--pipelinr-findings",
        type=Path,
        help="ordered publication IDs in Pipelinr custody",
    )
    run.add_argument("--ecspect", type=Path)
    run.add_argument("--catalogue", type=Path)
    run.add_argument("--scratch", type=Path)
    run.add_argument("--cutoff", required=True)
    run.add_argument("--tickets", type=Path)
    run.add_argument(
        "--foundation-executor",
        type=Path,
        help="operator configuration for optional WASI-to-GPU execution",
    )
    run.add_argument(
        "--timeout",
        type=int,
        default=180,
        help="provider deadline in seconds per finding",
    )
    run.add_argument(
        "--validation-timeout",
        type=int,
        default=3600,
        help="native catalogue validation deadline in seconds per batch",
    )
    run.add_argument(
        "--predecessors",
        type=Path,
        help="JSON map from finding IDs to current revisions",
    )
    args = parser.parse_args()
    try:
        if args.operation == "process":
            if args.workflow_handoff:
                instant(args.cutoff)
                require(
                    args.findings and not args.pg_service,
                    "workflow handoff requires --findings and a SIEM destination",
                )
                require(
                    re.fullmatch(r"[a-f0-9]{64}", args.handoff_id or ""),
                    "invalid workflow handoff ID",
                )
            else:
                require(
                    args.handoff_id is None, "--handoff-id requires --workflow-handoff"
                )
        with open_store(args) as store:
            if args.operation == "init":
                store.init()
                return
            binding_data = read(args.binding)
            binding = Binding.model_validate(parse(binding_data))
            if args.operation == "register-binding":
                store.register(binding)
                return
            require(
                1 <= args.timeout <= 1800 and 1 <= args.validation_timeout <= 3600,
                "invalid timeout",
            )
            require(
                not any((args.ecspect, args.catalogue, args.scratch))
                or all((args.ecspect, args.catalogue, args.scratch)),
                "native validation requires --ecspect, --catalogue and --scratch",
            )
            result = dispatch(store, args, binding, binding_sha256=sha(binding_data))
        if isinstance(result, WorkflowAck):
            print(result.model_dump_json())
        else:
            for item in result:
                print(compact(item).decode())
    except (
        OSError,
        subprocess.SubprocessError,
        http.client.HTTPException,
        psycopg.Error,
        ValueError,
        KeyError,
        TypeError,
        RecursionError,
    ) as exc:
        # Drivers and parsers can include connection details or input data in their errors.
        reason = str(exc) if type(exc) is ValueError else type(exc).__name__
        sys.exit(f"Dispatch failed: {reason}")


if __name__ == "__main__":
    main()
