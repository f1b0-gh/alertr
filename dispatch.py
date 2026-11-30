"""Register trusted ingest bindings or process a finite Detectr publication array."""

import argparse
import re
import subprocess
import sys
import tempfile
from pathlib import Path

import psycopg
from psycopg.types.json import Jsonb

from assess import (
    Binding,
    Finding,
    Ticket,
    compact,
    consolidate,
    parse,
    prepare_matches,
    read,
    require,
    verified_records,
)
from prepare_catalogue import DATASET, DATASET_NAME, DATASET_SHA256, SELECTION
from wasi_executor import load_executor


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


def pipelinr_findings(db, tenant, path):
    ids = parse(read(path))
    require(
        isinstance(ids, list)
        and len(ids) <= 4096
        and all(isinstance(v, str) and re.fullmatch(r"[a-f0-9]{64}", v) for v in ids)
        and len(set(ids)) == len(ids),
        "invalid Pipelinr finding IDs",
    )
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


def dispatch(db, args, binding):
    admitted(db, binding)
    rows = (
        pipelinr_findings(db, binding.tenant, args.pipelinr_findings)
        if args.pipelinr_findings
        else parse(read(args.findings))
    )
    db.commit()  # Release the read transaction before any provider invocation.
    require(isinstance(rows, list), "expected a Detectr publication array")
    findings = [Finding.model_validate(v) for v in rows]
    require(
        len(findings) <= 4096
        and len({f.publication_id for f in findings}) == len(findings),
        "duplicate finding or batch limit exceeded",
    )
    match = prepare_matches(read(args.match_receipt))
    require(len(findings) == len(match[2]), "incomplete Detectr finding batch")
    records = verified_records(binding, parse(read(args.raw_receipt)), read(args.raw))
    executor = load_executor(args.foundation_executor)
    ticket_rows = parse(read(args.tickets)) if executor and args.tickets else []
    require(isinstance(ticket_rows, list), "expected a candidate ticket array")
    tickets = [Ticket.model_validate(v) for v in ticket_rows]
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
    if items:
        previous = parse(read(args.predecessors)) if args.predecessors else {}
        require(
            isinstance(previous, dict)
            and set(previous) <= {a["event"]["id"] for a in items}
            and all(
                isinstance(v, str) and re.fullmatch(r"[a-f0-9]{64}", v)
                for v in previous.values()
            ),
            "invalid predecessor identity or revision",
        )
        # An exact replay preserves its original validation receipt.
        with db.transaction():
            stored = dict(
                db.execute(
                    "SELECT revision,alert FROM alertr.alert WHERE tenant=%s AND site_id=%s AND revision=ANY(%s)",
                    (
                        binding.tenant,
                        binding.site_id,
                        [a["alertr"]["revision"] for a in items],
                    ),
                ).fetchall()
            )
        if not args.ecspect and all(
            stored.get(item["alertr"]["revision"]) == item for item in items
        ):
            return items
        report = {
            "scope": "detectr-v1-source-and-custody",
            "native_catalogue_checked": False,
        }
        if args.ecspect:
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

        with db.transaction():
            for item in sorted(items, key=lambda a: a["event"]["id"]):
                persist(db, item, report, previous.get(item["event"]["id"]))
    return items


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--pg-service",
        help="local libpq service name; credentials belong in the service file",
    )
    subs = parser.add_subparsers(dest="operation", required=True)
    subs.add_parser("init")
    subs.add_parser("register-binding").add_argument(
        "--binding", type=Path, required=True
    )
    run = subs.add_parser("process")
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
        with psycopg.connect(
            **({"service": args.pg_service} if args.pg_service else {})
        ) as db:
            if args.operation == "init":
                db.execute((Path(__file__).parent / "schema/postgres.sql").read_text())
                return
            binding = Binding.model_validate(parse(read(args.binding)))
            if args.operation == "register-binding":
                register(db, binding)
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
            items = dispatch(db, args, binding)
        for item in items:
            print(compact(item).decode())
    except (
        OSError,
        subprocess.SubprocessError,
        psycopg.Error,
        ValueError,
        KeyError,
        TypeError,
    ) as exc:
        # Drivers and parsers can include connection details or input data in their errors.
        reason = str(exc) if type(exc) is ValueError else type(exc).__name__
        sys.exit(f"Dispatch failed: {reason}")


if __name__ == "__main__":
    main()
