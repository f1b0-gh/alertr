"""Reproduce the two native service-installation publications from the archived S3 trial."""
# /// script
# requires-python = ">=3.12"
# dependencies = ["pydantic==2.14.4"]
# ///

import argparse
import hashlib
import json
import re
import subprocess
from datetime import datetime
from pathlib import Path
from typing import Literal
from urllib.parse import parse_qs, unquote, urlsplit

from pydantic import BaseModel

TENANT = "acme"
ENDPOINT = "qualified-s3"
RECEIPT_SHA256 = "531c24c723eda4ae19d907c343ba043aaf682647c2fc589394c2ccd996a131bc"
MEASURED_SHA256 = "4756610ec842cdb151757487c02e0ac1a3c6d49bdcfb9af8381163d4c5fc0363"
RULE = "windows-service-install"
RULE_TEXT = """title: Windows service installation
id: windows-service-install
logsource: {product: windows, service: security}
detection:
  selection:
    EventID: '4697'
  condition: selection
"""


class Envelope(BaseModel):
    kind: Literal["security", "sysmon"]
    fields: dict[str, str]


class Assignment(BaseModel):
    bucket: str
    site_id: str


class BucketMap(BaseModel):
    rules: list[Assignment]


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def compact(value):
    return json.dumps(value, separators=(",", ":"), ensure_ascii=False).encode()


def nanos(timestamp):
    whole, fraction = re.fullmatch(r"(.+)\.(\d{1,9})Z", timestamp).groups()
    return int(datetime.fromisoformat(whole + "+00:00").timestamp()) * 10**9 + int(
        fraction.ljust(9, "0")
    )


def dump(path, value):
    path.write_text(json.dumps(value, indent=2, ensure_ascii=False) + "\n")


def prepare(archive_run, detectr, out):
    out.mkdir(mode=0o700, parents=True, exist_ok=True)
    acquired = archive_run / "run-v2"
    evidence = (archive_run / "measured-v2.json").read_bytes()
    if sha256(evidence) != MEASURED_SHA256:
        raise ValueError("Unexpected acquisition evidence")
    measured = json.loads(evidence)
    archive = archive_run / "archive"
    if sha256(archive.read_bytes()) != measured["raw_archive_executable_sha256"]:
        raise ValueError("Archive verifier digest mismatch")
    receipt_file = acquired / "receipt-1.json"
    collection = acquired / "raw-collection"
    verified = subprocess.check_output([archive, "verify", collection, receipt_file])
    milestone = json.loads(verified)
    receipt = milestone["receipt"]
    if milestone["receipt_sha256"] != RECEIPT_SHA256:
        raise ValueError("Expected the first acquired object")
    raw_hash = receipt["input_sha256"]
    (blob,) = (collection / ".sources").rglob(raw_hash)
    raw = blob.read_bytes()
    if raw != (acquired / "raw.ndjson").read_bytes() or sha256(raw) != raw_hash:
        raise ValueError("Raw records disagree with custody")
    source = urlsplit(receipt["source"])
    (version,) = parse_qs(source.query)["versionId"]
    mapping = BucketMap.model_validate_json(
        (archive_run / "workspace/experiments/bucket-site/buckets-v1.json").read_bytes()
    )
    revision = sha256(mapping.model_dump_json().encode())
    (site,) = [rule.site_id for rule in mapping.rules if rule.bucket == source.netloc]
    if [source.netloc, site, revision] not in measured[
        "mapping_assignments"
    ] or site != measured["original_version_bound_to"]:
        raise ValueError("Original acquisition binding mismatch")
    binding = {
        "tenant": TENANT,
        "endpoint": ENDPOINT,
        "bucket": source.netloc,
        "object_key": unquote(source.path[1:]),
        "version_id": version,
        "site_id": site,
        "mapping_revision": revision,
        "receipt_sha256": RECEIPT_SHA256,
    }
    dump(out / "binding.json", binding)
    (out / "raw.ndjson").write_bytes(raw)
    (out / "raw-receipt.json").write_bytes(receipt_file.read_bytes())
    events = []
    ids = []
    for line, data in enumerate(raw.splitlines(), 1):
        row = Envelope.model_validate_json(data)
        event_id = sha256(
            compact(["alertr.raw-record/1", TENANT, ENDPOINT, RECEIPT_SHA256, line])
        )
        ts = nanos(row.fields["SystemTime"])
        events.append(
            {
                "id": event_id,
                "at": ts // 10**9,
                "logsource": {
                    "product": "windows",
                    "category": "service_installation"
                    if row.kind == "security"
                    else "process_creation",
                    "service": row.kind,
                },
                "fields": {**row.fields, "detectr.timestamp_ns": ts},
            }
        )
        ids.append({"line": line, "source_event_id": event_id, "timestamp_ns": ts})
    dump(out / "lines.json", ids)
    batch = out / "batch.json"
    package = out / "package.json"
    dump(
        batch,
        {
            "format": "detectr.batch/1",
            "tenant": TENANT,
            "evaluated_at": max(e["at"] for e in events) + 1,
            "events": events,
        },
    )
    dump(
        package,
        {
            "format": "detectr.package/1",
            "id": RULE,
            "revision": "v1",
            "mode": "streaming",
            "rules": RULE_TEXT,
            "checks": [],
        },
    )
    receipt_path = out / "match-receipt.json"
    match_receipt = subprocess.check_output([detectr, "match", package, batch])
    receipt_path.write_bytes(match_receipt)
    publications = subprocess.check_output(
        [detectr, "finding-publications", receipt_path, sha256(match_receipt), batch]
    )
    findings = json.loads(publications)
    expected = {r["source_event_id"]: r["timestamp_ns"] for r in ids[:2]}
    actual = {f["source_event_id"]: nanos(f["observed_at"]) for f in findings}
    if (
        actual != expected
        or len(findings) != 2
        or json.loads(match_receipt)["processed"] != 4
    ):
        raise ValueError(
            "Expected two timestamp-preserving 4697 publications from four raw records"
        )
    (out / "findings.json").write_bytes(publications)
    # These ticket records exercise integration. They are authored independently of adjudicated work orders.
    tickets = [
        {
            "id": "CHG-LAB-01",
            "text": "Install the AshLogRotate service on FILE-01.office.example using C:\\Windows\\System32\\ashlogrotate.exe.",
        },
        {
            "id": "CHG-LAB-02",
            "text": "Install the AshAccountBridge service on FILE-01.office.example using C:\\Program Files\\Office\\ashaccountbridge.exe.",
        },
    ]
    dump(
        out / "tickets.json",
        [
            {
                **ticket,
                "tenant": TENANT,
                "site_id": site,
                "revision": "v1",
                "available_at": "2025-05-12T08:00:00Z",
            }
            for ticket in tickets
        ],
    )
    for n, event in enumerate(events[:2], 1):
        fields = event["fields"]
        dump(
            out / f"worker-request-{n}.json",
            {
                "alert": {
                    "host": fields["Computer"],
                    "service": fields["ServiceName"],
                    "executable": fields["ServiceFileName"],
                },
                "tickets": tickets,
            },
        )
    files = (
        "raw-receipt.json",
        "raw.ndjson",
        "binding.json",
        "lines.json",
        "package.json",
        "batch.json",
        "match-receipt.json",
        "findings.json",
        "tickets.json",
        "worker-request-1.json",
        "worker-request-2.json",
    )
    return {
        "archive_sha256": sha256(archive.read_bytes()),
        "detectr_sha256": sha256(detectr.read_bytes()),
        "raw_receipt_sha256": RECEIPT_SHA256,
        "measured_sha256": MEASURED_SHA256,
        "records": len(events),
        "findings": len(findings),
        "files": {name: sha256((out / name).read_bytes()) for name in files},
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive_run", type=Path)
    parser.add_argument("detectr", type=Path)
    parser.add_argument("out", type=Path)
    args = parser.parse_args()
    print(json.dumps(prepare(args.archive_run, args.detectr, args.out), indent=2))
