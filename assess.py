"""Consolidate a native Detectr match with receipt-bound Windows evidence."""

import calendar
import hashlib
import json
import re
import subprocess
from datetime import datetime
from pathlib import Path
from typing import Annotated, Literal
from urllib.parse import quote

from pydantic import BaseModel, ConfigDict, StringConstraints

MODEL = "fdtn-ai/Foundation-Sec-1.1-8B-Instruct"
MODEL_REVISION = "243b27655e01c87cc04fdb88632be7cd9e55ac1f"
PROMPT = Path(__file__).parent / "capabilities/change-ticket/prompt.txt"
Text = Annotated[str, StringConstraints(min_length=1, max_length=4096, pattern=r"\S")]
Sha = Annotated[str, StringConstraints(pattern=r"^[a-f0-9]{64}$")]


def require(test, message):
    if not test:
        raise ValueError(message)


def unique(pairs):
    result = {}
    for k, v in pairs:
        require(k not in result, "duplicate JSON field")
        result[k] = v
    return result


def parse(data):
    return json.loads(data, object_pairs_hook=unique)


def read(path, limit=16 << 20):
    with path.open("rb") as stream:
        data = stream.read(limit + 1)
    require(len(data) <= limit, "input exceeds size limit")
    return data


def compact(value, *, sort=False):
    return json.dumps(
        value,
        ensure_ascii=False,
        separators=(",", ":"),
        sort_keys=sort,
        allow_nan=False,
    ).encode()


def sha(data):
    return hashlib.sha256(data).hexdigest()


def key(*parts):
    return sha(compact(parts))


def instant(value):
    match = re.fullmatch(
        r"(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(?:\.(\d{1,9}))?(Z|[+-]\d\d:\d\d)", value
    )
    require(match, "expected RFC 3339 timestamp with timezone")
    seconds = datetime.fromisoformat(match[1] + match[3])
    return calendar.timegm(seconds.utctimetuple()) * 10**9 + int(
        (match[2] or "").ljust(9, "0")
    )


class Contract(BaseModel):
    model_config = ConfigDict(
        extra="forbid", strict=True, frozen=True, hide_input_in_errors=True
    )


class Binding(Contract):
    tenant: Text
    site_id: Text
    endpoint: Text
    bucket: Text
    object_key: Text
    version_id: Text
    mapping_revision: Sha
    receipt_sha256: Sha


class Finding(Contract):
    format: Literal["detectr.finding-publication/1"]
    kind: Literal["finding"]
    tenant: Text
    publication_id: Sha
    candidate_id: Sha
    receipt_sha256: Sha
    source_event_id: Sha
    observed_at: Text
    event: dict


class Ticket(Contract):
    id: Text
    revision: Text
    text: Annotated[str, StringConstraints(min_length=1, max_length=8192)]
    tenant: Text
    site_id: Text
    available_at: Text


class Nomination(Contract):
    ticket: Text | None
    quote: Text | None


class GPUExecution(Contract):
    model: Literal[MODEL]
    revision: Literal[MODEL_REVISION]
    device: Literal["cuda:0"]
    gpu: Text
    cuda: Text
    prompt_sha256: Sha
    weight_updates: Literal[0]


class WorkerReply(Contract):
    nomination: Nomination
    execution: GPUExecution


def eligible_tickets(rows, tenant, site_id, cutoff):
    selected = [
        t
        for t in rows
        if t.tenant == tenant
        and t.site_id == site_id
        and instant(t.available_at) <= cutoff
    ]
    require(len(selected) <= 4, "supply at most four eligible ticket candidates")
    require(len({t.id for t in selected}) == len(selected), "ambiguous ticket revision")
    return selected


def checked_nomination(response, tickets):
    answer = Nomination.model_validate(response)
    if answer.ticket is None and answer.quote is None:
        return None
    ticket = next((t for t in tickets if t.id == answer.ticket), None)
    require(
        ticket and answer.quote and answer.quote in ticket.text,
        "unverified candidate or passage",
    )
    return {
        "id": ticket.id,
        "revision": ticket.revision,
        "quote": answer.quote,
        "text_sha256": sha(ticket.text.encode()),
    }


def ticket_result(executor, facts, candidates, timeout):
    result = {"capability": "related_change", "status": "disabled"}
    if executor is None:
        return result
    if "service" not in facts or not candidates:
        return result | {"status": "inapplicable"}
    request = {
        "alert": {k: facts[k] for k in ("host", "service", "executable")},
        "tickets": [{"id": t.id, "text": t.text} for t in candidates],
    }
    result.update(
        provider=MODEL,
        model_revision=MODEL_REVISION,
        prompt_sha256=sha(PROMPT.read_bytes()),
        request_sha256=sha(compact(request)),
        candidates=[
            {
                "id": t.id,
                "revision": t.revision,
                "text_sha256": sha(t.text.encode()),
                "available_at": t.available_at,
            }
            for t in candidates
        ],
    )
    result["executor"] = {
        "kind": "wasi-http/0.3",
        "component_sha256": executor.component_sha256,
        "runtime_sha256": executor.runtime_sha256,
    }
    try:
        reply = executor.consult(compact(request), timeout)
        require(isinstance(reply, dict), "invalid WASI reply")
        if reply in ({"status": "unavailable"}, {"status": "invalid"}):
            return result | reply
        require(
            set(reply) == {"status", "answer"} and reply["status"] == "ok",
            "invalid WASI reply",
        )
        answer = WorkerReply.model_validate(reply["answer"])
        require(
            answer.execution.prompt_sha256 == result["prompt_sha256"],
            "unexpected worker prompt",
        )
        suggestion = checked_nomination(answer.nomination, candidates)
        result["execution"] = answer.execution.model_dump()
    except subprocess.TimeoutExpired:
        return result | {"status": "timeout"}
    except (OSError, subprocess.CalledProcessError):
        return result | {"status": "unavailable"}
    except (ValueError, UnicodeError):
        return result | {"status": "invalid"}
    if suggestion is None:
        return result | {"status": "abstained"}
    return result | {"status": "suggested", "possible_related_change": suggestion}


def verified_records(binding, milestone, raw):
    receipt = milestone["receipt"]
    ordered = {
        k: receipt[k]
        for k in ("version", "id", "source", "input_sha256", "input_bytes", "format")
    }
    require(
        receipt == ordered and receipt["version"] == "normalizr.raw/1",
        "unknown raw receipt",
    )
    require(
        sha(compact(ordered)) == milestone["receipt_sha256"] == binding.receipt_sha256,
        "raw receipt does not match ingest binding",
    )
    source = f"s3://{binding.bucket}/{binding.object_key}?versionId={quote(binding.version_id, safe='')}"
    require(
        binding.version_id != "null" and receipt["source"] == source,
        "different S3 object version",
    )
    require(
        len(raw) == receipt["input_bytes"] and sha(raw) == receipt["input_sha256"],
        "different raw bytes",
    )
    require(raw.count(b"\n") <= 65536, "raw envelope exceeds record limit")
    records = {}
    for line, data in enumerate(raw.splitlines(), 1):
        record_id = key(
            "alertr.raw-record/1",
            binding.tenant,
            binding.endpoint,
            binding.receipt_sha256,
            line,
        )
        records[record_id] = (line, data)
    return records


def prepare_matches(data):
    receipt = parse(data)
    require(
        receipt["format"] == "detectr.matches/1" and receipt["mode"] == "streaming",
        "invalid match receipt",
    )
    pairs = set()
    for row in receipt["matches"]:
        require(
            row["package_sha256"] == receipt["package_sha256"]
            and row["batch_sha256"] == receipt["batch_sha256"],
            "inconsistent match receipt",
        )
        pair = (row["event_id"], row["rule_id"])
        require(pair not in pairs, "duplicate match")
        pairs.add(pair)
    return sha(data), receipt["package_sha256"], pairs


def consolidate(
    finding, binding, records, match, cutoff, tickets, executor=None, timeout=180
):
    require(binding.tenant == finding.tenant, "finding outside ingest tenant")
    observed = instant(finding.observed_at)
    require(observed <= instant(cutoff), "finding after evidence cutoff")
    line, data = records[finding.source_event_id]
    record = parse(data)
    fields = record["fields"]
    require(instant(fields["SystemTime"]) == observed, "raw observation time differs")
    event = finding.event
    rule = event["rule"]["id"]
    require(isinstance(rule, str) and rule.strip(), "missing native rule ID")
    match_sha, package_sha, pairs = match
    require(
        (finding.source_event_id, rule) in pairs
        and match_sha == finding.receipt_sha256,
        "unbound native match",
    )
    require(
        key(
            "detectr.advice-candidate/1",
            binding.tenant,
            package_sha,
            rule,
            finding.source_event_id,
            observed // 10**9,
        )
        == finding.candidate_id,
        "candidate ID mismatch",
    )
    require(
        key(finding.format, finding.kind, match_sha, finding.candidate_id)
        == finding.publication_id,
        "finding ID mismatch",
    )
    require(
        event
        == {
            "@timestamp": finding.observed_at,
            "ecspect": {"class": "detection", "activity": "alert"},
            "event": {
                "action": "alert",
                "category": ["intrusion_detection"],
                "dataset": "detectr.matches",
                "id": finding.publication_id,
                "kind": "alert",
            },
            "rule": {"id": rule},
        },
        "unexpected Detectr event",
    )
    require(
        fields.get("site.id", binding.site_id) == binding.site_id,
        "conflicting record site",
    )
    facts = {
        "host": fields["Computer"],
        "windows_event_id": fields["EventID"],
        "record_id": fields["EventRecordID"],
    }
    message = f"Detectr matched {rule} on {facts['host']}."
    if record["kind"] == "security" and fields["EventID"] == "4697":
        facts.update(
            service=fields["ServiceName"], executable=fields["ServiceFileName"]
        )
        message = f"Windows recorded installation of service {facts['service']} on {facts['host']}."
    require(
        all(
            isinstance(v, str) and v.strip() and len(v) <= 4096 for v in facts.values()
        ),
        "invalid source fact",
    )
    candidates = (
        eligible_tickets(tickets, binding.tenant, binding.site_id, instant(cutoff))
        if executor
        else []
    )
    optional = ticket_result(executor, facts, candidates, timeout)
    assessment = {
        "format": "alertr.alert/1",
        "evidence_cutoff": cutoff,
        "policy": "direct-evidence/1",
        "outcome": "partial"
        if optional["status"] in {"timeout", "unavailable", "invalid"}
        else "complete",
        "authorization": "unresolved",
        "evidence": {
            "ingest": binding.model_dump(),
            "raw_line": line,
            "raw_line_sha256": sha(data),
            "source_event_id": finding.source_event_id,
            "match_receipt_sha256": match_sha,
            "rule_package_sha256": package_sha,
            "facts": facts,
        },
        "capabilities": [
            {"capability": "direct_evidence", "status": "verified"},
            optional,
        ],
    }
    alert = {
        **event,
        "tenant": binding.tenant,
        "site": {"id": binding.site_id},
        "host": {"name": facts["host"]},
        "message": message,
        "alertr": assessment,
    }
    assessment["revision"] = sha(compact(alert, sort=True))
    return alert
