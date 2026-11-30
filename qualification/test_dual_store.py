"""Qualify dispatch and indexing against disposable PostgreSQL and loopback Elasticsearch.

Set libpq's PG* environment to a fresh database with Lookout's registered tenant.
Use a fresh index and output directory for each run. See --help for the native inputs.
"""

import argparse
import hashlib
import json
import subprocess
import sys
from pathlib import Path
from urllib.request import Request, urlopen

import psycopg
from pydantic import AnyHttpUrl, BaseModel
from test_siem_destination import expected_ack

ROOT = Path(__file__).resolve().parents[1]
CUTOFF = "2025-05-12T10:00:00Z"


class LocalElastic(BaseModel):
    endpoint: AnyHttpUrl


def check(ok, message):
    if not ok:
        raise ValueError(message)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def canonical(document):
    return json.dumps(
        document, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode()


def save(path, value):
    path.write_text(
        json.dumps(value, indent=2, ensure_ascii=False, sort_keys=True) + "\n"
    )


def command(*args, **options):
    argv = list(args)
    for name, value in options.items():
        argv.extend(("--" + name.replace("_", "-"), value))
    return subprocess.check_output(argv, cwd=ROOT)


def request(endpoint, path, body=None, method=None):
    req = Request(
        endpoint + path,
        data=None if body is None else canonical(body),
        headers={"Content-Type": "application/json"},
        method=method,
    )
    with urlopen(req, timeout=30) as reply:
        return json.load(reply)


def qualify(args):
    config = LocalElastic.model_validate_json(args.elastic_config.read_bytes())
    check(
        config.endpoint.host in ("127.0.0.1", "localhost", "[::1]"),
        "expected local qualification index",
    )
    endpoint = str(config.endpoint).rstrip("/")
    args.out.mkdir(mode=0o700, exist_ok=False)
    native = args.native
    source = json.loads((ROOT / "qualification/native-result.json").read_bytes())
    inputs = {k: sha((native / k).read_bytes()) for k in source["files"]}
    check(
        inputs == source["files"],
        "native input hashes differ from the qualified Scenar batch",
    )
    pubs = {
        row["publication_id"]: row
        for row in json.loads((native / "findings.json").read_bytes())
    }
    check(len(pubs) == 2, "expected the two native findings")
    binding = json.loads((native / "binding.json").read_bytes())
    scope = (binding["tenant"], binding["site_id"])
    preds = args.out / "predecessors.json"
    process = {
        "findings": native / "findings.json",
        "binding": native / "binding.json",
        "match_receipt": native / "match-receipt.json",
        "raw_receipt": native / "raw-receipt.json",
        "raw": native / "raw.ndjson",
        "cutoff": CUTOFF,
    }
    if args.ecspect is not None:
        process.update(
            ecspect=args.ecspect,
            catalogue=args.catalogue,
            scratch=args.out,
            validation_timeout="3600",
        )

    def sync(tenant, site):
        return json.loads(
            command(
                sys.executable,
                "elastic_sink.py",
                config=args.elastic_config,
                index=args.index,
                tenant=tenant,
                site=site,
            )
        )

    processor = [sys.executable, "dispatch.py", "--destination", args.destination]
    with psycopg.connect(autocommit=True) as db:
        command(*processor, "init")
        command(
            *processor,
            "register-binding",
            binding=native / "binding.json",
        )

        def handoff(stage, **flags):
            expected = expected_ack(stage, inputs["findings.json"], len(pubs))
            ack = json.loads(
                command(
                    *processor,
                    "process",
                    "--workflow-handoff",
                    handoff_id=expected["handoff_id"],
                    **process,
                    **flags,
                )
            )
            check(
                canonical(ack) == canonical(expected), "handoff acknowledgment differs"
            )
            return ack

        def committed(stage, ack):
            rows = db.execute(
                """SELECT h.receipt, a.alert FROM alertr.workflow_receipt h
                   CROSS JOIN LATERAL jsonb_each_text(h.revisions) r(finding_id, revision)
                   JOIN alertr.alert a ON a.revision=r.revision AND a.finding_id=r.finding_id
                   WHERE h.handoff_id=%s AND a.tenant=%s AND a.site_id=%s
                   ORDER BY a.finding_id""",
                (ack["handoff_id"], *scope),
            ).fetchall()
            check(
                all(r["ack"] == ack for r, _ in rows), "stored acknowledgment differs"
            )
            documents = [doc for _, doc in rows]
            save(args.out / f"{stage}-committed.json", documents)
            by_id = {doc["event"]["id"]: doc for doc in documents}
            check(
                len(documents) == len(by_id) == 2 and by_id.keys() == pubs.keys(),
                "dispatch identity mismatch",
            )
            for finding_id, doc in by_id.items():
                native_event = pubs[finding_id]["event"]
                check(
                    all(doc[key] == value for key, value in native_event.items()),
                    "Detectr event changed",
                )
                check(
                    (doc["tenant"], doc["site"]["id"]) == scope, "dispatch scope drift"
                )
            return by_id

        def verify(stage, documents, generation):
            stats = sync(*scope)
            rows = db.execute(
                """SELECT finding_id, revision, generation, alert FROM alertr.current_alert
                   WHERE tenant=%s AND site_id=%s""",
                scope,
            ).fetchall()
            check(len(rows) == len(documents), "PostgreSQL head count differs")
            sql = {}
            for finding_id, revision, ver, alert in rows:
                check(
                    ver == generation and revision == alert["alertr"]["revision"],
                    "PostgreSQL revision differs",
                )
                sql[finding_id] = alert
            request(endpoint, f"/{args.index}/_refresh", method="POST")
            filters = [{"term": {"tenant": scope[0]}}, {"term": {"site.id": scope[1]}}]
            query = {
                "bool": {
                    "filter": filters,
                    "must": [{"query_string": {"query": "event.kind:alert"}}],
                }
            }
            hits = request(
                endpoint,
                f"/{args.index}/_search",
                {"query": query, "track_total_hits": True, "version": True},
            )["hits"]
            check(
                hits["total"] == {"value": len(documents), "relation": "eq"},
                "Elasticsearch hit count differs",
            )
            check(
                request(endpoint, f"/{args.index}/_count")["count"] == len(documents),
                "unexpected extra indexed documents",
            )
            search = {}
            for hit in hits["hits"]:
                check(
                    hit["_version"] == generation
                    and hit["_id"] == hit["_source"]["event"]["id"],
                    "Elastic identity differs",
                )
                search[hit["_id"]] = hit["_source"]
            digests = {
                name: {k: sha(canonical(v)) for k, v in docs.items()}
                for name, docs in (
                    ("committed", documents),
                    ("postgres", sql),
                    ("elasticsearch", search),
                )
            }
            check(sql == documents == search, "a canonical alert differs across reads")
            check(
                digests["committed"] == digests["postgres"] == digests["elasticsearch"],
                "canonical JSON bytes differ",
            )
            save(args.out / f"{stage}-postgres.json", sql)
            save(args.out / f"{stage}-elasticsearch.json", hits)
            return {
                "generation": generation,
                "search_hits": hits["total"]["value"],
                "sync": stats,
                "sha256_by_finding": digests["committed"],
            }

        first = handoff("dual-initial")
        deterministic = committed("deterministic", first)
        retry = handoff("dual-initial")
        check(first == retry, "initial handoff retry differs")
        check(
            all(
                d["alertr"]["outcome"] == "complete"
                and d["alertr"]["capabilities"][-1]["status"] == "disabled"
                for d in deterministic.values()
            ),
            "unexpected deterministic assessment",
        )
        initial = verify("deterministic", deterministic, 1)
        check(
            initial["sync"] == {"indexed": 2, "stale": 0, "replayed": 0},
            "expected two initial inserts",
        )
        example_id = next(iter(pubs))
        example = request(
            endpoint,
            f"/{args.index}/_source/{example_id}?_source_excludes=alertr.evidence.ingest",
        )
        projection = json.loads(canonical(deterministic[example_id]))
        del projection["alertr"]["evidence"]["ingest"]
        check(
            example == projection,
            "Elasticsearch source filtering changed other alert fields",
        )
        save(args.out / "alert-example.json", example)
        disabled = args.out / "disabled-executor.json"
        save(disabled, {"enabled": False})
        disabled_ack = handoff("dual-explicit-disabled", foundation_executor=disabled)
        check(
            committed("explicit-disabled", disabled_ack) == deterministic,
            "explicit disabled mode differs from the default",
        )
        save(preds, {k: v["alertr"]["revision"] for k, v in deterministic.items()})
        log_offset = args.provider_access_log.stat().st_size
        optional_flags = {
            "predecessors": preds,
            "tickets": native / "tickets.json",
            "foundation_executor": args.foundation_executor,
        }
        optional_ack = handoff("dual-unavailable", **optional_flags)
        optional = committed("unavailable", optional_ack)
        check(
            handoff("dual-unavailable", **optional_flags) == optional_ack,
            "provider handoff retry differs",
        )
        check(
            all(
                d["alertr"]["outcome"] == "partial"
                and d["alertr"]["capabilities"][-1]["status"] == "unavailable"
                for d in optional.values()
            ),
            "unavailable provider did not produce partial results",
        )
        with args.provider_access_log.open("rb") as stream:
            stream.seek(log_offset)
            receipt = stream.read()
        requests = receipt.splitlines()
        check(
            len(requests) == 2
            and all(b'"POST ' in line and b'" 503 ' in line for line in requests),
            "expected two HTTP 503 responses from the isolated inference endpoint",
        )
        config = json.loads(args.foundation_executor.read_bytes())
        executor = {
            "kind": "wasi-http/0.3",
            "component_sha256": config["component_sha256"],
            "runtime_sha256": config["runtime_sha256"],
        }
        for finding_id, document in optional.items():
            provider = document["alertr"]["capabilities"][-1]
            check(
                provider["executor"] == executor and len(provider["candidates"]) == 2,
                "missing pinned WASI executor or eligible ticket candidates",
            )

            direct = deterministic[finding_id]["alertr"]
            check(
                document["alertr"]["evidence"] == direct["evidence"],
                "optional worker changed the direct evidence",
            )
            check(
                document["alertr"]["revision"] != direct["revision"],
                "optional evidence revision did not advance",
            )
        partial = verify("unavailable", optional, 2)
        check(
            partial["sync"] == {"indexed": 2, "stale": 0, "replayed": 0},
            "expected two updates",
        )
        old_ack = handoff("dual-initial")
        replay = committed("old-replay", old_ack)
        check(
            old_ack == first and replay == deterministic,
            "immutable replay did not return the original documents",
        )
        latest = verify("after-old-replay", optional, 2)
        check(
            latest["sync"] == {"indexed": 0, "stale": 0, "replayed": 2},
            "repeat sync changed the index",
        )
        outside = {}
        for label, tenant, site in (
            ("other_tenant", "outside-trial", scope[1]),
            ("other_site", scope[0], "outside-trial"),
        ):
            counts = sync(tenant, site)
            check(
                counts == {"indexed": 0, "stale": 0, "replayed": 0},
                "query admitted an outside scope",
            )
            outside[label] = counts
        version = db.execute("SHOW server_version").fetchone()[0]
        history = db.execute(
            "SELECT count(*) FROM alertr.alert WHERE tenant=%s AND site_id=%s",
            scope,
        ).fetchone()[0]
        check(history == 4, "expected exactly two revisions per native finding")
    return {
        "workspace": command(
            "jj",
            "log",
            "--ignore-working-copy",
            "-r",
            "@",
            "--no-graph",
            "-T",
            "working_copies.filter(|w| w.current_workspace()).map(|w| w.name())",
        ).decode(),
        "source_revision": command(
            "jj",
            "log",
            "--ignore-working-copy",
            "-r",
            "@-",
            "--no-graph",
            "-T",
            "commit_id",
        ).decode(),
        "example": {
            "file": "alert-example.json",
            "generation": 1,
            "source_excludes": ["alertr.evidence.ingest"],
        },
        "native_input_sha256": inputs,
        "first_ack": first,
        "retry_ack": retry,
        "unavailable_ack": optional_ack,
        "input_dataset": "Scenar office 9325011",
        "selection": "All four native envelopes; Windows Security EventID 4697 matched two service installations.",
        "evidence_features": [
            "Computer",
            "EventID",
            "EventRecordID",
            "SystemTime",
            "ServiceName",
            "ServiceFileName",
        ],
        "split": "all four records in one integration batch",
        "cutoff": CUTOFF,
        "scope": {"tenant": scope[0], "site_id": scope[1]},
        "records": source["records"],
        "matches": len(pubs),
        "default_and_explicitly_disabled_equal": True,
        "elasticsearch_version": request(endpoint, "/")["version"]["number"],
        "postgres_version": version,
        "total_alert_revisions": history,
        "validation_binary_sha256": sha(args.ecspect.read_bytes())
        if args.ecspect
        else None,
        "comparison": "Exact JSON and sorted compact UTF-8 SHA-256 for the acknowledged revisions, current_alert.alert and Elasticsearch _source.",
        "elasticsearch_query": "event.kind:alert with tenant and site.id filters",
        "outside_scope_sync": outside,
        "optional_provider": {
            "status": "unavailable",
            "executor": executor,
            "eligible_authored_tickets": 2,
            "observed_http_post_count": len(requests),
            "http_status": 503,
            "http_receipt_sha256": sha(receipt),
            "model_generations": 0,
            "weight_updates": 0,
            "provider": provider["provider"],
            "model_revision": provider["model_revision"],
            "request_sha256_by_finding": {
                key: alert["alertr"]["capabilities"][-1]["request_sha256"]
                for key, alert in optional.items()
            },
        },
        "deterministic": initial,
        "unavailable": partial,
        "after_old_replay": latest,
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--native",
        type=Path,
        required=True,
        help="directory produced by qualification/native_findings.py",
    )
    parser.add_argument(
        "--destination",
        type=Path,
        required=True,
        help="Alertr destination targeting the same disposable database as libpq",
    )
    parser.add_argument("--elastic-config", type=Path, required=True)
    parser.add_argument("--index", required=True)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument(
        "--foundation-executor",
        type=Path,
        required=True,
        help="WASI executor configuration for a deliberately unavailable inference service",
    )
    parser.add_argument(
        "--provider-access-log",
        type=Path,
        required=True,
        help="HTTP access log of the isolated 503 inference endpoint",
    )
    parser.add_argument("--ecspect", type=Path)
    parser.add_argument("--catalogue", type=Path)
    args = parser.parse_args()
    if bool(args.ecspect) != bool(args.catalogue):
        parser.error("--ecspect and --catalogue must be used together")
    save(args.out / "dual-store-result.json", qualify(args))
