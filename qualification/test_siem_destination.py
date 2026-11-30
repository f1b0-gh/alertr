"""Publish real Detectr findings and qualify one selected SIEM at a time.

Use an empty disposable destination per run, with Pipelinr/Lookout provisioned for
the native tenant on PostgreSQL and the Pipelinr custody index on Elasticsearch.
Stop that PostgreSQL service before the Elastic
run and supply its config to --unavailable-postgres. Compare the two run outputs
with the compare subcommand. All credentials stay in operator files.
"""

import argparse
import hashlib
import json
import os
import subprocess
import sys
from pathlib import Path
from urllib.parse import urlsplit
from urllib.request import Request, urlopen

import psycopg
from pydantic import BaseModel, SecretStr

ROOT = Path(__file__).resolve().parents[1]
CUTOFFS = ["2025-05-12T10:00:00Z", "2025-05-12T10:01:00Z", "2025-05-12T10:02:00Z"]


def check(ok, message):
    if not ok:
        raise AssertionError(message)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def canonical(obj):
    return json.dumps(
        obj, ensure_ascii=False, sort_keys=True, separators=(",", ":")
    ).encode()


def save(path, value):
    path.write_text(
        json.dumps(value, indent=2, ensure_ascii=False, sort_keys=True) + "\n"
    )
    return path


class PgTarget(BaseModel):
    connection_string: SecretStr

    def dsn(self):
        return self.connection_string.get_secret_value()


class ElasticTarget(BaseModel):
    endpoint: str
    index: str
    api_key: SecretStr | None = None

    def request(self, method, path, body=None):
        headers = {"Content-Type": "application/json"}
        if self.api_key:
            headers["Authorization"] = "ApiKey " + self.api_key.get_secret_value()
        req = Request(
            self.endpoint.rstrip("/") + path,
            data=None if body is None else canonical(body),
            headers=headers,
            method=method,
        )
        with urlopen(req, timeout=30) as reply:
            return json.load(reply)


def cli(argv, label, env, reject=()):
    run = subprocess.run(
        argv, cwd=ROOT, env=env, capture_output=True, timeout=180, check=False
    )
    if reject:
        check(
            run.returncode == 1
            and not run.stdout
            and b"Dispatch failed" in run.stderr
            and any(reason.encode() in run.stderr for reason in reject),
            f"{label} should refuse without emitting any alerts (exit {run.returncode})",
        )
    else:
        check(run.returncode == 0, f"{label} failed (exit {run.returncode})")
    return run.stdout


def search(target, tenant, site, generation=None):
    if isinstance(target, PgTarget):
        with psycopg.connect(target.dsn()) as db:
            rows = db.execute(
                """SELECT finding_id,alert,generation FROM alertr.current_alert
                   WHERE tenant=%s AND site_id=%s AND alert#>>'{event,kind}'='alert'""",
                (tenant, site),
            ).fetchall()
        check(
            all(v == generation for _, _, v in rows),
            "unexpected PostgreSQL head generation",
        )
        return {key: alert for key, alert, _ in rows}
    index = target.index + "-alertr"
    target.request("POST", f"/{index}/_refresh")
    terms = {"tenant": tenant, "site.id": site, "event.kind": "alert"}
    hits = target.request(
        "POST",
        f"/{index}/_search",
        {
            "query": {"bool": {"filter": [{"term": {k: v}} for k, v in terms.items()]}},
            "track_total_hits": True,
            "version": True,
        },
    )["hits"]
    check(
        all(
            hit["_id"] == hit["_source"]["event"]["id"]
            and hit["_version"] == generation
            for hit in hits["hits"]
        ),
        "unexpected Elasticsearch head identity or generation",
    )
    docs = {hit["_source"]["event"]["id"]: hit["_source"] for hit in hits["hits"]}
    check(
        hits["total"] == {"relation": "eq", "value": len(docs)},
        "incomplete search or duplicate identity",
    )
    return docs


def postgres_unreachable(pg, container):
    if container:
        state = subprocess.check_output(
            ["docker", "inspect", "--format", "{{.State.Status}}", container], text=True
        ).strip()
        check(state == "exited", "qualification PostgreSQL container must be stopped")
    try:
        conn = psycopg.connect(pg.dsn(), connect_timeout=2)
    except psycopg.OperationalError:
        return
    conn.close()
    raise AssertionError(
        "Elasticsearch qualification requires PostgreSQL to be unreachable"
    )


def run(args):
    config = json.loads(args.destination.read_bytes())
    mode = config["destination"]
    env = {k: v for k, v in os.environ.items() if not k.startswith("PG")}
    # An unconfigured libpq caller cannot silently use a developer database.
    env.update(PGHOST=str(args.out / "no-default-database"), PGCONNECT_TIMEOUT="2")
    pg = None
    if mode == "elasticsearch":
        target = ElasticTarget.model_validate(config)
        origin = urlsplit(target.endpoint)
        check(
            origin.hostname in ("localhost", "127.0.0.1", "::1")
            and origin.scheme in ("http", "https")
            and not (
                origin.username or origin.password or origin.query or origin.fragment
            )
            and origin.path in ("", "/")
            and (not target.api_key or origin.scheme == "https"),
            "qualification requires a loopback Elasticsearch origin with HTTPS for API keys",
        )
        check(args.unavailable_postgres, "supply the offline PostgreSQL destination")
        pg = PgTarget.model_validate_json(args.unavailable_postgres.read_bytes())
        params = psycopg.conninfo.conninfo_to_dict(pg.dsn())
        check(
            params.get("host"), "the offline PG fixture must specify its host or socket"
        )
        env.update(
            {
                env_key: params[k]
                for k, env_key in [
                    ("host", "PGHOST"),
                    ("port", "PGPORT"),
                    ("dbname", "PGDATABASE"),
                    ("user", "PGUSER"),
                ]
                if k in params
            }
        )
        postgres_unreachable(pg, args.stopped_pg_container)
        version = target.request("GET", "/")["version"]["number"]
    else:
        check(mode == "postgresql", "unknown destination")
        target = PgTarget.model_validate(config)
        with psycopg.connect(target.dsn()) as db:
            version = db.execute("SHOW server_version").fetchone()[0]

    native = args.native
    source = json.loads((ROOT / "qualification/native-result.json").read_bytes())
    inputs = {k: sha((native / k).read_bytes()) for k in source["files"]}
    check(
        inputs == source["files"],
        "fixture differs from the native Scenar qualification",
    )
    binding_path = native / "binding.json"
    binding = json.loads(binding_path.read_bytes())
    tenant, site = binding["tenant"], binding["site_id"]
    native_events = {
        f["publication_id"]: f["event"]
        for f in json.loads((native / "findings.json").read_bytes())
    }
    check(len(native_events) == 2, "expected two native fixture findings")
    args.out.mkdir(mode=0o700, exist_ok=False)
    ids = list(reversed(native_events))
    selection = save(args.out / "ordered-ids.json", ids)

    def alertr(operation, *flags, reject=()):
        return cli(
            [
                sys.executable,
                ROOT / "dispatch.py",
                "--destination",
                args.destination,
                operation,
                *flags,
            ],
            f"{mode} Alertr {operation}",
            env,
            reject,
        )

    publish = [
        args.pipelinr,
        "publish-detectr",
        "--destination",
        args.destination,
        "--tenant",
        tenant,
        "--input",
        native / "findings.json",
        "--sha256",
        inputs["findings.json"],
    ]
    publisher_hash = sha(args.pipelinr.read_bytes())
    first = json.loads(cli(publish, f"{mode} Pipelinr publish", env))
    retry = json.loads(cli(publish, f"{mode} Pipelinr retry", env))
    check(
        first == {"created": 2, "already_present": 0},
        "expected two new native publications",
    )
    check(
        retry == {"created": 0, "already_present": 2},
        "Pipelinr retry changed native custody",
    )
    check(
        sha(args.pipelinr.read_bytes()) == publisher_hash,
        "publisher changed during dispatch",
    )
    alertr("init")
    alertr("register-binding", "--binding", binding_path)
    alertr("register-binding", "--binding", binding_path)

    def process(cutoff, *, previous=None, registered=binding_path, reject=()):
        flags = [
            "--pipelinr-findings",
            selection,
            "--binding",
            registered,
            "--raw",
            native / "raw.ndjson",
            "--raw-receipt",
            native / "raw-receipt.json",
            "--match-receipt",
            native / "match-receipt.json",
            "--cutoff",
            cutoff,
        ]
        if previous:
            flags.extend(["--predecessors", previous])
        data = alertr("process", *flags, reject=reject)
        if reject:
            return
        alerts = [json.loads(line) for line in data.splitlines()]
        check(
            [d["event"]["id"] for d in alerts] == ids,
            "ordered publication identities differ",
        )
        docs = {d["event"]["id"]: d for d in alerts}
        for key, doc in docs.items():
            check(
                all(doc.get(k) == v for k, v in native_events[key].items()),
                "native event data changed",
            )
            check(
                (doc["tenant"], doc["site"]["id"]) == (tenant, site),
                "alert escaped its scope",
            )
            check(
                doc["alertr"]["evidence"]["ingest"] == binding, "ingest custody changed"
            )
        return docs

    initial = process(CUTOFFS[0])
    check(
        canonical(search(target, tenant, site, 1)) == canonical(initial),
        "initial search differs from stdout",
    )
    check(process(CUTOFFS[0]) == initial, "exact initial retry differs")
    heads = {k: v["alertr"]["revision"] for k, v in initial.items()}
    predecessor = save(args.out / "predecessors.json", heads)
    process(CUTOFFS[1], reject=("predecessor",))
    check(
        canonical(search(target, tenant, site, 1)) == canonical(initial),
        "missing predecessor changed the head",
    )
    next_docs = process(CUTOFFS[1], previous=predecessor)
    check(
        all(next_docs[k]["alertr"]["revision"] != heads[k] for k in ids),
        "revision failed to advance",
    )
    check(
        canonical(search(target, tenant, site, 2)) == canonical(next_docs),
        "advanced head search differs from stdout",
    )
    check(
        process(CUTOFFS[1], previous=predecessor) == next_docs,
        "exact revised retry differs",
    )
    process(CUTOFFS[2], previous=predecessor, reject=("predecessor",))
    check(
        process(CUTOFFS[0]) == initial,
        "historical retry failed to return the original assessment",
    )
    outside_site = save(
        args.out / "outside-site.json", binding | {"site_id": "unregistered-site"}
    )
    alertr(
        "register-binding",
        "--binding",
        outside_site,
        reject=("already bound", "binding absent"),
    )
    process(CUTOFFS[0], registered=outside_site, reject=("binding absent",))
    outside_tenant = save(
        args.out / "outside-tenant.json", binding | {"tenant": "unrelated-tenant"}
    )
    alertr("register-binding", "--binding", outside_tenant)
    process(CUTOFFS[0], registered=outside_tenant, reject=("finding missing",))
    check(
        search(target, "unrelated-tenant", site) == {},
        "outside-tenant search returned an alert",
    )
    check(
        search(target, tenant, "unregistered-site") == {},
        "outside-site search returned an alert",
    )
    check(
        canonical(search(target, tenant, site, 2)) == canonical(next_docs),
        "refusal or historical retry changed the current head",
    )
    if pg:
        postgres_unreachable(pg, args.stopped_pg_container)

    stages = {"initial": initial, "revised": next_docs}
    save(args.out / "canonical.json", stages)
    result = {
        "mode": mode,
        "version": version,
        "native_inputs_sha256": inputs,
        "pipelinr_binary_sha256": publisher_hash,
        "publish": first,
        "publish_retry": retry,
        "scope": {"tenant": tenant, "site_id": site},
        "sha256_by_stage": {
            s: {k: sha(canonical(d)) for k, d in docs.items()}
            for s, docs in stages.items()
        },
        "search_hits": len(next_docs),
        "wrong_scope_search_hits": 0,
        "historical_retry_preserved_head": True,
        "refused": [
            "missing_predecessor",
            "stale_predecessor",
            "site_rebinding",
            "unregistered_site",
            "wrong_tenant",
        ],
    }
    if pg:
        schema = (ROOT / "schema/elastic-siem-index.json").read_bytes()
        index = target.index + "-alertr"
        live = target.request("GET", f"/{index}/_mapping")[index]["mappings"]
        check(
            live == json.loads(schema)["mappings"],
            "live canonical mapping differs from the checked-in definition",
        )
        result["canonical_index_definition_sha256"] = sha(schema)
        result["live_mapping_sha256"] = sha(canonical(live))
        result["postgres_unreachable_before_and_after"] = True
        result["postgres_container_observed_stopped"] = bool(args.stopped_pg_container)
    save(args.out / "result.json", result)


def compare(args):
    results = [
        json.loads((d / "result.json").read_bytes())
        for d in (args.postgres, args.elastic)
    ]
    pg, es = results
    check(
        (pg["mode"], es["mode"]) == ("postgresql", "elasticsearch"),
        "wrong run directories",
    )
    for field in (
        "native_inputs_sha256",
        "pipelinr_binary_sha256",
        "scope",
        "sha256_by_stage",
        "publish",
        "publish_retry",
        "refused",
        "search_hits",
        "wrong_scope_search_hits",
    ):
        check(pg[field] == es[field], f"destinations differ on {field}")
    check(
        json.loads((args.postgres / "canonical.json").read_bytes())
        == json.loads((args.elastic / "canonical.json").read_bytes()),
        "canonical documents differ across stores",
    )

    baseline = json.loads((ROOT / "qualification/dual-store-result.json").read_bytes())
    check(
        pg["sha256_by_stage"]["initial"]
        == baseline["deterministic"]["sha256_by_finding"],
        "initial canonical documents differ from the previously qualified deterministic run",
    )

    def revision(workspace):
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
                cwd=workspace,
                text=True,
            )

        return {
            "workspace": jj(
                "working_copies.filter(|w| w.current_workspace()).map(|w| w.name())"
            ),
            "source_revision": jj("parents.first().commit_id()"),
        }

    result = {
        "alertr": revision(ROOT),
        "pipelinr": revision(args.pipelinr_workspace),
        "data": "Scenar office 9325011, four records, two Windows 4697 service installations",
        "features": [
            "Computer",
            "EventID",
            "EventRecordID",
            "SystemTime",
            "ServiceName",
            "ServiceFileName",
        ],
        "split": "all four records in one integration batch",
        "cutoffs": CUTOFFS,
        "comparison": "Exact full JSON from Alertr stdout and scoped searches on both selected stores at two revisions.",
        "initial_matches_dual_store_baseline": True,
        "generations_verified": [1, 2],
        "postgresql_version": pg["version"],
        "elasticsearch_version": es["version"],
        "canonical_index_definition_sha256": es["canonical_index_definition_sha256"],
        "live_mapping_sha256": es["live_mapping_sha256"],
        "postgres_unreachable_during_elasticsearch": es[
            "postgres_unreachable_before_and_after"
        ],
        "postgres_container_observed_stopped": es[
            "postgres_container_observed_stopped"
        ],
    }
    result.update({k: v for k, v in pg.items() if k not in ("mode", "version")})
    save(args.out, result)


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    subs = p.add_subparsers(dest="action", required=True)
    trial = subs.add_parser("run", help="use a fresh disposable destination")
    for flag in ("destination", "pipelinr", "native", "out"):
        trial.add_argument("--" + flag, type=Path, required=True)
    trial.add_argument(
        "--unavailable-postgres",
        type=Path,
        help="offline PG destination for the Elasticsearch run",
    )
    trial.add_argument(
        "--stopped-pg-container", help="also verify this Docker container is stopped"
    )
    diff = subs.add_parser(
        "compare", help="compare two completed runs and emit a compact public result"
    )
    for flag in ("postgres", "elastic", "pipelinr-workspace", "out"):
        diff.add_argument("--" + flag, type=Path, required=True)
    args = p.parse_args()
    for key, value in vars(args).items():
        if isinstance(value, Path):
            setattr(args, key, value.resolve())
    (run if args.action == "run" else compare)(args)
