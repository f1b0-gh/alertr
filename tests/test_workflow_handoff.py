"""Filesystem handoff and atomic publication to an isolated PG19 with Lookout 0008."""

import hashlib
import json
import os
import subprocess
import sys
import tempfile
import unittest
from argparse import Namespace
from pathlib import Path
from unittest.mock import patch
from uuid import uuid4

import psycopg

from assess import Binding, compact, key, sha
from dispatch import register

ROOT = Path(__file__).resolve().parents[1]
CUTOFF = "1970-01-01T01:00:00Z"


class HandoffInput(unittest.TestCase):
    def test_exact_native_objects_and_strict_array(self):
        import dispatch

        first = '{"quoted":"\\u00e9 { } ], [","x": [1, 2]}'
        second = '{ "é": true }'
        array = f" \n[\t{first},\r\n{second}\n]\r\n".encode()
        self.assertEqual(
            list(dispatch.native_objects(array)),
            [(json.loads(first), first), (json.loads(second), second)],
        )
        self.assertEqual(list(dispatch.native_objects(b" [ \t ]\n")), [])
        for bad in (
            b"{}",
            b"[{}{}]",
            b"[{},]",
            b"[{}] null",
            b"[{},\xff]",
            b'[{"a":{"k":1,"k":2}}]',
            b"[1]",
            b"\x0b[]",
            ('[{"k":"' + "é" * 4096 + '"}]').encode(),
        ):
            with self.subTest(bad=bad[:25]), self.assertRaises(ValueError):
                list(dispatch.native_objects(bad))

    def test_default_profile_is_owned_by_alertr(self):
        result = subprocess.run(
            [sys.executable, ROOT / "dispatch.py", "--help"],
            capture_output=True,
            check=True,
            text=True,
        )
        self.assertIn("/etc/alertr/alerts.json", result.stdout)
        self.assertNotIn("/etc/pipelinr/alerts.json", result.stdout)


@unittest.skipUnless(
    os.environ.get("ALERTR_TEST_LOOKOUT") == "1",
    "requires disposable PostgreSQL with Lookout migrations through 0008",
)
class AtomicHandoff(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.directory = Path(tmp.name)
        self.db = psycopg.connect(autocommit=True)
        self.addCleanup(self.db.close)
        self.tenant = "handoff-" + uuid4().hex
        self.job = sha(self.tenant.encode())
        self.db.execute(
            """WITH team AS (INSERT INTO lookout.team(name) VALUES (%s)
                    RETURNING id) INSERT INTO lookout.registry_tenant(tenant,team_id)
                    SELECT %s,id FROM team""",
            (self.tenant, self.tenant),
        )
        # Ordinary CLI connects separately so assertions see actual commits and rollbacks.
        self.save(
            "profile",
            {
                "destination": "postgresql",
                "timeout_ms": 4000,
                "max_in_flight": 1,
                "connection_string": self.db.info.dsn,
            },
        )
        raw = (
            compact(
                {
                    "kind": "security",
                    "fields": {
                        "SystemTime": "1970-01-01T00:00:01Z",
                        "Computer": "host",
                        "EventID": "4697",
                        "ServiceName": "service",
                        "ServiceFileName": "service.exe",
                        "EventRecordID": "1",
                    },
                }
            )
            + b"\n"
        )
        self.path("raw").write_bytes(raw)
        receipt = {
            "version": "normalizr.raw/1",
            "id": "0" * 64,
            "source": "s3://input/raw?versionId=v1",
            "input_sha256": sha(raw),
            "input_bytes": len(raw),
            "format": "envelope",
        }
        digest = sha(compact(receipt))
        self.save("raw-receipt", {"receipt": receipt, "receipt_sha256": digest})
        binding = Binding(
            tenant=self.tenant,
            site_id="north",
            endpoint="ingest",
            bucket="input",
            object_key="raw",
            version_id="v1",
            mapping_revision="a" * 64,
            receipt_sha256=digest,
        )
        self.save("binding", binding.model_dump())
        register(self.db, binding)
        self.event_id = key("alertr.raw-record/1", self.tenant, "ingest", digest, 1)
        self.make_findings(["rule-é", "rule-two"])

    def path(self, name):
        return self.directory / name

    def save(self, name, value):
        self.path(name).write_bytes(compact(value))

    def make_findings(self, rules):
        package, batch = "a" * 64, "b" * 64
        self.save(
            "match-receipt",
            {
                "format": "detectr.matches/1",
                "mode": "streaming",
                "package_sha256": package,
                "batch_sha256": batch,
                "processed": 1,
                "matches": [
                    {
                        "package_sha256": package,
                        "batch_sha256": batch,
                        "event_id": self.event_id,
                        "rule_id": rule,
                    }
                    for rule in rules
                ],
            },
        )
        digest = sha(self.path("match-receipt").read_bytes())
        self.bodies = {}
        for rule in rules:
            candidate = key(
                "detectr.advice-candidate/1",
                self.tenant,
                package,
                rule,
                self.event_id,
                1,
            )
            fmt = "detectr.finding-publication/1"
            finding = key(fmt, "finding", digest, candidate)
            observed = "1970-01-01T00:00:01Z"
            body = {
                "format": fmt,
                "kind": "finding",
                "tenant": self.tenant,
                "publication_id": finding,
                "candidate_id": candidate,
                "receipt_sha256": digest,
                "source_event_id": self.event_id,
                "observed_at": observed,
                "event": {
                    "@timestamp": observed,
                    "ecspect": {"class": "detection", "activity": "alert"},
                    "event": {
                        "action": "alert",
                        "category": ["intrusion_detection"],
                        "dataset": "detectr.matches",
                        "id": finding,
                        "kind": "alert",
                    },
                    "rule": {"id": rule},
                },
            }
            self.bodies[finding] = json.dumps(
                body, indent=1, ensure_ascii=True
            ).encode()
        self.write_array(self.bodies.values())

    def write_array(self, bodies):
        self.path("findings").write_bytes(
            b" [\r\n" + b",\r\n".join(bodies) + b"\n]\t\n"
        )

    def run_process(self, *args, job=None, cutoff=CUTOFF, expect=True, legacy=False):
        job = self.job if job is None else job
        command = [
            sys.executable,
            ROOT / "dispatch.py",
            "--destination",
            self.path("profile"),
            "process",
            "--cutoff",
            cutoff,
        ]
        if not legacy:
            command.extend(["--workflow-handoff", "--handoff-id", job])
        for name in ("findings", "binding", "match-receipt", "raw-receipt", "raw"):
            command.extend(["--" + name, self.path(name)])
        result = subprocess.run(command + list(args), capture_output=True, check=False)
        if expect:
            self.assertEqual(result.returncode, 0, result.stderr)
            if legacy:
                return [json.loads(row) for row in result.stdout.splitlines()]
            self.assertEqual(
                json.loads(result.stdout),
                {
                    "format": "alertr.workflow-ack/1",
                    "handoff_id": job,
                    "findings_sha256": hashlib.sha256(
                        self.path("findings").read_bytes()
                    ).hexdigest(),
                    "committed": len(self.bodies),
                },
            )
        else:
            self.assertNotEqual(result.returncode, 0)
            self.assertIn(b"Dispatch failed:", result.stderr)
            self.assertEqual(result.stdout, b"")

    def projections(self):
        return dict(
            self.db.execute(
                "SELECT publication_id,encode(payload_sha256,'hex') "
                "FROM lookout.detectr_finding WHERE tenant=%s",
                (self.tenant,),
            ).fetchall()
        )

    def heads(self):
        return dict(
            self.db.execute(
                "SELECT finding_id,revision FROM alertr.current_alert WHERE tenant=%s",
                (self.tenant,),
            ).fetchall()
        )

    def test_existing_heads_gain_native_projection_and_exact_replay(self):
        first = self.run_process(legacy=True)
        first_heads = {a["event"]["id"]: a["alertr"]["revision"] for a in first}
        self.assertEqual(self.projections(), {})
        self.run_process()
        self.run_process()
        self.assertEqual(
            self.projections(),
            {i: hashlib.sha256(b).hexdigest() for i, b in self.bodies.items()},
        )
        self.assertEqual(self.heads(), first_heads)
        self.save("prev", first_heads)
        self.run_process(
            "--predecessors",
            self.path("prev"),
            cutoff="1970-01-01T02:00:00Z",
            job=sha((self.tenant + "second").encode()),
        )
        latest = self.heads()
        self.assertNotEqual(first_heads, latest)
        self.run_process()
        self.assertEqual(self.heads(), latest)
        self.write_array([b.replace(b'": ', b'":') for b in self.bodies.values()])
        self.run_process(expect=False)
        self.assertEqual(self.heads(), latest)

    def test_stale_second_predecessor_rolls_back_whole_batch(self):
        self.save("stale", {max(self.bodies): "f" * 64})
        self.run_process("--predecessors", self.path("stale"), expect=False)
        self.assertEqual(self.heads(), {})
        self.assertEqual(self.projections(), {})
        self.run_process()
        self.assertEqual(set(self.heads()), set(self.projections()))

    def test_conflicting_second_projection_rolls_back_first_canonical_revision(self):
        conflict = max(self.bodies)
        # Simulate a native projection received before this workflow was deployed.
        original = self.bodies[conflict].replace(b'": ', b'":')
        self.db.execute(
            "SELECT lookout.project_detectr(%s,%s,%s)",
            (self.tenant, conflict, original.decode()),
        )
        self.run_process(expect=False)
        self.assertEqual(
            self.projections(), {conflict: hashlib.sha256(original).hexdigest()}
        )
        self.assertEqual(self.heads(), {})

    def provider_inputs(self):
        self.save(
            "tickets",
            [
                {
                    "id": "T",
                    "tenant": self.tenant,
                    "site_id": "north",
                    "revision": "v1",
                    "text": "first passage and second passage",
                    "available_at": "1970-01-01T00:00:00Z",
                }
            ],
        )
        self.save(
            "executor",
            {
                "enabled": True,
                "runtime": "/opt/wasmtime",
                "runtime_sha256": "a" * 64,
                "component": "/opt/ticket.wasm",
                "component_sha256": "b" * 64,
                "endpoint": "https://gpu.invalid/worker",
            },
        )
        return Namespace(
            binding=self.path("binding"),
            findings=self.path("findings"),
            cutoff=CUTOFF,
            raw=self.path("raw"),
            raw_receipt=self.path("raw-receipt"),
            match_receipt=self.path("match-receipt"),
            foundation_executor=self.path("executor"),
            tickets=self.path("tickets"),
            predecessors=None,
            ecspect=None,
            catalogue=None,
            scratch=None,
            timeout=180,
            validation_timeout=3600,
            pipelinr_findings=None,
            workflow_handoff=True,
            handoff_id=self.job,
        )

    def reply(self, quote):
        from assess import MODEL, MODEL_REVISION, PROMPT

        return {
            "status": "ok",
            "answer": {
                "nomination": {"ticket": "T", "quote": quote},
                "execution": {
                    "model": MODEL,
                    "revision": MODEL_REVISION,
                    "device": "cuda:0",
                    "gpu": "test",
                    "cuda": "test",
                    "prompt_sha256": sha(PROMPT.read_bytes()),
                    "weight_updates": 0,
                },
            },
        }

    def test_postgres_recovers_lost_ack_without_rerunning_changed_provider(self):
        from dispatch import PostgresStore, dispatch

        args = self.provider_inputs()
        binding = Binding.model_validate_json(self.path("binding").read_bytes())
        store = PostgresStore(self.db)
        with patch(
            "wasi_executor.FoundationExecutor.consult",
            return_value=self.reply("first passage"),
        ):
            ack = dispatch(store, args, binding)
        heads = self.heads()
        with patch(
            "wasi_executor.FoundationExecutor.consult",
            return_value=self.reply("second passage"),
        ) as provider:
            self.assertEqual(dispatch(store, args, binding), ack)
            provider.assert_not_called()
            args.cutoff = "1970-01-01T02:00:00Z"
            with self.assertRaises(ValueError):
                dispatch(store, args, binding)
            provider.assert_not_called()
        self.assertEqual(self.heads(), heads)
        row = self.db.execute(
            "SELECT revisions FROM alertr.workflow_receipt WHERE handoff_id=%s",
            (self.job,),
        ).fetchone()
        self.assertEqual(row, (heads,))

    @unittest.skipUnless(
        os.environ.get("ALERTR_TEST_ELASTIC_CONFIG"),
        "requires disposable Elasticsearch",
    )
    def test_elastic_prefix_and_lost_ack_reuse_selected_provider_answers(self):
        from dispatch import dispatch
        from elastic_sink import load_config
        from elastic_store import ElasticStore

        args = self.provider_inputs()
        binding = Binding.model_validate_json(self.path("binding").read_bytes())
        store = ElasticStore(
            load_config(Path(os.environ["ALERTR_TEST_ELASTIC_CONFIG"])), self.tenant
        )
        store.init()
        for index in (store.alerts, store.bindings, store.state):
            self.addCleanup(index.request, "DELETE")
        store.register(binding)
        first, last = sorted(self.bodies)
        deliver = store.alerts.deliver

        def interrupt(generation, alert):
            if alert["event"]["id"] == last:
                raise OSError("interrupted")
            return deliver(generation, alert)

        with (
            patch.object(store.alerts, "deliver", side_effect=interrupt),
            patch(
                "wasi_executor.FoundationExecutor.consult",
                return_value=self.reply("first passage"),
            ),
            self.assertRaises(OSError),
        ):
            dispatch(store, args, binding)
        self.assertEqual(store.alerts.request("GET", "/_doc/" + first)[0], 200)
        self.assertEqual(store.alerts.request("GET", "/_doc/" + last)[0], 404)
        with patch(
            "wasi_executor.FoundationExecutor.consult",
            return_value=self.reply("second passage"),
        ) as provider:
            ack = dispatch(store, args, binding)
            self.assertEqual(dispatch(store, args, binding), ack)
            provider.assert_not_called()
            args.cutoff = "1970-01-01T02:00:00Z"
            with self.assertRaises(ValueError):
                dispatch(store, args, binding)
            provider.assert_not_called()
        for finding in self.bodies:
            status, hit = store.alerts.request("GET", "/_doc/" + finding)
            self.assertEqual((status, hit["_version"]), (200, 1))
            self.assertEqual(
                hit["_source"]["alertr"]["capabilities"][1]["possible_related_change"][
                    "quote"
                ],
                "first passage",
            )

    def test_zero_batch_ack_and_invalid_scope(self):
        self.make_findings([])
        self.run_process()
        # No canonical head exists to catch an implementation that rebinds this job.
        self.run_process(cutoff="1970-01-01T02:00:00Z", expect=False)
        self.run_process(job="bad", expect=False)
        self.run_process(cutoff="invalid", expect=False)
        self.save("predecessors", {"f" * 64: "a" * 64})
        self.run_process("--predecessors", self.path("predecessors"), expect=False)
        self.assertFalse(self.heads())

    def test_duplicate_batch_has_no_ack_or_side_effects(self):
        self.write_array([next(iter(self.bodies.values()))] * 2)
        self.run_process(expect=False)
        self.assertFalse(self.heads())
        self.assertFalse(self.projections())
