"""Standalone publication contracts on a disposable Elasticsearch instance."""

import os
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest.mock import patch
from uuid import uuid4

from assess import Binding, compact, sha
from elastic_sink import ClientConfig, ElasticIndex, load_config

CONFIG = os.environ.get("ALERTR_TEST_ELASTIC_CONFIG")
FINDING = "e" * 64


class StorageInterface(unittest.TestCase):
    def test_cleartext_endpoint_with_credentials_is_rejected(self):
        with self.assertRaises(ValueError) as error:
            ClientConfig(endpoint="http://localhost", api_key="private-value")
        self.assertNotIn("private-value", str(error.exception))

    def test_malformed_header_never_leaks_api_key(self):
        with self.assertRaises(ValueError) as error:
            config = ClientConfig(
                endpoint="https://localhost", api_key="private-value\rX"
            )
            ElasticIndex(config, "test").request("GET")
        self.assertNotIn("private-value", str(error.exception))


@unittest.skipUnless(CONFIG, "requires a disposable Elasticsearch instance")
class StandalonePublication(unittest.TestCase):
    def setUp(self):
        from elastic_store import ElasticStore

        config = load_config(Path(CONFIG))
        name = f"alertr-test-{uuid4().hex}"
        self.store = ElasticStore(config, name)
        self.raw = ElasticIndex(config, name)
        self.alerts = ElasticIndex(config, name + "-alertr")
        self.state = ElasticIndex(config, name + "-alertr-state")
        self.bindings = ElasticIndex(config, name + "-alertr-bindings")
        for index in (self.raw, self.alerts, self.state, self.bindings):
            self.addCleanup(index.request, "DELETE")
        self.store.init()
        self.a = Binding(
            tenant="unit",
            site_id="north",
            endpoint="ingest",
            bucket="north-in",
            object_key="raw",
            version_id="v1",
            mapping_revision="a" * 64,
            receipt_sha256="b" * 64,
        )

    def alert(self, message):
        alert = {
            "event": {"id": FINDING, "kind": "alert"},
            "tenant": "unit",
            "site": {"id": "north"},
            "message": message,
            "ecspect": {"class": "detection", "activity": "alert"},
            "alertr": {
                "format": "alertr.alert/1",
                "evidence": {"ingest": self.a.model_dump()},
            },
        }
        alert["alertr"]["revision"] = sha(compact(alert, sort=True))
        return alert

    def current(self):
        status, hit = self.alerts.request("GET", f"/_doc/{FINDING}")
        self.assertEqual(status, 200)
        return hit

    def test_object_and_receipt_claims_prevent_rebinding(self):
        other_site = self.a.model_copy(update={"site_id": "south"})
        other_key = self.a.model_copy(update={"object_key": "different"})
        with self.assertRaises(ValueError):
            self.store.admitted(self.a)
        with self.assertRaises(ValueError):
            self.store.persist(self.alert("unregistered"), {}, None)
        self.store.register(self.a)
        self.store.register(self.a)
        for altered in (other_site, other_key):
            for method in (self.store.register, self.store.admitted):
                with self.assertRaises(ValueError):
                    method(altered)
        self.store.admitted(self.a)
        valid = other_key.model_copy(update={"receipt_sha256": "c" * 64})
        self.store.register(valid)
        self.store.admitted(valid)

    def test_ingest_registrar_operates_on_a_separate_binding_index(self):
        from elastic_store import ElasticStore

        self.alerts.request("DELETE")
        self.state.request("DELETE")
        registrar = ElasticStore(load_config(Path(CONFIG)), self.raw.index)
        registrar.register(self.a)
        registrar.admitted(self.a)
        self.assertEqual(self.bindings.request("POST", "/_refresh")[0], 200)
        self.assertEqual(self.bindings.request("GET", "/_count")[1]["count"], 2)

    def test_concurrent_successors_select_one_immutable_head(self):
        self.store.register(self.a)
        first = self.alert("first")
        self.store.persist(first, {"first": True}, None)
        previous = first["alertr"]["revision"]
        proposals = [self.alert("second"), self.alert("third")]

        def attempt(alert):
            try:
                self.store.persist(alert, {"next": True}, previous)
                return True
            except ValueError:
                return False

        with ThreadPoolExecutor(max_workers=2) as pool:
            outcomes = list(pool.map(attempt, proposals))
        self.assertEqual(sum(outcomes), 1)
        winner, loser = (
            proposals[outcomes.index(True)],
            proposals[outcomes.index(False)],
        )
        before = self.current()
        self.assertEqual(before["_source"], winner)
        self.assertEqual(before["_version"], 2)
        self.store.persist(first, {"changed": True}, None)
        self.store.persist(winner, {}, previous)
        with self.assertRaises(ValueError):
            self.store.persist(loser, {}, previous)
        with self.assertRaises(ValueError):
            self.store.persist(first | {"message": "forged"}, {}, None)
        self.assertEqual(self.current()["_seq_no"], before["_seq_no"])
        self.assertEqual(self.state.request("POST", "/_refresh")[0], 200)
        _, matches = self.state.request(
            "POST", "/_search", {"query": {"match_all": {}}, "size": 20}
        )
        receipts = [
            d["_source"]["validated_with"]
            for d in matches["hits"]["hits"]
            if "validated_with" in d["_source"]
        ]
        self.assertCountEqual(receipts, [{"first": True}, {"next": True}])

    def test_replay_repairs_interrupted_canonical_write(self):
        self.store.register(self.a)
        first, second = self.alert("first"), self.alert("second")
        self.store.persist(first, {}, None)
        with (
            patch.object(ElasticIndex, "deliver", side_effect=OSError("interrupted")),
            self.assertRaises(OSError),
        ):
            self.store.persist(second, {}, first["alertr"]["revision"])
        self.assertEqual(self.current()["_source"], first)
        self.store.persist(first, {}, None)
        self.assertEqual(self.current()["_source"], second)
        self.assertEqual(self.current()["_version"], 2)

    def test_external_version_ahead_of_selected_head_is_rejected(self):
        self.store.register(self.a)
        unexpected = self.alert("foreign writer")
        self.alerts.deliver(8, unexpected)
        with self.assertRaises(ValueError):
            self.store.persist(self.alert("selected"), {}, None)
        self.assertEqual(self.current()["_source"], unexpected)

    def test_canonical_write_overtaken_by_valid_successor_succeeds(self):
        self.store.register(self.a)
        first, second = self.alert("first"), self.alert("second")
        deliver = self.store.alerts.deliver

        def overtake(generation, alert):
            if generation == 1:
                self.store.persist(second, {}, first["alertr"]["revision"])
            return deliver(generation, alert)

        with patch.object(self.store.alerts, "deliver", side_effect=overtake):
            self.store.persist(first, {}, None)
        self.assertEqual(self.current()["_source"], second)

    def test_replay_when_another_writer_selects_two_revisions_during_the_read(self):
        self.store.register(self.a)
        first, second = self.alert("first"), self.alert("second")
        request = self.store.state.request
        advance = True

        def interleaved(method, suffix, *args, **kwargs):
            nonlocal advance
            result = request(method, suffix, *args, **kwargs)
            if advance and method == "GET" and suffix == f"/_doc/head-{FINDING}":
                advance = False
                self.store.persist(first, {}, None)
                self.store.persist(second, {}, first["alertr"]["revision"])
            return result

        with patch.object(self.store.state, "request", side_effect=interleaved):
            self.store.persist(first, {}, None)
        self.assertEqual(self.current()["_source"], second)

    def test_findings_use_exact_tenant_and_input_order(self):
        self.assertEqual(self.raw.request("PUT", payload={})[0], 200)
        ids = ["c" * 64, "b" * 64]
        rows = [{"publication_id": i, "tenant": "unit"} for i in ids]
        for i, row in zip(ids, rows):
            envelope = {"tenant": "unit", "id": i, "payload": compact(row).decode()}
            self.assertEqual(
                self.raw.request("PUT", f"/_create/unit:{i}", envelope)[0], 201
            )
        self.assertEqual(self.store.findings("unit", ids), rows)
        self.assertEqual(self.store.findings("unit", ids[::-1]), rows[::-1])
        with self.assertRaises(ValueError):
            self.store.findings("other", ids)
        with self.assertRaises(ValueError):
            self.store.findings("unit", ids * 2)
        for i, changed in enumerate(
            (
                {"id": ids[0]},
                {"tenant": "other"},
                {"payload": compact(rows[0] | {"tenant": "other"}).decode()},
                {"payload": compact(rows[0]).decode()},
                {"payload": " " * 8193},
            )
        ):
            publication = str(i) * 64
            envelope = {
                "tenant": "unit",
                "id": publication,
                "payload": compact(
                    {"tenant": "unit", "publication_id": publication}
                ).decode(),
            } | changed
            self.assertEqual(
                self.raw.request("PUT", f"/_create/unit:{publication}", envelope)[0],
                201,
            )
            with self.assertRaises(ValueError):
                self.store.findings("unit", [publication])
