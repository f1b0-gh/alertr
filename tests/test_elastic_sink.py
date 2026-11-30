"""Use ALERTR_TEST_ELASTIC_CONFIG to test a disposable Elasticsearch instance."""

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from urllib.request import Request, urlopen
from uuid import uuid4

CONFIG = os.environ.get("ALERTR_TEST_ELASTIC_CONFIG")
SCRIPT = Path(__file__).resolve().parents[1] / "elastic_sink.py"
FINDING = "f" * 64


class ClientConfiguration(unittest.TestCase):
    def test_invalid_config_does_not_disclose_secrets_or_attempt_postgres(self):
        with tempfile.TemporaryDirectory() as location:
            config = Path(location) / "config.json"
            config.write_text(
                '{"endpoint":"http://user:private@example.invalid","api_key":"secret-token"}'
            )
            config.chmod(0o600)
            result = subprocess.run(
                [
                    sys.executable,
                    SCRIPT,
                    "--config",
                    config,
                    "--index",
                    "alerts",
                    "--tenant",
                    "fixture",
                    "--site",
                    "north",
                ],
                capture_output=True,
                text=True,
                check=False,
            )
        self.assertEqual(result.returncode, 1)
        self.assertIn("configuration", result.stderr)
        self.assertNotIn("private", result.stderr)
        self.assertNotIn("secret-token", result.stderr)

    def test_invalid_tail_of_client_config_is_rejected(self):
        from elastic_sink import load_config

        with tempfile.TemporaryDirectory() as location:
            config = Path(location) / "config.json"
            config.write_text(
                '{"endpoint":"https://localhost"}' + " " * 65536 + "invalid"
            )
            config.chmod(0o600)
            with self.assertRaisesRegex(ValueError, "configuration"):
                load_config(config)


@unittest.skipUnless(CONFIG, "requires a disposable Elasticsearch instance")
class ElasticDelivery(unittest.TestCase):
    def setUp(self):
        from elastic_sink import ElasticIndex, load_config

        config = load_config(Path(CONFIG))
        name = f"alertr-test-{uuid4().hex}"
        self.index_url = f"{config.endpoint}/{name}"
        self.sink = ElasticIndex(config, name)
        self.sink.ensure_index()
        self.addCleanup(self.request, "DELETE", "")

    def request(self, method, path, body=None):
        data = json.dumps(body).encode() if body is not None else None
        headers = {"Content-Type": "application/json"}
        with urlopen(
            Request(self.index_url + path, data=data, method=method, headers=headers),
            timeout=30,
        ) as reply:
            return json.load(reply)

    def test_term_search_preserves_source_and_old_replay_cannot_replace_it(self):
        old = {
            "@timestamp": "2026-05-01T04:05:06.123456789Z",
            "event": {"id": FINDING, "kind": "alert", "dataset": "detectr.matches"},
            "ecspect": {"class": "detection", "activity": "alert"},
            "rule": {"id": "test-rule"},
            "tenant": "fixture",
            "site": {"id": "north"},
            "host": {"name": "host-1"},
            "message": "Service installed",
            "alertr": {
                "revision": "1" * 64,
                "evidence": {"values": [2, 1, 1]},
                "capabilities": [],
            },
        }
        latest = old | {
            "alertr": old["alertr"]
            | {"revision": "2" * 64, "capabilities": [{"status": "unavailable"}]}
        }
        self.assertEqual(self.sink.deliver(10, old), "indexed")
        self.assertEqual(self.sink.deliver(11, latest), "indexed")
        before = self.request("GET", f"/_doc/{FINDING}")
        self.sink.ensure_index()
        self.assertEqual(self.sink.deliver(11, latest), "replayed")
        self.assertEqual(self.sink.deliver(10, old), "stale")
        with self.assertRaisesRegex(ValueError, "generation"):
            self.sink.deliver(11, old)
        changed = latest | {
            "alertr": latest["alertr"] | {"evidence": {"values": [2, True, 1]}}
        }
        with self.assertRaisesRegex(ValueError, "generation"):
            self.sink.deliver(11, changed)
        after = self.request("GET", f"/_doc/{FINDING}")
        self.assertEqual(after["_seq_no"], before["_seq_no"])
        self.assertEqual(after["_version"], 11)
        self.request("POST", "/_refresh")
        result = self.request(
            "POST", "/_search", {"query": {"term": {"event.kind": "alert"}}}
        )
        self.assertEqual(
            [(h["_id"], h["_source"]) for h in result["hits"]["hits"]],
            [(FINDING, latest)],
        )
