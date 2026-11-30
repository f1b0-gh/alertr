import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
PG = {
    "destination": "postgresql",
    "connection_string": "host=/private/pg dbname=alerts user=publisher",
    "timeout_ms": 4000,
    "max_in_flight": 4,
}
ES = {
    "destination": "elasticsearch",
    "endpoint": "https://siem.example.org:9200",
    "index": "pipelinr-alerts",
    "api_key": None,
    "timeout_ms": 4000,
    "max_in_flight": 4,
}


class GlobalSIEM(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.path = Path(directory.name) / "alerts.json"

    def write(self, data):
        self.path.write_text(json.dumps(data))
        return self.path

    def test_same_profile_selects_store_for_every_operation(self):
        from siem_destination import read_destination

        for data in (PG, ES):
            with self.subTest(target=data["destination"]):
                profile = read_destination(self.write(data))
                self.assertEqual(profile.destination, data["destination"])
                self.assertEqual(profile.timeout_ms, data["timeout_ms"])

    def test_rejects_mixed_invalid_and_duplicate_configurations_before_delivery(self):
        from siem_destination import read_destination

        for data in (
            PG | {"index": "other"},
            PG | {"connection_string": "user=publisher"},
            ES | {"destination": "elastic"},
            ES | {"max_in_flight": 65},
            ES | {"timeout_ms": False},
            ES | {"index": "invalid.alias"},
            ES | {"endpoint": "http://user:sensitive@localhost:9200"},
            ES | {"api_key": "sensitive", "endpoint": "http://example.org"},
        ):
            with (
                self.subTest(data=list(data)),
                self.assertRaisesRegex(ValueError, "destination"),
            ):
                read_destination(self.write(data))
        self.path.write_text(
            '{"destination":"elasticsearch","destination":"postgresql"}'
        )
        with self.assertRaisesRegex(ValueError, "destination"):
            read_destination(self.path)

    def test_global_target_cannot_fall_back_or_be_overridden_by_pg_service(self):
        import dispatch

        self.write(ES)
        for args in (["--pg-service", "alternate", "init"], ["init"]):
            with (
                patch.object(dispatch, "DEFAULT_DESTINATION", self.path),
                patch.object(sys, "argv", ["dispatch.py", *args]),
                patch("psycopg.connect") as pg,
                patch("dispatch.ElasticStore") as elastic,
            ):
                if "--pg-service" in args:
                    with self.assertRaises(SystemExit):
                        dispatch.main()
                    elastic.assert_not_called()
                else:
                    dispatch.main()
                    elastic.return_value.init.assert_called_once()
                pg.assert_not_called()

    def test_missing_explicit_profile_fails_without_connecting(self):
        result = subprocess.run(
            [sys.executable, ROOT / "dispatch.py", "--destination", self.path, "init"],
            check=False,
            capture_output=True,
            text=True,
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("destination", result.stderr)
        self.assertNotIn("unrecognized arguments", result.stderr)
