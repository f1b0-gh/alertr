import json
import tempfile
import unittest
from pathlib import Path

from wasi_executor import load_executor


class ExecutorConfig(unittest.TestCase):
    def test_only_a_boolean_can_enable_the_executor(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "executor.json"
            self.assertIsNone(load_executor(None))
            path.write_text('{"enabled":false}')
            self.assertIsNone(load_executor(path))
            for invalid in (
                {},
                {"enabled": 0},
                {"enabled": "true"},
                {"enabled": True},
                {"enabled": False, "runtime": "/bin/false"},
            ):
                path.write_text(json.dumps(invalid))
                with self.subTest(data=invalid), self.assertRaises(ValueError):
                    load_executor(path)

    def test_enabled_mode_checks_paths_pins_and_endpoint(self):
        data = {
            "enabled": True,
            "runtime": "/opt/wasmtime",
            "component": "/opt/ticket.wasm",
            "runtime_sha256": "a" * 64,
            "component_sha256": "b" * 64,
            "endpoint": "http://127.0.0.1:8765/v1/change-ticket",
        }
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "executor.json"
            path.write_text(json.dumps(data))
            self.assertEqual(load_executor(path).endpoint, data["endpoint"])
            for invalid in (
                {"runtime": "relative"},
                {"component_sha256": "unverified"},
                {"endpoint": "http://192.0.2.1/v1/change-ticket"},
                {"endpoint": "https://user:password@example.org/x"},
                {"endpoint": "http://localhost:bad/x"},
            ):
                path.write_text(json.dumps(data | invalid))
                with self.subTest(fields=list(invalid)), self.assertRaises(ValueError):
                    load_executor(path)
