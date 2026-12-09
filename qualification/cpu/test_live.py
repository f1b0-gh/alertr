import json
import unittest
from types import SimpleNamespace
from unittest.mock import patch

import live
import replay


class ConsultationTests(unittest.TestCase):
    def test_loss_after_redemption_has_one_attempt_and_no_followup_post(self):
        packet = {
            "alert": {
                "image": "bin",
                "host": "host",
                "service": "svc",
                "description": "text",
            },
            "tickets": [],
        }
        args = SimpleNamespace(port=12345, token="fixture", task="replay", timeout=60)
        with patch.object(
            live,
            "post",
            side_effect=[
                (200, {"endpoint": "https://cluster/v1/consultations/handle"}),
                ConnectionResetError(),
            ],
        ) as post:
            row = live.consultation(args, "alert1", packet)
        self.assertEqual(row["status"], "unavailable")
        self.assertEqual(post.call_count, 2)
        registration, redemption = [c.args for c in post.call_args_list]
        self.assertEqual(registration[1], "/v1/consultations")
        self.assertEqual(
            replay.digest(redemption[2]), json.loads(registration[2])["request_sha256"]
        )
        self.assertEqual(redemption[1], "/v1/consultations/handle")
        self.assertEqual(redemption[3], {})
        self.assertNotIn("description", json.loads(redemption[2])["alert"])


if __name__ == "__main__":
    unittest.main()
