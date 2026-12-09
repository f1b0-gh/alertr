import unittest

import replay


class ScoringTests(unittest.TestCase):
    def test_quality_uses_only_exact_nonblank_citations_and_keeps_failures_separate(
        self,
    ):
        packet = {
            "tickets": [
                {"id": "A", "text": "Install Unit"},
                {"id": "B", "text": "old Unit"},
            ]
        }
        trials = [
            ("A", "ok", "A", "Install"),
            ("A", "ok", "B", "old"),
            ("A", "ok", "A", "install"),
            (None, "ok", "B", "Unit"),
            (None, "ok", "A", " "),
            (None, "ok", None, None),
            (None, "timeout", None, None),
            (None, "unavailable", None, None),
        ]
        rows = [
            replay.outcome(packet, status, ticket, quote)
            for _, status, ticket, quote in trials
        ]
        scores = replay.grade(
            [(target, row) for (target, *_), row in zip(trials, rows)]
        )
        self.assertEqual(
            scores["present"],
            {
                "cases": 3,
                "correct_with_quote": 1,
                "wrong_suggestion": 1,
                "abstained": 0,
                "invalid": 1,
                "timeout": 0,
                "unavailable": 0,
            },
        )
        self.assertEqual(
            scores["absent"],
            {
                "cases": 5,
                "false_suggestion": 1,
                "abstained": 1,
                "invalid": 1,
                "timeout": 1,
                "unavailable": 1,
            },
        )
        self.assertFalse(any("quote" in row for row in rows))

    def test_unverified_claim_cannot_self_grade_as_correct(self):
        with self.assertRaisesRegex(ValueError, "status"):
            replay.grade([("A", {"status": "correct_with_quote"})])

    def test_projection_preserves_order_and_original_packet(self):
        packet = {
            "alert": {
                "image": "x",
                "host": "h",
                "service": "s",
                "description": "handoff",
            },
            "tickets": [{"id": "C", "text": "one"}, {"id": "A", "text": "two"}],
        }
        result = replay.production_packet(packet)
        self.assertEqual(
            result["alert"], {"host": "h", "service": "s", "executable": "x"}
        )
        self.assertEqual(result["tickets"], packet["tickets"])
        self.assertIn("description", packet["alert"])


if __name__ == "__main__":
    unittest.main()
