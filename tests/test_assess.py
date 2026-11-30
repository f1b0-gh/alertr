import unittest

from assess import Ticket, checked_nomination, eligible_tickets, instant


def ticket(**changes):
    data = {
        "id": "T1",
        "revision": "v3",
        "text": "Install the scheduled service.",
        "tenant": "acme",
        "site_id": "north",
        "available_at": "2025-05-12T09:04:48.583232000Z",
    }
    return Ticket(**(data | changes))


class TicketChecks(unittest.TestCase):
    def test_candidate_and_quote_must_agree(self):
        t = ticket()
        for response in (
            {"ticket": "T2", "quote": t.text},
            {"ticket": "T1", "quote": "scheduled elsewhere"},
            {"ticket": None, "quote": t.text},
            {"ticket": "T1", "quote": " "},
        ):
            with self.subTest(response=response), self.assertRaises(ValueError):
                checked_nomination(response, [t])
        self.assertIsNone(checked_nomination({"ticket": None, "quote": None}, [t]))
        self.assertEqual(
            checked_nomination({"ticket": "T1", "quote": t.text}, [t])["revision"], "v3"
        )

    def test_site_tenant_and_nanosecond_cutoff_before_prompt(self):
        cutoff = instant("2025-05-12T09:04:48.583232Z")
        t = ticket()
        rows = [
            t,
            ticket(site_id="south"),
            ticket(tenant="other"),
            ticket(available_at="2025-05-12T09:04:48.583232001Z"),
        ]
        self.assertEqual(eligible_tickets(rows, "acme", "north", cutoff), [t])
        with self.assertRaises(ValueError):
            eligible_tickets([t, t], "acme", "north", cutoff)


class IngestChecks(unittest.TestCase):
    def setUp(self):
        from assess import Binding, compact, key, sha

        self.raw = b'{"fields":{"EventRecordID":"2"}}\n'
        r = {
            "version": "normalizr.raw/1",
            "id": "a" * 64,
            "source": "s3://ingest/archive?versionId=v1",
            "input_sha256": sha(self.raw),
            "input_bytes": len(self.raw),
            "format": "envelope",
        }
        self.receipt = {"receipt": r, "receipt_sha256": sha(compact(r))}
        self.binding = Binding(
            tenant="acme",
            site_id="north",
            endpoint="s3-a",
            bucket="ingest",
            object_key="archive",
            version_id="v1",
            mapping_revision="c" * 64,
            receipt_sha256=self.receipt["receipt_sha256"],
        )
        self.event_id = key(
            "alertr.raw-record/1", "acme", "s3-a", self.binding.receipt_sha256, 1
        )

    def test_exact_record_occurrence(self):
        from assess import verified_records

        self.assertEqual(
            verified_records(self.binding, self.receipt, self.raw)[self.event_id],
            (1, self.raw.rstrip(b"\n")),
        )
        for changed, body in [
            (self.binding, self.raw + b" "),
            (self.binding.model_copy(update={"version_id": "v2"}), self.raw),
        ]:
            with self.assertRaises(ValueError):
                verified_records(changed, self.receipt, body)

    def test_substituted_receipt(self):
        from assess import verified_records

        altered = self.receipt | {"receipt": self.receipt["receipt"] | {"id": "b" * 64}}
        with self.assertRaises(ValueError):
            verified_records(self.binding, altered, self.raw)


class OptionalProviderChecks(unittest.TestCase):
    def test_worker_failure_is_partial_and_ticket_is_optional(self):
        import subprocess
        from unittest.mock import Mock

        from assess import MODEL, MODEL_REVISION, PROMPT, sha, ticket_result

        facts = {"host": "FILE-01", "service": "Updater", "executable": "update.exe"}
        candidates = [ticket()]
        executor = Mock(component_sha256="b" * 64, runtime_sha256="c" * 64)
        self.assertEqual(
            ticket_result(None, facts, candidates, 1)["status"], "disabled"
        )
        self.assertEqual(
            ticket_result(executor, facts, [], 1)["status"], "inapplicable"
        )
        executor.consult.assert_not_called()
        execution = {
            "device": "cuda:0",
            "gpu": "fixture",
            "cuda": "fixture",
            "model": MODEL,
            "revision": MODEL_REVISION,
            "weight_updates": 0,
            "prompt_sha256": sha(PROMPT.read_bytes()),
        }

        def answer(ticket_id, quote, provenance=execution):
            return {
                "status": "ok",
                "answer": {
                    "nomination": {"ticket": ticket_id, "quote": quote},
                    "execution": provenance,
                },
            }

        for reply, expected in [
            (
                answer("made-up", "Install"),
                "invalid",
            ),
            (answer(None, None), "abstained"),
            (
                answer("T1", "Install"),
                "suggested",
            ),
            (
                {"status": "ok", "answer": {"ticket": "T1", "quote": "Install"}},
                "invalid",
            ),
            (answer("T1", "Install", execution | {"device": "cpu"}), "invalid"),
            (answer("T1", "Install", execution | {"revision": "wrong"}), "invalid"),
            (
                answer("T1", "Install", execution | {"prompt_sha256": "0" * 64}),
                "invalid",
            ),
            ({"status": "unavailable"}, "unavailable"),
            ({"status": "invalid"}, "invalid"),
        ]:
            executor.consult.return_value = reply
            with self.subTest(reply=reply):
                self.assertEqual(
                    ticket_result(executor, facts, candidates, 1)["status"], expected
                )
        executor.consult.side_effect = subprocess.TimeoutExpired("wasmtime", 1)
        self.assertEqual(
            ticket_result(executor, facts, candidates, 1)["status"], "timeout"
        )
