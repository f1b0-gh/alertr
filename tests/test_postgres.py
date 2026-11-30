"""Run against a disposable PostgreSQL database initialized with schema/postgres.sql."""

import os
import unittest

import psycopg

from assess import Binding
from dispatch import admitted, persist, register


@unittest.skipUnless(
    os.environ.get("ALERTR_TEST_POSTGRES") == "1", "requires disposable PostgreSQL"
)
class PublicationChecks(unittest.TestCase):
    def setUp(self):
        self.db = psycopg.connect()
        self.addCleanup(self.db.close)
        self.binding = Binding(
            tenant="test",
            site_id="north",
            endpoint="endpoint",
            bucket="bucket",
            object_key="unit",
            version_id="v1",
            mapping_revision="d" * 64,
            receipt_sha256="b" * 64,
        )
        register(self.db, self.binding)

    def record(self, revision):
        return {
            "event": {"id": "f" * 64, "kind": "alert"},
            "ecspect": {"class": "detection", "activity": "alert"},
            "tenant": "test",
            "site": {"id": "north"},
            "alertr": {
                "format": "alertr.alert/1",
                "revision": revision,
                "evidence": {"ingest": self.binding.model_dump()},
            },
        }

    def test_no_rebinding_or_unregistered_site(self):
        other = self.binding.model_copy(update={"site_id": "south"})
        for action in (admitted, register):
            with self.assertRaises(ValueError):
                action(self.db, other)

    def test_old_replay_cannot_replace_the_latest(self):
        one, two, three = [self.record(k * 64) for k in "123"]
        persist(self.db, one, {}, None)
        persist(self.db, two, {}, one["alertr"]["revision"])
        persist(self.db, one, {}, None)
        with self.assertRaises(ValueError):
            persist(self.db, three, {}, one["alertr"]["revision"])
        row = self.db.execute(
            "SELECT revision FROM alertr.current_alert WHERE tenant='test'"
        ).fetchall()
        self.assertEqual(row, [(two["alertr"]["revision"],)])
        with self.assertRaises(ValueError):
            persist(self.db, one | {"authorization": "forged"}, {}, None)
