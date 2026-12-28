"""Offline tests for the managed rollback retention catalog."""
from contextlib import closing
from copy import deepcopy
from pathlib import Path
import json
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import Mock


FIXTURE = Path(__file__).resolve().parent / "fixtures" / "access_transaction"
sys.path.insert(0, str(FIXTURE))
from backup_catalog import Catalog, Refused, RETENTION
from managed import authority, reference
from trust import advance, GENESIS


CONTEXT = dict(path="/var/lib/access-managed/tester", user="tester", host="127.0.0.1", port=2222,
               policy="1" * 64, recovery_policy="2" * 64, before="3" * 64, after="4" * 64,
               pin="SHA256:" + "A" * 43, login="SHA256:" + "B" * 43,
               candidate="SHA256:" + "C" * 43, recovery="SHA256:" + "D" * 43)

INTERRUPT = """
import json
import os
from pathlib import Path
import sys

fixture, database, raw_preview, now, marker = sys.argv[1:]
sys.path.insert(0, fixture)
from backup_catalog import Catalog

def remove(item, index):
    with open(marker, 'ab') as stream:
        stream.write(item['plan']['id'].encode() + b'\\n')
        stream.flush()
        os.fsync(stream.fileno())
    if index == 1:
        os._exit(73)

Catalog(Path(database)).apply(json.loads(raw_preview), int(now), remove)
"""


class BackupCatalog(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix="access-backup-test-")
        self.addCleanup(temporary.cleanup)
        self.path = Path(temporary.name).resolve() / "authority.db"
        self.unexpected_remove = Mock(side_effect=AssertionError("Cleanup dispatched unexpectedly"))
        self.addCleanup(self.unexpected_remove.assert_not_called)

    def provision(self):
        with authority(self.path, create=True):
            pass
        self.catalog = Catalog.create(self.path)

    def settle(self, identifier, outcome="rolled_back", *, identity=None):
        if identity is None:
            identity = dict(inode=42, size=6, digest="9" * 64)
        with authority(self.path) as witness:
            plan = dict(id=identifier * 32, reviewed_ns=125, operation="add", client="left",
                        base=witness["head"], context=CONTEXT)
            ref = reference(plan)
            reserved = advance(plan["base"], dict(ref, phase="reserved"))
            terminal = advance(reserved, dict(ref, phase=outcome))
            witness["head"] = terminal
        return plan, identity, terminal

    def record(self, identifier, now=0):
        self.catalog.record(*self.settle(identifier), now)

    def test_create_requires_an_existing_authority_and_open_does_not_provision(self):
        for connect in (Catalog, Catalog.create):
            with self.assertRaises(Refused):
                connect(self.path)
            self.assertFalse(self.path.exists())
        with closing(sqlite3.connect(self.path)):
            pass
        with self.assertRaises(Refused):
            Catalog.create(self.path)
        self.path.unlink()
        with authority(self.path, create=True):
            pass
        with self.assertRaises(Refused):
            Catalog(self.path)
        catalog = Catalog.create(self.path)
        with self.assertRaises(Refused):
            Catalog.create(self.path)
        self.assertEqual(catalog.audit(), [])

    def test_record_requires_the_current_rolled_back_terminal(self):
        self.provision()
        with self.assertRaises(Refused):
            self.catalog.record(*self.settle("a", "committed"), 0)
        plan, identity, terminal = self.settle("b")
        for invalid_plan, invalid_terminal in (
            (dict(plan, reviewed_ns=False), terminal),
            (dict(plan, client="right"), terminal),
            (dict(plan, context=dict(CONTEXT, pin="SHA256:" + "E" * 43)), terminal),
            (plan, dict(terminal, head="f" * 64)),
            (plan, GENESIS),
        ):
            with self.subTest(plan=invalid_plan, terminal=invalid_terminal), self.assertRaises(Refused):
                self.catalog.record(invalid_plan, identity, invalid_terminal, 0)
        self.catalog.record(plan, identity, terminal, 0)
        with self.assertRaises(Refused):
            self.catalog.record(plan, identity, terminal, 0)
        self.settle("c")
        with self.assertRaises(Refused):
            self.catalog.record(plan, identity, terminal, 0)
        self.assertEqual(Catalog(self.path).audit(), [dict(id="b" * 32, status="retained")])

    def test_retention_and_holds_use_exact_age_and_stable_order(self):
        self.provision()
        self.record("b", 50)
        self.record("a", 50)
        self.record("c", 51)
        self.assertEqual(self.catalog.preview(CONTEXT, RETENTION + 49)["items"], [])
        when = RETENTION + 50
        before_hold = self.catalog.preview(CONTEXT, when)
        self.assertEqual([item["plan"]["id"] for item in before_hold["items"]], ["a" * 32, "b" * 32])
        self.catalog.hold("a" * 32, True)
        self.assertEqual(self.catalog.audit()[1], dict(id="a" * 32, status="held"))
        held = self.catalog.preview(CONTEXT, when)
        self.assertEqual([item["plan"]["id"] for item in held["items"]], ["b" * 32])
        self.catalog.hold("a" * 32, False)
        with self.assertRaises(Refused):
            self.catalog.apply(before_hold, when, self.unexpected_remove)
        with self.assertRaises(Refused):
            self.catalog.apply(held, when, self.unexpected_remove)
        self.assertEqual(self.catalog.preview(CONTEXT, when + 1)["items"][-1]["plan"]["id"], "c" * 32)

    def test_one_shot_cleanup_rechecks_the_whole_preview_and_logs_it(self):
        self.provision()
        self.record("a")
        self.record("b")
        preview = self.catalog.preview(CONTEXT, RETENTION)
        for changed in (
            dict(preview, items=preview["items"][1:]),
            dict(preview, items=list(reversed(preview["items"]))),
            dict(preview, items=preview["items"] + preview["items"][:1]),
            dict(preview, revision=preview["revision"] + 1),
            dict(preview, head=GENESIS),
        ):
            with self.assertRaises(Refused):
                self.catalog.apply(changed, RETENTION, self.unexpected_remove)
        tampered = deepcopy(preview)
        tampered["items"][0]["identity"]["inode"] += 1
        with self.assertRaises(Refused):
            self.catalog.apply(tampered, RETENTION, self.unexpected_remove)
        seen = []

        def remove(item, index):
            # A second reader can see the exact durable intent while another
            # writer cannot acquire the authority lock during the callback.
            with closing(sqlite3.connect(self.path, timeout=0)) as db:
                body, complete = db.execute("SELECT preview, complete FROM backup_cleanup").fetchone()
                self.assertEqual(json.loads(body), preview)
                self.assertEqual(complete, 0)
                states = dict(db.execute("SELECT id, status FROM backup_records"))
                self.assertEqual(states[item["plan"]["id"]], "unknown")
                with self.assertRaises(sqlite3.OperationalError):
                    db.execute("BEGIN IMMEDIATE")
            seen.append((index, item))

        self.catalog.apply(json.loads(json.dumps(preview)), RETENTION, remove)
        self.assertEqual(seen, list(enumerate(preview["items"])))
        reopened = Catalog(self.path)
        self.assertEqual(reopened.audit(), [dict(id=letter * 32, status="removed") for letter in "ab"])
        self.assertEqual(reopened.preview(CONTEXT, RETENTION)["items"], [])
        with self.assertRaises(Refused):
            reopened.apply(preview, RETENTION, self.unexpected_remove)

    def test_context_head_active_intent_and_missing_authority_fail_closed(self):
        self.provision()
        self.record("a")
        preview = self.catalog.preview(CONTEXT, RETENTION)
        with self.assertRaises(Refused):
            self.catalog.preview(dict(CONTEXT, policy="0" * 64), RETENTION)
        with authority(self.path) as witness:
            witness["active"] = dict(plan=preview["items"][0]["plan"], stage="pending_apply")
        with self.assertRaises(Refused):
            self.catalog.preview(CONTEXT, RETENTION)
        with self.assertRaises(Refused):
            self.catalog.apply(preview, RETENTION, self.unexpected_remove)
        with authority(self.path) as witness:
            witness["active"] = None
        self.settle("b", "committed")
        with self.assertRaises(Refused):
            self.catalog.apply(preview, RETENTION, self.unexpected_remove)
        current = self.catalog.preview(CONTEXT, RETENTION)
        offline = self.path.with_suffix(".offline")
        self.path.rename(offline)
        with self.assertRaises(Refused):
            self.catalog.apply(current, RETENTION, self.unexpected_remove)
        self.assertFalse(self.path.exists())
        offline.rename(self.path)
        self.assertEqual(self.catalog.preview(CONTEXT, RETENTION), current)

    def test_lost_removal_acknowledgement_quarantines_the_rest(self):
        self.provision()
        for letter in "abc":
            self.record(letter)
        preview = self.catalog.preview(CONTEXT, RETENTION)
        seen = []

        def lose_reply(item, index):
            seen.append(item["plan"]["id"])
            if index == 1:
                raise OSError("no acknowledgement")

        with self.assertRaises(Refused):
            self.catalog.apply(preview, RETENTION, lose_reply)
        self.assertEqual(seen, ["a" * 32, "b" * 32])
        self.check_quarantine(preview)

    def test_loss_of_the_authority_during_removal_leaves_an_unknown_item(self):
        self.provision()
        self.record("a")
        self.record("b")
        preview = self.catalog.preview(CONTEXT, RETENTION)
        offline = self.path.with_suffix(".offline")
        seen = []

        def lose_authority(item, index):
            seen.append((item["plan"]["id"], index))
            self.path.rename(offline)

        with self.assertRaises(Refused):
            self.catalog.apply(preview, RETENTION, lose_authority)
        self.assertEqual(seen, [("a" * 32, 0)])
        self.assertFalse(self.path.exists())
        offline.rename(self.path)
        reopened = Catalog(self.path)
        self.assertEqual(reopened.audit(), [dict(id="a" * 32, status="unknown"),
                                           dict(id="b" * 32, status="pending")])
        with self.assertRaises(Refused):
            reopened.apply(preview, RETENTION, self.unexpected_remove)

    def test_process_exit_during_second_removal_quarantines_the_rest(self):
        self.provision()
        for letter in "abc":
            self.record(letter)
        preview = self.catalog.preview(CONTEXT, RETENTION)
        marker = self.path.with_suffix(".marker")
        child = subprocess.run(
            [sys.executable, "-I", "-B", "-c", INTERRUPT, str(FIXTURE), str(self.path),
             json.dumps(preview), str(RETENTION), str(marker)],
            capture_output=True, timeout=10,
        )
        self.assertEqual(child.returncode, 73, child.stderr.decode())
        self.assertEqual(marker.read_text().splitlines(), ["a" * 32, "b" * 32])
        self.check_quarantine(preview)

    def check_quarantine(self, preview):
        reopened = Catalog(self.path)
        self.assertEqual(reopened.audit(), [dict(id=letter * 32, status=status) for letter, status in
                                           zip("abc", ["removed", "unknown", "pending"])])
        with self.assertRaises(Refused):
            reopened.apply(preview, RETENTION, self.unexpected_remove)
        with self.assertRaises(Refused):
            reopened.preview(CONTEXT, RETENTION)


if __name__ == "__main__":
    unittest.main()
