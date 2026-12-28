"""Offline evidence and external witness tests for the disposable backup lab."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
import json
from pathlib import Path
import sqlite3
import stat
import subprocess
import sys
import tempfile
import threading
import unittest
from unittest.mock import Mock, patch

from test_backup_catalog import CONTEXT, FIXTURE

import backup_catalog
from backup_catalog import Catalog, Refused, RETENTION, read_evidence
from managed import authority, reference
from managed_file import BACKUP_MODE
from trust import advance, encode, GENESIS


_INTERRUPT = """
import json
import os
from pathlib import Path
import sys

fixture, database, witness, raw_preview, now, marker = sys.argv[1:]
sys.path.insert(0, fixture)
from backup_catalog import Catalog

def remove(item, index):
    with open(marker, 'ab') as stream:
        stream.write(item['plan']['id'].encode() + b'\\n')
        stream.flush()
        os.fsync(stream.fileno())
    if index == 1:
        os._exit(73)

Catalog(Path(database), witness=Path(witness)).apply(json.loads(raw_preview), int(now), remove)
"""

_COMMIT_INTERRUPT = """
import os
from pathlib import Path
import sys

fixture, database, witness = sys.argv[1:]
sys.path.insert(0, fixture)
import backup_catalog

write = backup_catalog._write_witness

def crash_after_publish(*args, **kwargs):
    write(*args, **kwargs)
    os._exit(74)

backup_catalog._write_witness = crash_after_publish
backup_catalog.Catalog(Path(database), witness=Path(witness)).hold('a' * 32, True)
"""


class BackupEvidence(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix="access-backup-evidence-")
        self.addCleanup(temporary.cleanup)
        root = Path(temporary.name).resolve()
        self.path = root / "authority.db"
        external = root / "external"
        external.mkdir()
        self.witness = external / "seal"
        with authority(self.path, create=True):
            pass
        Catalog.create(self.path)
        self.catalog = Catalog(self.path)
        self.unexpected_remove = Mock(side_effect=AssertionError("Cleanup dispatched unexpectedly"))
        self.addCleanup(self.unexpected_remove.assert_not_called)

    def record(self, identifier, owner="left", *, now=0, **identity_overrides):
        with authority(self.path) as state:
            plan = dict(id=identifier * 32, reviewed_ns=125, operation="add", client=owner,
                        base=state["head"], context=CONTEXT)
            ref = reference(plan)
            reserved = advance(plan["base"], dict(ref, phase="reserved"))
            terminal = advance(reserved, dict(ref, phase="rolled_back"))
            state["head"] = terminal
        identity = dict(name=plan["id"], sha256="9" * 64, device=1, inode=ord(identifier),
                        mode=stat.S_IFREG | BACKUP_MODE, uid=0, gid=0, links=1, size=81,
                        mtime_ns=1, ctime_ns=2)
        identity.update(identity_overrides)
        self.catalog.record(plan, identity, terminal, now)
        return dict(plan=plan, identity=identity, terminal=terminal, completed_at=now)

    def child(self, code, *args):
        return subprocess.run([sys.executable, "-I", "-B", "-c", code, str(FIXTURE),
                               str(self.path), str(self.witness), *args],
                              capture_output=True, timeout=10)

    def check_refused(self, preview):
        with self.assertRaises(Refused):
            Catalog(self.path, witness=self.witness)
        with self.assertRaises(Refused):
            read_evidence(self.path, self.witness, "left")
        with self.assertRaises(Refused):
            self.catalog.apply(preview, RETENTION, self.unexpected_remove)

    def test_interruption_reports_exact_records_to_each_owner_and_pending_can_be_held(self):
        a = self.record("a", "left")
        b = self.record("b", "right")
        c = self.record("c", "left")
        d = self.record("d", "left", now=1)
        self.catalog.seal(self.witness)
        preview = self.catalog.preview(CONTEXT, RETENTION)
        marker = self.path.with_suffix(".marker")
        child = self.child(_INTERRUPT, json.dumps(preview), str(RETENTION), str(marker))
        self.assertEqual(child.returncode, 73, child.stderr.decode())
        self.assertEqual(marker.read_text().splitlines(), ["a" * 32, "b" * 32])
        reopened = Catalog(self.path, witness=self.witness)
        reopened.hold(c["plan"]["id"], True)
        with self.assertRaises(Refused):
            reopened.hold(b["plan"]["id"], True)
        with self.assertRaises(Refused):
            reopened.apply(preview, RETENTION, self.unexpected_remove)
        with self.assertRaises(Refused):
            reopened.preview(CONTEXT, RETENTION)

        expected = dict(head=preview["head"], revision=preview["revision"] + 7)
        left = dict(expected, items=[dict(a, status="removed", held=False),
                                     dict(c, status="pending", held=True),
                                     dict(d, status="retained", held=False)])
        right = dict(expected, items=[dict(b, status="unknown", held=False)])
        self.assertEqual(read_evidence(self.path, self.witness, "left"), left)
        self.assertEqual(read_evidence(self.path, self.witness, "right"), right)
        with self.assertRaises(Refused):
            read_evidence(self.path, self.witness, "admin")

    def test_evidence_keeps_record_order_and_never_opens_for_writes(self):
        b = self.record("b")
        a = self.record("a")
        self.catalog.seal(self.witness)
        preview = self.catalog.preview(CONTEXT, RETENTION)
        self.assertEqual(preview["items"], [a, b])
        self.catalog.apply(preview, RETENTION, lambda *_: None)
        before = {path: (path.stat().st_ino, path.stat().st_mtime_ns, path.read_bytes())
                  for path in (self.path, self.witness)}
        external_files = list(self.witness.parent.iterdir())
        database_files = list(self.path.parent.iterdir())
        with (patch.object(backup_catalog.sqlite3, "connect", wraps=sqlite3.connect) as connect,
              patch.object(backup_catalog, "_write_witness", self.unexpected_remove)):
            self.assertEqual(read_evidence(self.path, self.witness, "left"),
                             dict(head=preview["head"], revision=preview["revision"] + 6,
                                  items=[dict(item, status="removed", held=False) for item in (b, a)]))
            connect.assert_called_once_with(self.path.as_uri() + "?mode=ro", uri=True)
            with self.assertRaises(Refused):
                read_evidence(self.path, self.witness, "right")
        self.assertEqual({path: (path.stat().st_ino, path.stat().st_mtime_ns, path.read_bytes())
                          for path in before}, before)
        self.assertEqual(list(self.witness.parent.iterdir()), external_files)
        self.assertEqual(list(self.path.parent.iterdir()), database_files)

    def test_seal_is_explicit_one_time_and_cannot_use_an_existing_file(self):
        prior = Catalog(self.path)
        for invalid in (self.path, self.path.with_name(self.path.name + "-journal")):
            with self.subTest(path=invalid), self.assertRaises(Refused):
                self.catalog.seal(invalid)
        with self.assertRaises(Refused):
            Catalog(self.path, witness=self.witness)
        self.assertFalse(self.witness.exists())
        self.witness.write_bytes(b"already here")
        with self.assertRaises(Refused):
            self.catalog.seal(self.witness)
        self.assertEqual(self.witness.read_bytes(), b"already here")
        self.witness.unlink()
        self.catalog.seal(self.witness)
        alternate = self.witness.with_name("alternate")
        with self.assertRaises(Refused):
            self.catalog.seal(alternate)
        self.assertFalse(alternate.exists())
        with self.assertRaises(Refused):
            Catalog(self.path)
        with self.assertRaises(Refused):
            prior.audit()
        self.assertEqual(Catalog(self.path, witness=self.witness).audit(), [])
        with self.assertRaises(Refused):
            read_evidence(self.path, self.witness, "left")

    def test_read_refuses_wal_format_without_opening_sqlite_or_creating_sidecars(self):
        self.record("a")
        self.catalog.seal(self.witness)
        with closing(sqlite3.connect(self.path)) as db:
            self.assertEqual(db.execute("PRAGMA journal_mode=WAL").fetchone(), ("wal",))
        before = {path.name for path in self.path.parent.iterdir()}
        self.assertNotIn(self.path.name + "-wal", before)
        self.assertNotIn(self.path.name + "-shm", before)
        with patch.object(backup_catalog.sqlite3, "connect", self.unexpected_remove):
            with self.assertRaises(Refused):
                read_evidence(self.path, self.witness, "left")
        self.assertEqual({path.name for path in self.path.parent.iterdir()}, before)

    def test_enrollment_rejects_bad_identity_and_inconsistent_approval(self):
        self.record("a", inode=True)
        with self.assertRaises(Refused):
            self.catalog.seal(self.witness)
        self.assertFalse(self.witness.exists())
        self.assertEqual(Catalog(self.path).audit(), [dict(id="a" * 32, status="retained")])
        with closing(sqlite3.connect(self.path)) as db, db:
            raw, = db.execute("SELECT body FROM backup_records").fetchone()
            corrected = json.loads(raw)
            corrected["identity"]["inode"] = 97
            db.execute("UPDATE backup_records SET body=?", (encode(corrected),))
        preview = self.catalog.preview(CONTEXT, RETENTION)
        self.catalog.apply(preview, RETENTION, lambda *_: None)
        preview["items"][0]["identity"]["inode"] = 98
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute("UPDATE backup_cleanup SET preview=?", (encode(preview),))
        with self.assertRaises(Refused):
            self.catalog.seal(self.witness)
        self.assertFalse(self.witness.exists())

    def test_older_database_or_witness_and_missing_or_corrupt_witness_are_refused(self):
        self.record("a")
        self.catalog.seal(self.witness)
        preview = self.catalog.preview(CONTEXT, RETENTION)
        old_database, old_witness = self.path.read_bytes(), self.witness.read_bytes()
        self.catalog.hold("a" * 32, True)
        new_database, new_witness = self.path.read_bytes(), self.witness.read_bytes()
        self.assertNotEqual(old_witness, new_witness)

        self.path.write_bytes(old_database)
        self.check_refused(preview)
        self.assertEqual(self.witness.read_bytes(), new_witness)
        self.path.write_bytes(new_database)
        for stale in (old_witness, b"corrupt", None):
            with self.subTest(stale=stale):
                if stale is None:
                    self.witness.unlink()
                else:
                    self.witness.write_bytes(stale)
                self.check_refused(preview)
                if stale is None:
                    self.assertFalse(self.witness.exists())
                else:
                    self.assertEqual(self.witness.read_bytes(), stale)
        self.witness.write_bytes(new_witness)
        copied = self.witness.with_name("copy")
        copied.write_bytes(new_witness)
        with self.assertRaises(Refused):
            Catalog(self.path, witness=copied)
        self.assertEqual(read_evidence(self.path, self.witness, "left")["items"][0]["held"], True)

    def test_witness_covers_authority_records_revision_and_cleanup(self):
        a = self.record("a")
        self.record("b", now=1)
        self.catalog.seal(self.witness)
        preview = self.catalog.preview(CONTEXT, RETENTION)
        self.catalog.apply(preview, RETENTION, lambda *_: None)
        raw = self.path.read_bytes()
        witness = self.witness.read_bytes()
        with closing(sqlite3.connect(self.path)) as db:
            stored = json.loads(db.execute("SELECT body FROM state").fetchone()[0])
        changed_record = {key: a[key] for key in ("plan", "identity", "terminal")}
        changed_record["identity"] = dict(a["identity"], inode=a["identity"]["inode"] + 1)
        changes = [
            ("UPDATE state SET body=?", (encode(dict(stored, head=GENESIS)),)),
            ("UPDATE state SET body=?", (encode(dict(stored, active={"stage": "pending_apply"})),)),
            ("UPDATE state SET body=?", (encode(dict(stored, retired=["f" * 32])),)),
            ("UPDATE backup_records SET body=? WHERE id=?", (encode(changed_record), "a" * 32)),
            ("UPDATE backup_records SET completed_at=completed_at+1", ()),
            ("UPDATE backup_records SET status='unknown' WHERE id=?", ("a" * 32,)),
            ("UPDATE backup_records SET held=1 WHERE id=?", ("b" * 32,)),
            ("UPDATE backup_catalog SET revision=revision+1", ()),
            ("UPDATE backup_cleanup SET preview=?", (encode(dict(preview, revision=0)),)),
            ("UPDATE backup_cleanup SET complete=0", ()),
        ]
        for statement, values in changes:
            with self.subTest(statement=statement, values=values):
                self.path.write_bytes(raw)
                with closing(sqlite3.connect(self.path)) as db, db:
                    db.execute(statement, values)
                self.check_refused(preview)
                self.assertEqual(self.witness.read_bytes(), witness)

    def test_witness_publication_before_interrupted_sqlite_commit_fails_closed(self):
        self.record("a")
        self.catalog.seal(self.witness)
        preview = self.catalog.preview(CONTEXT, RETENTION)
        before = self.witness.read_bytes()
        child = self.child(_COMMIT_INTERRUPT)
        self.assertEqual(child.returncode, 74, child.stderr.decode())
        advanced = self.witness.read_bytes()
        self.assertNotEqual(advanced, before)
        self.check_refused(preview)
        self.assertEqual(self.witness.read_bytes(), advanced)

    def test_enrollment_interruption_leaves_required_seal_even_without_witness(self):
        self.record("a")
        with patch.object(backup_catalog, "_write_witness", side_effect=OSError("interrupted")):
            with self.assertRaises(Refused):
                self.catalog.seal(self.witness)
        self.assertFalse(self.witness.exists())
        with self.assertRaises(Refused):
            Catalog(self.path)
        with self.assertRaises(Refused):
            Catalog(self.path, witness=self.witness)
        with self.assertRaises(Refused):
            self.catalog.seal(self.witness)

    def test_read_serializes_with_catalog_witness_publication(self):
        self.record("a")
        self.catalog.seal(self.witness)
        published = threading.Event()
        reading = threading.Event()
        release = threading.Event()
        native_write = backup_catalog._write_witness
        native_flock = backup_catalog.fcntl.flock

        def delayed_write(*args, **kwargs):
            native_write(*args, **kwargs)
            published.set()
            if not release.wait(5):
                raise TimeoutError("Waiting for evidence read")

        def watch_flock(directory, operation):
            if operation == backup_catalog.fcntl.LOCK_SH:
                reading.set()
            return native_flock(directory, operation)

        with (patch.object(backup_catalog, "_write_witness", delayed_write),
              patch.object(backup_catalog.fcntl, "flock", watch_flock),
              ThreadPoolExecutor(2) as pool):
            writer = pool.submit(self.catalog.hold, "a" * 32, True)
            try:
                self.assertTrue(published.wait(5))
                reader = pool.submit(read_evidence, self.path, self.witness, "left")
                self.assertTrue(reading.wait(5))
                self.assertFalse(reader.done())
            finally:
                release.set()
            writer.result(timeout=5)
            self.assertTrue(reader.result(timeout=5)["items"][0]["held"])


if __name__ == "__main__":
    unittest.main()
