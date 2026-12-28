"""Offline tests for the disposable two-client coordinator store."""
from concurrent.futures import ThreadPoolExecutor
from copy import deepcopy
import json
from pathlib import Path
import subprocess
import sys
import tempfile
from threading import Barrier
from types import SimpleNamespace
import unittest
from unittest.mock import patch


FIXTURE = Path(__file__).resolve().parent / "fixtures" / "access_transaction"
sys.path.insert(0, str(FIXTURE))
import coord_store
import managed_file
import managed_lab
from trust import advance, GENESIS
from typed import event


def context():
    # Exercise Host.current's actual wire shape with synthetic inputs and no SSH.
    host = managed_lab.Host.__new__(managed_lab.Host)
    host.client = SimpleNamespace(witness=lambda *, account_files: "accounts",
                                  line=lambda _: "candidate")
    host.config = Path("fixture/sshd_config")
    host.policy = "1" * 64
    host.initial = "accounts"
    host.original = b"login\n"
    host.original_version = managed_file.version(host.original)
    labels = dict(host="A", login="B", candidate="C", other="D")
    with patch.multiple(
        managed_lab, create=True, driver=SimpleNamespace(DATA=host.config.parent),
        files=managed_file, fingerprint=lambda _, role: "SHA256:" + labels[role] * 43,
        policy=lambda path, **_: host.policy if path == host.config else "2" * 64,
    ):
        return host.current()


INTERRUPT = """
import json
import os
from pathlib import Path
import sys
fixture, database, witness, raw_plan, phase, barrier = sys.argv[1:]
sys.path.insert(0, fixture)
import coord_store
from trust import advance
from typed import event
store = coord_store.Store(Path(database), Path(witness))
plan = json.loads(raw_plan)
if phase == 'reserved':
    store.claim('left', plan)
write_witness = coord_store._write_witness
commit = store._commit
def interrupt_witness(*args):
    if barrier == 'after_witness':
        write_witness(*args)
    os._exit(73)
def interrupt_commit(*args):
    commit(*args)
    os._exit(73)
if barrier == 'after_commit':
    store._commit = interrupt_commit
else:
    coord_store._write_witness = interrupt_witness
if phase == 'claim':
    store.claim('left', plan)
else:
    store.reserved('left', plan, advance(plan['base'], event(plan)))
"""


class CoordinatorStore(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix="access-coordinator-test-")
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.database, self.witness = self.paths("main")
        self.context = context()
        self.plan = dict(context=self.context, base=GENESIS,
                         reference=dict(id="a" * 32, digest="b" * 64))
        self.head = advance(GENESIS, event(self.plan))

    def paths(self, label):
        folder = self.root / label
        data, anchor = folder / "data", folder / "anchor"
        data.mkdir(parents=True)
        anchor.mkdir()
        return data / "coordinator.db", anchor / "witness"

    def create(self):
        return coord_store.Store.create(self.database, self.witness, self.context)

    def reopen(self):
        return coord_store.Store(self.database, self.witness)

    def state(self, stage=None):
        active = None if stage is None else dict(owner="left", plan=self.plan, stage=stage)
        return dict(context=self.context, head=self.head if stage == "pending_apply" else GENESIS,
                    active=active)

    def test_create_and_reopen_require_independent_evidence(self):
        with self.assertRaises(coord_store.Refused):
            self.reopen()
        self.assertFalse(self.database.exists())
        self.assertFalse(self.witness.exists())
        store = self.create()
        self.assertEqual(self.reopen().read(), self.state())
        with self.assertRaises(coord_store.Refused):
            self.create()

        original = self.witness.read_bytes()
        other_db, other_witness = self.paths("other")
        coord_store.Store.create(other_db, other_witness, self.context)
        self.assertNotEqual(other_witness.read_bytes(), original)
        for damaged in (None, b"broken", original + b"\n", other_witness.read_bytes()):
            with self.subTest(damaged=damaged):
                self.witness.unlink(missing_ok=True)
                if damaged is not None:
                    self.witness.write_bytes(damaged)
                with self.assertRaises(coord_store.Refused):
                    self.reopen()
                with self.assertRaises(coord_store.Refused):
                    store.claim("left", self.plan)
                with self.assertRaises(coord_store.Refused):
                    self.create()
        self.witness.write_bytes(original)
        database = self.database.read_bytes()
        self.database.unlink()
        with self.assertRaises(coord_store.Refused):
            self.reopen()
        with self.assertRaises(coord_store.Refused):
            self.create()
        self.database.write_bytes(b"corrupt SQLite image")
        with self.assertRaises(coord_store.Refused):
            self.reopen()
        self.database.write_bytes(database)
        self.assertEqual(self.reopen().read(), self.state())

    def test_claim_and_reservation_require_exact_bindings_and_live_instance(self):
        store = self.create()
        wrong_context = deepcopy(self.plan)
        wrong_context["context"]["recovery_policy"] = "f" * 64
        wrong_base = dict(self.plan, base=dict(seq=False, head=GENESIS["head"]))
        for owner, plan in (
            ("third", self.plan), ("left", wrong_context), ("left", wrong_base),
            ("left", dict(self.plan, reference=dict(self.plan["reference"], id="wrong"))),
            ("left", dict(self.plan, reference=dict(self.plan["reference"], digest="FF" * 32))),
        ):
            with self.subTest(owner=owner, plan=plan), self.assertRaises(coord_store.Refused):
                store.claim(owner, plan)
        self.assertEqual(store.read(), self.state())

        store.claim("left", self.plan)
        reopened = self.reopen()
        self.assertEqual(reopened.read(), self.state("pending_reserve"))
        with self.assertRaises(coord_store.Refused):
            reopened.claim("right", self.plan)
        with self.assertRaises(coord_store.Refused):
            reopened.reserved("left", self.plan, self.head)
        for owner, plan, head in (
            ("right", self.plan, self.head),
            ("left", dict(self.plan, reference=dict(self.plan["reference"], id="c" * 32)), self.head),
            ("left", dict(self.plan, reference=dict(self.plan["reference"], digest="d" * 64)), self.head),
            ("left", self.plan, dict(self.head, head="c" * 64)),
            ("left", self.plan, dict(self.head, seq=True)),
        ):
            with self.subTest(owner=owner, plan=plan, head=head), self.assertRaises(coord_store.Refused):
                store.reserved(owner, plan, head)
        self.assertEqual(store.read(), self.state("pending_reserve"))

        store.reserved("left", self.plan, self.head)
        self.assertEqual(self.reopen().read(), self.state("pending_apply"))
        for instance in (store, self.reopen()):
            with self.assertRaises(coord_store.Refused):
                instance.reserved("left", self.plan, self.head)
            with self.assertRaises(coord_store.Refused):
                instance.claim("right", self.plan)

    def test_free_slot_still_rejects_an_old_version_or_a_different_target(self):
        # A previous operation has finished. There is no live writer to
        # explain a refusal, so fencing must depend on the trusted version.
        completed = advance(self.head, dict(event(self.plan), phase="committed"))
        store = coord_store.Store.create(self.database, self.witness, self.context,
                                         base=completed)
        current = dict(self.plan, base=completed, reference=dict(id="c" * 32, digest="d" * 64))
        for stale in (self.plan, dict(current, base=dict(completed, head="e" * 64)),
                      dict(current, context=dict(self.context, path=".ssh/authorized_keys")),
                      dict(current, context=dict(self.context, host="other.test"))):
            with self.assertRaises(coord_store.Refused):
                store.claim("right", stale)
        self.assertIsNone(self.reopen().read()["active"])
        store.claim("left", current)
        next_head = advance(completed, event(current))
        store.reserved("left", current, next_head)
        self.assertEqual(self.reopen().read()["head"], next_head)

    def test_never_provision_an_odd_or_inconsistent_version(self):
        for base in (self.head, dict(seq=2, head=GENESIS["head"]),
                     dict(seq=0, head="a" * 64), dict(seq=False, head=GENESIS["head"])):
            with self.assertRaises(coord_store.Refused):
                coord_store.Store.create(self.database, self.witness, self.context, base=base)
            self.assertFalse(self.database.exists())

    def test_two_writers_never_share_a_claim(self):
        self.create()
        barrier = Barrier(2, timeout=5)

        def claim(owner):
            store = self.reopen()
            identifier = ("a" if owner == "left" else "b") * 32
            plan = dict(self.plan, reference=dict(self.plan["reference"], id=identifier))
            barrier.wait()
            try:
                store.claim(owner, plan)
            except coord_store.Refused:
                return None
            return dict(owner=owner, plan=plan, stage="pending_reserve")

        with ThreadPoolExecutor(max_workers=2) as workers:
            winners = [result for result in workers.map(claim, ("left", "right")) if result]
        self.assertEqual(len(winners), 1)
        self.assertEqual(self.reopen().read(), dict(self.state(), active=winners[0]))

    def test_restored_sqlite_images_cannot_reopen_or_authorize(self):
        store = self.create()
        initial = self.database.read_bytes()
        store.claim("left", self.plan)
        claimed = self.database.read_bytes()
        self.database.write_bytes(initial)
        with self.assertRaises(coord_store.Refused):
            self.reopen()
        with self.assertRaises(coord_store.Refused):
            store.claim("right", self.plan)
        with self.assertRaises(coord_store.Refused):
            store.reserved("left", self.plan, self.head)
        self.database.write_bytes(claimed)
        store.reserved("left", self.plan, self.head)
        self.database.write_bytes(claimed)
        with self.assertRaises(coord_store.Refused):
            self.reopen()

    def test_abrupt_exit_before_and_after_each_durable_write(self):
        for phase in ("claim", "reserved"):
            for barrier in ("before_witness", "after_witness", "after_commit"):
                with self.subTest(phase=phase, barrier=barrier):
                    db, witness = self.paths(f"{phase}-{barrier}")
                    coord_store.Store.create(db, witness, self.context)
                    child = subprocess.run(
                        [sys.executable, "-I", "-B", "-c", INTERRUPT, str(FIXTURE), str(db),
                         str(witness), json.dumps(self.plan), phase, barrier],
                        capture_output=True, timeout=10,
                    )
                    self.assertEqual(child.returncode, 73, child.stderr.decode())
                    if barrier == "after_witness":
                        with self.assertRaises(coord_store.Refused):
                            coord_store.Store(db, witness)
                        continue
                    store = coord_store.Store(db, witness)
                    stage = "pending_reserve"
                    if phase == "claim" and barrier == "before_witness":
                        stage = None
                    elif phase == "reserved" and barrier == "after_commit":
                        stage = "pending_apply"
                    self.assertEqual(store.read(), self.state(stage))
                    with self.assertRaises(coord_store.Refused):
                        store.reserved("left", self.plan, self.head)


if __name__ == "__main__":
    unittest.main()
