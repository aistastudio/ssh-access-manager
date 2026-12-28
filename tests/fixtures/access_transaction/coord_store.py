"""Durable, single-use coordinator state for the isolated access lab."""
from contextlib import closing, contextmanager
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import sqlite3
import stat
import tempfile

from ledger import MAX_EVENTS
from trust import advance, GENESIS
from typed import event


SCHEMA = "CREATE TABLE state (id INTEGER PRIMARY KEY CHECK(id=1), body BLOB NOT NULL)"
IDENTIFIER = re.compile("[0-9a-f]{32}")
DIGEST = re.compile("[0-9a-f]{64}")
OWNERS = ("left", "right")


class Refused(ValueError):
    """The coordinator cannot authorize a transition."""


def _encode(value):
    return json.dumps(value, allow_nan=False, sort_keys=True, separators=(",", ":")).encode("ascii")


def _hex(value, pattern):
    return isinstance(value, str) and pattern.fullmatch(value) is not None


def _check_base(base):
    if (not isinstance(base, dict) or set(base) != {"seq", "head"}
            or type(base["seq"]) is not int or not 0 <= base["seq"] <= MAX_EVENTS - 2
            or base["seq"] % 2 or not _hex(base["head"], DIGEST)
            or (base["seq"] == 0) != (base["head"] == GENESIS["head"])):
        raise Refused("Expected a complete trusted ledger version")


def check_plan(owner, plan, context, base):
    if not isinstance(owner, str) or owner not in OWNERS:
        raise Refused("Unknown coordinator client")
    if not isinstance(plan, dict) or set(plan) != {"context", "base", "reference"}:
        raise Refused("Invalid plan")
    reference = plan["reference"]
    if (not isinstance(reference, dict) or set(reference) != {"id", "digest"}
            or not _hex(reference["id"], IDENTIFIER) or not _hex(reference["digest"], DIGEST)):
        raise Refused("Invalid plan reference")
    if _encode(plan["context"]) != _encode(context) or _encode(plan["base"]) != _encode(base):
        raise Refused("Plan context or base changed")


def _check_file(path):
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
        raise Refused("Invalid coordinator file")


def _write_witness(path, digest, directory):
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as draft:
        temporary = Path(draft.name)
        try:
            draft.write(digest)
            draft.flush()
            os.fsync(draft.fileno())
            os.replace(temporary, path)
            os.fsync(directory)
        finally:
            temporary.unlink(missing_ok=True)


def _witness(raw):
    return hashlib.sha256(raw).hexdigest().encode("ascii")


class Store:
    """Both paths are local. Keep the witness outside database snapshots.

    The trusted controller controls the witness directory and holds its lock
    through the SQLite transaction. Only the live instance that claimed a
    plan can acknowledge its reservation. Opening a store only restores data.
    """

    def __init__(self, db: Path, witness: Path):
        self._paths(db, witness)
        self.read()

    @classmethod
    def create(cls, db: Path, witness: Path, context, *, base=GENESIS):
        # Provisioning belongs to the trusted supervisor, never a TLS peer.
        _check_base(base)
        store = cls.__new__(cls)
        store._paths(db, witness)
        with store._locked() as directory:
            if not isinstance(context, dict):
                raise Refused("Invalid coordinator context")
            context = json.loads(_encode(context))
            record = dict(instance=secrets.token_hex(16), base=base,
                          state=dict(context=context, head=base, active=None))
            if os.path.lexists(store._witness):
                raise Refused("Coordinator witness already exists")
            store._db.touch(mode=0o600, exist_ok=False)
            with store._connect() as conn:
                conn.execute(SCHEMA)
                store._commit(conn, directory, record)
            parent = os.open(store._db.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
            try:
                os.fsync(parent)
            finally:
                os.close(parent)
        return store

    def _paths(self, db, witness):
        try:
            db, witness = Path(db), Path(witness)
            self._db = db.parent.resolve(strict=True) / db.name
            self._witness = witness.parent.resolve(strict=True) / witness.name
        except (OSError, RuntimeError, TypeError, ValueError) as error:
            raise Refused("Invalid coordinator paths") from error
        if self._db == self._witness:
            raise Refused("Coordinator database and witness must be distinct")
        self._permit = None

    @contextmanager
    def _locked(self):
        try:
            directory = os.open(self._witness.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
            try:
                fcntl.flock(directory, fcntl.LOCK_EX)
                yield directory
            finally:
                os.close(directory)
        except Refused:
            raise
        except (OSError, sqlite3.Error, ValueError, TypeError, RecursionError) as error:
            raise Refused("Coordinator storage unavailable or invalid") from error

    @contextmanager
    def _connect(self):
        _check_file(self._db)
        with closing(sqlite3.connect(self._db.as_uri() + "?mode=rw", uri=True)) as conn:
            if conn.execute("PRAGMA journal_mode").fetchone() != ("delete",):
                raise Refused("Unexpected coordinator journal mode")
            conn.execute("PRAGMA synchronous=FULL")
            conn.execute("PRAGMA fullfsync=ON")
            conn.execute("BEGIN IMMEDIATE")
            yield conn

    def _load(self, conn):
        _check_file(self._witness)
        with self._witness.open("rb") as anchor:
            expected = anchor.read(65)
        if conn.execute("SELECT sql FROM sqlite_master").fetchall() != [(SCHEMA,)]:
            raise Refused("Unexpected coordinator schema")
        rows = conn.execute("SELECT id, body FROM state").fetchall()
        if len(rows) != 1 or rows[0][0] != 1:
            raise Refused("Unexpected coordinator state")
        raw = rows[0][1]
        if not isinstance(raw, bytes) or expected != _witness(raw):
            raise Refused("Coordinator witness mismatch")
        record = json.loads(raw)
        if (not isinstance(record, dict) or set(record) != {"instance", "base", "state"}
                or not _hex(record["instance"], IDENTIFIER) or _encode(record) != raw):
            raise Refused("Invalid coordinator record")
        state = record["state"]
        if (not isinstance(state, dict) or set(state) != {"context", "head", "active"}
                or not isinstance(state["context"], dict)):
            raise Refused("Invalid coordinator state")
        expected_head = record["base"]
        _check_base(expected_head)
        active = state["active"]
        if active is not None:
            if (not isinstance(active, dict) or set(active) != {"owner", "plan", "stage"}
                    or active["stage"] not in ("pending_reserve", "pending_apply")):
                raise Refused("Invalid pending coordinator intent")
            check_plan(active["owner"], active["plan"], state["context"], expected_head)
            if active["stage"] == "pending_apply":
                expected_head = advance(expected_head, event(active["plan"]))
        if _encode(state["head"]) != _encode(expected_head):
            raise Refused("Invalid coordinator head")
        return record

    def _commit(self, conn, directory, record):
        raw = _encode(record)
        conn.execute("INSERT OR REPLACE INTO state VALUES (1, ?)", (raw,))
        # A crash between these two durable writes leaves a mismatch. The
        # witness is never rewound to make that SQLite image usable again.
        _write_witness(self._witness, _witness(raw), directory)
        conn.commit()

    def read(self):
        with self._locked(), self._connect() as conn:
            return self._load(conn)["state"]

    def claim(self, owner, plan):
        with self._locked() as directory, self._connect() as conn:
            record = self._load(conn)
            state = record["state"]
            if state["active"] is not None:
                raise Refused("Coordinator already has pending intent")
            plan = json.loads(_encode(plan))
            check_plan(owner, plan, state["context"], state["head"])
            state["active"] = dict(owner=owner, plan=plan, stage="pending_reserve")
            self._commit(conn, directory, record)
            self._permit = (os.getpid(), record["instance"])

    def reserved(self, owner, plan, head):
        with self._locked() as directory, self._connect() as conn:
            record = self._load(conn)
            state = record["state"]
            if self._permit != (os.getpid(), record["instance"]):
                raise Refused("Reservation requires a live claim")
            plan = json.loads(_encode(plan))
            check_plan(owner, plan, state["context"], state["head"])
            expected = dict(owner=owner, plan=plan, stage="pending_reserve")
            expected_head = advance(plan["base"], event(plan))
            if state["active"] != expected or _encode(head) != _encode(expected_head):
                raise Refused("Reservation does not match pending intent")
            self._permit = None
            state["head"] = expected_head
            state["active"]["stage"] = "pending_apply"
            self._commit(conn, directory, record)
