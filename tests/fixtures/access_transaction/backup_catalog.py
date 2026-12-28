"""Host-only retention and cleanup journal for the managed rollback lab."""
from contextlib import closing, contextmanager
from copy import deepcopy
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import sqlite3
import stat

from managed_file import BACKUP_MODE, FILE_LIMIT, REVISION_FIELDS
from trust import advance, GENESIS


RETENTION = 30 * 86400
_ID = re.compile(r"[0-9a-f]{32}")
_DIGEST = re.compile(r"[0-9a-f]{64}")
_FINGERPRINT = re.compile(r"SHA256:[A-Za-z0-9+/]{43}")
_ENDPOINT = dict(path="/var/lib/access-managed/tester", user="tester", host="127.0.0.1", port=2222)
_HASHES = {"policy", "recovery_policy", "before", "after"}
_FINGERPRINTS = {"pin", "login", "candidate", "recovery"}
_OWNERS = ("left", "right")
_STATUSES = ("retained", "pending", "unknown", "removed")
_AUTHORITY_SCHEMA = "CREATE TABLE state (id INTEGER PRIMARY KEY CHECK(id=1), body BLOB NOT NULL)"
_SCHEMA = (
    """CREATE TABLE backup_catalog (
           id INTEGER PRIMARY KEY CHECK(id=1), revision INTEGER NOT NULL CHECK(revision>=0))""",
    """CREATE TABLE backup_records (
           id TEXT NOT NULL PRIMARY KEY, body BLOB NOT NULL, completed_at INTEGER NOT NULL,
           held INTEGER NOT NULL DEFAULT 0 CHECK(held IN (0,1)),
           status TEXT NOT NULL DEFAULT 'retained'
             CHECK(status IN ('retained','pending','unknown','removed')))""",
    """CREATE TABLE backup_cleanup (
           id INTEGER PRIMARY KEY, preview BLOB NOT NULL,
           complete INTEGER NOT NULL DEFAULT 0 CHECK(complete IN (0,1)))""",
    """CREATE UNIQUE INDEX one_backup_cleanup ON backup_cleanup(complete) WHERE complete=0""",
)
_SEAL_SCHEMA = """CREATE TABLE backup_seal (
    id INTEGER PRIMARY KEY CHECK(id=1), nonce TEXT NOT NULL, witness TEXT NOT NULL)"""
_APPROVAL_KEYS = {"head", "context", "items", "revision"}


class Refused(ValueError):
    """The catalog cannot authorize a backup operation."""


def _wire(value):
    try:
        body = json.dumps(value, allow_nan=False, sort_keys=True, separators=(",", ":")).encode("ascii")
        if json.loads(body) != value:
            raise Refused("Expected JSON wire data")
        return body
    except (TypeError, ValueError, RecursionError) as error:
        raise Refused("Invalid JSON wire data") from error


def _object(body, keys):
    value = json.loads(body)
    if not isinstance(value, dict) or set(value) != keys or _wire(value) != body:
        raise Refused("Invalid stored object")
    return value


def _matches(value, pattern):
    return isinstance(value, str) and pattern.fullmatch(value) is not None


def _check_anchor(anchor):
    if (not isinstance(anchor, dict) or set(anchor) != {"seq", "head"}
            or type(anchor["seq"]) is not int or anchor["seq"] < 0
            or not _matches(anchor["head"], _DIGEST)
            or (anchor["seq"] == 0) != (anchor["head"] == GENESIS["head"])):
        raise Refused("Invalid authority anchor")


def _check_context(context):
    if (not isinstance(context, dict) or set(context) != _ENDPOINT.keys() | _HASHES | _FINGERPRINTS
            or type(context["port"]) is not int
            or any(context[key] != value for key, value in _ENDPOINT.items())
            or any(not _matches(context[key], _DIGEST) for key in _HASHES)
            or any(not _matches(context[key], _FINGERPRINT) for key in _FINGERPRINTS)
            or len({context[key] for key in _FINGERPRINTS}) != len(_FINGERPRINTS)
            or context["before"] == context["after"]):
        raise Refused("Invalid managed review context")


def _check_time(now):
    if type(now) is not int or not 0 <= now < 2**63:
        raise Refused("Expected trusted time in whole seconds")


def _check_record(plan, identity, terminal):
    from managed import reference

    if (not isinstance(plan, dict)
            or set(plan) != {"context", "id", "reviewed_ns", "client", "base", "operation"}
            or not _matches(plan["id"], _ID)
            or type(plan["reviewed_ns"]) is not int or plan["reviewed_ns"] < 0
            or plan["client"] not in _OWNERS or plan["operation"] != "add"
            or not isinstance(identity, dict) or not identity):
        raise Refused("Invalid managed backup record")
    _check_context(plan["context"])
    _check_anchor(plan["base"])
    _check_anchor(terminal)
    ref = reference(plan)
    reserved = advance(plan["base"], dict(ref, phase="reserved"))
    if plan["base"]["seq"] % 2 or terminal != advance(reserved, dict(ref, phase="rolled_back")):
        raise Refused("Backup requires a verified rollback")


def _record(row):
    identifier, body, completed_at = row
    item = _object(body, {"plan", "identity", "terminal"})
    _check_record(item["plan"], item["identity"], item["terminal"])
    _check_time(completed_at)
    if item["plan"]["id"] != identifier:
        raise Refused("Stored backup identifier changed")
    return dict(item, completed_at=completed_at)


def _revision(db):
    rows = db.execute("SELECT id, revision FROM backup_catalog").fetchall()
    if len(rows) != 1 or rows[0][0] != 1 or type(rows[0][1]) is not int or rows[0][1] < 0:
        raise Refused("Missing or invalid backup catalog")
    return rows[0][1]


def _bump_revision(db):
    db.execute("UPDATE backup_catalog SET revision=revision+1 WHERE id=1")


def _settled(witness):
    if witness["active"] is not None or witness["head"]["seq"] % 2:
        raise Refused("Authority has an active intent")


def _match_context(db, witness, context):
    latest = db.execute("SELECT id, body, completed_at FROM backup_records ORDER BY rowid DESC LIMIT 1")
    row = latest.fetchone()
    if row is None:
        return
    item = _record(row)
    terminal, head = item["terminal"], witness["head"]
    if head["seq"] <= terminal["seq"] and head != terminal:
        raise Refused("Authority head conflicts with the backup history")
    if _wire(context) != _wire(item["plan"]["context"]):
        raise Refused("Managed backup context changed")
    return terminal


def _preview(db, witness, context, now):
    _settled(witness)
    _match_context(db, witness, context)
    if db.execute("SELECT 1 FROM backup_cleanup WHERE complete=0").fetchone():
        raise Refused("Cleanup outcome requires reconciliation")
    rows = db.execute("""SELECT id, body, completed_at FROM backup_records
                         WHERE status='retained' AND held=0 AND completed_at<=?
                         ORDER BY completed_at, id""", (now - RETENTION,))
    items = [_record(row) for row in rows]
    if any(_wire(item["plan"]["context"]) != _wire(context) for item in items):
        raise Refused("Backup belongs to a different managed context")
    return dict(head=witness["head"], context=deepcopy(context), items=items, revision=_revision(db))


def _transition(db, identifier, previous, status):
    update = db.execute("""UPDATE backup_records SET status=?
                           WHERE id=? AND status=? AND held=0""", (status, identifier, previous))
    if update.rowcount != 1:
        raise Refused("Backup cleanup state changed")
    _bump_revision(db)


def _authority(db):
    rows = db.execute("SELECT id, body FROM state").fetchall()
    if len(rows) != 1 or rows[0][0] != 1:
        raise Refused("Missing or invalid authority state")
    state = _object(rows[0][1], {"head", "active", "retired"})
    _check_anchor(state["head"])
    if (state["active"] is not None and not isinstance(state["active"], dict)
            or not isinstance(state["retired"], list)
            or any(not _matches(identifier, _ID) for identifier in state["retired"])
            or len(set(state["retired"])) != len(state["retired"])):
        raise Refused("Invalid authority state")
    return state


def _sealed(db):
    return db.execute("SELECT 1 FROM sqlite_master WHERE name='backup_seal' COLLATE NOCASE").fetchone() is not None


def _check_schema(db, *, sealed):
    expected = (*_SCHEMA, _AUTHORITY_SCHEMA)
    if sealed:
        expected += (_SEAL_SCHEMA,)
    actual = [sql for sql, in db.execute("SELECT sql FROM sqlite_master WHERE sql IS NOT NULL")]
    if sorted(actual) != sorted(expected):
        raise Refused("Unexpected backup authority schema")


def _check_identity(identity, identifier):
    if (set(identity) != {*REVISION_FIELDS, "name", "sha256"} or identity["name"] != identifier
            or not _matches(identity["sha256"], _DIGEST)
            or any(type(identity[field]) is not int or identity[field] < 0 for field in REVISION_FIELDS)
            or identity["mode"] != (stat.S_IFREG | BACKUP_MODE)
            or identity["uid"] != 0 or identity["gid"] != 0 or identity["links"] != 1
            or identity["inode"] == 0 or identity["size"] > FILE_LIMIT):
        raise Refused("Invalid backup file identity")


def _follows(head, earlier):
    return head["seq"] > earlier["seq"] or head == earlier


def _sealed_records(db, state):
    rows = db.execute("""SELECT rowid, id, body, completed_at, status, held
                         FROM backup_records ORDER BY rowid""")
    records = {}
    previous = GENESIS
    context = None
    for rowid, identifier, body, completed_at, status, held in rows:
        item = _record((identifier, body, completed_at))
        plan = item["plan"]
        _check_identity(item["identity"], identifier)
        if (rowid <= 0 or identifier in state["retired"]
                or not _follows(plan["base"], previous)
                or not _follows(state["head"], item["terminal"])):
            raise Refused("Authority conflicts with the backup history")
        if context is not None and plan["context"] != context:
            raise Refused("Managed backup context changed")
        if (status not in _STATUSES or type(held) is not int or held not in (0, 1)
                or held and status in ("unknown", "removed")):
            raise Refused("Invalid backup record status")
        records[identifier] = (rowid, item, status, bool(held))
        previous, context = item["terminal"], plan["context"]
    return records


def _sealed_batches(db, state, revision, records):
    batches = []
    attempted = set()
    minimum_revision = 0
    all_complete = True
    for batch, raw, complete in db.execute("SELECT id, preview, complete FROM backup_cleanup ORDER BY id"):
        preview = _object(raw, _APPROVAL_KEYS)
        _check_anchor(preview["head"])
        _check_context(preview["context"])
        _check_time(preview["revision"])
        items = preview["items"]
        if (batch <= 0 or type(complete) is not int or complete not in (0, 1) or not all_complete
                or not isinstance(items, list) or not items or preview["head"]["seq"] % 2
                or not _follows(state["head"], preview["head"])
                or preview["revision"] < max(minimum_revision, len(items))):
            raise Refused("Invalid cleanup batch")
        order, statuses = [], []
        for item in items:
            if not isinstance(item, dict) or not isinstance(item.get("plan"), dict):
                raise Refused("Invalid cleanup item")
            identifier = item["plan"].get("id")
            if not _matches(identifier, _ID) or identifier in attempted or identifier not in records:
                raise Refused("Cleanup item is missing or repeated")
            _, stored, status, _ = records[identifier]
            if (_wire(item) != _wire(stored) or stored["plan"]["context"] != preview["context"]
                    or not _follows(preview["head"], stored["terminal"])):
                raise Refused("Cleanup approval conflicts with the backup record")
            order.append((stored["completed_at"], identifier))
            statuses.append(status)
            attempted.add(identifier)
        removed = statuses.count("removed")
        unknown = statuses.count("unknown")
        pending = len(items) - removed - unknown
        if (order != sorted(order) or unknown > 1 or bool(complete) != (removed == len(items))
                or statuses != ["removed"] * removed + ["unknown"] * unknown + ["pending"] * pending):
            raise Refused("Invalid cleanup batch status")
        minimum_revision = preview["revision"] + len(items) + 2 * removed + unknown
        all_complete = bool(complete)
        batches.append((batch, raw.decode("ascii"), complete))
    expected = {identifier for identifier, (_, _, status, _) in records.items() if status != "retained"}
    if attempted != expected or revision < minimum_revision:
        raise Refused("Cleanup journal conflicts with the catalog")
    return batches


def _sealed_snapshot(db, path, witness, state):
    _check_schema(db, sealed=True)
    rows = db.execute("SELECT id, nonce, witness FROM backup_seal").fetchall()
    if (len(rows) != 1 or rows[0][0] != 1 or not _matches(rows[0][1], _ID)
            or rows[0][2] != str(witness)):
        raise Refused("Wrong external witness for this catalog")
    _settled(state)
    revision = _revision(db)
    records = _sealed_records(db, state)
    batches = _sealed_batches(db, state, revision, records)
    minimum = sum(1 + _STATUSES.index(status) + held for _, _, status, held in records.values())
    if revision < minimum:
        raise Refused("Invalid catalog revision")
    data = dict(path=str(path), nonce=rows[0][1], authority=state, revision=revision,
                records=[[row, item, status, held] for row, item, status, held in records.values()],
                cleanup=[list(batch) for batch in batches])
    digest = hashlib.sha256(_wire(data)).hexdigest().encode("ascii")
    return digest, revision, records


@contextmanager
def _storage_errors():
    try:
        yield
    except Refused:
        raise
    except (sqlite3.Error, OSError, TypeError, ValueError, RecursionError, RuntimeError) as error:
        raise Refused("Backup catalog or authority is unavailable") from error


def _verify_directory(witness, directory):
    if not os.path.samestat(witness.parent.lstat(), os.fstat(directory)):
        raise Refused("Backup witness directory changed")


@contextmanager
def _witness_lock(witness, *, shared=False):
    if witness is None:
        yield None
        return
    directory = os.open(witness.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        fcntl.flock(directory, fcntl.LOCK_SH if shared else fcntl.LOCK_EX)
        _verify_directory(witness, directory)
        yield directory
    finally:
        os.close(directory)


def _check_witness(witness, directory, expected):
    _verify_directory(witness, directory)
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
    with os.fdopen(os.open(witness.name, flags, dir_fd=directory), "rb") as stream:
        info = os.fstat(stream.fileno())
        if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_mode & 0o022
                or stream.read(len(expected) + 1) != expected
                or not os.path.samestat(info, os.stat(witness.name, dir_fd=directory, follow_symlinks=False))):
            raise Refused("Backup witness mismatch")


def _write_witness(witness, directory, digest, *, create=False):
    _verify_directory(witness, directory)
    temporary = ".backup-witness-" + secrets.token_hex(16)
    fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600, dir_fd=directory)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(digest)
            stream.flush()
            os.fsync(stream.fileno())
        if create:
            # Enrollment never replaces a witness, even if another file was
            # installed after the initial existence check.
            os.link(temporary, witness.name, src_dir_fd=directory, dst_dir_fd=directory)
            os.unlink(temporary, dir_fd=directory)
        else:
            os.replace(temporary, witness.name, src_dir_fd=directory, dst_dir_fd=directory)
        os.fsync(directory)
    finally:
        try:
            os.unlink(temporary, dir_fd=directory)
        except FileNotFoundError:
            pass


class Catalog:
    """Serialize catalog decisions with the authority's BEGIN IMMEDIATE lock."""

    def __init__(self, path, *, witness=None):
        self._attach(path, witness)
        with self._locked():
            pass

    @classmethod
    def create(cls, path):
        catalog = cls.__new__(cls)
        catalog._attach(path)
        with catalog._locked(provision=True):
            pass
        return catalog

    def _attach(self, path, witness=None):
        with _storage_errors():
            path = Path(path)
            self._path = path.parent.resolve(strict=True) / path.name
            self._file = self._file_id()
            self._witness = None if witness is None else self._witness_path(witness)

    def _witness_path(self, witness):
        witness = Path(witness)
        witness = witness.parent.resolve(strict=True) / witness.name
        reserved_names = {self._path.name.casefold() + suffix for suffix in ("", "-journal", "-wal", "-shm")}
        if witness.parent == self._path.parent and witness.name.casefold() in reserved_names:
            raise Refused("The backup witness must be separate from the authority database")
        return witness

    def _file_id(self):
        info = self._path.lstat()
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
            raise Refused("Invalid authority database file")
        return info.st_dev, info.st_ino

    def _verify_file(self):
        if self._file_id() != self._file:
            raise Refused("Authority database was replaced")

    def _check_database_header(self):
        # A read-only SQLite connection can still create WAL sidecars. Check
        # the file magic and both format bytes before opening the connection.
        with os.fdopen(os.open(self._path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as stream:
            info = os.fstat(stream.fileno())
            header = stream.read(20)
            if ((info.st_dev, info.st_ino) != self._file
                    or header[:16] != b"SQLite format 3\0" or header[18:20] != b"\x01\x01"):
                raise Refused("Expected a rollback-journal backup authority database")

    @contextmanager
    def _connect(self, *, sealed=False, read_only=False):
        self._verify_file()
        if sealed:
            self._check_database_header()
        mode = "ro" if read_only else "rw"
        with closing(sqlite3.connect(self._path.as_uri() + "?mode=" + mode, uri=True)) as db:
            db.execute("PRAGMA trusted_schema=OFF")
            if sealed and db.execute("PRAGMA journal_mode").fetchone() != ("delete",):
                raise Refused("Unexpected backup authority journal mode")
            if read_only:
                db.execute("BEGIN")
            else:
                db.execute("PRAGMA synchronous=FULL")
                db.execute("PRAGMA fullfsync=ON")
                db.execute("BEGIN IMMEDIATE")
            self._verify_file()
            yield db

    def seal(self, witness):
        """Enroll a trusted, settled catalog. Keep the witness outside database snapshots."""
        with _storage_errors():
            if self._witness is not None:
                raise Refused("Backup catalog is already sealed")
            witness = self._witness_path(witness)
            with _witness_lock(witness) as directory, self._connect(sealed=True) as db:
                _check_schema(db, sealed=False)
                if os.path.lexists(witness):
                    raise Refused("Backup witness already exists")
                db.execute(_SEAL_SCHEMA)
                db.execute("INSERT INTO backup_seal VALUES(1,?,?)", (secrets.token_hex(16), str(witness)))
                digest, _, _ = _sealed_snapshot(db, self._path, witness, _authority(db))
                self._verify_file()
                # Persist the mandatory seal first. If enrollment stops before
                # the witness is published, even legacy opens must refuse.
                db.commit()
                _write_witness(witness, directory, digest, create=True)
                _check_witness(witness, directory, digest)
                self._verify_file()
            self._witness = witness

    @contextmanager
    def _locked(self, *, provision=False, read_only=False):
        witness = self._witness
        with _storage_errors(), _witness_lock(witness, shared=read_only) as directory, \
                self._connect(sealed=witness is not None, read_only=read_only) as db:
            state = _authority(db)
            if _sealed(db) != (witness is not None):
                raise Refused("A sealed backup catalog requires its external witness")
            if provision:
                for statement in _SCHEMA:
                    db.execute(statement)
                db.execute("INSERT INTO backup_catalog VALUES(1,0)")
            _revision(db)
            snapshot = None
            if witness is not None:
                snapshot = _sealed_snapshot(db, self._path, witness, state)
                _check_witness(witness, directory, snapshot[0])
            yield db, state, snapshot
            self._verify_file()
            if snapshot is not None:
                digest, _, _ = snapshot
                _check_witness(witness, directory, digest)
                if db.total_changes:
                    successor, _, _ = _sealed_snapshot(db, self._path, witness, _authority(db))
                    if successor != digest:
                        # Witness first on every change. An interrupted commit
                        # leaves a mismatch and is never repaired by opening.
                        _write_witness(witness, directory, successor)
                        _check_witness(witness, directory, successor)
                        self._verify_file()
            db.commit()

    def record(self, plan, identity, terminal, now):
        _check_time(now)
        body = _wire(dict(plan=plan, identity=identity, terminal=terminal))
        record = json.loads(body)
        plan, identity, terminal = record["plan"], record["identity"], record["terminal"]
        _check_record(plan, identity, terminal)
        with self._locked() as (db, witness, _):
            _settled(witness)
            latest = _match_context(db, witness, plan["context"])
            if terminal != witness["head"] or plan["id"] in witness["retired"]:
                raise Refused("Rollback is not the current trusted outcome")
            if latest == terminal:
                raise Refused("This rollback was already recorded")
            db.execute("INSERT INTO backup_records(id, body, completed_at) VALUES(?,?,?)",
                       (plan["id"], body, now))
            _bump_revision(db)

    def hold(self, identifier, held):
        if not _matches(identifier, _ID) or type(held) is not bool:
            raise Refused("Invalid backup hold")
        with self._locked() as (db, _, _):
            row = db.execute("SELECT held, status FROM backup_records WHERE id=?", (identifier,)).fetchone()
            if row is None or row[1] not in ("retained", "pending"):
                raise Refused("Backup is missing or its cleanup has started")
            if bool(row[0]) != held:
                db.execute("UPDATE backup_records SET held=? WHERE id=?", (held, identifier))
                _bump_revision(db)

    def preview(self, context, now):
        _check_time(now)
        _check_context(context)
        with self._locked() as (db, witness, _):
            return _preview(db, witness, context, now)

    def _check_dispatch(self, db, witness, batch, approved, head, revision):
        _settled(witness)
        if witness["head"] != head or _revision(db) != revision:
            raise Refused("Authority or catalog changed after cleanup approval")
        row = db.execute("SELECT preview FROM backup_cleanup WHERE id=? AND complete=0", (batch,)).fetchone()
        if row != (approved,):
            raise Refused("Cleanup approval changed")
        self._verify_file()

    def apply(self, preview, now, remove):
        """Consume the exact list once. The callback returns after verified removal."""
        _check_time(now)
        approved = _wire(preview)
        requested = _object(approved, _APPROVAL_KEYS)
        _check_context(requested["context"])
        items = requested["items"]
        with self._locked() as (db, witness, _):
            expected = _preview(db, witness, requested["context"], now)
            if not items or _wire(expected) != approved or not callable(remove):
                raise Refused("Cleanup requires the exact current eligible list")
            batch = db.execute("INSERT INTO backup_cleanup(preview) VALUES(?)", (approved,)).lastrowid
            for item in items:
                _transition(db, item["plan"]["id"], "retained", "pending")
            revision = _revision(db)

        for index, item in enumerate(items):
            identifier = item["plan"]["id"]
            with self._locked() as (db, witness, _):
                self._check_dispatch(db, witness, batch, approved, requested["head"], revision)
                # This commit survives a crash or loss of the acknowledgement.
                _transition(db, identifier, "pending", "unknown")
                revision = _revision(db)
            with self._locked() as (db, witness, _):
                self._check_dispatch(db, witness, batch, approved, requested["head"], revision)
                try:
                    remove(deepcopy(item), index)
                except Exception as error:
                    raise Refused("Backup removal outcome is unknown") from error
                _transition(db, identifier, "unknown", "removed")
                revision = _revision(db)
                if index + 1 == len(items):
                    db.execute("UPDATE backup_cleanup SET complete=1 WHERE id=?", (batch,))

    def audit(self):
        with self._locked() as (db, _, _):
            rows = db.execute("SELECT id, status, held FROM backup_records ORDER BY rowid")
            return [dict(id=identifier, status="held" if held and status == "retained" else status)
                    for identifier, status, held in rows]


def read_evidence(path, witness, owner):
    """Read one authenticated lab owner's durable backup evidence."""
    if owner not in _OWNERS or witness is None:
        raise Refused("Backup evidence requires an owner and external witness")
    catalog = Catalog.__new__(Catalog)
    catalog._attach(path, witness)
    with catalog._locked(read_only=True) as (_, state, snapshot):
        _, revision, records = snapshot
        items = [dict(item, status=status, held=held) for _, item, status, held in records.values()
                 if item["plan"]["client"] == owner]
        if not items:
            raise Refused("No backup evidence for this owner")
        return dict(head=state["head"], revision=revision, items=items)
