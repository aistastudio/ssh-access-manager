"""One-account transaction fixture for disposable Linux Docker containers."""

from array import array
from contextlib import ExitStack, contextmanager
import ctypes
import fcntl
import json
import os
import pwd
import re
import secrets
import stat
import sys
import time

import access_preview as preview


ACCOUNT = "tester"
HOME = "/home/tester"
TARGET = "authorized_keys"
MARKER = b"ST-3.1b\n"
NONCE = "0" * 32
VERSION = re.compile(r"[0-9a-f]{64}")
ARTIFACT = re.compile(r"([0-9a-f]{32})\.(reserved|candidate|backup|ready|resume)")
ACTIVE = frozenset({"staging", "prepared", "pending", "rolling_back", "unknown"})
TERMINAL = frozenset({"committed", "rolled_back", "conflict", "rejected"})
CONTEXT = {"account", "source", "policy_version", "authorization_version"}
SNAPSHOT = CONTEXT | {
    "home_metadata", "directory_metadata", "content", "metadata",
    "proposed_content", "proposed_metadata", "present", "separator",
}
FAULTS = {
    "apply": {
        "", "during_staging", "before_replace", "after_replace",
        "pause_before_replace", "pause_at_exchange",
    },
    "status": {""},
    "commit": {"", "after_commit"},
    "rollback": {"", "before_rollback", "after_rollback"},
}
READ_DIR = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
OPEN_FILE = os.O_NOFOLLOW | os.O_NONBLOCK
# Linux FS_IOC_GETFLAGS uses _IOR('f', 1, long) on the Docker architectures
# used by the fixture. The indexing and extents bits describe filesystem
# storage, not file semantics.
FS_IOC_GETFLAGS = 0x80006601 | (ctypes.sizeof(ctypes.c_long) << 16)
STORAGE_FLAGS = 0x00001000 | 0x00080000
RENAME_NOREPLACE = 1
RENAME_EXCHANGE = 2


class Unsafe(ValueError):
    pass


class Busy(Exception):
    pass


def encoded(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("ascii")


def name_matches(value, pattern):
    return isinstance(value, str) and pattern.fullmatch(value) is not None


def request_parts(request):
    if not isinstance(request, dict) or set(request) != {"action", "plan", "fault"}:
        raise Unsafe
    action, plan, fault = request["action"], request["plan"], request["fault"]
    if not isinstance(action, str) or not isinstance(fault, str) or fault not in FAULTS.get(action, ()):
        raise Unsafe
    basic = {"id", "line", "snapshot"}
    if not isinstance(plan, dict) or set(plan) not in (basic, basic | {"rust_digest"}):
        raise Unsafe
    if not name_matches(plan["id"], preview.NONCE) or not isinstance(plan["line"], str):
        raise Unsafe
    snapshot = plan["snapshot"]
    if not isinstance(snapshot, dict) or set(snapshot) != SNAPSHOT or snapshot["account"] != ACCOUNT:
        raise Unsafe
    for field in SNAPSHOT - {"account", "source", "present", "separator", "content", "metadata"}:
        if not name_matches(snapshot[field], VERSION):
            raise Unsafe
    if (not isinstance(snapshot["source"], str) or len(snapshot["source"]) > 64
            or type(snapshot["present"]) is not bool or type(snapshot["separator"]) is not bool
            or (snapshot["content"] is None) != (snapshot["metadata"] is None)):
        raise Unsafe
    for field in ("content", "metadata"):
        if snapshot[field] is not None and not name_matches(snapshot[field], VERSION):
            raise Unsafe
    if "rust_digest" in plan and (
            not name_matches(plan["rust_digest"], VERSION) or snapshot["source"] != "127.0.0.1"):
        raise Unsafe
    raw = encoded({"account": ACCOUNT, "line": plan["line"], "nonce": NONCE})
    _, line, algorithm, _ = preview.candidate(raw, NONCE)
    if algorithm != b"ssh-ed25519" or snapshot["present"]:
        raise Unsafe
    return action, plan, fault, raw, line


def no_special_attributes(fd):
    if os.listxattr(fd):
        raise Unsafe
    flags = array("l", [0])
    fcntl.ioctl(fd, FS_IOC_GETFLAGS, flags, True)
    if flags[0] & ~STORAGE_FLAGS:
        raise Unsafe


def safe_directory(fd, uid, mode):
    info = os.fstat(fd)
    if (not stat.S_ISDIR(info.st_mode) or info.st_uid != uid or not info.st_nlink
            or info.st_mode & 0o7022 or (mode is not None and stat.S_IMODE(info.st_mode) != mode)):
        raise Unsafe
    no_special_attributes(fd)
    return list(preview.identity(info))


class DirectoryPath:
    def __init__(self, stack, segments):
        parent = None
        self.entries = []
        for name, uid, mode in [("/", 0, None), *segments]:
            fd = preview.opened(stack, name, READ_DIR, parent)
            self.entries.append((parent, name, fd, uid, mode, safe_directory(fd, uid, mode)))
            parent = fd
        self.fd = parent

    def identities(self):
        for parent, name, fd, uid, mode, identity in self.entries:
            named = os.stat(name, dir_fd=parent, follow_symlinks=False)
            if list(preview.identity(named)) != identity or safe_directory(fd, uid, mode) != identity:
                raise Unsafe
        return [entry[-1] for entry in self.entries]


def fixture_account(stack):
    if sys.platform != "linux" or os.getuid() == 0:
        raise Unsafe
    docker = os.stat("/.dockerenv", follow_symlinks=False)
    if not stat.S_ISREG(docker.st_mode) or docker.st_uid != 0 or docker.st_mode & 0o022:
        raise Unsafe
    marker_dir = DirectoryPath(stack, [("fixture-data", 0, None)])
    marker = preview.opened(stack, "stage31b", os.O_RDONLY | OPEN_FILE, marker_dir.fd)
    info = os.fstat(marker)
    if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_gid != 0
            or stat.S_IMODE(info.st_mode) != 0o444 or info.st_nlink != 1
            or os.read(marker, len(MARKER) + 1) != MARKER):
        raise Unsafe
    account = pwd.getpwnam(ACCOUNT)
    if (account.pw_dir != HOME or account.pw_uid != os.getuid()
            or account.pw_gid != os.getgid()):
        raise Unsafe
    _, _, _, _, source, address, port = preview.session(ACCOUNT)
    if source != "127.0.0.1" or address != "127.0.0.1" or port not in (2222, 2223):
        raise Unsafe
    return account


def fixture_state(stack, uid):
    return DirectoryPath(stack, [("var", 0, None), ("lib", 0, None),
                                 ("ssh-access-test", uid, 0o700)])


def target_directory(stack, state, uid):
    target = DirectoryPath(stack, [("home", 0, None), (ACCOUNT, uid, None), (".ssh", uid, 0o700)])
    if os.fstat(target.fd).st_dev != os.fstat(state.fd).st_dev:
        raise Unsafe
    return target


def session_context():
    account, uid, gid, groups, source, address, port = preview.session(ACCOUNT)
    return {
        "account": account.pw_name,
        "source": source,
        "policy_version": preview.digest(
            "observed-ssh-context", account.pw_name, uid, account.pw_dir, source, address, port
        ),
        "authorization_version": preview.digest(
            "session-credentials", account.pw_name, uid, account.pw_gid, account.pw_shell, gid, groups
        ),
    }


def inspect(directory, name, uid, mode=None):
    """Read an fd-pinned regular inode and then verify the name still refers to it."""
    with ExitStack() as stack:
        try:
            path_fd = preview.opened(stack, name, os.O_PATH | os.O_NOFOLLOW, directory)
        except FileNotFoundError:
            return None, None
        info = os.fstat(path_fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != uid or info.st_nlink != 1
                or info.st_mode & 0o7022 or (mode is not None and stat.S_IMODE(info.st_mode) != mode)
                or not 0 <= info.st_size <= preview.FILE_LIMIT):
            raise Unsafe
        fd = preview.opened(stack, f"/proc/self/fd/{path_fd}", os.O_RDONLY | os.O_NOATIME | os.O_NONBLOCK)
        initial = preview.observed(info)
        no_special_attributes(fd)
        with open(fd, "rb", closefd=False) as stream:
            data = stream.read(preview.FILE_LIMIT + 1)
        no_special_attributes(fd)
        named = os.stat(name, dir_fd=directory, follow_symlinks=False)
        if (preview.observed(named) != initial or preview.observed(os.fstat(fd)) != initial
                or len(data) != info.st_size):
            raise Unsafe
    return {"stat": list(initial), "hash": preview.sha(data)}, data


def write_new(directory, name, data, mode=0o600, gid=None):
    fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | OPEN_FILE, mode, dir_fd=directory)
    with os.fdopen(fd, "wb") as stream:
        if gid is not None and os.fstat(fd).st_gid != gid:
            os.fchown(fd, -1, gid)
        os.fchmod(fd, mode)
        stream.write(data)
        stream.flush()
        no_special_attributes(fd)
        os.fsync(fd)


def atomic_rename(old_dir, old_name, new_dir, new_name, flags):
    libc = ctypes.CDLL(None, use_errno=True)
    rename = libc.renameat2
    rename.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint]
    rename.restype = ctypes.c_int
    if rename(old_dir, old_name.encode("ascii"), new_dir, new_name.encode("ascii"), flags):
        error = ctypes.get_errno()
        raise OSError(error, os.strerror(error))


def changed_name(actual, prior):
    # renameat2 changes ctime. Verify all other observed metadata and the
    # bytes against the inode that was staged, and capture the new ctime.
    if actual is None or prior is None:
        return actual is prior
    return actual["hash"] == prior["hash"] and actual["stat"][:-1] == prior["stat"][:-1]


def integer_list(value, length):
    return isinstance(value, list) and len(value) == length and all(type(n) is int for n in value)


def valid_revision(value):
    return value is None or (
        isinstance(value, dict) and set(value) == {"hash", "stat"}
        and name_matches(value["hash"], VERSION) and integer_list(value["stat"], 9)
    )


def checked_journal(data):
    records = json.loads(data, object_pairs_hook=preview.unique_fields)
    if not isinstance(records, dict):
        raise Unsafe
    active = 0
    rust_digests = set()
    for key, record in records.items():
        if not name_matches(key, preview.NONCE) or not isinstance(record, dict):
            raise Unsafe
        phase = record.get("phase")
        binding = {"rust_digest", "context"} if "rust_digest" in record else set()
        known_fields = {"digest", "phase", "path", "original", "staged", "archive", "installed", "displaced"}
        if (phase not in ACTIVE | TERMINAL or not name_matches(record.get("digest"), VERSION)
                or not record.keys() <= known_fields | binding):
            raise Unsafe
        if binding:
            digest = record["rust_digest"]
            context = record.get("context")
            if (not name_matches(digest, VERSION) or digest in rust_digests
                    or not isinstance(context, dict) or set(context) != CONTEXT
                    or context["account"] != ACCOUNT or context["source"] != "127.0.0.1"
                    or not name_matches(context["policy_version"], VERSION)
                    or not name_matches(context["authorization_version"], VERSION)):
                raise Unsafe
            rust_digests.add(digest)
        if phase in ACTIVE:
            active += 1
        if phase == "staging" and set(record) != {"digest", "phase", "path", "original"} | binding:
            raise Unsafe
        if phase in {"staging", "prepared", "pending", "rolling_back", "committed"}:
            parents = record.get("path")
            if (not isinstance(parents, list) or len(parents) != 4
                    or not all(integer_list(entry, 5) for entry in parents) or "original" not in record):
                raise Unsafe
        if phase in {"prepared", "pending", "rolling_back", "committed"} and (
                record.get("staged") is None or "archive" not in record):
            raise Unsafe
        if phase in {"pending", "rolling_back", "committed"} and (
                record.get("installed") is None or "displaced" not in record):
            raise Unsafe
        if not all(valid_revision(record[key]) for key in
                   {"original", "staged", "archive", "installed", "displaced"} & record.keys()):
            raise Unsafe
    if active > 1:
        raise Unsafe
    return records


def reservation(plan_id, record):
    if "rust_digest" not in record:
        return record["digest"].encode("ascii")
    return encoded({
        "id": plan_id,
        "digest": record["digest"],
        "rust_digest": record["rust_digest"],
        "context": record["context"],
    })


def load_records(state, uid):
    state.identities()
    _, data = inspect(state.fd, "journal.json", uid, 0o600)
    records = {} if data is None else checked_journal(data)
    reservations = set()
    with ExitStack() as stack:
        directory = preview.opened(stack, ".", READ_DIR | os.O_NOATIME, state.fd)
        names = os.listdir(directory)
    for name in names:
        artifact = ARTIFACT.fullmatch(name)
        if artifact is None:
            continue
        plan_id, kind = artifact.groups()
        if plan_id not in records:
            raise Unsafe
        if kind == "reserved":
            _, marker = inspect(state.fd, name, uid, 0o600)
            if marker != reservation(plan_id, records[plan_id]):
                raise Unsafe
            reservations.add(plan_id)
    if any("staged" in record and plan_id not in reservations
           for plan_id, record in records.items()):
        raise Unsafe
    return records


@contextmanager
def locked(directory, uid, *, read_only=False):
    access = os.O_RDONLY | os.O_NOATIME if read_only else os.O_RDWR | os.O_CREAT
    fd = os.open("lock", access | OPEN_FILE, 0o600, dir_fd=directory)
    try:
        try:
            operation = fcntl.LOCK_SH if read_only else fcntl.LOCK_EX
            fcntl.flock(fd, operation | fcntl.LOCK_NB)
        except BlockingIOError as error:
            raise Busy from error
        version, data = inspect(directory, "lock", uid, 0o600)
        if data != b"" or version["stat"] != list(preview.observed(os.fstat(fd))):
            raise Unsafe
        yield
    finally:
        os.close(fd)


def saved_revision(state, uid, plan_id, record):
    state.identities()
    candidate, _ = inspect(state.fd, plan_id + ".candidate", uid)
    archive, _ = inspect(state.fd, plan_id + ".backup", uid, 0o600)
    if archive != record["archive"]:
        raise Unsafe
    return candidate


def revision_status(record, target, saved):
    phase = record["phase"]
    original, staged = record["original"], record["staged"]
    if phase == "prepared":
        if target == original and saved == staged:
            return "prepared"
        if changed_name(target, staged) and changed_name(saved, original):
            return "pending"
    elif phase == "pending":
        if target == record["installed"] and saved == record["displaced"]:
            return "pending"
    elif phase == "rolling_back":
        installed, displaced = record["installed"], record["displaced"]
        if target == installed and saved == displaced:
            return "rolling_back"
        if changed_name(target, displaced) and changed_name(saved, installed):
            return "restored"
    return "unknown"


def receipt_observation(stack, state, uid, plan_id, record):
    phase = record["phase"]
    if phase == "committed":
        status = "committed_changed"
    else:
        status = phase if phase in TERMINAL else "unknown"
    try:
        target = target_directory(stack, state, uid)
        directory = preview.observed(os.fstat(target.fd))
        current, _ = inspect(target.fd, TARGET, uid)
        path = target.identities()
        if preview.observed(os.fstat(target.fd)) != directory:
            raise Unsafe
    except (OSError, ValueError):
        return status, "unavailable"
    content = (current or {}).get("hash")
    if phase in {"conflict", "rejected", "rolled_back", "unknown"}:
        return status, content

    try:
        if path != record["path"] or session_context() != record["context"]:
            return status, content
        if phase == "staging":
            return ("staging" if current == record["original"] else status), content
        saved = saved_revision(state, uid, plan_id, record)
    except (OSError, ValueError):
        return status, content

    if phase == "committed":
        if current == record["installed"] and saved == record["displaced"]:
            status = "committed"
    else:
        classified = revision_status(record, current, saved)
        status = "rolling_back" if classified == "restored" else classified
    return status, content


def receipt_status(request):
    """Look up durable Rust plan identity without resubmitting its public key."""
    unknown = {"status": "unknown"}
    if set(request) != {"action", "id", "digest"}:
        return unknown
    plan_id, digest = request["id"], request["digest"]
    if not name_matches(plan_id, preview.NONCE) or not name_matches(digest, VERSION):
        return unknown
    try:
        with ExitStack() as stack:
            account = fixture_account(stack)
            uid = account.pw_uid
            state = fixture_state(stack, uid)
            with locked(state.fd, uid, read_only=True):
                record = load_records(state, uid).get(plan_id)
                if record is None or record.get("rust_digest") != digest:
                    return unknown
                status, content = receipt_observation(stack, state, uid, plan_id, record)
                return {"id": plan_id, "digest": record["rust_digest"], "status": status, "content": content}
    except (AttributeError, Busy, KeyError, OSError, TypeError, ValueError):
        return unknown


class Transaction:
    def __init__(self, stack, account, state, plan, raw, line):
        self.stack = stack
        self.uid, self.gid = account.pw_uid, account.pw_gid
        self.state = state
        self.plan, self.raw, self.line = plan, raw, line
        self.id = plan["id"]
        self.digest = preview.sha(encoded(plan))
        self.name = self.id + ".candidate"
        self.backup = self.id + ".backup"
        self.target = None
        self.records = {}
        self.record = None
        self.loaded = False

    def load(self):
        self.records = load_records(self.state, self.uid)
        self.record = self.records.get(self.id)
        self.loaded = True

    def store(self, phase, **fields):
        self.state.identities()
        record = dict(self.record or {"digest": self.digest})
        if self.record is None and "rust_digest" in self.plan:
            record["rust_digest"] = self.plan["rust_digest"]
            record["context"] = {field: self.plan["snapshot"][field] for field in CONTEXT}
        record.update(fields, phase=phase)
        data = encoded({**self.records, self.id: record})
        if len(data) > preview.FILE_LIMIT:
            raise Unsafe
        temporary = ".journal-" + secrets.token_hex(16)
        write_new(self.state.fd, temporary, data)
        temporary_snapshot, _ = inspect(self.state.fd, temporary, self.uid, 0o600)
        if temporary_snapshot["hash"] != preview.sha(data):
            raise Unsafe
        os.replace(temporary, "journal.json", src_dir_fd=self.state.fd, dst_dir_fd=self.state.fd)
        os.fsync(self.state.fd)
        self.records[self.id] = self.record = record

    def open_target(self):
        self.target = target_directory(self.stack, self.state, self.uid)

    def versions(self):
        if self.target.identities() != self.record["path"]:
            raise Unsafe
        target, _ = inspect(self.target.fd, TARGET, self.uid)
        candidate = saved_revision(self.state, self.uid, self.id, self.record)
        return target, candidate

    def current_preview(self):
        fresh = preview.run(self.raw, NONCE)
        del fresh["request_hash"]
        return fresh

    def review(self):
        self.target.identities()
        before = os.fstat(self.target.fd)
        version, data = inspect(self.target.fd, TARGET, self.uid)
        fresh = self.current_preview()
        self.target.identities()
        if (fresh["directory_metadata"] != preview.digest("directory", preview.observed(before), [])
                or preview.observed(os.fstat(self.target.fd)) != preview.observed(before)):
            raise Unsafe
        expected = None if version is None else preview.digest("file", version["stat"], [])
        if (fresh["metadata"] != expected or fresh["content"] != (version or {}).get("hash")
                or inspect(self.target.fd, TARGET, self.uid)[0] != version):
            raise Unsafe
        return fresh, version, data

    def verify_context(self):
        fresh = self.current_preview()
        if any(fresh[field] != self.plan["snapshot"][field] for field in CONTEXT):
            raise Unsafe

    def pause(self):
        ready, resume = self.id + ".ready", self.id + ".resume"
        write_new(self.state.fd, ready, b"")
        try:
            deadline = time.monotonic() + 15
            while time.monotonic() < deadline:
                try:
                    os.stat(resume, dir_fd=self.state.fd, follow_symlinks=False)
                except FileNotFoundError:
                    time.sleep(0.02)
                else:
                    os.unlink(resume, dir_fd=self.state.fd)
                    return
            raise Unsafe
        finally:
            os.unlink(ready, dir_fd=self.state.fd)

    def apply(self, fault):
        if any(record["phase"] in ACTIVE for record in self.records.values()):
            return "busy"
        self.open_target()
        try:
            fresh, original, old = self.review()
        except (OSError, ValueError):
            self.store("rejected")
            return "rejected"
        if fresh != self.plan["snapshot"]:
            self.store("conflict")
            return "conflict"
        proposed = (old or b"") + (b"\n" if fresh["separator"] else b"") + self.line + b"\n"
        if preview.sha(proposed) != fresh["proposed_content"]:
            raise Unsafe

        self.store("staging", path=self.target.identities(), original=original)
        # A separate durable reservation detects a lost journal even when
        # applying to a previously absent target leaves no displaced inode.
        write_new(self.state.fd, self.id + ".reserved", reservation(self.id, self.record))
        os.fsync(self.state.fd)
        if original is not None:
            write_new(self.state.fd, self.backup, old)
        archive, _ = inspect(self.state.fd, self.backup, self.uid, 0o600)
        if (archive is None) != (original is None) or (
                archive is not None and archive["hash"] != original["hash"]):
            raise Unsafe
        if fault == "during_staging":
            os.fsync(self.state.fd)
            os._exit(77)
        mode, gid = (0o600, self.gid) if original is None else (
            stat.S_IMODE(original["stat"][4]), original["stat"][3],
        )
        write_new(self.state.fd, self.name, proposed, mode, gid)
        staged, _ = inspect(self.state.fd, self.name, self.uid, mode)
        if (staged is None or staged["hash"] != fresh["proposed_content"]
                or staged["stat"][3] != gid):
            raise Unsafe
        self.store("prepared", staged=staged, archive=archive)
        if fault == "pause_before_replace":
            self.pause()

        try:
            final_preview, final_original, _ = self.review()
        except (OSError, ValueError):
            self.store("conflict")
            return "conflict"
        if final_preview != self.plan["snapshot"] or final_original != original:
            self.store("conflict")
            return "conflict"
        if self.versions() != (original, staged):
            raise Unsafe
        if fault == "pause_at_exchange":
            self.pause()
        if fault == "before_replace":
            os._exit(77)
        # Keep the displaced inode. A writer that ignores the fixture lock
        # can still race the rename, but its file survives and is checked.
        flags = RENAME_NOREPLACE if original is None else RENAME_EXCHANGE
        atomic_rename(self.state.fd, self.name, self.target.fd, TARGET, flags)
        if fault == "after_replace":
            os._exit(77)
        self.sync_paths()
        classification, installed, displaced = self.classify()
        if classification != "pending":
            return self.blocked()
        self.store("pending", installed=installed, displaced=displaced)
        return "pending"

    def sync_paths(self):
        self.target.identities()
        self.state.identities()
        os.fsync(self.target.fd)
        os.fsync(self.state.fd)

    def classify(self):
        try:
            self.verify_context()
            target, saved = self.versions()
        except (OSError, ValueError):
            return "unknown", None, None
        return revision_status(self.record, target, saved), target, saved

    def blocked(self):
        self.store("unknown")
        return "unknown"

    def still_matches(self, installed, displaced):
        try:
            self.verify_context()
            return self.versions() == (installed, displaced)
        except (OSError, ValueError):
            return False

    def rollback_pending(self, installed, displaced, fault):
        if self.record["phase"] != "rolling_back":
            self.store("rolling_back", installed=installed, displaced=displaced)
        if not self.still_matches(installed, displaced):
            return self.blocked()
        if fault == "before_rollback":
            os._exit(77)
        if displaced is None:
            atomic_rename(self.target.fd, TARGET, self.state.fd, self.name, RENAME_NOREPLACE)
        else:
            atomic_rename(self.state.fd, self.name, self.target.fd, TARGET, RENAME_EXCHANGE)
        if fault == "after_rollback":
            os._exit(77)
        return self.finish_rollback()

    def finish_rollback(self):
        self.sync_paths()
        if self.classify()[0] != "restored":
            return self.blocked()
        self.store("rolled_back")
        return "rolled_back"

    def interrupted_staging(self, action):
        try:
            self.open_target()
            fresh, original, _ = self.review()
            matches = (self.target.identities() == self.record["path"]
                       and fresh == self.plan["snapshot"] and original == self.record["original"])
        except (OSError, ValueError):
            matches = False
        if not matches:
            return self.blocked()
        if action == "rollback":
            self.store("rolled_back")
            return "rolled_back"
        return "rejected" if action == "commit" else "staging"

    def committed_status(self):
        try:
            self.open_target()
            if self.still_matches(self.record["installed"], self.record["displaced"]):
                return "committed"
        except (OSError, ValueError):
            pass
        return "committed_changed"

    def existing(self, action, fault):
        if self.record["digest"] != self.digest:
            return "rejected"
        phase = self.record["phase"]
        if phase == "committed":
            return self.committed_status()
        if phase in TERMINAL:
            return phase
        if phase == "staging":
            return self.interrupted_staging(action)
        if phase == "unknown":
            return "unknown"

        try:
            self.open_target()
            status, installed, displaced = self.classify()
        except (OSError, ValueError):
            status, installed, displaced = "unknown", None, None
        if status == "unknown":
            return self.blocked()
        if action in {"apply", "status"}:
            return "rolling_back" if status == "restored" else status
        if action == "commit" and status == "pending":
            self.sync_paths()
            if not self.still_matches(installed, displaced):
                return self.blocked()
            self.store("committed", installed=installed, displaced=displaced)
            if fault == "after_commit":
                os._exit(77)
            return "committed"
        if action == "rollback":
            if status == "prepared":
                if not self.still_matches(installed, displaced):
                    return self.blocked()
                self.store("rolled_back")
                return "rolled_back"
            if status in {"pending", "rolling_back"}:
                return self.rollback_pending(installed, displaced, fault)
            if status == "restored":
                return self.finish_rollback()
        return "rejected"


def execute(request):
    """Execute one validated request. The caller supplies the test SSH protocol."""
    transaction = None
    try:
        action, plan, fault, raw, line = request_parts(request)
        with ExitStack() as stack:
            account = fixture_account(stack)
            state = fixture_state(stack, account.pw_uid)
            with locked(state.fd, account.pw_uid):
                transaction = Transaction(stack, account, state, plan, raw, line)
                transaction.load()
                if transaction.record is not None:
                    return transaction.existing(action, fault)
                if action != "apply":
                    return "unknown" if action == "status" else "rejected"
                if "rust_digest" in plan and any(
                        record.get("rust_digest") == plan["rust_digest"]
                        for record in transaction.records.values()):
                    return "rejected"
                return transaction.apply(fault)
    except Busy:
        return "busy"
    except (AttributeError, KeyError, OSError, TypeError, ValueError):
        # If the journal could not be read, use the same fail-closed outcome
        # as an interruption after a plan was durably reserved.
        if transaction is not None and (transaction.record is not None or not transaction.loaded):
            return "unknown"
        return "rejected"
