"""Independent registrar for the disposable Docker and power-loss fixtures."""

from contextlib import ExitStack, contextmanager
import fcntl
import hashlib
import json
import os
from pathlib import Path
import pwd
import re
import stat
import sys


LAB = Path("/opt/access-lab")
MARKER = b"ST-3.1b\n"
JOURNAL = "journal.json"
DRAFT = "journal.next"
GENESIS = {"seq": 0, "head": "0" * 64}
MAX_EVENTS = 4096
MAX_BYTES = 1024 * 1024
HEX_ID = re.compile(r"[0-9a-f]{32}")
HEX_DIGEST = re.compile(r"[0-9a-f]{64}")
FILE_FLAGS = os.O_NOFOLLOW | os.O_NONBLOCK
DIR_FLAGS = os.O_RDONLY | os.O_NOFOLLOW | os.O_DIRECTORY


def _encoded(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")


def _hex(value, pattern):
    return isinstance(value, str) and pattern.fullmatch(value) is not None


def _check_anchor(anchor):
    if (not isinstance(anchor, dict) or set(anchor) != {"seq", "head"}
            or type(anchor["seq"]) is not int or not 0 <= anchor["seq"] <= MAX_EVENTS
            or not _hex(anchor["head"], HEX_DIGEST)
            or (anchor["seq"] == 0 and anchor != GENESIS)):
        raise ValueError("Invalid ledger anchor")


def _check_event(event):
    if (not isinstance(event, dict) or set(event) != {"id", "plan", "binding", "phase"}
            or not _hex(event["id"], HEX_ID) or not _hex(event["plan"], HEX_DIGEST)
            or not _hex(event["binding"], HEX_DIGEST)
            or event["phase"] not in ("reserved", "committed", "rolled_back")):
        raise ValueError("Invalid ledger event")


def _transition(event, active, finished):
    _check_event(event)
    if event["phase"] == "reserved":
        if active is not None or event["id"] in finished:
            raise ValueError("Unavailable reservation")
        return event
    if active is None or any(event[key] != active[key] for key in ("id", "plan", "binding")):
        raise ValueError("Terminal event does not match the reservation")
    finished.add(event["id"])
    return None


def _advance(anchor, event):
    body = _encoded({"previous": anchor, "event": event})
    return {"seq": anchor["seq"] + 1, "head": hashlib.sha256(body).hexdigest()}


def _opened(stack, name, flags, directory=None, mode=0o600):
    fd = os.open(name, flags, mode, dir_fd=directory)
    stack.callback(os.close, fd)
    return fd


def _file_info(fd, owner, mode):
    info = os.fstat(fd)
    if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1
            or (info.st_uid, info.st_gid) != owner or stat.S_IMODE(info.st_mode) != mode
            or os.listxattr(fd)):
        raise ValueError("Unsafe ledger file")
    return info


def _directory_info(fd, owner, mode=None):
    info = os.fstat(fd)
    perms = stat.S_IMODE(info.st_mode)
    if ((info.st_uid, info.st_gid) != owner or info.st_nlink == 0 or perms & 0o7022
            or (mode is not None and perms != mode) or os.listxattr(fd)):
        raise ValueError("Unsafe ledger directory")


def _registrar():
    if sys.platform != "linux" or Path(__file__).parent != LAB:
        raise ValueError("Requires the isolated test container")
    try:
        account = pwd.getpwnam("registrar")
    except KeyError as error:
        raise ValueError("Missing ledger registrar") from error
    if (account.pw_uid == 0 or account.pw_gid == 0
            or os.getresuid() != (account.pw_uid,) * 3 or os.getresgid() != (account.pw_gid,) * 3
            or set(os.getgroups()) - {account.pw_gid}):
        raise ValueError("Requires the independent ledger registrar")
    if "access_lab=stage31e" in Path("/proc/cmdline").read_text().split():
        marker = ("stage31e", b"ST-3.1e\n")
    else:
        docker = os.stat("/.dockerenv", follow_symlinks=False)
        if (not stat.S_ISREG(docker.st_mode) or docker.st_uid != 0
                or docker.st_gid != 0 or docker.st_mode & 0o022):
            raise ValueError("Requires the isolated test container")
        marker = ("stage31b", MARKER)
    interfaces = Path("/sys/class/net").glob("*/flags")
    if {path.parent.name for path in interfaces if int(path.read_text(), 16) & 1} != {"lo"}:
        raise ValueError("Requires the offline test network")
    return (account.pw_uid, account.pw_gid), marker


@contextmanager
def _locked(*, read_only=False):
    owner, (name, expected) = _registrar()
    with ExitStack() as stack:
        root = _opened(stack, "/", DIR_FLAGS)
        _directory_info(root, (0, 0))
        marker_dir = _opened(stack, "fixture-data", DIR_FLAGS, root)
        _directory_info(marker_dir, (0, 0))
        marker = _opened(stack, name, os.O_RDONLY | FILE_FLAGS, marker_dir)
        if (_file_info(marker, (0, 0), 0o444).st_size != len(expected)
                or os.read(marker, len(expected) + 1) != expected):
            raise ValueError("Missing lab marker")

        parent = root
        for component in ("var", "lib"):
            parent = _opened(stack, component, DIR_FLAGS, parent)
            _directory_info(parent, (0, 0))
        directory = _opened(stack, "access-ledger", DIR_FLAGS, parent)
        _directory_info(directory, owner, 0o700)
        lock_flags = os.O_RDONLY if read_only else os.O_RDWR | os.O_CREAT
        lock = _opened(stack, "lock", lock_flags | FILE_FLAGS, directory)
        _file_info(lock, owner, 0o600)
        fcntl.flock(lock, fcntl.LOCK_SH if read_only else fcntl.LOCK_EX)
        if (_file_info(lock, owner, 0o600).st_size != 0
                or not os.path.samestat(os.fstat(lock), os.stat("lock", dir_fd=directory, follow_symlinks=False))
                or not os.path.samestat(os.fstat(directory),
                                        os.stat("access-ledger", dir_fd=parent, follow_symlinks=False))):
            raise ValueError("Ledger directory or lock changed")
        yield stack, directory, owner


def _load(stack, directory, owner, expected):
    try:
        fd = _opened(stack, JOURNAL, os.O_RDONLY | os.O_NOATIME | FILE_FLAGS, directory)
    except FileNotFoundError:
        fd, events = None, []
    else:
        info = _file_info(fd, owner, 0o600)
        if not 0 < info.st_size <= MAX_BYTES:
            raise ValueError("Invalid ledger file size")
        with os.fdopen(fd, "rb", closefd=False) as journal:
            raw = journal.read(MAX_BYTES + 1)
        if (len(raw) != info.st_size or os.fstat(fd).st_ctime_ns != info.st_ctime_ns
                or not os.path.samestat(info, os.stat(JOURNAL, dir_fd=directory, follow_symlinks=False))):
            raise ValueError("Ledger file changed during read")
        try:
            events = json.loads(raw.decode("ascii"))
        except RecursionError as error:
            raise ValueError("Invalid ledger encoding") from error
        if not isinstance(events, list) or not 0 < len(events) <= MAX_EVENTS:
            raise ValueError("Invalid ledger encoding")

    anchor, active, finished = GENESIS.copy(), None, set()
    for event in events:
        active = _transition(event, active, finished)
        anchor = _advance(anchor, event)
    if fd is not None and _encoded(events) + b"\n" != raw:
        raise ValueError("Invalid ledger encoding")
    if anchor != expected:
        raise ValueError("Ledger does not match the independent anchor")
    return fd, events, active, finished


def _sync(directory, journal):
    if journal is not None:
        os.fsync(journal)
    os.fsync(directory)


def read(anchor):
    """Validate all evidence against an anchor supplied by the offline runner."""
    _check_anchor(anchor)
    with _locked() as (stack, directory, owner):
        journal, _, _, _ = _load(stack, directory, owner, anchor)
        # A matching image may contain a rename interrupted before its fsync.
        _sync(directory, journal)
        return anchor.copy()


def require_reservation(anchor, event):
    """Verify the exact active reservation before touching the managed path."""
    _check_anchor(anchor)
    _check_event(event)
    with _locked() as (stack, directory, owner):
        journal, _, active, _ = _load(stack, directory, owner, anchor)
        if active != event:
            raise ValueError("Missing or different reservation")
        _sync(directory, journal)


def require_rollback(anchor, base, event, terminal, *, read_only=False):
    """Match the exact historical pair against the current idle lab ledger."""
    for version in (anchor, base, terminal):
        _check_anchor(version)
    _check_event(event)
    with _locked(read_only=read_only) as (stack, directory, owner):
        journal, events, active, _ = _load(stack, directory, owner, anchor)
        index = base["seq"]
        rolled_back = dict(event, phase="rolled_back")
        if (active is not None or event["phase"] != "reserved"
                or events[index:index + 2] != [event, rolled_back]):
            raise ValueError("Missing completed rollback or ledger busy")
        prefix = GENESIS
        for previous in events[:index]:
            prefix = _advance(prefix, previous)
        if prefix != base or _advance(_advance(base, event), rolled_back) != terminal:
            raise ValueError("Changed rollback version")
        if not read_only:
            _sync(directory, journal)


def _publish(stack, directory, owner, events, fault):
    try:
        old_draft = _opened(stack, DRAFT, os.O_RDONLY | FILE_FLAGS, directory)
    except FileNotFoundError:
        pass
    else:
        _file_info(old_draft, owner, 0o600)
        os.unlink(DRAFT, dir_fd=directory)
    draft = _opened(stack, DRAFT, os.O_WRONLY | os.O_CREAT | os.O_EXCL | FILE_FLAGS, directory)
    _file_info(draft, owner, 0o600)
    with os.fdopen(draft, "wb", closefd=False) as stream:
        stream.write(_encoded(events) + b"\n")
    os.fsync(draft)
    if fault == "before_publish":
        os._exit(77)
    os.replace(DRAFT, JOURNAL, src_dir_fd=directory, dst_dir_fd=directory)
    if fault == "after_publish":
        os._exit(77)
    os.fsync(directory)


def append(anchor, event, fault=""):
    """Publish a validated event once while holding the registrar's lock."""
    _check_anchor(anchor)
    _check_event(event)
    if fault not in ("", "before_publish", "after_publish"):
        raise ValueError("Invalid ledger fault")
    with _locked() as (stack, directory, owner):
        journal, events, active, finished = _load(stack, directory, owner, anchor)
        if events and events[-1] == event:
            _sync(directory, journal)
            return anchor.copy()
        if len(events) >= MAX_EVENTS:
            raise ValueError("Ledger is full")
        _transition(event, active, finished)
        _publish(stack, directory, owner, [*events, event], fault)
        return _advance(anchor, event)
