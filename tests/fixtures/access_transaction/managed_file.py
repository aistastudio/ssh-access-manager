"""Root-owned authorized keys transaction for the disposable ST-3.1e lab."""

import base64
import binascii
from contextlib import ExitStack, contextmanager
import hashlib
import os
from pathlib import Path
import re
import secrets
import stat
import sys


LAB = Path("/opt/access-lab")
MARKER = b"ST-3.1e\n"
TARGET = "tester"
TARGET_MODE = 0o644
BACKUP_MODE = 0o600
FILE_LIMIT = 4096
ID = re.compile(r"[0-9a-f]{32}")
DIGEST = re.compile(r"[0-9a-f]{64}")
KEY_PREFIX = b"\0\0\0\x0bssh-ed25519\0\0\0\x20"
DIR_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
REVISION_FIELDS = ("device", "inode", "mode", "uid", "gid", "links", "size", "mtime_ns", "ctime_ns")


class ManagedFileError(ValueError):
    pass


def version(data: bytes) -> str:
    """Hash the exact bytes with the fixed target owner and mode."""
    return hashlib.sha256(b"root:root:0644\n" + data).hexdigest()


def _hex(value, pattern):
    return isinstance(value, str) and pattern.fullmatch(value) is not None


def _reservation(event, *versions):
    if (not isinstance(event, dict) or set(event) != {"id", "plan", "binding", "phase"}
            or event["phase"] != "reserved" or not _hex(event["id"], ID)
            or any(not _hex(value, DIGEST) for value in (event["plan"], event["binding"], *versions))):
        raise ManagedFileError("Invalid managed file reservation")
    return event["id"]


def _key_line(line):
    if not isinstance(line, str) or not re.fullmatch(r"ssh-ed25519 [A-Za-z0-9+/]{68}", line):
        raise ManagedFileError("Expected a plain synthetic Ed25519 key")
    encoded = line.split(" ", 1)[1]
    try:
        blob = base64.b64decode(encoded, validate=True)
    except binascii.Error as error:
        raise ManagedFileError("Invalid synthetic Ed25519 key") from error
    if not blob.startswith(KEY_PREFIX) or len(blob) != len(KEY_PREFIX) + 32:
        raise ManagedFileError("Invalid synthetic Ed25519 key")
    return line.encode("ascii") + b"\n"


def _proposed(original, candidate):
    try:
        original_line = original.decode("ascii").removesuffix("\n")
    except UnicodeDecodeError as error:
        raise ManagedFileError("Invalid original synthetic key") from error
    if original != _key_line(original_line):
        raise ManagedFileError("Expected exactly one original key with a newline")
    additional = _key_line(candidate)
    if additional == original:
        raise ManagedFileError("The candidate already exists")
    return original + additional


def _opened(stack, name, flags, parent=None):
    fd = os.open(name, flags, dir_fd=parent)
    stack.callback(os.close, fd)
    return fd


def _owner(info):
    return info.st_uid, info.st_gid


def _directory_info(fd, mode):
    info = os.fstat(fd)
    perms = stat.S_IMODE(info.st_mode)
    if (not stat.S_ISDIR(info.st_mode) or _owner(info) != (0, 0) or not info.st_nlink
            or perms & 0o7022 or (mode is not None and perms != mode) or os.listxattr(fd)):
        raise ManagedFileError("Unsafe managed file directory")
    return info


class _Directories:
    def __init__(self, stack):
        self.stack = stack
        self.entries = []

    def open(self, name, parent=None, mode=None):
        fd = _opened(self.stack, name, DIR_FLAGS, parent)
        _directory_info(fd, mode)
        self.entries.append((name, parent, fd, mode))
        return fd

    def verify(self):
        for name, parent, fd, mode in self.entries:
            info = _directory_info(fd, mode)
            named = os.stat(name, dir_fd=parent, follow_symlinks=False)
            if not os.path.samestat(info, named):
                raise ManagedFileError("Managed file directory moved")


def _file_info(info, mode):
    if (not stat.S_ISREG(info.st_mode) or _owner(info) != (0, 0) or info.st_nlink != 1
            or stat.S_IMODE(info.st_mode) != mode or not 0 <= info.st_size <= FILE_LIMIT):
        raise ManagedFileError("Unsafe managed file")


def _revision(info):
    return (info.st_dev, info.st_ino, info.st_mode, info.st_uid, info.st_gid,
            info.st_nlink, info.st_size, info.st_mtime_ns, info.st_ctime_ns)


@contextmanager
def _file_revision(directory, name, mode):
    with ExitStack() as stack:
        try:
            path = _opened(stack, name, os.O_PATH | os.O_NOFOLLOW, directory)
        except FileNotFoundError:
            yield None
            return
        info = os.fstat(path)
        _file_info(info, mode)
        fd = _opened(stack, f"/proc/self/fd/{path}", os.O_RDONLY | os.O_NOATIME | os.O_NONBLOCK)
        with os.fdopen(fd, "rb", closefd=False) as stream:
            data = stream.read(FILE_LIMIT + 1)
        observed = _revision(info)
        if (len(data) != info.st_size or os.listxattr(fd)
                or _revision(os.fstat(fd)) != observed
                or _revision(os.stat(name, dir_fd=directory, follow_symlinks=False)) != observed):
            raise ManagedFileError("Managed file changed during inspection")
        yield data, observed


def _read(directory, name, mode):
    with _file_revision(directory, name, mode) as result:
        return None if result is None else result[0]


def _docker(root):
    try:
        marker = os.stat(".dockerenv", dir_fd=root, follow_symlinks=False)
    except FileNotFoundError:
        return False
    return (stat.S_ISREG(marker.st_mode) and _owner(marker) == (0, 0)
            and marker.st_nlink == 1 and not marker.st_mode & 0o7022)


@contextmanager
def _lab_files(*, container_only=False):
    if (sys.platform != "linux" or Path(__file__).parent != LAB
            or os.getresuid() != (0, 0, 0) or os.getresgid() != (0, 0, 0)):
        raise ManagedFileError("Requires the root lab process")
    # Docker Desktop may expose inactive tunnel interfaces even with --network none.
    if {p.parent.name for p in Path("/sys/class/net").glob("*/flags")
            if int(p.read_text(), 16) & 1} != {"lo"}:
        raise ManagedFileError("Requires the isolated lab network")
    with ExitStack() as stack:
        directories = _Directories(stack)
        root = directories.open("/")
        if not _docker(root):
            if container_only:
                raise ManagedFileError("Requires the disposable lab container")
            if b"access_lab=stage31e" not in Path("/proc/cmdline").read_bytes().split():
                raise ManagedFileError("Requires the disposable lab container or VM")
        opt = directories.open("opt", root)
        directories.open("access-lab", opt)
        fixture = directories.open("fixture-data", root)
        if _read(fixture, "stage31e", 0o444) != MARKER:
            raise ManagedFileError("Missing ST-3.1e marker")
        var = directories.open("var", root)
        lib = directories.open("lib", var)
        target = directories.open("access-managed", lib, 0o755)
        backups = directories.open("access-backups", lib, 0o700)
        directories.verify()
        yield target, backups, directories.verify


def _original(target, before):
    original = _read(target, TARGET, TARGET_MODE)
    if original is None or version(original) != before:
        raise ManagedFileError("Managed file no longer matches the original version")
    return original


def snapshot() -> str:
    with _lab_files() as (target, _, verify):
        data = _read(target, TARGET, TARGET_MODE)
        verify()
        if data is None:
            raise ManagedFileError("Missing managed file")
        return version(data)


def desired(before: str, candidate_line: str) -> str:
    with _lab_files() as (target, _, verify):
        original = _original(target, before)
        verify()
        return version(_proposed(original, candidate_line))


@contextmanager
def _staged(directory, data, mode):
    name = ".stage31e-" + secrets.token_hex(16)
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
    fd = os.open(name, flags, mode, dir_fd=directory)
    try:
        with os.fdopen(fd, "wb") as stream:
            os.fchmod(fd, mode)
            _file_info(os.fstat(fd), mode)
            if os.listxattr(fd):
                raise ManagedFileError("Unsafe staging file")
            stream.write(data)
            stream.flush()
            os.fsync(fd)
        yield name
    finally:
        try:
            os.unlink(name, dir_fd=directory)
        except FileNotFoundError:
            pass


def _publish(directory, staged, name):
    os.replace(staged, name, src_dir_fd=directory, dst_dir_fd=directory)


def apply(event, before: str, candidate_line: str, *, after_rename=None) -> str:
    """Apply a trusted reservation while the caller holds the global lab lock."""
    name = _reservation(event, before)
    with _lab_files() as (target, backups, verify):
        original = _original(target, before)
        proposed = _proposed(original, candidate_line)
        backup = _read(backups, name, BACKUP_MODE)
        if backup is None:
            verify()
            with _staged(backups, original, BACKUP_MODE) as draft:
                verify()
                if (_read(backups, name, BACKUP_MODE) is not None
                        or _read(target, TARGET, TARGET_MODE) != original):
                    raise ManagedFileError("Managed data changed before the backup")
                _publish(backups, draft, name)
        elif backup != original:
            raise ManagedFileError("Backup conflicts with the original version")
        os.fsync(backups)

        with _staged(target, proposed, TARGET_MODE) as draft:
            verify()
            if (_read(backups, name, BACKUP_MODE) != original
                    or _read(target, TARGET, TARGET_MODE) != original):
                raise ManagedFileError("Managed data changed before apply")
            _publish(target, draft, TARGET)
            if after_rename is not None:
                after_rename()
            os.fsync(target)
        return version(proposed)


def _state(target, backups, name, before, after):
    try:
        current = _read(target, TARGET, TARGET_MODE)
        backup = _read(backups, name, BACKUP_MODE)
    except (ManagedFileError, OSError):
        return "conflict", None
    if current is None:
        return "conflict", None
    live = version(current)
    if backup is None:
        return ("unstarted" if live == before else "conflict"), None
    if version(backup) != before:
        return "conflict", None
    if live == before:
        return "original", backup
    if live == after:
        return "applied", backup
    return "conflict", None


def inspect(event, before: str, after: str) -> str:
    name = _reservation(event, before, after)
    with _lab_files() as (target, backups, verify):
        state, _ = _state(target, backups, name, before, after)
        verify()
        return state


def rollback(event, before: str, after: str) -> bool:
    """Restore the known original only while the live file matches the applied version."""
    name = _reservation(event, before, after)
    with _lab_files() as (target, backups, verify):
        state, backup = _state(target, backups, name, before, after)
        verify()
        if state == "conflict":
            return False
        if state == "unstarted":
            return True
        if state == "applied":
            with _staged(target, backup, TARGET_MODE) as draft:
                verify()
                if _state(target, backups, name, before, after) != ("applied", backup):
                    return False
                _publish(target, draft, TARGET)
        os.fsync(target)
        return True


def _backup_identity(name, data, revision):
    identity = dict(zip(REVISION_FIELDS, revision, strict=True))
    identity.update(name=name, sha256=hashlib.sha256(data).hexdigest())
    return identity


def _same_backup(identity, observed):
    return (type(identity) is dict and identity.keys() == observed.keys()
            and all(type(identity[key]) is type(value) and identity[key] == value
                    for key, value in observed.items()))


@contextmanager
def _verified_backup(backups, name, before):
    with _file_revision(backups, name, BACKUP_MODE) as result:
        if result is None:
            raise ManagedFileError("Missing backup")
        data, revision = result
        if version(data) != before:
            raise ManagedFileError("Backup conflicts with the original version")
        yield _backup_identity(name, data, revision), revision


def backup_identity(event, before: str) -> dict:
    """Describe the reserved backup in the disposable container without exposing its contents."""
    name = _reservation(event, before)
    with _lab_files(container_only=True) as (_, backups, verify):
        with _verified_backup(backups, name, before) as (identity, _):
            verify()
            return identity


def observe_backup(event, before: str, identity: dict) -> str:
    """Observe the named backup of a restored file without changing either file."""
    name = _reservation(event, before)
    if (type(identity) is not dict or set(identity) != {*REVISION_FIELDS, "name", "sha256"}
            or identity["name"] != name or not _hex(identity["sha256"], DIGEST)
            or any(type(identity[field]) is not int for field in REVISION_FIELDS)):
        raise ManagedFileError("Invalid expected backup identity")
    with _lab_files(container_only=True) as (target, backups, verify):
        with _file_revision(target, TARGET, TARGET_MODE) as live:
            if live is None or version(live[0]) != before:
                raise ManagedFileError("Managed file is not restored")
            try:
                with _file_revision(backups, name, BACKUP_MODE) as result:
                    if result is None:
                        observation = "absent"
                    else:
                        data, revision = result
                        actual = _backup_identity(name, data, revision)
                        observation = "present" if data == live[0] and _same_backup(identity, actual) else "changed"
            except (ManagedFileError, FileNotFoundError):
                observation = "changed"
            verify()
            if _revision(os.stat(TARGET, dir_fd=target, follow_symlinks=False)) != live[1]:
                raise ManagedFileError("Restored file changed during observation")
            return observation


def remove_backup(event, before: str, identity: dict) -> None:
    """Remove a verified backup while the caller serializes all lab file mutations."""
    name = _reservation(event, before)
    with _lab_files(container_only=True) as (_, backups, verify):
        with _verified_backup(backups, name, before) as (observed, revision):
            if not _same_backup(identity, observed):
                raise ManagedFileError("Backup identity changed")
            verify()
            # Keep the inspected inode open through the final name check and unlink.
            if _revision(os.stat(name, dir_fd=backups, follow_symlinks=False)) != revision:
                raise ManagedFileError("Backup changed before removal")
            os.unlink(name, dir_fd=backups)
            os.fsync(backups)


def substitute_backup(event, before: str, identity: dict) -> None:
    """Replace a verified synthetic backup with identical bytes in a fresh inode."""
    if os.environ.get("ACCESS_RECONCILE_LAB") != "1" or not __debug__:
        raise ManagedFileError("Requires the reconciliation fixture")
    name = _reservation(event, before)
    with _lab_files(container_only=True) as (target, backups, verify):
        original = _original(target, before)
        with _verified_backup(backups, name, before) as (observed, revision):
            if not _same_backup(identity, observed):
                raise ManagedFileError("Backup identity changed")
            with _staged(backups, original, BACKUP_MODE) as draft:
                verify()
                if (_revision(os.stat(name, dir_fd=backups, follow_symlinks=False)) != revision
                        or _original(target, before) != original):
                    raise ManagedFileError("Managed data changed before substitution")
                _publish(backups, draft, name)
            os.fsync(backups)
