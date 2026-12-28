"""Install one public key at a vacant standard path on Linux, without sudo."""
import base64
from contextlib import ExitStack
import fcntl
import grp
import hashlib
import ipaddress
import json
import os
import pwd
import re
import stat
import sys
import unicodedata

LIMIT = 1024 * 1024
REQUEST_LIMIT = 32768
SSH_DIR = ".ssh"
TARGET = "authorized_keys"
KEY_TYPE = re.compile(rb"(?:ssh|ecdsa|sk|webauthn|rsa)-[a-zA-Z0-9@._-]+")
FIELDS = re.compile(rb"[ \t]+")
POINT_SIZE = {b"nistp256": 32, b"nistp384": 48, b"nistp521": 66}
VERSION = re.compile(r"[0-9a-f]{64}")
NONCE = re.compile(r"[0-9a-f]{32}")
ACCOUNT = re.compile(r"[A-Za-z0-9._-]{1,64}\$?")


class Stale(Exception):
    pass


def unique_fields(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError
    return result


def group_name(gid):
    try:
        return grp.getgrgid(gid).gr_name
    except KeyError:
        return None


def session_context(account, current, uid, gid):
    if (account != current.pw_name or current.pw_gid != gid
            or any(os.environ.get(name, value) != value for name, value in (
                ("USER", account), ("LOGNAME", account), ("HOME", current.pw_dir),
            ))):
        raise ValueError
    connection = os.environ.get("SSH_CONNECTION", "")
    if len(connection) > 256 or "%" in connection:
        raise ValueError
    source, client_port, local, server_port = connection.split()
    source, local = ipaddress.ip_address(source), ipaddress.ip_address(local)
    if source.is_unspecified or local.is_unspecified:
        raise ValueError
    for port in (client_port, server_port):
        if not re.fullmatch(r"[0-9]{1,5}", port) or not 1 <= int(port) <= 65535:
            raise ValueError
    groups = [(member, group_name(member)) for member in sorted(set(os.getgroups()) | {gid})]
    # Each invocation establishes a new connection with a different client port.
    return account, uid, gid, current.pw_shell, groups, str(source), str(local), int(server_port)


def read_request(raw):
    if not 0 < len(raw) <= REQUEST_LIMIT:
        raise ValueError
    request = json.loads(raw.decode("utf-8"), object_pairs_hook=unique_fields)
    if not isinstance(request, dict) or set(request) != {"account", "line", "expected", "nonce"}:
        raise ValueError
    account, nonce, line, expected = (request[name] for name in ("account", "nonce", "line", "expected"))
    if (not isinstance(account, str) or not ACCOUNT.fullmatch(account)
            or not isinstance(nonce, str) or not NONCE.fullmatch(nonce)
            or (expected is not None and (not isinstance(expected, str) or not VERSION.fullmatch(expected)))
            or not isinstance(line, str)
            or any(unicodedata.category(char) in {"Cc", "Zl", "Zp"} and char != "\t" for char in line)):
        raise ValueError
    key = line.encode("utf-8")
    if not 0 < len(key) <= 8192:
        raise ValueError
    algorithm, encoded, *_ = FIELDS.split(key, maxsplit=2)
    if not KEY_TYPE.fullmatch(algorithm):
        raise ValueError
    blob = base64.b64decode(encoded, validate=True)
    if base64.b64encode(blob) != encoded:
        raise ValueError
    validate_key(algorithm, blob)
    return account, key, algorithm, encoded, expected


def validate_key(algorithm, blob):
    fields, offset = [], 0
    while offset < len(blob) and len(fields) < 5:
        if offset + 4 > len(blob):
            raise ValueError
        end = offset + 4 + int.from_bytes(blob[offset:offset + 4], "big")
        if end > len(blob):
            raise ValueError
        fields.append(blob[offset + 4:end])
        offset = end
    if not fields or offset != len(blob) or fields.pop(0) != algorithm:
        raise ValueError
    if algorithm in (b"ssh-rsa", b"ssh-dss"):
        if len(fields) == (2 if algorithm == b"ssh-rsa" else 4) and all(
            value and any(value) and not value[0] & 0x80
            and (value[0] != 0 or value[1] & 0x80) for value in fields
        ):
            return
        raise ValueError
    if algorithm in (b"sk-ssh-ed25519@openssh.com", b"sk-ecdsa-sha2-nistp256@openssh.com"):
        if not fields or not fields.pop():
            raise ValueError
        algorithm = algorithm[3:-12]
    if algorithm in (b"ssh-ed25519", b"ssh-ed448"):
        if len(fields) == 1 and len(fields[0]) == (32 if algorithm == b"ssh-ed25519" else 57):
            return
    elif len(fields) == 2:
        curve, point = fields
        size = POINT_SIZE.get(curve)
        if size and algorithm == b"ecdsa-sha2-" + curve and point:
            if ((len(point) == 1 + 2 * size and point[0] == 4)
                    or (len(point) == 1 + size and point[0] in (2, 3))):
                return
    raise ValueError


def key_fields(row):
    row = row.strip(b" \t\r")
    if not row or row.startswith(b"#"):
        return ()
    fields = FIELDS.split(row, maxsplit=2)
    if KEY_TYPE.fullmatch(fields[0]):
        return fields[:2]
    # An options field can contain quoted spaces and escaped quotes.
    quoted, pos = False, 0
    while pos < len(row):
        char = row[pos]
        if char == 92 and row[pos + 1:pos + 2] == b'"':
            pos += 1
        elif char == 34:
            quoted = not quoted
        elif char in (32, 9) and not quoted:
            return FIELDS.split(row[pos:].lstrip(b" \t"), maxsplit=2)[:2]
        pos += 1
    return ()


def matches(data, algorithm, encoded):
    # An existing restricted entry also occupies the key.
    spellings = (encoded, encoded.rstrip(b"="))
    for row in data.split(b"\n"):
        fields = key_fields(row)
        if len(fields) == 2 and fields[0] == algorithm and fields[1] in spellings:
            return True
    return False


def fd_path(fd):
    return f"/proc/self/fd/{fd}"


def attributes(fd):
    path = fd_path(fd)
    names = sorted(os.listxattr(path))
    if len(names) > 256 or any(name.startswith("system.") for name in names):
        # Includes access and default ACLs. The helper does not interpret inherited policy.
        raise ValueError
    values, size = [], 0
    for name in names:
        value = os.getxattr(path, name)
        size += len(value)
        if size > LIMIT:
            raise ValueError
        values.append((name, hashlib.sha256(value).hexdigest()))
    return values


def identity(st):
    return (st.st_dev, st.st_ino, st.st_uid, st.st_gid, st.st_mode)


def observed(st):
    return identity(st) + (st.st_nlink, st.st_size, st.st_mtime_ns, st.st_ctime_ns)


def checked(st, owners, directory, *, active=True):
    kind = stat.S_ISDIR if directory else stat.S_ISREG
    forbidden = 0o7022 if active else 0o022
    if not kind(st.st_mode) or st.st_uid not in owners or st.st_mode & forbidden:
        raise ValueError
    if st.st_nlink == 0 or (not directory and st.st_nlink != 1):
        raise ValueError
    return st


def opened(stack, name, flags, parent=None, mode=0o600):
    fd = os.open(name, flags, mode, dir_fd=parent)
    stack.callback(os.close, fd)
    return fd


class Entry:
    def __init__(self, fd, parent, name, owners, directory, active):
        self.fd, self.parent, self.name = fd, parent, name
        self.st = checked(os.fstat(fd), owners, directory, active=active)
        self.attrs = attributes(fd)
        self.record = observed if active else identity
        self.ensure_current()

    def metadata(self):
        return self.record(self.st), self.attrs

    def ensure_current(self):
        try:
            current = os.stat(self.name, dir_fd=self.parent, follow_symlinks=False)
        except FileNotFoundError as error:
            raise Stale from error
        if (self.record(current) != self.record(self.st) or attributes(self.fd) != self.attrs
                or self.record(os.fstat(self.fd)) != self.record(self.st)):
            raise Stale

    def refresh_directory(self):
        # Our publication can change the directory's size, times and link count.
        current = os.fstat(self.fd)
        if identity(current) != identity(self.st):
            raise Stale
        self.st = current
        self.ensure_current()


def entry(stack, name, parent, owners, *, directory, active=True, optional=False):
    flags = os.O_PATH | os.O_NOFOLLOW
    if directory:
        flags |= os.O_DIRECTORY
        if active:
            flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_DIRECTORY
    try:
        fd = opened(stack, name, flags, parent)
    except FileNotFoundError:
        if optional:
            return None
        raise
    return Entry(fd, parent, name, owners, directory, active)


def home_chain(stack, home, uid):
    parts = home.split("/")
    if (not 2 <= len(parts) <= 64 or parts[0]
            or any(part in ("", ".", "..") for part in parts[1:])):
        raise ValueError
    parent = None
    chain = []
    for index, name in enumerate(["/", *parts[1:]]):
        active = index == len(parts) - 1
        current = entry(stack, name, parent, (uid,) if active else (0, uid), directory=True, active=active)
        chain.append(current)
        parent = current.fd
    return chain


def ensure_missing(parent, name):
    try:
        os.stat(name, dir_fd=parent, follow_symlinks=False)
    except FileNotFoundError:
        return
    raise Stale


def read_target(target):
    if not 0 <= target.st.st_size <= LIMIT:
        raise ValueError
    flags = os.O_RDONLY | os.O_NONBLOCK | os.O_NOATIME
    with os.fdopen(os.open(fd_path(target.fd), flags), "rb") as stream:
        if observed(os.fstat(stream.fileno())) != observed(target.st):
            raise Stale
        data = stream.read(LIMIT + 1)
    if len(data) != target.st.st_size or b"\0" in data:
        raise ValueError
    target.ensure_current()
    return data


def ensure_current(chain, directory, target):
    for item in chain:
        item.ensure_current()
    if directory is None:
        ensure_missing(chain[-1].fd, SSH_DIR)
    else:
        directory.ensure_current()
        if target is None:
            ensure_missing(directory.fd, TARGET)
        else:
            target.ensure_current()


def version(home, session, chain, directory, target, key, data):
    context = ("own-key/v3", home, session, [item.metadata() for item in chain],
               directory.metadata() if directory is not None else None,
               target.metadata() if target is not None else None,
               hashlib.sha256(key).hexdigest())
    return hashlib.sha256(repr(context).encode() + b"\0" + data).hexdigest()


def stage(stack, parent, data, uid, gid):
    # The candidate is unnamed. Aborting cannot unlink a foreign path or leave a temporary file.
    fd = opened(stack, ".", os.O_TMPFILE | os.O_RDWR, parent.fd)
    with os.fdopen(os.dup(fd), "wb") as stream:
        stream.write(data)
        stream.flush()
        os.fsync(stream.fileno())
    st = os.fstat(fd)
    if ((st.st_uid, st.st_gid, st.st_mode, st.st_nlink, st.st_size, st.st_dev)
            != (uid, gid, stat.S_IFREG | 0o600, 0, len(data), parent.st.st_dev) or attributes(fd)):
        raise ValueError
    return fd, st


def place(stack, chain, directory, data, uid, gid):
    home = chain[-1]
    mutated = False
    try:
        fd, candidate = stage(stack, directory or home, data, uid, gid)
        ensure_current(chain, directory, None)
        if directory is None:
            os.mkdir(SSH_DIR, 0o700, dir_fd=home.fd)
            mutated = True
            home.refresh_directory()
            directory = entry(stack, SSH_DIR, home.fd, (uid,), directory=True)
            if ((directory.st.st_gid, directory.st.st_mode, directory.st.st_dev) != (
                    gid, stat.S_IFDIR | 0o700, home.st.st_dev) or directory.attrs):
                raise ValueError
            os.fsync(home.fd)
            ensure_current(chain, directory, None)
        # linkat follows only the link naming our fd. The destination must be vacant.
        os.link(fd_path(fd), TARGET, dst_dir_fd=directory.fd, follow_symlinks=True)
        mutated = True
        os.fsync(directory.fd)
        directory.refresh_directory()
        target = entry(stack, TARGET, directory.fd, (uid,), directory=False)
        if (identity(target.st) != identity(candidate) or target.st.st_mtime_ns != candidate.st_mtime_ns
                or target.attrs or read_target(target) != data):
            return "unknown"
        ensure_current(chain, directory, target)
        return None
    except (FileExistsError, Stale):
        return "unknown" if mutated else "stale"
    except (OSError, ValueError):
        return "unknown" if mutated else "failed"


def run(raw):
    digest = hashlib.sha256(raw).hexdigest()
    try:
        account, key, algorithm, blob, expected = read_request(raw)
        uid, gid = os.getuid(), os.getgid()
        if sys.platform != "linux" or (uid, gid) != (os.geteuid(), os.getegid()):
            raise ValueError
        current = pwd.getpwuid(uid)
        session = session_context(account, current, uid, gid)
        result = inspect_and_apply(current.pw_dir, uid, gid, session, key, algorithm, blob, expected)
    except (KeyError, OSError, ValueError):
        result = dict(error="failed")
    except Stale:
        result = dict(error="stale")
    result["request_hash"] = digest
    return result


def inspect_and_apply(home, uid, gid, session, key, algorithm, blob, expected):
    with ExitStack() as stack:
        chain = home_chain(stack, home, uid)
        home_entry = chain[-1]
        if expected is not None:
            try:
                # Lock the existing home even when .ssh is absent. Planning never locks or writes.
                fcntl.flock(home_entry.fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError as error:
                raise Stale from error
        directory = entry(stack, SSH_DIR, home_entry.fd, (uid,), directory=True, optional=True)
        target = None
        if directory is not None:
            if directory.st.st_dev != home_entry.st.st_dev:
                raise ValueError
            target = entry(stack, TARGET, directory.fd, (uid,), directory=False, optional=True)
        if target is not None and target.st.st_dev != directory.st.st_dev:
            raise ValueError
        data = read_target(target) if target is not None else b""
        ensure_current(chain, directory, target)
        digest = version(home, session, chain, directory, target, key, data)
        present = matches(data, algorithm, blob)
        result = dict(version=digest, present=present, mkdir=directory is None, create=target is None,
                      separator=bool(data and not data.endswith(b"\n")), written=False)
        if expected is None:
            return result
        if expected != digest:
            return dict(error="stale")
        if present:
            return result
        if target is not None:
            # No exclusive writer is established for an ordinary authorized_keys file.
            return dict(error="unmanaged")
        error = place(stack, chain, directory, key + b"\n", uid, gid)
        if error is not None:
            return dict(error=error)
        result.update(present=True, written=True)
        return result


def main():
    if len(sys.argv) != 2:
        return
    os.umask(0o077)
    result = run(os.fsencode(sys.argv[1]))
    print(json.dumps(result, separators=(",", ":")))


if __name__ == "__main__":
    main()
