"""Read a provisioned Linux operation marker for the logged-in SSH account."""
from contextlib import ExitStack
import hashlib
import ipaddress
import json
import os
import pwd
import re
import stat
import sys

REQUEST_LIMIT = 1024
FILE_LIMIT = 4096
HASH = r"[0-9a-f]{64}"
NONCE = r"[0-9a-f]{32}"
MARKER_FIELDS = {
    "version", "operation", "plan_digest", "account", "host", "port",
    "host_fingerprint", "started_at_ms", "updated_at_ms", "phase",
}


def matches(pattern, value):
    return isinstance(value, str) and re.fullmatch(pattern, value) is not None


def account_name(value):
    return matches(r"[A-Za-z0-9._-]+\$?", value) and len(value) <= 64


def session(expected_account):
    uid, gid = os.getuid(), os.getgid()
    if (uid, gid) != (os.geteuid(), os.getegid()):
        raise ValueError
    account = pwd.getpwuid(uid)
    if not account_name(account.pw_name) or expected_account != account.pw_name:
        raise ValueError
    if any(os.environ.get(name, value) != value for name, value in (
        ("USER", account.pw_name), ("LOGNAME", account.pw_name), ("HOME", account.pw_dir),
    )):
        raise ValueError
    connection = os.environ.get("SSH_CONNECTION", "")
    if len(connection) > 256 or "%" in connection:
        raise ValueError
    source, client_port, local, server_port = connection.split()
    if any(ipaddress.ip_address(address).is_unspecified for address in (source, local)):
        raise ValueError
    for port in (client_port, server_port):
        if not matches(r"[0-9]{1,5}", port) or not 1 <= int(port) <= 65535:
            raise ValueError
    return uid, account.pw_name


def unique_fields(pairs):
    fields = dict(pairs)
    if len(fields) != len(pairs):
        raise ValueError
    return fields


def read_json(raw, fields):
    value = json.loads(raw.decode("utf-8"), object_pairs_hook=unique_fields)
    if not isinstance(value, dict) or set(value) != fields:
        raise ValueError
    return value


def valid_host(host):
    if not isinstance(host, str) or not 1 <= len(host) <= 255 or host.startswith("-"):
        return False
    if matches(r"[a-zA-Z0-9._-]+", host):
        return True
    if not matches(r"[a-fA-F0-9:.]+", host):
        return False
    try:
        ipaddress.IPv6Address(host)
    except ValueError:
        return False
    return True


def read_marker(raw):
    marker = read_json(raw, MARKER_FIELDS)
    if type(marker["version"]) is not int or marker["version"] != 1:
        raise ValueError
    if not all(matches(HASH, marker[name]) for name in ("operation", "plan_digest")):
        raise ValueError
    if not account_name(marker["account"]) or not valid_host(marker["host"]):
        raise ValueError
    port = marker["port"]
    if type(port) is not int or not 1 <= port <= 65535:
        raise ValueError
    # The last base64 character of an unpadded 32-byte digest has two zero bits.
    if not matches(r"SHA256:[a-zA-Z0-9+/]{42}[AEIMQUYcgkosw048]", marker["host_fingerprint"]):
        raise ValueError
    for name in ("started_at_ms", "updated_at_ms"):
        timestamp = marker[name]
        if type(timestamp) is not int or not 0 <= timestamp < 2**64:
            raise ValueError
    if marker["phase"] not in ("pending", "committed", "rolled_back", "conflict"):
        raise ValueError
    return marker


def identity(entry):
    return (entry.st_dev, entry.st_ino, entry.st_uid, entry.st_gid, entry.st_mode,
            entry.st_nlink, entry.st_size, entry.st_mtime_ns, entry.st_ctime_ns)


def checked(entry, directory):
    kind = stat.S_ISDIR if directory else stat.S_ISREG
    if not kind(entry.st_mode) or entry.st_uid != 0 or entry.st_mode & 0o022:
        raise ValueError
    if entry.st_nlink < 1:
        raise ValueError
    if not directory and (entry.st_nlink != 1 or not 0 < entry.st_size <= FILE_LIMIT):
        raise ValueError
    return identity(entry)


def open_pinned(path, flags):
    return os.open(path, flags | os.O_NONBLOCK)


def observe(uid, operation):
    with ExitStack() as stack:
        parent, entries = None, []
        flags = os.O_PATH | os.O_NOFOLLOW
        for name in ("/", "var", "lib", "ssh-access", "operations", str(uid)):
            fd = os.open(name, flags | os.O_DIRECTORY, dir_fd=parent)
            stack.callback(os.close, fd)
            entries.append((parent, name, checked(os.fstat(fd), directory=True)))
            parent = fd

        name = operation + ".json"
        marker, expected = None, None
        try:
            fd = os.open(name, flags, dir_fd=parent)
        except FileNotFoundError:
            pass
        else:
            stack.callback(os.close, fd)
            entry = os.fstat(fd)
            expected = checked(entry, directory=False)
            # Reopen the pinned inode only after checking its type. Opening the
            # original name again could reach a substituted device or FIFO.
            with open(f"/proc/self/fd/{fd}", "rb", opener=open_pinned) as stream:
                if identity(os.fstat(stream.fileno())) != expected:
                    raise ValueError
                raw = stream.read(FILE_LIMIT + 1)
            if len(raw) != entry.st_size:
                raise ValueError
            marker = read_marker(raw)
        entries.append((parent, name, expected))

        for parent, name, expected in reversed(entries):
            try:
                current = identity(os.stat(name, dir_fd=parent, follow_symlinks=False))
            except FileNotFoundError:
                current = None
            if current != expected:
                raise ValueError
        return ("missing", None) if marker is None else ("present", marker)


def run(raw, nonce):
    if len(raw) > REQUEST_LIMIT:
        raise ValueError
    request = read_json(raw, {"nonce", "account", "operation"})
    if request["nonce"] != nonce or not matches(HASH, request["operation"]):
        raise ValueError
    uid, account = session(request["account"])
    try:
        status, marker = observe(uid, request["operation"])
    except (OSError, ValueError, RecursionError):
        status, marker = "unavailable", None
    return dict(kind="marker/v1", request_hash=hashlib.sha256(raw).hexdigest(),
                account=account, status=status, marker=marker)


def main():
    if len(sys.argv) != 2 or not matches(NONCE, sys.argv[1]):
        return
    nonce = sys.argv[1]
    print("READY " + nonce, flush=True)
    try:
        result = run(sys.stdin.buffer.read(REQUEST_LIMIT + 1), nonce)
    except Exception:
        result = dict(error="failed")
    print(json.dumps(result, separators=(",", ":")))


if __name__ == "__main__":
    main()
