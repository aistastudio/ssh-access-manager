"""Read-only Linux snapshot of the current account's standard authorized_keys."""
import base64
from contextlib import ExitStack
import errno
import grp
import hashlib
import ipaddress
import json
import os
import pwd
import re
import stat
import sys

FILE_LIMIT = 1024 * 1024
REQUEST_LIMIT = 32768
LINE_LIMIT = 8192
KEY_TYPE = re.compile(rb"(?:ssh|ecdsa|sk|webauthn|rsa)-[a-zA-Z0-9@._-]+")
FIELDS = re.compile(rb"[ \t]+")
NONCE = re.compile(r"[0-9a-f]{32}")
FINGERPRINT = re.compile(r"SHA256:([a-zA-Z0-9+/]{43})")
POINT_SIZES = {b"nistp256": 32, b"nistp384": 48, b"nistp521": 66}
PLAIN_KEY_TYPES = {
    b"ssh-rsa", b"ssh-dss", b"ssh-ed25519", b"ssh-ed448",
    b"sk-ssh-ed25519@openssh.com", b"sk-ecdsa-sha2-nistp256@openssh.com",
    *(b"ecdsa-sha2-" + curve for curve in POINT_SIZES),
}


def sha(data):
    return hashlib.sha256(data).hexdigest()


def digest(kind, *values):
    return sha(json.dumps([kind, 1, *values], separators=(",", ":")).encode("ascii"))


def group_name(gid):
    try:
        return grp.getgrgid(gid).gr_name
    except KeyError:
        return None


def session(expected_account):
    uid, gid = os.getuid(), os.getgid()
    if (uid, gid) != (os.geteuid(), os.getegid()):
        raise ValueError
    account = pwd.getpwuid(uid)
    if len(account.pw_name) > 64 or not re.fullmatch(r"[A-Za-z0-9._-]+\$?", account.pw_name):
        raise ValueError
    # A shared UID can resolve to a different passwd entry from the login.
    if expected_account != account.pw_name or any(os.environ.get(name, value) != value for name, value in (
        ("USER", account.pw_name), ("LOGNAME", account.pw_name), ("HOME", account.pw_dir),
    )):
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
    return account, uid, gid, groups, str(source), str(local), int(server_port)


def opened(stack, name, flags, parent=None):
    fd = os.open(name, flags, dir_fd=parent)
    stack.callback(os.close, fd)
    return fd


def checked(st, owners, directory):
    kind = stat.S_ISDIR if directory else stat.S_ISREG
    if not kind(st.st_mode) or st.st_uid not in owners or st.st_mode & 0o022 or not st.st_nlink:
        raise ValueError
    if not directory and st.st_nlink != 1:
        raise ValueError
    return st


def identity(st):
    return st.st_dev, st.st_ino, st.st_uid, st.st_gid, st.st_mode


def observed(st):
    return identity(st) + (st.st_nlink, st.st_size, st.st_mtime_ns, st.st_ctime_ns)


def attributes(path):
    # Linux xattr calls cannot use O_PATH fds directly. procfs resolves our pinned inode.
    try:
        names = os.listxattr(path)
    except OSError as error:
        if error.errno == errno.ENOTSUP:
            return None
        raise
    if len(names) > 256:
        raise ValueError
    values, size = [], 0
    for name in sorted(names):
        value = os.getxattr(path, name)
        size += len(value)
        if size > FILE_LIMIT:
            raise ValueError
        values.append((name, sha(value)))
    return values


def snapshot(home, uid, gid, *, propose=True):
    parts = home.split("/")
    if len(parts) < 2 or parts[0] or len(parts) > 64 or any(p in ("", ".", "..") for p in parts[1:]):
        raise ValueError
    with ExitStack() as stack:
        base = os.O_PATH | os.O_NOFOLLOW
        parent, entries = None, []
        for name, owners, directory, optional in (
            [(p, (0, uid), True, False) for p in ["/", *parts[1:-1]]]
            + [(parts[-1], (uid,), True, False), (".ssh", (uid,), True, True),
               ("authorized_keys", (uid,), False, True)]
        ):
            try:
                fd = opened(stack, name, base | (os.O_DIRECTORY if directory else 0), parent)
            except FileNotFoundError:
                if not optional:
                    raise
                entries.append((parent, name, None, None, None))
                break
            st = checked(os.fstat(fd), owners, directory)
            pinned = "/proc/self/fd/{}".format(fd)
            attrs = attributes(pinned)
            entries.append((parent, name, st, pinned, attrs))
            parent = fd

        data, content, metadata = b"", None, None
        home_entry = entries[len(parts) - 1]
        ssh_entry = entries[len(parts)]
        target = entries[-1][2] if len(entries) == len(parts) + 2 else None
        if target is not None:
            if not 0 <= target.st_size <= FILE_LIMIT:
                raise ValueError
            with open(entries[-1][3], "rb", opener=no_atime) as stream:
                if observed(os.fstat(stream.fileno())) != observed(target):
                    raise ValueError
                data = stream.read(FILE_LIMIT + 1)
            if len(data) > FILE_LIMIT or len(data) != target.st_size or b"\x00" in data:
                raise ValueError
            content = sha(data)
            metadata = digest("file", observed(target), entries[-1][4])

        desired_metadata = None
        if propose:
            if target is not None:
                desired = target.st_uid, target.st_gid, stat.S_IMODE(target.st_mode), entries[-1][4]
            else:
                container = ssh_entry[2] if ssh_entry[2] is not None else home_entry[2]
                new_gid = container.st_gid if container.st_mode & stat.S_ISGID else gid
                # A future inode can have inherited ACLs and security attributes.
                desired = uid, new_gid, 0o600, "creation attributes unknown"
            desired_metadata = digest("desired-file", desired)

        for parent, name, st, pinned, attrs in reversed(entries):
            if st is not None and attributes(pinned) != attrs:
                raise ValueError
            try:
                current = os.stat(name, dir_fd=parent, follow_symlinks=False)
            except FileNotFoundError:
                if st is not None:
                    raise
            else:
                if st is None or observed(current) != observed(st):
                    raise ValueError

        home_version = digest("home", [(identity(e[2]), e[4]) for e in entries[:len(parts) - 1]],
                              observed(home_entry[2]), home_entry[4])
        folder_version = None if ssh_entry[2] is None else digest("directory", observed(ssh_entry[2]), ssh_entry[4])
        return home_version, folder_version, data, content, metadata, desired_metadata


def no_atime(path, flags):
    return os.open(path, flags | os.O_NOATIME | os.O_NONBLOCK)


def public_fields(blob):
    fields, pos = [], 0
    while pos < len(blob) and len(fields) < 6:
        if pos + 4 > len(blob):
            raise ValueError
        size = int.from_bytes(blob[pos:pos + 4], "big")
        end = pos + 4 + size
        if end > len(blob):
            raise ValueError
        fields.append(blob[pos + 4:end])
        pos = end
    if not fields or pos != len(blob):
        raise ValueError
    return fields[0], fields[1:]


def public_identity(blob, algorithm):
    declared, values = public_fields(blob)
    if declared != algorithm:
        raise ValueError
    if algorithm in (b"ssh-rsa", b"ssh-dss"):
        if len(values) != (2 if algorithm == b"ssh-rsa" else 4):
            raise ValueError
        if any(not value or value[0] & 0x80 or not any(value) for value in values):
            raise ValueError
        return tuple(value.lstrip(b"\0") for value in values)
    security_key = algorithm.startswith(b"sk-") and algorithm.endswith(b"@openssh.com")
    plain = algorithm[3:-12] if security_key else algorithm
    application = ()
    if security_key and values:
        application = (values.pop(),)
    if plain in (b"ssh-ed25519", b"ssh-ed448"):
        if len(values) == 1 and len(values[0]) == (32 if plain == b"ssh-ed25519" else 57):
            return (*values, *application)
    elif plain.startswith(b"ecdsa-sha2-") and len(values) == 2:
        curve, point = values
        size = POINT_SIZES.get(curve)
        if size and plain == b"ecdsa-sha2-" + curve and point:
            # Compare the same point in the two SEC1 encodings OpenSSH may read.
            if len(point) == 1 + size and point[0] in (2, 3):
                return (point[0] & 1, point[1:], *application)
            if len(point) == 1 + 2 * size and point[0] == 4:
                return (point[-1] & 1, point[1:1 + size], *application)
    raise ValueError


def unique_fields(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError
    return result


def read_request(raw, nonce):
    if len(raw) > REQUEST_LIMIT:
        raise ValueError
    request = json.loads(raw, object_pairs_hook=unique_fields)
    if (not isinstance(request, dict) or request.get("nonce") != nonce
            or not isinstance(request.get("account"), str)):
        raise ValueError
    return request


def candidate(raw, nonce):
    return candidate_line(read_request(raw, nonce))


def candidate_line(request):
    if set(request) != {"line", "account", "nonce"} or not isinstance(request["line"], str):
        raise ValueError
    line = request["line"].encode("ascii")
    if not 0 < len(line) <= LINE_LIMIT:
        raise ValueError
    algorithm, encoded = line.split(b" ")
    if not KEY_TYPE.fullmatch(algorithm) or b"-cert-" in algorithm:
        raise ValueError
    blob = base64.b64decode(encoded, validate=True)
    if base64.b64encode(blob) != encoded:
        raise ValueError
    return request["account"], line, algorithm, public_identity(blob, algorithm)


def key_fields(row):
    row = row.strip(b" \t\r")
    if not row or row.startswith(b"#"):
        return ()
    fields = FIELDS.split(row, maxsplit=2)
    if KEY_TYPE.fullmatch(fields[0]):
        return fields[:2]
    # OpenSSH's first field may be options with quoted spaces and escaped quotes.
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


def matches(data, algorithm, identifier):
    present = False
    for row in data.split(b"\n"):
        fields = key_fields(row)
        if len(fields) != 2 or not KEY_TYPE.fullmatch(fields[0]):
            continue
        encoded = fields[1].rstrip(b"=")
        try:
            existing = base64.b64decode(encoded + b"=" * (-len(encoded) % 4), validate=True)
            existing_identity = public_identity(existing, algorithm)
        except ValueError:
            continue
        if existing_identity == identifier:
            if fields[0] != algorithm:
                raise ValueError
            # A restricted entry already occupies this key. Never append an unrestricted copy.
            present = True
    return present


def decode_fingerprint(value):
    match = FINGERPRINT.fullmatch(value) if isinstance(value, str) else None
    if match is None:
        raise ValueError
    encoded = match[1].encode("ascii")
    fingerprint = base64.b64decode(encoded + b"=", validate=True)
    if len(fingerprint) != 32 or base64.b64encode(fingerprint).rstrip(b"=") != encoded:
        raise ValueError
    return fingerprint


def fingerprint_matches(data, fingerprint):
    present = False
    for row in data.split(b"\n"):
        fields = key_fields(row)
        if len(fields) != 2 or fields[0] not in PLAIN_KEY_TYPES:
            continue
        algorithm, encoded = fields
        try:
            blob = base64.b64decode(encoded + b"=" * (-len(encoded) % 4), validate=True)
        except ValueError:
            continue
        canonical = base64.b64encode(blob)
        if encoded not in (canonical, canonical.rstrip(b"=")):
            continue
        if hashlib.sha256(blob).digest() == fingerprint:
            # A matching blob with a bad shape or a conflicting type is ambiguous.
            public_identity(blob, algorithm)
            present = True
    return present


def observe(expected_account, *, propose):
    account, uid, gid, groups, source, local, server_port = session(expected_account)
    home, folder, data, content, metadata, desired = snapshot(account.pw_dir, uid, gid, propose=propose)
    # Only the observed session context goes into this version. Effective sshd
    # policy, including configuration, other paths and command sources, is unknown.
    policy_version = digest("observed-ssh-context", account.pw_name, uid, account.pw_dir,
                            str(source), local, server_port)
    authorization_version = digest("session-credentials", account.pw_name, uid, account.pw_gid,
                                   account.pw_shell, gid, groups)
    return (dict(account=account.pw_name, source=source, policy_version=policy_version,
                 authorization_version=authorization_version, home_metadata=home, directory_metadata=folder,
                 content=content, metadata=metadata), data, desired)


def run(raw, nonce):
    request = read_request(raw, nonce)
    if set(request) == {"candidate_fingerprint", "account", "nonce"}:
        fingerprint = decode_fingerprint(request["candidate_fingerprint"])
        current, data, _ = observe(request["account"], propose=False)
        return dict(kind="receipt/v1", request_hash=sha(raw), snapshot=current,
                    candidate_present=fingerprint_matches(data, fingerprint))

    expected_account, line, algorithm, identifier = candidate_line(request)
    current, data, desired_metadata = observe(expected_account, propose=True)
    present = matches(data, algorithm, identifier)
    separator = bool(not present and data and not data.endswith(b"\n"))
    proposed = data if present else data + (b"\n" if separator else b"") + line + b"\n"
    if len(proposed) > FILE_LIMIT:
        raise ValueError
    return dict(current, proposed_content=current["content"] if present else sha(proposed),
                proposed_metadata=current["metadata"] if present else desired_metadata, present=present, separator=separator,
                request_hash=sha(raw))


def main():
    if len(sys.argv) != 2 or not NONCE.fullmatch(sys.argv[1]):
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
