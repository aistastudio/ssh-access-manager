"""Bounded, read-only report for the SSH login account on a Linux host."""
import base64
import datetime
import grp
import hashlib
import ipaddress
import json
import os
import pwd
import re
import select
import stat
import subprocess
import sys
import time
from contextlib import ExitStack, contextmanager

FILE_LIMIT = 1024 * 1024
LINE_LIMIT = 16384
KEY_LIMIT = 128
EXTRA_FILE_LIMIT = 4
OPTION_LIMIT = 32
GROUP_LIMIT = 64
ACCOUNT_LIMIT = 128
ACCOUNT_GROUP_LIMIT = 32
SESSION_LIMIT = 10
OUTPUT_LIMIT = 65536
JOURNAL_HOURS = (1, 24, 168)
JOURNAL_ROWS = 201
JOURNAL_EVENTS = 32
JOURNAL_BYTES = 256 * 1024
JOURNAL_COMMS = ("sshd", "sshd-session", "sshd-auth")
LOGIN_RULES = {"allowusers": "allow_users", "denyusers": "deny_users",
               "allowgroups": "allow_groups", "denygroups": "deny_groups"}

NAME = re.compile(r"[A-Za-z0-9._-]+\$?")
TTY = re.compile(r"[A-Za-z0-9._/-]{1,32}")
OPTION_NAME = re.compile(rb"[A-Za-z0-9-]+")
STAMP = r"[0-9]{4}-[0-9]{2}-[0-9]{2} [0-9]{2}:[0-9]{2}(?::[0-9]{2})?"
WHO_ROW = re.compile(r"(\S+) +(" + STAMP + r")(?: +(?:\(([^()]*)\)|(\S+)))? *")
ISO_STAMP = r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:[+-][0-9]{2}:?[0-9]{2}|Z)"
LAST_ROW = re.compile(r"(\S+) +(?:(\S+) +)??(" + ISO_STAMP + r")(?: +(.*))?")
LAST_END = re.compile(r"- +(" + ISO_STAMP + r")(?: +\((?:[0-9]+\+)?(?:[01][0-9]|2[0-3]):[0-5][0-9]\))?")
LAST_ACTIVE = re.compile(r"(?:- +)?still +logged +in")

PLAIN_TYPES = {
    b"ssh-ed25519", b"ssh-ed448", b"ssh-rsa", b"ssh-dss",
    b"ecdsa-sha2-nistp256", b"ecdsa-sha2-nistp384", b"ecdsa-sha2-nistp521",
    b"sk-ssh-ed25519@openssh.com", b"sk-ecdsa-sha2-nistp256@openssh.com",
}
CERT_TYPES = {
    key.split(b"@")[0] + b"-cert-v01@openssh.com": key for key in PLAIN_TYPES
}
KEY_TYPES = PLAIN_TYPES | CERT_TYPES.keys()
FLAG_OPTIONS = {
    b"restrict", b"cert-authority", b"agent-forwarding", b"no-agent-forwarding",
    b"port-forwarding", b"no-port-forwarding", b"pty", b"no-pty", b"user-rc",
    b"no-user-rc", b"x11-forwarding", b"no-x11-forwarding", b"verify-required",
    b"no-touch-required",
}
VALUE_OPTIONS = {
    b"command", b"environment", b"expiry-time", b"from", b"permitlisten",
    b"permitopen", b"principals", b"tunnel",
}
AUTH_METHODS = {
    "publickey", "password", "keyboard-interactive", "keyboard-interactive:pam",
    "keyboard-interactive:bsdauth", "hostbased", "gssapi-with-mic", "none",
}
JOURNAL_METHODS = AUTH_METHODS - {"keyboard-interactive:bsdauth"}
JOURNAL_ROW = re.compile(r"(Accepted|Failed|Partial) (\S+) for (invalid user )?(\S+)"
                         r" from (\S+) port ([1-9][0-9]{0,4}) ssh2(?:: (.+))?")
JOURNAL_KEY = re.compile(r"(?:RSA|DSA|ECDSA|ED25519|ED448|ECDSA-SK|ED25519-SK) (SHA256:[A-Za-z0-9+/]{43})")
JOURNAL_CERT = re.compile(r"(?:RSA|DSA|ECDSA|ED25519|ED448|ECDSA-SK|ED25519-SK)-CERT"
                          r" \S+ ID .* \(serial [0-9]+\) CA \S+ \S+")


def valid_name(value):
    return len(value) <= 64 and NAME.fullmatch(value) is not None


def owned(metadata, uid):
    return metadata.st_uid in (0, uid)


def mode(metadata):
    return format(stat.S_IMODE(metadata.st_mode), "04o")


def same_object(a, b):
    return (a.st_dev, a.st_ino, a.st_mode, a.st_uid) == (
        b.st_dev, b.st_ino, b.st_mode, b.st_uid
    )


def same_file(a, b):
    return same_object(a, b) and (
        a.st_nlink, a.st_size, a.st_mtime_ns, a.st_ctime_ns
    ) == (b.st_nlink, b.st_size, b.st_mtime_ns, b.st_ctime_ns)


@contextmanager
def descriptor(path, flags, parent=None):
    fd = os.open(path, flags, dir_fd=parent)
    try:
        yield fd
    finally:
        os.close(fd)


@contextmanager
def home_directory(path):
    # Walk from / so a link in any home-path component cannot redirect the read.
    if not os.path.isabs(path) or path == "/":
        raise ValueError("invalid home")
    parts = [part for part in path.split("/") if part not in ("", ".")]
    if not parts or ".." in parts:
        raise ValueError("invalid home")
    flags = (getattr(os, "O_PATH", os.O_RDONLY) | os.O_DIRECTORY |
             os.O_NOFOLLOW | os.O_NONBLOCK)
    fd = os.open("/", flags)
    try:
        for part in parts:
            child = os.open(part, flags, dir_fd=fd)
            os.close(fd)
            fd = child
        yield fd
    finally:
        os.close(fd)


def parse_options(line):
    """Consume only the initial OpenSSH options field, with double-quote escaping."""
    pos = 0
    names = []
    while pos < len(line):
        match = OPTION_NAME.match(line, pos)
        if match is None:
            raise ValueError("invalid option")
        name = match[0].lower()
        pos += len(match[0])
        if name in VALUE_OPTIONS:
            if line[pos:pos + 2] != b'="':
                raise ValueError("invalid value")
            pos += 2
            while pos < len(line) and line[pos:pos + 1] != b'"':
                if line[pos:pos + 2] == b'\\"':
                    pos += 1
                pos += 1
            if pos == len(line):
                raise ValueError("unclosed value")
            pos += 1
        elif name not in FLAG_OPTIONS:
            raise ValueError("unknown option")
        # Preserve only allowlisted names. Continue checking grammar after the
        # detail limit; an otherwise valid row still contributes a fingerprint.
        if names is not None:
            if len(names) == OPTION_LIMIT:
                names = None
            else:
                names.append(name.decode("ascii"))
        if line[pos:pos + 1] in (b" ", b"\t"):
            return line[pos:].lstrip(b" \t"), names
        if line[pos:pos + 1] != b",":
            raise ValueError("missing separator")
        pos += 1
    raise ValueError("missing key")


def ssh_string(blob, pos):
    if pos + 4 > len(blob):
        raise ValueError("incomplete field")
    size = int.from_bytes(blob[pos:pos + 4], "big")
    start = pos + 4
    end = start + size
    if end > len(blob):
        raise ValueError("incomplete field")
    return blob[start:end], end


def validate_key_blob(algorithm, blob):
    # Validate SSH wire framing before fingerprinting. Cryptographic acceptance
    # still depends on the daemon and the authorization policy.
    declared, pos = ssh_string(blob, 0)
    if declared != algorithm:
        raise ValueError("key type mismatch")
    plain = CERT_TYPES.get(algorithm, algorithm)
    certificate = algorithm in CERT_TYPES
    if certificate:
        _, pos = ssh_string(blob, pos)  # nonce
    if plain in (b"ssh-rsa", b"ssh-dss"):
        for _ in range(2 if plain == b"ssh-rsa" else 4):
            value, pos = ssh_string(blob, pos)
            if not value or value[0] & 0x80 or not any(value):
                raise ValueError("invalid public integer")
    elif b"ed25519" in plain or b"ed448" in plain:
        value, pos = ssh_string(blob, pos)
        size = 57 if plain == b"ssh-ed448" else 32
        if len(value) != size:
            raise ValueError("invalid public point")
    else:
        curve, pos = ssh_string(blob, pos)
        expected = plain.split(b"sha2-")[1].split(b"@")[0]
        if curve != expected:
            raise ValueError("invalid curve")
        point, pos = ssh_string(blob, pos)
        size = {b"nistp256": 32, b"nistp384": 48, b"nistp521": 66}[curve]
        if not point or (point[0], len(point)) not in (
            (4, 1 + 2 * size), (2, 1 + size), (3, 1 + size)
        ):
            raise ValueError("invalid public point")
    if plain.startswith(b"sk-"):
        _, pos = ssh_string(blob, pos)  # application
    if certificate:
        pos += 12  # serial and certificate type
        for _ in range(2):  # key id, principals
            _, pos = ssh_string(blob, pos)
        pos += 16  # validity interval
        for _ in range(5):  # critical options, extensions, reserved, signing key, signature
            _, pos = ssh_string(blob, pos)
    if pos != len(blob):
        raise ValueError("trailing key data")


def parse_key(line, number):
    if len(line) > LINE_LIMIT or b"\0" in line:
        raise ValueError("invalid line")
    line = line.strip(b" \t\r")
    if not line or line.startswith(b"#"):
        return None
    first = re.split(rb"[ \t]+", line, maxsplit=1)[0]
    restricted = first not in KEY_TYPES
    options = []
    if restricted:
        line, options = parse_options(line)
    fields = re.split(rb"[ \t]+", line, maxsplit=2)
    if len(fields) < 2 or fields[0] not in KEY_TYPES:
        raise ValueError("unknown key")
    algorithm, encoded = fields[:2]
    blob = base64.b64decode(encoded, validate=True)
    if base64.b64encode(blob) != encoded:
        raise ValueError("noncanonical encoding")
    validate_key_blob(algorithm, blob)
    digest = base64.b64encode(hashlib.sha256(blob).digest()).decode("ascii").rstrip("=")
    return dict(fingerprint="SHA256:" + digest, algorithm=algorithm.decode("ascii"),
                line=number, restricted=restricted, options=options)


def parse_keys(data, truncated=False, limit=KEY_LIMIT):
    keys = []
    partial = truncated
    lines = data.split(b"\n")
    if truncated:
        lines.pop()  # Last fragment may belong to a line extending past the limit.
    for number, line in enumerate(lines, 1):
        try:
            key = parse_key(line, number)
        except ValueError:
            partial = True
            continue
        if key is not None:
            if len(keys) >= limit:
                partial = True
                break
            keys.append(key)
    return ("partial" if partial else "ok"), keys


def unavailable_file(report):
    report.update(keys_state="unavailable", keys=[], file_mode=None, file_owner_ok=None)


def unavailable_directory(report):
    unavailable_file(report)
    report.update(dir_mode=None, dir_owner_ok=None)


def unavailable_home(report):
    unavailable_directory(report)
    report.update(home_mode=None, home_owner_ok=None)


def parse_policy_file(data):
    # This is static evidence from the main file. Match and Include cannot be
    # evaluated here, and absence or ambiguity never supplies a default.
    result = dict(status="read", include=False, match_block=False,
                  password=None, keyboard=None, pubkey=None, root=None)
    names = {b"passwordauthentication": "password", b"kbdinteractiveauthentication": "keyboard",
             b"challengeresponseauthentication": "keyboard", b"pubkeyauthentication": "pubkey",
             b"permitrootlogin": "root"}
    seen = set()
    for line in data.split(b"\n"):
        if line.endswith(b"\r"):
            line = line[:-1]
        if re.search(rb"[\x00-\x08\x0a-\x1f\x7f]", line):
            return dict(status="invalid")
        line = re.split(rb"(?:^|[ \t])#", line, maxsplit=1)[0].strip(b" \t")
        if not line:
            continue
        parts = re.fullmatch(rb"([A-Za-z][A-Za-z0-9]*)(?:[ \t]*=[ \t]*|[ \t]+|$)(.*)", line)
        if parts is None or line.endswith(b"\\"):
            return dict(status="invalid")
        name, value = parts[1].lower(), parts[2]
        if name == b"match":
            result["match_block"] = True
        elif name == b"include":
            result["include"] = True
        elif not result["match_block"] and name in names:
            field = names[name]
            allowed = (b"yes", b"no")
            if field == "root":
                allowed += (b"prohibit-password", b"forced-commands-only")
                if value == b"without-password":
                    value = b"prohibit-password"
            result[field] = value.decode("ascii") if field not in seen and value in allowed else None
            seen.add(field)
    return result


def read_trusted_file(path, limit, allow_truncated=False):
    """Read a fixed root-owned regular file via trusted, pinned directories."""
    def trusted(metadata, kind):
        return kind(metadata.st_mode) and metadata.st_uid == 0 and not metadata.st_mode & 0o022

    if not hasattr(os, "O_PATH"):
        return "unreadable", b""
    flags = os.O_PATH | os.O_NOFOLLOW
    try:
        with ExitStack() as stack:
            parent = None
            directories = []
            parts = path.split("/")[1:]
            for name in ["/"] + parts[:-1]:
                metadata = os.stat(name, dir_fd=parent, follow_symlinks=False)
                if not trusted(metadata, stat.S_ISDIR):
                    return "unsafe", b""
                fd = stack.enter_context(descriptor(name, flags | os.O_DIRECTORY, parent))
                if not same_file(metadata, os.fstat(fd)):
                    return "unsafe", b""
                directories.append((parent, name, fd, metadata))
                parent = fd
            name = parts[-1]
            metadata = os.stat(name, dir_fd=parent, follow_symlinks=False)
            if not trusted(metadata, stat.S_ISREG) or metadata.st_nlink != 1:
                return "unsafe", b""
            pinned = stack.enter_context(descriptor(name, flags, parent))
            if not same_file(metadata, os.fstat(pinned)):
                return "unsafe", b""
            if metadata.st_size > limit and not allow_truncated:
                return "too_large", b""
            # Reopen the checked inode through its Linux descriptor, never the
            # original name, which might now refer to a device or FIFO.
            fd = stack.enter_context(descriptor("/proc/self/fd/" + str(pinned), os.O_RDONLY | os.O_NONBLOCK))
            if not same_file(metadata, os.fstat(fd)):
                return "unsafe", b""
            data = bytearray()
            while len(data) <= limit:
                chunk = os.read(fd, min(65537, limit + 1 - len(data)))
                if not chunk:
                    break
                data.extend(chunk)
            if (not same_file(metadata, os.fstat(fd)) or
                    not same_file(metadata, os.stat(name, dir_fd=parent, follow_symlinks=False))):
                return "unsafe", b""
            for dir_parent, dir_name, dir_fd, dir_metadata in reversed(directories):
                if (not same_file(dir_metadata, os.fstat(dir_fd)) or
                        not same_file(dir_metadata, os.stat(dir_name, dir_fd=dir_parent, follow_symlinks=False))):
                    return "unsafe", b""
            if len(data) != min(metadata.st_size, limit + 1) or not same_file(metadata, os.fstat(pinned)):
                return "unsafe", b""
            if len(data) > limit:
                return ("partial", bytes(data[:limit])) if allow_truncated else ("too_large", b"")
            return "read", bytes(data)
    except OSError:
        return "unreadable", b""


def read_policy_file():
    status, data = read_trusted_file("/etc/ssh/sshd_config", 65536)
    return parse_policy_file(data) if status == "read" else dict(status=status)


def account_lines(data, status):
    lines = data.split(b"\n")
    if status == "partial":
        lines.pop()
    return (line for line in lines if line and not line.startswith(b"#"))


def account_name(raw):
    name = raw.decode("ascii")
    if not valid_name(name) or name.startswith("-"):
        raise ValueError("invalid name")
    return name


def account_id(raw):
    if not raw.isdigit():
        raise ValueError("invalid id")
    digits = raw.lstrip(b"0") or b"0"
    if len(digits) > 10 or int(digits) > 4294967294:
        raise ValueError("invalid id")
    return int(digits)


def account_path(raw):
    if (re.fullmatch(rb"/[A-Za-z0-9_./+@-]{0,255}", raw) and b"//" not in raw and
            not {b".", b".."} & set(raw.split(b"/"))):
        return raw.decode("ascii")
    return None


def parse_accounts(data, status):
    users = []
    root_users = []
    seen = set()
    for line in account_lines(data, status):
        try:
            if len(line) > LINE_LIMIT or b"\0" in line:
                raise ValueError("invalid row")
            name, _, uid, gid, _, home, shell = line.split(b":")
            name, uid, gid = account_name(name), account_id(uid), account_id(gid)
        except ValueError:
            status = "partial"
            continue
        if name in seen:
            status = "partial"
            continue
        seen.add(name)
        destination = root_users if uid == 0 else users
        if len(destination) == ACCOUNT_LIMIT:
            status = "partial"
            continue
        home, shell = account_path(home), account_path(shell)
        if home is None or shell is None:
            status = "partial"
        destination.append(dict(name=name, uid=uid, gid=gid, primary_group=None, groups=[],
                                home=home, shell=shell))
    # Keep UID 0 records even when they occur late in the bounded file.
    users = root_users + users
    if len(users) > ACCOUNT_LIMIT or not users:
        status = "partial"
    return status, users[:ACCOUNT_LIMIT]


def parse_account_groups(data, status, users):
    by_name = {user["name"]: user for user in users}
    memberships = {name: set() for name in by_name}
    group_ids = {}
    primary = {}
    for line in account_lines(data, status):
        try:
            if len(line) > LINE_LIMIT or b"\0" in line:
                raise ValueError("invalid row")
            name, _, gid, members = line.split(b":")
            name, gid = account_name(name), account_id(gid)
        except ValueError:
            status = "partial"
            continue
        # Long group records can be split across lines with the same name and
        # GID. Merge their members, while marking conflicting identities.
        if name in group_ids and group_ids[name] != gid:
            status = "partial"
            continue
        group_ids[name] = gid
        if gid in primary and primary[gid] != name:
            status = "partial"
        else:
            primary[gid] = name
        for raw in members.split(b",") if members else []:
            try:
                member = account_name(raw)
            except ValueError:
                status = "partial"
                continue
            if member in by_name and by_name[member]["gid"] != gid:
                memberships[member].add(name)
    for name, user in by_name.items():
        user["primary_group"] = primary.get(user["gid"])
        groups = sorted(memberships[name])
        if user["primary_group"] is None or len(groups) > ACCOUNT_GROUP_LIMIT:
            status = "partial"
        user["groups"] = groups[:ACCOUNT_GROUP_LIMIT]
    return status


def collect_accounts():
    status, data = read_trusted_file("/etc/passwd", FILE_LIMIT, allow_truncated=True)
    if status not in ("read", "partial"):
        return dict(status="unavailable", groups_status="unavailable", users=[])
    status, users = parse_accounts(data, status)
    groups_status, data = read_trusted_file("/etc/group", FILE_LIMIT, allow_truncated=True)
    if groups_status in ("read", "partial"):
        groups_status = parse_account_groups(data, groups_status, users)
    else:
        groups_status = "unavailable"
    return dict(status=status, groups_status=groups_status, users=users)


def read_keys(home, uid, report):
    """Read the account's canonical authorized_keys only, via pinned directories."""
    unavailable_home(report)
    try:
        with home_directory(home) as home_fd:
            home_metadata = os.fstat(home_fd)
            report.update(home_mode=mode(home_metadata), home_owner_ok=owned(home_metadata, uid))
            if report["home_owner_ok"]:
                read_ssh_directory(home_fd, uid, report)
            with home_directory(home) as current_home:
                if not same_object(home_metadata, os.fstat(current_home)):
                    unavailable_home(report)
    except (OSError, ValueError):
        unavailable_home(report)


def read_ssh_directory(home_fd, uid, report):
    try:
        try:
            directory = os.stat(".ssh", dir_fd=home_fd, follow_symlinks=False)
        except FileNotFoundError:
            report["keys_state"] = "missing"
            return
        if not stat.S_ISDIR(directory.st_mode):
            return
        report.update(dir_mode=mode(directory), dir_owner_ok=owned(directory, uid))
        if report["dir_owner_ok"]:
            flags = (getattr(os, "O_PATH", os.O_RDONLY) | os.O_DIRECTORY |
                     os.O_NOFOLLOW | os.O_NONBLOCK)
            with descriptor(".ssh", flags, home_fd) as dir_fd:
                if not same_object(directory, os.fstat(dir_fd)):
                    unavailable_directory(report)
                    return
                read_key_file(dir_fd, uid, report)
                current_dir = os.stat(".ssh", dir_fd=home_fd, follow_symlinks=False)
        else:
            current_dir = os.stat(".ssh", dir_fd=home_fd, follow_symlinks=False)
        if not same_object(directory, current_dir):
            unavailable_directory(report)
    except (OSError, ValueError):
        unavailable_directory(report)


def read_key_file(dir_fd, uid, report):
    try:
        metadata = os.stat("authorized_keys", dir_fd=dir_fd, follow_symlinks=False)
    except FileNotFoundError:
        report["keys_state"] = "missing"
        return
    except OSError:
        return
    if not stat.S_ISREG(metadata.st_mode):
        return
    report.update(file_mode=mode(metadata), file_owner_ok=owned(metadata, uid))
    if not report["file_owner_ok"] or metadata.st_nlink != 1:
        return
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
    try:
        with descriptor("authorized_keys", flags, dir_fd) as fd:
            before = os.fstat(fd)
            if not same_file(metadata, before):
                unavailable_file(report)
                return
            data = bytearray()
            while len(data) <= FILE_LIMIT:
                chunk = os.read(fd, min(65536, FILE_LIMIT + 1 - len(data)))
                if not chunk:
                    break
                data.extend(chunk)
            after = os.fstat(fd)
            if not same_file(before, after):
                unavailable_file(report)
                return
            current = os.stat("authorized_keys", dir_fd=dir_fd, follow_symlinks=False)
            if not same_file(after, current):
                unavailable_file(report)
                return
    except OSError:
        # A denied read may still leave usable metadata. Preserve it only after
        # confirming the original file is still present and unchanged.
        try:
            current = os.stat("authorized_keys", dir_fd=dir_fd, follow_symlinks=False)
            if same_file(metadata, current):
                return
        except OSError:
            pass
        unavailable_file(report)
        return
    state, keys = parse_keys(bytes(data[:FILE_LIMIT]), len(data) > FILE_LIMIT)
    report.update(keys_state=state, keys=keys)


def extra_key_path(raw, home, uid, user):
    """Resolve one configured path once; return its redacted label and absolute path."""
    if (not os.path.isabs(home) or home.startswith("//") or len(home) > 4096 or
            ".." in home.split("/") or len(raw) > 4096):
        raise ValueError("invalid path")
    home = os.path.normpath(home)
    if home == "/":
        raise ValueError("invalid home")
    tokens = {"h": home, "u": user, "U": str(uid), "%": "%"}
    size = len(raw)

    def expand(match):
        nonlocal size
        if match[1] not in tokens:
            raise ValueError("unknown token")
        # A home token may anchor the path, never become part of the
        # reported relative name. An escaped percent remains literal.
        if match[1] == "h" and (match.start() != 0 or not raw.startswith("%h/")):
            raise ValueError("misplaced home token")
        value = tokens[match[1]]
        size += len(value) - len(match[0])
        if size > 4096:
            raise ValueError("path limit")
        return value

    path = re.sub(r"%(.|$)", expand, raw)
    if (not path or path == "none" or path.startswith("//") or
            path.endswith(("/", "/.")) or ".." in path.split("/")):
        raise ValueError("invalid path")
    path = os.path.normpath(os.path.join(home, path))
    if len(path) > 4096 or len(path.split("/")) > 33:
        raise ValueError("path limit")
    ssh = home + "/.ssh/"
    if path.startswith(ssh):
        parts = path[len(ssh):].split("/")
        if parts == ["authorized_keys"]:
            return None
        if len(parts) > 4:
            raise ValueError("path depth")
        label = "~/.ssh/" + "/".join(parts)
    else:
        parent, name = os.path.split(path)
        if (parent not in ("/etc/ssh/authorized_keys", "/etc/ssh/authorized_keys.d") or
                name not in {user, str(uid), user + ".pub", str(uid) + ".pub"}):
            raise ValueError("unsupported path")
        parts = [name]
        label = path
    if len(label) > 192 or any(
        not re.fullmatch(r"[a-zA-Z0-9_][a-zA-Z0-9_.@%+\-]{0,63}", part) or
        part in ("config", "known_hosts", "environment", "rc") or
        (part.startswith("id_") and not part.endswith(".pub"))
        for part in parts
    ):
        raise ValueError("unsafe path")
    return label, path


def read_extra_key_file(path, uid, root_directories, key_limit):
    """Read only a checked regular inode, retaining no data if the walk changes."""
    if not hasattr(os, "O_PATH"):
        return "unavailable", []
    flags = os.O_PATH | os.O_NOFOLLOW
    try:
        with ExitStack() as stack:
            directories = []
            parent = None

            def stable():
                return all(same_file(metadata, os.fstat(fd)) and
                           same_file(metadata, os.stat(name, dir_fd=dir_parent, follow_symlinks=False))
                           for dir_parent, name, fd, metadata in reversed(directories))

            parts = path.split("/")[1:]
            for name in ["/"] + parts[:-1]:
                try:
                    metadata = os.stat(name, dir_fd=parent, follow_symlinks=False)
                except FileNotFoundError:
                    return ("missing" if stable() else "unavailable"), []
                if (not stat.S_ISDIR(metadata.st_mode) or metadata.st_mode & 0o022 or
                        metadata.st_uid not in ((0,) if root_directories else (0, uid))):
                    return "unavailable", []
                fd = stack.enter_context(descriptor(name, flags | os.O_DIRECTORY, parent))
                if not same_file(metadata, os.fstat(fd)):
                    return "unavailable", []
                directories.append((parent, name, fd, metadata))
                parent = fd
            name = parts[-1]
            try:
                metadata = os.stat(name, dir_fd=parent, follow_symlinks=False)
            except FileNotFoundError:
                return ("missing" if stable() else "unavailable"), []
            if (not stat.S_ISREG(metadata.st_mode) or metadata.st_nlink != 1 or
                    not owned(metadata, uid) or metadata.st_mode & 0o022):
                return "unavailable", []
            pinned = stack.enter_context(descriptor(name, flags, parent))
            if not same_file(metadata, os.fstat(pinned)):
                return "unavailable", []
            fd = stack.enter_context(descriptor("/proc/self/fd/" + str(pinned), os.O_RDONLY | os.O_NONBLOCK))
            if not same_file(metadata, os.fstat(fd)):
                return "unavailable", []
            data = bytearray()
            while len(data) <= FILE_LIMIT:
                chunk = os.read(fd, min(65536, FILE_LIMIT + 1 - len(data)))
                if not chunk:
                    break
                data.extend(chunk)
            if (len(data) != min(metadata.st_size, FILE_LIMIT + 1) or
                    not same_file(metadata, os.fstat(fd)) or
                    not same_file(metadata, os.stat(name, dir_fd=parent, follow_symlinks=False)) or
                    not stable()):
                return "unavailable", []
            return parse_keys(bytes(data[:FILE_LIMIT]), len(data) > FILE_LIMIT, key_limit)
    except (OSError, ValueError):
        return "unavailable", []


def read_extra_keys(paths, home, uid, user):
    files = []
    seen = set()
    skipped = not paths
    remaining = KEY_LIMIT
    for raw in paths:
        try:
            resolved = extra_key_path(raw, home, uid, user)
        except ValueError:
            skipped = True
            continue
        if resolved is None:
            continue
        label, path = resolved
        if path in seen:
            continue
        seen.add(path)
        if len(files) == EXTRA_FILE_LIMIT or remaining == 0:
            skipped = True
            break
        state, keys = read_extra_key_file(path, uid, label.startswith("/"), remaining)
        files.append(dict(path=label, state=state, keys=keys))
        remaining -= len(keys)
    return dict(files=files, skipped=skipped) if files or skipped else None


def ip(value):
    if value is None or "%" in value:
        return None
    try:
        address = ipaddress.ip_address(value)
        return None if address.is_unspecified else str(address)
    except ValueError:
        return None


def valid_time(value):
    try:
        datetime.datetime.strptime(value, "%Y-%m-%d %H:%M:%S" if len(value) == 19 else "%Y-%m-%d %H:%M")
        return True
    except ValueError:
        return False


def parse_iso_stamp(value):
    """Keep the printed wall-clock time and a normalized offset together."""
    stamp = value[:19].replace("T", " ")
    if not valid_time(stamp):
        raise ValueError("invalid time")
    offset = value[19:]
    if offset == "Z":
        offset = "+00:00"
    elif len(offset) == 5:
        offset = offset[:3] + ":" + offset[3:]
    hours, minutes = int(offset[1:3]), int(offset[4:6])
    if minutes > 59 or hours > 14 or (hours == 14 and minutes != 0):
        raise ValueError("invalid offset")
    instant = datetime.datetime.strptime(stamp + offset, "%Y-%m-%d %H:%M:%S%z")
    return stamp, offset, instant


def parse_session_row(row, recent):
    match = (LAST_ROW if recent else WHO_ROW).fullmatch(row)
    if match is None or not TTY.fullmatch(match[1]):
        raise ValueError("invalid session")
    if not recent:
        tty, stamp, parenthesized_source, bare_source = match.groups()
        if not valid_time(stamp):
            raise ValueError("invalid time")
        source = parenthesized_source if parenthesized_source is not None else bare_source
        return dict(tty=tty, source=ip(source), time=stamp), False

    tty, source, start, suffix = match.groups()
    stamp, offset, start_instant = parse_iso_stamp(start)
    history = dict(utc_offset=offset, status="unknown", end_time=None, end_utc_offset=None)
    suffix = (suffix or "").strip(" ")
    if LAST_ACTIVE.fullmatch(suffix):
        history["status"] = "still_logged_in"
    else:
        end = LAST_END.fullmatch(suffix)
        if end is not None:
            try:
                end_time, end_offset, end_instant = parse_iso_stamp(end[1])
                if end_instant >= start_instant:
                    history.update(status="ended", end_time=end_time, end_utc_offset=end_offset)
            except (ValueError, OverflowError):
                pass
    return dict(tty=tty, source=ip(source), time=stamp, history=history), history["status"] == "unknown"


def parse_sessions(output, user, recent):
    if output is None or len(output) > OUTPUT_LIMIT:
        return None, "unavailable"
    result = []
    footer = False
    partial = False
    limited = False
    history_rows = 0
    foreign_history = False
    for line in output.split(b"\n"):
        if not line.strip():
            continue
        if recent and line.startswith(b"wtmp begins "):
            timestamp = line[len(b"wtmp begins "):].strip(b" ").decode("ascii", "replace")
            try:
                if not re.fullmatch(ISO_STAMP, timestamp):
                    raise ValueError("invalid footer")
                parse_iso_stamp(timestamp)
                footer = True
            except ValueError:
                partial = True
            continue
        if recent:
            history_rows += 1
            # last can report system events when the selector is "reboot".
            # The pseudo-account and two-word event label are reserved by last.
            if re.match(rb"reboot[ \t]+system[ \t]+boot[ \t]+", line):
                foreign_history = True
                continue
        fields = line.split(maxsplit=1)
        if len(fields) != 2 or any(byte < 32 and byte != 9 for byte in line):
            partial = True
            continue
        own = fields[0] == user.encode("ascii")
        if recent and not own:
            foreign_history = True
        row = fields[1].decode("utf-8", "replace").replace("\t", " ")
        try:
            record, unknown = parse_session_row(row, recent)
        except ValueError:
            partial = True
            continue
        # who has no account selector and last may match a terminal name.
        # Never retain records from any other account, even if otherwise valid.
        if not own:
            continue
        partial = partial or unknown
        if len(result) < SESSION_LIMIT:
            result.append(record)
        else:
            limited = True
    # last counts selector matches by terminal as well as account. When that
    # output reaches the command limit, foreign matches may hide own records.
    if recent and foreign_history and history_rows >= SESSION_LIMIT + 1 and not limited:
        partial = True
    if not result and (partial or (recent and not footer)):
        return None, "unavailable"
    return result, "partial" if partial else "limited" if limited else "read"


def probe_failure(stderr):
    stderr = stderr.replace(b"\r\n", b"\n")
    lines = stderr.split(b"\n")
    if lines in ([b"sshd: no hostkeys available -- exiting."],
                 [b"sshd: no hostkeys available -- exiting.", b""]):
        return "no_host_keys"
    context_error = b"Config test connection parameter (-C) provided without test mode (-T)"
    if lines in ([context_error], [context_error, b""]):
        return "unsupported"
    if re.match(rb"unknown option -- G\n"
                rb"(?:OpenSSH_[0-9][A-Za-z0-9._+-]{0,31}"
                rb"(?: [A-Za-z0-9][A-Za-z0-9._+~:-]{0,95})?, OpenSSL [A-Za-z0-9 .+-]{1,96}\n)?"
                rb"usage: sshd \[", stderr):
        return "unsupported"
    return "failed"

def sudo_failure(stderr):
    if len(stderr) > 1024:
        return "failed"
    lines = bytes(stderr).replace(b"\r\n", b"\n").splitlines()
    if (len(lines) == 2 and
            re.fullmatch(rb"sudo: unable to resolve host [A-Za-z0-9._-]{1,253}: Temporary failure in name resolution",
                         lines[0])):
        lines = lines[1:]
    if lines == [b"sudo: a password is required"]:
        return "password_required"
    if (len(lines) == 1 and
            (lines[0] == b"sudo: you are not allowed to run sudo on this host." or
             re.fullmatch(rb"(?:sudo: (?:user )?|Sorry, user )[A-Za-z0-9._-]{1,64}\$?"
                          rb" is not allowed to execute [^\r\n]{1,512} as root on [A-Za-z0-9._-]{1,253}\.",
                          lines[0]) or
             re.fullmatch(rb"sudo: [A-Za-z0-9._-]{1,64}\$? is not in the sudoers file\.", lines[0]))):
        return "denied"
    return "failed"


def policy_command(args, timeout, limit, lc_all):
    """Return bounded stdout only on success and a closed diagnostic enum."""
    deadline = time.monotonic() + timeout
    output = bytearray()
    stderr = bytearray()
    try:
        with subprocess.Popen(args, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE, env={"LC_ALL": lc_all, "PATH": "/usr/bin:/usr/sbin"}) as process:
            try:
                streams = {process.stdout: output, process.stderr: stderr}
                while streams:
                    remaining = deadline - time.monotonic()
                    ready = select.select(list(streams), [], [], remaining)[0] if remaining > 0 else []
                    if not ready:
                        return None, "invalid_output" if output else "timeout"
                    for stream in ready:
                        data = streams[stream]
                        chunk = os.read(stream.fileno(), min(65536, limit + 1 - len(data)))
                        if not chunk:
                            del streams[stream]
                            continue
                        data.extend(chunk)
                        if len(data) > limit:
                            return None, "limit"
                if process.wait(timeout=max(0, deadline - time.monotonic())) == 0:
                    return bytes(output), "ok"
                failure = sudo_failure if args[0] == "/usr/bin/sudo" else probe_failure
                return None, "invalid_output" if output else failure(stderr)
            finally:
                if process.poll() is None:
                    process.kill()
    except subprocess.TimeoutExpired:
        return None, "invalid_output" if output else "timeout"
    except OSError as error:
        if output:
            return None, "invalid_output"
        if isinstance(error, FileNotFoundError):
            return None, "missing"
        if isinstance(error, PermissionError):
            return None, "denied"
    except subprocess.SubprocessError:
        pass
    return None, "invalid_output" if output else "failed"


def run_command(args, timeout=2, limit=65536, lc_all="C", *, distinguish_failed_output=False, retry_timeout=True,
                policy_probe=False):
    """No shell, no user-selected executable, bounded command output."""
    if policy_probe:
        return policy_command(args, timeout, limit, lc_all)
    deadline = time.monotonic() + timeout
    data = bytearray()
    try:
        with subprocess.Popen(args, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                              stderr=subprocess.DEVNULL, env={"LC_ALL": lc_all, "PATH": "/usr/bin:/usr/sbin"}) as process:
            try:
                while len(data) <= limit:
                    remaining = deadline - time.monotonic()
                    if remaining <= 0 or not select.select([process.stdout], [], [], remaining)[0]:
                        return b"" if not retry_timeout or (distinguish_failed_output and data) else None
                    chunk = os.read(process.stdout.fileno(), min(65536, limit + 1 - len(data)))
                    if not chunk:
                        break
                    data.extend(chunk)
                if len(data) <= limit and process.wait(timeout=max(0, deadline - time.monotonic())) == 0:
                    return bytes(data)
            finally:
                if process.poll() is None:
                    process.kill()
    except subprocess.TimeoutExpired:
        if not retry_timeout:
            return b""
    except (OSError, subprocess.SubprocessError):
        pass
    # The policy collector can retry a command that fails without stdout. A
    # failed command with any stdout must stay unavailable without a retry.
    if distinguish_failed_output and data:
        return b""
    return None


def connection_context(user, value):
    if not valid_name(user) or len(value) > 256:
        return None
    fields = value.split()
    if len(fields) != 4:
        return None
    source, source_port, local, local_port = fields
    source_ip, local_ip = ip(source), ip(local)
    for port in (source_port, local_port):
        if not re.fullmatch(r"[0-9]{1,5}", port) or not 1 <= int(port) <= 65535:
            return None
    if source_ip is None or local_ip is None:
        return None
    return "user={},addr={},host={},laddr={},lport={}".format(
        user, source_ip, source_ip, local_ip, int(local_port)
    )


def authentication_chains(methods):
    if not methods or methods == "any":
        return None
    chains = [alternative.split(",") for alternative in re.split(r"[ \t]+", methods)]
    if len(chains) > 8 or any(len(chain) > 8 or any(method not in AUTH_METHODS for method in chain)
                               for chain in chains):
        return None
    return chains


def includes_standard_keys(files, home, authorized):
    if authorized == "standard":
        return True
    if authorized == "none":
        return False
    if not files:
        return None
    standard = os.path.normpath(os.path.join(home, ".ssh/authorized_keys"))
    ambiguous = False
    for path in files:
        # A trailing slash or dot requires a directory, even if normalization
        # would make it look like the regular authorized_keys file.
        if path.endswith(("/", "/.")):
            continue
        if path in {".ssh/authorized_keys", "%h/.ssh/authorized_keys", home + "/.ssh/authorized_keys"}:
            return True
        if path.startswith("%h/"):
            path = home + path[2:]
        if (path == "none" or path.startswith("~") or ".." in path.split("/") or
                any(char in path for char in ('%', '"', "'", "\\", "\ufffd"))):
            ambiguous = True
        elif os.path.normpath(os.path.join(home, path)) == standard:
            return True
    return None if ambiguous else False


def match_login_name(pattern, name):
    # Bounded wildcard matching. No character classes, escapes or negation.
    i = j = retry = 0
    star = -1
    while i < len(name):
        if j < len(pattern) and pattern[j] == "*":
            star = j
            retry = i
            j += 1
        elif j < len(pattern) and pattern[j] in ("?", name[i]):
            i += 1
            j += 1
        elif star >= 0:
            retry += 1
            i, j = retry, star + 1
        else:
            return False
    return all(char == "*" for char in pattern[j:])


def login_rules(output, values, source, context, groups):
    # A short or unfinished dump must not imply that omitted lists are absent.
    required = {"passwordauthentication", "pubkeyauthentication", "permitrootlogin",
                "authenticationmethods", "authorizedkeysfile"}
    if (not output.endswith(b"\n") or not required <= values.keys() or
            values["passwordauthentication"] not in ("yes", "no") or
            values["pubkeyauthentication"] not in ("yes", "no") or
            values["permitrootlogin"] not in ("yes", "no", "prohibit-password", "without-password", "forced-commands-only")):
        return None
    entries = {name: [] for name in LOGIN_RULES}
    last_rule = -1
    tail = {}
    for index, line in enumerate(output.decode("utf-8", "replace").split("\n")):
        name, _, value = line.partition(" ")
        if name in ("permitopen", "permitlisten", "permituserenvironment", "pubkeyauthoptions") and value:
            tail[name] = index
        # Keep the entire value; whitespace inside a dumped group name cannot
        # be distinguished from multiple entries on the same line.
        token = re.split(r"[ \t]+", line.lstrip(" \t"), maxsplit=1)[0]
        if token in entries:
            last_rule = index
            entries[token].append(value if name == token else "")
    if len(tail) != 4 or min(tail.values()) < last_rule:
        return None
    user, address = None, None
    if context is not None:
        fields = context.split(",")
        user = fields[0][5:] if fields[0].startswith("user=") else None
        if len(fields) == 5 and fields[1].startswith("addr="):
            address = ip(fields[1][5:])

    def evaluate(name, patterns):
        if not patterns:
            return "absent"
        if (len(patterns) > 256 or any(not pattern.strip() or len(pattern) > 256 or
                                      any(ord(char) < 32 or ord(char) == 127 for char in pattern)
                                      for pattern in patterns)):
            return "unknown"
        if source == "sshd_global":
            return "configured"
        names = groups if name.endswith("groups") else [user] if user and valid_name(user) else None
        if not names:
            return "unknown"
        matched = False
        for pattern in patterns:
            member, sep, host = pattern.partition("@")
            if not re.fullmatch(r"[A-Za-z0-9._*?\$-]{1,64}", member):
                return "unknown"
            host_matches = True
            if sep:
                if name.endswith("groups") or not address or "%" in host:
                    return "unknown"
                try:
                    client = ipaddress.ip_address(address)
                    if getattr(client, "ipv4_mapped", None) is not None:
                        return "unknown"
                    if "/" in host:
                        if not re.fullmatch(r"[^/]+/[0-9]{1,3}", host):
                            return "unknown"
                        network = ipaddress.ip_network(host)
                        if getattr(network.network_address, "ipv4_mapped", None) is not None:
                            return "unknown"
                        host_matches = client in network
                    else:
                        peer = ipaddress.ip_address(host)
                        if getattr(peer, "ipv4_mapped", None) is not None:
                            return "unknown"
                        host_matches = client == peer
                except ValueError:
                    return "unknown"
            matched = matched or (host_matches and any(match_login_name(member, item) for item in names))
        return "match" if matched else "no_match"

    return {wire_name: evaluate(name, entries[name]) for name, wire_name in LOGIN_RULES.items()}


def parse_policy(output, home, source="sshd_t", *, context=None, groups=None):
    if output is None or len(output) > OUTPUT_LIMIT or (source != "sshd_global" and context is None):
        return None
    names = {"usedns", "passwordauthentication", "kbdinteractiveauthentication",
             "hostbasedauthentication", "gssapiauthentication",
             "challengeresponseauthentication", "permitrootlogin", "pubkeyauthentication",
             "authenticationmethods", "authorizedkeysfile", "authorizedkeyscommand",
             "trustedusercakeys", "usepam", "permitemptypasswords", "strictmodes",
             "authorizedprincipalsfile", "authorizedprincipalscommand", "revokedkeys",
             "authorizedkeyscommanduser", "authorizedprincipalscommanduser", "disableforwarding",
             "allowagentforwarding", "allowtcpforwarding", "allowstreamlocalforwarding",
             "x11forwarding", "gatewayports", "permittty", "permituserrc", "forcecommand"}
    values = {}
    for line in output.decode("utf-8", "replace").split("\n"):
        # Only the daemon's ASCII field separators are whitespace. A Unicode
        # space in a value may be part of a command, user name or path.
        fields = re.split(r"[ \t]+", line.strip(" \t"), maxsplit=1)
        if fields[0] in names:
            if (len(fields) != 2 or fields[0] in values or
                    any(ord(char) < 32 and char != "\t" for char in fields[1])):
                return None
            values[fields[0]] = fields[1]
    if {"kbdinteractiveauthentication", "challengeresponseauthentication"} <= values.keys():
        return None
    # The numeric host in -C is a known context only if sshd skips reverse DNS.
    if values.get("usedns") != "no":
        return None

    def choice(name, allowed=("yes", "no")):
        value = values.get(name)
        return value if value in allowed else None

    def configured(name):
        value = values.get(name)
        return value != "none" if value else None

    def command_user(command):
        value = values.get(command + "user")
        if configured(command) is not True or not value or value == "none":
            return None
        return "root" if value == "root" else "specified"

    def forwarding(name):
        value = choice(name, ("yes", "no", "local", "remote", "all"))
        return "yes" if value == "all" else value

    force_command = values.get("forcecommand")
    if force_command and force_command != "none":
        token = re.split(r"[ \t]+", force_command, maxsplit=1)[0]
        force_command = "internal-sftp" if token == "internal-sftp" else "other"

    restrictions = dict(
        context_id=None if source == "sshd_global" else hashlib.sha256(context.encode("utf-8")).hexdigest(),
        keys_command_user=command_user("authorizedkeyscommand"),
        principals_command_user=command_user("authorizedprincipalscommand"),
        disable_forwarding=choice("disableforwarding"), agent_forwarding=choice("allowagentforwarding"),
        tcp_forwarding=forwarding("allowtcpforwarding"), streamlocal_forwarding=forwarding("allowstreamlocalforwarding"),
        x11_forwarding=choice("x11forwarding"), gateway_ports=choice("gatewayports", ("yes", "no", "clientspecified")),
        permit_tty=choice("permittty"), user_rc=choice("permituserrc"), force_command=force_command or None)

    root = choice("permitrootlogin", ("yes", "no", "prohibit-password", "forced-commands-only", "without-password"))
    methods = values.get("authenticationmethods")
    files = re.split(r"[ \t]+", values["authorizedkeysfile"]) if values.get("authorizedkeysfile") else []
    authorized = None
    if files:
        standard = {".ssh/authorized_keys", "%h/.ssh/authorized_keys", home + "/.ssh/authorized_keys"}
        authorized = "none" if files == ["none"] else "standard" if all(path in standard for path in files) else "other"
    keyboard_name = ("kbdinteractiveauthentication" if "kbdinteractiveauthentication" in values
                     else "challengeresponseauthentication")
    policy = dict(password=choice("passwordauthentication"), keyboard=choice(keyboard_name),
                root="prohibit-password" if root == "without-password" else root,
                pubkey=choice("pubkeyauthentication"), methods=("any" if methods == "any" else "configured") if methods else None,
                authorized_file=authorized, keys_command=configured("authorizedkeyscommand"),
                ca=configured("trustedusercakeys"), details=dict(
                    source=source, use_pam=choice("usepam"), empty_passwords=choice("permitemptypasswords"),
                    strict_modes=choice("strictmodes"), principals_file=configured("authorizedprincipalsfile"),
                    principals_command=configured("authorizedprincipalscommand"), revoked_keys=configured("revokedkeys"),
                    standard_keys=includes_standard_keys(files, home, authorized),
                    chains=authentication_chains(methods), restrictions=restrictions))
    # Missing directives (including builds without GSSAPI) are not evidence of "no".
    for field in ("hostbased", "gssapi"):
        switch = choice(field + "authentication")
        if switch is not None:
            policy["details"][field] = switch
    rules = login_rules(output, values, source, context, groups)
    if rules is not None:
        policy["details"]["login_rules"] = rules
    return policy


def validate_policy(output, home, source, context, groups):
    if (not output or len(output) > OUTPUT_LIMIT or not output.endswith(b"\n") or
            re.search(rb"[\x00-\x08\x0b-\x1f\x7f]", output) or
            any(line.strip(b" \t") and not re.fullmatch(rb"[ \t]*[a-z0-9]+[ \t]+.*", line)
                for line in output.split(b"\n"))):
        return None, "invalid_output"
    policy = parse_policy(output, home, source, context=context, groups=groups)
    if policy is not None:
        return policy, "ok"
    # A unique, explicit UseDNS yes in an otherwise parseable dump prevents
    # using the numeric host as the actual Match context.
    dns = re.compile(rb"(?m)^[ \t]*usedns[ \t]+yes[ \t]*$")
    if dns.search(output) and parse_policy(dns.sub(b"usedns no", output), home, source,
                                           context=context, groups=groups) is not None:
        return None, "dns"
    return None, "invalid_output"


def contextual_key_files(output, policy):
    # Called only after successful validation of a contextual dump. Never place
    # the configured names in the serialized policy or probe diagnostics.
    if policy["authorized_file"] == "other":
        match = re.search(rb"(?m)^[ \t]*authorizedkeysfile[ \t]+([^\n]+)$", output)
        # Quoted or escaped names are ambiguous as a whitespace-delimited
        # dump. Do not treat fragments of them as independent paths.
        if match and not any(char in match[1] for char in (b'"', b"'", b"\\")):
            return re.split(r"[ \t]+", match[1].decode("utf-8", "replace").strip(" \t"))
    return []


def collect_policy(uid, user, home, connection, groups=None, *, key_files=None):
    gap = dict(reason="probe", test=None, contextual=None, file=None)
    gap["global"] = None
    context = connection_context(user, connection)
    if uid == 0 or context is None:
        gap["reason"] = "uid_zero" if uid == 0 else "invalid_context"
        return None, gap
    policy = None
    probes = (("test", ["-T", "-C", context], "sshd_t"),
              ("contextual", ["-G", "-C", context], "sshd_g"),
              ("global", ["-G"], "sshd_global"))
    for name, args, source in probes:
        output, status = run_command(["/usr/sbin/sshd"] + args, timeout=3, policy_probe=True)
        if status == "ok":
            probe_context = context if name != "global" else None
            policy, status = validate_policy(output, home, source, probe_context, groups)
            if policy is not None and name != "global":
                if key_files is not None:
                    key_files[:] = contextual_key_files(output, policy)
                return policy, None
        gap[name] = status
        if status in ("invalid_output", "limit", "dns", "missing", "ok"):
            break
    gap["file"] = read_policy_file()
    return policy, gap

def trusted_executable(path):
    # Every component is rooted in a trusted, non-writable directory. Checking
    # from / in order prevents an untrusted parent from redirecting the walk.
    parts = path.split("/")[1:]
    current = "/"
    try:
        for index in range(len(parts) + 1):
            metadata = os.stat(current, follow_symlinks=False)
            check_type = stat.S_ISREG if index == len(parts) else stat.S_ISDIR
            if (not check_type(metadata.st_mode) or metadata.st_uid != 0 or
                    metadata.st_mode & 0o022 or not metadata.st_mode & 0o111):
                return "unsafe"
            if index < len(parts):
                current = os.path.join(current, parts[index])
    except FileNotFoundError:
        return "missing"
    except OSError:
        return "unsafe"
    return "ok"


def manual_result(token, context, uid):
    import socket
    import struct
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as client:
            client.settimeout(2)
            client.connect("\0ssh-access-" + token)
            cred = client.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12)
            if struct.unpack("iII", cred)[1] == uid:
                client.sendall(context.encode())
                data = client.recv(OUTPUT_LIMIT + 1)
                if data:
                    return data, "ok"
    except (OSError, AttributeError):
        pass
    return None, "manual_unavailable"


def collect_sudo_policy(uid, user, home, connection, groups, policy, gap, *, key_files=None, manual=None):
    if uid == 0:
        return policy, gap, "uid_zero"
    context = connection_context(user, connection)
    if context is None:
        return policy, gap, "invalid_context"
    if (policy and policy["details"]["source"] in ("sshd_t", "sshd_g") and
            policy["details"]["restrictions"]["context_id"] and gap is None):
        return policy, gap, "not_needed"
    if (not gap or gap["reason"] != "probe" or gap["test"] not in ("no_host_keys", "denied", "failed") or
            any(gap[name] in ("missing", "timeout", "invalid_output", "dns", "limit")
                for name in ("test", "contextual", "global")) or
            (policy and policy["details"]["source"] != "sshd_global")):
        return policy, gap, "skipped"
    if manual:
        output, status = manual_result(manual, context, uid)
    else:
        for path in ("/usr/bin/sudo", "/usr/sbin/sshd"):
            status = trusted_executable(path)
            if status != "ok":
                return policy, gap, status
        output, status = policy_command(["/usr/bin/sudo", "-n", "-k", "-u", "root", "--",
                                         "/usr/sbin/sshd", "-T", "-C", context], 3, OUTPUT_LIMIT, "C")
    if status == "ok":
        elevated, status = validate_policy(output, home, "sshd_t", context, groups)
        if elevated is not None:
            if all(elevated[name] is not None for name in ("password", "keyboard", "pubkey", "root")):
                if key_files is not None:
                    key_files[:] = contextual_key_files(output, elevated)
                return elevated, None, "manual" if manual else "ok"
            status = "invalid_output"
    return policy, gap, status


def collect_address_probe(uid, user, home, connection, groups, policy, gap, sudo_policy, allow_sudo=False):
    no_context = dict(status="no_context")
    if uid <= 0 or gap is not None or not policy:
        return no_context
    details = policy.get("details") or {}
    source = details.get("source")
    mode = {"sshd_t": "-T", "sshd_g": "-G"}.get(source)
    context = connection_context(user, connection)
    elevated = sudo_policy == "ok"
    if (not mode or context is None or
            (elevated and (not allow_sudo or mode != "-T")) or
            (details.get("restrictions") or {}).get("context_id") !=
            hashlib.sha256(context.encode("utf-8")).hexdigest()):
        return no_context
    fields = connection.split()
    client, local = (ipaddress.ip_address(fields[index]) for index in (0, 2))
    if (client.version != local.version or
            any(getattr(peer, "ipv4_mapped", None) is not None for peer in (client, local))):
        return no_context
    address = "192.0.2.1" if client.version == 4 else "2001:db8::1"
    if client == ipaddress.ip_address(address):
        return no_context
    # A documentation address changes only addr and the corresponding numeric host.
    fields[0] = address
    synthetic = connection_context(user, " ".join(fields))
    for path in ("/usr/bin/sudo", "/usr/sbin/sshd") if elevated else ("/usr/sbin/sshd",):
        status = trusted_executable(path)
        if status != "ok":
            return dict(status="unsafe" if status == "unsafe" else "unavailable")
    prefix = ["/usr/bin/sudo", "-n", "-k", "-u", "root", "--"] if elevated else []
    output, status = policy_command(prefix + ["/usr/sbin/sshd", mode, "-C", synthetic],
                                    2, OUTPUT_LIMIT, "C")
    if status == "ok":
        simulated, status = validate_policy(output, home, source, synthetic, groups)
        if simulated is not None:
            return dict(status="ok", address=address, policy=simulated)
    return dict(status=status if status in ("dns", "invalid_output", "limit", "timeout") else "unavailable")


def parse_root_policy(output):
    if not output or len(output) > OUTPUT_LIMIT or re.search(rb"[\x00-\x08\x0b-\x1f\x7f]", output):
        return None
    values = {}
    for line in output.split(b"\n"):
        fields = re.split(rb"[ \t]+", line.strip(b" \t"), maxsplit=1)
        name = fields[0]
        if name and not re.fullmatch(rb"[a-z0-9]+", name):
            return None
        if name in (b"usedns", b"permitrootlogin"):
            if name in values or len(fields) != 2:
                return None
            values[name] = fields[1]
    root = values.get(b"permitrootlogin")
    if values.get(b"usedns") != b"no":
        return None
    if root == b"without-password":
        root = b"prohibit-password"
    if root in (b"yes", b"no", b"prohibit-password", b"forced-commands-only"):
        return root.decode("ascii")
    return None


def collect_root_policy(uid, connection, policy):
    unavailable = dict(source="unavailable", permit_root_login=None)
    context = connection_context("root", connection)
    if uid == 0 or context is None:
        return unavailable
    source = policy["details"]["source"] if policy else None
    commands = {"sshd_t": "-T", "sshd_g": "-G"}
    for known in (source,) if source in commands else commands:
        output = run_command(["/usr/sbin/sshd", commands[known], "-C", context],
                             timeout=2, distinguish_failed_output=True, retry_timeout=False)
        if output is not None:
            root = parse_root_policy(output)
            return dict(source=known, permit_root_login=root) if root else unavailable
    return unavailable


def collect_sessions(user):
    # GNU who uses a yearless date under LC_ALL=C. Request the ISO date format
    # with C.UTF-8; if unavailable, parse_sessions never guesses the missing year.
    # Older Linux variants may lack --ips, so retry without it if needed.
    output = run_command(["/usr/bin/who", "--ips", "/var/run/utmp"], lc_all="C.UTF-8")
    if output is None:
        output = run_command(["/usr/bin/who", "/var/run/utmp"], lc_all="C.UTF-8")
    return parse_sessions(output, user, False)


def journal_command(args):
    deadline = time.monotonic() + 3
    output = bytearray()
    diagnostics = bytearray()
    try:
        with subprocess.Popen(args, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE, env={"LC_ALL": "C", "PATH": "/usr/bin:/usr/sbin"}) as process:
            try:
                streams = {process.stdout: (output, JOURNAL_BYTES), process.stderr: (diagnostics, 4096)}
                while streams:
                    remaining = deadline - time.monotonic()
                    ready = select.select(list(streams), [], [], remaining)[0] if remaining > 0 else []
                    if not ready:
                        return None, "timeout"
                    for stream in ready:
                        data, limit = streams[stream]
                        chunk = os.read(stream.fileno(), min(65536, limit + 1 - len(data)))
                        if not chunk:
                            del streams[stream]
                            continue
                        data.extend(chunk)
                        if len(data) > limit:
                            return bytes(output[:JOURNAL_BYTES]), "limited"
                if process.wait(timeout=max(0, deadline - time.monotonic())) == 0:
                    return bytes(output), "partial" if diagnostics else "read"
            finally:
                if process.poll() is None:
                    process.kill()
    except subprocess.TimeoutExpired:
        return None, "timeout"
    except (OSError, subprocess.SubprocessError):
        pass
    return None, "unavailable"


def journal_event(message, user):
    match = JOURNAL_ROW.fullmatch(message)
    if match is None:
        candidate = re.match(r"(?:Accepted|Failed|Partial)\s+(\S+)(?:\s+|$)", message)
        if candidate and (candidate[1] in JOURNAL_METHODS or re.search(r"\s+for\s+", message)):
            raise ValueError("malformed authentication row")
        return None, False
    outcome, method, invalid_user, name, address, port, info = match.groups()
    if invalid_user or name != user:
        return None, False
    source = ip(address)
    if (method not in JOURNAL_METHODS or source is None or not 1 <= int(port) <= 65535 or
            any(ord(c) < 32 or ord(c) == 127 for c in message)):
        raise ValueError("invalid authentication row")
    if source.startswith("::ffff:") and "." in source:
        # Python versions differ on IPv4-mapped IPv6 formatting.
        number = int(ipaddress.IPv4Address(source[7:]))
        source = "::ffff:{:x}:{:x}".format(number >> 16, number & 65535)
    fingerprint = None
    partial = False
    if method == "publickey" and info:
        key = JOURNAL_KEY.fullmatch(info)
        if key:
            digest = key[1][7:] + "="
            if base64.b64encode(base64.b64decode(digest)).decode("ascii") == digest:
                fingerprint = key[1]
            else:
                partial = True
        elif not JOURNAL_CERT.fullmatch(info):
            partial = True
    return dict(outcome=outcome.lower(), method=method, source=source, port=int(port), fingerprint=fingerprint), partial


def journal_object(pairs):
    row = dict(pairs)
    if len(row) != len(pairs):
        raise ValueError("duplicate journal field")
    return row


def parse_journal(output, user, start, end, status):
    if not output or output.strip() in (b"", b"-- No entries --"):
        return [], "unavailable" if output is not None else status
    lines = output.split(b"\n")
    tail = lines.pop()
    limited = status == "limited" or len(lines) >= JOURNAL_ROWS
    partial = status == "partial" or bool(tail)
    events = []
    for line in lines[:JOURNAL_ROWS]:
        try:
            row = json.loads(line, object_pairs_hook=journal_object)
            if (not isinstance(row, dict) or row.get("_UID") != "0" or row.get("_COMM") not in JOURNAL_COMMS or
                    not isinstance(row.get("MESSAGE"), str) or not isinstance(row.get("__REALTIME_TIMESTAMP"), str) or
                    not re.fullmatch(r"[0-9]{1,16}", row["__REALTIME_TIMESTAMP"])):
                raise ValueError("invalid journal row")
            stamp = int(row["__REALTIME_TIMESTAMP"])
            if stamp == end * 1000000:
                continue  # journalctl --until includes the boundary
            if not start * 1000000 <= stamp < end * 1000000:
                raise ValueError("invalid timestamp")
            event, uncertain = journal_event(row["MESSAGE"], user)
            partial = partial or uncertain
            if event is not None:
                events.append(dict(event, time_us=stamp))
        except (ValueError, RecursionError):
            partial = True
    events.sort(key=lambda event: event["time_us"], reverse=True)
    limited = limited or len(events) > JOURNAL_EVENTS
    return events[:JOURNAL_EVENTS], "limited" if limited else "partial" if partial else "read"


def collect_journal(user, hours):
    try:
        end = int(time.time())
    except (ValueError, OverflowError, OSError):
        end = 0
    if not 946684800 <= end <= 4102444800:
        return dict(hours=hours, end_s=None, status="invalid", events=[])
    report = dict(hours=hours, end_s=end, status="unavailable", events=[])
    status = trusted_executable("/usr/bin/journalctl")
    if status != "ok":
        if status == "unsafe":
            report["status"] = status
        return report
    start = end - hours * 3600
    output, status = journal_command(["/usr/bin/journalctl", "--no-pager", "--output=json",
                                      "--output-fields=MESSAGE,_COMM,_UID", "--reverse", "--lines=" + str(JOURNAL_ROWS),
                                      "--since=@" + str(start), "--until=@" + str(end), "_UID=0"] +
                                     ["_COMM=" + comm for comm in JOURNAL_COMMS])
    report["events"], report["status"] = parse_journal(output, user, start, end, status)
    return report


def collect(check_root=False, check_sudo=False, check_accounts=False, compare_address=False, compare_address_sudo=False,
            journal_hours=None, manual=None):
    if journal_hours is not None and (type(journal_hours) is not int or journal_hours not in JOURNAL_HOURS):
        raise ValueError("invalid journal period")
    uid = os.getuid()
    primary_gid = os.getgid()
    if os.geteuid() != uid or os.getegid() != primary_gid:
        raise ValueError("unexpected effective identity")
    account = pwd.getpwuid(uid)
    user = account.pw_name
    if not valid_name(user):
        raise ValueError("invalid account name")
    # sshd supplies the login name and home. A UID may have multiple passwd
    # entries, so do not scan the first getpwuid entry if the login disagrees.
    if (os.environ.get("USER") != user or os.environ.get("LOGNAME") != user or
            os.environ.get("HOME") != account.pw_dir):
        raise ValueError("ambiguous login identity")
    groups = set()
    gids = [primary_gid] + sorted(set(os.getgroups()) - {primary_gid})
    if len(gids) > 65537:
        raise ValueError("unexpected group count")
    # A primary GID changed since login makes the session's groups incomplete
    # evidence for sshd's current account rules.
    groups_complete = primary_gid == account.pw_gid and len(gids) <= GROUP_LIMIT
    for gid in gids[:GROUP_LIMIT]:
        try:
            name = grp.getgrgid(gid).gr_name
            if valid_name(name) and name not in groups:
                groups.add(name)
            else:
                groups_complete = False
        except (KeyError, OSError):
            groups_complete = False
    report = dict(user=user, uid=uid, groups=sorted(groups),
                  session_groups=dict(complete=groups_complete, gid_zero=0 in gids, count=len(gids)))
    read_keys(account.pw_dir, uid, report)
    connection = os.environ.get("SSH_CONNECTION", "")
    key_files = []
    report["policy"], gap = collect_policy(uid, user, account.pw_dir, connection,
                                           report["groups"] if groups_complete else None, key_files=key_files)
    if gap is not None:
        report["policy_gap"] = gap
    if check_root:
        report["root_policy"] = collect_root_policy(uid, connection, report["policy"])
    if check_sudo or manual:
        report["policy"], gap, report["sudo_policy"] = collect_sudo_policy(
            uid, user, account.pw_dir, connection,
            report["groups"] if groups_complete else None, report["policy"], gap, key_files=key_files, manual=manual)
        if gap is None:
            report.pop("policy_gap", None)
    policy = report["policy"]
    if compare_address:
        report["address_probe"] = collect_address_probe(
            uid, user, account.pw_dir, connection, report["groups"] if groups_complete else None,
            policy, gap, report.get("sudo_policy"), compare_address_sudo)
    if uid > 0 and gap is None and policy and policy["authorized_file"] == "other":
        details = policy["details"]
        if (details["source"] in ("sshd_t", "sshd_g") and
                re.fullmatch(r"[a-f0-9]{64}", details["restrictions"]["context_id"] or "")):
            extra = read_extra_keys(key_files, account.pw_dir, uid, user)
            if extra is not None:
                report["extra_keys"] = extra
    # who has no username filter; discard every other account locally. last can
    # filter by username itself; both return only validated fields for this account.
    report["sessions"], who_quality = collect_sessions(user)
    report["recent"], last_quality = parse_sessions(run_command([
        "/usr/bin/last", "-i", "-w", "--time-format", "iso", "-n", str(SESSION_LIMIT + 1), "--", user
    ]), user, True)
    report["login_quality"] = dict(who=who_quality, last=last_quality)
    if check_accounts:
        report["accounts"] = collect_accounts()
    if journal_hours is not None:
        report["ssh_journal"] = collect_journal(user, journal_hours)
    return report


def encode_base_report(report, limit):
    encoded = json.dumps(report, separators=(",", ":"), ensure_ascii=True)
    remaining = len(encoded) + 1 - limit
    if remaining > 0 and "policy_gap" in report:
        report = report.copy()
        del report["policy_gap"]
        encoded = json.dumps(report, separators=(",", ":"), ensure_ascii=True)
        remaining = len(encoded) + 1 - limit
    policy = report.get("policy")
    if remaining > 0 and policy and "login_rules" in policy["details"]:
        # Optional summaries cannot displace existing key details or root policy.
        details = policy["details"].copy()
        del details["login_rules"]
        report = dict(report, policy=dict(policy, details=details))
        encoded = json.dumps(report, separators=(",", ":"), ensure_ascii=True)
        remaining = len(encoded) + 1 - limit
    root_policy = None
    if remaining > 0 and "root_policy" in report:
        # The optional simulation must not displace any account key details.
        report = report.copy()
        root_policy = report.pop("root_policy")
        encoded = json.dumps(report, separators=(",", ":"), ensure_ascii=True)
        remaining = len(encoded) + 1 - limit
    if remaining > 0:
        # Drop option details from the end of the report until it fits. The
        # fingerprint scan retains its original completeness and row order.
        for key in reversed(report["keys"]):
            options = key["options"]
            if options:
                remaining -= len(json.dumps(options, separators=(",", ":"), ensure_ascii=True)) - len("null")
                key["options"] = None
                if remaining <= 0:
                    break
        encoded = json.dumps(report, separators=(",", ":"), ensure_ascii=True)
        if root_policy is not None:
            candidate = json.dumps(dict(report, root_policy=root_policy), separators=(",", ":"), ensure_ascii=True)
            if len(candidate) + 1 <= limit:
                encoded = candidate
    if len(encoded.encode("ascii")) + 1 > limit:
        raise ValueError("report is too large")
    return encoded


def encode_core_report(report, limit):
    if "extra_keys" not in report:
        return encode_base_report(report, limit)
    base = report.copy()
    extra = base.pop("extra_keys")

    def suffix(files, skipped):
        return ',"extra_keys":' + json.dumps(dict(files=files, skipped=skipped), separators=(",", ":"), ensure_ascii=True)

    # Extras use only the space remaining after the original report. Reserve
    # just the empty marker if necessary so lost files remain explicit.
    encoded = encode_base_report(dict(base, keys=[key.copy() for key in base["keys"]]), limit)
    marker = suffix([], True)
    if len(encoded) + len(marker) + 1 > limit:
        encoded = encode_base_report(base, limit - len(marker))
    available = limit - len(encoded) - 1
    files = []
    skipped = extra["skipped"]
    for file in extra["files"]:
        candidate = dict(file, keys=[key.copy() for key in file["keys"]])
        excess = len(suffix(files + [candidate], skipped)) - available
        for key in reversed(candidate["keys"]):
            if excess <= 0:
                break
            if key["options"]:
                excess -= len(json.dumps(key["options"], separators=(",", ":"), ensure_ascii=True)) - len("null")
                key["options"] = None
        if excess > 0:
            skipped = True
        else:
            files.append(candidate)
    return encoded[:-1] + suffix(files, skipped) + "}"


def encode_accounts_report(report, limit):
    if "accounts" not in report:
        return encode_core_report(report, limit)
    base = report.copy()
    accounts = base.pop("accounts")

    def suffix(value):
        return ',"accounts":' + json.dumps(value, separators=(",", ":"), ensure_ascii=True)

    marker = dict(accounts, status="partial" if accounts["users"] else accounts["status"], users=[])
    encoded = encode_core_report(dict(base, keys=[key.copy() for key in base["keys"]]), limit)
    if len(encoded) + len(suffix(marker)) + 1 > limit:
        encoded = encode_core_report(base, limit - len(suffix(marker)))
    available = limit - len(encoded) - 1
    details = suffix(accounts)
    if len(details) > available:
        # Keep whole records, and expose any omitted accounts explicitly.
        used = len(suffix(marker))
        for user in sorted(accounts["users"], key=lambda user: user["uid"] != 0):
            size = len(json.dumps(user, separators=(",", ":"), ensure_ascii=True))
            if marker["users"]:
                size += 1
            if used + size > available:
                continue
            marker["users"].append(user)
            used += size
        details = suffix(marker)
    return encoded[:-1] + details + "}"


def encode_address_report(report, limit):
    if "address_probe" not in report:
        return encode_accounts_report(report, limit)
    base = report.copy()
    probe = base.pop("address_probe")
    encoded = encode_accounts_report(dict(base, keys=[key.copy() for key in base["keys"]]), limit)
    detail = ',"address_probe":' + json.dumps(probe, separators=(",", ":"), ensure_ascii=True)
    if len(encoded) + len(detail) + 1 > limit:
        detail = ',"address_probe":{"status":"limit"}'
        if len(encoded) + len(detail) + 1 > limit:
            # Keep the already included root marker even if reserving the
            # small probe marker requires shortening earlier details.
            if "root_policy" in json.loads(encoded):
                detail += ',"root_policy":' + json.dumps(base.pop("root_policy"),
                                                         separators=(",", ":"), ensure_ascii=True)
            encoded = encode_accounts_report(base, limit - len(detail))
    return encoded[:-1] + detail + "}"


def encode_report(report):
    if "ssh_journal" not in report:
        return encode_address_report(report, OUTPUT_LIMIT)
    base = dict(report, keys=[key.copy() for key in report["keys"]])
    journal = base.pop("ssh_journal")
    encoded = encode_address_report(base, OUTPUT_LIMIT)
    baseline = json.loads(encoded)
    journal = dict(journal, events=list(journal["events"]))

    def suffix(fields):
        return "," + json.dumps(fields, separators=(",", ":"), ensure_ascii=True)[1:-1]

    fields = dict(ssh_journal=journal)
    for name in ("root_policy", "policy_gap"):
        if name in report and name not in baseline:
            fields[name] = report[name]
    while journal["events"] and len(encoded) + len(suffix(fields)) + 1 > OUTPUT_LIMIT:
        journal["events"].pop()
        journal["status"] = "limited"
    detail = suffix(fields)
    if len(encoded) + len(detail) + 1 > OUTPUT_LIMIT:
        # Reserve the empty journal marker and retain the other requested markers.
        # Apply the existing key and account detail limits to the baseline.
        for name in ("root_policy", "policy_gap", "address_probe"):
            if name in baseline:
                fields[name] = baseline.pop(name)
        detail = suffix(fields)
        encoded = encode_accounts_report(baseline, OUTPUT_LIMIT - len(detail))
    return encoded[:-1] + detail + "}"


def main():
    args = sys.argv[1:]
    manual = args.pop()[9:] if args and re.fullmatch(r"--manual-[0-9a-f]{32}", args[-1]) else None
    journal_hours = {"--journal-1h": 1, "--journal-24h": 24, "--journal-168h": 168}.get(args[-1] if args else "")
    if journal_hours is not None:
        args = args[:-1]
    base = args[:-1]
    compare_sudo = args[-1:] == ["--compare-address-sudo"]
    compare_address = (
        (compare_sudo or args[-1:] == ["--compare-address"]) and
        base == [flag for flag in ("--root-policy", "--sudo-policy", "--accounts") if flag in base] and
        (not compare_sudo or "--sudo-policy" in base))
    if compare_address:
        args = base
    check_accounts = args[-1:] == ["--accounts"] and args[:-1] in (
        [], ["--root-policy"], ["--sudo-policy"], ["--root-policy", "--sudo-policy"])
    if check_accounts:
        args = args[:-1]
    kwargs = dict(check_root=args in (["--root-policy"], ["--root-policy", "--sudo-policy"]))
    if args in (["--sudo-policy"], ["--root-policy", "--sudo-policy"]):
        kwargs["check_sudo"] = True
    if check_accounts:
        kwargs["check_accounts"] = True
    if compare_address:
        kwargs["compare_address"] = True
        if compare_sudo:
            kwargs["compare_address_sudo"] = True
    if journal_hours is not None and args in (
            [], ["--root-policy"], ["--sudo-policy"], ["--root-policy", "--sudo-policy"]):
        kwargs["journal_hours"] = journal_hours
    if manual:
        if compare_address or args not in ([], ["--root-policy"]):
            raise ValueError("invalid options")
        kwargs["manual"] = manual
    print(encode_report(collect(**kwargs)))


if __name__ == "__main__":
    try:
        main()
    except Exception:
        # Fail without printing paths, environment data, or command output.
        raise SystemExit(1)
