"""Fixed helper sent over SSH. stdin is one bounded JSON request. No sudo."""
import base64
import fcntl
import hashlib
import json
import os
import shlex
import stat
import sys
import tempfile

LIMIT = 1024 * 1024
uid = os.getuid()
home = os.path.expanduser("~")
folder = os.path.join(home, ".ssh")
target = os.path.join(folder, "authorized_keys")


def check(st, directory):
    kind = stat.S_ISDIR if directory else stat.S_ISREG
    if not kind(st.st_mode) or st.st_uid != uid or st.st_mode & 0o022:
        raise ValueError("unsafe owner, mode or type")
    if not directory and st.st_nlink != 1:
        raise ValueError("multiple links")


def snapshot():
    check(os.lstat(home), True)
    try:
        directory = os.lstat(folder)
    except FileNotFoundError:
        return None, None, b""
    check(directory, True)
    try:
        metadata = os.lstat(target)
    except FileNotFoundError:
        return directory, None, b""
    check(metadata, False)
    with os.fdopen(os.open(target, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as stream:
        current = os.fstat(stream.fileno())
        check(current, False)
        data = stream.read(LIMIT + 1)
    if len(data) > LIMIT or b"\0" in data:
        raise ValueError("invalid size or format")
    return directory, current, data


def matches(data, blob):
    # A restricted entry must never silently become an unrestricted grant.
    for raw in data.splitlines():
        if raw.lstrip().startswith(b"#"):
            continue
        # Only the key field counts. Options can contain quoted spaces,
        # and a trailing comment may contain someone else's public key.
        tokens = shlex.shlex(raw.decode("utf-8", "surrogateescape"), posix=True)
        tokens.whitespace_split = True
        tokens.commenters = ""
        first = next(tokens, "")
        if not first:
            continue
        if not first.startswith(("ssh-", "ecdsa-", "sk-")):
            next(tokens, "")
        encoded = next(tokens, "")
        if encoded.rstrip("=") == blob.decode("ascii").rstrip("="):
            return True
    return False


def version(directory, metadata, data):
    def fields(st):
        return None if st is None else (st.st_dev, st.st_ino, st.st_uid, st.st_mode)
    return hashlib.sha256(repr((uid, home, fields(directory), fields(metadata))).encode() + data).hexdigest()


def run():
    request = json.loads(sys.stdin.buffer.read(32769))
    key = request["line"].encode()
    if not key or len(key) > 16384 or b"\n" in key or b"\r" in key:
        raise ValueError("invalid public line")
    blob = key.split()[1]
    base64.b64decode(blob, validate=True)
    expected = request["expected"]
    os.umask(0o077)
    check(os.lstat(home), True)
    # Lock the existing home directory even when .ssh is absent. Planning is read-only.
    lock = os.open(home, os.O_DIRECTORY | os.O_NOFOLLOW)
    fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    directory, meta, before = snapshot()
    digest = version(directory, meta, before)
    present = matches(before, blob)
    separator = bool(before and not before.endswith(b"\n"))
    result = dict(version=digest, present=present, mkdir=directory is None,
                  create=meta is None, separator=separator, written=False)
    if expected is None:
        return result
    if expected != digest:
        return dict(error="stale")
    if present:
        return result
    after = before + (b"\n" if separator else b"") + key + b"\n"
    if len(after) > LIMIT:
        raise ValueError("limit")
    if directory is None:
        os.mkdir(folder, 0o700)
        directory = os.lstat(folder)
        check(directory, True)
    baseline = version(directory, meta, before)
    fd, path = tempfile.mkstemp(dir=folder, prefix=".ssh-access-")
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(after)
            stream.flush()
            os.fsync(stream.fileno())
        if version(*snapshot()) != baseline:
            return dict(error="stale")
        if meta is None:
            os.link(path, target)
            os.unlink(path)
        else:
            os.replace(path, target)
        parent = os.open(folder, os.O_DIRECTORY | os.O_NOFOLLOW)
        os.fsync(parent)
        os.close(parent)
        if snapshot()[2] != after:
            return dict(error="unknown")
        result.update(written=True, present=True)
        return result
    finally:
        if os.path.exists(path):
            os.unlink(path)


try:
    print(json.dumps(run()))
except Exception:
    print(json.dumps(dict(error="failed")))
