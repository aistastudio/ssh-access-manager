"""One-use SSH addition for the disposable Debian install fixture."""

import base64
from contextlib import contextmanager
import fcntl
import hashlib
import json
import os
from pathlib import Path
import pwd
import re
import select
import signal
import stat
import sys
import tempfile
import time


CONTROL = Path("/run/receipt-interruption")
ENTRY = CONTROL / "apply.py"
FIXTURE = Path("/fixture-data")
HOME = Path("/home/tester")
TARGET = HOME / ".ssh/authorized_keys"
OPERATIONS = Path("/var/lib/ssh-access/operations")
LOOPBACK = "127.0.0.1"
RECOVERY_CUTS = ("after", "conflict", "lost", "version")
PUBLICATION_CUTS = ("published", "substituted", "modified", "unlogged")
CUTS = ("before", *RECOVERY_CUTS, *PUBLICATION_CUTS)
HASH = r"[0-9a-f]{64}"
FILE_LIMIT = 1024 * 1024
INPUT_TIMEOUT = 15
BASELINE_EDIT = b"# independent fixture edit"
LATER_EDIT = b"# independent fixture edit after interrupted operation\n"
CONFLICT_EDIT = b"# independent fixture edit before marker recovery\n"
PUBLICATION_EDIT = b"# independent fixture edit after marker publication\n"
WRONG_REQUEST = 20
ALREADY_FINISHED = 21
MISSING_JOURNAL = 22
FILE_CONFLICT = 23
MARKER_CONFLICT = 24
READY = (b"started", b"ready")
REPLACED = (*READY, b"authorized", b"cut")
DISCONNECTED = (b"eof", b"hangup")
MARKER_FIELDS = {
    "version", "operation", "plan_digest", "account", "host", "port",
    "host_fingerprint", "started_at_ms", "updated_at_ms", "phase",
}


def require(condition, detail):
    if not condition:
        raise ValueError(detail)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def json_bytes(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode("ascii") + b"\n"


def unique_fields(pairs):
    fields = dict(pairs)
    require(len(fields) == len(pairs), "duplicate marker field")
    return fields


def identity(entry):
    return [entry.st_dev, entry.st_ino, entry.st_uid, entry.st_gid, entry.st_mode,
            entry.st_nlink, entry.st_size, entry.st_mtime_ns, entry.st_ctime_ns]


def checked(entry, owner, mode, *, directory=False):
    kind = stat.S_ISDIR if directory else stat.S_ISREG
    require(kind(entry.st_mode) and entry.st_uid == owner and stat.S_IMODE(entry.st_mode) == mode,
            "unexpected fixture owner, mode or type")
    require(directory or entry.st_nlink == 1, "unexpected fixture hard link")


def read_file(path, owner, mode, limit, *, no_atime=True):
    expected = path.lstat()
    checked(expected, owner, mode)
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
    if no_atime:
        flags |= os.O_NOATIME
    with os.fdopen(os.open(path, flags), "rb") as stream:
        require(identity(os.fstat(stream.fileno())) == identity(expected), "fixture file changed")
        data = stream.read(limit + 1)
        require(identity(os.fstat(stream.fileno())) == identity(expected), "fixture file changed")
    require(len(data) == expected.st_size and len(data) <= limit, "unexpected fixture file size")
    return data, identity(expected)


def exclusive(path, data, mode, owner=None):
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
    with os.fdopen(os.open(path, flags, mode), "wb") as stream:
        if owner is not None:
            os.fchown(stream.fileno(), *owner)
        stream.write(data)
        stream.flush()
        os.fsync(stream.fileno())


@contextmanager
def directory_fd(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        yield fd
    finally:
        os.close(fd)


@contextmanager
def staged_file(path, data, mode, *, owner=None):
    with tempfile.NamedTemporaryFile(dir=path.parent, prefix=".receipt-", delete=False) as stream:
        pending = Path(stream.name)
        try:
            if owner is not None:
                os.fchown(stream.fileno(), *owner)
            os.fchmod(stream.fileno(), mode)
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
            yield pending
        finally:
            pending.unlink(missing_ok=True)


def publish_staged(pending, path):
    os.replace(pending, path)
    with directory_fd(path.parent) as fd:
        os.fsync(fd)


def atomic_replace(path, data, mode, verify, *, owner=None):
    with staged_file(path, data, mode, owner=owner) as pending:
        verify()
        publish_staged(pending, path)


def fixture_account():
    require(sys.platform == "linux" and sys.argv[0] == str(ENTRY), "requires the Debian SSH fixture")
    docker = Path("/.dockerenv").lstat()
    require(stat.S_ISREG(docker.st_mode) and docker.st_uid == 0 and Path("/etc/debian_version").is_file(),
            "requires the Debian SSH fixture")
    checked(Path("/fixture").lstat(), 0, 0o644)
    checked(FIXTURE.lstat(), 0, 0o700, directory=True)
    checked(CONTROL.lstat(), 0, 0o755, directory=True)
    checked(ENTRY.lstat(), 0, 0o644)
    account = pwd.getpwnam("tester")
    require(account.pw_uid != 0 and account.pw_dir == str(HOME), "unexpected fixture account")
    return account


def target(account):
    home = HOME.lstat()
    require(stat.S_ISDIR(home.st_mode) and home.st_uid == account.pw_uid and not home.st_mode & 0o022,
            "unexpected fixture home")
    checked(TARGET.parent.lstat(), account.pw_uid, 0o700, directory=True)
    data, entry = read_file(TARGET, account.pw_uid, 0o600, FILE_LIMIT)
    require(entry[3] == account.pw_gid and b"\x00" not in data and not os.listxattr(TARGET),
            "unexpected fixture key file attributes")
    return data, entry


def proposed(data, line):
    require(line.split(b" ")[1] not in data.split(), "candidate is already in the fixture key file")
    # Match the access preview's separator and final newline exactly.
    separator = b"\n" if data and not data.endswith(b"\n") else b""
    return data + separator + line + b"\n"


def ed25519_line(value):
    line = value.encode("ascii")
    require(re.fullmatch(rb"ssh-ed25519 [A-Za-z0-9+/]{68}", line), "expected a bare Ed25519 public key")
    encoded = line.split(b" ")[1]
    blob = base64.b64decode(encoded, validate=True)
    require(len(blob) == 51 and blob.startswith(b"\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20"),
            "invalid Ed25519 public key")
    return line


def marker_directory(account, *, create=False):
    parent = OPERATIONS / str(account.pw_uid)
    for path in (OPERATIONS.parent, OPERATIONS, parent):
        if create:
            path.mkdir(mode=0o755, exist_ok=True)
        checked(path.lstat(), 0, 0o755, directory=True)
    return parent


def marker_path(account, record, *, create=False):
    require(re.fullmatch(HASH, record["operation"]), "invalid marker operation")
    return marker_directory(account, create=create) / (record["operation"] + ".json")


def plan_path(cut):
    return CONTROL / (cut + ".plan")


def log_path(cut):
    return CONTROL / (cut + ".events")


def finish_path(cut):
    return CONTROL / (cut + ".finished")


def journal_directory(cut):
    return CONTROL / (cut + ".recovery")


def journal_path(cut):
    return journal_directory(cut) / "journal"


def read_plan(cut):
    return read_file(plan_path(cut), 0, 0o644, 4096, no_atime=os.getuid() == 0)


def load_plan(cut):
    return json.loads(read_plan(cut)[0], object_pairs_hook=unique_fields)


def valid_time(value):
    return type(value) is int and 0 <= value < 2**64


def prepare(account, cut, raw_marker, original, desired, candidate):
    require(not plan_path(cut).exists(), "interruption already prepared")
    require(len(raw_marker) <= 4096, "fixture marker exceeds size limit")
    marker = json.loads(raw_marker, object_pairs_hook=unique_fields)
    require(isinstance(marker, dict) and set(marker) == MARKER_FIELDS, "invalid fixture marker fields")
    pin = read_file(FIXTURE / "pin", 0, 0o600, 128)[0].decode("ascii").strip()
    require(type(marker["version"]) is int and marker["version"] == 1 and marker["phase"] == "pending"
            and marker["account"] == "tester" and marker["host"] == LOOPBACK
            and marker["host_fingerprint"] == pin
            and type(marker["port"]) is int and 1 <= marker["port"] <= 65535,
            "marker does not bind to the fixture endpoint")
    require(all(isinstance(marker[name], str) and re.fullmatch(HASH, marker[name])
                for name in ("operation", "plan_digest")), "invalid marker digest")
    require(valid_time(marker["started_at_ms"]) and valid_time(marker["updated_at_ms"])
            and marker["updated_at_ms"] == marker["started_at_ms"], "invalid pending marker times")
    require(re.fullmatch(HASH, original) and re.fullmatch(HASH, desired), "invalid file digest")
    data, entry = target(account)
    line = ed25519_line(candidate)
    expected = proposed(data, line)
    require(BASELINE_EDIT in data.splitlines(), "baseline independent edit is missing")
    require(sha(data) == original and len(expected) <= FILE_LIMIT and sha(expected) == desired,
            "preview digest does not match the fixture bytes")
    if cut == "after":
        before = load_plan("before")
        before_events, _ = events(account, "before")
        require(finish_path("before").is_file() and len(before_events) == len(READY) + 1
                and before_events[-1] in DISCONNECTED
                and marker["operation"] != before["marker"]["operation"]
                and original == before["original"] and entry == before["original_entry"],
                "the before-boundary fixture is incomplete or reused")
    elif cut in ("conflict", "lost"):
        previous, comment = ("after", LATER_EDIT) if cut == "conflict" else ("conflict", CONFLICT_EDIT)
        previous_plan = load_plan(previous)
        require(data.endswith(comment) and sha(data[:-len(comment)]) == previous_plan["desired"],
                "expected the independent edit from the previous interruption")
    elif cut == "version":
        lost = load_plan("lost")
        lost_marker = lost["marker"]
        checked(journal_directory("lost").lstat(), 0, 0o700, directory=True)
        require(not journal_path("lost").exists() and not finish_path("lost").exists()
                and original == lost["desired"] and entry[:2] != lost["original_entry"][:2],
                "expected the prior replacement with a lost journal")
        pending_marker(marker_path(account, lost_marker), lost_marker)
    path = marker_path(account, marker, create=True)
    exclusive(path, json_bytes(marker), 0o644)
    exclusive(log_path(cut), b"", 0o600, (account.pw_uid, account.pw_gid))
    # The login can see a plan only after its marker and ledger exist.
    exclusive(plan_path(cut), json_bytes(dict(marker=marker, original=original,
                                              original_entry=entry, desired=desired, line=candidate)), 0o644)


def append(fd, data):
    require(os.write(fd, data) == len(data), "short fixture write")
    os.fsync(fd)


def log_event(fd, event):
    fcntl.flock(fd, fcntl.LOCK_EX)
    try:
        append(fd, event + b"\n")
    finally:
        fcntl.flock(fd, fcntl.LOCK_UN)


class Hangup(Exception):
    pass


def ssh_hangup(_signal, _frame):
    raise Hangup


def read_input(size):
    deadline = time.monotonic() + INPUT_TIMEOUT
    data = b""
    while len(data) < size:
        remaining = max(0, deadline - time.monotonic())
        require(select.select([0], [], [], remaining)[0], "fixture SSH input timed out")
        chunk = os.read(0, size - len(data))
        if not chunk:
            break
        data += chunk
    return data


def await_input(fd, boundary):
    log_event(fd, boundary.lower())
    old_handler = signal.signal(signal.SIGHUP, ssh_hangup)
    try:
        print(boundary.decode("ascii"), flush=True)
        received = read_input(1)
    except Hangup:
        log_event(fd, b"hangup")
        return b""
    finally:
        signal.signal(signal.SIGHUP, old_handler)
    if not received:
        log_event(fd, b"eof")
    return received


def remote(account):
    require((os.getuid(), os.geteuid(), os.getgid(), os.getegid()) ==
            (account.pw_uid, account.pw_uid, account.pw_gid, account.pw_gid), "requires fixture tester")
    require(re.fullmatch(r"127\.0\.0\.1 [0-9]{1,5} 127\.0\.0\.1 2222",
                         os.environ.get("SSH_CONNECTION", ""))
            and "SSH_TTY" not in os.environ and not os.isatty(0), "requires the fixture SSH session")
    operation = read_input(65)
    require(re.fullmatch(rb"[0-9a-f]{64}\n", operation), "invalid fixture SSH operation")
    matches = []
    for cut in CUTS:
        if plan_path(cut).is_file():
            plan = load_plan(cut)
            if operation == plan["marker"]["operation"].encode("ascii") + b"\n":
                matches.append((cut, plan))
    require(len(matches) == 1, "fixture SSH operation is not uniquely prepared")
    cut, plan = matches[0]
    path = log_path(cut)
    fd = os.open(path, os.O_WRONLY | os.O_APPEND | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        log_entry = os.fstat(fd)
        checked(log_entry, account.pw_uid, 0o600)
        if log_entry.st_size != 0:
            append(fd, b"replayed\n")
            raise ValueError("interruption SSH command was already used")
        append(fd, b"started\n")
        fcntl.flock(fd, fcntl.LOCK_UN)

        def verify_original():
            data, entry = target(account)
            require(sha(data) == plan["original"] and entry == plan["original_entry"],
                    "original fixture file changed before replacement")
            return data

        updated = proposed(verify_original(), ed25519_line(plan["line"]))
        require(sha(updated) == plan["desired"], "fixture proposal changed before replacement")
        # All cuts run the same operation. The harness kills this session
        # while stdin is open, either before authorizing the write or after
        # the completed replacement notification.
        received = await_input(fd, b"READY")
        if not received:
            return
        require(received == b"1", "invalid fixture write authorization")
        log_event(fd, b"authorized")
        atomic_replace(TARGET, updated, 0o600, verify_original)
        if await_input(fd, b"CUT"):
            log_event(fd, b"ack")
            raise ValueError("the interrupted replacement was unexpectedly acknowledged")
    finally:
        os.close(fd)


def events(account, cut):
    path = log_path(cut)
    # Read under the event writer's lock and omit access times from the witness.
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NOATIME | os.O_NONBLOCK
    with os.fdopen(os.open(path, flags), "rb") as stream:
        fcntl.flock(stream, fcntl.LOCK_SH)
        checked(os.fstat(stream.fileno()), account.pw_uid, 0o600)
        entry = identity(os.fstat(stream.fileno()))
        raw = stream.read(129)
    found = tuple(raw.splitlines())
    valid = (found == REPLACED[:len(found)]
             or (found and found[-1] in DISCONNECTED and found[:-1] in (READY, REPLACED)))
    require(valid and raw == b"".join(event + b"\n" for event in found),
            "invalid or replayed fixture SSH attempt")
    return found, [entry, sha(raw)]


def update_time(record, now):
    require(re.fullmatch(r"[0-9]{1,20}", now) and valid_time(int(now))
            and int(now) >= record["started_at_ms"], "invalid marker update time")
    return int(now)


def wait_for_disconnect(account, cut, boundary):
    deadline = time.monotonic() + 10
    while True:
        observed, _ = events(account, cut)
        if observed and observed[-1] in DISCONNECTED:
            break
        require(time.monotonic() < deadline, "SSH session did not disconnect at the cut")
        time.sleep(0.02)
    require(observed[:-1] == boundary, "SSH disconnected at the wrong boundary")


def pending_marker(path, record):
    data, entry = read_file(path, 0, 0o644, 4096)
    require(data == json_bytes(record), "pending fixture marker changed")
    return [entry, sha(data)]


def publish(account, cut, record, phase, now, *, expected_marker=None, expected_target=None):
    path = marker_path(account, record)

    def verify():
        marker = pending_marker(path, record)
        require(expected_marker is None or marker == expected_marker, "pending fixture marker changed")
        if expected_target is not None:
            verify_replaced_file(account, expected_target)

    current = json_bytes(dict(record, phase=phase, updated_at_ms=now))
    atomic_replace(path, current, 0o644, verify)
    exclusive(finish_path(cut), current, 0o644)


def finish_before(account, now):
    cut = "before"
    require(not finish_path(cut).exists(), "interruption already finalized")
    plan = load_plan(cut)
    record = plan["marker"]
    now = update_time(record, now)
    wait_for_disconnect(account, cut, READY)
    data, entry = target(account)
    require(sha(data) == plan["original"] and entry == plan["original_entry"],
            "unexpected key file after interruption")
    publish(account, cut, record, "pending", now)


def plan_and_witness(cut):
    data, entry = read_plan(cut)
    plan = json.loads(data, object_pairs_hook=unique_fields)
    return plan, [entry, sha(data)]


def requested_plan(cut, operation, digest):
    plan, witness = plan_and_witness(cut)
    record = plan["marker"]
    if (operation, digest) != (record["operation"], record["plan_digest"]):
        raise SystemExit(WRONG_REQUEST)
    return plan, witness


def interruption_evidence(account, cut, plan, plan_witness):
    observed, ledger = events(account, cut)
    require(observed[:-1] == REPLACED and observed[-1] in DISCONNECTED,
            "SSH did not disconnect after replacement")
    record = plan["marker"]
    return dict(version=1, cut=cut, operation=record["operation"], plan_digest=record["plan_digest"],
                plan=plan_witness, ledger=ledger)


def recovery_evidence(account, cut, plan, plan_witness):
    evidence = interruption_evidence(account, cut, plan, plan_witness)
    record = plan["marker"]
    evidence["marker"] = pending_marker(marker_path(account, record), record)
    return evidence


def read_journal(cut):
    checked(journal_directory(cut).lstat(), 0, 0o700, directory=True)
    data, _ = read_file(journal_path(cut), 0, 0o600, 4096)
    return json.loads(data, object_pairs_hook=unique_fields)


def replacement_witness(account, plan):
    data, entry = target(account)
    require(sha(data) == plan["desired"] and entry[:2] != plan["original_entry"][:2],
            "expected the replaced fixture key file")
    return [entry, sha(data)]


def write_journal(control_fd, cut, journal):
    # Keep the exclusive directory even when the journal is lost. No later
    # controller can recreate evidence after this one-use crash.
    directory = journal_directory(cut)
    directory.mkdir(mode=0o700)
    exclusive(journal_path(cut), json_bytes(journal), 0o600, (0, 0))
    with directory_fd(directory) as fd:
        os.fsync(fd)
    os.fsync(control_fd)


def crash(account, control_fd, cut, operation, digest):
    plan, plan_witness = requested_plan(cut, operation, digest)
    require(not journal_directory(cut).exists() and not finish_path(cut).exists(),
            "interruption crash was already used")
    wait_for_disconnect(account, cut, REPLACED)
    journal = recovery_evidence(account, cut, plan, plan_witness)
    journal["target"] = replacement_witness(account, plan)
    write_journal(control_fd, cut, journal)
    os.kill(os.getpid(), signal.SIGKILL)


def verify_replaced_file(account, expected):
    try:
        data, entry = target(account)
    except (OSError, ValueError):
        raise SystemExit(FILE_CONFLICT) from None
    if [entry, sha(data)] != expected:
        raise SystemExit(FILE_CONFLICT)
    return data, entry


def recover(account, control_fd, cut, operation, digest, now):
    plan, plan_witness = requested_plan(cut, operation, digest)
    if finish_path(cut).exists():
        raise SystemExit(ALREADY_FINISHED)
    try:
        journal = read_journal(cut)
    except FileNotFoundError:
        raise SystemExit(MISSING_JOURNAL) from None
    target_witness = journal.pop("target")
    require(journal == recovery_evidence(account, cut, plan, plan_witness),
            "fixture recovery evidence changed")
    target_entry, target_digest = target_witness
    require(target_digest == plan["desired"] and target_entry[:2] != plan["original_entry"][:2],
            "fixture journal does not describe the planned replacement")
    record = plan["marker"]
    now = update_time(record, now)
    verify_replaced_file(account, target_witness)
    publish(account, cut, record, "committed", now, expected_marker=journal["marker"],
            expected_target=target_witness)
    os.fsync(control_fd)


def crash_after_publication(account, control_fd, cut, operation, digest, now):
    require(not journal_directory(cut).exists() and not finish_path(cut).exists(),
            "interruption crash was already used")
    plan, plan_witness = requested_plan(cut, operation, digest)
    record = plan["marker"]
    current = json_bytes(dict(record, phase="committed", updated_at_ms=update_time(record, now)))
    path = marker_path(account, record)
    wait_for_disconnect(account, cut, REPLACED)
    evidence = recovery_evidence(account, cut, plan, plan_witness)
    expected_target = replacement_witness(account, plan)
    with staged_file(path, current, 0o644) as pending:
        staged_bytes, staged_entry = read_file(pending, 0, 0o644, 4096)
        require(staged_bytes == current, "staged fixture marker changed")
        journal = dict(evidence, target=expected_target, committed_bytes=current.decode("ascii"),
                       staged_entry=staged_entry)
        write_journal(control_fd, cut, journal)
        require(evidence == recovery_evidence(account, cut, plan, plan_witness),
                "fixture publication evidence changed")
        verify_replaced_file(account, expected_target)
        publish_staged(pending, path)
        os.kill(os.getpid(), signal.SIGKILL)


def read_publication(account, cut, plan, plan_witness):
    try:
        journal = read_journal(cut)
    except FileNotFoundError:
        raise SystemExit(MISSING_JOURNAL) from None
    require(isinstance(journal, dict), "invalid fixture publication journal")
    current = journal.pop("committed_bytes").encode("ascii")
    staged_entry = journal.pop("staged_entry")
    target_witness = journal.pop("target")
    pending_entry, pending_digest = journal.pop("marker")
    require(journal == interruption_evidence(account, cut, plan, plan_witness),
            "fixture publication evidence changed")
    record = plan["marker"]
    committed = json.loads(current, object_pairs_hook=unique_fields)
    now = committed["updated_at_ms"]
    require(valid_time(now) and now >= record["started_at_ms"]
            and current == json_bytes(dict(record, phase="committed", updated_at_ms=now)),
            "fixture journal does not describe the committed marker")
    require(pending_digest == sha(json_bytes(record)) and staged_entry[:2] != pending_entry[:2],
            "fixture journal does not describe a marker replacement")
    target_entry, target_digest = target_witness
    require(target_digest == plan["desired"] and target_entry[:2] != plan["original_entry"][:2],
            "fixture journal does not describe the planned replacement")
    return current, staged_entry, target_witness


def verify_committed_marker(path, current, staged_entry):
    try:
        data, entry = read_file(path, 0, 0o644, 4096)
    except (OSError, ValueError):
        raise SystemExit(MARKER_CONFLICT) from None
    # Rename can advance ctime. The staged inode and its other metadata must
    # survive publication, including when a substitute has the same bytes.
    if data != current or entry[:-1] != staged_entry[:-1]:
        raise SystemExit(MARKER_CONFLICT)
    return entry


def reconcile_publication(account, control_fd, cut, operation, digest):
    plan, plan_witness = requested_plan(cut, operation, digest)
    if finish_path(cut).exists():
        raise SystemExit(ALREADY_FINISHED)
    current, staged_entry, target_witness = read_publication(account, cut, plan, plan_witness)
    verify_replaced_file(account, target_witness)
    verify_committed_marker(marker_path(account, plan["marker"]), current, staged_entry)
    exclusive(finish_path(cut), current, 0o644)
    os.fsync(control_fd)


def pending_publication(account, cut):
    require(not finish_path(cut).exists(), "interruption already finalized")
    plan, plan_witness = plan_and_witness(cut)
    current, staged_entry, target_witness = read_publication(account, cut, plan, plan_witness)
    return (marker_path(account, plan["marker"]), current, staged_entry,
            verify_replaced_file(account, target_witness))


def verify_pending_publication(account, cut):
    path, current, staged_entry, replaced_target = pending_publication(account, cut)
    verify_committed_marker(path, current, staged_entry)
    return replaced_target


def verify_finished_publication(account, cut):
    plan, plan_witness = plan_and_witness(cut)
    current, staged_entry, _ = read_publication(account, cut, plan, plan_witness)
    verify_committed_marker(marker_path(account, plan["marker"]), current, staged_entry)
    data, _ = read_file(finish_path(cut), 0, 0o644, 4096)
    require(data == current, "fixture publication finish record changed")


def substitute_marker(account, cut, *, foreign=False):
    path, current, staged_entry, _ = pending_publication(account, cut)
    if foreign:
        data, entry = read_file(path, 0, 0o644, 4096)
        require(data == current and entry[:2] != staged_entry[:2], "expected the byte-identical substitute")
        marker = json.loads(current)
        digest = "0" * 64 if marker["plan_digest"] != "0" * 64 else "1" * 64
        replacement = json_bytes(dict(marker, plan_digest=digest))
    else:
        entry = verify_committed_marker(path, current, staged_entry)
        replacement = current

    def verify():
        require(read_file(path, 0, 0o644, 4096) == (current, entry), "fixture marker changed")

    atomic_replace(path, replacement, 0o644, verify)
    data, replaced = read_file(path, 0, 0o644, 4096)
    require(data == replacement and replaced[:2] != entry[:2], "expected the replaced fixture marker")


def lose(cut):
    read_journal(cut)
    journal_path(cut).unlink()
    with directory_fd(journal_directory(cut)) as fd:
        os.fsync(fd)


def snapshot(account):
    def evidence(path, owner, mode):
        data, entry = read_file(path, owner, mode, FILE_LIMIT)
        return [entry, sha(data)]

    data, entry = target(account)
    state = [[entry, sha(data)]]
    for cut in CUTS:
        if not plan_path(cut).is_file():
            continue
        plan = load_plan(cut)
        _, ledger = events(account, cut)
        state.extend((evidence(plan_path(cut), 0, 0o644),
                      ledger,
                      evidence(marker_path(account, plan["marker"]), 0, 0o644)))
        if finish_path(cut).is_file():
            state.append(evidence(finish_path(cut), 0, 0o644))
        directory = journal_directory(cut)
        if directory.exists():
            directory_entry = directory.lstat()
            checked(directory_entry, 0, 0o700, directory=True)
            path = journal_path(cut)
            state.append([identity(directory_entry), evidence(path, 0, 0o600) if path.exists() else None])
    print(sha(json_bytes(state)))


def edit(account, cut):
    plan = load_plan(cut)
    if cut == "after":
        require(finish_path(cut).is_file(), "expected the finalized after-boundary marker")
        comment = LATER_EDIT
        data, entry = target(account)
    else:
        require(not finish_path(cut).exists(), "expected the pending conflict marker")
        comment = CONFLICT_EDIT
        data, entry = verify_replaced_file(account, read_journal(cut)["target"])
    require(sha(data) == plan["desired"] and data.endswith(b"\n"), "expected the replaced fixture key file")
    events(account, cut)
    append_external_edit(account, data, entry, comment)


def append_external_edit(account, data, entry, comment):
    fd = os.open(TARGET, os.O_WRONLY | os.O_APPEND | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        require(identity(os.fstat(fd)) == entry, "fixture key file changed before external edit")
        append(fd, comment)
    finally:
        os.close(fd)
    require(target(account)[0] == data + comment, "external edit changed key bytes")


def replace_version(account):
    cut = "version"
    require(not finish_path(cut).exists(), "expected the pending version marker")
    journal = read_journal(cut)
    expected = journal["target"]
    data, entry = verify_replaced_file(account, expected)
    atomic_replace(TARGET, data, 0o600, lambda: verify_replaced_file(account, expected),
                   owner=(account.pw_uid, account.pw_gid))
    replaced, replacement = target(account)
    require(replaced == data and replacement[:2] != entry[:2], "expected byte-identical external replacement")


def main(args):
    account = fixture_account()
    os.umask(0o022)
    if not args:
        remote(account)
        return
    require(os.getuid() == os.geteuid() == 0, "requires the fixture Docker controller")
    with directory_fd(CONTROL) as fd:
        fcntl.flock(fd, fcntl.LOCK_EX)
        action, *operands = args
        if action == "q_snapshot" and not operands:
            snapshot(account)
        elif action == "q_edit" and len(operands) == 1 and operands[0] in ("after", "conflict"):
            edit(account, *operands)
        elif action == "q_prepare" and len(operands) == 5 and operands[0] in CUTS:
            prepare(account, *operands)
        elif action == "q_finish" and len(operands) == 2 and operands[0] == "before":
            finish_before(account, operands[1])
        elif action == "r_crash" and len(operands) == 3 and operands[0] in RECOVERY_CUTS:
            crash(account, fd, *operands)
        elif action == "r_recover" and len(operands) == 4 and operands[0] in RECOVERY_CUTS:
            recover(account, fd, *operands)
        elif action == "r_lose" and operands == ["lost"]:
            lose(*operands)
        elif action == "r_replace" and operands == ["version"]:
            replace_version(account)
        elif action == "s_crash" and len(operands) == 4 and operands[0] in PUBLICATION_CUTS:
            crash_after_publication(account, fd, *operands)
        elif action == "s_reconcile" and len(operands) == 3 and operands[0] in PUBLICATION_CUTS:
            reconcile_publication(account, fd, *operands)
        elif action == "s_pending" and len(operands) == 1 and operands[0] in PUBLICATION_CUTS:
            verify_pending_publication(account, *operands)
        elif action == "s_finished" and operands == ["published"]:
            verify_finished_publication(account, *operands)
        elif action == "s_copy" and operands == ["substituted"]:
            substitute_marker(account, *operands)
        elif action == "s_foreign" and operands == ["substituted"]:
            substitute_marker(account, *operands, foreign=True)
        elif action == "s_edit" and operands == ["modified"]:
            data, entry = verify_pending_publication(account, *operands)
            append_external_edit(account, data, entry, PUBLICATION_EDIT)
        elif action == "s_lose" and operands == ["unlogged"]:
            verify_pending_publication(account, *operands)
            lose(*operands)
        else:
            raise ValueError("invalid interruption fixture action")


if __name__ == "__main__":
    try:
        main(sys.argv[1:])
    except (OSError, ValueError, KeyError) as error:
        sys.exit(f"receipt interruption fixture: {error}")
