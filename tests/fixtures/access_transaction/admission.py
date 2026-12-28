"""Read-only write admission for the ST-3.1d Docker acceptance fixture."""

import base64
from contextlib import ExitStack
import hashlib
import os
from pathlib import Path
import pwd

import access_preview as preview
import driver
import transaction


HOST = "127.0.0.1"
CONTEXT_FIELDS = {"host", "port", "user", "pin", "login", "candidate"}


def fixture_keys():
    if Path(__file__).parent != driver.LAB or os.geteuid() != 0:
        raise transaction.Unsafe
    try:
        driver.require_fixture()
    except SystemExit as error:
        raise transaction.Unsafe from error

    with ExitStack() as stack:
        directory = transaction.DirectoryPath(stack, [("fixture-data", 0, 0o755)])
        _, marker = transaction.inspect(directory.fd, "stage31b", 0, 0o444)
        if marker != transaction.MARKER:
            raise transaction.Unsafe
        fingerprints = {}
        candidate_line = None
        for field, name in (("pin", "host"), ("login", "login"), ("candidate", "candidate")):
            _, public = transaction.inspect(directory.fd, name + ".pub", 0)
            if public is None or len(public) > preview.LINE_LIMIT or len(public.splitlines()) != 1:
                raise transaction.Unsafe
            algorithm, encoded, *_ = public.strip().split(maxsplit=2)
            if algorithm != b"ssh-ed25519":
                raise transaction.Unsafe
            blob = base64.b64decode(encoded, validate=True)
            if base64.b64encode(blob) != encoded:
                raise transaction.Unsafe
            preview.public_identity(blob, algorithm)
            digest = base64.b64encode(hashlib.sha256(blob).digest()).decode("ascii")
            fingerprints[field] = "SHA256:" + digest.rstrip("=")
            if field == "candidate":
                candidate_line = (algorithm + b" " + encoded).decode("ascii")
        directory.identities()
    if len(set(fingerprints.values())) != len(fingerprints):
        raise transaction.Unsafe
    return fingerprints, candidate_line


def bind(plan, context, rust_digest):
    """Bind the trusted Rust reference to a single reviewed fixture addition."""
    if (not isinstance(plan, dict) or set(plan) != {"id", "line", "snapshot"}
            or not isinstance(context, dict) or set(context) != CONTEXT_FIELDS
            or not transaction.name_matches(rust_digest, transaction.VERSION)
            or context["host"] != HOST or type(context["port"]) is not int
            or context["port"] not in (2222, 2223) or context["user"] != transaction.ACCOUNT):
        raise transaction.Unsafe
    transaction.request_parts({"action": "apply", "plan": plan, "fault": ""})
    fingerprints, line = fixture_keys()
    if plan["line"] != line or any(context[field] != actual for field, actual in fingerprints.items()):
        raise transaction.Unsafe

    account = pwd.getpwnam(transaction.ACCOUNT)
    snapshot = plan["snapshot"]
    policy = preview.digest("observed-ssh-context", account.pw_name, account.pw_uid,
                            account.pw_dir, HOST, HOST, context["port"])
    if snapshot["source"] != HOST or snapshot["policy_version"] != policy:
        raise transaction.Unsafe
    return preview.sha(transaction.encoded({
        "schema": "ST-3.1d",
        "operation": "add_authorized_key",
        "target": str(driver.TARGET),
        "reference": {"id": plan["id"], "digest": rust_digest},
        "context": context,
        "plan": plan,
    }))


def review_target(plan):
    """Check the live path and version with the existing transaction readers."""
    account = pwd.getpwnam(transaction.ACCOUNT)
    uid, gid = account.pw_uid, account.pw_gid
    with ExitStack() as stack:
        target = transaction.DirectoryPath(stack, [
            ("home", 0, None), (transaction.ACCOUNT, uid, None), (".ssh", uid, 0o700),
        ])
        before = preview.observed(os.fstat(target.fd))
        revision, _ = transaction.inspect(target.fd, transaction.TARGET, uid)
        home, directory, data, content, metadata, desired = preview.snapshot(transaction.HOME, uid, gid)
        target.identities()
        if (preview.observed(os.fstat(target.fd)) != before
                or transaction.inspect(target.fd, transaction.TARGET, uid)[0] != revision
                or directory != preview.digest("directory", before, [])
                or content != (revision or {}).get("hash")
                or metadata != (None if revision is None else preview.digest("file", revision["stat"], []))):
            raise transaction.Unsafe

    raw = transaction.encoded({"account": transaction.ACCOUNT, "line": plan["line"], "nonce": transaction.NONCE})
    _, line, algorithm, identifier = preview.candidate(raw, transaction.NONCE)
    if preview.matches(data, algorithm, identifier):
        raise transaction.Unsafe
    separator = bool(data and not data.endswith(b"\n"))
    proposed = data + (b"\n" if separator else b"") + line + b"\n"
    group_ids = sorted(set(os.getgrouplist(account.pw_name, gid)) | {gid})
    groups = [(member, preview.group_name(member)) for member in group_ids]
    authorization = preview.digest("session-credentials", account.pw_name, uid, gid, account.pw_shell, gid, groups)
    return {
        "home_metadata": home,
        "directory_metadata": directory,
        "content": content,
        "metadata": metadata,
        "proposed_content": preview.sha(proposed),
        "proposed_metadata": desired,
        "separator": separator,
        "authorization_version": authorization,
    }


def decide(plan, context, rust_digest, expected_binding, fresh_snapshot):
    """Refuse before acquiring a write lock or reserving transaction state."""
    try:
        if (bind(plan, context, rust_digest) != expected_binding
                or not isinstance(fresh_snapshot, dict)
                or transaction.encoded(fresh_snapshot) != transaction.encoded(plan["snapshot"])):
            return "conflict"
        live = review_target(plan)
        if any(fresh_snapshot[field] != value for field, value in live.items()):
            return "conflict"
    except (AttributeError, KeyError, OSError, TypeError, ValueError):
        return "conflict"

    # The account controls entries in this path independently of the fixture
    # lock. Changing mode or owner cannot invalidate an open writable fd.
    return "uncontrolled_writer"


def check_cases(plan, context, rust_digest, fresh_snapshot):
    expected = bind(plan, context, rust_digest)
    assert decide(plan, context, rust_digest, expected, fresh_snapshot) == "uncontrolled_writer"

    def different_hex(value):
        return ("1" if value[0] == "0" else "0") + value[1:]

    algorithm, encoded = plan["line"].split(" ")
    blob = bytearray(base64.b64decode(encoded))
    blob[-1] ^= 1
    other_line = algorithm + " " + base64.b64encode(blob).decode("ascii")
    cases = {
        "plan id": {"plan": {**plan, "id": different_hex(plan["id"])}},
        "Rust digest": {"rust_digest": different_hex(rust_digest)},
        "binding": {"expected_binding": different_hex(expected)},
        "candidate line": {"plan": {**plan, "line": other_line}},
        "operation": {"plan": {**plan, "action": "rollback"}},
    }
    for field, value in {
        "host": "127.0.0.2",
        "port": 2223 if context["port"] == 2222 else 2222,
        "user": "root",
        "pin": context["login"],
        "login": context["candidate"],
        "candidate": context["pin"],
    }.items():
        cases[field] = {"context": {**context, field: value}}
    for field, value in {
        "account": "root",
        "source": "127.0.0.2",
        "content": different_hex(fresh_snapshot["content"] or "0" * 64),
        "metadata": different_hex(fresh_snapshot["metadata"] or "0" * 64),
        "home_metadata": different_hex(fresh_snapshot["home_metadata"]),
        "directory_metadata": different_hex(fresh_snapshot["directory_metadata"]),
        "policy_version": different_hex(fresh_snapshot["policy_version"]),
        "authorization_version": different_hex(fresh_snapshot["authorization_version"]),
        "proposed_content": different_hex(fresh_snapshot["proposed_content"]),
        "proposed_metadata": different_hex(fresh_snapshot["proposed_metadata"]),
        "separator": int(fresh_snapshot["separator"]),
    }.items():
        cases["reviewed " + field] = {"plan": {**plan, "snapshot": {**plan["snapshot"], field: value}}}
        cases["fresh " + field] = {"fresh_snapshot": {**fresh_snapshot, field: value}}

    inputs = dict(plan=plan, context=context, rust_digest=rust_digest,
                  expected_binding=expected, fresh_snapshot=fresh_snapshot)
    for name, changes in cases.items():
        assert decide(**{**inputs, **changes}) == "conflict", name
