"""ST-3.1d single-writer host witness for a disposable offline registrar."""
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).parent))
from restart import image, process, reserve, rpc, test_binary

GENESIS = {"seq": 0, "head": "0" * 64}
BLOCKED = {"status": "blocked"}


def encode(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode("ascii")


def advance(anchor, event):
    digest = hashlib.sha256(encode(dict(previous=anchor, event=event))).hexdigest()
    return dict(seq=anchor["seq"] + 1, head=digest)


def persist(path, confirmed, pending=None):
    # The sole trusted controller owns this directory outside Docker. Never
    # recreate a missing anchor during recovery or trust a head from the server.
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as draft:
        draft.write(encode(dict(confirmed=confirmed, pending=pending)))
        draft.flush()
        os.fsync(draft.fileno())
    os.replace(draft.name, path)
    directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(directory)
    finally:
        os.close(directory)


def load(path):
    raw = path.read_bytes()
    state = json.loads(raw)
    if (not isinstance(state, dict) or set(state) != {"confirmed", "pending"}
            or encode(state) != raw):
        raise ValueError("Invalid host evidence")
    old, pending = state["confirmed"], state["pending"]
    for entry in [old] if pending is None else [old, pending]:
        if (not isinstance(entry, dict) or set(entry) != {"head", "seq"}
                or type(entry["seq"]) is not int or entry["seq"] < 0
                or not isinstance(entry["head"], str) or not re.fullmatch("[0-9a-f]{64}", entry["head"])
                or (entry["seq"] == 0 and entry != GENESIS)):
            raise ValueError("Invalid host anchor")
    if pending and pending["seq"] != old["seq"] + 1:
        raise ValueError("Unexpected transition")
    return old, pending


def reconcile(server, path):
    old, pending = load(path)
    for expected in [old] if not pending else [pending, old]:
        if rpc(server, "read", anchor=expected) == expected:
            if pending:
                persist(path, expected)
            return expected
    return BLOCKED


def publish(server, path, event, fault=""):
    old, pending = load(path)
    if pending:
        return BLOCKED
    new = advance(old, event)
    persist(path, old, new)
    result = rpc(server, "append", anchor=old, event=event, fault=fault)
    if result in (old, new):
        persist(path, result)
    return result


def simulate(server, path, event):
    def control(action, **kwargs):
        assert rpc(server, action, **kwargs) == {"status": "ok"}

    persist(path, GENESIS)
    assert reconcile(server, path) == GENESIS
    first = advance(GENESIS, event)
    assert publish(server, path, event, "before_publish") == {"status": "interrupted"}
    assert publish(server, path, event) == BLOCKED
    assert reconcile(server, path) == GENESIS
    assert publish(server, path, event) == first
    control("isolation")
    control("capture", slot="old")
    other = dict(event, id=secrets.token_hex(16))
    assert rpc(server, "append", anchor=GENESIS, event=other) == BLOCKED
    assert publish(server, path, event) == first
    assert load(path) == (first, None)
    done = dict(event, phase="committed")
    for invalid in (other, dict(done, binding=secrets.token_hex(32)),
                    dict(done, plan=secrets.token_hex(32)), dict(done, id=other["id"])):
        assert rpc(server, "append", anchor=first, event=invalid) == BLOCKED
    assert reconcile(server, path) == first
    print("PASS independent registrar, reservation exclusion, immutable plan and binding")

    # Model both possible directory images when publication was interrupted.
    assert publish(server, path, done, "after_publish") == {"status": "interrupted"}
    control("restore", slot="old")
    assert reconcile(server, path) == first
    assert publish(server, path, done, "after_publish") == {"status": "interrupted"}
    second = advance(first, done)
    assert reconcile(server, path) == second
    control("capture", slot="new")
    control("restore", slot="old")
    assert reconcile(server, path) == BLOCKED
    assert rpc(server, "append", anchor=second, event=other) == BLOCKED
    control("restore", slot="new")
    assert rpc(server, "append", anchor=second, event=event) == BLOCKED
    for mode in ("rewrite", "truncated", "permissions", "symlink", "missing"):
        control("damage", mode=mode)
        assert reconcile(server, path) == BLOCKED
        control("restore", slot="new")
    assert reconcile(server, path) == second
    third = advance(second, other)
    # Lose the host process after the registrar's directory sync but before
    # recording the acknowledgement. Reopen using only the intent on disk.
    persist(path, second, third)
    assert rpc(server, "append", anchor=second, event=other) == third
    assert reconcile(server, path) == third
    assert load(path) == (third, None)
    rollback = dict(other, phase="rolled_back")
    assert publish(server, path, rollback) == advance(third, rollback)
    print("PASS crash barriers, old and new images, rollback detection, invalid storage")

    path.unlink()
    for data in (None, b"{}", b"{"):
        if data is not None:
            path.write_bytes(data)
        try:
            publish(server, path, event)
        except (FileNotFoundError, ValueError):
            continue
        raise AssertionError("Missing or damaged host anchor was accepted")
    print("PASS missing or corrupt external evidence prevents dispatch")


def run(server, binary, root):
    params = dict(root=str(root), key=secrets.token_hex(32), context=rpc(server, "context"))
    plan = rpc(server, "prepare")
    line = plan.pop("line")
    ref = reserve(binary, params, plan, rpc(server, "recheck")["snapshot"])
    assert rpc(server, "start", **ref) == {"status": "rejected"}
    reviewed = dict(id=plan["id"], snapshot=plan["snapshot"], line=line)
    bundle = dict(schema="ST-3.1d", operation="add_authorized_key",
                  target="/home/tester/.ssh/authorized_keys", reference=ref,
                  context=params["context"], plan=reviewed)
    binding = hashlib.sha256(encode(bundle)).hexdigest()
    wrong = dict(ref, digest=secrets.token_hex(32))
    assert rpc(server, "gate", reference=wrong, expected=binding) == {"status": "conflict"}
    assert rpc(server, "gate", reference=ref, expected=binding) == {"status": "uncontrolled_writer"}
    print("PASS SSH snapshots, key and context substitution, open writer, late_edit before reservation")
    before = rpc(server, "witness")
    # Simulate the ledger protocol independently of the refused SSH operation.
    simulate(server, root / "host-anchor", dict(id=ref["id"], plan=ref["digest"],
                                               binding=binding, phase="reserved"))
    assert rpc(server, "witness") == before


if __name__ == "__main__":
    suites = sys.argv[1:] or ["bookworm", "trixie"]
    if not __debug__ or not set(suites) <= {"bookworm", "trixie"}:
        raise SystemExit("Run without -O and use bookworm or trixie")
    binary = test_binary()
    for suite in suites:
        print("Trust fixture", suite)
        args = ["docker", "run", "--rm", "--init", "--network", "none", "-i",
                "-e", "ACCESS_RECOVERY_LAB=1", "-e", "ACCESS_TRUST_LAB=1",
                "--entrypoint", "/bin/bash", image(suite, trust=True), "start.sh"]
        with tempfile.TemporaryDirectory(prefix="access-restart-trust-") as root, process(args) as server:
            run(server, binary, Path(root))
