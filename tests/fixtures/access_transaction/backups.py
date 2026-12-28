"""ST-3.1h. Exercise retention only on verified rollbacks in disposable guests."""
from contextlib import contextmanager
from copy import deepcopy
import hashlib
import os
from pathlib import Path
import sys
import tempfile
from unittest.mock import Mock

sys.path.insert(0, str(Path(__file__).parent))
from backup_catalog import Catalog, Refused, RETENTION
from managed import authority, claim, proceed, reference, review
from restart import image, process, receive, rpc, send, test_binary
from trust import BLOCKED, encode
from typed import CLIENT, MARKER, compare_history, relay

START = 1_800_000_000  # Test clock in seconds. No host or guest clock changes.
PROMPT = "app_lock::managed_fixture::cleanup_client"


def test_args(binary, test):
    return [binary, "--ignored", "--exact", test, "--nocapture", "--test-threads=1"]


@contextmanager
def logged_probes(server, binary):
    offset = len(rpc(server, "attempts"))
    with tempfile.TemporaryDirectory(prefix="access-typed-") as tmp:
        with process(test_args(binary, CLIENT), env=dict(os.environ, SSH_ACCESS_TYPED_FIXTURE="1")) as rust:
            send(rust, dict(root=tmp, mode="backup_history"))
            yield lambda host, action, **args: relay(host, rust, action, **args)
            send(rust, {"reply": {"finished": True}})
            assert receive(rust, MARKER) == {"outcome": {"finished": True}}
        compare_history(server, Path(tmp), offset)


def evidence(plan, terminal, head):
    return dict(plan=plan, terminal=terminal, anchor=head,
                event=dict(reference(plan), phase="reserved"))


def restore(server, binary, db, catalog, owner, now):
    offset = len(rpc(server, "attempts"))
    with logged_probes(server, binary) as transport:
        plan = review(server, db, owner, transport=transport)
        assert plan and claim(binary, db, plan)
        reserved = proceed(server, binary, db, plan, "reserve", transport=transport)
        assert reserved["seq"] == plan["base"]["seq"] + 1
        assert proceed(server, binary, db, plan, "apply", transport=transport) == {"state": "applied"}
        terminal = proceed(server, binary, db, plan, "rolled_back", transport=transport)
        assert terminal["seq"] == reserved["seq"] + 1
        identity = rpc(server, "inspect_backup", **evidence(plan, terminal, terminal))
        assert identity["name"] == plan["id"]
        catalog.record(plan, identity, terminal, now)
    restored = [p for p in rpc(server, "attempts")[offset:] if p["stage"] == "rolled_back"]
    assert [(p["role"], p["port"], p["result"]) for p in restored] == [
        ("other", 2223, "verified"),  # emergency access before rollback
        ("login", 2222, "verified"), ("other", 2223, "verified"), ("candidate", 2222, "denied")]
    return plan


def inspect(server, view):
    # Check every member before starting any deletion. Under the catalog
    # lock, the guest checks each exact revision again at the point of use.
    for item in view["items"]:
        query = evidence(item["plan"], item["terminal"], view["head"])
        actual = rpc(server, "inspect_backup", **query)
        if encode(actual) != encode(item["identity"]):
            raise Refused("Unverified backup")


@contextmanager
def approval(binary, view, mode="unlock", *, confirmed=None):
    with process(test_args(binary, PROMPT), env=dict(os.environ, SSH_ACCESS_MANAGED_FIXTURE="1")) as gate:
        send(gate, dict(mode=mode, review=view))
        assert receive(gate, b"MANAGED ") == {"ready": True}
        send(gate, dict(review=view if confirmed is None else confirmed))
        yield gate if receive(gate, b"MANAGED ") == {"approved": True} else None


def remove(server, transport, gate, view, item, index, decisions, *, relock=False):
    request = dict(evidence(item["plan"], item["terminal"], view["head"]),
                   action="remove_backup", identity=item["identity"])
    challenge = transport(server, **request)
    if not challenge or "confirm" not in challenge:
        raise Refused("Guest did not confirm the backup")
    expected = item["plan"]["id"]
    permit = {}
    try:
        prompt = challenge["confirm"]
        if (prompt["id"] != expected or prompt["binding"] != hashlib.sha256(encode(request)).hexdigest()
                or encode(view["items"][index]) != encode(item)):
            raise Refused("Different cleanup item")
        send(gate, dict(id=expected, index=index, relock=relock, review=view))
        decision = receive(gate, b"MANAGED ")
        decisions.append(decision)
        if decision == {"approved": True}:
            permit = prompt
    finally:
        send(server, permit)
        result = receive(server)
    if not permit or result != {"removed": expected}:
        raise Refused("Removal not confirmed")


@contextmanager
def refused():
    try:
        yield
    except Refused:
        return
    raise AssertionError("Expected cleanup refusal")


def assert_not_dispatched(catalog, view, now):
    callback = Mock(side_effect=AssertionError("Unexpected deletion"))
    with refused():
        catalog.apply(view, now, callback)
    callback.assert_not_called()


def exercise(server, binary, db, case):
    with authority(db, create=True):
        pass
    catalog = Catalog.create(db)
    first = restore(server, binary, db, catalog, "left", START)
    second = restore(server, binary, db, catalog, "right", START + 1)
    ctx = first["context"]
    now = START + RETENTION + 1
    view = catalog.preview(ctx, now)
    ids = [first["id"], second["id"]]
    assert [item["plan"]["id"] for item in view["items"]] == ids
    assert rpc(server, "inventory") == sorted(ids)
    inspect(server, view)
    if case == "guards":
        item = view["items"][0]
        query = evidence(first, item["terminal"], view["head"])
        for invalid in (dict(query, terminal=view["head"]),
                        dict(query, anchor=item["terminal"]),
                        dict(query, plan=dict(first, context=dict(ctx, host="other.test")))):
            assert rpc(server, "inspect_backup", **invalid) == BLOCKED
        assert rpc(server, "guard_cases", **query) == {"checked": True}
        with refused():
            inspect(server, view)
        assert rpc(server, "inventory") == sorted(ids)
        print("PASS wrong host and version, symlink, hard link, mode, content, inode and replacement race")
        return

    if case == "complete":
        before = rpc(server, "witness")
        assert not catalog.preview(ctx, START + RETENTION - 1)["items"]
        assert catalog.preview(ctx, START + RETENTION)["items"] == view["items"][:1]
        for mode in ("locked", "cancel", "relock", "expire"):
            with approval(binary, view, mode) as gate:
                assert gate is None
        changed = deepcopy(view)
        changed["items"].reverse()
        with approval(binary, view, confirmed=changed) as gate:
            assert gate is None
        with approval(binary, view) as gate:
            assert gate
            Catalog(db).hold(first["id"], True)
            assert catalog.preview(ctx, now)["items"] == view["items"][1:]
            assert_not_dispatched(catalog, view, now)
            catalog.hold(first["id"], False)
            renewed = catalog.preview(ctx, now)
            assert renewed["items"] == view["items"] and renewed["revision"] != view["revision"]
            send(gate, dict(id=first["id"], index=0, review=renewed))
            assert receive(gate, b"MANAGED ") == {"approved": False}
        assert_not_dispatched(catalog, view, now)
        assert rpc(server, "witness") == before
        view = renewed
        print("PASS exact recovery, retention boundary, cancellation, stale session, changed list and hold")

    decisions = []
    with approval(binary, view) as gate, logged_probes(server, binary) as transport:
        assert gate

        def step(item, index):
            remove(server, transport, gate, view, item, index, decisions,
                   relock=(case == "relock" and index == 1))
            if case == "lost":
                # Discard the first result before the journal can commit it.
                raise ConnectionError("Lost removal reply")

        if case == "complete":
            catalog.apply(view, now, step)
        else:
            with refused():
                catalog.apply(view, now, step)

    expected_decisions = {"complete": [True, True], "lost": [True], "relock": [True, False]}
    assert decisions == [{"approved": v} for v in expected_decisions[case]], decisions
    reopened = Catalog(db)
    audit = reopened.audit()
    assert [row["id"] for row in audit] == ids
    expected = {"complete": ["removed", "removed"],
                "lost": ["unknown", "pending"], "relock": ["removed", "unknown"]}
    assert [row["status"] for row in audit] == expected[case], audit
    remaining = [] if case == "complete" else [second["id"]]
    assert rpc(server, "inventory") == remaining
    final = rpc(server, "witness")
    if case == "complete":
        assert reopened.preview(ctx, now)["items"] == []
    else:
        with refused():
            reopened.preview(ctx, now)
    assert_not_dispatched(reopened, view, now)
    assert rpc(server, "witness") == final
    print("PASS", case, "verified removal journal", expected[case], "no replay")


if __name__ == "__main__":
    suites = sys.argv[1:] or ["bookworm", "trixie"]
    if not __debug__ or not set(suites) <= {"bookworm", "trixie"}:
        raise SystemExit("Run without -O and use bookworm or trixie")
    binary = test_binary()
    for suite in suites:
        print("Backup fixture", suite)
        args = ["docker", "run", "--rm", "--init", "--network", "none", "-i",
                "-e", "ACCESS_MANAGED_LAB=1", "-e", "ACCESS_BACKUP_LAB=1",
                "--entrypoint", "/bin/bash", image(suite, managed=True, backups=True), "start.sh"]
        for case in ("complete", "guards", "lost", "relock"):
            with tempfile.TemporaryDirectory(prefix="access-backups-") as tmp, process(args) as server:
                exercise(server, binary, Path(tmp).resolve() / "authority.db", case)
