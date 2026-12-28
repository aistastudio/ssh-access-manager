"""Two clients, an external SQLite witness and one managed Docker host."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing, contextmanager
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import sqlite3
import sys
import tempfile
import threading
import time

sys.path.insert(0, str(Path(__file__).parent))
from restart import image, process, receive, rpc, send, test_binary
from trust import advance, encode, GENESIS, BLOCKED

CLIENT = "app_lock::managed_fixture::managed_client"
TTL_NS = 600 * 1_000_000_000


def reference(plan):
    ref = dict(id=plan["id"], plan=hashlib.sha256(encode(plan)).hexdigest())
    bundle = dict(reference=ref, context=plan["context"])
    return dict(ref, binding=hashlib.sha256(encode(bundle)).hexdigest())


def approved(binary, plan, mode, action, change=False):
    # Synthetic sessions use the real Rust AppLock. Bind the decision to one
    # specific step so that approval to add cannot also approve a rollback.
    ref = reference(plan)
    binding = hashlib.sha256(encode([action, ref["binding"]])).hexdigest()
    challenge = dict(ref, binding=binding)
    env = dict(os.environ, SSH_ACCESS_MANAGED_FIXTURE="1")
    with process([binary, "--ignored", "--exact", CLIENT, "--nocapture", "--test-threads=1"],
                 env=env) as client:
        send(client, dict(challenge, mode=mode))
        assert receive(client, b"MANAGED ") == {"ready": True}
        send(client, dict(challenge, binding="0" * 64) if change else challenge)
        answer = receive(client, b"MANAGED ")
    if answer == {"approved": False}:
        return False
    assert answer == dict(challenge, approved=True)
    return True


@contextmanager
def authority(path, *, create=False):
    # Only provisioning may create the witness. It is never mounted into
    # Docker. All clients reopen the same trusted store for every decision.
    mode = "rwc" if create else "rw"
    with closing(sqlite3.connect(path.as_uri() + "?mode=" + mode, uri=True)) as db:
        db.execute("PRAGMA synchronous=FULL")
        db.execute("BEGIN IMMEDIATE")
        if create:
            db.execute("CREATE TABLE state (id INTEGER PRIMARY KEY CHECK(id=1), body BLOB NOT NULL)")
            db.execute("INSERT INTO state VALUES(1,?)", (encode(dict(head=GENESIS, active=None, retired=[])),))
        raw, = db.execute("SELECT body FROM state WHERE id=1").fetchone()
        state = json.loads(raw)
        if encode(state) != raw or set(state) != {"head", "active", "retired"}:
            raise ValueError("Invalid witness")
        yield state
        if encode(state) != raw:
            db.execute("UPDATE state SET body=? WHERE id=1", (encode(state),))
        db.commit()


def fresh(plan, now=time.monotonic_ns):
    return 0 <= now() - plan["reviewed_ns"] < TTL_NS


def review(server, path, client, action="review", *, transport=rpc):
    with authority(path) as state:
        assert state["active"] is None
        ctx = transport(server, action)
        endpoint = dict(path="/var/lib/access-managed/tester", user="tester", host="127.0.0.1", port=2222)
        hashes = {"policy", "recovery_policy", "before", "after"}
        fingerprints = {"pin", "login", "candidate", "recovery"}
        if (not isinstance(ctx, dict) or set(ctx) != endpoint.keys() | hashes | fingerprints
                or any(ctx[k] != v for k, v in endpoint.items())
                or any(not isinstance(ctx[k], str) or not re.fullmatch("[0-9a-f]{64}", ctx[k]) for k in hashes)
                or any(not isinstance(ctx[k], str) or not re.fullmatch("SHA256:[A-Za-z0-9+/]{43}", ctx[k])
                       for k in fingerprints)
                or len({ctx[k] for k in fingerprints}) != 4 or ctx["before"] == ctx["after"]):
            return None
        return dict(context=ctx, id=secrets.token_hex(16), reviewed_ns=time.monotonic_ns(),
                    client=client, base=state["head"], operation="add")


def claim(binary, path, plan, mode="unlock", *, barrier=None, change=False):
    authorized = approved(binary, plan, mode, "claim", change)
    if barrier is not None:
        barrier.wait(timeout=20)
    if not authorized:
        return False
    with authority(path) as state:
        if (not fresh(plan) or state["head"] != plan["base"] or state["active"] is not None
                or plan["id"] in state["retired"]):
            return False
        state["active"] = dict(plan=plan, stage="reserve")
    return True


def request(server, action, plan, anchor, *, transport=rpc):
    return transport(server, action, plan=plan, anchor=anchor,
                     event=dict(reference(plan), phase="reserved"))


def proceed(server, binary, path, plan, action, mode="unlock", *, lose_reply=False,
            now=time.monotonic_ns, transport=rpc):
    if action not in ("reserve", "apply", "committed", "rolled_back"):
        return BLOCKED
    expected = {"reserve": "reserve", "apply": "reserved",
                "committed": "applied", "rolled_back": "applied"}[action]
    with authority(path) as state:
        if state["active"] != dict(plan=plan, stage=expected):
            return BLOCKED
        granted = approved(binary, plan, mode, action)
        if action == "reserve" and (mode == "cancel" or not fresh(plan, now)):
            # Nothing has been sent yet. Retire this review and free the slot.
            state["retired"].append(plan["id"])
            state["active"] = None
            return BLOCKED
        if not granted:
            return BLOCKED
        head = state["head"]
        # Persist an unresolved intent before any request. Loss of the reply
        # blocks other writers. No automatic replay, even across a restart.
        state["active"]["stage"] = "pending_" + action
    result = request(server, action, plan, head, transport=transport)
    if lose_reply:
        return BLOCKED
    with authority(path) as state:
        if state["head"] != head or state["active"] != dict(plan=plan, stage="pending_" + action):
            return BLOCKED
        if action == "apply":
            if result != {"state": "applied"}:
                return BLOCKED
            state["active"]["stage"] = "applied"
        else:
            phase = "reserved" if action == "reserve" else action
            successor = advance(head, dict(reference(plan), phase=phase))
            if result != successor:
                return BLOCKED
            state["head"] = successor
            state["active"] = dict(plan=plan, stage=phase) if phase == "reserved" else None
    return result


def compete(server, binary, path):
    plans = [review(server, path, name) for name in ("left", "right")]
    barrier = threading.Barrier(2)
    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(lambda p: claim(binary, path, p, barrier=barrier), plans))
    assert results.count(True) == 1
    winner, other = plans[results.index(True)], plans[results.index(False)]
    before = rpc(server, "witness")
    assert proceed(server, binary, path, other, "reserve") == BLOCKED
    assert proceed(server, binary, path, winner, "reserve", "relock") == BLOCKED
    assert rpc(server, "witness") == before
    anchor = proceed(server, binary, path, winner, "reserve")
    assert anchor["seq"] == winner["base"]["seq"] + 1
    assert request(server, "reserve", other, anchor) == BLOCKED
    assert request(server, "apply", other, anchor) == BLOCKED
    assert request(server, "status", winner, anchor) == {"state": "unstarted"}
    return winner, other, anchor


def missing_witness(server, binary, path, plan):
    offline = path.with_suffix(".offline")
    path.rename(offline)
    try:
        try:
            proceed(server, binary, path, plan, "apply")
        except sqlite3.OperationalError:
            assert not path.exists()
        else:
            raise AssertionError("Missing version service tolerated")
    finally:
        offline.rename(path)


def exercise(server, binary, path, conflict):
    with authority(path, create=True):
        pass
    initial = rpc(server, "witness")
    if not conflict:
        assert rpc(server, "unsupported") == BLOCKED
        assert review(server, path, "left", "unsupported") is None
        attempts = rpc(server, "attempts")
        draft = review(server, path, "left")
        attempts.append(dict(stage="preview", port=2222, role="login", result="verified"))
        for mode in ("locked", "cancel", "relock", "expire"):
            assert not claim(binary, path, draft, mode)
        assert not claim(binary, path, draft, change=True)
        assert claim(binary, path, draft)
        assert proceed(server, binary, path, draft, "reserve", "cancel") == BLOCKED
        assert proceed(server, binary, path, draft, "reserve") == BLOCKED
        assert not claim(binary, path, draft)
        assert rpc(server, "attempts") == attempts
        assert rpc(server, "witness") == initial
        draft = review(server, path, "right")
        attempts.append(dict(stage="preview", port=2222, role="login", result="verified"))
        assert claim(binary, path, draft)
        assert proceed(server, binary, path, draft, "reserve",
                       now=lambda: draft["reviewed_ns"] + TTL_NS) == BLOCKED
        assert rpc(server, "attempts") == attempts
        assert rpc(server, "witness") == initial
        print("PASS unsupported policy, cancellation, expiry, relock, changed binding and logged preview")

    plan, other, anchor = compete(server, binary, path)
    if conflict == "before":
        assert request(server, "foreign_edit", plan, anchor) == {"state": "conflict"}
        changed = rpc(server, "witness")
        assert proceed(server, binary, path, plan, "apply") == BLOCKED
        assert rpc(server, "witness") == changed
        print("PASS foreign edit before replacement prevented staging or backup")
        return
    if conflict == "lost":
        assert proceed(server, binary, path, plan, "apply", lose_reply=True) == BLOCKED
        changed = rpc(server, "witness")
        assert request(server, "status", plan, anchor) == {"state": "applied"}
        for step in ("apply", "committed", "rolled_back"):
            assert proceed(server, binary, path, plan, step) == BLOCKED
        assert not claim(binary, path, other)
        assert rpc(server, "witness") == changed
        print("PASS lost response preserved the pending intent without replay")
        return
    reserved = rpc(server, "witness")
    missing_witness(server, binary, path, plan)
    assert proceed(server, binary, path, plan, "apply", "relock") == BLOCKED
    assert request(server, "apply", plan, GENESIS) == BLOCKED
    assert rpc(server, "witness") == reserved
    assert proceed(server, binary, path, plan, "apply") == {"state": "applied"}
    assert request(server, "status", plan, anchor) == {"state": "applied"}
    assert proceed(server, binary, path, plan, "apply") == BLOCKED
    print("PASS two unlocked clients, exclusive reservation, offline witness, actual managed file and backup")

    if conflict:
        assert request(server, "foreign_edit", plan, anchor) == {"state": "conflict"}
        changed = rpc(server, "witness")
        assert proceed(server, binary, path, plan, "rolled_back") == BLOCKED
        assert not claim(binary, path, other)
        assert rpc(server, "witness") == changed
        print("PASS intervening administrator edit preserved and further writes blocked")
        return

    terminal = proceed(server, binary, path, plan, "rolled_back")
    assert terminal["seq"] == 2
    assert not claim(binary, path, other)
    assert request(server, "apply", plan, anchor) == BLOCKED
    plan, _, anchor = compete(server, binary, path)
    assert proceed(server, binary, path, plan, "apply") == {"state": "applied"}
    terminal = proceed(server, binary, path, plan, "committed")
    assert terminal["seq"] == 4
    assert request(server, "rolled_back", plan, anchor) == BLOCKED
    with authority(path) as state:
        assert state["head"] == terminal and state["active"] is None
    print("PASS verified rollback, new plan, fresh independent SSH logins and commit, stale replay refused")


if __name__ == "__main__":
    suites = sys.argv[1:] or ["bookworm", "trixie"]
    if not __debug__ or not set(suites) <= {"bookworm", "trixie"}:
        raise SystemExit("Run without -O and use bookworm or trixie")
    binary = test_binary()
    for suite in suites:
        print("Managed fixture", suite)
        args = ["docker", "run", "--rm", "--init", "--network", "none", "-i",
                "-e", "ACCESS_MANAGED_LAB=1", "--entrypoint", "/bin/bash",
                image(suite, managed=True), "start.sh"]
        for conflict in (None, "before", "after", "lost"):
            with tempfile.TemporaryDirectory(prefix="access-authority-") as root, process(args) as server:
                exercise(server, binary, Path(root).resolve() / "authority.db", conflict)
