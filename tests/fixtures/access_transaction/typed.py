"""Restart the Rust client after a real offline managed replacement loses its reply."""
import hashlib
import json
import os
from pathlib import Path
import secrets
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).parent))
from managed import authority
from restart import image, process, receive, rpc, send, test_binary
from trust import advance, encode, BLOCKED

CLIENT = "audit::typed_fixture::typed_client"
MARKER = b"TYPED "


def relay(server, client, action, **args):
    send(server, dict(action=action, **args))
    while True:
        response = receive(server)
        if "probe" not in response:
            return response
        send(client, response)
        permission = receive(client, MARKER)
        assert type(permission.get("logged")) is bool
        send(server, permission)
        if not permission["logged"]:
            assert receive(server) == BLOCKED
            return None
        outcome = receive(server)
        assert type(outcome.get("verified")) is bool
        send(client, outcome)
        approval = receive(client, MARKER)
        assert type(approval.get("continue")) is bool
        send(server, approval)
        if not approval["continue"]:
            assert receive(server) == BLOCKED
            return None


def event(plan):
    ref = plan["reference"]
    return dict(id=ref["id"], plan=ref["digest"], phase="reserved",
                binding=hashlib.sha256(encode(plan)).hexdigest())


def dispatch(server, client, db, plan):
    # This route is available only in the first process after the checkpoint.
    with authority(db) as state:
        assert state["head"] == plan["base"] and state["active"] is None
        assert plan["reference"]["id"] not in state["retired"]
        state["active"] = dict(stage="pending_reserve", plan=plan)
    reservation = event(plan)
    head = relay(server, client, "reserve", plan=plan, anchor=plan["base"], event=reservation)
    assert head == advance(plan["base"], reservation)
    with authority(db) as state:
        assert state["head"] == plan["base"]
        assert state["active"] == dict(stage="pending_reserve", plan=plan)
        state["head"] = head
        state["active"]["stage"] = "pending_apply"
    applied = relay(server, client, "apply", plan=plan, anchor=head, event=reservation)
    assert applied == {"state": "applied"}
    return {"lost": True}


def pending(server, client, db, frame):
    with authority(db) as state:
        assert state["active"]["stage"] == "pending_apply"
        plan = state["active"]["plan"]
        assert frame["reference"] == plan["reference"]
        return relay(server, client, "pending", plan=plan, anchor=state["head"],
                     event=event(plan), session=frame["session"])


def run_client(server, binary, db, root, key, mode, *, change=None, replay=None, drift=None):
    ctx = rpc(server, "context")
    with authority(db) as state:
        active = state["active"]
        base = active["plan"]["base"] if active else state["head"]
    params = dict(root=str(root), key=key, mode=mode, context=ctx, base=base)
    if change:
        change(params)
    args = [binary, "--ignored", "--exact", CLIENT, "--nocapture", "--test-threads=1"]
    env = dict(os.environ, SSH_ACCESS_TYPED_FIXTURE="1")
    calls = []
    with process(args, env=env) as client:
        send(client, params)
        while True:
            frame = receive(client, MARKER)
            if "outcome" in frame:
                return frame["outcome"], calls
            action = frame["action"]
            calls.append(action)
            if action == "review":
                assert mode in ("cancel", "relock", "sleep", "start", "checkpoint_relock")
                value = relay(server, client, action)
                if value is not None:
                    assert value == ctx
                    with authority(db) as state:
                        assert state["active"] is None
                        value = dict(context=value, base=state["head"])
                    if drift and len(calls) == 2:
                        drift(value)
            elif action == "dispatch":
                assert mode == "start" and calls == ["review", "review", "dispatch"]
                assert vault(root).is_file()
                assert frame["context"] == ctx and frame["base"] == base
                value = dispatch(server, client, db, {k: frame[k] for k in ("reference", "context", "base")})
            elif action == "reload":
                assert mode == "restore" and calls == ["pending", "reload"]
                with authority(db) as state:
                    assert state["active"] == active and state["head"] == advance(base, event(active["plan"]))
                    value = dict(context=rpc(server, "context"), base=state["active"]["plan"]["base"])
                if drift:
                    drift(value)
            else:
                assert mode == "restore" and calls == ["pending"] and action == "pending"
                value = pending(server, client, db, frame)
                if replay is not None:
                    value = replay(value)
            if value is not None:
                send(client, {"reply": value})


def vault(root):
    return root / "access-receipts" / "access-audits.vault"


def history(root):
    return [json.loads(p.read_bytes()) for p in sorted((root / "connection-log").glob("*.json"))]


def compare_history(server, root, offset):
    attempts = rpc(server, "attempts")[offset:]
    recorded = [item for item in history(root) if item["kind"] != "install_key"]
    assert len(attempts) == len(recorded)
    for probe, entry in zip(attempts, recorded):
        expected = {"preview": "access_preview", "pending": "inspect_keys"}.get(probe["stage"], "login")
        assert entry["kind"] == expected and entry["port"] == probe["port"]
        assert entry["status"] == {"verified": "done", "denied": "failed"}[probe["result"]]


def exercise(server, binary, db):
    with authority(db, create=True):
        pass
    initial = rpc(server, "witness")
    for mode in ("cancel", "relock", "sleep", "log_failure", "changed_after", "changed_base", "checkpoint_relock"):
        with tempfile.TemporaryDirectory(prefix="access-typed-") as tmp:
            root = Path(tmp)
            if mode == "log_failure":
                (root / "connection-log").touch()
            offset = len(rpc(server, "attempts"))
            drift = {"changed_after": lambda v: v["context"].update(after="1" * 64),
                     "changed_base": lambda v: v.update(base=dict(seq=2, head="1" * 64))}.get(mode)
            outcome, calls = run_client(server, binary, db, root, secrets.token_hex(32),
                                        "start" if mode == "log_failure" or drift else mode, drift=drift)
            assert "blocked" in outcome and "dispatch" not in calls
            assert vault(root).exists() == (mode == "checkpoint_relock")
            assert rpc(server, "witness") == initial
            compare_history(server, root, offset)
            if mode == "log_failure":
                assert len(rpc(server, "attempts")) == offset
    print("PASS cancelled, relocked, expired after sleep and unavailable history before dispatch")

    with tempfile.TemporaryDirectory(prefix="access-typed-") as tmp:
        root, key = Path(tmp), secrets.token_hex(32)
        offset = len(rpc(server, "attempts"))
        outcome, calls = run_client(server, binary, db, root, key, "start")
        assert outcome == {"blocked": "RESULT_UNKNOWN"} and calls == ["review", "review", "dispatch"]
        sealed = vault(root).read_bytes()
        with authority(db) as state:
            active = state["active"]
            assert active["stage"] == "pending_apply" and state["head"]["seq"] == 1
        ctx = active["plan"]["context"]
        ref = active["plan"]["reference"]
        for private in (ctx["path"], ctx["candidate"], ctx["login"], ref["id"], key):
            assert private.encode() not in sealed and private.encode() not in encode(history(root))
        assert [x["status"] for x in history(root) if x["kind"] == "install_key"] == ["unknown"]
        compare_history(server, root, offset)
        print("PASS encrypted checkpoint precedes reservation and managed replacement loses its reply")

        unchanged = rpc(server, "witness")
        previous = history(root)
        for mode, protector, change in (
                ("locked", key, None), ("restore", secrets.token_hex(32), None),
                ("restore", key, lambda p: p["context"].update(path=".ssh/authorized_keys")),
                ("restore", key, lambda p: p["context"].update(recovery=ctx["login"])),
                ("restore", key, lambda p: p.update(base=dict(seq=2, head="1" * 64)))):
            outcome, calls = run_client(server, binary, db, root, protector, mode, change=change)
            assert "blocked" in outcome and not calls
        assert history(root) == previous
        print("PASS locked restart, wrong protector, target, recovery key and witness rejected before SSH")

        old = {}
        def capture(reply):
            old.update(reply)
            return reply

        outcome, calls = run_client(server, binary, db, root, key, "restore", replay=capture)
        assert calls == ["pending", "reload"] and outcome == dict(status="pending", content="desired", write=False)
        outcome, calls = run_client(server, binary, db, root, key, "restore",
                                    drift=lambda v: v["context"].update(recovery_policy="1" * 64))
        assert calls == ["pending", "reload"] and outcome == {"blocked": "RESULT_UNKNOWN"}
        outcome, calls = run_client(server, binary, db, root, key, "restore", replay=lambda _: old)
        assert calls == ["pending", "reload"] and outcome == {"blocked": "RESULT_UNKNOWN"}
        assert vault(root).read_bytes() == sealed and rpc(server, "witness") == unchanged
        with authority(db) as state:
            assert state["active"] == active
        compare_history(server, root, offset)
        print("PASS fresh pending observation only, replay rejected, unchanged receipt, journal and files")


if __name__ == "__main__":
    suites = sys.argv[1:] or ["bookworm", "trixie"]
    if not __debug__ or not set(suites) <= {"bookworm", "trixie"}:
        raise SystemExit("Run without -O and use bookworm or trixie")
    binary = test_binary()
    for suite in suites:
        print("Typed managed fixture", suite)
        args = ["docker", "run", "--rm", "--init", "--network", "none", "-i",
                "-e", "ACCESS_MANAGED_LAB=1", "-e", "ACCESS_TYPED_LAB=1",
                "--entrypoint", "/bin/bash", image(suite, managed=True), "start.sh"]
        with tempfile.TemporaryDirectory(prefix="access-authority-") as root, process(args) as server:
            exercise(server, binary, Path(root).resolve() / "authority.db")
