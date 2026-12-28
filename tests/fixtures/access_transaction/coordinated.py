"""Race disposable desktop processes over loopback against an offline guest."""
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager, ExitStack
import os
from pathlib import Path
import secrets
import shutil
import signal
import subprocess
import sys
import tempfile
import threading

sys.path.insert(0, str(Path(__file__).parent))
from coord_store import Store, Refused
from coord_tls import ChannelClosed, FrameError, client, issue, server
from restart import image, process, receive, rpc, send, test_binary
from trust import BLOCKED, GENESIS, advance
from typed import CLIENT, MARKER, event, history, vault


@contextmanager
def coordinator(guest, directory, binary, *, crash=False, read_backups=False):
    # The supervisor uses the guest pipes only between service lifetimes.
    fds = (guest.stdin.fileno(), guest.stdout.fileno())
    service = "reconcile_service.py" if read_backups else "coordinator.py"
    args = [sys.executable, "-I", "-B", str(Path(__file__).with_name(service)),
            str(directory), binary, *map(str, fds)]
    with subprocess.Popen(args, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                          env=dict(os.environ, SSH_ACCESS_COORDINATOR_FIXTURE="1"),
                          bufsize=0, pass_fds=fds) as proc:
        try:
            port = receive(proc)
            assert type(port) is int
            yield port
            if crash:
                proc.kill()
                assert proc.wait(timeout=10) == -signal.SIGKILL
            else:
                proc.stdin.close()
                assert proc.wait(timeout=40) == 0
        finally:
            if proc.poll() is None:
                proc.kill()


class Station:
    def __init__(self, owner, root, binary, tls):
        self.owner = owner
        self.root = root
        self.binary = binary
        self.tls = tls
        self.key = secrets.token_hex(32)
        self.dispatch = None

    def run(self, port, mode="start", *, barrier=None, fault=None):
        args = [self.binary, "--ignored", "--exact", CLIENT, "--nocapture", "--test-threads=1"]
        with process(args, env=dict(os.environ, SSH_ACCESS_TYPED_FIXTURE="1")) as rust:
            with client(self.tls, port, self.owner) as channel:
                hello = channel.receive()
                assert set(hello) == {"base", "context", "coordinated"}
                send(rust, dict(hello, root=str(self.root), key=self.key, mode=mode))
                while True:
                    frame = receive(rust, MARKER)
                    if "outcome" in frame:
                        return frame["outcome"]
                    if frame.get("action") == "dispatch":
                        assert vault(self.root).is_file()
                        self.dispatch = frame
                        if barrier:
                            barrier.wait(timeout=30)
                        if callable(fault):
                            frame = fault(frame)
                    try:
                        channel.send(frame)
                        if frame.get("logged") is False or frame.get("continue") is False:
                            return receive(rust, MARKER)["outcome"]
                        response = channel.receive()
                    except (ChannelClosed, FrameError):
                        break
                    if response == BLOCKED:
                        if frame.get("action") != "dispatch":
                            break
                        response = {"reply": {"refused": True}}
                    if fault == "drop_proof" and "verified" in response:
                        break
                    if fault == "partition" and response.get("probe") == "reserve":
                        # Cut TLS after the durable claim but before login permission.
                        break
                    send(rust, response)
            send(rust, {"reply": {"lost": True}})
            result = receive(rust, MARKER)
            if result.get("continue") is False:
                result = receive(rust, MARKER)
            return result["outcome"]


def attempts(guest, stations):
    actual = [p for p in rpc(guest, "attempts") if p["stage"] != "setup"]
    kinds = {"preview": "access_preview", "pending": "inspect_keys"}
    statuses = {"verified": "done", "denied": "failed"}
    expected = Counter((kinds.get(p["stage"], "login"), p["port"], statuses[p["result"]])
                       for p in actual)
    recorded = Counter()
    for station in stations:
        entries = [x for x in history(station.root) if x["kind"] != "install_key"]
        assert [x["kind"] for x in entries[:2]] == ["access_preview"] * 2
        recorded.update((x["kind"], x["port"], x["status"]) for x in entries)
    assert recorded == expected
    return Counter(p["stage"] for p in actual)


def rejected(port, station):
    with client(station.tls, port, station.owner) as channel:
        assert channel.receive() == BLOCKED


def install_status(station):
    return [entry["status"] for entry in history(station.root) if entry["kind"] == "install_key"]


def interrupted_frame(station, ctx):
    # A disposable peer starts the result but closes mid-frame. No live
    # guest is involved here. The real Rust attempt must still be finalized.
    def truncate(owner, channel):
        assert owner == station.owner
        channel.send(dict(context=ctx, base=GENESIS, coordinated=secrets.token_hex(32)))
        assert channel.receive() == {"action": "review"}
        step = secrets.token_hex(16)
        channel.send(dict(probe="preview", port=2222, proof_step=step))
        assert channel.receive() == dict(logged=True, proof_step=step)
        channel._sock.sendall(b'{"verified":')

    with server(station.tls, truncate) as port:
        assert station.run(port) == {"blocked": "RESULT_UNKNOWN"}
    assert [x["status"] for x in history(station.root)] == ["unknown"]
    assert not vault(station.root).exists()


def exercise(guest, binary, directory, partition):
    ctx = rpc(guest, "context")
    initial = rpc(guest, "witness")
    tls = directory / "tls"
    tls.mkdir()
    issue(tls)
    db = directory / "coordinator.db"
    witness = directory / "anchor" / "version"
    witness.parent.mkdir()
    Store.create(db, witness, ctx)
    old = directory / "old.db"
    shutil.copyfile(db, old)
    with ExitStack() as stack:
        def station(owner):
            root = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix="access-typed-")))
            return Station(owner, root, binary, tls)

        left, right = station("left"), station("right")
        if partition:
            interrupted_frame(station("left"), ctx)
            interrupted = station("right")
            with coordinator(guest, directory, binary) as port:
                with client(tls, port, "left") as channel:
                    assert "coordinated" in channel.receive()
                    channel.send({"action": "review"})
                    probe = channel.receive()
                    assert "proof_step" in probe
                    channel.send({"logged": True, "proof_step": "wrong"})
                    assert channel.receive() == BLOCKED
                assert interrupted.run(port, fault="drop_proof") == {"blocked": "RESULT_UNKNOWN"}
                assert [x["status"] for x in history(interrupted.root)] == ["unknown"]
                assert not vault(interrupted.root).exists()
                assert left.run(port, fault="partition") == {"blocked": "RESULT_UNKNOWN"}
            frozen = Store(db, witness).read()
            assert frozen["active"]["stage"] == "pending_reserve" and frozen["head"] == GENESIS
            assert install_status(left) == ["unknown"]
            with coordinator(guest, directory, binary) as port:
                rejected(port, right)
                rejected(port, left)
            assert Store(db, witness).read() == frozen and rpc(guest, "witness") == initial
            actual = [p for p in rpc(guest, "attempts") if p["stage"] != "setup"]
            assert [p["stage"] for p in actual] == ["preview"] * 3
            assert [x["status"] for x in history(left.root) if x["kind"] == "access_preview"] == ["done"] * 2
            print("PASS stale permission rejected, interrupted login recorded as unknown")
            print("PASS disconnect after durable claim, neither station can retry on restart")
            return

        malformed, other = station("right"), station("left")
        with coordinator(guest, directory, binary, crash=True) as port:
            def oversized(frame):
                return dict(frame, reference=dict(frame["reference"], digest="0" * 17000))
            assert malformed.run(port, fault=oversized) == {"blocked": "PLAN_STALE"}
            def tamper(frame):
                return dict(frame, reference=dict(frame["reference"], digest="0" * 64))
            assert other.run(port, fault=tamper) == {"blocked": "PLAN_STALE"}
            assert install_status(other) == ["failed"]
            replay = station("right")
            assert replay.run(port, fault=lambda _: other.dispatch) == {"blocked": "PLAN_STALE"}
            assert install_status(replay) == ["failed"]
            assert Store(db, witness).read()["active"] is None
            print("PASS forged digest and a genuine plan from another TLS session refused")
            barrier = threading.Barrier(2)
            with ThreadPoolExecutor(max_workers=2) as pool:
                results = list(pool.map(lambda s: s.run(port, barrier=barrier), [left, right]))
            assert sorted(r["blocked"] for r in results) == ["PLAN_STALE", "RESULT_UNKNOWN"]
        state = Store(db, witness).read()
        active = state["active"]
        assert active["stage"] == "pending_apply"
        winner, loser = (left, right) if active["owner"] == "left" else (right, left)
        assert active["plan"]["reference"] == winner.dispatch["reference"]
        assert state["head"] == advance(GENESIS, event(active["plan"]))
        assert install_status(winner) == ["unknown"] and install_status(loser) == ["failed"]
        print("PASS two unlocked writers, one reservation and replacement, lost reply and coordinator crash")
        stations = [left, right, other, replay, malformed]
        assert attempts(guest, stations) == {"preview": 10, "reserve": 3, "apply": 1}
        sealed = vault(winner.root).read_bytes()
        observed = rpc(guest, "witness")
        assert observed != initial
        with coordinator(guest, directory, binary) as port:
            rejected(port, loser)
            with client(tls, port, winner.owner) as channel:
                assert "coordinated" in channel.receive()
                channel.send(winner.dispatch)
                assert channel.receive() == BLOCKED
            assert "blocked" in winner.run(port, mode="locked")
            assert winner.run(port, mode="restore") == dict(status="pending", content="desired", write=False)
        assert attempts(guest, stations) == {"preview": 10, "reserve": 3, "apply": 1, "pending": 1}
        assert vault(winner.root).read_bytes() == sealed
        assert Store(db, witness).read() == state and rpc(guest, "witness") == observed
        print("PASS owner-only read after unlock, unchanged vault, version and guest, no replay")
        shutil.copyfile(old, db)
        try:
            Store(db, witness).read()
        except Refused:
            pass
        else:
            raise AssertionError("restored database accepted")
        assert rpc(guest, "witness") == observed
        print("PASS restoring the pre-race SQLite snapshot conflicts with the separate witness")


if __name__ == "__main__":
    suites = sys.argv[1:] or ["bookworm", "trixie"]
    if not __debug__ or not set(suites) <= {"bookworm", "trixie"}:
        raise SystemExit("Run without -O and use bookworm or trixie")
    binary = test_binary()
    for suite in suites:
        print("Coordinated managed fixture", suite)
        args = ["docker", "run", "--rm", "--init", "--network", "none", "-i",
                "-e", "ACCESS_MANAGED_LAB=1", "-e", "ACCESS_TYPED_LAB=1",
                "--entrypoint", "/bin/bash", image(suite, managed=True), "start.sh"]
        for partition in (True, False):
            with tempfile.TemporaryDirectory(prefix="access-coord-") as tmp, process(args) as guest:
                exercise(guest, binary, Path(tmp), partition)
