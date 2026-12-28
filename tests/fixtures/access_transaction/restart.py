"""Black-box process restart and receipt recovery against offline Debian SSH."""
from contextlib import contextmanager
import json
import os
from pathlib import Path
import secrets
import select
import shutil
import subprocess
import sys
import tempfile

LAB = Path(__file__).parent
CLIENT = "audit::receipt_fixture::restart_client"
BLOCKED = {"blocked": True}


def test_binary():
    result = subprocess.run(
        ["cargo", "test", "--locked", "-p", "ssh-access-manager", "--lib",
         "--no-run", "--message-format=json"], capture_output=True, text=True)
    binary = None
    for line in result.stdout.splitlines():
        obj = json.loads(line)
        if obj["reason"] == "compiler-message":
            print(obj["message"]["rendered"], file=sys.stderr)
        if (obj["reason"] == "compiler-artifact" and obj["target"]["name"] == "ssh_access_manager_lib"
                and obj["profile"]["test"] and obj.get("executable")):
            binary = obj["executable"]
    if result.returncode or not binary:
        raise RuntimeError(result.stderr)
    return binary


def image(suite, trust=False, managed=False, backups=False, reconcile=False):
    # The build context contains no host profiles, credentials or test vault.
    with tempfile.TemporaryDirectory() as tmp:
        files = ("driver.py", "bridge.py", "scenarios.py", "remote.py", "transaction.py", "start.sh")
        if trust:
            files += ("admission.py", "ledger.py", "trust_fixture.py")
        if managed:
            files += ("managed_file.py", "ledger.py", "managed_lab.py", "typed_host.py")
        if backups:
            files += ("backup_host.py", "backup_guard_cases.py")
        if reconcile:
            files += ("backup_reader.py",)
        for name in files:
            shutil.copyfile(LAB / name, Path(tmp) / name)
        shutil.copyfile("src-tauri/src/access_preview.py", Path(tmp) / "access_preview.py")
        (Path(tmp) / "Dockerfile").write_text((LAB / "Dockerfile").read_text()
                                             + "\nCOPY *.py start.sh ./\n")
        return subprocess.check_output(["docker", "build", "--quiet", "--build-arg",
                                        f"SUITE={suite}", tmp], text=True).strip()


@contextmanager
def process(args, **options):
    with subprocess.Popen(args, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                          bufsize=0, **options) as proc:
        try:
            yield proc
            proc.stdin.close()
            assert proc.wait(timeout=15) == 0, "test subprocess failed"
        finally:
            if proc.poll() is None:
                proc.kill()


def send(proc, request):
    data = json.dumps(request).encode() + b"\n"
    assert proc.stdin.write(data) == len(data)


def receive(proc, marker=b""):
    while True:
        if not select.select([proc.stdout], [], [], 35)[0]:
            raise TimeoutError("test process did not respond")
        line = proc.stdout.readline(16384)
        if not line:
            raise RuntimeError("test process exited before responding")
        if marker in line:
            return json.loads(line.partition(marker)[2] if marker else line)


def rpc(server, action, **args):
    send(server, dict(action=action, **args))
    return receive(server)


@contextmanager
def rust(binary, mode, request, **kwargs):
    env = dict(os.environ, SSH_ACCESS_RECEIPT_FIXTURE="1")
    with process([binary, "--ignored", "--exact", CLIENT, "--nocapture", "--test-threads=1"],
                 env=env) as proc:
        send(proc, dict(request, mode=mode, **kwargs))
        yield proc


def reply(proc):
    return receive(proc, b"RECOVERY ")


def reserve(binary, params, plan, current):
    with rust(binary, "prepare", params, plan=plan, current=current) as first, \
            rust(binary, "prepare", params, plan=plan, current=current) as second:
        for proc in (first, second):
            assert reply(proc) == {"ready": True}
        for proc in (first, second):
            send(proc, {"go": True})
        results = [reply(first), reply(second)]
    assert results.count(BLOCKED) == 1
    ref = next(r for r in results if r != BLOCKED)
    assert ref["id"] == plan["id"] and len(ref["digest"]) == 64
    return ref


def recover(server, binary, params, ref, proof=False, change=None, invalid=None, drop_candidate=False):
    before = rpc(server, "witness")
    ctx = rpc(server, "context")
    if invalid:
        ctx.update(invalid)
    with rust(binary, "invalid" if invalid else "restore", params, context=ctx) as proc:
        discovered = reply(proc)
        if invalid:
            assert rpc(server, "witness") == before
            return discovered
        assert discovered["reference"] == ref
        status_session, *sessions = discovered["sessions"]
        report = rpc(server, "status", session=status_session, **discovered["reference"])
        bound = (report.get("session") == status_session
                 and all(report.get(k) == v for k, v in discovered["reference"].items())
                 and report.get("status") in {"pending", "committed", "committed_changed"})
        proofs = {}
        if proof and bound:
            proofs = rpc(server, "proof", sessions=sessions, drop_candidate=drop_candidate)
        payload = dict(report=report, context=rpc(server, "context"), proof=proofs)
        if change:
            change(payload)
        send(proc, payload)
        result = reply(proc)
    assert rpc(server, "witness") == before, "a read-only check changed the fixture"
    return result


def run(server, binary, root):
    key = secrets.token_hex(32)
    ctx = rpc(server, "context")
    params = dict(root=str(root), key=key, context=ctx)
    plan = rpc(server, "prepare")
    current = rpc(server, "recheck")["snapshot"]
    ref = reserve(binary, params, plan, current)
    vault = root / "access-receipts" / "access-audits.vault"
    ciphertext = vault.read_bytes()
    assert ciphertext and all(v.encode() not in ciphertext for v in
                              (ref["id"], ctx["pin"], ctx["login"], ctx["candidate"], key))
    print("PASS two Rust writers, one encrypted receipt, both processes exited")

    with rust(binary, "unavailable", params, key=secrets.token_hex(32)) as proc:
        assert reply(proc) == BLOCKED
    for changes in (dict(host="wrong.example"), dict(port=2223), dict(user="other"),
                    dict(pin=ctx["login"]), dict(login=ctx["candidate"]),
                    dict(candidate=ctx["login"])):
        assert recover(server, binary, params, ref, invalid=changes) == BLOCKED
    assert vault.read_bytes() == ciphertext
    print("PASS wrong protector, endpoint, user, host pin or local key blocked before SSH")

    # The checkpoint may exist even if no remote request ever arrived.
    assert recover(server, binary, params, ref, proof=True) == BLOCKED
    assert rpc(server, "start", **ref) == {"status": "lost"}
    before = rpc(server, "witness")
    for field in ("id", "digest"):
        wrong = dict(ref)
        wrong[field] = "0" * len(wrong[field])
        assert rpc(server, "status", session=secrets.token_hex(16), **wrong) == {"status": "unknown"}
    assert rpc(server, "witness") == before
    for change in (lambda r: r["report"].update(digest="0" * 64),
                   lambda r: r["report"].update(id="0" * 32),
                   lambda r: r["context"].update(user="replaced")):
        assert recover(server, binary, params, ref, change=change) == BLOCKED
    assert recover(server, binary, params, ref) == dict(
        status="pending", historical="unestablished", content="desired", logins="unverified")
    print("PASS lost SSH response, recovery by ID and digest, no reapplication")

    # Only the existing lab client commits. Rust recovery has no write channel.
    assert rpc(server, "commit") == {"status": "committed"}
    assert recover(server, binary, params, ref, proof=True, drop_candidate=True) == dict(
        status="committed", historical="committed", content="desired", logins="unverified")
    old = {}
    assert recover(server, binary, params, ref, proof=True, change=old.update) == dict(
        status="committed", historical="committed", content="desired", logins="verified")
    assert recover(server, binary, params, ref, change=lambda r: r.update(proof=old["proof"])) == dict(
        status="committed", historical="committed", content="desired", logins="unverified")
    assert recover(server, binary, params, ref, change=lambda r: r.update(old)) == BLOCKED
    print("PASS stale status blocked and replayed login evidence ignored")
    assert rpc(server, "metadata") == {"status": "edited"}
    assert recover(server, binary, params, ref) == dict(
        status="committed_changed", historical="committed", content="desired", logins="unverified")
    assert rpc(server, "edit") == {"status": "edited"}
    assert recover(server, binary, params, ref) == dict(
        status="committed_changed", historical="committed", content="other", logins="unverified")
    assert vault.read_bytes() == ciphertext
    print("PASS historical commit, changed file and fresh independent logins assessed separately")


def main():
    suites = sys.argv[1:] or ["bookworm", "trixie"]
    if not __debug__ or not set(suites) <= {"bookworm", "trixie"}:
        raise SystemExit("Run without -O and use bookworm or trixie")
    binary = test_binary()
    for suite in suites:
        print("Recovery fixture", suite)
        args = ["docker", "run", "--rm", "--init", "--network", "none", "-i",
                "-e", "ACCESS_RECOVERY_LAB=1", "--entrypoint", "/bin/bash", image(suite), "start.sh"]
        with tempfile.TemporaryDirectory(prefix="access-restart-") as root, process(args) as server:
            run(server, binary, Path(root))


if __name__ == "__main__":
    main()
