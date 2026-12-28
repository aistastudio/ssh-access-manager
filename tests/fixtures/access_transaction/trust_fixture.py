"""Offline-only coordinator. The registrar and the SSH user never share a uid."""
from contextlib import ExitStack
import json
import os
from pathlib import Path
import pwd
import select
import stat
import subprocess
import sys

LAB = Path("/opt/access-lab")
DIRECTORY = Path("/var/lib/access-ledger")
JOURNAL = DIRECTORY / "journal.json"


def identity(name):
    account = pwd.getpwnam(name)
    return dict(user=account.pw_uid, group=account.pw_gid, extra_groups=[])


def child(name, action):
    return subprocess.Popen(
        ["/usr/bin/python3", "-I", "-B", "-u", str(LAB / "trust_fixture.py"), action],
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, **identity(name))


def worker(action):
    if (Path(__file__).parent != LAB or Path.cwd() != LAB or not __debug__
            or not Path("/.dockerenv").is_file() or os.getuid() == 0
            or os.environ.get("ACCESS_TRUST_LAB") != "1"):
        raise SystemExit("Requires the isolated trust fixture")
    sys.path.insert(0, str(LAB))
    if action == "registrar":
        import ledger
        request = json.loads(sys.stdin.buffer.readline(16384))
        try:
            if request["action"] == "read":
                result = ledger.read(request["anchor"])
            else:
                result = ledger.append(request["anchor"], request["event"], request.get("fault", ""))
        except (ValueError, OSError):
            result = {"status": "blocked"}
        print(json.dumps(result))
        return
    assert os.getuid() == identity("tester")["user"]
    if action == "late_edit":
        with Path("/home/tester/.ssh/authorized_keys").open("ab") as target:
            print("ready")
            assert sys.stdin.readline() == "go\n"
            target.write(b"# concurrent fixture edit\n")
    elif action == "isolation":
        for operation in (JOURNAL.read_bytes, lambda: JOURNAL.open("ab"), JOURNAL.unlink,
                          lambda: JOURNAL.rename(DIRECTORY / "other"), lambda: os.listdir(DIRECTORY)):
            try:
                operation()
            except PermissionError:
                continue
            raise AssertionError("SSH account accessed registrar storage")
    else:
        raise ValueError("Invalid fixture action")


class TrustLab:
    def __init__(self, bridge):
        bridge.driver.require_fixture()
        self.bridge = bridge
        self.images = {}
        self.registrar = identity("registrar")
        assert self.registrar["user"] != identity("tester")["user"]
        assert DIRECTORY.stat().st_uid == self.registrar["user"] != 0
        assert not list(DIRECTORY.iterdir())

    def gate(self, ref, expected):
        import admission
        plan = self.bridge.plan
        if plan["id"] != ref["id"]:
            return {"status": "conflict"}
        ctx = self.bridge.run({"action": "context"})
        witness = self.bridge.client.witness()
        fresh = self.bridge.run({"action": "recheck"})["snapshot"]
        digest = ref["digest"]
        binding = admission.bind(plan, ctx, digest)
        if binding != expected:
            return {"status": "conflict"}
        admission.check_cases(plan, ctx, digest, fresh)
        assert self.bridge.client.witness() == witness
        assert not list(DIRECTORY.iterdir())

        # Changing ownership cannot revoke a descriptor opened before the change.
        self.late_edit()
        witness = self.bridge.client.witness()
        edited = self.bridge.run({"action": "recheck"})["snapshot"]
        for snapshot in (fresh, edited):
            assert admission.decide(plan, ctx, digest, binding, snapshot) == "conflict"
        assert self.bridge.client.witness() == witness
        assert not list(DIRECTORY.iterdir())
        return {"status": "uncontrolled_writer"}

    def late_edit(self):
        import transaction as tx
        account = pwd.getpwnam("tester")
        with ExitStack() as stack:
            parent = tx.DirectoryPath(stack, [
                ("home", 0, None), ("tester", account.pw_uid, None), (".ssh", account.pw_uid, 0o700),
            ])
            fd = tx.preview.opened(stack, tx.TARGET, os.O_RDONLY | tx.OPEN_FILE, parent.fd)
            owner = os.fstat(fd)
            assert stat.S_ISREG(owner.st_mode) and owner.st_nlink == 1
            assert (owner.st_uid, owner.st_gid) == (account.pw_uid, account.pw_gid)
            original = os.pread(fd, 8192, 0)
            assert original == (self.bridge.client.line("login") + "\n").encode()
            parent.identities()
            self.write_through_open_descriptor(fd, owner)
            assert os.pread(fd, 8192, 0) == original + b"# concurrent fixture edit\n"
            parent.identities()
            assert os.path.samestat(owner, os.stat(tx.TARGET, dir_fd=parent.fd, follow_symlinks=False))

    @staticmethod
    def write_through_open_descriptor(fd, owner):
        with child("tester", "late_edit") as writer:
            try:
                assert select.select([writer.stdout], [], [], 5)[0]
                assert writer.stdout.readline() == b"ready\n"
                os.fchown(fd, 0, 0)
                os.fchmod(fd, 0o600)
                writer.communicate(b"go\n", timeout=5)
                assert writer.returncode == 0
            finally:
                if writer.poll() is None:
                    writer.kill()
                os.fchown(fd, owner.st_uid, owner.st_gid)

    def run(self, request):
        action = request["action"]
        if action in ("context", "prepare", "recheck", "witness"):
            response = self.bridge.run(request)
            if action == "prepare":
                response["line"] = self.bridge.plan["line"]
            return response
        if action == "gate":
            return self.gate(request["reference"], request["expected"])
        # Independent protocol simulation. No access to Bridge.start or commit.
        if action in ("read", "append"):
            with child("registrar", "registrar") as registrar:
                output, _ = registrar.communicate(json.dumps(request).encode(), timeout=6)
                if registrar.returncode == 77:
                    return {"status": "interrupted"}
                assert registrar.returncode == 0
                return json.loads(output)
        if action == "isolation":
            with child("tester", "isolation") as tester:
                assert tester.wait(timeout=5) == 0
        elif action == "capture":
            assert request["slot"] in ("old", "new")
            self.images[request["slot"]] = JOURNAL.read_bytes()
        elif action == "restore":
            # Privileged test-only disk image injection at a fixed path.
            data = self.images[request["slot"]]
            JOURNAL.unlink(missing_ok=True)
            JOURNAL.write_bytes(data)
            JOURNAL.chmod(0o600)
            os.chown(JOURNAL, self.registrar["user"], self.registrar["group"])
        elif action == "damage":
            mode = request["mode"]
            if mode == "permissions":
                JOURNAL.chmod(0o644)
            elif mode == "rewrite":
                # Keep the sequence, canonical encoding and transitions valid.
                # Only the independently held head should distinguish this fork.
                events = json.loads(JOURNAL.read_bytes())
                assert [e["phase"] for e in events] == ["reserved", "committed"]
                events[-1]["phase"] = "rolled_back"
                JOURNAL.write_text(json.dumps(events, sort_keys=True, separators=(",", ":")) + "\n")
            elif mode == "truncated":
                JOURNAL.write_bytes(JOURNAL.read_bytes()[:-2])
            elif mode == "symlink":
                JOURNAL.unlink()
                JOURNAL.symlink_to(DIRECTORY / "lock")
            elif mode == "missing":
                JOURNAL.unlink()
            else:
                raise ValueError("Invalid damage mode")
        else:
            return {"status": "rejected"}
        return {"status": "ok"}


if __name__ == "__main__":
    worker(sys.argv[1])
