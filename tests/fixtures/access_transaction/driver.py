"""Test coordinator. Only used inside the isolated Docker fixture."""
from copy import deepcopy
import hashlib
import json
import os
from pathlib import Path
import pwd
import secrets
import select
import signal
import shutil
import stat
import subprocess
import sys
import threading
import time

LAB = Path("/opt/access-lab")
DATA = Path("/fixture-data")
HOME = Path("/home/tester")
SSH = HOME / ".ssh"
JOURNAL = Path("/var/lib/ssh-access-test")
TARGET = SSH / "authorized_keys"
KEYS = ("login", "candidate", "other")


def require_fixture():
    if (not __debug__ or os.getuid() != 0 or Path.cwd() != LAB
            or not Path("/.dockerenv").is_file() or Path(__file__).parent != LAB
            or (DATA / "stage31b").read_bytes() != b"ST-3.1b\n"
            or {p.parent.name for p in Path("/sys/class/net").glob("*/flags")
                if int(p.read_text(), 16) & 1} != {"lo"}
            or pwd.getpwnam("tester").pw_dir != str(HOME)):
        raise SystemExit("Requires the isolated test container")


def digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True).encode()).hexdigest()


class Client:
    def __init__(self, port=2222):
        require_fixture()
        assert port in (2222, 2223)
        self.port = port
        self.last_proof_nonce = None
        self.attempts = []
        self.previews = {}
        self.lock = threading.Lock()

    @property
    def count(self):
        return len(self.attempts)

    def reset(self):
        require_fixture()
        self.previews.clear()
        account = pwd.getpwnam("tester")
        for path in (SSH, JOURNAL):
            if path.exists():
                shutil.rmtree(path)
            path.mkdir(mode=0o700)
            os.chown(path, account.pw_uid, account.pw_gid)
        TARGET.write_text(self.line("login") + "\n")
        TARGET.chmod(0o600)
        os.chown(TARGET, account.pw_uid, account.pw_gid)

    def witness(self, *, account_files=True):
        rows = []
        for name in ("sshd", "reserve"):
            pid = int((DATA / (name + ".pid")).read_text())
            os.kill(pid, 0)
            info = Path(f"/proc/{pid}/stat").read_text().split()
            assert info[2] in {"R", "S"}, "SSH service is not running"
            rows.append([pid, info[21]])
        user_paths = (HOME, *sorted(HOME.rglob("*")), JOURNAL, *sorted(JOURNAL.rglob("*"))) if account_files else ()
        for path in (*user_paths,
                     Path("/etc/passwd"), Path("/etc/group"), Path("/etc/shadow"),
                     Path("/etc/gshadow"), DATA / "sshd_config", DATA / "reserve_config",
                     DATA / "revoked", DATA / "reserve.pub"):
            st = path.lstat()
            rows.append([str(path), st.st_dev, st.st_ino, st.st_mode, st.st_nlink, st.st_uid,
                         st.st_gid, st.st_size, st.st_mtime_ns, st.st_ctime_ns,
                         hashlib.sha256(path.read_bytes()).hexdigest() if stat.S_ISREG(st.st_mode) else None])
        return digest(rows)

    def line(self, key):
        if key not in KEYS:
            raise ValueError("unexpected test key")
        return " ".join((DATA / (key + ".pub")).read_text().split()[:2])

    def _exchange(self, key, request, nonce=None):
        if key not in KEYS:
            raise ValueError("unexpected test key")
        if nonce is None:
            nonce = secrets.token_hex(16)
        if not isinstance(nonce, str) or len(nonce) != 32 or any(c not in "0123456789abcdef" for c in nonce):
            raise ValueError("Invalid fixture nonce")
        raw = json.dumps(dict(request=request, nonce=nonce)).encode()
        args = ["/usr/bin/ssh", "-F", "/dev/null", "-T", "-p", str(self.port),
                "-i", str(DATA / key), "-oBatchMode=yes", "-oIdentitiesOnly=yes",
                "-oIdentityAgent=none", "-oControlPath=none", "-oStrictHostKeyChecking=yes",
                "-oGlobalKnownHostsFile=/dev/null", "-oUserKnownHostsFile=/fixture-data/known_hosts",
                "-oUpdateHostKeys=no", "-oConnectTimeout=5", "tester@127.0.0.1",
                "exec /usr/bin/python3 -I -B /opt/access-lab/remote.py " + nonce]
        entry = dict(action=request["action"], key=key, result="lost")
        with self.lock:
            self.attempts.append(entry)
        with subprocess.Popen(args, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE, env={"LC_ALL": "C"}) as proc:
            try:
                if not select.select([proc.stdout], [], [], 10)[0]:
                    raise TimeoutError("SSH fixture greeting timed out")
                if proc.stdout.readline(128) != f"READY {nonce}\n".encode():
                    _, err = proc.communicate(timeout=5)
                    if (request["action"] == "prove" and proc.returncode == 255
                            and b"Permission denied (publickey)" in err):
                        entry["result"] = "denied"
                        return "denied"
                    raise RuntimeError(f"Unexpected SSH greeting, exit {proc.returncode}")
                if request.get("fault") == "disconnect":
                    proc.stdin.write(raw)
                    proc.stdin.close()
                    if not select.select([proc.stdout], [], [], 10)[0]:
                        raise TimeoutError("Missing disconnect barrier")
                    assert proc.stdout.readline(128) == b"DISCONNECT\n"
                    proc.kill()
                    assert proc.wait(timeout=5) == -signal.SIGKILL, "SSH completed before disconnect"
                    return "lost"
                out, err = proc.communicate(raw, timeout=25)
            except subprocess.TimeoutExpired:
                if request.get("fault"):
                    raise
                return "lost"
            finally:
                if proc.poll() is None:
                    proc.kill()
            if proc.returncode == 255:
                return "lost"
            if proc.returncode == 77 and request.get("fault") in (
                    "during_staging", "before_replace", "after_replace", "after_commit",
                    "before_rollback", "after_rollback"):
                return "lost"
            if proc.returncode != 0:
                # The endpoint and its errors are confined to the synthetic lab.
                raise RuntimeError(f"Fixture {request['action']} exited {proc.returncode}: "
                                   + err.decode(errors="replace")[-800:])
            response = json.loads(out)
            assert response["request_hash"] == hashlib.sha256(raw).hexdigest()
            result = response["result"]
            entry["result"] = "snapshot" if isinstance(result, dict) else result
            if request["action"] == "prove" and result == "verified":
                self.last_proof_nonce = nonce
            return result

    def prove(self, key, nonce=None, *, disconnect=False):
        self.last_proof_nonce = None
        request = {"action": "prove"}
        if disconnect:
            request["fault"] = "disconnect"
        status = self._exchange(key, request, nonce)
        if status not in {"verified", "denied"}:
            raise RuntimeError("Indeterminate SSH proof")
        return status == "verified"

    def prepare(self, key="candidate"):
        line = self.line(key)
        started = time.monotonic()
        snapshot = self._exchange("login", dict(action="preview", line=line))
        if (not isinstance(snapshot, dict) or snapshot["account"] != "tester"
                or snapshot["source"] != "127.0.0.1" or snapshot["present"]):
            raise ValueError("No complete addition to review")
        plan = dict(id=secrets.token_hex(16), line=line, snapshot=snapshot)
        self.previews[plan["id"]] = dict(digest=digest(plan), deadline=started + 600, state="ready")
        return plan

    def cancel(self, plan):
        with self.lock:
            ref = self.previews[plan["id"]]
            assert ref["digest"] == digest(plan) and ref["state"] == "ready"
            ref["state"] = "cancelled"

    def recover(self, plan):
        # A restarted operator can inspect or resolve, but cannot apply a
        # cached plan. The server independently checks its original digest.
        plan = deepcopy(plan)
        self.previews[plan["id"]] = dict(digest=digest(plan), deadline=0, state="recovery")
        return self.request("status", plan)

    def request(self, action, plan, fault=""):
        plan = deepcopy(plan)
        if action not in ("apply", "status", "rollback", "commit"):
            raise ValueError("Invalid fixture action")
        if action == "commit":
            return self.commit(plan, fault)
        with self.lock:
            ref = self.previews.get(plan["id"])
            if not ref or ref["digest"] != digest(plan):
                return "rejected"
            if ref["state"] == "cancelled":
                return "cancelled"
            if ref["state"] == "uncertain" and action != "status":
                return "rejected"
            if action == "apply":
                if time.monotonic() >= ref["deadline"]:
                    return "rejected"
                ref["state"] = "started"
        return self._send(action, plan, fault)

    def _send(self, action, plan, fault):
        result = self._exchange("login", dict(action=action, plan=plan, fault=fault))
        with self.lock:
            ref = self.previews[plan["id"]]
            if result == "lost":
                ref["state"] = "uncertain"
            elif action == "status" and ref["state"] == "uncertain" and result not in {"busy", "unknown"}:
                ref["state"] = "started"
        return result

    def commit(self, plan, fault=""):
        plan = deepcopy(plan)
        status = self.request("status", plan)
        if status in {"committed", "committed_changed"}:
            return status
        if status != "pending":
            return "rejected"
        key = next((name for name in KEYS[1:] if self.line(name) == plan["line"]), None)
        if not key or not self.prove(key) or not self.prove("login"):
            return "rejected"
        return self._send("commit", plan, fault)


if __name__ == "__main__":
    require_fixture()
    sys.path.insert(0, str(LAB))
    import recovery
    import scenarios
    client = Client()
    client.reset()
    scenarios.run(client)
    recovery.run(client)
    print("PASS transaction acceptance")
