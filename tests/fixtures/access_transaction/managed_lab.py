"""One trusted controller per disposable host. No writes via an SSH account."""
from contextlib import ExitStack
import hashlib
import json
import os
from pathlib import Path
import pwd
import stat
import subprocess
import sys

LAB = Path("/opt/access-lab")
STATE = Path("/var/lib")
TARGET = STATE / "access-managed" / "tester"
BACKUPS = STATE / "access-backups"
LEDGER = STATE / "access-ledger"


def digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def registrar(work):
    account = pwd.getpwnam("registrar")
    assert account.pw_uid != 0 and account.pw_gid != 0
    pid = os.fork()
    if pid == 0:
        try:
            os.setgroups([])
            os.setgid(account.pw_gid)
            os.setuid(account.pw_uid)
            work()
        except BaseException:
            os._exit(1)
        os._exit(0)
    if os.waitpid(pid, 0)[1] != 0:
        raise ValueError("Registrar refused the operation")


def policy(config, *, source=TARGET, port=2222):
    output = subprocess.check_output([
        "/usr/sbin/sshd", "-T", "-f", str(config), "-C",
        f"user=tester,host=127.0.0.1,addr=127.0.0.1,laddr=127.0.0.1,lport={port}",
    ], timeout=5).decode()
    expected = {"authorizedkeysfile": str(source), "authorizedkeyscommand": "none",
                "trustedusercakeys": "none", "pubkeyauthentication": "yes", "strictmodes": "yes",
                "authenticationmethods": "publickey", "passwordauthentication": "no",
                "kbdinteractiveauthentication": "no", "permitrootlogin": "no"}
    for key, value in expected.items():
        if [line for line in output.splitlines() if line.startswith(key + " ")] != [key + " " + value]:
            raise ValueError("Unsupported access policy")
    return digest(output)


def current_context(client, original):
    observed = policy(driver.DATA / "sshd_config")
    backup_policy = policy(driver.DATA / "reserve_config", source=driver.DATA / "reserve.pub", port=2223)
    candidate = (client.line("candidate") + "\n").encode()
    return dict(path=str(TARGET), user="tester", host="127.0.0.1", port=2222,
                pin=fingerprint(driver.DATA, "host"), login=fingerprint(driver.DATA, "login"),
                candidate=fingerprint(driver.DATA, "candidate"), policy=observed,
                recovery=fingerprint(driver.DATA, "other"), recovery_policy=backup_policy,
                before=files.version(original), after=files.version(original + candidate))


def _witness_file(directory, name):
    with ExitStack() as stack:
        path = files._opened(stack, name, os.O_PATH | os.O_NOFOLLOW, directory)
        info = os.fstat(path)
        content = None
        if stat.S_ISREG(info.st_mode):
            fd = files._opened(stack, f"/proc/self/fd/{path}", os.O_RDONLY | os.O_NOATIME)
            with os.fdopen(fd, "rb", closefd=False) as stream:
                content = hashlib.file_digest(stream, "sha256").hexdigest()
        revision = files._revision(info)
        if files._revision(os.stat(name, dir_fd=directory, follow_symlinks=False)) != revision:
            raise ValueError("File changed during witness")
        return revision, content


def witness(client):
    rows = [client.witness(account_files=False)]
    for folder in (TARGET.parent, BACKUPS, LEDGER):
        with ExitStack() as stack:
            directory = files._opened(stack, folder, files.DIR_FLAGS | os.O_NOATIME)
            revision = files._revision(os.fstat(directory))
            rows.append([str(folder), *revision, None])
            for name in sorted(os.listdir(directory)):
                entry, content = _witness_file(directory, name)
                rows.append([str(folder / name), *entry, content])
            if files._revision(folder.lstat()) != revision:
                raise ValueError("Directory changed during witness")
    return digest(rows)


def check_review(request, context):
    plan = request["plan"]
    if (not isinstance(plan, dict)
            or set(plan) != {"context", "id", "client", "base", "operation", "reviewed_ns"}
            or plan["client"] not in ("left", "right")
            or plan["operation"] != "add" or plan["context"] != context):
        raise ValueError("Invalid reviewed plan")
    reference = dict(id=plan["id"], plan=digest(plan))
    event = dict(reference, phase="reserved",
                 binding=digest(dict(reference=reference, context=context)))
    if request["event"] != event:
        raise ValueError("Plan binding changed")
    return plan, event


def require_reconcile():
    if (os.environ.get("ACCESS_BACKUP_LAB") != "1"
            or os.environ.get("ACCESS_RECONCILE_LAB") != "1"):
        raise ValueError("Requires the reconciliation fixture")


def restart_reader():
    require_reconcile()
    python = "/usr/bin/python3"
    os.execv(python, [python, "-I", "-B", "-u", str(LAB / "managed_lab.py"), "--backup-reader"])


class Host:
    def __init__(self):
        self.client = driver.Client()
        self.reserve = driver.Client(port=2223)
        self.attempts = []
        self.policy = policy(driver.DATA / "sshd_config")
        self.initial = self.client.witness(account_files=False)
        self.original = (self.client.line("login") + "\n").encode()
        self.original_version = files.version(self.original)
        assert files.snapshot() == self.original_version
        self.context = self.current()
        assert self.probe("setup", "login") and self.probe("setup", "other", reserve=True)
        assert not self.probe("setup", "other") and not self.probe("setup", "login", reserve=True)
        assert not self.probe("setup", "candidate")
        self.isolation()

    def probe(self, stage, key, *, reserve=False, nonce=None):
        client = self.reserve if reserve else self.client
        attempt = dict(stage=stage, port=client.port, role=key, result="unknown")
        self.attempts.append(attempt)
        verified = client.prove(key, nonce)
        attempt["result"] = "verified" if verified else "denied"
        return verified

    def isolation(self):
        tester = pwd.getpwnam("tester")
        # No successful write even through a second process under the login UID.
        checks = """import os
for path, flags in [('/var/lib/access-managed/tester', os.O_WRONLY),
                    ('/var/lib/access-managed/extra', os.O_WRONLY | os.O_CREAT),
                    ('/var/lib/access-backups', os.O_RDONLY),
                    ('/var/lib/access-ledger', os.O_RDONLY)]:
    try:
        os.open(path, flags)
    except PermissionError:
        continue
    raise AssertionError('Unexpected account access')
"""
        subprocess.run(["/usr/bin/python3", "-I", "-B", "-c", checks], check=True,
                       user=tester.pw_uid, group=tester.pw_gid, extra_groups=[], timeout=5)

    def current(self):
        context = current_context(self.client, self.original)
        if context["policy"] != self.policy or self.client.witness(account_files=False) != self.initial:
            raise ValueError("Configuration or account changed")
        return context

    def check(self, request):
        plan, event = check_review(request, self.context)
        if self.current() != self.context:
            raise ValueError("Invalid reviewed plan")
        return plan, event

    def execute(self, request):
        action = request["action"]
        if action == "attempts":
            assert len(self.attempts) == self.client.count + self.reserve.count
            return self.attempts
        if action == "review":
            if files.snapshot() != self.original_version or not self.probe("preview", "login"):
                raise ValueError("No addition to review")
            return self.current()
        if action == "unsupported":
            return policy(driver.DATA / "reserve_config")
        if action == "witness":
            return {"digest": witness(self.client)}
        plan, event = self.check(request)
        anchor = request["anchor"]
        before, after = self.context["before"], self.context["after"]
        if action == "reserve":
            if (anchor != plan["base"] or files.snapshot() != before
                    or not self.probe(action, "login") or not self.probe(action, "other", reserve=True)
                    or self.probe(action, "candidate")):
                raise ValueError("Stale plan or missing recovery login")
            registrar(lambda: ledger.append(anchor, event))
            return ledger._advance(anchor, event)

        if anchor != ledger._advance(plan["base"], event):
            raise ValueError("Wrong transaction version")
        registrar(lambda: ledger.require_reservation(anchor, event))
        state = files.inspect(event, before, after)
        if action == "status":
            return {"state": state}
        if action == "apply" and state == "unstarted":
            if not self.probe(action, "other", reserve=True):
                raise ValueError("No recovery login")
            if files.apply(event, before, self.client.line("candidate")) != after:
                raise ValueError("Unverified publication")
            self.isolation()
            return {"state": files.inspect(event, before, after)}
        if action == "foreign_edit" and state in ("applied", "unstarted"):
            # Simulate another administrator outside the normal trust boundary.
            with TARGET.open("ab") as target:
                target.write(b"# changed by fixture administrator\n")
            return {"state": files.inspect(event, before, after)}
        if action not in ("committed", "rolled_back") or state != "applied":
            raise ValueError("Outcome unknown or foreign edit")
        if action == "rolled_back" and not files.rollback(event, before, after):
            raise ValueError("Rollback could not be verified")
        expected = "original" if action == "rolled_back" else "applied"
        if (not self.probe(action, "login") or not self.probe(action, "other", reserve=True)
                or self.probe(action, "candidate") != (action == "committed")
                or self.current() != self.context
                or files.inspect(event, before, after) != expected):
            raise ValueError("Fresh SSH evidence or file verification failed")
        terminal = dict(event, phase=action)
        registrar(lambda: ledger.append(anchor, terminal))
        return ledger._advance(anchor, terminal)


if __name__ == "__main__":
    if (Path(__file__).parent != LAB or os.environ.get("ACCESS_MANAGED_LAB") != "1"
            or not __debug__ or os.getuid() != 0):
        raise SystemExit("Requires the managed container")
    sys.path.insert(0, str(LAB))
    import driver
    import ledger
    import managed_file as files
    from access_preview import unique_fields
    from bridge import fingerprint
    driver.require_fixture()
    if any(os.path.lexists(p) for p in (driver.SSH, driver.JOURNAL)):
        raise SystemExit("Fixture already initialized")
    if sys.argv[1:] == ["--backup-reader"]:
        require_reconcile()
        from backup_reader import BackupReader
        host = BackupReader(driver.Client())
        print(json.dumps({"reader": True}), flush=True)
    elif sys.argv[1:]:
        raise SystemExit("Unsupported fixture arguments")
    elif os.environ.get("ACCESS_BACKUP_LAB") == "1":
        from backup_host import BackupHost
        host = BackupHost()
    elif os.environ.get("ACCESS_TYPED_LAB") == "1":
        from typed_host import TypedHost
        host = TypedHost()
    else:
        host = Host()
    # The sole controller serializes all mutations. SSH only supplies login evidence.
    while raw := sys.stdin.buffer.readline(16385):
        if len(raw) > 16384:
            raise SystemExit("Oversized request")
        try:
            result = host.execute(json.loads(raw, object_pairs_hook=unique_fields))
        except (ValueError, KeyError, TypeError, OSError, RecursionError, subprocess.SubprocessError):
            result = {"status": "blocked"}
        print(json.dumps(result), flush=True)
