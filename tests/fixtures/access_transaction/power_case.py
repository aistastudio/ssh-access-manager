"""Fixed two-boot recovery case. Only the disposable lab guest can run it."""
import base64
import hashlib
import os
from pathlib import Path
import pwd
import sys

LAB = Path("/opt/access-lab")
STATE = Path("/var/lib")
TARGET = STATE / "access-managed" / "tester"


def public_line(index):
    # Synthetic SSH wire blobs for storage tests. There is no SSH service here.
    blob = b"\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20" + bytes([index]) * 32
    return "ssh-ed25519 " + base64.b64encode(blob).decode("ascii")


def as_registrar(account, operation):
    pid = os.fork()
    if pid == 0:
        os.setgroups([])
        os.setgid(account.pw_gid)
        os.setuid(account.pw_uid)
        operation()
        os._exit(0)
    assert os.waitpid(pid, 0)[1] == 0, "Registrar failed"


def main():
    if (not __debug__ or os.getuid() != 0 or Path(__file__).parent != LAB or Path.cwd() != LAB
            or "access_lab=stage31e" not in Path("/proc/cmdline").read_text().split()
            or Path("/fixture-data/stage31e").read_bytes() != b"ST-3.1e\n"
            or {p.name for p in Path("/sys/class/net").iterdir()} != {"lo"}
            or not any(row.split()[:3] == ["/dev/vda", "/var/lib", "ext4"]
                       for row in Path("/proc/mounts").read_text().splitlines())):
        raise SystemExit("Requires the disposable power-loss VM")
    sys.path.insert(0, str(LAB))
    import ledger
    import managed_file as files

    account = pwd.getpwnam("registrar")
    assert account.pw_uid and account.pw_gid
    original = (public_line(1) + "\n").encode()
    candidate = public_line(2)
    before = files.version(original)
    after = files.version(original + (candidate + "\n").encode())
    plan = hashlib.sha256((before + after).encode()).hexdigest()
    binding = hashlib.sha256((str(TARGET) + plan + candidate).encode()).hexdigest()
    event = dict(id=os.environ["ACCESS_POWER_ID"], phase="reserved", plan=plan, binding=binding)
    anchor = ledger._advance(ledger.GENESIS, event)
    if sys.argv[1:] == ["prepare"]:
        os.umask(0o022)
        TARGET.parent.mkdir(mode=0o755)
        (STATE / "access-backups").mkdir(mode=0o700)
        journal = STATE / "access-ledger"
        journal.mkdir(mode=0o700)
        os.chown(journal, account.pw_uid, account.pw_gid)
        TARGET.write_bytes(original)
        os.sync()  # Only the initial, otherwise empty guest filesystem.
        as_registrar(account, lambda: ledger.append(ledger.GENESIS, event))
        as_registrar(account, lambda: ledger.require_reservation(anchor, event))
        assert files.apply(event, before, candidate) == after
        # The controller cuts power before a terminal event is published.
        print("POWER_CUT_READY", anchor["head"], flush=True)
    elif sys.argv[1:] == ["verify"]:
        assert os.environ["ACCESS_POWER_ANCHOR"] == anchor["head"]
        as_registrar(account, lambda: ledger.require_reservation(anchor, event))
        assert files.inspect(event, before, after) == "applied"
        assert files.snapshot() == after
        # Deliberately separate recovery decision, never replay the addition.
        assert files.rollback(event, before, after)
        assert files.snapshot() == before and TARGET.read_bytes() == original
        terminal = dict(event, phase="rolled_back")
        as_registrar(account, lambda: ledger.append(anchor, terminal))
        as_registrar(account, lambda: ledger.read(ledger._advance(anchor, terminal)))
        print("POWER_RECOVERY_OK", flush=True)
    else:
        raise ValueError("Invalid power fixture mode")


if __name__ == "__main__":
    main()
