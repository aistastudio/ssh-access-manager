import contextlib
import os
from pathlib import Path
import re
import secrets
import selectors
import signal
import subprocess
import tempfile
import time


BOOT_TIMEOUT = 90
READY = re.compile(rb"POWER_CUT_READY ([0-9a-f]{64})")


@contextlib.contextmanager
def guest(disk, phase, run_id, anchor=None):
    cmdline = (
        "console=ttyAMA0 quiet panic=-1 access_lab=stage31e "
        f"access_power_phase={phase} access_power_id={run_id}"
    )
    if anchor is not None:
        cmdline += f" access_power_anchor={anchor}"
    # Bypass the runner's page cache and let the guest explicitly flush its virtual disk.
    command = [
        "qemu-system-aarch64", "-machine", "virt", "-accel", "tcg", "-cpu", "cortex-a57",
        "-m", "256M", "-smp", "1", "-nodefaults", "-nic", "none", "-display", "none",
        "-monitor", "none", "-serial", "stdio", "-no-reboot",
        "-kernel", "/vm/kernel", "-initrd", "/vm/initramfs.cpio", "-append", cmdline,
        "-drive", f"if=none,id=state,file={disk},format=raw,cache=none",
        "-device", "virtio-blk-device,drive=state,write-cache=on",
    ]
    with subprocess.Popen(
        command, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT
    ) as process:
        try:
            yield process
        finally:
            if process.poll() is None:
                process.kill()
                process.wait(timeout=5)


def console_lines(process):
    deadline = time.monotonic() + BOOT_TIMEOUT
    pending = b""
    with selectors.DefaultSelector() as selector:
        selector.register(process.stdout, selectors.EVENT_READ)
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0 or not selector.select(remaining):
                raise TimeoutError("guest console timed out")
            data = os.read(process.stdout.fileno(), 65536)
            if not data:
                if pending:
                    print(pending.decode(errors="replace"))
                return
            *lines, pending = (pending + data).split(b"\n")
            for line in lines:
                line = line.rstrip(b"\r")
                print(line.decode(errors="replace"))
                yield line


def interrupt_guest(disk, run_id):
    with guest(disk, "prepare", run_id) as process, contextlib.closing(console_lines(process)) as lines:
        for line in lines:
            ready = READY.fullmatch(line)
            if ready is not None:
                process.kill()
                if process.wait(timeout=5) != -signal.SIGKILL:
                    raise RuntimeError("prepare guest did not exit from SIGKILL")
                print("Killed the prepare QEMU process after capturing the anchor.")
                return ready[1].decode("ascii")
        raise RuntimeError("prepare guest exited before reaching its power-cut barrier")


def verify_guest(disk, run_id, anchor):
    with guest(disk, "verify", run_id, anchor) as process, contextlib.closing(console_lines(process)) as lines:
        recovered = False
        scenario_exit = None
        for line in lines:
            if line == b"POWER_RECOVERY_OK":
                recovered = True
            if line.startswith(b"POWER_VERIFY_EXIT "):
                scenario_exit = line.split()[1]
        if process.wait(timeout=5) != 0 or not recovered or scenario_exit != b"0":
            raise RuntimeError("verify guest did not confirm successful recovery")


def main():
    with tempfile.TemporaryDirectory(prefix="access-power-") as temporary:
        disk = Path(temporary) / "state.raw"
        with disk.open("wb") as image:
            image.truncate(64 * 1024 * 1024)
        subprocess.run(
            ["mkfs.ext4", "-q", "-F", "-E", "root_owner=0:0,lazy_itable_init=0,lazy_journal_init=0", disk],
            check=True,
        )
        run_id = secrets.token_hex(16)
        anchor = interrupt_guest(disk, run_id)
        verify_guest(disk, run_id, anchor)


if __name__ == "__main__":
    main()
