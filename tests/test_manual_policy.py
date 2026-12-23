"""One-shot policy handoff. No external binaries, SSH or privileged operations."""
import contextlib
import importlib.util
import os
from pathlib import Path
import socket
import sys
import time
import unittest
from unittest.mock import patch

from test_sudo_policy import audit, CONNECTION, CONTEXT, HOME, RAW, GAP

SPEC = importlib.util.spec_from_file_location(
    "manual_policy", Path(__file__).resolve().parents[1] / "src-tauri/src/manual_policy.py"
)
helper = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(helper)
TOKEN = "a" * 32


class ManualTransfer(unittest.TestCase):
    def test_interactive_command_is_fixed_without_password_pipe(self):
        with patch.object(helper.os, "lstat") as stat, patch.object(helper.subprocess, "Popen") as run:
            stat.return_value.st_uid = 0
            stat.return_value.st_mode = 0o100755
            with self.assertRaises(ValueError):
                helper.read_policy(CONTEXT)
            run.assert_not_called()
            stat.side_effect = [type("Stat", (), dict(st_uid=0, st_mode=mode))
                                for mode in [0o40755] * 4 + [0o100755] * 2]
            proc = run.return_value.__enter__.return_value
            proc.stdout.read.return_value = RAW
            proc.wait.return_value = 0
            self.assertEqual(helper.read_policy(CONTEXT), RAW)
            self.assertEqual(run.call_args.args[0], ["/usr/bin/sudo", "-k", "-u", "root", "--",
                                                     "/usr/sbin/sshd", "-T", "-C", CONTEXT])
            self.assertNotIn("stdin", run.call_args.kwargs)

    def test_manual_policy_validates_input_and_never_falls_back_to_sudo(self):
        for raw, expected in [(RAW, "manual"), (None, "manual_unavailable"),
                              (RAW + b"bad", "invalid_output"), (b"x" * 65537, "invalid_output"),
                              (RAW.replace(b"usedns no", b"usedns yes"), "dns")]:
            with patch.object(audit, "manual_result", return_value=(raw, "ok" if raw else expected)) as transfer, \
                    patch.object(audit, "policy_command") as sudo:
                policy, gap, status = audit.collect_sudo_policy(
                    123, "alice", HOME, CONNECTION, [], None, GAP, manual=TOKEN)
                self.assertEqual(status, expected)
                self.assertEqual(gap, None if expected == "manual" else GAP)
                self.assertEqual(policy is not None, expected == "manual")
                transfer.assert_called_once_with(TOKEN, CONTEXT, 123)
                sudo.assert_not_called()

    def test_single_use_flag(self):
        with patch.object(audit, "collect", return_value={}) as collect, patch("builtins.print"):
            for value in [TOKEN, "not-valid", TOKEN + "a", ""]:
                with patch.object(sys, "argv", ["audit", "--manual-" + value]):
                    audit.main()
                self.assertEqual(collect.call_args.kwargs.get("manual"), TOKEN if value == TOKEN else None)

    @unittest.skipUnless(sys.platform == "linux", "Linux abstract Unix sockets")
    def test_real_one_shot_transport_rejects_context_and_peer_mismatch(self):
        token = os.urandom(16).hex()
        uid = os.getuid()
        pid = os.fork()
        if pid == 0:
            try:
                with patch.object(helper, "context", return_value=CONTEXT), \
                        patch.object(helper, "read_policy", return_value=RAW), \
                        contextlib.redirect_stdout(None):
                    helper.serve(token)
                os._exit(0)
            except BaseException:
                os._exit(1)
        try:
            for _ in range(100):
                with socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as peer:
                    try:
                        peer.connect("\0ssh-access-" + token)
                        peer.send(b"wrong context")
                        break
                    except ConnectionRefusedError:
                        time.sleep(0.01)
            self.assertEqual(audit.manual_result(token, CONTEXT, uid + 1)[1], "manual_unavailable")
            self.assertEqual(audit.manual_result(token, CONTEXT + "1", uid)[1], "manual_unavailable")
            self.assertEqual(audit.manual_result(token, CONTEXT, uid), (RAW, "ok"))
            self.assertEqual(audit.manual_result(token, CONTEXT, uid)[1], "manual_unavailable")
        finally:
            try:
                os.kill(pid, 15)
            except ProcessLookupError:
                pass
            os.waitpid(pid, 0)
