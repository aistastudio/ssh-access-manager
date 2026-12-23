"""Synthetic sudo-policy checks. No privileged commands or host file reads."""
import importlib.util
import json
from io import StringIO
from pathlib import Path
import stat
from types import SimpleNamespace
import unittest
from unittest.mock import MagicMock, patch

SPEC = importlib.util.spec_from_file_location(
    "sshkey_audit", Path(__file__).resolve().parents[1] / "src-tauri/src/audit.py"
)
audit = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(audit)

CONNECTION = "192.0.2.1 1234 192.0.2.2 22"
HOME = "/synthetic/home"
CONTEXT = audit.connection_context("alice", CONNECTION)
COMMAND = ["/usr/bin/sudo", "-n", "-k", "-u", "root", "--",
           "/usr/sbin/sshd", "-T", "-C", CONTEXT]
RAW = (b"usedns no\npasswordauthentication no\nkbdinteractiveauthentication no\n"
       b"pubkeyauthentication yes\npermitrootlogin no\n")
GAP = dict(reason="probe", test="no_host_keys", contextual="denied",
           global_="failed", file={"status": "unreadable"})
GAP["global"] = GAP.pop("global_")
GLOBAL_GAP = dict(GAP, **{"global": "ok"})


class SudoPolicy(unittest.TestCase):
    def setUp(self):
        self.trust = patch.object(audit, "trusted_executable", return_value="ok").start()
        self.command = patch.object(audit, "policy_command", return_value=(RAW, "ok")).start()
        self.addCleanup(patch.stopall)

    def evaluate(self, policy=None, gap=GAP, uid=123, connection=CONNECTION):
        return audit.collect_sudo_policy(uid, "alice", HOME, connection, ["group"], policy, gap)

    def test_exact_command_and_context(self):
        policy, gap, result = self.evaluate()
        self.assertEqual(result, "ok")
        self.assertIsNone(gap)
        self.assertEqual(policy, audit.parse_policy(RAW, HOME, context=CONTEXT, groups=["group"]))
        self.command.assert_called_once_with(COMMAND, 3, audit.OUTPUT_LIMIT, "C")
        self.assertEqual([call.args[0] for call in self.trust.call_args_list],
                         ["/usr/bin/sudo", "/usr/sbin/sshd"])

    def test_skips_or_already_known(self):
        for uid, connection, reason in ((0, CONNECTION, "uid_zero"), (123, "bad", "invalid_context")):
            gap = {"reason": reason, "test": None, "contextual": None, "global": None, "file": None}
            self.assertEqual(self.evaluate(gap=gap, uid=uid, connection=connection), (None, gap, reason))
        for source in ("sshd_t", "sshd_g"):
            policy = audit.parse_policy(RAW, HOME, source, context=CONTEXT)
            self.assertEqual(self.evaluate(policy, None), (policy, None, "not_needed"))
        global_policy = audit.parse_policy(RAW, HOME, "sshd_global")
        for field in ("test", "contextual", "global"):
            for status in ("missing", "timeout", "invalid_output", "dns", "limit"):
                gap = dict(GAP, **{field: status})
                if status != "timeout" and field != "global":
                    gap["global"] = None
                    if field == "test":
                        gap["contextual"] = None
                self.assertEqual(self.evaluate(gap=gap), (None, gap, "skipped"))
        gap = dict(GLOBAL_GAP, contextual="timeout")
        self.assertEqual(self.evaluate(global_policy, gap), (global_policy, gap, "skipped"))
        gap = dict(GAP, test="unsupported")
        self.assertEqual(self.evaluate(gap=gap), (None, gap, "skipped"))
        self.trust.assert_not_called()
        self.command.assert_not_called()

    def test_failure_retains_the_ordinary_policy_and_gap(self):
        ordinary = audit.parse_policy(RAW, HOME, "sshd_global")
        for error in ("unsafe", "missing"):
            with self.subTest(error=error):
                self.trust.side_effect = ["ok", error]
                self.assertEqual(self.evaluate(ordinary, GLOBAL_GAP), (ordinary, GLOBAL_GAP, error))
                self.command.assert_not_called()
        self.trust.side_effect = None
        for error in ("password_required", "denied", "timeout", "limit", "missing", "invalid_output", "failed"):
            with self.subTest(error=error):
                self.command.reset_mock()
                self.command.return_value = (None, error)
                self.assertEqual(self.evaluate(ordinary, GLOBAL_GAP), (ordinary, GLOBAL_GAP, error))
                self.command.assert_called_once()
        for raw, error in ((RAW.replace(b"usedns no", b"usedns yes"), "dns"),
                           (b"usedns no\npasswordauthentication yes\n", "invalid_output"),
                           (RAW[:-1], "invalid_output"), (RAW + b"x" * 65536, "invalid_output")):
            self.command.return_value = (raw, "ok")
            self.assertEqual(self.evaluate(ordinary, GLOBAL_GAP), (ordinary, GLOBAL_GAP, error))


class TrustAndDiagnostics(unittest.TestCase):
    def test_walk_rejects_untrusted_components(self):
        good_dir = SimpleNamespace(st_mode=stat.S_IFDIR | 0o755, st_uid=0)
        good_file = SimpleNamespace(st_mode=stat.S_IFREG | 0o4755, st_uid=0)
        for path in ("/usr/bin/sudo", "/usr/sbin/sshd"):
            with patch.object(audit.os, "stat", side_effect=[good_dir] * 3 + [good_file]) as inspect:
                self.assertEqual(audit.trusted_executable(path), "ok")
                self.assertTrue(all(call.kwargs == {"follow_symlinks": False}
                                    for call in inspect.call_args_list))
            for bad in (SimpleNamespace(st_mode=stat.S_IFLNK | 0o777, st_uid=0),
                        SimpleNamespace(st_mode=stat.S_IFDIR | 0o775, st_uid=0),
                        SimpleNamespace(st_mode=stat.S_IFDIR | 0o755, st_uid=100)):
                with patch.object(audit.os, "stat", side_effect=[good_dir, bad]) as inspect:
                    self.assertEqual(audit.trusted_executable(path), "unsafe")
                    self.assertEqual(inspect.call_count, 2)
            for mode in (0o644, 0o777, 0o665):
                with patch.object(audit.os, "stat", side_effect=[good_dir] * 3 +
                                  [SimpleNamespace(st_mode=stat.S_IFREG | mode, st_uid=0)]):
                    self.assertEqual(audit.trusted_executable(path), "unsafe")
            with patch.object(audit.os, "stat", side_effect=FileNotFoundError):
                self.assertEqual(audit.trusted_executable(path), "missing")

    def test_fixed_classifications(self):
        for diagnostic, result in (
                (b"sudo: a password is required\n", "password_required"),
                (b"sudo: alice is not in the sudoers file.\n", "denied"),
                (b"sudo: user alice is not allowed to execute private as root on host.\n", "denied"),
                (b"Sorry, user alice is not allowed to execute private as root on host.\n", "denied"),
                (b"sudo: unable to resolve host df6a82c2c88b: Temporary failure in name resolution\n"
                 b"sudo: a password is required\n", "password_required"),
                (b"sudo: unable to resolve host bad host: Temporary failure in name resolution\n"
                 b"sudo: a password is required\n", "failed"),
                (b"sudo: user alice is not allowed to execute " + b"x" * 1024 + b" as root on host.", "failed"),
                (b"custom private diagnostic: password is required\n", "failed"),
                (b"sudo: a password is required\nprivate name\n", "failed")):
            self.assertEqual(audit.sudo_failure(diagnostic), result)

    def test_noninteractive_bounded_process(self):
        process = MagicMock()
        process.__enter__.return_value = process
        process.wait.return_value = 1
        process.poll.return_value = 1
        process.stdout.fileno.return_value = 10
        process.stderr.fileno.return_value = 11
        for stderr, limit, result in ((b"sudo: a password is required\n", 65536, "password_required"),
                                      (b"a" * 9, 8, "limit")):
            with patch.object(audit.subprocess, "Popen", return_value=process) as popen, \
                    patch.object(audit.select, "select", side_effect=[
                        ([process.stderr], [], []), ([process.stdout, process.stderr], [], [])
                    ]), patch.object(audit.os, "read", side_effect=[stderr, b"", b""]):
                self.assertEqual(audit.policy_command(COMMAND, 3, limit, "C"), (None, result))
                popen.assert_called_once_with(
                    COMMAND, stdin=audit.subprocess.DEVNULL, stdout=audit.subprocess.PIPE,
                    stderr=audit.subprocess.PIPE, env={"LC_ALL": "C", "PATH": "/usr/bin:/usr/sbin"})


class ReportContract(unittest.TestCase):
    def test_exact_flags(self):
        for args, kwargs in (([], dict(check_root=False)),
                             (["--root-policy"], dict(check_root=True)),
                             (["--sudo-policy"], dict(check_root=False, check_sudo=True)),
                             (["--root-policy", "--sudo-policy"], dict(check_root=True, check_sudo=True)),
                             (["--sudo-policy", "--root-policy"], dict(check_root=False)),
                             (["--sudo-policy", "extra"], dict(check_root=False))):
            with patch.object(audit.sys, "argv", ["audit"] + args), \
                    patch.object(audit, "collect", return_value={}) as collect, \
                    patch("sys.stdout", new_callable=StringIO):
                audit.main()
                collect.assert_called_once_with(**kwargs)

    def test_root_uses_base_policy(self):
        ordinary = audit.parse_policy(RAW, HOME, "sshd_global")
        elevated = audit.parse_policy(RAW, HOME, context=CONTEXT)
        root = dict(source="unavailable", permit_root_login=None)
        account = SimpleNamespace(pw_name="alice", pw_gid=123, pw_dir=HOME)
        with patch.object(audit.os, "getuid", return_value=123), \
                patch.object(audit.os, "geteuid", return_value=123), \
                patch.object(audit.os, "getgid", return_value=123), \
                patch.object(audit.os, "getegid", return_value=123), \
                patch.object(audit.os, "getgroups", return_value=[]), \
                patch.object(audit.grp, "getgrgid", return_value=SimpleNamespace(gr_name="group")), \
                patch.dict(audit.os.environ, dict(USER="alice", LOGNAME="alice", HOME=HOME,
                                                  SSH_CONNECTION=CONNECTION)), \
                patch.object(audit.pwd, "getpwuid", return_value=account), \
                patch.object(audit, "read_keys", side_effect=lambda home, uid, report: report.update(
                    keys_state="missing", keys=[], file_mode=None, file_owner_ok=None,
                    dir_mode="0700", dir_owner_ok=True, home_mode="0700", home_owner_ok=True)), \
                patch.object(audit, "collect_sessions", return_value=([], "read")), \
                patch.object(audit, "run_command", return_value=None), \
                patch.object(audit, "collect_policy", return_value=(ordinary, GLOBAL_GAP)), \
                patch.object(audit, "collect_root_policy", return_value=root) as root_check, \
                patch.object(audit, "collect_sudo_policy", return_value=(elevated, None, "ok")) as sudo_check:
            base = audit.collect()
            sudo_check.assert_not_called()
            self.assertNotIn("sudo_policy", base)
            report = audit.collect(check_root=True, check_sudo=True)
            root_check.assert_called_once_with(123, CONNECTION, ordinary)
            self.assertEqual(report["policy"], elevated)
            self.assertEqual(report["root_policy"], root)
            self.assertEqual(report["sudo_policy"], "ok")
            self.assertNotIn("policy_gap", report)

    def test_marker_is_retained_at_limit(self):
        keys = [dict(options=["no-agent-forwarding"] * 32, fingerprint="SHA256:" + "A" * 43,
                     line=line, algorithm="ssh-ed25519", restricted=True) for line in range(1, 129)]
        report = dict(user="alice", uid=123, groups=["group"], keys_state="ok", keys=keys,
                      file_mode="0600", file_owner_ok=True, dir_mode="0700", dir_owner_ok=True,
                      home_mode="0700", home_owner_ok=True, policy=None, sessions=None, recent=None,
                      login_quality=dict(who="unavailable", last="unavailable"),
                      sudo_policy="password_required", policy_gap=GAP)
        encoded = audit.encode_report(report)
        self.assertLessEqual(len(encoded) + 1, audit.OUTPUT_LIMIT)
        self.assertEqual(json.loads(encoded)["sudo_policy"], "password_required")
        self.assertEqual(len(json.loads(encoded)["keys"]), 128)


if __name__ == "__main__":
    unittest.main()
