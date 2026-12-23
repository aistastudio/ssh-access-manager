"""Synthetic SSH authentication journal rows and bounded collector checks."""
import ast
import base64
from copy import deepcopy
from io import StringIO
import json
from pathlib import Path
from types import SimpleNamespace
import unittest
from unittest.mock import MagicMock, patch
import zlib

from test_audit import audit, FINGERPRINT, KEY


END = 1735689600
START = END - 24 * 3600
STAMP = END * 1000000 - 123456
MESSAGE = "Accepted publickey for alice from 192.0.2.1 port 54321 ssh2: ED25519 " + FINGERPRINT
COMMAND = ["/usr/bin/journalctl", "--no-pager", "--output=json", "--output-fields=MESSAGE,_COMM,_UID",
           "--reverse", "--lines=201", f"--since=@{START}", f"--until=@{END}",
           "_UID=0", "_COMM=sshd", "_COMM=sshd-session", "_COMM=sshd-auth"]


def row(message=MESSAGE, stamp=STAMP, **metadata):
    value = dict(MESSAGE=message, _UID="0", _COMM="sshd", __REALTIME_TIMESTAMP=str(stamp),
                 __CURSOR="internal-cursor", _BOOT_ID="internal-boot-id")
    value.update(metadata)
    return json.dumps(value).encode("ascii") + b"\n"


def parse(*rows, status="read"):
    return audit.parse_journal(b"".join(rows), "alice", START, END, status)


class JournalRows(unittest.TestCase):
    def test_open_ssh_formats_and_privacy(self):
        ca_fingerprint = "SHA256:" + "A" * 43
        cert = (f"Accepted publickey for alice from 2001:DB8::0001 port 2222 ssh2: ED25519-CERT {FINGERPRINT} "
                f"ID private-certificate-id (serial 20) CA ED25519 {ca_fingerprint}")
        rows = [row(MESSAGE, STAMP, _COMM="sshd-session"),
                row("Failed password for alice from 198.51.100.2 port 65535 ssh2", STAMP - 1, _COMM="sshd-auth"),
                row("Partial publickey for alice from ::ffff:192.0.2.9 port 2200 ssh2: RSA " + FINGERPRINT, STAMP - 2),
                row(cert, STAMP - 3),
                row("Accepted keyboard-interactive:pam for alice from ::1 port 1234 ssh2", STAMP - 4),
                row("Accepted hostbased for alice from 192.0.2.10 port 2200 ssh2: RSA " + ca_fingerprint, STAMP - 5),
                row("Accepted gssapi-with-mic for alice from 192.0.2.11 port 2200 ssh2: private-principal", STAMP - 6),
                row("Failed none for alice from 192.0.2.11 port 2200 ssh2", STAMP - 7),
                row("Partial keyboard-interactive for alice from 192.0.2.11 port 2200 ssh2", STAMP - 8),
                row("Failed password for invalid user alice from 203.0.113.1 port 5555 ssh2"),
                row("Accepted password for other-identity from 203.0.113.2 port 5555 ssh2"),
                row("Accepted password for alice2 from 203.0.113.3 port 5555 ssh2"),
                row("Failed to read unrelated configuration file"), row("Disconnected from user alice")]
        events, status = parse(*reversed(rows))
        self.assertEqual(status, "read")
        self.assertEqual(len(events), 9)
        self.assertEqual(events[0], dict(outcome="accepted", method="publickey", source="192.0.2.1", port=54321,
                                         time_us=STAMP, fingerprint=FINGERPRINT))
        self.assertEqual(events[1], dict(outcome="failed", method="password", source="198.51.100.2", port=65535,
                                         time_us=STAMP - 1, fingerprint=None))
        self.assertEqual(events[2], dict(outcome="partial", method="publickey", source="::ffff:c000:209", port=2200,
                                         time_us=STAMP - 2, fingerprint=FINGERPRINT))
        self.assertEqual(events[3], dict(outcome="accepted", method="publickey", source="2001:db8::1", port=2222,
                                         time_us=STAMP - 3, fingerprint=None))
        self.assertTrue(all(event["fingerprint"] is None for event in events[3:]))
        payload = json.dumps(events)
        for secret in ("alice", "other-identity", "203.0.113", "internal-", "private-", ca_fingerprint):
            self.assertNotIn(secret, payload)

    def test_untrusted_or_malformed_rows_and_endpoints(self):
        for malformed in (row(_UID="1000"), row(_COMM="logger"), row(_COMM=["sshd"]), row(_UID=0),
                          row(__REALTIME_TIMESTAMP=STAMP), row(__REALTIME_TIMESTAMP="private-value"),
                          row(stamp=START * 1000000 - 1), row(stamp=END * 1000000 + 1),
                          row([65, 66, 67]), b'{"MESSAGE": "secret", "_UID": "0"}\n', b"not json\n",
                          row()[:-2] + b', "_UID": "0"}\n',
                          row("Accepted password for alice from host.example port 22 ssh2"),
                          row("Accepted password for alice from :: port 22 ssh2"),
                          row("Accepted password for alice from 0.0.0.0 port 22 ssh2"),
                          row("Accepted password for alice from fe80::1%eth0 port 22 ssh2"),
                          row("Accepted password for alice from 192.0.2.1 port 0 ssh2"),
                          row("Accepted password for alice from 192.0.2.1 port 022 ssh2"),
                          row("Partial password for alice from 192.0.2.1 port 65536 ssh2"),
                          row("Failed unknown-method for alice from 192.0.2.1 port 22 ssh2"),
                          row("Failed keyboard-interactive:bsdauth for alice from 192.0.2.1 port 22 ssh2"),
                          row("Accepted password for alice from 192.0.2.1 port 22 ssh2: bad\x01"),
                          row("Accepted password for alice from 192.0.2.1 port 22 ssh1"),
                          row("Failed  password for alice from 192.0.2.1 port 22 ssh2"),
                          row("Failed password\tfor alice from 192.0.2.1 port 22 ssh2"),
                          row("Failed\tpassword for alice from 192.0.2.1 port 22 ssh2"),
                          row("Partial unknown-method\tfor\talice from 192.0.2.1 port 22 ssh2"),
                          row("Accepted password")):
            with self.subTest(malformed=malformed):
                self.assertEqual(parse(malformed), ([], "partial"))
                events, status = parse(malformed, row())
                self.assertEqual(status, "partial")
                self.assertEqual(len(events), 1)

    def test_fingerprints_require_plain_keys_and_canonical_digest(self):
        prefix = "Failed publickey for alice from 192.0.2.1 port 22 ssh2"
        for info in ("ED25519 SHA256:" + "A" * 42 + "B", "ED25519 " + FINGERPRINT + "=",
                     "ED25519 MD5:" + ":".join(["00"] * 16),
                     "private-comment " + FINGERPRINT, "ED25519 " + FINGERPRINT + " extra",
                     "ED25519-CERT ID private-id CA RSA " + FINGERPRINT):
            with self.subTest(info=info):
                events, status = parse(row(prefix + ": " + info))
                self.assertEqual(status, "partial")
                self.assertIsNone(events[0]["fingerprint"])
        events, status = parse(row(prefix))
        self.assertEqual(status, "read")
        self.assertIsNone(events[0]["fingerprint"])

    def test_limits_and_boundaries(self):
        events, status = parse(row(stamp=END * 1000000), row(stamp=START * 1000000), row(), row())
        self.assertEqual(status, "read")
        self.assertEqual([event["time_us"] for event in events], [STAMP, STAMP, START * 1000000])
        rows = [row(stamp=STAMP - i) for i in range(40)]
        events, status = parse(*rows)
        self.assertEqual(status, "limited")
        self.assertEqual([event["time_us"] for event in events], list(range(STAMP, STAMP - 32, -1)))
        events, status = parse(*([row("Unrelated row")] * 201 + [row()]))
        self.assertEqual((events, status), ([], "limited"))
        self.assertEqual(parse(row(), b"{\"MESSAGE\":", status="limited"), (parse(row())[0], "limited"))
        self.assertEqual(parse(row(), b"{\"MESSAGE\":"), (parse(row())[0], "partial"))
        self.assertEqual(parse(), ([], "unavailable"))
        self.assertEqual(parse(b"-- No entries --\n"), ([], "unavailable"))
        self.assertEqual(parse(row("Unrelated row")), ([], "read"))


class JournalCollector(unittest.TestCase):
    def test_period_and_trusted_command(self):
        for hours in (1, 24, 168):
            with patch.object(audit.time, "time", return_value=END + .75), \
                    patch.object(audit, "trusted_executable", return_value="ok") as trust, \
                    patch.object(audit, "journal_command", return_value=(row(), "read")) as command:
                report = audit.collect_journal("alice", hours)
                expected = COMMAND.copy()
                expected[6] = f"--since=@{END - hours * 3600}"
                command.assert_called_once_with(expected)
                trust.assert_called_once_with("/usr/bin/journalctl")
                self.assertEqual(report, dict(hours=hours, end_s=END, status="read", events=parse(row())[0]))

    def test_command_unavailable_and_access_diagnostics(self):
        with patch.object(audit.time, "time", return_value=END), \
                patch.object(audit, "trusted_executable", return_value="ok"), \
                patch.object(audit, "journal_command") as command:
            for output, status, expected in ((None, "unavailable", "unavailable"), (None, "timeout", "timeout"),
                                             (b"", "read", "unavailable"), (b"", "partial", "unavailable"),
                                             (row(), "partial", "partial")):
                command.return_value = (output, status)
                observed = audit.collect_journal("alice", 24)
                self.assertEqual(observed["status"], expected)
                self.assertEqual(len(observed["events"]), int(expected == "partial"))
        for trust, expected in (("missing", "unavailable"), ("unsafe", "unsafe")):
            with patch.object(audit.time, "time", return_value=END), \
                    patch.object(audit, "trusted_executable", return_value=trust), \
                    patch.object(audit, "journal_command") as command:
                self.assertEqual(audit.collect_journal("alice", 24),
                                 dict(hours=24, end_s=END, status=expected, events=[]))
                command.assert_not_called()
        for clock in (946684799, 4102444801, float("nan"), float("inf")):
            with patch.object(audit.time, "time", return_value=clock), patch.object(audit, "journal_command") as command:
                self.assertEqual(audit.collect_journal("alice", 1), dict(hours=1, end_s=None, status="invalid", events=[]))
                command.assert_not_called()

    def test_noninteractive_process_bounded_and_stderr_observed(self):
        for output, diagnostics, returncode, result in (
                (row(), b"", 0, (row(), "read")),
                (row(), b"Hint: private diagnostics\n", 0, (row(), "partial")),
                (b"", b"No journal files were opened due to insufficient permissions.\n", 1, (None, "unavailable")),
                (row(), b"Failure\n", 1, (None, "unavailable")),
                (row(), b"x" * 4097, 0, (row(), "limited"))):
            with self.subTest(returncode=returncode, size=len(diagnostics)):
                process = MagicMock()
                process.__enter__.return_value = process
                process.stdout.fileno.return_value = 10
                process.stderr.fileno.return_value = 11
                process.wait.return_value = returncode
                process.poll.return_value = returncode
                data = {10: [output, b""], 11: [diagnostics, b""]}
                with patch.object(audit.subprocess, "Popen", return_value=process) as popen, \
                        patch.object(audit.select, "select", side_effect=lambda ready, *_: (ready, [], [])), \
                        patch.object(audit.os, "read", side_effect=lambda fd, _: data[fd].pop(0)):
                    self.assertEqual(audit.journal_command(COMMAND), result)
                    popen.assert_called_once_with(COMMAND, stdin=audit.subprocess.DEVNULL, stdout=audit.subprocess.PIPE,
                                                  stderr=audit.subprocess.PIPE, env={"LC_ALL": "C", "PATH": "/usr/bin:/usr/sbin"})
        process = MagicMock()
        process.__enter__.return_value = process
        process.poll.return_value = None
        with patch.object(audit.subprocess, "Popen", return_value=process), \
                patch.object(audit.select, "select", return_value=([], [], [])) as select_call:
            self.assertEqual(audit.journal_command(COMMAND), (None, "timeout"))
            self.assertLessEqual(select_call.call_args.args[3], 3)
            process.kill.assert_called_once_with()
        with patch.object(audit, "JOURNAL_BYTES", len(row())), patch.object(audit.subprocess, "Popen", return_value=process), \
                patch.object(audit.select, "select", return_value=([process.stdout], [], [])), \
                patch.object(audit.os, "read", return_value=row() + b"{") as read:
            self.assertEqual(audit.journal_command(COMMAND), (row(), "limited"))
            self.assertEqual(read.call_args.args[1], len(row()) + 1)

    def test_cli_period_requires_last_exact_flag(self):
        for flags, kwargs in (([], dict(check_root=False)),
                              (["--journal-1h"], dict(check_root=False, journal_hours=1)),
                              (["--root-policy", "--sudo-policy", "--accounts", "--compare-address-sudo", "--journal-168h"],
                               dict(check_root=True, check_sudo=True, check_accounts=True, compare_address=True,
                                    compare_address_sudo=True, journal_hours=168)),
                              (["--accounts", "--compare-address", "--journal-24h"],
                               dict(check_root=False, check_accounts=True, compare_address=True, journal_hours=24)),
                              (["--journal-1h", "--journal-24h"], dict(check_root=False)),
                              (["--journal-24h", "--accounts"], dict(check_root=False)),
                              (["--journal-25h"], dict(check_root=False)),
                              (["--compare-address-sudo", "--journal-24h"], dict(check_root=False))):
            with self.subTest(flags=flags), patch.object(audit.sys, "argv", ["audit"] + flags), \
                    patch.object(audit, "collect", return_value={}) as collect, patch("sys.stdout", new_callable=StringIO):
                audit.main()
                collect.assert_called_once_with(**kwargs)
        for hours in (True, 0, "24", 24.0, 25):
            with patch.object(audit.os, "getuid") as identity:
                with self.assertRaises(ValueError):
                    audit.collect(journal_hours=hours)
                identity.assert_not_called()

    def test_collection_only_requests_journal_for_verified_login_and_opt_in(self):
        account = SimpleNamespace(pw_name="alice", pw_dir="/synthetic/alice", pw_gid=123)
        journal = dict(hours=24, end_s=END, status="unavailable", events=[])
        with patch.object(audit.os, "getuid", return_value=123), patch.object(audit.os, "geteuid", return_value=123), \
                patch.object(audit.os, "getgid", return_value=123), patch.object(audit.os, "getegid", return_value=123), \
                patch.object(audit.os, "getgroups", return_value=[]), \
                patch.object(audit.pwd, "getpwuid", return_value=account), \
                patch.object(audit.grp, "getgrgid", return_value=SimpleNamespace(gr_name="alice")), \
                patch.dict(audit.os.environ, dict(USER="alice", LOGNAME="alice", HOME=account.pw_dir), clear=True), \
                patch.object(audit, "read_keys"), patch.object(audit, "collect_policy", return_value=(None, None)), \
                patch.object(audit, "collect_sessions", return_value=([], "read")), \
                patch.object(audit, "run_command", return_value=None), \
                patch.object(audit, "collect_journal", return_value=journal) as collect:
            baseline = audit.collect()
            self.assertNotIn("ssh_journal", baseline)
            collect.assert_not_called()
            requested = audit.collect(journal_hours=24)
            self.assertEqual(requested, dict(baseline, ssh_journal=journal))
            collect.assert_called_once_with("alice", 24)
            with patch.dict(audit.os.environ, dict(USER="other")):
                with self.assertRaises(ValueError):
                    audit.collect(journal_hours=24)
            collect.assert_called_once_with("alice", 24)


class JournalReport(unittest.TestCase):
    def test_report_limit_keeps_newest_rows_and_other_evidence(self):
        base = dict(keys=[], sessions=[dict(tty="pts/1", source="192.0.2.2")],
                    root_policy=dict(source="unavailable", permit_root_login=None))
        events = parse(*[row(stamp=STAMP - i) for i in range(3)])[0]
        journal = dict(hours=24, end_s=END, status="read", events=events)
        report = dict(base, ssh_journal=journal)
        self.assertEqual(json.loads(audit.encode_report(report)), report)
        limited = dict(base, ssh_journal=dict(journal, status="limited", events=events[:1]))
        limit = len(json.dumps(limited, separators=(",", ":"))) + 1
        with patch.object(audit, "OUTPUT_LIMIT", limit):
            self.assertEqual(json.loads(audit.encode_report(report)), limited)
        self.assertEqual(report["ssh_journal"], journal)

    def test_report_limit_preserves_all_markers(self):
        row_with_options = b",".join([b"no-agent-forwarding"] * audit.OPTION_LIMIT) + b" " + KEY
        keys = audit.parse_keys(b"\n".join([row_with_options] * 128))[1]
        base = dict(keys=keys, policy=None, policy_gap=dict(reason="probe"),
                    groups=["alice"], session_groups=dict(complete=False, gid_zero=True, count=65),
                    root_policy=dict(source="unavailable", permit_root_login=None), sudo_policy="not_needed",
                    address_probe=dict(status="unavailable"), accounts=dict(status="unavailable", users=[]),
                    extra_keys=dict(files=[], skipped=True), login_quality=dict(who="read", last="unavailable"))
        journal = dict(hours=24, end_s=END, status="read", events=parse(row())[0])
        limit = len(audit.encode_report(deepcopy(base))) + 1
        with patch.object(audit, "OUTPUT_LIMIT", limit):
            encoded = audit.encode_report(dict(deepcopy(base), ssh_journal=journal))
        observed = json.loads(encoded)
        self.assertLessEqual(len(encoded.encode("ascii")) + 1, limit)
        for marker in ("policy_gap", "root_policy", "sudo_policy", "accounts", "extra_keys", "login_quality",
                       "groups", "session_groups"):
            self.assertEqual(observed[marker], base[marker])
        self.assertIn("address_probe", observed)
        self.assertEqual([key["fingerprint"] for key in observed["keys"]], [key["fingerprint"] for key in keys])
        self.assertEqual(observed["ssh_journal"], dict(journal, status="limited", events=[]))

    def test_transfer_removes_only_standalone_comments(self):
        source = Path(audit.__file__).read_bytes()
        transferred = b"".join(line for line in source.splitlines(keepends=True) if not line.lstrip().startswith(b"#"))
        self.assertEqual(ast.dump(ast.parse(source)), ast.dump(ast.parse(transferred)))
        self.assertLess(len(base64.b64encode(zlib.compress(transferred, 9))), 24150)


if __name__ == "__main__":
    unittest.main()
