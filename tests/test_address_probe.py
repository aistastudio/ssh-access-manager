"""Synthetic address-policy probes. No connections, host files or NSS calls."""
import importlib.util
import itertools
import json
from copy import deepcopy
from io import StringIO
from pathlib import Path
from types import SimpleNamespace
import unittest
from unittest.mock import patch

SPEC = importlib.util.spec_from_file_location(
    "sshkey_audit", Path(__file__).resolve().parents[1] / "src-tauri/src/audit.py"
)
audit = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(audit)

USER = "alice"
HOME = "/synthetic/home"
GROUPS = ["group"]
CONNECTION = "198.51.100.15 1234 198.51.100.20 2202"
RAW = (b"usedns no\npasswordauthentication yes\nkbdinteractiveauthentication no\n"
       b"pubkeyauthentication yes\npermitrootlogin no\nauthenticationmethods publickey,password\n"
       b"authorizedkeysfile /private/alternate\nauthorizedkeyscommand none\n"
       b"allowusers alice@192.0.2.1\nallowgroups group\nforcecommand /private/command\n"
       b"permitopen any\npermitlisten any\npermituserenvironment no\npubkeyauthoptions none\n")
SIMULATED = RAW.replace(b"passwordauthentication yes", b"passwordauthentication no")
SUDO = ["/usr/bin/sudo", "-n", "-k", "-u", "root", "--"]
GAP = dict(reason="probe", test="denied", contextual="denied", file=None, **{"global": "failed"})


def policy(connection=CONNECTION, source="sshd_t", raw=RAW, groups=GROUPS):
    context = audit.connection_context(USER, connection) if source != "sshd_global" else None
    return audit.validate_policy(raw, HOME, source, context, groups)[0]


class AddressProbe(unittest.TestCase):
    def setUp(self):
        self.trust = patch.object(audit, "trusted_executable", return_value="ok").start()
        self.command = patch.object(audit, "policy_command", return_value=(SIMULATED, "ok")).start()
        self.addCleanup(patch.stopall)

    def probe(self, primary=None, *, connection=CONNECTION, uid=123, gap=None,
              sudo_policy=None, allow_sudo=False, groups=GROUPS):
        return audit.collect_address_probe(uid, USER, HOME, connection, groups,
                                           primary, gap, sudo_policy, allow_sudo)

    def test_exact_command_mode_and_context_for_each_family(self):
        for connection, normalized, address in (
                (CONNECTION, "198.51.100.20", "192.0.2.1"),
                ("2001:db8::8 49152 2001:0db8:0:0:0:0:0:9 02202", "2001:db8::9", "2001:db8::1")):
            for source, mode in (("sshd_t", "-T"), ("sshd_g", "-G")):
                with self.subTest(connection=connection, source=source):
                    self.command.reset_mock()
                    self.trust.reset_mock()
                    primary = policy(connection, source)
                    result = self.probe(primary, connection=connection, sudo_policy="not_needed", allow_sudo=True)
                    context = f"user=alice,addr={address},host={address},laddr={normalized},lport=2202"
                    synthetic = audit.validate_policy(SIMULATED, HOME, source, context, GROUPS)[0]
                    self.assertEqual(result, dict(status="ok", address=address, policy=synthetic))
                    self.command.assert_called_once_with(["/usr/sbin/sshd", mode, "-C", context],
                                                         2, audit.OUTPUT_LIMIT, "C")
                    self.trust.assert_called_once_with("/usr/sbin/sshd")
                    self.assertNotEqual(primary["details"]["restrictions"]["context_id"],
                                        synthetic["details"]["restrictions"]["context_id"])
                    self.assertEqual(primary["password"], "yes")
                    self.assertEqual(synthetic["password"], "no")
                    self.assertEqual(synthetic["details"]["chains"], [["publickey", "password"]])
                    self.assertEqual(synthetic["details"]["login_rules"]["allow_groups"], "match")
                    self.assertEqual(primary["details"]["login_rules"]["allow_users"], "no_match")
                    self.assertEqual(synthetic["details"]["login_rules"]["allow_users"],
                                     "match" if address == "192.0.2.1" else "no_match")
                    self.assertNotIn("/private/", json.dumps(result))
                    self.assertNotIn("alice", json.dumps(result))

    def test_skips_missing_or_ambiguous_context_without_even_checking_executable(self):
        primary = policy()
        no_context = {"status": "no_context"}
        self.assertEqual(self.probe(), no_context)
        self.assertEqual(self.probe(policy(source="sshd_global")), no_context)
        self.assertEqual(self.probe(primary, uid=0), no_context)
        self.assertEqual(self.probe(primary, gap=GAP), no_context)
        self.assertEqual(self.probe(primary, sudo_policy="ok"), no_context)
        self.assertEqual(self.probe(policy(source="sshd_g"), sudo_policy="ok", allow_sudo=True), no_context)
        self.assertEqual(self.probe(primary, connection="invalid"), no_context)
        self.assertEqual(self.probe(primary, connection="198.51.100.16 1234 198.51.100.20 2202"), no_context)
        for context_id in (None, "", "a" * 64, "A" * 64):
            invalid = deepcopy(primary)
            invalid["details"]["restrictions"]["context_id"] = context_id
            self.assertEqual(self.probe(invalid), no_context)
        for connection in (
                "192.0.2.1 1234 198.51.100.20 2202",
                "2001:db8:0:0:0:0:0:1 1234 2001:db8::2 2202",
                "198.51.100.15 1234 2001:db8::2 2202",
                "2001:db8::8 1234 198.51.100.20 2202",
                "::ffff:198.51.100.15 1234 ::ffff:198.51.100.20 2202",
                "::ffff:198.51.100.15 1234 2001:db8::2 2202",
                "2001:db8::8 1234 ::ffff:198.51.100.20 2202"):
            with self.subTest(connection=connection):
                self.assertEqual(self.probe(policy(connection), connection=connection), no_context)
        self.trust.assert_not_called()
        self.command.assert_not_called()

    def test_separate_sudo_consent_and_no_retries(self):
        primary = policy()
        result = self.probe(primary, sudo_policy="ok", allow_sudo=True)
        self.assertEqual(result["status"], "ok")
        context = "user=alice,addr=192.0.2.1,host=192.0.2.1,laddr=198.51.100.20,lport=2202"
        self.command.assert_called_once_with(SUDO + ["/usr/sbin/sshd", "-T", "-C", context],
                                             2, audit.OUTPUT_LIMIT, "C")
        self.assertEqual([call.args[0] for call in self.trust.call_args_list], ["/usr/bin/sudo", "/usr/sbin/sshd"])
        for error in ("denied", "password_required", "failed", "no_host_keys", "missing", "unsupported"):
            self.command.reset_mock()
            self.command.return_value = (None, error)
            self.assertEqual(self.probe(primary, sudo_policy="ok", allow_sudo=True), {"status": "unavailable"})
            self.command.assert_called_once()

    def test_trust_and_closed_diagnostics(self):
        for elevate in (False, True):
            sudo_policy = "ok" if elevate else None
            for trust, expected in (("unsafe", "unsafe"), ("missing", "unavailable")):
                self.command.reset_mock()
                self.trust.side_effect = ["ok", trust] if elevate else [trust]
                self.assertEqual(self.probe(policy(), sudo_policy=sudo_policy, allow_sudo=elevate),
                                 {"status": expected})
                self.command.assert_not_called()
            self.trust.side_effect = None
            for output, status, expected in (
                    (None, "limit", "limit"), (None, "timeout", "timeout"),
                    (None, "invalid_output", "invalid_output"), (None, "failed", "unavailable"),
                    (SIMULATED[:-1], "ok", "invalid_output"), (b"", "ok", "invalid_output"),
                    (SIMULATED + b"\0private name\n", "ok", "invalid_output"),
                    (SIMULATED + b"usedns no\n", "ok", "invalid_output"),
                    (SIMULATED.replace(b"usedns no", b"usedns yes"), "ok", "dns")):
                self.command.reset_mock()
                self.command.return_value = (output, status)
                self.assertEqual(self.probe(policy(), sudo_policy=sudo_policy, allow_sudo=elevate),
                                 {"status": expected})
                self.command.assert_called_once()

    def test_unknown_policy_fields_and_incomplete_groups_remain_explicit(self):
        self.command.return_value = (b"usedns no\n", "ok")
        probe = self.probe(policy())
        self.assertEqual(probe["status"], "ok")
        self.assertIsNone(probe["policy"]["password"])
        self.assertNotIn("login_rules", probe["policy"]["details"])
        self.command.return_value = (SIMULATED, "ok")
        probe = self.probe(policy(groups=None), groups=None)
        self.assertEqual(probe["policy"]["details"]["login_rules"]["allow_groups"], "unknown")


class ReportContract(unittest.TestCase):
    def test_exact_optional_flags(self):
        for flags in itertools.product((False, True), repeat=3):
            args = [flag for flag, enabled in zip(("--root-policy", "--sudo-policy", "--accounts"), flags) if enabled]
            for variant in ([], ["--compare-address"], ["--compare-address-sudo"]):
                kwargs = dict(check_root=flags[0])
                if variant == ["--compare-address-sudo"] and not flags[1]:
                    kwargs = dict(check_root=False)
                else:
                    if flags[1]:
                        kwargs["check_sudo"] = True
                    if flags[2]:
                        kwargs["check_accounts"] = True
                    if variant:
                        kwargs["compare_address"] = True
                    if variant == ["--compare-address-sudo"]:
                        kwargs["compare_address_sudo"] = True
                self.check_flags(args + variant, kwargs)
        for args in (
                ["--compare-address", "--accounts"],
                ["--compare-address", "--compare-address"],
                ["--compare-address-sudo", "--sudo-policy"],
                ["--sudo-policy", "--compare-address", "--compare-address-sudo"],
                ["--accounts", "--root-policy", "--compare-address"],
                ["--sudo-policy", "--root-policy", "--compare-address"],
                ["--sudo-policy", "--compare-address", "extra"]):
            self.check_flags(args, dict(check_root=False))

    def check_flags(self, args, expected):
        with patch.object(audit.sys, "argv", ["audit"] + args), \
                patch.object(audit, "collect", return_value={}) as collect, \
                patch("sys.stdout", new_callable=StringIO):
            audit.main()
            collect.assert_called_once_with(**expected)

    def test_entry_point_keeps_real_evidence_and_existing_lookup_and_command_count(self):
        primary = policy()
        account = SimpleNamespace(pw_name=USER, pw_gid=123, pw_dir=HOME)
        root = dict(source="sshd_t", permit_root_login="no")
        accounts = dict(status="read", groups_status="read", users=[])
        with patch.object(audit.os, "getuid", return_value=123), \
                patch.object(audit.os, "geteuid", return_value=123), \
                patch.object(audit.os, "getgid", return_value=123), \
                patch.object(audit.os, "getegid", return_value=123), \
                patch.object(audit.os, "getgroups", return_value=[]), \
                patch.object(audit.pwd, "getpwuid", return_value=account) as lookup, \
                patch.object(audit.grp, "getgrgid", return_value=SimpleNamespace(gr_name="group")) as group, \
                patch.dict(audit.os.environ, dict(USER=USER, LOGNAME=USER, HOME=HOME, SSH_CONNECTION=CONNECTION)), \
                patch.object(audit, "read_keys", side_effect=lambda home, uid, report: report.update(keys=[])), \
                patch.object(audit, "read_extra_keys", return_value=None) as extra, \
                patch.object(audit, "read_trusted_file") as read, \
                patch.object(audit, "collect_policy", return_value=(primary, None)), \
                patch.object(audit, "collect_root_policy", return_value=root), \
                patch.object(audit, "collect_sudo_policy", return_value=(primary, None, "not_needed")) as sudo, \
                patch.object(audit, "collect_accounts", return_value=accounts), \
                patch.object(audit, "collect_sessions", return_value=([], "read")), \
                patch.object(audit, "run_command", return_value=None) as command, \
                patch.object(audit, "policy_command", return_value=(SIMULATED, "ok")) as simulate, \
                patch.object(audit, "trusted_executable", return_value="ok"):
            kwargs = dict(check_root=True, check_sudo=True, check_accounts=True)
            baseline = audit.collect(**kwargs)
            simulate.assert_not_called()
            requested = audit.collect(**kwargs, compare_address=True)
            probe = requested.pop("address_probe")
            self.assertEqual(probe["status"], "ok")
            self.assertEqual(requested, baseline)
            self.assertEqual(lookup.call_count, 2)
            self.assertEqual(group.call_count, 2)
            self.assertEqual(command.call_count, 2)
            self.assertEqual(command.call_args_list[0], command.call_args_list[1])
            self.assertEqual(extra.call_count, 2)
            read.assert_not_called()
            simulate.assert_called_once()
            sudo.return_value = (primary, None, "ok")
            result = audit.collect(**kwargs, compare_address=True)
            self.assertEqual(result["sudo_policy"], "ok")
            self.assertEqual(result["address_probe"], {"status": "no_context"})
            simulate.assert_called_once()
            result = audit.collect(**kwargs, compare_address=True, compare_address_sudo=True)
            self.assertEqual(result["address_probe"]["status"], "ok")
            self.assertEqual(simulate.call_count, 2)
            self.assertEqual(simulate.call_args.args[0][:len(SUDO)], SUDO)

    def test_output_budget_prioritizes_earlier_evidence_and_marks_incompleteness(self):
        key = dict(options=["no-agent-forwarding"] * 32, fingerprint="SHA256:" + "A" * 43,
                   line=1, algorithm="ssh-ed25519", restricted=True)
        base = dict(keys_state="ok", keys=[key], policy=policy(),
                    root_policy=dict(source="sshd_t", permit_root_login="no"), sudo_policy="not_needed",
                    extra_keys=dict(files=[dict(path="~/.ssh/extra", state="ok", keys=[deepcopy(key)])], skipped=False),
                    accounts=dict(status="read", groups_status="read", users=[
                        dict(name="root", uid=0, gid=0, primary_group="root", groups=[], home="/root", shell="/bin/bash")
                    ]))
        synthetic = audit.connection_context(USER, "192.0.2.1 1234 198.51.100.20 2202")
        report = dict(base, address_probe=dict(status="ok", address="192.0.2.1",
                                               policy=audit.validate_policy(SIMULATED, HOME, "sshd_t", synthetic, GROUPS)[0]))
        full = audit.encode_report(deepcopy(report))
        self.assertEqual(json.loads(full), report)
        with patch.object(audit, "OUTPUT_LIMIT", len(full)):
            self.assertEqual(json.loads(audit.encode_report(deepcopy(report))), dict(base, address_probe={"status": "limit"}))
        with patch.object(audit, "OUTPUT_LIMIT", len(audit.encode_report(deepcopy(base))) + 1):
            encoded = audit.encode_report(deepcopy(report))
            self.assertLessEqual(len(encoded) + 1, audit.OUTPUT_LIMIT)
        observed = json.loads(encoded)
        self.assertEqual(observed["address_probe"], {"status": "limit"})
        self.assertEqual(observed["root_policy"], base["root_policy"])
        self.assertEqual(observed["sudo_policy"], base["sudo_policy"])
        self.assertEqual([key["fingerprint"] for key in observed["keys"]],
                         [key["fingerprint"] for key in base["keys"]])
        self.assertIn("extra_keys", observed)
        self.assertIn("accounts", observed)

        report["keys"] = [dict(key, line=i + 1) for i in range(128)]
        report["accounts"]["users"] += [
            dict(name=f"user{i}", uid=i, gid=0, primary_group="root", groups=[],
                 home=f"/home/user{i}", shell="/bin/bash") for i in range(1, 128)
        ]
        encoded = audit.encode_report(deepcopy(report))
        self.assertLessEqual(len(encoded) + 1, 65536)
        observed = json.loads(encoded)
        self.assertEqual(len(observed["keys"]), 128)
        self.assertEqual(observed["address_probe"], {"status": "limit"})
        self.assertEqual(observed["accounts"]["status"], "partial")
        self.assertIn("extra_keys", observed)
        self.assertEqual(observed["sudo_policy"], "not_needed")


if __name__ == "__main__":
    unittest.main()
