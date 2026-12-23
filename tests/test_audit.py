"""Synthetic, local-only checks of the remote SSH audit helper."""
import base64
from copy import deepcopy
import importlib.util
import json
import os
from pathlib import Path
from io import StringIO
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch


SPEC = importlib.util.spec_from_file_location(
    "sshkey_audit", Path(__file__).resolve().parents[1] / "src-tauri/src/audit.py"
)
audit = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(audit)

KEY = b"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAtthU98dH0yid1PItThpX9LT2rWpKCMT18RgFTnV2g2"
FINGERPRINT = "SHA256:+/CUr/tnlVuLBh6xiMWIWeQwUYrqDMXQwCDl/wa2BVk"
CONTEXT = "user=alice,addr=192.0.2.1,host=192.0.2.1,laddr=192.0.2.2,lport=22"
CONTEXT_ID = "2f18d2ecf5b0bdd77b63110145618a858ae9508ef3fba3e3ca0fcdf8e5bec937"
UNKNOWN_RESTRICTIONS = dict(context_id=CONTEXT_ID, keys_command_user=None, principals_command_user=None,
                            disable_forwarding=None, agent_forwarding=None, tcp_forwarding=None,
                            streamlocal_forwarding=None, x11_forwarding=None, gateway_ports=None,
                            permit_tty=None, user_rc=None, force_command=None)
LOGIN_RULES_PREFIX = (b"usedns no\npasswordauthentication yes\npubkeyauthentication yes\n"
                      b"permitrootlogin no\nauthorizedkeysfile .ssh/authorized_keys\n")
LOGIN_RULES_SUFFIX = (b"authenticationmethods any\npermitopen any\npermitlisten any\n"
                      b"permituserenvironment no\npubkeyauthoptions none\n")


def ssh_string(value):
    return len(value).to_bytes(4, "big") + value


class KeyParsing(unittest.TestCase):
    def test_literal_fingerprint_and_option_redaction(self):
        data = (b"\n# " + KEY + b"\n" + KEY + b" confidential\n" +
                b'command="echo \\"secret\\"",from="192.0.2.0/24",no-pty ' + KEY +
                b" another comment\r\n")
        state, keys = audit.parse_keys(data)
        self.assertEqual(state, "ok")
        self.assertEqual(keys, [
            dict(fingerprint=FINGERPRINT, algorithm="ssh-ed25519", line=3, restricted=False, options=[]),
            dict(fingerprint=FINGERPRINT, algorithm="ssh-ed25519", line=4, restricted=True,
                 options=["command", "from", "no-pty"]),
        ])
        serialized = json.dumps(keys)
        self.assertNotIn("secret", serialized)
        self.assertNotIn("confidential", serialized)
        self.assertNotIn("192.0.2", serialized)

    def test_option_names_in_source_order_with_ascii_case_folding(self):
        names = sorted(audit.FLAG_OPTIONS | audit.VALUE_OPTIONS)
        fields = [name.upper() + (b'="private-value"' if name in audit.VALUE_OPTIONS else b"")
                  for name in names]
        fields.extend([b"No-Pty", b"PTY", b"No-Pty"])
        state, keys = audit.parse_keys(b",".join(fields) + b"\t" + KEY)
        self.assertEqual(state, "ok")
        self.assertEqual(keys[0]["fingerprint"], FINGERPRINT)
        self.assertTrue(keys[0]["restricted"])
        self.assertEqual(keys[0]["options"], [name.decode("ascii") for name in names] +
                         ["no-pty", "pty", "no-pty"])
        self.assertNotIn("private-value", json.dumps(keys))
        for field in [b"unknown", b"restrict=self", b"command=private", "no-ptу".encode("utf-8")]:
            self.assertEqual(audit.parse_keys(field + b" " + KEY), ("partial", []))

    def test_option_cap_retains_key_and_validates_remainder(self):
        fields = [b"RESTRICT"] * audit.OPTION_LIMIT
        prefix = b",".join(fields)
        state, keys = audit.parse_keys(prefix + b" " + KEY)
        self.assertEqual(state, "ok")
        self.assertEqual(keys[0]["options"], ["restrict"] * audit.OPTION_LIMIT)
        state, keys = audit.parse_keys(prefix + b',command="private" ' + KEY)
        self.assertEqual(state, "ok")
        self.assertEqual(keys, [dict(fingerprint=FINGERPRINT, algorithm="ssh-ed25519", line=1,
                                     restricted=True, options=None)])
        for malformed in [b",", b",unknown", b',command="private', b",pty=1",
                          b",pty,unknown"]:
            self.assertEqual(audit.parse_keys(prefix + malformed + b" " + KEY),
                             ("partial", []))

    def test_report_output_cap_retains_all_fingerprints_and_key_state(self):
        row = b",".join([b"no-agent-forwarding"] * audit.OPTION_LIMIT) + b" " + KEY
        state, keys = audit.parse_keys(b"\n".join([KEY] + [row] * (audit.KEY_LIMIT - 1)))
        self.assertEqual(state, "ok")
        report = dict(keys_state=state, keys=keys)
        self.assertGreater(len(json.dumps(report, separators=(",", ":"))), audit.OUTPUT_LIMIT)
        with patch.object(audit, "collect", return_value=report), patch("sys.stdout", new_callable=StringIO) as output:
            audit.main()
            payload = output.getvalue()
        self.assertLessEqual(len(payload.encode("ascii")), audit.OUTPUT_LIMIT)
        result = json.loads(payload)
        self.assertEqual(result["keys_state"], state)
        self.assertEqual(len(result["keys"]), audit.KEY_LIMIT)
        self.assertEqual(result["keys"][0]["options"], [])
        self.assertTrue(any(key["options"] is None for key in result["keys"][1:]))
        self.assertTrue(any(key["options"] is not None for key in result["keys"][1:]))
        for index, key in enumerate(result["keys"], 1):
            self.assertEqual((key["fingerprint"], key["line"], key["restricted"]),
                             (FINGERPRINT, index, index > 1))

    def test_root_policy_does_not_displace_key_options_at_output_cap(self):
        root_policy = dict(source="unavailable", permit_root_login=None)
        full_row = b",".join([b"no-agent-forwarding"] * 32) + b" " + KEY
        last_row = b",".join([b"no-agent-forwarding"] * 22) + b" " + KEY
        for count in (1, 77, 78):
            with self.subTest(count=count):
                state, keys = audit.parse_keys(b"\n".join([full_row] * count + [last_row]))
                report = dict(user="alice", uid=123, groups=["alice"], keys_state=state, keys=keys,
                              home_mode="700", dir_mode="700", file_mode="600",
                              home_owner_ok=True, dir_owner_ok=True, file_owner_ok=True,
                              policy=None, sessions=[], recent=[], login_quality=dict(who="read", last="read"))
                original_size = len(json.dumps(report, separators=(",", ":"))) + 1
                requested = dict(deepcopy(report), root_policy=root_policy)
                requested_size = len(json.dumps(requested, separators=(",", ":"))) + 1
                baseline = json.loads(audit.encode_report(report))
                encoded = audit.encode_report(requested)
                result = json.loads(encoded)
                self.assertLessEqual(len(encoded) + 1, audit.OUTPUT_LIMIT)
                observed = result.pop("root_policy", None)
                self.assertEqual(result, baseline)
                if count == 77:
                    self.assertLessEqual(original_size, audit.OUTPUT_LIMIT)
                    self.assertGreater(requested_size, audit.OUTPUT_LIMIT)
                    self.assertEqual(result["keys"], keys)
                    self.assertIsNone(observed)
                else:
                    if count == 78:
                        self.assertGreater(original_size, audit.OUTPUT_LIMIT)
                        self.assertIsNone(result["keys"][-1]["options"])
                    self.assertEqual(observed, root_policy)

    def test_malformed_rows_and_key_like_comments(self):
        wrong_type = b"ssh-rsa " + KEY.split()[1]
        short_blob = b"ssh-ed25519 " + base64.b64encode(ssh_string(b"ssh-ed25519"))
        data = b"\n".join([
            b"garbage " + KEY, b'command="unterminated ' + KEY,
            b"ssh-ed25519 ! " + KEY, wrong_type, short_blob,
            b"ssh-ed25519 AAAA\0" + KEY, b"#ignored " + KEY,
            KEY + b" " + KEY,
        ])
        state, keys = audit.parse_keys(data)
        self.assertEqual(state, "partial")
        self.assertEqual(len(keys), 1)
        self.assertEqual(keys[0]["line"], 8)
        self.assertEqual(keys[0]["fingerprint"], FINGERPRINT)

    def test_other_public_types_and_certificate_framing(self):
        rsa = ssh_string(b"ssh-rsa") + ssh_string(b"\x01\x00\x01") + ssh_string(b"\x00\xfa")
        sk = (ssh_string(b"sk-ssh-ed25519@openssh.com") + ssh_string(bytes(32)) +
              ssh_string(b"ssh:example"))
        cert_name = b"ssh-ed25519-cert-v01@openssh.com"
        cert = (ssh_string(cert_name) + ssh_string(bytes(32)) + ssh_string(bytes(32)) +
                bytes(12) + ssh_string(b"key-id") + ssh_string(b"") + bytes(16) +
                b"".join(ssh_string(value) for value in (b"", b"", b"", rsa, b"signature")))
        for name, blob in [(b"ssh-rsa", rsa), (b"sk-ssh-ed25519@openssh.com", sk),
                           (cert_name, cert)]:
            with self.subTest(name=name):
                row = name + b" " + base64.b64encode(blob)
                self.assertEqual(audit.parse_keys(row)[0], "ok")
                bad = name + b" " + base64.b64encode(blob[:-1])
                self.assertEqual(audit.parse_keys(bad), ("partial", []))

    def test_caps_and_incomplete_final_line(self):
        self.assertEqual(audit.parse_keys(b"\n".join([KEY] * 128))[0], "ok")
        state, keys = audit.parse_keys(b"\n".join([KEY] * 129))
        self.assertEqual((state, len(keys)), ("partial", 128))
        state, keys = audit.parse_keys(KEY + b"\n" + KEY, truncated=True)
        self.assertEqual((state, len(keys)), ("partial", 1))
        self.assertEqual(audit.parse_keys(b"q" * (audit.LINE_LIMIT + 1)), ("partial", []))
        self.assertEqual(audit.parse_keys(b"# nothing\n\n"), ("ok", []))


class Filesystem(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name).resolve()
        self.home = self.root / "home"
        self.home.mkdir()
        self.home.chmod(0o750)
        self.ssh = self.home / ".ssh"
        self.keys = self.ssh / "authorized_keys"
        self.uid = os.getuid()

    def scan(self, home=None):
        report = {}
        audit.read_keys(str(home or self.home), self.uid, report)
        return report

    def test_confirmed_absence_then_empty_file(self):
        r = self.scan()
        self.assertEqual(r, dict(keys_state="missing", keys=[], file_mode=None, dir_mode=None,
                                 file_owner_ok=None, dir_owner_ok=None,
                                 home_mode="0750", home_owner_ok=True))
        self.ssh.mkdir(mode=0o700)
        r = self.scan()
        self.assertEqual(r["keys_state"], "missing")
        self.assertEqual(r["dir_mode"], "0700")
        self.assertTrue(r["dir_owner_ok"])
        self.keys.touch(mode=0o600)
        r = self.scan()
        self.assertEqual(r["keys_state"], "ok")
        self.assertEqual(r["file_mode"], "0600")
        self.assertTrue(r["file_owner_ok"])
        self.assertEqual(r["keys"], [])

    def test_unsafe_permissions_are_reported_without_changes(self):
        self.home.chmod(0o777)
        self.ssh.mkdir()
        self.ssh.chmod(0o777)
        self.keys.write_bytes(KEY + b"\n")
        self.keys.chmod(0o666)
        r = self.scan()
        self.assertEqual((r["dir_mode"], r["file_mode"], r["keys_state"]), ("0777", "0666", "ok"))
        self.assertEqual((r["home_mode"], r["home_owner_ok"]), ("0777", True))
        self.assertEqual(r["keys"][0]["fingerprint"], FINGERPRINT)
        self.assertEqual(self.keys.read_bytes(), KEY + b"\n")
        self.assertEqual(self.ssh.stat().st_mode & 0o777, 0o777)
        self.assertEqual(self.home.stat().st_mode & 0o777, 0o777)
        self.assertEqual(self.keys.stat().st_mode & 0o777, 0o666)

    def test_symlinks_refused_at_all_levels(self):
        other = self.root / "other"
        other.mkdir()
        target = other / "authorized_keys"
        target.write_bytes(KEY)
        self.ssh.symlink_to(other, target_is_directory=True)
        self.assertEqual(self.scan()["keys_state"], "unavailable")
        self.ssh.unlink()
        self.ssh.mkdir()
        self.keys.symlink_to(target)
        r = self.scan()
        self.assertEqual((r["keys_state"], r["keys"], r["file_mode"]), ("unavailable", [], None))
        link = self.root / "parent-link"
        link.symlink_to(self.root, target_is_directory=True)
        for path in (link / "home", self.root / "absent"):
            r = self.scan(path)
            self.assertEqual((r["keys_state"], r["home_mode"], r["home_owner_ok"]),
                             ("unavailable", None, None))

    def test_nonregular_and_hardlinked_file_refused(self):
        self.ssh.mkdir()
        os.mkfifo(self.keys)
        self.assertEqual(self.scan()["keys_state"], "unavailable")
        self.keys.unlink()
        self.keys.mkdir()
        self.assertEqual(self.scan()["keys_state"], "unavailable")
        self.keys.rmdir()
        self.keys.write_bytes(KEY)
        os.link(self.keys, self.root / "second-link")
        r = self.scan()
        self.assertEqual((r["keys_state"], r["keys"]), ("unavailable", []))

    def test_owner_checks_precede_file_open(self):
        self.ssh.mkdir()
        self.keys.write_bytes(KEY)
        with patch.object(audit, "owned", side_effect=[True, True, False]):
            r = self.scan()
        self.assertFalse(r["file_owner_ok"])
        self.assertEqual(r["keys_state"], "unavailable")
        self.assertEqual(r["keys"], [])
        with patch.object(audit, "owned", return_value=False), \
                patch.object(audit, "read_ssh_directory") as scan:
            r = self.scan()
        scan.assert_not_called()
        self.assertEqual((r["keys_state"], r["home_mode"], r["home_owner_ok"], r["dir_mode"]),
                         ("unavailable", "0750", False, None))

    def test_changed_home_clears_all_affected_metadata(self):
        self.ssh.mkdir()
        self.keys.write_bytes(KEY + b"\n")
        original_read = audit.os.read

        def change_before_read(fd, size):
            self.home.chmod(0o777)
            return original_read(fd, size)

        with patch.object(audit.os, "read", side_effect=change_before_read):
            r = self.scan()
        self.assertEqual(r, dict(keys_state="unavailable", keys=[], file_mode=None, dir_mode=None,
                                 file_owner_ok=None, dir_owner_ok=None, home_mode=None, home_owner_ok=None))

        def replace_before_read(fd, size):
            if self.ssh.exists():
                self.home.rename(self.root / "old-home")
                self.home.mkdir()
            return original_read(fd, size)

        with patch.object(audit.os, "read", side_effect=replace_before_read):
            self.assertEqual(self.scan(), r)

    def test_missing_ssh_with_changed_home_is_unavailable(self):
        original_stat = audit.os.stat

        def change_before_stat(path, *args, **kwargs):
            if path == ".ssh":
                self.home.chmod(0o777)
            return original_stat(path, *args, **kwargs)

        with patch.object(audit.os, "stat", side_effect=change_before_stat):
            r = self.scan()
        self.assertEqual((r["keys_state"], r["home_mode"], r["home_owner_ok"]),
                         ("unavailable", None, None))

    def test_size_cap(self):
        self.ssh.mkdir()
        self.keys.write_bytes(KEY + b"\n" + b"# padding\n" * 120000)
        r = self.scan()
        self.assertEqual(r["keys_state"], "partial")
        self.assertEqual(len(r["keys"]), 1)

    def test_failed_open_does_not_claim_missing(self):
        self.ssh.mkdir()
        self.keys.write_bytes(KEY)
        original = audit.os.open

        def fail_file(path, *args, **kwargs):
            if path == "authorized_keys":
                raise PermissionError("synthetic denial")
            return original(path, *args, **kwargs)

        with patch.object(audit.os, "open", side_effect=fail_file):
            r = self.scan()
        self.assertEqual(r["keys_state"], "unavailable")
        self.assertIsNotNone(r["file_mode"])

    def test_replaced_file_does_not_produce_complete_snapshot(self):
        self.ssh.mkdir()
        self.keys.write_bytes(KEY + b"\n")
        replacement = self.ssh / "replacement"
        replacement.write_bytes(b"# no keys\n")
        original_read = audit.os.read

        def replace_before_read(fd, size):
            if replacement.exists():
                replacement.replace(self.keys)
            return original_read(fd, size)

        with patch.object(audit.os, "read", side_effect=replace_before_read):
            r = self.scan()
        self.assertEqual((r["keys_state"], r["keys"]), ("unavailable", []))
        self.assertIsNone(r["file_mode"])
        self.assertIsNone(r["file_owner_ok"])
        self.assertIsNotNone(r["dir_mode"])
        self.assertEqual((r["home_mode"], r["home_owner_ok"]), ("0750", True))

    def test_metadata_cleared_if_permissions_change_on_second_stat(self):
        self.ssh.mkdir(mode=0o700)
        self.keys.write_bytes(KEY + b"\n")
        self.keys.chmod(0o600)
        original_stat = audit.os.stat
        for name, path in [("authorized_keys", self.keys), (".ssh", self.ssh)]:
            with self.subTest(path=name):
                calls = 0

                def change_permissions(path_arg, *args, **kwargs):
                    nonlocal calls
                    if path_arg == name:
                        calls += 1
                        if calls == 2:
                            path.chmod(0o711)
                    return original_stat(path_arg, *args, **kwargs)

                with patch.object(audit.os, "stat", side_effect=change_permissions):
                    r = self.scan()
                self.assertEqual((r["keys_state"], r["keys"]), ("unavailable", []))
                self.assertIsNone(r["file_mode"])
                self.assertIsNone(r["file_owner_ok"])
                if name == ".ssh":
                    self.assertIsNone(r["dir_mode"])
                    self.assertIsNone(r["dir_owner_ok"])
                else:
                    self.assertEqual(r["dir_mode"], "0700")
                    self.assertTrue(r["dir_owner_ok"])
                self.assertEqual((r["home_mode"], r["home_owner_ok"]), ("0750", True))

    def test_read_error_and_replacement_clear_file_metadata(self):
        self.ssh.mkdir()
        self.keys.write_bytes(KEY + b"\n")
        replacement = self.ssh / "replacement"
        replacement.write_bytes(b"# no keys\n")

        def replace_and_fail(fd, size):
            replacement.replace(self.keys)
            raise PermissionError("synthetic denial")

        with patch.object(audit.os, "read", side_effect=replace_and_fail):
            r = self.scan()
        self.assertEqual((r["keys_state"], r["keys"]), ("unavailable", []))
        self.assertIsNone(r["file_mode"])
        self.assertIsNone(r["file_owner_ok"])
        self.assertIsNotNone(r["dir_mode"])


class SystemSources(unittest.TestCase):
    def test_login_rules_repeated_entries_matching_and_redaction(self):
        body = (b"allowusers hidden-user\nallowusers ali?e@192.0.2.0/24\n"
                b"denyusers ALICE\nallowgroups hidden-group\nallowgroups te*m\n"
                b"denygroups admin?\n")
        raw = LOGIN_RULES_PREFIX + body + LOGIN_RULES_SUFFIX
        expected = dict(allow_users="match", deny_users="no_match", allow_groups="match", deny_groups="no_match")
        groups = ["staff", "team"]
        connection = "192.0.2.1 1234 192.0.2.2 22"
        for outputs in ([(raw, "ok")], [(None, "failed"), (raw, "ok")]):
            with self.subTest(outputs=outputs), patch.object(audit, "run_command", side_effect=outputs):
                policy, gap = audit.collect_policy(123, "alice", "/synthetic/home", connection, groups)
                self.assertEqual(policy["details"]["login_rules"], expected)
                serialized = json.dumps(policy)
                for private in ("hidden-user", "hidden-group", "ali?e", "192.0.2", "te*m", "admin?"):
                    self.assertNotIn(private, serialized)
        with patch.object(audit, "run_command", side_effect=[(None, "failed"), (None, "failed"), (raw, "ok")]), \
                patch.object(audit, "read_policy_file", return_value={"status": "unreadable"}):
            global_policy, gap = audit.collect_policy(123, "alice", "/synthetic/home", connection, groups)
        self.assertEqual(global_policy["details"]["login_rules"], {name: "configured" for name in expected})

    def test_login_rules_complete_evidence_and_unconfigured_lists(self):
        raw = LOGIN_RULES_PREFIX + LOGIN_RULES_SUFFIX
        all_absent = {name: "absent" for name in audit.LOGIN_RULES.values()}
        for source in ("sshd_t", "sshd_g", "sshd_global"):
            result = audit.parse_policy(raw, "/synthetic/home", source, context=CONTEXT, groups=None)
            self.assertEqual(result["details"]["login_rules"], all_absent)
        for partial in (LOGIN_RULES_PREFIX, raw[:-1], raw.replace(b"permitopen any\n", b""),
                        raw.replace(b"pubkeyauthoptions none\n", b""), raw + b"allowusers alice\n",
                        raw.replace(b"authenticationmethods any\n", b"")):
            with self.subTest(partial=partial):
                policy = audit.parse_policy(partial, "/synthetic/home", context=CONTEXT)
                self.assertNotIn("login_rules", policy["details"])

    def test_login_rules_contextual_supported_and_ambiguous_values(self):
        cases = (
            (b"alice", "match"), (b"al*?e", "match"), (b"ALICE", "no_match"),
            (b"ali?e@192.0.2.1", "match"), (b"alice@192.0.2.2", "no_match"),
            (b"alice@192.0.2.0/24", "match"), (b"alice@198.51.100.0/24", "no_match"),
            (b"alice@192.0.2.1/24", "unknown"), (b"alice@host.example", "unknown"),
            (b"alice@192.0.2.*", "unknown"), (b"alice@::ffff:192.0.2.1", "unknown"),
            (b"alice@192.0.2.0/255.255.255.0", "unknown"),
            (b"!alice", "unknown"), (b"alice,bob", "unknown"), (b"alice bob", "unknown"),
            (b"alice\t", "unknown"), (b" alice", "unknown"), (b"alice[xy]", "unknown"),
            (b"alice\\*", "unknown"), (b"alice\0", "unknown"),
            (b"x" * 257, "unknown"), (b"alice\nallowusers !bob", "unknown"),
        )
        for pattern, expected in cases:
            with self.subTest(pattern=pattern):
                raw = LOGIN_RULES_PREFIX + b"allowusers " + pattern + b"\n" + LOGIN_RULES_SUFFIX
                policy = audit.parse_policy(raw, "/synthetic/home", context=CONTEXT, groups=["staff"])
                self.assertEqual(policy["details"]["login_rules"]["allow_users"], expected)
        for address, pattern, expected in (
                ("2001:db8::1", b"alice@2001:0db8:0:0:0:0:0:1", "match"),
                ("2001:db8::1", b"alice@2001:db8::/32", "match"),
                ("2001:db8::1", b"alice@2001:db9::/32", "no_match"),
                ("::ffff:192.0.2.1", b"alice@192.0.2.1", "unknown")):
            with self.subTest(address=address, pattern=pattern):
                context = CONTEXT.replace("192.0.2.1", address)
                raw = LOGIN_RULES_PREFIX + b"denyusers " + pattern + b"\n" + LOGIN_RULES_SUFFIX
                policy = audit.parse_policy(raw, "/synthetic/home", context=context, groups=["staff"])
                self.assertEqual(policy["details"]["login_rules"]["deny_users"], expected)

    def test_login_rules_group_matching_and_incomplete_lookup(self):
        raw = (LOGIN_RULES_PREFIX + b"allowgroups staff\nallowgroups team\n"
               b"denygroups blocked\n" + LOGIN_RULES_SUFFIX)
        for groups, expected in ((["staff"], ("match", "no_match")),
                                 (["other"], ("no_match", "no_match")),
                                 ([], ("unknown", "unknown")),
                                 (None, ("unknown", "unknown"))):
            with self.subTest(groups=groups):
                rules = audit.parse_policy(raw, "/synthetic/home", context=CONTEXT, groups=groups)["details"]["login_rules"]
                self.assertEqual((rules["allow_groups"], rules["deny_groups"]), expected)
        for pattern in (b"staff team", b"staff,team", b"staff@192.0.2.1", b"!team"):
            raw = LOGIN_RULES_PREFIX + b"allowgroups " + pattern + b"\n" + LOGIN_RULES_SUFFIX
            rules = audit.parse_policy(raw, "/synthetic/home", context=CONTEXT, groups=["staff"])["details"]["login_rules"]
            self.assertEqual(rules["allow_groups"], "unknown")

    def test_collection_group_evidence_uses_primary_and_all_available_groups(self):
        account = SimpleNamespace(pw_name="alice", pw_dir="/synthetic/home", pw_gid=10)
        connection = "192.0.2.1 1234 192.0.2.2 22"
        environment = dict(USER="alice", LOGNAME="alice", HOME=account.pw_dir, SSH_CONNECTION=connection)
        groups = {0: "zero", 10: "primary", 20: "secondary", 30: "unsupported group",
                  50: "accountprimary", 60: "secondary", 70: "root"}
        names = ["primary", "secondary"]
        cases = ((10, [20], b"primary", "match", names),
                 (10, [10, 20, 20], b"primary", "match", names),
                 (10, [20, 30], b"primary", "unknown", names),
                 (10, [20, 40], b"primary", "unknown", names),
                 (10, [20, 60], b"primary", "unknown", names),
                 (10, [20, 0], b"primary", "match", names + ["zero"]),
                 (10, [20, 70], b"primary", "match", ["primary", "root", "secondary"]),
                 (10, range(100), b"primary", "unknown", ["accountprimary", *names, "zero"]),
                 (50, [20], b"accountprimary", "unknown", names),
                 (50, [20], b"primary", "unknown", names),
                 (50, [20, 50], b"accountprimary", "unknown", ["accountprimary", *names]))
        for primary_gid, gids, pattern, status, expected_groups in cases:
            account.pw_gid = primary_gid
            raw = LOGIN_RULES_PREFIX + b"allowgroups " + pattern + b"\n" + LOGIN_RULES_SUFFIX
            with self.subTest(primary_gid=primary_gid, gids=gids, pattern=pattern), patch.object(audit.os, "getuid", return_value=123), \
                    patch.object(audit.os, "geteuid", return_value=123), \
                    patch.object(audit.os, "getgid", return_value=10), \
                    patch.object(audit.os, "getegid", return_value=10), \
                    patch.object(audit.os, "getgroups", return_value=gids), \
                    patch.object(audit.pwd, "getpwuid", return_value=account), \
                    patch.dict(audit.os.environ, environment, clear=True), \
                    patch.object(audit.grp, "getgrgid", side_effect=lambda gid: SimpleNamespace(gr_name=groups[gid])) as lookup, \
                    patch.object(audit, "read_keys"), patch.object(audit, "collect_sessions", return_value=([], "read")), \
                    patch.object(audit, "run_command", side_effect=[(raw, "ok"), None]):
                report = audit.collect()
                self.assertEqual(report["groups"], expected_groups)
                distinct_gids = set(gids) | {10}
                self.assertEqual(report["session_groups"], dict(complete=status == "match",
                                                              gid_zero=0 in distinct_gids, count=len(distinct_gids)))
                self.assertEqual(report["policy"]["details"]["login_rules"]["allow_groups"], status)
                self.assertEqual([call.args[0] for call in lookup.call_args_list],
                                 ([10] + sorted(distinct_gids - {10}))[:audit.GROUP_LIMIT])

    def test_numeric_zero_evidence_and_count_are_independent_of_name_resolution(self):
        account = SimpleNamespace(pw_name="alice", pw_dir="/synthetic/home", pw_gid=65536)
        with patch.object(audit.os, "getuid", return_value=123), \
                patch.object(audit.os, "geteuid", return_value=123), \
                patch.object(audit.os, "getgid", return_value=65536) as primary_gid, \
                patch.object(audit.os, "getegid", return_value=65536) as effective_gid, \
                patch.object(audit.os, "getgroups", return_value=range(65536)) as gids, \
                patch.object(audit.pwd, "getpwuid", return_value=account), \
                patch.dict(audit.os.environ, dict(USER="alice", LOGNAME="alice", HOME=account.pw_dir), clear=True), \
                patch.object(audit.grp, "getgrgid", side_effect=OSError) as lookup, \
                patch.object(audit, "read_keys") as files, \
                patch.object(audit, "collect_policy", return_value=(None, None)) as policy, \
                patch.object(audit, "collect_sudo_policy", return_value=(None, None, "unavailable")) as sudo, \
                patch.object(audit, "collect_address_probe", return_value=dict(status="unavailable")) as address, \
                patch.object(audit, "collect_sessions", return_value=([], "read")), \
                patch.object(audit, "run_command", return_value=None):
            report = audit.collect(check_sudo=True, compare_address=True)
            self.assertEqual(report["groups"], [])
            self.assertEqual(report["session_groups"], dict(complete=False, gid_zero=True, count=65537))
            self.assertEqual(lookup.call_count, audit.GROUP_LIMIT)
            self.assertIsNone(policy.call_args.args[4])
            self.assertIsNone(sudo.call_args.args[4])
            self.assertIsNone(address.call_args.args[4])

            gids.return_value = []
            lookup.side_effect = None
            lookup.return_value = SimpleNamespace(gr_name="root")
            report = audit.collect()
            self.assertEqual(report["groups"], ["root"])
            self.assertEqual(report["session_groups"], dict(complete=True, gid_zero=False, count=1))

            account.pw_gid = primary_gid.return_value = effective_gid.return_value = 0
            lookup.return_value = SimpleNamespace(gr_name="zero")
            lookup.reset_mock()
            report = audit.collect()
            self.assertEqual(report["groups"], ["zero"])
            self.assertEqual(report["session_groups"], dict(complete=True, gid_zero=True, count=1))
            lookup.assert_called_once_with(0)

            gids.return_value = range(65538)
            files.reset_mock()
            lookup.reset_mock()
            with self.assertRaises(ValueError):
                audit.collect()
            files.assert_not_called()
            lookup.assert_not_called()

    def test_login_rules_budget_never_displaces_existing_evidence(self):
        raw = LOGIN_RULES_PREFIX + LOGIN_RULES_SUFFIX
        policy = audit.parse_policy(raw, "/synthetic/home", context=CONTEXT)
        baseline_policy = deepcopy(policy)
        del baseline_policy["details"]["login_rules"]
        row = b",".join([b"no-agent-forwarding"] * audit.OPTION_LIMIT) + b" " + KEY
        for count in (1, 76, 77, 78, 79):
            state, keys = audit.parse_keys(b"\n".join([row] * count))
            report = dict(keys_state=state, keys=keys, policy=baseline_policy,
                          root_policy=dict(source="sshd_t", permit_root_login="no"))
            baseline = json.loads(audit.encode_report(deepcopy(report)))
            result = json.loads(audit.encode_report(dict(deepcopy(report), policy=policy)))
            observed = result["policy"]["details"].pop("login_rules", None)
            self.assertEqual(result, baseline)
            if count == 1:
                self.assertEqual(observed, policy["details"]["login_rules"])
            elif count >= 78:
                self.assertIsNone(observed)

    def test_visible_sessions_filter_own_account_and_source(self):
        raw = (b"other pts/9 2025-12-01 10:10 (203.0.113.1)\n"
               b"alice pts/1 2025-12-01 10:11 (192.0.2.3)\n"
               b"alice tty1 2025-12-01 10:12\n"
               b"alice pts/2 2025-12-01 10:13 (private.example)\n"
               b"alice pts/3 2025-12-01 10:14 (2001:db8::1)\n")
        rows, quality = audit.parse_sessions(raw, "alice", False)
        self.assertEqual(quality, "read")
        self.assertEqual([(r["tty"], r["source"]) for r in rows], [
            ("pts/1", "192.0.2.3"), ("tty1", None), ("pts/2", None), ("pts/3", "2001:db8::1")])
        self.assertEqual(rows[0]["time"], "2025-12-01 10:11")
        self.assertEqual(audit.parse_sessions(b"", "alice", False), ([], "read"))
        self.assertEqual(audit.parse_sessions(None, "alice", False), (None, "unavailable"))
        self.assertEqual(audit.parse_sessions(b"alice pts/1 2025-02-29 10:11\n", "alice", False), (None, "unavailable"))
        self.assertEqual(audit.parse_sessions(b"alice pts/1 2025-01-01 23:99\n", "alice", False), (None, "unavailable"))
        self.assertEqual(len(audit.parse_sessions(raw.splitlines()[1] + b"\n" + raw * 30,
                                                  "alice", False)[0]), 10)

    def test_optional_who_flag_fallback(self):
        output = b"alice tty1 2025-01-01 10:11 (0.0.0.0)\n"
        with patch.object(audit, "run_command", side_effect=[None, output]) as command:
            self.assertEqual(audit.collect_sessions("alice"), ([
                dict(tty="tty1", source=None, time="2025-01-01 10:11")], "read"))
        self.assertEqual(command.call_args_list[0].args[0], ["/usr/bin/who", "--ips", "/var/run/utmp"])
        self.assertEqual(command.call_args_list[1].args[0], ["/usr/bin/who", "/var/run/utmp"])
        self.assertEqual(command.call_args_list[0].kwargs, {"lc_all": "C.UTF-8"})
        self.assertEqual(command.call_args_list[1].kwargs, {"lc_all": "C.UTF-8"})

    def test_debian_who_numeric_ip_and_yearless_c_locale(self):
        # GNU who --ips writes a bare numeric address, and dates under C.UTF-8
        # have a year. A fallback to the yearless C locale is not inferred.
        raw = (b"tester   pts/0        2025-12-22 12:28 172.17.0.1\n"
               b"tester   pts/1        2025-12-22 12:29 2001:db8::1\n")
        self.assertEqual(audit.parse_sessions(raw, "tester", False), ([
            dict(tty="pts/0", time="2025-12-22 12:28", source="172.17.0.1"),
            dict(tty="pts/1", time="2025-12-22 12:29", source="2001:db8::1"),
        ], "read"))
        yearless = b"tester   pts/0        Dec 22 12:28 172.17.0.1\n"
        self.assertEqual(audit.parse_sessions(yearless, "tester", False), (None, "unavailable"))

    def test_last_iso_own_rows_only(self):
        raw = (b"alice pts/2 2001:db8::5 2025-01-03T22:04:59+01:00 - still logged in\n"
               b"alice tty1 2025-01-02T08:03:00+0100 - 2025-01-02T08:04:00+0100\n"
               b"other pts/0 192.0.2.99 2025-01-03T22:04:59+01:00 - still logged in\n"
               b"\nwtmp begins 2025-01-01T10:00:00+01:00\n")
        rows, quality = audit.parse_sessions(raw, "alice", True)
        self.assertEqual(quality, "read")
        self.assertEqual(rows, [
            dict(tty="pts/2", source="2001:db8::5", time="2025-01-03 22:04:59",
                 history=dict(utc_offset="+01:00", status="still_logged_in", end_time=None, end_utc_offset=None)),
            dict(tty="tty1", source=None, time="2025-01-02 08:03:00",
                 history=dict(utc_offset="+01:00", status="ended", end_time="2025-01-02 08:04:00", end_utc_offset="+01:00")),
        ])
        self.assertEqual(audit.parse_sessions(raw, "absent", True), ([], "read"))
        self.assertEqual(audit.parse_sessions(b"", "alice", True), (None, "unavailable"))
        self.assertEqual(audit.parse_sessions(b"alice malformed\n", "alice", True), (None, "unavailable"))

    def test_session_quality_limit_partial_and_empty(self):
        for recent, row in ((False, b"alice tty1 2025-01-01 10:11\n"),
                            (True, b"alice tty1 2025-01-01T10:11:00Z still logged in\n")):
            with self.subTest(recent=recent):
                own, _ = audit.parse_sessions(row, "alice", recent)
                other = row.replace(b"alice", b"alice-extra")
                for count, quality in ((10, "read"), (11, "limited"), (30, "limited")):
                    self.assertEqual(audit.parse_sessions(row * count + (b"" if recent else other * 3), "alice", recent),
                                     (own * 10, quality))
                self.assertEqual(audit.parse_sessions(row + b"alice broken\n", "alice", recent),
                                 (own, "partial"))
                self.assertEqual(audit.parse_sessions(row * 11 + b"alice broken\n", "alice", recent),
                                 (own * 10, "partial"))
                self.assertEqual(audit.parse_sessions(b"alice malformed\n", "alice", recent),
                                 (None, "unavailable"))
                self.assertEqual(audit.parse_sessions(b"arbitrary output\n", "alice", recent),
                                 (None, "unavailable"))
                self.assertEqual(audit.parse_sessions(row * audit.OUTPUT_LIMIT, "alice", recent),
                                 (None, "unavailable"))
        footer = b"wtmp begins 2025-01-01T10:00:00+00:00\n"
        self.assertEqual(audit.parse_sessions(footer, "alice", True), ([], "read"))
        self.assertEqual(audit.parse_sessions(b"wtmp begins nonsense\n", "alice", True),
                         (None, "unavailable"))
        self.assertEqual(audit.parse_sessions(b"alice malformed\n" + footer, "alice", True),
                         (None, "unavailable"))

    def test_last_linux_layout_terminal_selector_and_system_events(self):
        first = b"tester   pts/0        172.17.0.1       2026-12-22T20:37:17+05:45   still logged in\n"
        second = b"tester   pts/0        172.17.0.1       2026-12-22T20:37:17+05:45 - 2026-12-22T20:37:20+05:45  (00:00)\n"
        rows, quality = audit.parse_sessions(first + second, "tester", True)
        self.assertEqual(quality, "read")
        self.assertEqual(rows[0], dict(tty="pts/0", source="172.17.0.1", time="2026-12-22 20:37:17",
            history=dict(utc_offset="+05:45", status="still_logged_in", end_time=None, end_utc_offset=None)))
        self.assertEqual(rows[1], dict(tty="pts/0", source="172.17.0.1", time="2026-12-22 20:37:17",
            history=dict(utc_offset="+05:45", status="ended", end_time="2026-12-22 20:37:20", end_utc_offset="+05:45")))
        foreign = b"private-user tester 192.0.2.9 2026-12-22T20:37:17+05:45 still logged in\n"
        footer = b"wtmp begins 2026-12-22T00:00:00Z\n"
        self.assertEqual(audit.parse_sessions(first * 10 + foreign + footer, "tester", True),
                         (rows[:1] * 10, "partial"))
        self.assertEqual(audit.parse_sessions(foreign * 11 + footer, "tester", True), (None, "unavailable"))
        self.assertEqual(audit.parse_sessions(foreign * 3 + footer, "tester", True), ([], "read"))
        reboot = b"reboot   system boot  6.1.0-private 2026-12-22T20:37:00+05:45 still running\n"
        self.assertEqual(audit.parse_sessions(reboot + footer, "reboot", True), ([], "read"))
        self.assertEqual(audit.parse_sessions(reboot * 11 + footer, "reboot", True), (None, "unavailable"))
        own_reboot = first.replace(b"tester", b"reboot")
        self.assertEqual(audit.parse_sessions(own_reboot + reboot + footer, "reboot", True),
                         (rows[:1], "read"))

    def test_last_status_duration_offsets_and_privacy(self):
        prefix = b"alice pts/9 private.example 2025-01-03T22:04:59-05:00 "
        for suffix, status, quality, end_time, offset in [
            (b"- 2025-01-04T03:04:59Z  (00:00)", "ended", "read", "2025-01-04 03:04:59", "+00:00"),
            (b"- 2025-01-06T17:05:00+1400 (2+00:00)", "ended", "read", "2025-01-06 17:05:00", "+14:00"),
            (b"- 2025-01-07T03:03:59Z (2+23:59)", "ended", "read", "2025-01-07 03:03:59", "+00:00"),
            (b"- 2025-01-04T03:04:59Z (00:60)", "unknown", "partial", None, None),
            (b"- 2025-01-04T03:04:59Z (99:99)", "unknown", "partial", None, None),
            (b"- 2025-01-04T03:04:59Z (2+24:00)", "unknown", "partial", None, None),
            (b"- 2025-01-03T21:04:59-0600", "ended", "read", "2025-01-03 21:04:59", "-06:00"),
            (b"- still logged in", "still_logged_in", "read", None, None),
            (b"still logged in", "still_logged_in", "read", None, None),
            (b"still running", "unknown", "partial", None, None),
            (b"- 2025-01-04T03:04:58Z", "unknown", "partial", None, None),
            (b"- 2025-01-04T03:04:59+1401", "unknown", "partial", None, None),
            (b"- 2025-02-29T03:04:59Z", "unknown", "partial", None, None),
            (b"- crash (00:01) secret", "unknown", "partial", None, None),
            (b"- down", "unknown", "partial", None, None),
            (b"", "unknown", "partial", None, None),
        ]:
            with self.subTest(suffix=suffix):
                actual, actual_quality = audit.parse_sessions(prefix + suffix + b"\n", "alice", True)
                self.assertEqual(actual_quality, quality)
                self.assertEqual(actual, [dict(tty="pts/9", source=None, time="2025-01-03 22:04:59",
                    history=dict(utc_offset="-05:00", status=status, end_time=end_time, end_utc_offset=offset))])
                self.assertNotIn("secret", json.dumps(actual))
                self.assertNotIn("private.example", json.dumps(actual))
        for offset in (b"+14:01", b"-15:00", b"+00:60", b"+25:00", b"+14:60", b"", b"+01"):
            with self.subTest(offset=offset):
                row = b"alice tty1 2025-01-01T10:11:00" + offset + b" still logged in\n"
                self.assertEqual(audit.parse_sessions(row, "alice", True), (None, "unavailable"))

    def test_policy_context_and_redaction(self):
        raw = (b"usedns no\npasswordauthentication no\nkbdinteractiveauthentication yes\n"
               b"permitrootlogin without-password\npubkeyauthentication yes\n"
               b"authenticationmethods publickey,keyboard-interactive:pam publickey,publickey\n"
               b"authorizedkeysfile .ssh/authorized_keys .ssh/authorized_keys2\n"
               b"authorizedkeyscommand /private/handler secret\ntrustedusercakeys none\n"
               b"authorizedkeyscommanduser root\n"
               b"usepam yes\npermitemptypasswords no\nstrictmodes yes\n"
               b"authorizedprincipalsfile /private/principals\n"
               b"authorizedprincipalscommand /private/principals-helper secret\nrevokedkeys none\n"
               b"authorizedprincipalscommanduser private-account\n"
               b"disableforwarding yes\nallowagentforwarding yes\nallowtcpforwarding all\n"
               b"allowstreamlocalforwarding remote\nx11forwarding no\ngatewayports clientspecified\n"
               b"permittty no\npermituserrc yes\nforcecommand internal-sftp -d /private/sftp\n"
               b"hostkey /private/host_key\n")
        policy = audit.parse_policy(raw, "/home/alice", context=CONTEXT)
        self.assertEqual(policy, dict(password="no", keyboard="yes", root="prohibit-password",
                                      pubkey="yes", methods="configured", authorized_file="other",
                                      keys_command=True, ca=False, details=dict(
                                          source="sshd_t", use_pam="yes", empty_passwords="no", strict_modes="yes",
                                          principals_file=True, principals_command=True, revoked_keys=False,
                                          standard_keys=True, chains=[["publickey", "keyboard-interactive:pam"],
                                                                       ["publickey", "publickey"]], restrictions=dict(
                                              context_id=CONTEXT_ID, keys_command_user="root", principals_command_user="specified",
                                              disable_forwarding="yes", agent_forwarding="yes", tcp_forwarding="yes",
                                              streamlocal_forwarding="remote", x11_forwarding="no", gateway_ports="clientspecified",
                                              permit_tty="no", user_rc="yes", force_command="internal-sftp"))))
        self.assertNotIn("secret", json.dumps(policy))
        self.assertNotIn("/private/", json.dumps(policy))
        self.assertNotIn("private-account", json.dumps(policy))
        self.assertNotIn("192.0.2.", json.dumps(policy))
        self.assertIsNone(audit.parse_policy(raw.replace(b"usedns no", b"usedns yes"), "/home/alice", context=CONTEXT))
        self.assertIsNone(audit.parse_policy(raw + b"passwordauthentication yes\n", "/home/alice", context=CONTEXT))
        self.assertEqual(audit.parse_policy(b"usedns no\nauthorizedkeysfile none\n", "/home/alice", context=CONTEXT)["authorized_file"], "none")
        self.assertEqual(audit.parse_policy(b"usedns no\nauthorizedkeysfile %h/.ssh/authorized_keys\n", "/home/alice", context=CONTEXT)["authorized_file"], "standard")
        self.assertEqual(audit.connection_context("alice", "2001:db8::1 1234 192.0.2.3 22"),
                         "user=alice,addr=2001:db8::1,host=2001:db8::1,laddr=192.0.2.3,lport=22")
        with patch.object(audit, "run_command", return_value=(raw, "ok")) as cmd:
            self.assertIsNone(audit.collect_policy(0, "alice", "/home/alice", "192.0.2.1 1234 192.0.2.2 22")[0])
            self.assertIsNone(audit.collect_policy(123, "alice", "/home/alice", "192.0.2.1 0 192.0.2.2 22")[0])
            self.assertIsNone(audit.collect_policy(123, "alice", "/home/alice", "host 1234 192.0.2.2 22")[0])
            cmd.assert_not_called()
            self.assertEqual(audit.collect_policy(123, "alice", "/home/alice", "192.0.2.1 1234 192.0.2.2 22"), (policy, None))
            cmd.assert_called_once_with(["/usr/sbin/sshd", "-T", "-C", CONTEXT],
                                        timeout=3, policy_probe=True)

    def test_other_authentication_switches_are_explicit_and_bounded(self):
        raw = b"usedns no\nauthenticationmethods any\n"
        for field in ("hostbased", "gssapi"):
            name = field.encode() + b"authentication "
            for value in (b"no", b"yes", b"unknown"):
                policy = audit.parse_policy(raw + name + value + b"\n", "/home/alice", context=CONTEXT)
                self.assertEqual(policy["details"].get(field), None if value == b"unknown" else value.decode())
            duplicate = raw + name + b"yes\n" + name + b"no\n"
            self.assertIsNone(audit.parse_policy(duplicate, "/home/alice", context=CONTEXT))

    def test_policy_unknown_details_and_configured_handlers(self):
        raw = b"usedns no\nauthenticationmethods any\n"
        policy = audit.parse_policy(raw, "/home/alice", context=CONTEXT)
        self.assertEqual(policy["methods"], "any")
        self.assertEqual(policy["details"], dict(source="sshd_t", use_pam=None, empty_passwords=None,
                                                strict_modes=None, principals_file=None, principals_command=None,
                                                revoked_keys=None, standard_keys=None, chains=None,
                                                restrictions=UNKNOWN_RESTRICTIONS))
        raw += (b"authorizedprincipalsfile none\nauthorizedprincipalscommand none\n"
                b"revokedkeys /private/revocation-list\nusepam invalid\n")
        details = audit.parse_policy(raw, "/home/alice", context=CONTEXT)["details"]
        self.assertEqual((details["principals_file"], details["principals_command"], details["revoked_keys"],
                          details["use_pam"]), (False, False, True, None))
        self.assertNotIn("/private/", json.dumps(details))
        self.assertIsNone(audit.parse_policy(raw + b"usepam yes\n", "/home/alice", context=CONTEXT))

    def test_policy_restrictions_bounded_choices(self):
        choices = [
            (b"disableforwarding", "disable_forwarding", ("yes", "no")),
            (b"allowagentforwarding", "agent_forwarding", ("yes", "no")),
            (b"allowtcpforwarding", "tcp_forwarding", ("yes", "no", "all", "local", "remote")),
            (b"allowstreamlocalforwarding", "streamlocal_forwarding", ("yes", "no", "all", "local", "remote")),
            (b"x11forwarding", "x11_forwarding", ("yes", "no")),
            (b"gatewayports", "gateway_ports", ("yes", "no", "clientspecified")),
            (b"permittty", "permit_tty", ("yes", "no")),
            (b"permituserrc", "user_rc", ("yes", "no")),
        ]
        for directive, field, allowed in choices:
            for value in (*allowed, "", "unexpected-secret", "yes no"):
                with self.subTest(field=field, value=value):
                    raw = b"usedns no\n" + directive + b" " + value.encode() + b"\n"
                    policy = audit.parse_policy(raw, "/home/alice", context=CONTEXT)
                    if not value:
                        self.assertIsNone(policy)
                        continue
                    result = policy["details"]["restrictions"]
                    expected = "yes" if value == "all" else value if value in allowed else None
                    self.assertEqual(result, dict(UNKNOWN_RESTRICTIONS, **{field: expected}))
        for value, expected in [(b"", None), (b"none", "none"), (b"internal-sftp", "internal-sftp"),
                                (b"internal-sftp\tsecret", "internal-sftp"), (b"internal-sftpx secret", "other"),
                                (b"none secret", "other"), (b"/private/internal-sftp secret", "other"),
                                (b"internal-sftp;secret", "other"), (b'"internal-sftp" secret', "other")]:
            with self.subTest(force_command=value):
                raw = b"usedns no\nforcecommand " + value + b"\n"
                policy = audit.parse_policy(raw, "/home/alice", context=CONTEXT)
                if not value:
                    self.assertIsNone(policy)
                    continue
                result = policy["details"]["restrictions"]
                self.assertEqual(result, dict(UNKNOWN_RESTRICTIONS, force_command=expected))
        self.assertIsNone(audit.parse_policy(b"usedns no\npermittty yes\npermittty no\n", "/home/alice", context=CONTEXT))
        self.assertIsNone(audit.parse_policy(b"usedns no\nforcecommand \0secret\n", "/home/alice", context=CONTEXT))

    def test_policy_handler_user_requires_configured_command(self):
        for directive, field in [(b"authorizedkeyscommand", "keys_command_user"),
                                 (b"authorizedprincipalscommand", "principals_command_user")]:
            for command in (b"", b"none", b"/private/helper secret"):
                for user in (b"", b"none", b"root", b"secret-account", b"root secret", b"0"):
                    with self.subTest(directive=directive, command=command, user=user):
                        raw = b"usedns no\n"
                        if command:
                            raw += directive + b" " + command + b"\n"
                        if user:
                            raw += directive + b"user " + user + b"\n"
                        result = audit.parse_policy(raw, "/home/alice", context=CONTEXT)["details"]["restrictions"]
                        expected = None
                        if command not in (b"", b"none") and user not in (b"", b"none"):
                            expected = "root" if user == b"root" else "specified"
                        self.assertEqual(result, dict(UNKNOWN_RESTRICTIONS, **{field: expected}))

        raw = (b"usedns no\nauthorizedkeyscommand /private/handler secret\n"
               b"authorizedkeyscommanduser " + b"private-user " * 1000 + b"\n"
               b"forcecommand /private/executable " + b"private-arg " * 1000 + b"\n")
        result = audit.parse_policy(raw, "/home/alice", context=CONTEXT)
        self.assertEqual(result["details"]["restrictions"],
                         dict(UNKNOWN_RESTRICTIONS, keys_command_user="specified", force_command="other"))
        self.assertNotIn("private", json.dumps(result))
        self.assertLess(len(json.dumps(result)), 1024)
        self.assertIsNone(audit.parse_policy(raw + b"x" * audit.OUTPUT_LIMIT, "/home/alice", context=CONTEXT))

    def test_policy_unicode_spaces_do_not_create_exact_matches(self):
        nbsp = "\u00a0".encode()
        for before, after in [(b" \t", b"\t "), (nbsp, b""), (b"", nbsp)]:
            with self.subTest(before=before, after=after):
                raw = (b"usedns no\nauthorizedkeyscommand /private/handler\n"
                       b"authorizedprincipalscommand /private/handler\n")
                for directive, value in [(b"forcecommand", b"internal-sftp"),
                                         (b"authorizedkeyscommanduser", b"root"),
                                         (b"authorizedprincipalscommanduser", b"root"),
                                         (b"passwordauthentication", b"yes"),
                                         (b"authenticationmethods", b"any"),
                                         (b"authorizedkeysfile", b".ssh/authorized_keys")]:
                    raw += b" \t" + directive + b" " + before + value + after + b"\n"
                policy = audit.parse_policy(raw, "/home/alice", context=CONTEXT)
                ascii_only = nbsp not in (before, after)
                details = policy["details"]
                self.assertEqual(details["restrictions"], dict(UNKNOWN_RESTRICTIONS,
                                 force_command="internal-sftp" if ascii_only else "other",
                                 keys_command_user="root" if ascii_only else "specified",
                                 principals_command_user="root" if ascii_only else "specified"))
                self.assertEqual(policy["password"], "yes" if ascii_only else None)
                self.assertEqual(policy["methods"], "any" if ascii_only else "configured")
                self.assertEqual(policy["authorized_file"], "standard" if ascii_only else "other")
                self.assertEqual(details["standard_keys"], ascii_only)
                self.assertIsNone(details["chains"])

        self.assertIsNone(audit.parse_policy(b"usedns" + nbsp + b"no\n", "/home/alice", context=CONTEXT))
        raw = b"usedns no\nforcecommand" + nbsp + b"internal-sftp\n"
        self.assertEqual(audit.parse_policy(raw, "/home/alice", context=CONTEXT)["details"]["restrictions"],
                         UNKNOWN_RESTRICTIONS)
        raw = b"usedns no\nforcecommand internal-sftp" + nbsp + b"secret\n"
        self.assertEqual(audit.parse_policy(raw, "/home/alice", context=CONTEXT)["details"]["restrictions"],
                         dict(UNKNOWN_RESTRICTIONS, force_command="other"))

    def test_policy_context_identity_uses_exact_effective_context(self):
        with patch.object(audit, "run_command", return_value=(b"usedns no\n", "ok")):
            def identity(user, connection):
                policy, gap = audit.collect_policy(123, user, "/home/alice", connection)
                return policy["details"]["restrictions"]["context_id"]

            self.assertEqual(identity("alice", "192.0.2.1 4321 192.0.2.2 22"), CONTEXT_ID)
            self.assertEqual(identity("alice", "192.0.2.1 1234 192.0.2.2 0022"), CONTEXT_ID)
            for user, connection in [("bob", "192.0.2.1 1234 192.0.2.2 22"),
                                     ("alice", "192.0.2.3 1234 192.0.2.2 22"),
                                     ("alice", "192.0.2.1 1234 192.0.2.3 22"),
                                     ("alice", "192.0.2.1 1234 192.0.2.2 2222")]:
                with self.subTest(user=user, connection=connection):
                    actual = identity(user, connection)
                    self.assertRegex(actual, r"^[0-9a-f]{64}$")
                    self.assertNotEqual(actual, CONTEXT_ID)
            self.assertEqual(identity("alice", "2001:db8::1 1234 2001:db8::2 22"),
                             identity("alice", "2001:db8:0:0:0:0:0:1 5678 2001:db8::2 22"))

    def test_policy_standard_keys_inclusion(self):
        cases = [
            (b"", None, None), (b"none", "none", False),
            (b".ssh/authorized_keys", "standard", True), (b"%h/.ssh/authorized_keys", "standard", True),
            (b"/home/alice/.ssh/authorized_keys", "standard", True),
            (b".ssh/authorized_keys .ssh/authorized_keys2", "other", True),
            (b"%u/alt .ssh/authorized_keys", "other", True),
            (b"./.ssh/authorized_keys", "other", True),
            (b".ssh/authorized_keys/", "other", False),
            (b"%h/.ssh/authorized_keys/.", "other", False),
            (b"/home/alice/.ssh/authorized_keys/.", "other", False),
            (b".ssh/authorized_keys/ %h/.ssh/authorized_keys/.", "other", False),
            (b".ssh/authorized_keys/ %h/.ssh/authorized_keys/. .ssh/authorized_keys", "other", True),
            (b".ssh/authorized_keys/ ./ ./.ssh/authorized_keys", "other", True),
            (b".ssh/authorized_keys/ /home/%u/.ssh/authorized_keys", "other", None),
            (b".ssh/authorized_keys2 /other/keys", "other", False),
            (b"%h/.ssh/authorized_keys2", "other", False),
            (b"/home/%u/.ssh/authorized_keys", "other", None),
            (b".ssh/symlink/../authorized_keys", "other", None),
        ]
        for value, legacy, included in cases:
            with self.subTest(value=value):
                raw = b"usedns no\nauthorizedkeysfile " + value + b"\n"
                policy = audit.parse_policy(raw, "/home/alice", context=CONTEXT)
                if not value:
                    self.assertIsNone(policy)
                    continue
                self.assertEqual((policy["authorized_file"], policy["details"]["standard_keys"]), (legacy, included))

    def test_policy_authentication_chains_bounds_and_redaction(self):
        cases = [
            (b"", None, None), (b"any", "any", None),
            (b"publickey,publickey password", "configured", [["publickey", "publickey"], ["password"]]),
            (b"hostbased gssapi-with-mic none", "configured", [["hostbased"], ["gssapi-with-mic"], ["none"]]),
            (b"keyboard-interactive keyboard-interactive:bsdauth", "configured",
             [["keyboard-interactive"], ["keyboard-interactive:bsdauth"]]),
            (b"publickey,password,secret-method", "configured", None),
            (b"publickey,,password", "configured", None), (b"publickey,", "configured", None),
            (b"any publickey", "configured", None),
            (b" ".join([b"password"] * 8), "configured", [["password"]] * 8),
            (b" ".join([b"password"] * 9), "configured", None),
            (b",".join([b"publickey"] * 8), "configured", [["publickey"] * 8]),
            (b",".join([b"publickey"] * 9), "configured", None),
        ]
        for value, legacy, chains in cases:
            with self.subTest(value=value):
                policy = audit.parse_policy(b"usedns no\nauthenticationmethods " + value + b"\n", "/home/alice", context=CONTEXT)
                if not value:
                    self.assertIsNone(policy)
                    continue
                self.assertEqual((policy["methods"], policy["details"]["chains"]), (legacy, chains))
                self.assertNotIn("secret-method", json.dumps(policy))

    def test_policy_fallback_only_for_no_output_failure(self):
        connection = "192.0.2.1 1234 192.0.2.2 22"
        context = CONTEXT
        raw = b"usedns no\npasswordauthentication yes\n"
        commands = [["/usr/sbin/sshd", "-T", "-C", context],
                    ["/usr/sbin/sshd", "-G", "-C", context], ["/usr/sbin/sshd", "-G"]]
        for outputs, source in (([(None, "failed"), (raw, "ok")], "sshd_g"),
                                ([(None, "failed"), (None, "failed"), (raw, "ok")], "sshd_global")):
            with self.subTest(source=source), patch.object(audit, "run_command", side_effect=outputs) as cmd, \
                    patch.object(audit, "read_policy_file", return_value={"status": "unreadable"}):
                policy, gap = audit.collect_policy(123, "alice", "/home/alice", connection)
                self.assertEqual(policy["details"]["source"], source)
                self.assertEqual(policy["details"]["restrictions"]["context_id"],
                                 None if source == "sshd_global" else CONTEXT_ID)
                self.assertEqual(policy["password"], "yes")
                self.assertEqual([call.args[0] for call in cmd.call_args_list], commands[:len(outputs)])
                self.assertTrue(all(call.kwargs["timeout"] == 3 for call in cmd.call_args_list))
        for unsafe in (b"", b"usedns yes\n", b"usedns no\nusedns no\n", b"unknown\n"):
            for failed in ([], [(None, "failed")], [(None, "failed"), (None, "failed")]):
                with self.subTest(unsafe=unsafe, failed=failed), \
                        patch.object(audit, "run_command", side_effect=failed + [(unsafe, "ok")]) as cmd, \
                        patch.object(audit, "read_policy_file", return_value={"status": "unreadable"}):
                    self.assertIsNone(audit.collect_policy(123, "alice", "/home/alice", connection)[0])
                    self.assertEqual(cmd.call_count, len(failed) + 1)

    def test_policy_gap_sequences_and_static_evidence(self):
        connection = "192.0.2.1 1234 192.0.2.2 22"
        evidence = dict(status="read", include=True, match_block=True,
                        password="no", keyboard=None, pubkey=None, root="no")
        raw = b"usedns no\npasswordauthentication yes\n"
        cases = [
            ([(None, "no_host_keys"), (None, "unsupported"), (raw, "ok")],
             ("no_host_keys", "unsupported", "ok"), "sshd_global"),
            ([(None, "timeout"), (None, "denied"), (None, "failed")],
             ("timeout", "denied", "failed"), None),
            ([(None, "missing")], ("missing", None, None), None),
            ([(None, "limit")], ("limit", None, None), None),
            ([(None, "invalid_output")], ("invalid_output", None, None), None),
            ([(b"usedns yes\n", "ok")], ("dns", None, None), None),
            ([(b"usedns no", "ok")], ("invalid_output", None, None), None),
            ([(b"usedns no\nMalformed\n", "ok")], ("invalid_output", None, None), None),
            ([(b"usedns yes\nusedns no\n", "ok")], ("invalid_output", None, None), None),
            ([(None, "failed"), (raw, "ok")], None, "sshd_g"),
        ]
        for results, statuses, source in cases:
            with self.subTest(statuses=statuses), patch.object(audit, "run_command", side_effect=results) as cmd, \
                    patch.object(audit, "read_policy_file", return_value=evidence) as read:
                policy, gap = audit.collect_policy(123, "alice", "/synthetic/home", connection)
                self.assertEqual(policy["details"]["source"] if policy else None, source)
                self.assertEqual(cmd.call_count, len(results))
                if statuses is None:
                    self.assertIsNone(gap)
                    read.assert_not_called()
                else:
                    read.assert_called_once_with()
                    expected = dict(reason="probe", test=statuses[0], contextual=statuses[1], file=evidence)
                    expected["global"] = statuses[2]
                    self.assertEqual(gap, expected)
                if policy:
                    self.assertEqual(policy["password"], "yes")

        with patch.object(audit, "run_command") as cmd, patch.object(audit, "read_policy_file") as read:
            for uid, value, reason in ((0, connection, "uid_zero"), (123, "", "invalid_context")):
                policy, gap = audit.collect_policy(uid, "alice", "/synthetic/home", value)
                self.assertIsNone(policy)
                expected = dict(reason=reason, test=None, contextual=None, file=None)
                expected["global"] = None
                self.assertEqual(gap, expected)
            cmd.assert_not_called()
            read.assert_not_called()

    def test_policy_probe_debian_diagnostics(self):
        executable = [sys.executable, "-I", "-B", "-c"]
        usage = b"usage: sshd [-46DdeiqTtV] [-C connection_spec] ...\n"
        version = b"OpenSSH_9.2p1 Debian-2+deb12u10, OpenSSL 3.0.22 25 Aug 2026\n"
        prefix = b"unknown option -- G\r\n"
        cases = [
            (b"sshd: no hostkeys available -- exiting.\r\n", "no_host_keys"),
            (b"Config test connection parameter (-C) provided without test mode (-T)\r\n", "unsupported"),
            (prefix + version + usage, "unsupported"),
            (prefix + usage, "unsupported"),
            (prefix + version + b"private extra\n" + usage, "failed"),
            (prefix + b"not OpenSSH_9.2p1\n" + usage, "failed"),
            (prefix + b"OpenSSH_9.2p1 " + b"x"*256 + b", OpenSSL 3.0.22\n" + usage, "failed"),
            (b"sshd: no hostkeys available -- exiting.\r\nprivate extra\n", "failed"),
        ]
        for message, expected in cases:
            with self.subTest(message=message):
                source = "import sys; sys.stderr.buffer.write(" + repr(message) + "); sys.exit(1)"
                self.assertEqual(audit.run_command(executable + [source], policy_probe=True),
                                 (None, expected))

    def test_policy_empty_scalar_and_alias_conflict_stop_fallback(self):
        connection = "192.0.2.1 1234 192.0.2.2 22"
        for raw in (
                b"usedns no\npasswordauthentication yes\npasswordauthentication   \n",
                b"usedns no\nkbdinteractiveauthentication yes\nchallengeresponseauthentication no\n",
                b"usedns no\nkbdinteractiveauthentication yes\nchallengeresponseauthentication yes\n",
                b"usedns no\npasswordauthentication \t\n"):
            with self.subTest(raw=raw), patch.object(audit, "run_command", return_value=(raw, "ok")) as cmd, \
                    patch.object(audit, "read_policy_file", return_value={"status": "unreadable"}):
                policy, gap = audit.collect_policy(123, "alice", "/synthetic/home", connection)
                self.assertIsNone(policy)
                self.assertEqual((gap["test"], gap["contextual"], gap["global"]),
                                 ("invalid_output", None, None))
                cmd.assert_called_once()
        for alias in (b"kbdinteractiveauthentication", b"challengeresponseauthentication"):
            for value in (b"yes", b"no"):
                policy = audit.parse_policy(b"usedns no\n" + alias + b" " + value + b"\n",
                                            "/synthetic/home", context=CONTEXT)
                self.assertEqual(policy["keyboard"], value.decode("ascii"))

    def test_policy_probe_classification_and_bounds(self):
        executable = [sys.executable, "-I", "-B", "-c"]
        for message, expected in (
                ("sshd: no hostkeys available -- exiting.", "no_host_keys"),
                ("Config test connection parameter (-C) provided without test mode (-T)", "unsupported"),
                ("unknown option -- G\nusage: sshd [-46DdeiqTtV]", "unsupported"),
                ("secret path sshd: no hostkeys available -- exiting.", "failed"),
                ("Permission denied for secret path", "failed")):
            with self.subTest(expected=expected):
                source = "import sys; print(" + repr(message) + ", file=sys.stderr); sys.exit(1)"
                actual = audit.run_command(executable + [source], policy_probe=True)
                self.assertEqual(actual, (None, expected))
        cases = [
            ("print('secret'); raise SystemExit(1)", 32, "invalid_output"),
            ("import sys; sys.stderr.write('x'*100000)", 1024, "limit"),
            ("print('x'*10000)", 32, "limit"),
            ("import time; time.sleep(3)", 32, "timeout"),
            ("import time; print('sample', flush=True); time.sleep(3)", 32, "invalid_output"),
        ]
        for source, limit, expected in cases:
            with self.subTest(expected=expected):
                self.assertEqual(audit.run_command(executable + [source], policy_probe=True,
                                                   limit=limit, timeout=0.5), (None, expected))
        # Both pipes can exceed pipe capacity without exceeding the per-stream ceiling.
        source = "import sys; sys.stderr.write('s'*50000); print('usedns no')"
        self.assertEqual(audit.run_command(executable + [source], policy_probe=True), (b"usedns no\n", "ok"))
        for exc, expected in [(FileNotFoundError(), "missing"), (PermissionError(), "denied")]:
            with patch.object(audit.subprocess, "Popen", side_effect=exc):
                self.assertEqual(audit.run_command(executable, policy_probe=True), (None, expected))

    def test_policy_gap_dropped_before_other_evidence_at_output_cap(self):
        policy = audit.parse_policy(LOGIN_RULES_PREFIX + LOGIN_RULES_SUFFIX, "/synthetic/home", "sshd_global")
        gap = dict(reason="probe", test="failed", contextual="failed", file={"status": "unreadable"})
        gap["global"] = "ok"
        report = dict(keys=[], policy=policy, root_policy=dict(source="unavailable", permit_root_login=None))
        size = len(json.dumps(report, separators=(",", ":"))) + 1
        with patch.object(audit, "OUTPUT_LIMIT", size):
            encoded = json.loads(audit.encode_report(dict(report, policy_gap=gap)))
            self.assertEqual(encoded, report)
        self.assertEqual(json.loads(audit.encode_report(dict(report, policy_gap=gap)))["policy_gap"], gap)

    def test_subprocess_bounds_with_synthetic_producer(self):
        executable = [sys.executable, "-I", "-B", "-c"]
        self.assertEqual(audit.run_command(executable + ["print('sample')"], limit=7), b"sample\n")
        self.assertIsNone(audit.run_command(executable + ["print('secret' * 10000)"], limit=8))
        self.assertIsNone(audit.run_command(executable + ["import time; time.sleep(3)"], timeout=0.05))
        self.assertIsNone(audit.run_command(executable + ["raise SystemExit(2)"]))
        self.assertIsNone(audit.run_command(executable + ["raise SystemExit(2)"], distinguish_failed_output=True))
        self.assertEqual(audit.run_command(executable + ["print('sample'); raise SystemExit(2)"],
                                           distinguish_failed_output=True), b"")
        self.assertEqual(audit.run_command(executable + ["print('sample' * 10)"], limit=8,
                                           distinguish_failed_output=True), b"")
        self.assertEqual(audit.run_command(executable + ["import time; print('sample', flush=True); time.sleep(3)"],
                                           timeout=0.5, distinguish_failed_output=True), b"")
        self.assertEqual(audit.run_command(executable + ["import time; time.sleep(3)"],
                                           timeout=0.05, distinguish_failed_output=True, retry_timeout=False), b"")

    def test_root_policy_values_and_redaction(self):
        for value in ("yes", "no", "prohibit-password", "forced-commands-only", "without-password"):
            output = b"usedns no\npermitrootlogin " + value.encode() + b"\nforcecommand synthetic-secret\n"
            for source in ("sshd_t", "sshd_g"):
                with self.subTest(value=value, source=source), \
                        patch.object(audit, "run_command", return_value=output) as cmd:
                    result = audit.collect_root_policy(123, "192.0.2.1 1234 192.0.2.2 22",
                                                       dict(details=dict(source=source)))
                    self.assertEqual(result, dict(source=source, permit_root_login=(
                        "prohibit-password" if value == "without-password" else value)))
                    cmd.assert_called_once_with(["/usr/sbin/sshd", "-T" if source == "sshd_t" else "-G",
                                                 "-C", CONTEXT.replace("alice", "root")],
                                                timeout=2, distinguish_failed_output=True, retry_timeout=False)

    def test_root_policy_rejects_bad_context_and_uid_zero(self):
        for uid, connection in [(0, "192.0.2.1 1234 192.0.2.2 22"), (123, ""),
                                (123, "192.0.2.1 1234 host 22"), (123, "192.0.2.1 0 192.0.2.2 22")]:
            with self.subTest(uid=uid, connection=connection), patch.object(audit, "run_command") as cmd:
                self.assertEqual(audit.collect_root_policy(uid, connection, None),
                                 dict(source="unavailable", permit_root_login=None))
                cmd.assert_not_called()

    def test_root_policy_fallback_and_malformed_output(self):
        connection = "192.0.2.1 1234 192.0.2.2 22"
        context = CONTEXT.replace("alice", "root")
        valid = b"usedns no\npermitrootlogin no\n"
        for policy in (None, dict(details=dict(source="sshd_global"))):
            with patch.object(audit, "run_command", side_effect=[None, valid]) as cmd:
                self.assertEqual(audit.collect_root_policy(123, connection, policy),
                                 dict(source="sshd_g", permit_root_login="no"))
                self.assertEqual([call.args[0] for call in cmd.call_args_list],
                                 [["/usr/sbin/sshd", "-T", "-C", context],
                                  ["/usr/sbin/sshd", "-G", "-C", context]])
        for raw in (b"", valid + b"permitrootlogin\n", valid + b"permitrootlogin no\n",
                    valid + b"usedns no\n", b"usedns yes\npermitrootlogin no\n",
                    b"usedns no\npermitrootlogin maybe\n", b"permitrootlogin no\n",
                    b"usedns no\n", valid + b"\0", valid + b"x" * audit.OUTPUT_LIMIT,
                    valid + b"permitrootlogin\xc2\xa0yes\n"):
            with self.subTest(raw=raw[:80]), patch.object(audit, "run_command", return_value=raw) as cmd:
                self.assertEqual(audit.collect_root_policy(123, connection, None),
                                 dict(source="unavailable", permit_root_login=None))
                cmd.assert_called_once()
        with patch.object(audit, "run_command", return_value=None) as cmd:
            self.assertEqual(audit.collect_root_policy(123, connection, None),
                             dict(source="unavailable", permit_root_login=None))
            self.assertEqual(cmd.call_count, 2)

    def test_root_policy_flag_requires_exact_argument(self):
        for args in ([], ["--root-policy"], ["--root-policy", "extra"], ["other"]):
            with self.subTest(args=args), patch.object(sys, "argv", ["audit"] + args), \
                    patch.object(audit, "collect", return_value={}) as collect, \
                    patch("sys.stdout", new_callable=StringIO):
                audit.main()
                collect.assert_called_once_with(check_root=args == ["--root-policy"])

    def test_collection_contract_with_mocked_system_sources(self):
        with tempfile.TemporaryDirectory() as temporary:
            home = Path(temporary).resolve()
            (home / ".ssh").mkdir()
            (home / ".ssh/authorized_keys").write_bytes(KEY + b"\n")
            uid = os.getuid()
            fake_user = SimpleNamespace(pw_name="alice", pw_dir=str(home), pw_gid=os.getgid())
            with patch.object(audit.pwd, "getpwuid", return_value=fake_user), \
                    patch.dict(audit.os.environ, {"USER": "alice", "LOGNAME": "alice", "HOME": str(home)}, clear=True), \
                    patch.object(audit.grp, "getgrgid", side_effect=lambda gid: SimpleNamespace(gr_name=f"group-{gid}")), \
                    patch.object(audit.os, "getgroups", return_value=list(range(100))), \
                    patch.object(audit, "collect_root_policy", return_value=dict(source="sshd_t", permit_root_login="no")) as root, \
                    patch.object(audit, "run_command", side_effect=[b"", None]) as command:
                report = audit.collect()
                root.assert_not_called()
                command.side_effect = [b"", None]
                requested = audit.collect(check_root=True)
                root.assert_called_once_with(uid, "", None)
            self.assertEqual(set(report), {"user", "uid", "groups", "session_groups", "keys_state", "keys", "file_mode",
                                          "dir_mode", "file_owner_ok", "dir_owner_ok", "home_mode", "home_owner_ok",
                                          "policy", "policy_gap", "sessions", "recent", "login_quality"})
            self.assertEqual(report["policy_gap"]["reason"], "uid_zero" if uid == 0 else "invalid_context")
            self.assertEqual((report["user"], report["uid"], report["keys_state"]), ("alice", uid, "ok"))
            self.assertEqual(len(report["groups"]), 64)
            self.assertEqual(report["session_groups"], dict(complete=False, gid_zero=True,
                                                          count=len(set(range(100)) | {fake_user.pw_gid})))
            self.assertEqual(report["sessions"], [])
            self.assertIsNone(report["recent"])
            self.assertEqual(report["login_quality"], dict(who="read", last="unavailable"))
            self.assertEqual(requested, dict(report, root_policy=dict(source="sshd_t", permit_root_login="no")))
            self.assertEqual(command.call_count, 4)
            self.assertEqual(command.call_args_list[1].args[0],
                             ["/usr/bin/last", "-i", "-w", "--time-format", "iso", "-n", "11", "--", "alice"])
            self.assertLess(len(json.dumps(report, separators=(",", ":")).encode()), audit.OUTPUT_LIMIT)

    def test_uid_alias_and_missing_login_environment_refused_before_sources(self):
        fake_user = SimpleNamespace(pw_name="alice", pw_dir="/synthetic/alice", pw_gid=10)
        contexts = [
            {"USER": "alias", "LOGNAME": "alias", "HOME": "/synthetic/alias"},
            {"USER": "alice", "LOGNAME": "alice", "HOME": "/synthetic/alias"},
            {"USER": "alice", "LOGNAME": "alias", "HOME": "/synthetic/alice"},
            {"USER": "alice", "HOME": "/synthetic/alice"},
        ]
        for context in contexts:
            with self.subTest(context=context), \
                    patch.object(audit.pwd, "getpwuid", return_value=fake_user), \
                    patch.dict(audit.os.environ, context, clear=True), \
                    patch.object(audit, "read_keys") as files, \
                    patch.object(audit, "run_command") as command, \
                    patch.object(audit.grp, "getgrgid") as groups:
                with self.assertRaises(ValueError):
                    audit.collect()
                files.assert_not_called()
                command.assert_not_called()
                groups.assert_not_called()


if __name__ == "__main__":
    unittest.main()
