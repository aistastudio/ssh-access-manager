"""Additional authorized-key collection on a synthetic, pinned Linux filesystem."""
from contextlib import contextmanager, ExitStack
from copy import deepcopy
import importlib.util
import json
from pathlib import Path
import stat
from types import SimpleNamespace
import unittest
from unittest.mock import patch


SPEC = importlib.util.spec_from_file_location(
    "sshkey_audit", Path(__file__).resolve().parents[1] / "src-tauri/src/audit.py"
)
audit = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(audit)

HOME = "/home/alice"
UID = 123
USER = "alice"
CONNECTION = "192.0.2.1 1234 192.0.2.2 22"
CONTEXT = audit.connection_context(USER, CONNECTION)
KEY = b"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAtthU98dH0yid1PItThpX9LT2rWpKCMT18RgFTnV2g2"
ROW = b'command="hidden command",no-pty ' + KEY + b" hidden comment\n"
RAW = (b"usedns no\npasswordauthentication no\nkbdinteractiveauthentication no\n"
       b"pubkeyauthentication yes\npermitrootlogin no\nauthorizedkeysfile "
       b".ssh/authorized_keys .ssh/authorized_keys2 /etc/ssh/authorized_keys/%u "
       b"%h/.ssh/team-%U .ssh/link /hidden/outside/path\n")


class Paths(unittest.TestCase):
    def test_expansion_and_deduplication_labels(self):
        cases = {
            ".ssh/authorized_keys2": "~/.ssh/authorized_keys2",
            "%h/.ssh/box-%u/%U.pub": "~/.ssh/box-alice/123.pub",
            "/home/%u/.ssh/box-%u/%U.pub": "~/.ssh/box-alice/123.pub",
            "./.ssh/box-%%u/team-%%": "~/.ssh/box-%u/team-%",
            ".ssh/team-%%h": "~/.ssh/team-%h",
            "%h/.ssh/team-%%h": "~/.ssh/team-%h",
            "/etc/ssh/authorized_keys/%u": "/etc/ssh/authorized_keys/alice",
            "/etc/ssh/authorized_keys.d/%U.pub": "/etc/ssh/authorized_keys.d/123.pub",
            ".ssh/id_ed25519.pub": "~/.ssh/id_ed25519.pub",
        }
        for raw, expected in cases.items():
            with self.subTest(raw=raw):
                label, absolute = audit.extra_key_path(raw, HOME, UID, USER)
                self.assertEqual(label, expected)
                self.assertEqual(absolute, expected.replace("~", HOME))
        # A token present in the expanded home is literal.
        self.assertEqual(audit.extra_key_path("%h/.ssh/user-%%u", "/home/%u", UID, USER),
                         ("~/.ssh/user-%u", "/home/%u/.ssh/user-%u"))
        for raw in (".ssh/authorized_keys", "%h/.ssh/authorized_keys",
                    "/home/%u/.ssh/authorized_keys", "./.ssh/authorized_keys"):
            self.assertIsNone(audit.extra_key_path(raw, HOME, UID, USER))

    def test_disallowed_paths(self):
        for raw in ("none", ".ssh/key/%", ".ssh/key-%x", "~/.ssh/keys", ".ssh/../keys",
                    ".ssh/sub/../keys", ".ssh/*", ".ssh/key?", ".ssh/[a]", ".ssh/keys/",
                    ".ssh/keys/.", ".ssh/-keys", ".ssh/keys/é", ".ssh/keys/private name",
                    ".ssh/config/keys", ".ssh/known_hosts", ".ssh/environment", ".ssh/rc",
                    ".ssh/id_rsa", ".ssh/id_dsa/keys", ".ssh/d/e/f/g/h", ".ssh/" + "a" * 65,
                    ".ssh/" + "/".join(["a" * 62] * 3),
                    "/etc/ssh/authorized_keys/bob", "/etc/ssh/authorized_keys/0123",
                    "/etc/ssh/authorized_keys/%u/private", "/etc/ssh/authorized_keysx/alice",
                    "/somewhere/keys", "/home/alice2/.ssh/keys", '.ssh/"key"',
                    ".ssh/team%h", "%h/.ssh/%h", "/home/alice/.ssh/team%h",
                    "//home/alice/.ssh/keys", "//etc/ssh/authorized_keys/alice"):
            with self.subTest(raw=raw), self.assertRaises(ValueError):
                audit.extra_key_path(raw, HOME, UID, USER)
        with self.assertRaises(ValueError):
            audit.extra_key_path("/etc/ssh/authorized_keys/config", HOME, UID, "config")

    def test_ambiguous_home_is_skipped(self):
        for home in ("//home/alice", "//"):
            for path in (".ssh/authorized_keys2", "/etc/ssh/authorized_keys/alice"):
                with self.subTest(home=home, path=path), \
                        patch.object(audit, "read_extra_key_file") as read:
                    self.assertEqual(audit.read_extra_keys([path], home, UID, USER),
                                     dict(files=[], skipped=True))
                    read.assert_not_called()

    def test_path_cap_and_skips(self):
        paths = [".ssh/authorized_keys", "%h/.ssh/first", "./.ssh/first",
                 ".ssh/second", ".ssh/third", ".ssh/fourth", ".ssh/fifth"]
        with patch.object(audit, "read_extra_key_file", return_value=("missing", [])) as read:
            result = audit.read_extra_keys(paths, HOME, UID, USER)
        self.assertEqual([item["path"] for item in result["files"]],
                         ["~/.ssh/first", "~/.ssh/second", "~/.ssh/third", "~/.ssh/fourth"])
        self.assertEqual(read.call_count, 4)
        self.assertTrue(result["skipped"])
        self.assertEqual(audit.read_extra_keys([".ssh/*"], HOME, UID, USER), dict(files=[], skipped=True))
        self.assertIsNone(audit.read_extra_keys(["./.ssh/authorized_keys"], HOME, UID, USER))


class SyntheticFiles(unittest.TestCase):
    def setUp(self):
        self.names = {(None, "/"): 1, (1, "home"): 2, (2, "alice"): 3, (3, ".ssh"): 4,
                      (1, "etc"): 5, (5, "ssh"): 6, (6, "authorized_keys"): 7,
                      (4, "authorized_keys2"): 8, (7, "alice"): 9, (4, "team-123"): 10,
                      (4, "link"): 11}
        self.metadata = {}
        self.data = {8: ROW, 9: KEY + b"\n", 10: KEY + b"\nbad\n"}
        self.reads = []
        self.opened = []
        self.offset = {}
        for inode in range(1, 12):
            kind = stat.S_IFDIR if inode < 8 else stat.S_IFLNK if inode == 11 else stat.S_IFREG
            self.metadata[inode] = SimpleNamespace(
                st_dev=1, st_ino=inode, st_mode=kind | 0o700, st_uid=UID if inode in (3, 4, 8, 10, 11) else 0,
                st_nlink=2 if kind == stat.S_IFDIR else 1, st_size=len(self.data.get(inode, b"")),
                st_mtime_ns=1, st_ctime_ns=1)
        stack = ExitStack()
        self.addCleanup(stack.close)
        stack.enter_context(patch.object(audit.os, "O_PATH", 0x200000, create=True))
        stack.enter_context(patch.object(audit.os, "stat", side_effect=self.stat))
        stack.enter_context(patch.object(audit.os, "fstat", side_effect=self.fstat))
        self.read = stack.enter_context(patch.object(audit.os, "read", side_effect=self.pread))
        stack.enter_context(patch.object(audit, "descriptor", side_effect=self.descriptor))

    def stat(self, name, *, dir_fd=None, follow_symlinks=True):
        self.assertFalse(follow_symlinks)
        try:
            return deepcopy(self.metadata[self.names[dir_fd, name]])
        except KeyError:
            raise FileNotFoundError

    def fstat(self, fd):
        return deepcopy(self.metadata[fd % 100])

    @contextmanager
    def descriptor(self, name, flags, parent=None):
        self.opened.append((parent, name))
        if name.startswith("/proc/self/fd/"):
            self.assertIsNone(parent)
            self.assertEqual(flags, audit.os.O_RDONLY | audit.os.O_NONBLOCK)
            inode = int(name.rsplit("/", 1)[-1])
            self.assertTrue(stat.S_ISREG(self.metadata[inode].st_mode))
            self.offset[inode] = 0
            yield inode + 100
        else:
            self.assertTrue(flags & audit.os.O_NOFOLLOW)
            self.assertTrue(flags & audit.os.O_PATH)
            fd = self.names[parent, name]
            self.assertEqual(bool(flags & audit.os.O_DIRECTORY), stat.S_ISDIR(self.metadata[fd].st_mode))
            yield fd

    def pread(self, fd, count):
        self.assertGreater(fd, 100)
        self.assertLessEqual(count, 65536)
        self.reads.append(fd)
        inode = fd % 100
        pos = self.offset[inode]
        data = self.data[inode][pos:pos + count]
        self.offset[inode] += len(data)
        return data

    def set_data(self, inode, data):
        self.data[inode] = data
        self.metadata[inode].st_size = len(data)

    def collect(self, probes, *, check_sudo=False, sudo_raw=RAW):
        account = SimpleNamespace(pw_name=USER, pw_gid=UID, pw_dir=HOME)
        standard = audit.parse_keys(KEY)[1]
        with patch.object(audit.os, "getuid", return_value=UID), \
                patch.object(audit.os, "geteuid", return_value=UID), \
                patch.object(audit.os, "getgid", return_value=UID), \
                patch.object(audit.os, "getegid", return_value=UID), \
                patch.object(audit.os, "getgroups", return_value=[]), \
                patch.object(audit.grp, "getgrgid", return_value=SimpleNamespace(gr_name="group")), \
                patch.dict(audit.os.environ, dict(USER=USER, LOGNAME=USER, HOME=HOME,
                                                  SSH_CONNECTION=CONNECTION)), \
                patch.object(audit.pwd, "getpwuid", return_value=account), \
                patch.object(audit, "read_keys", side_effect=lambda home, uid, report: report.update(
                    keys_state="ok", keys=standard, file_mode="0600", file_owner_ok=True,
                    dir_mode="0700", dir_owner_ok=True, home_mode="0700", home_owner_ok=True)), \
                patch.object(audit, "collect_sessions", return_value=([], "read")), \
                patch.object(audit, "run_command", side_effect=[*probes, None]), \
                patch.object(audit, "read_policy_file", return_value={"status": "unreadable"}), \
                patch.object(audit, "trusted_executable", return_value="ok"), \
                patch.object(audit, "policy_command", return_value=(sudo_raw, "ok")):
            report = audit.collect(check_sudo=check_sudo)
        self.assertEqual(report["keys"], standard)
        self.assertEqual(report["keys_state"], "ok")
        self.assertEqual(report["file_mode"], "0600")
        return report

    def assert_extra(self, report, source):
        self.assertEqual(report["policy"]["details"]["source"], source)
        self.assertEqual(report["policy"]["authorized_file"], "other")
        self.assertTrue(report["policy"]["details"]["standard_keys"])
        self.assertTrue(report["extra_keys"]["skipped"])
        files = report["extra_keys"]["files"]
        self.assertEqual([(file["path"], file["state"]) for file in files], [
            ("~/.ssh/authorized_keys2", "ok"), ("/etc/ssh/authorized_keys/alice", "ok"),
            ("~/.ssh/team-123", "partial"), ("~/.ssh/link", "unavailable")])
        self.assertEqual(files[0]["keys"][0]["options"], ["command", "no-pty"])
        self.assertEqual(files[3]["keys"], [])
        self.assertEqual(files[0]["keys"][0]["fingerprint"], report["keys"][0]["fingerprint"])
        serialized = audit.encode_report(report)
        for secret in ("hidden command", "hidden comment", "/home/alice", "/hidden/outside/path",
                       "%h", "%U", KEY.split()[1].decode()):
            self.assertNotIn(secret, serialized)
        self.assertNotIn("authorized_keys2", json.dumps(report["policy"]))

    def test_contextual_sources_and_sudo_only_for_policy(self):
        for probes, sudo, source in (
                ([(RAW, "ok")], False, "sshd_t"),
                ([(None, "no_host_keys"), (RAW, "ok")], False, "sshd_g"),
                ([(None, "no_host_keys"), (None, "denied"), (RAW, "ok")], True, "sshd_t")):
            with self.subTest(source=source, sudo=sudo):
                self.reads.clear()
                report = self.collect(probes, check_sudo=sudo)
                self.assert_extra(report, source)
                self.assertEqual(set(self.reads), {108, 109, 110})
                self.assertNotIn((4, "link"), self.opened)
                if sudo:
                    self.assertEqual(report["sudo_policy"], "ok")

    def test_no_read_from_global_or_invalid_policy(self):
        for probes in ([(None, "no_host_keys"), (None, "denied"), (RAW, "ok")],
                       [(RAW.replace(b"usedns no", b"usedns yes"), "ok")],
                       [(RAW + b"authorizedkeysfile .ssh/second\n", "ok")]):
            self.assertNotIn("extra_keys", self.collect(probes))
        parsed = audit.parse_policy(RAW, HOME, context=CONTEXT)
        self.assertEqual(parsed["authorized_file"], "other")
        self.assertFalse(self.reads)
        self.assertFalse(self.opened)

    def test_ambiguous_path_list_is_skipped_without_reading_fragments(self):
        prefix = RAW.split(b"authorizedkeysfile ")[0] + b"authorizedkeysfile "
        for value in (b'".ssh/foo .ssh/authorized_keys2 .ssh/end"',
                      b"'.ssh/foo .ssh/authorized_keys2 .ssh/end'",
                      b".ssh/foo\\ .ssh/authorized_keys2 .ssh/end"):
            raw = prefix + value + b"\n"
            for sudo in (False, True):
                with self.subTest(value=value, sudo=sudo):
                    report = self.collect(
                        [(None, "no_host_keys"), (None, "denied"), (RAW, "ok")] if sudo else [(raw, "ok")],
                        check_sudo=sudo, sudo_raw=raw)
                    self.assertEqual(report["policy"]["authorized_file"], "other")
                    self.assertEqual(report["extra_keys"], dict(files=[], skipped=True))
        self.assertFalse(self.reads)
        self.assertFalse(self.opened)

    def test_missing_unsafe_and_changed_objects(self):
        for path, state in ((HOME + "/.ssh/missing", "missing"),
                            (HOME + "/.ssh/link", "unavailable")):
            self.assertEqual(audit.read_extra_key_file(path, UID, False, 128), (state, []))
        for inode, field, value in ((3, "st_uid", 55), (4, "st_mode", stat.S_IFDIR | 0o777),
                                    (8, "st_nlink", 2), (8, "st_uid", 55),
                                    (8, "st_mode", stat.S_IFIFO | 0o600),
                                    (8, "st_mode", stat.S_IFCHR | 0o600),
                                    (8, "st_mode", stat.S_IFREG | 0o662)):
            with self.subTest(inode=inode, field=field, value=value):
                original = getattr(self.metadata[inode], field)
                setattr(self.metadata[inode], field, value)
                self.assertEqual(audit.read_extra_key_file(HOME + "/.ssh/authorized_keys2", UID, False, 128),
                                 ("unavailable", []))
                self.assertFalse(self.reads)
                setattr(self.metadata[inode], field, original)
        for inode in (2, 4, 8):
            self.reads.clear()
            def changed_read(fd, count):
                self.metadata[inode].st_ctime_ns += 1
                return self.pread(fd, count)
            self.read.side_effect = changed_read
            self.assertEqual(audit.read_extra_key_file(HOME + "/.ssh/authorized_keys2", UID, False, 128),
                             ("unavailable", []))

    def test_system_directories_must_be_root_owned(self):
        self.metadata[7].st_uid = UID
        self.assertEqual(audit.read_extra_key_file("/etc/ssh/authorized_keys/alice", UID, True, 128),
                         ("unavailable", []))
        self.assertFalse(self.reads)

    def test_truncation_and_total_key_cap(self):
        self.set_data(8, KEY + b"\n#" + b"x" * audit.FILE_LIMIT)
        state, keys = audit.read_extra_key_file(HOME + "/.ssh/authorized_keys2", UID, False, 128)
        self.assertEqual((state, len(keys)), ("partial", 1))
        self.set_data(8, (KEY + b"\n") * 100)
        self.set_data(9, (KEY + b"\n") * 40)
        result = audit.read_extra_keys([".ssh/authorized_keys2", "/etc/ssh/authorized_keys/%u",
                                        ".ssh/team-123"], HOME, UID, USER)
        self.assertEqual([(file["state"], len(file["keys"])) for file in result["files"]],
                         [("ok", 100), ("partial", 28)])
        self.assertTrue(result["skipped"])


class ReportLimit(unittest.TestCase):
    def test_extras_trim_options_then_skip_without_displacing_base_keys(self):
        row = b",".join([b"no-agent-forwarding"] * audit.OPTION_LIMIT) + b" " + KEY
        keys = audit.parse_keys(b"\n".join([row] * audit.KEY_LIMIT))[1]
        extra = dict(files=[dict(path="~/.ssh/extra", state="ok", keys=keys)], skipped=False)
        small = dict(keys_state="ok", keys=[])
        result = json.loads(audit.encode_report(dict(small, extra_keys=extra)))
        self.assertEqual(len(result["extra_keys"]["files"][0]["keys"]), audit.KEY_LIMIT)
        self.assertFalse(result["extra_keys"]["skipped"])
        self.assertTrue(any(key["options"] is None for key in result["extra_keys"]["files"][0]["keys"]))
        large = dict(keys_state="ok", keys=keys[:70])
        baseline = json.loads(audit.encode_report(deepcopy(large)))
        encoded = audit.encode_report(dict(deepcopy(large), extra_keys=extra))
        self.assertLessEqual(len(encoded) + 1, audit.OUTPUT_LIMIT)
        decoded = json.loads(encoded)
        self.assertEqual(decoded.pop("extra_keys"), dict(files=[], skipped=True))
        self.assertEqual(decoded, baseline)

    def test_empty_skip_marker_even_at_the_base_limit(self):
        row = b",".join([b"no-agent-forwarding"] * audit.OPTION_LIMIT) + b" " + KEY
        report = dict(keys_state="ok", keys=audit.parse_keys(row)[1])
        limit = len(audit.encode_report(report)) + 1
        with patch.object(audit, "OUTPUT_LIMIT", limit):
            encoded = audit.encode_report(dict(deepcopy(report), extra_keys=dict(files=[], skipped=True)))
        self.assertLessEqual(len(encoded) + 1, limit)
        decoded = json.loads(encoded)
        self.assertEqual(decoded["keys_state"], "ok")
        self.assertEqual(decoded["extra_keys"], dict(files=[], skipped=True))
        self.assertEqual(decoded["keys"], [dict(report["keys"][0], options=None)])

    def test_exact_skip_marker_budget_preserves_standard_options(self):
        row = b",".join([b"no-agent-forwarding"] * audit.OPTION_LIMIT) + b" " + KEY
        keys = [audit.parse_key(row, number) for number in [*range(1, 46), *range(100, 133)]]
        base = dict(keys=keys, keys_state="ok")
        self.assertEqual(len(audit.encode_report(base)), 65494)
        report = dict(base, extra_keys=dict(files=[], skipped=True))
        encoded = audit.encode_report(deepcopy(report))
        self.assertEqual(len(encoded) + 1, audit.OUTPUT_LIMIT)
        self.assertEqual(json.loads(encoded), report)

    def test_skipped_file_list_uses_exact_budget_when_skipped_is_known(self):
        report = dict(keys_state="ok", keys=[], extra_keys=dict(
            files=[dict(path="~/.ssh/extra", state="missing", keys=[])], skipped=True))
        limit = len(json.dumps(report, separators=(",", ":"), ensure_ascii=True)) + 1
        with patch.object(audit, "OUTPUT_LIMIT", limit):
            self.assertEqual(json.loads(audit.encode_report(report)), report)


if __name__ == "__main__":
    unittest.main()
