"""Synthetic local account evidence. Never consult real account databases."""
from contextlib import contextmanager, ExitStack
from copy import deepcopy
import importlib.util
from io import StringIO
import json
from pathlib import Path
import stat
from types import SimpleNamespace
import unittest
from unittest.mock import patch, call


SPEC = importlib.util.spec_from_file_location(
    "sshkey_audit", Path(__file__).resolve().parents[1] / "src-tauri/src/audit.py"
)
audit = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(audit)


def passwd_row(name, uid, gid, home="/home/test", shell="/bin/sh"):
    return f"{name}:private-hash:{uid}:{gid}:private-gecos:{home}:{shell}\n".encode("ascii")


def group_row(name, gid, members=""):
    return f"{name}:private-group-password:{gid}:{members}\n".encode("ascii")


def user(name, uid, gid, primary_group=None, groups=None, home="/home/test", shell="/bin/sh"):
    return dict(name=name, uid=uid, gid=gid, primary_group=primary_group, groups=groups or [],
                home=home, shell=shell)


class AccountParsing(unittest.TestCase):
    def collect(self, passwd, group):
        with patch.object(audit, "read_trusted_file", side_effect=[passwd, group]) as read, \
                patch.object(audit.pwd, "getpwall", side_effect=AssertionError), \
                patch.object(audit.grp, "getgrall", side_effect=AssertionError), \
                patch.object(audit, "run_command", side_effect=AssertionError):
            report = audit.collect_accounts()
        expected = [call("/etc/passwd", audit.FILE_LIMIT, allow_truncated=True)]
        if passwd[0] in ("read", "partial"):
            expected.append(call("/etc/group", audit.FILE_LIMIT, allow_truncated=True))
        self.assertEqual(read.call_args_list, expected)
        self.assertNotIn("private-", json.dumps(report))
        return report

    def test_exact_local_records_duplicate_uids_and_group_membership(self):
        passwd = (passwd_row("alice", 1001, 100, "/home/a+li.ce@host-1", "/bin/bash") +
                  passwd_row("root", 0, 0, "/", "/bin/sh") +
                  passwd_row("rootAlias", 0, 0, "/root", "/sbin/nologin") +
                  passwd_row("service$", 4294967294, 4294967294, "/srv/service", "/bin/false"))
        group = (group_row("zeta", 10, "alice,alice,nss-only") + group_row("root", 0, "root,rootAlias") +
                 group_row("staff", 100, "alice,root") + group_row("alpha", 20, "alice,rootAlias") +
                 group_row("service", 4294967294))
        report = self.collect(("read", passwd), ("read", group))
        self.assertEqual(report, dict(status="read", groups_status="read", users=[
            user("root", 0, 0, "root", ["staff"], "/"),
            user("rootAlias", 0, 0, "root", ["alpha"], "/root", "/sbin/nologin"),
            user("alice", 1001, 100, "staff", ["alpha", "zeta"], "/home/a+li.ce@host-1", "/bin/bash"),
            user("service$", 4294967294, 4294967294, "service", [], "/srv/service", "/bin/false"),
        ]))

    def test_malformed_and_compat_rows_duplicate_names_and_missing_paths(self):
        valid = passwd_row("alice", "00000", 1)
        bad = [passwd_row("alice", 2, 1), passwd_row("-compat", 2, 1), passwd_row("+compat", 2, 1),
               passwd_row("bad name", 2, 1), passwd_row("negative", -1, 1),
               passwd_row("uid", 4294967295, 1), passwd_row("gid", 2, 4294967295),
               passwd_row("huge", "9" * 5000, 1), passwd_row("plus", "+1", 1),
               b"nonascii\xff:x:2:1::/:/bin/sh\n", b"extra:x:2:1::/:/bin/sh:unexpected\n",
               b"bad\0:x:2:1::/:/bin/sh\n", b"long:" + b"x" * audit.LINE_LIMIT + b":2:1::/:/bin/sh\n"]
        passwd = valid + b"# ignored\n\n" + b"".join(bad) + passwd_row("noPaths", 10, 1, "", "rel")
        group = group_row("main", 1) + group_row("-compat", 3, "alice") + group_row("+compat", 4, "alice")
        report = self.collect(("read", passwd), ("read", group))
        self.assertEqual(report, dict(status="partial", groups_status="partial", users=[
            user("alice", 0, 1, "main"), user("noPaths", 10, 1, "main", home=None, shell=None),
        ]))
        for path in (b"", b"relative", b"/path//x", b"/path/./x", b"/path/../x", b"/.", b"/..",
                     b"/space x", b"/path\xff", b"/path\\x", b"/" + b"a" * 256, b"/a$", b"/a\r"):
            status, users = audit.parse_accounts(b"test:x:1:1::" + path + b":" + path + b"\n", "read")
            self.assertEqual((status, users[0]["home"], users[0]["shell"]), ("partial", None, None))
        for path in (b"/", b"/a_1+.@-", b"/a/", b"/" + b"a" * 255):
            self.assertEqual(audit.account_path(path), path.decode("ascii"))

    def test_partial_group_data_does_not_invent_primary_or_supplementary_membership(self):
        passwd = passwd_row("alice", 100, 1) + passwd_row("bob", 200, 99)
        group = (group_row("primary", 1, "alice") + group_row("alias", 1, "alice,bob") +
                 group_row("primary", 5, "bob") + group_row("extra", 2, "alice,,bad name,bob") +
                 b"invalid:x:bad:bob\n" + group_row("fragment", 3, "alice"))
        report = self.collect(("read", passwd), ("partial", group.rstrip(b"\n")))
        self.assertEqual(report, dict(status="read", groups_status="partial", users=[
            user("alice", 100, 1, "primary", ["extra"]),
            user("bob", 200, 99, None, ["alias", "extra"]),
        ]))
        missing_primary = self.collect(("read", passwd), ("read", group_row("primary", 1)))
        self.assertEqual(missing_primary["groups_status"], "partial")
        self.assertIsNone(missing_primary["users"][1]["primary_group"])

    def test_split_group_records_merge_all_fragments(self):
        passwd = (passwd_row("alice", 100, 1) + passwd_row("bob", 200, 1) +
                  passwd_row("carol", 300, 2))
        groups = (group_row("primary", 1) + group_row("split", 2) +
                  group_row("split", 2, "alice,alice") + group_row("other", 3, "bob") +
                  group_row("split", 2, "bob,alice,carol") + group_row("other", 3, "alice,bob"))
        report = self.collect(("read", passwd), ("read", groups))
        self.assertEqual(report, dict(status="read", groups_status="read", users=[
            user("alice", 100, 1, "primary", ["other", "split"]),
            user("bob", 200, 1, "primary", ["other", "split"]),
            user("carol", 300, 2, "split", []),
        ]))
        # A conflicting identity cannot replace or block a valid continuation.
        conflict = (group_row("primary", 1) + group_row("split", 2, "alice") +
                    group_row("split", 3, "carol") + group_row("alias", 2, "bob") +
                    group_row("split", 2, "bob"))
        report = self.collect(("read", passwd), ("read", conflict))
        self.assertEqual(report, dict(status="read", groups_status="partial", users=[
            user("alice", 100, 1, "primary", ["split"]),
            user("bob", 200, 1, "primary", ["alias", "split"]),
            user("carol", 300, 2, "split", []),
        ]))

    def test_user_group_and_byte_truncation_limits(self):
        passwd = b"".join(passwd_row(f"u{i}", i + 1, 1) for i in range(128))
        group = group_row("primary", 1) + b"".join(
            group_row(f"g{i:02}", i + 10, "u0") for i in reversed(range(32)))
        report = self.collect(("read", passwd), ("read", group))
        self.assertEqual((report["status"], report["groups_status"]), ("read", "read"))
        self.assertEqual(len(report["users"]), 128)
        groups = [f"g{i:02}" for i in range(32)]
        self.assertEqual(report["users"][0]["groups"], groups)
        report = self.collect(("read", passwd + passwd_row("lateRoot", 0, 1) + passwd_row("root2", 0, 1)),
                              ("read", group + group_row("z-extra", 99, "u0")))
        self.assertEqual((report["status"], report["groups_status"]), ("partial", "partial"))
        self.assertEqual(len(report["users"]), 128)
        self.assertEqual([u["name"] for u in report["users"][:2]], ["lateRoot", "root2"])
        self.assertEqual(report["users"][2]["groups"], groups)
        report = self.collect(("partial", passwd_row("known", 1, 1) + passwd_row("fragment", 0, 1).rstrip(b"\n")),
                              ("read", group_row("primary", 1)))
        self.assertEqual(report, dict(status="partial", groups_status="read",
                                      users=[user("known", 1, 1, "primary")]))
        self.assertEqual(audit.parse_accounts(b"", "read"), ("partial", []))

    def test_unavailable_sources(self):
        for reason in ("unsafe", "unreadable", "too_large"):
            report = self.collect((reason, b""), ("read", group_row("group", 1)))
            self.assertEqual(report, dict(status="unavailable", groups_status="unavailable", users=[]))
            report = self.collect(("read", passwd_row("alice", 1, 1)), (reason, b""))
            self.assertEqual(report, dict(status="read", groups_status="unavailable", users=[user("alice", 1, 1)]))


class TrustedReads(unittest.TestCase):
    def setUp(self):
        self.payload = passwd_row("alice", 1, 1)
        self.names = {(None, "/"): 10, (10, "etc"): 11, (11, "passwd"): 12, (11, "group"): 13}
        self.metadata = {i: SimpleNamespace(st_dev=1, st_ino=i, st_mode=stat.S_IFDIR | 0o755,
                                           st_uid=0, st_nlink=2, st_size=4096, st_mtime_ns=1, st_ctime_ns=1)
                         for i in (10, 11, 12, 13)}
        for i in (12, 13):
            self.metadata[i].st_mode = stat.S_IFREG | 0o644
            self.metadata[i].st_nlink = 1
            self.metadata[i].st_size = len(self.payload)
        self.opened = []
        self.stat_calls = []
        self.read_calls = []
        self.position = 0
        stack = ExitStack()
        self.addCleanup(stack.close)
        self.mock_stat = stack.enter_context(patch.object(audit.os, "stat", side_effect=self.stat))
        self.mock_fstat = stack.enter_context(patch.object(audit.os, "fstat", side_effect=self.fstat))
        self.mock_read = stack.enter_context(patch.object(audit.os, "read", side_effect=self.read))
        stack.enter_context(patch.object(audit.os, "O_PATH", 0x200000, create=True))
        stack.enter_context(patch.object(audit, "descriptor", side_effect=self.descriptor))

    def stat(self, name, *, dir_fd=None, follow_symlinks=True):
        self.assertFalse(follow_symlinks)
        self.stat_calls.append((dir_fd, name))
        return self.metadata[self.names[dir_fd, name]]

    def fstat(self, fd):
        return self.metadata[fd - 100 if fd > 100 else fd]

    @contextmanager
    def descriptor(self, name, flags, parent=None):
        self.opened.append((parent, name))
        if name.startswith("/proc/self/fd/"):
            self.assertEqual(flags, audit.os.O_RDONLY | audit.os.O_NONBLOCK)
            yield int(name.split("/")[-1]) + 100
        else:
            self.assertTrue(flags & audit.os.O_PATH)
            self.assertTrue(flags & audit.os.O_NOFOLLOW)
            yield self.names[parent, name]

    def read(self, fd, count):
        self.assertIn(fd, (112, 113))
        self.assertLessEqual(count, 65537)
        self.read_calls.append(count)
        data = self.payload[self.position:self.position + count]
        self.position += len(data)
        return data

    def test_only_checked_regular_inode_and_parent_paths(self):
        for name, fd in (("passwd", 12), ("group", 13)):
            self.position = 0
            self.opened.clear()
            self.stat_calls.clear()
            self.assertEqual(audit.read_trusted_file("/etc/" + name, 65536, True), ("read", self.payload))
            path = [(None, "/"), (10, "etc"), (11, name)]
            self.assertEqual(self.opened, path + [(None, f"/proc/self/fd/{fd}")])
            self.assertEqual(self.stat_calls, path + list(reversed(path)))

    def test_reject_unsafe_paths_before_reading(self):
        checks = [(10, "st_uid", 123), (11, "st_mode", stat.S_IFDIR | 0o775),
                  (11, "st_mode", stat.S_IFLNK | 0o777), (12, "st_uid", 123),
                  (12, "st_nlink", 2), (12, "st_mode", stat.S_IFREG | 0o646),
                  (12, "st_mode", stat.S_IFIFO | 0o600), (12, "st_mode", stat.S_IFCHR | 0o600),
                  (12, "st_mode", stat.S_IFLNK | 0o777)]
        for inode, field, value in checks:
            with self.subTest(inode=inode, field=field, value=value):
                original = getattr(self.metadata[inode], field)
                setattr(self.metadata[inode], field, value)
                self.assertEqual(audit.read_trusted_file("/etc/passwd", 65536, True), ("unsafe", b""))
                self.assertFalse(self.read_calls)
                self.assertNotIn((None, "/proc/self/fd/12"), self.opened)
                setattr(self.metadata[inode], field, original)

    def test_replaced_paths_and_incomplete_reads_are_discarded(self):
        for target in (10, 11, 12):
            self.position = 0
            original = self.metadata[target]
            def changed_read(fd, count):
                if not self.position:
                    self.metadata[target] = SimpleNamespace(**{**vars(original), "st_ctime_ns": 2})
                return self.read(fd, count)
            self.mock_read.side_effect = changed_read
            self.assertEqual(audit.read_trusted_file("/etc/passwd", 65536, True), ("unsafe", b""))
            self.metadata[target] = original
        self.position = 0
        self.mock_read.side_effect = self.read
        self.metadata[12].st_size += 1
        self.assertEqual(audit.read_trusted_file("/etc/passwd", 65536, True), ("unsafe", b""))
        self.mock_stat.side_effect = PermissionError
        self.assertEqual(audit.read_trusted_file("/etc/passwd", 65536, True), ("unreadable", b""))

    def test_limit_is_bounded_even_for_large_files(self):
        self.payload += b"x" * (audit.FILE_LIMIT * 2)
        self.metadata[12].st_size = len(self.payload)
        self.assertEqual(audit.read_trusted_file("/etc/passwd", audit.FILE_LIMIT, True),
                         ("partial", self.payload[:audit.FILE_LIMIT]))
        self.assertEqual(sum(self.read_calls), audit.FILE_LIMIT + 1)
        self.assertEqual(self.position, audit.FILE_LIMIT + 1)


class ReportContract(unittest.TestCase):
    def test_exact_optional_flags(self):
        valid = ([], ["--root-policy"], ["--sudo-policy"], ["--root-policy", "--sudo-policy"])
        for args in valid:
            kwargs = dict(check_root="--root-policy" in args, check_accounts=True)
            if "--sudo-policy" in args:
                kwargs["check_sudo"] = True
            with patch.object(audit.sys, "argv", ["audit"] + args + ["--accounts"]), \
                    patch.object(audit, "collect", return_value={}) as collect, \
                    patch("sys.stdout", new_callable=StringIO):
                audit.main()
                collect.assert_called_once_with(**kwargs)
        for args in (["--accounts", "--root-policy"], ["--accounts", "--accounts"],
                     ["--sudo-policy", "--root-policy", "--accounts"], ["--accounts", "extra"]):
            with patch.object(audit.sys, "argv", ["audit"] + args), \
                    patch.object(audit, "collect", return_value={}) as collect, \
                    patch("sys.stdout", new_callable=StringIO):
                audit.main()
                collect.assert_called_once_with(check_root=False)

    def test_real_collect_entry_point_keeps_lookup_and_command_count_unchanged(self):
        account = SimpleNamespace(pw_name="alice", pw_gid=123, pw_dir="/home/alice")
        with patch.object(audit.os, "getuid", return_value=123), \
                patch.object(audit.os, "geteuid", return_value=123), \
                patch.object(audit.os, "getgid", return_value=123), \
                patch.object(audit.os, "getegid", return_value=123), \
                patch.object(audit.os, "getgroups", return_value=[]), \
                patch.object(audit.grp, "getgrgid", return_value=SimpleNamespace(gr_name="group")) as group, \
                patch.object(audit.pwd, "getpwuid", return_value=account) as lookup, \
                patch.dict(audit.os.environ, dict(USER="alice", LOGNAME="alice", HOME="/home/alice")), \
                patch.object(audit, "read_keys", side_effect=lambda home, uid, report: report.update(keys=[])), \
                patch.object(audit, "collect_sessions", return_value=([], "read")), \
                patch.object(audit, "run_command", return_value=None) as command, \
                patch.object(audit, "collect_policy", return_value=(None, None)), \
                patch.object(audit, "read_trusted_file", side_effect=[
                    ("read", passwd_row("root", 0, 0)), ("read", group_row("root", 0))]) as read:
            base = audit.collect()
            self.assertNotIn("accounts", base)
            read.assert_not_called()
            requested = audit.collect(check_accounts=True)
            self.assertEqual(requested, dict(base, accounts=dict(status="read", groups_status="read",
                                                                 users=[user("root", 0, 0, "root")])))
            self.assertEqual(lookup.call_count, 2)
            self.assertEqual(group.call_count, 2)
            self.assertEqual(command.call_count, 2)
            self.assertEqual(command.call_args_list[0], command.call_args_list[1])
            self.assertEqual(read.call_count, 2)

    def test_output_budget_prioritizes_core_and_extra_keys_then_uid_zero(self):
        key = dict(options=["no-agent-forwarding"] * 32, fingerprint="SHA256:" + "A" * 43,
                   line=1, algorithm="ssh-ed25519", restricted=True)
        base = dict(keys_state="ok", keys=[key], extra_keys=dict(files=[
            dict(path="~/.ssh/extra", state="ok", keys=[deepcopy(key)])], skipped=False))
        users = [user("alice", 1, 1, "group"), user("root", 0, 0, "root"), user("alias", 0, 0, "root")]
        accounts = dict(status="read", groups_status="read", users=users)
        report = dict(base, accounts=accounts)
        self.assertEqual(json.loads(audit.encode_report(deepcopy(report))), report)
        expected = dict(base, accounts=dict(accounts, status="partial", users=users[1:]))
        limit = len(json.dumps(expected, separators=(",", ":"), ensure_ascii=True)) + 1
        with patch.object(audit, "OUTPUT_LIMIT", limit):
            self.assertEqual(json.loads(audit.encode_report(deepcopy(report))), expected)
        marker = dict(accounts, status="partial", users=[])
        limit = len(json.dumps(dict(base, accounts=marker), separators=(",", ":"), ensure_ascii=True)) + 1
        with patch.object(audit, "OUTPUT_LIMIT", limit):
            self.assertEqual(json.loads(audit.encode_report(deepcopy(report))), dict(base, accounts=marker))
        # Even when accounting for the marker requires dropping optional key
        # option details, keep the keys and an explicit partial accounts shape.
        limit = len(audit.encode_report(deepcopy(base))) + 1
        with patch.object(audit, "OUTPUT_LIMIT", limit):
            encoded = audit.encode_report(deepcopy(report))
        observed = json.loads(encoded)
        self.assertLessEqual(len(encoded) + 1, limit)
        self.assertEqual(observed["keys"], base["keys"])
        self.assertEqual(observed["extra_keys"]["files"][0]["keys"], [dict(key, options=None)])
        self.assertEqual(observed["accounts"], accounts)

    def test_worst_case_report_and_unavailable_marker(self):
        row = dict(options=["no-agent-forwarding"] * 32, fingerprint="SHA256:" + "A" * 43,
                   line=1, algorithm="ssh-ed25519", restricted=True)
        base = dict(keys_state="ok", keys=[dict(row, line=i + 1) for i in range(128)])
        long_groups = [f"{i:02}" + "g" * 62 for i in range(32)]
        accounts = dict(status="read", groups_status="read", users=[
            user(f"u{i:03}" + "a" * 60, i, 1, "group", long_groups, "/" + "h" * 255, "/" + "s" * 255)
            for i in range(128)])
        encoded = audit.encode_report(dict(deepcopy(base), accounts=accounts))
        result = json.loads(encoded)
        self.assertLessEqual(len(encoded) + 1, audit.OUTPUT_LIMIT)
        self.assertEqual(result["accounts"]["status"], "partial")
        self.assertEqual([key["fingerprint"] for key in result["keys"]], [key["fingerprint"] for key in base["keys"]])
        unavailable = dict(status="unavailable", groups_status="unavailable", users=[])
        self.assertEqual(json.loads(audit.encode_report(dict(deepcopy(base), accounts=unavailable)))["accounts"], unavailable)


if __name__ == "__main__":
    unittest.main()
