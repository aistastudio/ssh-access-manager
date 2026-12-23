"""Synthetic main sshd_config evidence, without real host filesystem access."""
from contextlib import contextmanager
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


class StaticParsing(unittest.TestCase):
    def test_explicit_values_aliases_and_match_boundary(self):
        data = (b"# PasswordAuthentication no\r\n\tPasswordAuthentication = yes\t# comment\r\n"
                b"CHALLENGERESPONSEAUTHENTICATION\tno\nPubkeyAuthentication=yes\n"
                b"PermitRootLogin without-password\nInclude /secret/path\n"
                b"Match User private-user\nPasswordAuthentication no\nPermitRootLogin yes\n")
        evidence = audit.parse_policy_file(data)
        self.assertEqual(evidence, dict(status="read", include=True, match_block=True,
                                       password="yes", keyboard="no", pubkey="yes", root="prohibit-password"))
        self.assertNotIn("secret", json.dumps(evidence))
        self.assertNotIn("private-user", json.dumps(evidence))

    def test_ambiguity_and_absent_values(self):
        evidence = audit.parse_policy_file(
            b"PasswordAuthentication yes\nPasswordAuthentication yes\n"
            b"ChallengeResponseAuthentication no\nKbdInteractiveAuthentication yes\n"
            b"PubkeyAuthentication yes extra\nPermitRootLogin yes#ambiguous\nMatch=all\n"
            b"Include /secret/path\n")
        self.assertEqual(evidence, dict(status="read", include=True, match_block=True,
                                       password=None, keyboard=None, pubkey=None, root=None))
        for value in (b"yes", b"no", b"prohibit-password", b"forced-commands-only"):
            self.assertEqual(audit.parse_policy_file(b"PermitRootLogin " + value)["root"], value.decode())
        for data in (b"PasswordAuthentication yes\x00", b"\x0bMatch all\nPasswordAuthentication yes",
                     b'"Match" all\nPasswordAuthentication yes', b"Include \\\nPasswordAuthentication yes"):
            self.assertEqual(audit.parse_policy_file(data), dict(status="invalid"))
        self.assertEqual(audit.parse_policy_file(b"# comment\n"), dict(status="read", include=False,
                         match_block=False, password=None, keyboard=None, pubkey=None, root=None))


class SyntheticRead(unittest.TestCase):
    def setUp(self):
        self.payload = b"PasswordAuthentication no\n"
        self.names = {(None, "/"): 10, (10, "etc"): 11, (11, "ssh"): 12, (12, "sshd_config"): 13}
        self.metadata = {i: SimpleNamespace(st_dev=1, st_ino=i, st_mode=stat.S_IFDIR | 0o755,
                                           st_uid=0, st_nlink=2, st_size=4096, st_mtime_ns=1, st_ctime_ns=1)
                         for i in (10, 11, 12, 13)}
        self.metadata[13].st_mode = stat.S_IFREG | 0o644
        self.metadata[13].st_nlink = 1
        self.metadata[13].st_size = len(self.payload)
        self.opened = []
        self.read_calls = []
        self.stat_calls = []
        self.addCleanup(patch.stopall)
        self.mock_stat = patch.object(audit.os, "stat", side_effect=self.stat).start()
        self.mock_fstat = patch.object(audit.os, "fstat", side_effect=self.fstat).start()
        self.mock_read = patch.object(audit.os, "read", side_effect=self.read).start()
        patch.object(audit.os, "O_PATH", 0x200000, create=True).start()
        patch.object(audit, "descriptor", side_effect=self.descriptor).start()

    def stat(self, name, *, dir_fd=None, follow_symlinks=True):
        self.assertFalse(follow_symlinks)
        self.stat_calls.append((dir_fd, name))
        return self.metadata[self.names[dir_fd, name]]

    def fstat(self, fd):
        return self.metadata[13 if fd == 14 else fd]

    @contextmanager
    def descriptor(self, name, flags, parent=None):
        self.opened.append((parent, name))
        if name == "/proc/self/fd/13":
            self.assertFalse(flags & audit.os.O_PATH)
            yield 14
        else:
            self.assertTrue(flags & audit.os.O_PATH)
            self.assertTrue(flags & audit.os.O_NOFOLLOW)
            yield self.names[parent, name]

    def read(self, fd, count):
        self.assertEqual(fd, 14)
        self.assertLessEqual(count, 65537)
        self.read_calls.append(count)
        return self.payload if len(self.read_calls) == 1 else b""

    def test_only_checked_inode_read_and_complete_revalidation(self):
        self.assertEqual(audit.read_policy_file()["password"], "no")
        self.assertEqual(self.opened, list(self.names) + [(None, "/proc/self/fd/13")])
        self.assertEqual(self.stat_calls, list(self.names) + list(reversed(self.names)))
        self.assertEqual(len(self.read_calls), 2)

    def test_reject_unsafe_metadata_before_reading(self):
        checks = [(10, "st_uid", 123), (11, "st_mode", stat.S_IFDIR | 0o775),
                  (12, "st_mode", stat.S_IFLNK | 0o777), (13, "st_uid", 123),
                  (13, "st_nlink", 2), (13, "st_mode", stat.S_IFREG | 0o646),
                  (13, "st_mode", stat.S_IFIFO | 0o600), (13, "st_mode", stat.S_IFCHR | 0o600),
                  (13, "st_mode", stat.S_IFLNK | 0o777)]
        for inode, field, value in checks:
            with self.subTest(inode=inode, field=field, value=value):
                original = getattr(self.metadata[inode], field)
                setattr(self.metadata[inode], field, value)
                self.assertEqual(audit.read_policy_file(), dict(status="unsafe"))
                self.assertNotIn((None, "/proc/self/fd/13"), self.opened)
                self.assertFalse(self.read_calls)
                setattr(self.metadata[inode], field, original)

    def test_file_replaced_or_changed(self):
        for target in (10, 11, 12, 13):
            with self.subTest(target=target):
                original = self.metadata[target]
                self.read_calls.clear()
                def changed_read(fd, count):
                    if not self.read_calls:
                        self.metadata[target] = SimpleNamespace(**{**vars(original), "st_ctime_ns": 2})
                    return self.read(fd, count)
                self.mock_read.side_effect = changed_read
                self.assertEqual(audit.read_policy_file(), dict(status="unsafe"))
                self.metadata[target] = original

    def test_limits_and_incomplete_read(self):
        self.metadata[13].st_size = 65537
        self.assertEqual(audit.read_policy_file(), dict(status="too_large"))
        self.assertFalse(self.read_calls)
        self.metadata[13].st_size = len(self.payload) + 1
        self.assertEqual(audit.read_policy_file(), dict(status="unsafe"))
        self.payload = b"#" + b"x" * 65535
        self.metadata[13].st_size = len(self.payload)
        self.read_calls.clear()
        self.assertEqual(audit.read_policy_file()["status"], "read")
        self.assertEqual(self.read_calls, [65537, 1])

    def test_denial_or_missing(self):
        for error in (PermissionError, FileNotFoundError):
            self.mock_stat.side_effect = error
            self.assertEqual(audit.read_policy_file(), dict(status="unreadable"))
            self.assertFalse(self.read_calls)


if __name__ == "__main__":
    unittest.main()
