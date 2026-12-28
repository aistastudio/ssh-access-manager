"""Synthetic descriptors and SSH context for receipt marker reads."""
from contextlib import ExitStack, redirect_stdout
from copy import copy
import errno
import hashlib
import importlib.util
import io
import json
from pathlib import Path
import stat
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch


SPEC = importlib.util.spec_from_file_location(
    "receipt_marker", Path(__file__).resolve().parents[1] / "src-tauri/src/receipt_marker.py"
)
probe = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(probe)

UID, GID = 123, 456
ACCOUNT = "alice"
HOME = "/home/alice"
NONCE = "f84a2fd5be8140e1aa7cf38f5b5e689d"
OPERATION = hashlib.sha256(b"synthetic plan id").hexdigest()
MARKER = dict(
    version=1, operation=OPERATION, plan_digest="a" * 64, account=ACCOUNT,
    host="server.test", port=22, host_fingerprint="SHA256:" + "A" * 43,
    started_at_ms=100, updated_at_ms=200, phase="committed",
)


def request(**changes):
    fields = dict(nonce=NONCE, account=ACCOUNT, operation=OPERATION)
    fields.update(changes)
    return json.dumps(fields).encode()


class MarkerProbe(unittest.TestCase):
    def setUp(self):
        self.payload = json.dumps(MARKER).encode()
        parts = ("/", "var", "lib", "ssh-access", "operations", str(UID), OPERATION + ".json")
        self.names = dict(zip(zip((None, *range(10, 16)), parts), range(10, 17)))
        self.leaf = (15, parts[-1])
        self.stats = {
            inode: SimpleNamespace(
                st_dev=1, st_ino=inode, st_uid=0, st_gid=0,
                st_mode=stat.S_IFDIR | 0o755 if inode < 16 else stat.S_IFREG | 0o644,
                st_nlink=2 if inode < 16 else 1, st_size=4096 if inode < 16 else len(self.payload),
                st_mtime_ns=1, st_ctime_ns=1,
            )
            for inode in self.names.values()
        }
        self.opens, self.reads, self.closed = [], [], []
        self.account = SimpleNamespace(pw_name=ACCOUNT, pw_dir=HOME)
        self.environment = dict(
            SSH_CONNECTION="192.0.2.1 23456 192.0.2.2 22", HOME=HOME, USER=ACCOUNT, LOGNAME=ACCOUNT,
        )
        stack = ExitStack()
        self.addCleanup(stack.close)
        stack.enter_context(patch.object(probe.os, "O_PATH", 0x200000, create=True))
        for name, effect in (("open", self.path_open), ("close", self.closed.append),
                             ("fstat", self.fd_stat), ("stat", self.path_stat)):
            stack.enter_context(patch.object(probe.os, name, side_effect=effect))
        stack.enter_context(patch.object(probe, "open", self.stream, create=True))
        stack.enter_context(patch.object(probe.os, "environ", self.environment))
        for name, value in (("getuid", UID), ("geteuid", UID), ("getgid", GID), ("getegid", GID)):
            stack.enter_context(patch.object(probe.os, name, return_value=value))
        stack.enter_context(patch.object(probe.pwd, "getpwuid", side_effect=self.get_account))

    def get_account(self, uid):
        self.assertEqual(uid, UID)
        return self.account

    def inode(self, name, dir_fd):
        try:
            return self.names[dir_fd, name]
        except KeyError:
            raise FileNotFoundError(errno.ENOENT, "synthetic path") from None

    def path_open(self, name, flags, *, dir_fd=None):
        self.opens.append((dir_fd, name))
        if name == "/proc/self/fd/16":
            self.assertIsNone(dir_fd)
            self.assertEqual(flags, probe.os.O_RDONLY | probe.os.O_NONBLOCK)
            return 17
        inode = self.inode(name, dir_fd)
        expected = probe.os.O_PATH | probe.os.O_NOFOLLOW
        if inode != 16:
            expected |= probe.os.O_DIRECTORY
        self.assertEqual(flags, expected)
        return inode

    def fd_stat(self, fd):
        return copy(self.stats[16 if fd == 17 else fd])

    def path_stat(self, name, *, dir_fd=None, follow_symlinks=True):
        self.assertFalse(follow_symlinks)
        return self.fd_stat(self.inode(name, dir_fd))

    def stream(self, path, mode, *, opener):
        self.assertEqual(mode, "rb")
        fd = opener(path, probe.os.O_RDONLY)

        class Stream(io.BytesIO):
            def fileno(self):
                return fd

            def read(inner, size=-1):
                self.reads.append(size)
                return super().read(size)

        return Stream(self.payload)

    def set_payload(self, data):
        self.payload = data
        self.stats[16].st_size = len(data)

    def run_probe(self, raw=None):
        return probe.run(request() if raw is None else raw, NONCE)

    def assert_status(self, status, marker=None, raw=None):
        raw = request() if raw is None else raw
        self.assertEqual(self.run_probe(raw), dict(
            kind="marker/v1", request_hash=hashlib.sha256(raw).hexdigest(),
            account=ACCOUNT, status=status, marker=marker,
        ))

    def test_reads_fixed_location_and_returns_only_bound_marker(self):
        raw = b"  " + request() + b"\n"
        self.assert_status("present", MARKER, raw)
        self.assertEqual(self.opens, [*self.names, (None, "/proc/self/fd/16")])
        self.assertEqual(self.reads, [probe.FILE_LIMIT + 1])
        self.assertEqual(self.closed, list(range(16, 9, -1)))

    def test_passes_schema_valid_mismatches_to_the_client(self):
        stored = dict(MARKER, operation="b" * 64, plan_digest="c" * 64, account="other$",
                      host="2001:0DB8::7", port=2222, started_at_ms=400, updated_at_ms=300)
        for phase in ("pending", "committed", "rolled_back", "conflict"):
            stored["phase"] = phase
            with self.subTest(phase=phase):
                self.set_payload(json.dumps(stored).encode())
                self.assert_status("present", stored)

    def test_missing_requires_safe_provisioned_path_and_absent_leaf(self):
        del self.names[self.leaf]
        self.assert_status("missing")
        with patch.object(self.stats[15], "st_mode", stat.S_IFDIR | 0o775):
            self.assert_status("unavailable")
        del self.names[14, str(UID)]
        self.assert_status("unavailable")
        self.assertEqual(self.reads, [])

    def test_safety_checks_precede_opening_any_file_for_read(self):
        for inode, field, value in (
            (10, "st_uid", UID), (11, "st_mode", stat.S_IFDIR | 0o777),
            (12, "st_mode", stat.S_IFLNK | 0o777), (13, "st_nlink", 0),
            (14, "st_mode", stat.S_IFDIR | 0o772), (15, "st_uid", UID),
            (16, "st_uid", UID), (16, "st_mode", stat.S_IFLNK | 0o777),
            (16, "st_mode", stat.S_IFREG | 0o664), (16, "st_mode", stat.S_IFIFO | 0o644),
            (16, "st_mode", stat.S_IFCHR | 0o644), (16, "st_nlink", 2),
            (16, "st_size", probe.FILE_LIMIT + 1), (16, "st_size", 0),
        ):
            with self.subTest(inode=inode, field=field, value=value), patch.object(self.stats[inode], field, value):
                self.assert_status("unavailable")
        self.assertNotIn((None, "/proc/self/fd/16"), self.opens)
        self.assertEqual(self.reads, [])

    def test_permission_failure_is_unavailable_without_reflecting_path(self):
        def no_access(name, flags, *, dir_fd=None):
            if (dir_fd, name) == self.leaf:
                raise PermissionError(errno.EACCES, "private path")
            return self.path_open(name, flags, dir_fd=dir_fd)

        with patch.object(probe.os, "open", side_effect=no_access):
            self.assert_status("unavailable")
        self.assertEqual(self.reads, [])

    def test_failure_to_reopen_the_pinned_inode_is_unavailable(self):
        def no_proc(name, flags, *, dir_fd=None):
            if name == "/proc/self/fd/16":
                raise FileNotFoundError(errno.ENOENT, "proc unavailable")
            return self.path_open(name, flags, dir_fd=dir_fd)

        with patch.object(probe.os, "open", side_effect=no_proc):
            self.assert_status("unavailable")
        self.assertEqual(self.reads, [])

    def test_rejects_descriptor_mismatch_before_reading(self):
        def different_inode(fd):
            entry = self.fd_stat(fd)
            if fd == 17:
                entry.st_ino = 888
            return entry

        with patch.object(probe.os, "fstat", side_effect=different_inode):
            self.assert_status("unavailable")
        self.assertEqual(self.reads, [])

    def test_rechecks_all_ancestors_and_the_leaf_after_read(self):
        for inode in self.stats:
            def changed(name, *, dir_fd, follow_symlinks):
                entry = self.path_stat(name, dir_fd=dir_fd, follow_symlinks=follow_symlinks)
                if entry.st_ino == inode:
                    entry.st_ctime_ns += 1
                return entry

            with self.subTest(inode=inode), patch.object(probe.os, "stat", side_effect=changed):
                self.assert_status("unavailable")

    def test_rejects_disappearing_and_appearing_leaf(self):
        def disappeared(name, *, dir_fd, follow_symlinks):
            if (dir_fd, name) == self.leaf:
                raise FileNotFoundError(errno.ENOENT, "leaf removed")
            return self.path_stat(name, dir_fd=dir_fd, follow_symlinks=follow_symlinks)

        with patch.object(probe.os, "stat", side_effect=disappeared):
            self.assert_status("unavailable")
        del self.names[self.leaf]

        def appeared(name, *, dir_fd, follow_symlinks):
            self.names[self.leaf] = 16
            return self.path_stat(name, dir_fd=dir_fd, follow_symlinks=follow_symlinks)

        with patch.object(probe.os, "stat", side_effect=appeared):
            self.assert_status("unavailable")

    def test_bounded_reads_reject_growth_and_truncation(self):
        for payload in (self.payload[:-1], self.payload + b" ", self.payload + b" " * probe.FILE_LIMIT):
            with self.subTest(size=len(payload)), patch.object(self, "payload", payload):
                self.assert_status("unavailable")
        self.assertEqual(self.reads, [probe.FILE_LIMIT + 1] * 3)

    def test_malformed_markers_are_unavailable(self):
        def encode(**changes):
            return json.dumps(dict(MARKER, **changes)).encode()

        for raw in (
            b"null", b"[]", b"\xff", json.dumps(MARKER).encode("utf-16"),
            self.payload[:-1] + b',"phase":"committed"}',
            encode(version=True), encode(version=1.0), encode(version=2), encode(secret="hidden"),
            encode(operation="../" + OPERATION), encode(plan_digest="A" * 64),
            encode(account="alice\nsecret"), encode(host="test server"), encode(host="fe80::1%scope"),
            encode(host_fingerprint="SHA256:" + "A" * 42 + "B"),
            encode(port=True), encode(port=0), encode(port=65536),
            encode(started_at_ms=0.0), encode(updated_at_ms=-1), encode(updated_at_ms=2**64),
            encode(updated_at_ms=float("inf")), encode(phase=["pending"]), encode(phase="unknown"),
            json.dumps({key: value for key, value in MARKER.items() if key != "phase"}).encode(),
        ):
            with self.subTest(raw=raw):
                self.set_payload(raw)
                self.assert_status("unavailable")

    def test_invalid_requests_and_unbound_sessions_never_open_paths(self):
        for raw in (
            b" " * (probe.REQUEST_LIMIT + 1), b"\xff", b"null", b"[]", b"{}",
            request()[:-1] + b',"operation":"' + OPERATION.encode() + b'"}',
            request().decode().encode("utf-16"), request(operation=OPERATION.upper()),
            request(operation="../../path"), request(operation=42), request(nonce="0" * 32),
            request(account="other"), request(account=True), request(path="/tmp"),
        ):
            with self.subTest(raw=raw[:64]), self.assertRaises(ValueError):
                self.run_probe(raw)
        for name, value in (
            ("USER", "other"), ("LOGNAME", "other"), ("HOME", "/home/other"),
            ("SSH_CONNECTION", ""), ("SSH_CONNECTION", "0.0.0.0 1 198.51.100.1 22"),
            ("SSH_CONNECTION", "fe80::1%scope 1 2001:db8::1 22"),
            ("SSH_CONNECTION", "2001:db8::2 1 2001:db8::1 65536"),
        ):
            with self.subTest(name=name, value=value), patch.dict(self.environment, {name: value}):
                with self.assertRaises(ValueError):
                    self.run_probe()
        for name in ("geteuid", "getegid"):
            with patch.object(probe.os, name, return_value=0), self.assertRaises(ValueError):
                self.run_probe()
        self.assertEqual(self.opens, [])

    def test_main_flushes_readiness_then_reads_bounded_input(self):
        raw = b" " + request() + b"\n"
        stdout = io.StringIO()
        stdout.flush = Mock()

        def read(size):
            stdout.flush.assert_called_once_with()
            self.assertEqual(stdout.getvalue(), f"READY {NONCE}\n")
            self.assertEqual(size, probe.REQUEST_LIMIT + 1)
            return raw

        stdin = SimpleNamespace(buffer=SimpleNamespace(read=read))
        with patch.object(probe.sys, "argv", ["-c", NONCE]), \
                patch.object(probe.sys, "stdin", stdin), redirect_stdout(stdout):
            probe.main()
        ready, response = stdout.getvalue().splitlines()
        self.assertEqual(ready, f"READY {NONCE}")
        self.assertEqual(json.loads(response), self.run_probe(raw))

    def test_main_redacts_errors_and_rejects_invalid_nonce_before_reading(self):
        stdout = io.StringIO()
        for argv in (["-c"], ["-c", NONCE + "\n"], ["-c", NONCE.upper()], ["-c", NONCE, "extra"]):
            read = Mock()
            stdin = SimpleNamespace(buffer=SimpleNamespace(read=read))
            with patch.object(probe.sys, "argv", argv), \
                    patch.object(probe.sys, "stdin", stdin), redirect_stdout(stdout):
                probe.main()
            read.assert_not_called()
        self.assertEqual(stdout.getvalue(), "")
        stdin = SimpleNamespace(buffer=io.BytesIO(request(account="private value")))
        with patch.object(probe.sys, "argv", ["-c", NONCE]), \
                patch.object(probe.sys, "stdin", stdin), redirect_stdout(stdout):
            probe.main()
        self.assertEqual(stdout.getvalue(), f"READY {NONCE}\n" + '{"error":"failed"}\n')
        self.assertEqual(self.opens, [])


if __name__ == "__main__":
    unittest.main()
