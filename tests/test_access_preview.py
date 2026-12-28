"""Synthetic Linux descriptors and SSH context for the read-only preview."""
import base64
from contextlib import ExitStack, redirect_stdout
from copy import deepcopy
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
    "access_preview", Path(__file__).resolve().parents[1] / "src-tauri/src/access_preview.py"
)
preview = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(preview)

UID, GID = 123, 456
USER, HOME = "alice", "/home/alice"
CONNECTION = "192.0.2.1 23456 192.0.2.2 22"
NONCE = "f84a2fd5be8140e1aa7cf38f5b5e689d"


def key(algorithm, *parts):
    blob = b"".join(len(part).to_bytes(4, "big") + part for part in (algorithm, *parts))
    return algorithm + b" " + base64.b64encode(blob)


LINE = key(b"ssh-ed25519", b"p" * 32)
OTHER = key(b"ssh-ed25519", b"q" * 32)


def request(line=LINE, account=USER, nonce=NONCE):
    return json.dumps(dict(line=line.decode("ascii"), account=account, nonce=nonce)).encode("ascii")


def fingerprint(line):
    blob = base64.b64decode(line.split()[1])
    encoded = base64.b64encode(hashlib.sha256(blob).digest()).decode("ascii").rstrip("=")
    return "SHA256:" + encoded


def receipt_request(candidate_fingerprint=fingerprint(LINE), account=USER, nonce=NONCE):
    return json.dumps(dict(candidate_fingerprint=candidate_fingerprint, account=account, nonce=nonce)).encode("ascii")


class Preview(unittest.TestCase):
    def setUp(self):
        self.payload = OTHER + b" comment"
        self.names = {(None, "/"): 10, (10, "home"): 11, (11, "alice"): 12,
                      (12, ".ssh"): 13, (13, "authorized_keys"): 14}
        self.stats = {
            i: SimpleNamespace(st_dev=1, st_ino=i, st_uid=0 if i < 12 else UID, st_gid=GID,
                               st_mode=stat.S_IFDIR | 0o700 if i < 14 else stat.S_IFREG | 0o640,
                               st_nlink=2 if i < 14 else 1, st_size=4096 if i < 14 else len(self.payload),
                               st_mtime_ns=1, st_ctime_ns=1)
            for i in range(10, 15)
        }
        self.attrs = {i: {} for i in self.stats}
        self.opens, self.reads, self.closed, self.attribute_reads = [], [], [], []
        self.account = SimpleNamespace(pw_name=USER, pw_uid=UID, pw_gid=GID, pw_dir=HOME, pw_shell="/bin/sh")
        self.groups = [GID, 99]
        self.environment = dict(SSH_CONNECTION=CONNECTION, HOME=HOME, USER=USER, LOGNAME=USER)
        stack = ExitStack()
        self.addCleanup(stack.close)
        for field, value in (("O_PATH", 0x200000), ("O_NOATIME", 0x40000)):
            stack.enter_context(patch.object(preview.os, field, value, create=True))
        for name, effect in (("stat", self.path_stat), ("fstat", self.fd_stat), ("open", self.path_open),
                             ("close", self.closed.append), ("listxattr", self.list_attributes),
                             ("getxattr", self.get_attribute)):
            stack.enter_context(patch.object(preview.os, name, side_effect=effect, create=True))
        stack.enter_context(patch.object(preview, "open", self.stream, create=True))
        stack.enter_context(patch.object(preview.os, "environ", self.environment))
        for name, value in (("getuid", UID), ("geteuid", UID), ("getgid", GID), ("getegid", GID),
                            ("getgroups", self.groups)):
            stack.enter_context(patch.object(preview.os, name, return_value=value))
        stack.enter_context(patch.object(preview.pwd, "getpwuid", side_effect=self.get_account))
        stack.enter_context(patch.object(preview.grp, "getgrgid", side_effect=self.get_group))

    def get_account(self, uid):
        self.assertEqual(uid, UID)
        return self.account

    def get_group(self, gid):
        return SimpleNamespace(gr_name=f"group-{gid}")

    def inode(self, name, parent):
        try:
            return self.names[parent, name]
        except KeyError:
            raise FileNotFoundError from None

    def path_open(self, name, flags, *, dir_fd=None):
        self.opens.append((dir_fd, name))
        if name == "/proc/self/fd/14":
            self.assertIsNone(dir_fd)
            self.assertEqual(flags, preview.os.O_NOATIME | preview.os.O_NONBLOCK | preview.os.O_RDONLY)
            return 15
        self.assertTrue(flags & preview.os.O_PATH)
        self.assertTrue(flags & preview.os.O_NOFOLLOW)
        self.assertFalse(flags & (preview.os.O_CREAT | preview.os.O_TRUNC | preview.os.O_ACCMODE))
        inode = self.inode(name, dir_fd)
        if flags & preview.os.O_DIRECTORY and not stat.S_ISDIR(self.stats[inode].st_mode):
            raise NotADirectoryError
        return inode

    def path_stat(self, name, *, dir_fd=None, follow_symlinks=True):
        self.assertFalse(follow_symlinks)
        return self.fd_stat(self.inode(name, dir_fd))

    def fd_stat(self, fd):
        return deepcopy(self.stats[14 if fd == 15 else fd])

    def list_attributes(self, path):
        self.attribute_reads.append(path)
        return list(self.attrs[int(path.removeprefix("/proc/self/fd/"))])

    def get_attribute(self, path, name):
        return self.attrs[int(path.removeprefix("/proc/self/fd/"))][name]

    def stream(self, path, mode, *, opener):
        self.assertEqual(mode, "rb")
        fd = opener(path, preview.os.O_RDONLY)

        class Stream(io.BytesIO):
            def fileno(self):
                return fd

            def read(inner, size=-1):
                self.reads.append(size)
                return super().read(size)

        return Stream(self.payload)

    def set_payload(self, data):
        self.payload = data
        self.stats[14].st_size = len(data)

    def assert_hash(self, digest):
        self.assertRegex(digest, r"^[0-9a-f]{64}$")

    def collect(self, raw=None):
        return preview.run(request() if raw is None else raw, NONCE)

    def test_existing_file_bounded_read_and_proposed_hash(self):
        result = self.collect()
        self.assertEqual(result, dict(account=USER, source="192.0.2.1",
                                     policy_version=result["policy_version"],
                                     authorization_version=result["authorization_version"],
                                     home_metadata=result["home_metadata"],
                                     directory_metadata=result["directory_metadata"], content=preview.sha(self.payload),
                                     metadata=result["metadata"], proposed_content=preview.sha(self.payload + b"\n" + LINE + b"\n"),
                                     proposed_metadata=result["proposed_metadata"], present=False, separator=True,
                                     request_hash=preview.sha(request())))
        for name in ("policy_version", "authorization_version", "home_metadata", "directory_metadata",
                     "metadata", "proposed_metadata"):
            self.assert_hash(result[name])
        self.assertEqual(self.opens, list(self.names) + [(None, "/proc/self/fd/14")])
        self.assertEqual(self.reads, [preview.FILE_LIMIT + 1])
        self.assertEqual(self.closed, [14, 13, 12, 11, 10])

    def test_missing_directory_file_and_empty_file_are_distinct(self):
        self.set_payload(b"")
        empty = self.collect()
        del self.names[13, "authorized_keys"]
        no_file = self.collect()
        del self.names[12, ".ssh"]
        no_ssh = self.collect()
        self.assertIsNotNone(empty["content"])
        self.assertIsNone(no_file["content"])
        self.assertIsNone(no_file["metadata"])
        self.assertEqual(no_file["directory_metadata"], empty["directory_metadata"])
        self.assertIsNone(no_ssh["directory_metadata"])
        for result in (no_file, no_ssh, empty):
            self.assertEqual(result["proposed_content"], preview.sha(LINE + b"\n"))
            self.assertFalse(result["separator"])
        self.assertEqual(self.reads, [preview.FILE_LIMIT + 1])

    def test_existing_keys_with_options_and_comments(self):
        for payload in (LINE, b"\t" + LINE + b" remote comment\r\n",
                        b'command="private \\"quoted\\" value",restrict ' + LINE,
                        b'cert-authority,principals="alice,bob"\t' + LINE.rstrip(b"=")):
            with self.subTest(payload=payload):
                self.set_payload(payload)
                result = self.collect()
                self.assertTrue(result["present"])
                self.assertFalse(result["separator"])
                self.assertEqual(result["proposed_content"], result["content"])
                self.assertEqual(result["proposed_metadata"], result["metadata"])
        for payload in (b"# " + LINE, OTHER + b" " + LINE,
                        b'command="' + LINE + b'",restrict ' + OTHER):
            with self.subTest(payload=payload):
                self.set_payload(payload + b"\n")
                self.assertFalse(self.collect()["present"])

    def test_equivalent_public_encodings_are_already_present(self):
        cases = (
            (key(b"ssh-rsa", b"\1\0\1", b"\0\x81\x01"),
             key(b"ssh-rsa", b"\0\1\0\1", b"\0\0\x81\x01")),
            (key(b"ecdsa-sha2-nistp256", b"nistp256", b"\4" + b"x" * 32 + b"y" * 32),
             key(b"ecdsa-sha2-nistp256", b"nistp256", b"\3" + b"x" * 32)),
        )
        for proposed, existing in cases:
            with self.subTest(algorithm=proposed.split()[0]):
                self.set_payload(b"restrict " + existing)
                self.assertTrue(self.collect(request(proposed))["present"])

    def test_existing_blob_with_mismatched_type_is_ambiguous(self):
        mismatch = b"ssh-rsa " + LINE.split()[1]
        for data in (mismatch, b"restrict " + mismatch, LINE + b"\n" + mismatch):
            self.set_payload(data)
            with self.subTest(data=data), self.assertRaises(ValueError):
                self.collect()

    def test_receipt_reports_only_the_snapshot_and_fingerprint_match(self):
        self.set_payload(b'command="private \\"quoted\\" value",restrict\t' + LINE + b" hidden comment\r\n")
        expected = self.collect()
        raw = b"  " + receipt_request() + b"\n"
        with patch.object(preview, "candidate_line", side_effect=AssertionError), \
                patch.object(preview, "digest", wraps=preview.digest) as digest:
            result = self.collect(raw)
        self.assertEqual(result, dict(
            kind="receipt/v1", request_hash=preview.sha(raw), candidate_present=True,
            snapshot={field: expected[field] for field in (
                "account", "source", "policy_version", "authorization_version", "home_metadata",
                "directory_metadata", "content", "metadata",
            )},
        ))
        self.assertNotIn("desired-file", [call.args[0] for call in digest.call_args_list])
        for secret in ("hidden comment", "private", fingerprint(LINE), LINE.decode("ascii"), HOME):
            self.assertNotIn(secret, json.dumps(result))

    def test_receipt_checks_key_fields_instead_of_comments_or_options(self):
        rsa = key(b"ssh-rsa", b"\1\0\1", b"\0\x81\1")
        different_blob = key(b"ssh-rsa", b"\0\1\0\1", b"\0\0\x81\1")
        data = (b'# ' + LINE + b'\n' + OTHER + b' ' + LINE
                + b'\ncommand="' + LINE + b'",restrict ' + OTHER
                + b'\n' + LINE + b'====\nrestrict ' + rsa.rstrip(b"=") + b" remote comment")
        self.set_payload(data)
        for candidate, present in ((LINE, False), (OTHER, True), (rsa, True), (different_blob, False)):
            with self.subTest(candidate=candidate):
                result = self.collect(receipt_request(fingerprint(candidate)))
                self.assertEqual(result["candidate_present"], present)
        for bad in (b"ssh-rsa " + LINE.split()[1], key(b"ssh-ed25519", b"short")):
            self.set_payload(b"restrict " + bad)
            with self.subTest(row=bad), self.assertRaises(ValueError):
                self.collect(receipt_request(fingerprint(bad)))

    def test_receipt_reports_explicit_absence_without_calculating_an_append(self):
        self.set_payload(b"#" + b"x" * (preview.FILE_LIMIT - 1))
        large = self.collect(receipt_request())
        self.assertFalse(large["candidate_present"])
        self.assertEqual(large["snapshot"]["content"], preview.sha(self.payload))
        self.set_payload(b"")
        empty = self.collect(receipt_request())
        del self.names[13, "authorized_keys"]
        missing = self.collect(receipt_request())
        self.assertFalse(empty["candidate_present"])
        self.assertFalse(missing["candidate_present"])
        self.assertEqual(empty["snapshot"]["content"], preview.sha(b""))
        self.assertIsNone(missing["snapshot"]["content"])
        self.assertIsNone(missing["snapshot"]["metadata"])

    def test_receipt_rejects_noncanonical_fingerprints_and_mixed_requests_before_open(self):
        for value in (None, 42, "sha256:" + "A" * 43, "SHA256:" + "A" * 42 + "B",
                      fingerprint(LINE) + "=", LINE.decode("ascii"), fingerprint(LINE) + "\n"):
            with self.subTest(value=value), self.assertRaises(ValueError):
                self.collect(receipt_request(value))
        for raw in (receipt_request(account="alias"), receipt_request(nonce="0" * 32),
                    receipt_request()[:-1] + b',"line":"unexpected"}',
                    receipt_request()[:-1] + b',"candidate_fingerprint":"duplicate"}'):
            with self.subTest(raw=raw), self.assertRaises(ValueError):
                self.collect(raw)
        self.assertFalse(self.opens)

    def test_rejects_owner_mode_type_and_hard_link_before_read(self):
        cases = ((11, "st_mode", stat.S_IFLNK | 0o777), (12, "st_uid", 0),
                 (12, "st_mode", stat.S_IFDIR | 0o722), (13, "st_uid", UID + 1),
                 (13, "st_mode", stat.S_IFLNK | 0o777), (14, "st_mode", stat.S_IFLNK | 0o777),
                 (14, "st_mode", stat.S_IFIFO | 0o600), (14, "st_mode", stat.S_IFCHR | 0o600),
                 (14, "st_mode", stat.S_IFREG | 0o660), (14, "st_nlink", 2))
        for inode, name, value in cases:
            with self.subTest(inode=inode, field=name, value=value):
                with patch.object(self.stats[inode], name, value), self.assertRaises((ValueError, OSError)):
                    self.collect()
        self.assertEqual(self.reads, [])
        self.assertNotIn((None, "/proc/self/fd/14"), self.opens)

    def test_size_truncation_binary_data_and_proposed_limit(self):
        with patch.object(self.stats[14], "st_size", preview.FILE_LIMIT + 1), self.assertRaises(ValueError):
            self.collect()
        self.assertEqual(self.reads, [])
        with patch.object(self.stats[14], "st_size", len(self.payload) + 1), self.assertRaises(ValueError):
            self.collect()
        self.set_payload(b"# bad\0\n")
        with self.assertRaises(ValueError):
            self.collect()
        self.set_payload(b"#" + b"x" * (preview.FILE_LIMIT - 1))
        with self.assertRaises(ValueError):
            self.collect()
        self.set_payload(LINE + b"\n#" + b"x" * (preview.FILE_LIMIT - len(LINE) - 2))
        self.assertTrue(self.collect()["present"])

    def test_xattrs_are_observed_and_never_reported_raw(self):
        original = self.collect()
        self.attrs[14]["user.private-name"] = b"private-value"
        self.attrs[13]["system.posix_acl_default"] = b"synthetic acl"
        self.attrs[12]["security.selinux"] = b"synthetic label"
        changed = self.collect()
        for field in ("metadata", "directory_metadata", "home_metadata", "proposed_metadata"):
            self.assertNotEqual(original[field], changed[field])
        for field in ("policy_version", "authorization_version", "content", "proposed_content"):
            self.assertEqual(original[field], changed[field])
        for secret in ("private-name", "private-value", "synthetic", HOME, LINE.decode("ascii")):
            self.assertNotIn(secret, json.dumps(changed))
        with patch.object(preview.os, "listxattr", side_effect=PermissionError), self.assertRaises(PermissionError):
            self.collect()
        with patch.object(preview.os, "listxattr", side_effect=OSError(errno.ENOTSUP, "")):
            unsupported = self.collect()
        self.assertNotEqual(original["metadata"], unsupported["metadata"])

    def test_rechecks_ancestor_inode_metadata_and_attributes(self):
        def watch(name, *, dir_fd, follow_symlinks):
            if name == "authorized_keys":
                self.stats[inode].st_ctime_ns += 1
            return self.path_stat(name, dir_fd=dir_fd, follow_symlinks=follow_symlinks)

        for inode in self.stats:
            with self.subTest(inode=inode), patch.object(preview.os, "stat", side_effect=watch), \
                    self.assertRaises(ValueError):
                self.collect()

        def changed(path):
            if path == "/proc/self/fd/14" and self.reads:
                self.attrs[14]["user.late"] = b"late data"
            return self.list_attributes(path)

        self.reads.clear()
        with patch.object(preview.os, "listxattr", side_effect=changed), self.assertRaises(ValueError):
            self.collect()

    def test_rechecks_verified_absence(self):
        del self.names[13, "authorized_keys"]

        def appeared(name, *, dir_fd, follow_symlinks):
            self.names[13, "authorized_keys"] = 14
            return self.path_stat(name, dir_fd=dir_fd, follow_symlinks=follow_symlinks)

        with patch.object(preview.os, "stat", side_effect=appeared), self.assertRaises(ValueError):
            self.collect()
        self.assertFalse(self.reads)

    def test_session_binding_and_distinct_context_versions(self):
        original = self.collect()
        self.environment["SSH_CONNECTION"] = "192.0.2.1 34567 192.0.2.2 22"
        self.assertEqual(original, self.collect())
        self.groups.append(100)
        changed = self.collect()
        self.assertNotEqual(original["authorization_version"], changed["authorization_version"])
        self.assertEqual(original["policy_version"], changed["policy_version"])
        self.environment["SSH_CONNECTION"] = "2001:0db8::1 34567 2001:db8::2 2222"
        changed = self.collect()
        self.assertEqual(changed["source"], "2001:db8::1")
        self.assertNotEqual(original["policy_version"], changed["policy_version"])
        for value in ("", "hostname 1 192.0.2.2 22", "fe80::1%eth0 1 192.0.2.2 22", "192.0.2.1 0 192.0.2.2 22"):
            self.environment["SSH_CONNECTION"] = value
            with self.subTest(value=value), self.assertRaises(ValueError):
                self.collect()

    def test_account_binding_rejects_shared_uid_and_conflicting_environment_before_open(self):
        with self.assertRaises(ValueError):
            self.collect(request(account="alias"))
        for name, value in (("USER", "alias"), ("LOGNAME", "alias"), ("HOME", "/home/alias"), ("USER", "")):
            with self.subTest(name=name, value=value), patch.dict(self.environment, {name: value}), \
                    self.assertRaises(ValueError):
                self.collect()
        with patch.dict(self.environment, dict(USER="alias", LOGNAME="alias", HOME="/home/alias")), \
                self.assertRaises(ValueError):
            self.collect(request(account="alias"))
        self.assertFalse(self.opens)
        for name in ("USER", "LOGNAME", "HOME"):
            self.environment.pop(name)
        self.assertEqual(self.collect()["account"], USER)

    def test_invalid_requests_are_rejected_and_main_redacts_error(self):
        for raw in (request(LINE + b" comment"), request(LINE + b"\r\n"), request(b"ssh-rsa " + LINE.split()[1]),
                    request(b"ssh-ed25519 aaa"), request(key(b"ssh-ed25519", b"short")),
                    request(b"x" * preview.REQUEST_LIMIT), b'{"line":42}', b'{"line":"","write":true}',
                    request(nonce="0" * 32), request()[:-1] + b',"line":"duplicate"}'):
            with self.subTest(raw=raw[:64]), self.assertRaises(ValueError):
                self.collect(raw)
        self.assertFalse(self.opens)
        stdout = io.StringIO()
        with patch.object(preview.sys, "argv", ["-c", NONCE]), \
                patch.object(preview.sys, "stdin", SimpleNamespace(buffer=io.BytesIO(request()))), \
                patch.object(preview.os, "listxattr", side_effect=PermissionError("private path")), redirect_stdout(stdout):
            preview.main()
        self.assertEqual(stdout.getvalue(), f"READY {NONCE}\n" + '{"error":"failed"}\n')

    def test_main_flushes_readiness_before_read_and_hashes_exact_request_bytes(self):
        raw = b"  " + request() + b"\n"
        stdout = io.StringIO()
        stdout.flush = Mock()

        def read(size):
            stdout.flush.assert_called_once_with()
            self.assertEqual(stdout.getvalue(), f"READY {NONCE}\n")
            self.assertEqual(size, preview.REQUEST_LIMIT + 1)
            return raw

        with patch.object(preview.sys, "argv", ["-c", NONCE]), \
                patch.object(preview.sys, "stdin", SimpleNamespace(buffer=SimpleNamespace(read=read))), redirect_stdout(stdout):
            preview.main()
        ready, response = stdout.getvalue().splitlines()
        self.assertEqual(ready, f"READY {NONCE}")
        self.assertEqual(json.loads(response)["request_hash"], preview.sha(raw))

    def test_invalid_argv_never_reads_or_reports_readiness(self):
        for argv in (["-c"], ["-c", NONCE.upper()], ["-c", NONCE[:-1]], ["-c", NONCE + "\n"], ["-c", NONCE, "extra"]):
            with self.subTest(argv=argv):
                read = Mock()
                stdout = io.StringIO()
                with patch.object(preview.sys, "argv", argv), \
                        patch.object(preview.sys, "stdin", SimpleNamespace(buffer=SimpleNamespace(read=read))), redirect_stdout(stdout):
                    preview.main()
                read.assert_not_called()
                self.assertEqual(stdout.getvalue(), "")


if __name__ == "__main__":
    unittest.main()
