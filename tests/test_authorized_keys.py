"""Synthetic Linux filesystem checks for first installation of an own key."""
import base64
import errno
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import select
import stat
import struct
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch


if sys.platform != "linux":
    raise unittest.SkipTest("first installation requires Linux descriptor and linking semantics")

HELPER = Path(__file__).resolve().parents[1] / "src-tauri/src/authorized_keys.py"
SPEC = importlib.util.spec_from_file_location("authorized_keys", HELPER)
helper = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(helper)


def key(value, comment):
    algorithm = b"ssh-ed25519"
    blob = len(algorithm).to_bytes(4, "big") + algorithm + b"\x00\x00\x00\x20" + value * 32
    return f"{algorithm.decode()} {base64.b64encode(blob).decode()} {comment}"


KEY = key(b"A", "fixture laptop")
OTHER_KEY = key(b"B", "another laptop")
FOREIGN = b"# independent edit without trailing newline"
NONCE = "3" * 32
CONNECTION = "192.0.2.1 43125 192.0.2.20 22"


def request(expected=None, line=KEY, **fields):
    value = dict(account="tester", line=line, expected=expected, nonce=NONCE)
    value.update(fields)
    return json.dumps(value, ensure_ascii=False).encode()


def witness(path, regular=False):
    st = path.lstat()
    metadata = (st.st_dev, st.st_ino, st.st_uid, st.st_gid, st.st_mode, st.st_nlink,
                st.st_size, st.st_mtime_ns, st.st_ctime_ns, st.st_atime_ns)
    if not regular:
        return metadata
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOATIME), "rb") as stream:
        return metadata, stream.read()


class FirstInstall(unittest.TestCase):
    def setUp(self):
        # The helper rejects world-writable ancestors, including /tmp.
        fixture = tempfile.TemporaryDirectory(prefix="authorized-keys-test-", dir=Path.home())
        self.addCleanup(fixture.cleanup)
        self.home = Path(fixture.name)
        self.ssh = self.home / ".ssh"
        self.target = self.ssh / "authorized_keys"
        self.unrelated = self.home / "unrelated"
        self.unrelated.write_bytes(b"not SSH state")

    def exchange(self, raw, *, connection=CONNECTION, shell="/bin/sh", groups=None):
        passwd = SimpleNamespace(pw_name="tester", pw_dir=str(self.home), pw_gid=os.getgid(), pw_shell=shell)
        environment = dict(USER="tester", LOGNAME="tester", HOME=str(self.home), SSH_CONNECTION=connection)
        with (patch.object(helper.pwd, "getpwuid", return_value=passwd), patch.dict(os.environ, environment),
              patch.object(helper.os, "getgroups", return_value=os.getgroups() if groups is None else groups)):
            result = helper.run(raw)
        self.assertEqual(result["request_hash"], hashlib.sha256(raw).hexdigest())
        return result

    def plan(self, line=KEY):
        return self.exchange(request(line=line))

    def apply(self, plan, line=KEY):
        return self.exchange(request(plan["version"], line))

    def make_target(self, data):
        self.ssh.mkdir(mode=0o700, exist_ok=True)
        self.target.write_bytes(data)
        self.target.chmod(0o600)

    def test_planning_and_cancellation_leave_metadata_bytes_and_absence_unchanged(self):
        before = (witness(self.home), witness(self.unrelated, regular=True))
        first = self.plan()
        self.assertTrue(first["mkdir"] and first["create"])
        self.assertFalse(first["present"] or first["written"])
        self.assertEqual(first, self.plan())
        self.assertFalse(self.ssh.exists())
        self.assertEqual(before, (witness(self.home), witness(self.unrelated, regular=True)))

        self.make_target(FOREIGN)
        before = (witness(self.home), witness(self.ssh), witness(self.target, regular=True))
        plan = self.plan()
        self.assertTrue(plan["separator"])
        self.assertFalse(plan["create"] or plan["present"] or plan["written"])
        self.assertEqual(plan, self.plan())
        self.assertEqual(before, (witness(self.home), witness(self.ssh), witness(self.target, regular=True)))

    def test_first_creation_and_replay(self):
        before = witness(self.unrelated, regular=True)
        plan = self.plan()
        result = self.apply(plan)
        self.assertTrue(result["written"] and result["present"])
        self.assertEqual(stat.S_IMODE(self.ssh.stat().st_mode), 0o700)
        self.assertEqual(stat.S_IMODE(self.target.stat().st_mode), 0o600)
        self.assertEqual(self.target.stat().st_nlink, 1)
        self.assertEqual(self.target.read_bytes(), KEY.encode() + b"\n")
        self.assertEqual(sorted(self.ssh.iterdir()), [self.target])
        self.assertEqual(self.apply(plan)["error"], "stale")
        later = self.plan()
        self.assertTrue(later["present"])
        self.assertFalse(self.apply(later)["written"])
        self.assertEqual(witness(self.unrelated, regular=True), before)

    def test_existing_unmanaged_file_is_never_replaced_or_changed(self):
        self.make_target(OTHER_KEY.encode() + b" " + KEY.encode().split()[1])
        before = (witness(self.home), witness(self.ssh), witness(self.target, regular=True))
        plan = self.plan()
        self.assertFalse(plan["present"] or plan["create"])
        self.assertEqual(self.apply(plan)["error"], "unmanaged")
        self.assertEqual(before, (witness(self.home), witness(self.ssh), witness(self.target, regular=True)))

    def test_restricted_entry_is_already_present_without_rewriting(self):
        restricted = b'command="echo \\"hello\\" world",no-pty ' + KEY.encode()
        self.make_target(restricted)
        before = witness(self.target, regular=True)
        plan = self.plan()
        self.assertTrue(plan["present"])
        self.assertFalse(self.apply(plan)["written"])
        self.assertEqual(witness(self.target, regular=True), before)

    def test_intervening_edit_and_metadata_changes_stale_the_plan(self):
        self.ssh.mkdir(mode=0o700)
        absent = self.plan()
        self.make_target(FOREIGN)
        self.assertEqual(self.apply(absent)["error"], "stale")
        self.assertEqual(self.target.read_bytes(), FOREIGN)
        existing = self.plan()
        self.target.chmod(0o644)
        self.assertEqual(self.apply(existing)["error"], "stale")
        self.target.chmod(0o600)
        self.assertEqual(self.apply(existing)["error"], "stale")
        self.assertEqual(self.target.read_bytes(), FOREIGN)

    def test_late_file_creation_wins_the_no_clobber_publication(self):
        self.ssh.mkdir(mode=0o700)
        plan = self.plan()
        link = os.link

        def other_writer(*args, **kwargs):
            self.target.write_bytes(FOREIGN)
            link(*args, **kwargs)

        with patch.object(helper.os, "link", side_effect=other_writer):
            self.assertEqual(self.apply(plan)["error"], "stale")
        self.assertEqual(self.target.read_bytes(), FOREIGN)
        self.assertEqual(list(self.ssh.iterdir()), [self.target])

    def test_late_directory_creation_keeps_the_other_writers_file(self):
        plan = self.plan()
        mkdir = os.mkdir

        def other_writer(*args, **kwargs):
            mkdir(self.ssh, 0o700)
            self.target.write_bytes(FOREIGN)
            mkdir(*args, **kwargs)

        with patch.object(helper.os, "mkdir", side_effect=other_writer):
            self.assertEqual(self.apply(plan)["error"], "stale")
        self.assertEqual(self.target.read_bytes(), FOREIGN)

    def test_conflict_after_mkdir_reports_partial_result_and_keeps_edit(self):
        plan = self.plan()
        link = os.link

        def other_writer(*args, **kwargs):
            self.target.write_bytes(FOREIGN)
            link(*args, **kwargs)

        with patch.object(helper.os, "link", side_effect=other_writer):
            self.assertEqual(self.apply(plan)["error"], "unknown")
        self.assertEqual(self.target.read_bytes(), FOREIGN)

    def test_edit_after_publication_leaves_unknown_result_and_retains_edit(self):
        self.ssh.mkdir(mode=0o700)
        plan = self.plan()
        link = os.link

        def other_writer(*args, **kwargs):
            link(*args, **kwargs)
            with self.target.open("ab") as stream:
                stream.write(FOREIGN)

        with patch.object(helper.os, "link", side_effect=other_writer):
            self.assertEqual(self.apply(plan)["error"], "unknown")
        self.assertEqual(self.target.read_bytes(), KEY.encode() + b"\n" + FOREIGN)
        self.assertEqual(self.apply(plan)["error"], "stale")

    def test_path_move_after_publication_is_detected_and_foreign_file_survives(self):
        self.ssh.mkdir(mode=0o700)
        plan = self.plan()
        moved = self.home / "moved"
        link = os.link

        def other_writer(*args, **kwargs):
            link(*args, **kwargs)
            self.ssh.rename(moved)
            self.make_target(FOREIGN)

        with patch.object(helper.os, "link", side_effect=other_writer):
            self.assertEqual(self.apply(plan)["error"], "unknown")
        self.assertEqual(self.target.read_bytes(), FOREIGN)
        self.assertEqual((moved / self.target.name).read_bytes(), KEY.encode() + b"\n")

    def test_path_move_before_link_keeps_foreign_file_and_reports_unknown(self):
        self.ssh.mkdir(mode=0o700)
        plan = self.plan()
        moved = self.home / "moved-before-link"
        link = os.link

        def other_writer(*args, **kwargs):
            self.ssh.rename(moved)
            self.make_target(FOREIGN)
            link(*args, **kwargs)

        with patch.object(helper.os, "link", side_effect=other_writer):
            self.assertEqual(self.apply(plan)["error"], "unknown")
        self.assertEqual(self.target.read_bytes(), FOREIGN)
        self.assertEqual((moved / self.target.name).read_bytes(), KEY.encode() + b"\n")

    def test_two_independent_clients_use_one_vacant_version(self):
        bootstrap = """
import importlib.util, json, os, sys, types
spec = importlib.util.spec_from_file_location('install_helper', sys.argv[1])
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)
os.environ.update(USER='tester', LOGNAME='tester', HOME=sys.argv[2], SSH_CONNECTION=sys.argv[5])
module.pwd.getpwuid = lambda uid: types.SimpleNamespace(pw_name='tester', pw_dir=sys.argv[2],
                                                     pw_gid=os.getgid(), pw_shell='/bin/sh')
if sys.argv[4] == 'wait':
    stage = module.stage
    def held_stage(*args):
        candidate = stage(*args)
        print('staged', flush=True)
        if sys.stdin.buffer.read(1) != b'!':
            raise SystemExit(2)
        return candidate
    module.stage = held_stage
print(json.dumps(module.run(os.fsencode(sys.argv[3]))))
"""
        self.ssh.mkdir(mode=0o700)
        first_plan, second_plan = self.plan(), self.plan(OTHER_KEY)
        command = [sys.executable, "-I", "-B", "-c", bootstrap, str(HELPER), str(self.home)]
        first_request = request(first_plan["version"])
        second_request = request(second_plan["version"], line=OTHER_KEY)
        with subprocess.Popen(command + [first_request, "wait", CONNECTION], stdin=subprocess.PIPE,
                              stdout=subprocess.PIPE) as first:
            try:
                self.assertTrue(select.select([first.stdout], [], [], 5)[0])
                self.assertEqual(first.stdout.readline(), b"staged\n")
                self.assertEqual(self.plan(), first_plan)
                second = subprocess.run(command + [second_request, "run", CONNECTION], check=True,
                                        capture_output=True, timeout=5)
                self.assertEqual(json.loads(second.stdout)["error"], "stale")
                self.assertFalse(self.target.exists())
                output, _ = first.communicate(b"!", timeout=5)
                self.assertEqual(first.returncode, 0)
                self.assertTrue(json.loads(output)["written"])
            finally:
                if first.poll() is None:
                    first.kill()
        self.assertEqual(self.apply(first_plan)["error"], "stale")
        self.assertEqual(self.apply(second_plan, OTHER_KEY)["error"], "stale")
        self.assertEqual(self.target.read_bytes(), KEY.encode() + b"\n")

    def test_unsafe_paths_modes_and_links_are_rejected(self):
        self.ssh.symlink_to(self.home)
        self.assertEqual(self.plan()["error"], "failed")
        self.ssh.unlink()
        self.ssh.mkdir(mode=0o700)
        self.target.symlink_to(self.unrelated)
        self.assertEqual(self.plan()["error"], "failed")
        self.target.unlink()
        os.link(self.unrelated, self.target)
        self.assertEqual(self.plan()["error"], "failed")
        self.target.unlink()
        os.mkfifo(self.target, 0o600)
        self.assertEqual(self.plan()["error"], "failed")
        self.target.unlink()
        self.make_target(FOREIGN)
        self.target.chmod(0o666)
        self.assertEqual(self.plan()["error"], "failed")
        self.target.chmod(0o600)
        self.ssh.chmod(0o770)
        self.assertEqual(self.plan()["error"], "failed")
        self.assertEqual(self.unrelated.read_bytes(), b"not SSH state")

    def test_acl_is_rejected_without_touching_target(self):
        self.ssh.mkdir(mode=0o700)
        header = struct.pack("<I", 2)
        entries = b"".join(struct.pack("<HHI", tag, permission, 0xffffffff)
                           for tag, permission in [(1, 7), (4, 0), (32, 0)])
        try:
            os.setxattr(self.ssh, "system.posix_acl_default", header + entries)
        except OSError as error:
            if error.errno == errno.ENOTSUP:
                self.skipTest("fixture filesystem does not support POSIX ACLs")
            raise
        before = witness(self.ssh)
        self.assertEqual(self.plan()["error"], "failed")
        self.assertFalse(self.target.exists())
        self.assertEqual(witness(self.ssh), before)
        self.assertEqual(os.getxattr(self.ssh, "system.posix_acl_default"), header + entries)

    def test_failure_to_stage_does_not_create_directory(self):
        plan = self.plan()
        before = witness(self.home)
        with patch.object(helper, "stage", side_effect=OSError(errno.ENOTSUP, "O_TMPFILE")):
            self.assertEqual(self.apply(plan)["error"], "failed")
        self.assertFalse(self.ssh.exists())
        self.assertEqual(witness(self.home), before)

    def test_version_binds_the_requested_key(self):
        self.assertEqual(self.apply(self.plan(), OTHER_KEY)["error"], "stale")
        self.assertFalse(self.ssh.exists())

    def test_version_binds_stable_connection_endpoints_and_credentials(self):
        initial = self.plan()
        for context in (
            dict(connection="192.0.2.2 43125 192.0.2.20 22"),
            dict(connection="192.0.2.1 43125 192.0.2.21 22"),
            dict(connection="192.0.2.1 43125 192.0.2.20 2222"),
            dict(shell="/bin/bash"),
            dict(groups=[*os.getgroups(), max([os.getgid(), *os.getgroups()]) + 1]),
        ):
            with self.subTest(context=context):
                self.assertEqual(self.exchange(request(initial["version"]), **context)["error"], "stale")
                self.assertFalse(self.ssh.exists())
        result = self.exchange(request(initial["version"]), connection="192.0.2.1 43126 192.0.2.20 22")
        self.assertTrue(result["present"] and result["written"])

    def test_invalid_ssh_connection_is_rejected(self):
        for connection in ("", "192.0.2.1 65536 192.0.2.20 22", "0.0.0.0 43125 192.0.2.20 22",
                           "192.0.2.1 43125 not-an-address 22", "192.0.2.1 43125 192.0.2.20 0"):
            with self.subTest(connection=connection):
                self.assertEqual(self.exchange(request(), connection=connection)["error"], "failed")
        self.assertFalse(self.ssh.exists())

    def test_invalid_requests_have_no_effect(self):
        wrong_algorithm = KEY.replace("ssh-ed25519", "ssh-rsa", 1)
        for raw in (request(line="restrict " + KEY), request(line=KEY + "\n" + OTHER_KEY),
                    request(line=KEY + "\0"), request(line="ssh-ed25519 YWJj laptop"),
                    request(line=wrong_algorithm), request(nonce="NOT A NONCE"),
                    request(expected=[]), request(home="/tmp"), b" " * (helper.REQUEST_LIMIT + 1),
                    request()[:-1] + b', "account":"another"}'):
            with self.subTest(raw=raw[:90]):
                self.assertEqual(self.exchange(raw)["error"], "failed")
        self.assertFalse(self.ssh.exists())

    def test_production_session_binds_account_and_home(self):
        passwd = SimpleNamespace(pw_name="tester", pw_dir=str(self.home), pw_gid=os.getgid(), pw_shell="/bin/sh")
        environment = dict(USER="tester", LOGNAME="tester", HOME=str(self.home), SSH_CONNECTION=CONNECTION)
        with patch.object(helper.pwd, "getpwuid", return_value=passwd):
            with patch.dict(os.environ, environment):
                self.assertTrue(helper.run(request())["create"])
                self.assertEqual(helper.run(request(account="someone_else"))["error"], "failed")
            for name, value in (("HOME", str(self.home / "different")), ("USER", "other"), ("LOGNAME", "other")):
                with self.subTest(name=name), patch.dict(os.environ, {**environment, name: value}):
                    self.assertEqual(helper.run(request())["error"], "failed")
            with patch.dict(os.environ, environment):
                passwd.pw_gid = os.getgid() + 1
                self.assertEqual(helper.run(request())["error"], "failed")
        self.assertFalse(self.ssh.exists())


if __name__ == "__main__":
    unittest.main()
