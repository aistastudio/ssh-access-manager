"""Acceptance scenarios run by the Debian loopback fixture driver."""

import os
import stat
import subprocess
import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path


TARGET = Path("/home/tester/.ssh/authorized_keys")
STATE = Path("/var/lib/ssh-access-test")
FOREIGN_COMMENT = b"# fixture edit by a second operator\n"


@dataclass(frozen=True)
class FileState:
    contents: bytes | str
    owner_and_mode: tuple
    attributes: tuple
    version: tuple


def file_state(path=TARGET):
    info = path.lstat()
    contents = os.readlink(path) if stat.S_ISLNK(info.st_mode) else path.read_bytes()
    attributes = tuple(
        (name, os.getxattr(path, name, follow_symlinks=False))
        for name in sorted(os.listxattr(path, follow_symlinks=False))
    )
    return FileState(contents, (info.st_uid, info.st_gid, info.st_mode), attributes,
                     (info.st_dev, info.st_ino, info.st_nlink, info.st_mtime_ns, info.st_ctime_ns))


def expect(actual, expected):
    assert actual == expected, f"expected {expected!r}, got {actual!r}"


def expect_permissions(actual, expected):
    assert actual.owner_and_mode == expected.owner_and_mode, "owner or permissions changed"
    assert actual.attributes == expected.attributes, "extended attributes changed"


def expect_backup(plan, original):
    directory = STATE.lstat()
    backup = STATE / f"{plan['id']}.backup"
    info = backup.lstat()
    owner = original.owner_and_mode[0]
    assert directory.st_mode == (stat.S_IFDIR | 0o700) and directory.st_uid == owner
    assert info.st_mode == (stat.S_IFREG | 0o600) and info.st_uid == owner and info.st_nlink == 1
    assert backup.read_bytes() == original.contents, "protected backup differs from the original"


def installed_contents(original, plan):
    separator = b"\n" if original and not original.endswith(b"\n") else b""
    return original + separator + plan["line"].encode("ascii") + b"\n"


def edit_target():
    with TARGET.open("ab") as stream:
        stream.write(FOREIGN_COMMENT)


@contextmanager
def pause_apply(client, plan, fault="pause_before_replace"):
    ready = STATE / f"{plan['id']}.ready"
    resume = STATE / f"{plan['id']}.resume"
    with ThreadPoolExecutor(max_workers=1) as clients:
        result = clients.submit(client.request, "apply", plan, fault)
        deadline = time.monotonic() + 8
        while not ready.exists():
            if result.done():
                raise AssertionError(f"apply ended before the replacement barrier: {result.result()!r}")
            assert time.monotonic() < deadline, "worker did not reach the replacement barrier"
            time.sleep(0.02)
        try:
            yield result
        finally:
            resume.touch()


def cancellation(client):
    before = client.witness()
    initial_count = client.count
    plan = client.prepare()
    expect(client.attempts[initial_count:], [dict(action="preview", key="login", result="snapshot")])
    assert client.witness() == before, "preview changed the fixture"

    before_cancel = client.count
    client.cancel(plan)
    expect(client.request("apply", plan), "cancelled")
    assert client.count == before_cancel, "cancelled plan opened an SSH connection"
    assert client.witness() == before, "cancellation changed files, accounts or the SSH service"


def stale_preview(client):
    plan = client.prepare()
    edit_target()
    edited = file_state()

    expect(client.request("apply", plan), "conflict")
    assert file_state() == edited, "apply changed a manually edited file"
    expect(client.request("apply", plan), "conflict")
    assert file_state() == edited, "replayed plan changed a manually edited file"


def edit_before_replace(client):
    plan = client.prepare()
    with pause_apply(client, plan) as applying:
        edit_target()
        edited = file_state()

    expect(applying.result(), "conflict")
    expect(client.request("status", plan), "conflict")
    expect(client.request("apply", plan), "conflict")
    assert file_state() == edited, "replacement or replay overwrote the edit made under the lock"

    fresh = client.prepare()
    expect(client.request("apply", fresh), "pending")
    assert TARGET.read_bytes() == installed_contents(edited.contents, fresh), "fresh plan dropped the manual edit"
    installed = file_state()
    expect(client.commit(fresh), "committed")
    expect(client.request("status", fresh), "committed")
    assert file_state() == installed, "commit replaced the verified file"


def concurrent_apply_and_commit(client):
    original = file_state()
    winner = client.prepare()
    peer = type(client)()
    contender = peer.prepare("other")
    assert winner["id"] != contender["id"] and winner["line"] != contender["line"]
    expect(client.commit(winner), "rejected")
    assert file_state() == original, "commit before apply changed authorized_keys"

    with pause_apply(client, winner) as applying:
        expect_backup(winner, original)
        expect(peer.request("apply", contender), "busy")
        assert file_state() == original, "competing request wrote while the winner held the lock"
    expect(applying.result(), "pending")

    installed = file_state()
    assert installed.contents == installed_contents(original.contents, winner), "winner installed unexpected contents"
    expect_permissions(installed, original)
    expect(client.request("apply", winner), "pending")
    expect(peer.request("apply", contender), "busy")
    assert file_state() == installed, "replay or second plan replaced the pending file"

    before_commit = client.count
    expect(client.commit(winner, fault="after_commit"), "lost")
    expect([(entry["action"], entry["key"], entry["result"]) for entry in client.attempts[before_commit:]],
           [("status", "login", "pending"), ("prove", "candidate", "verified"),
            ("prove", "login", "verified"), ("commit", "login", "lost")])
    after_loss = client.count
    expect(client.request("apply", winner), "rejected")
    expect(client.request("rollback", winner), "rejected")
    assert client.count == after_loss, "lost commit response allowed a write before status"
    expect(client.request("status", winner), "committed")
    expect(client.commit(winner), "committed")
    expect(client.request("apply", winner), "committed")
    expect(peer.request("apply", contender), "conflict")
    assert file_state() == installed, "recovery after a lost commit response changed authorized_keys"
    assert client.prove("login"), "the original login key stopped working after commit"
    assert client.prove("candidate"), "the committed candidate key cannot open a new connection"


def lost_before_replace(client):
    original = file_state()
    plan = client.prepare()

    expect(client.request("apply", plan, fault="before_replace"), "lost")
    assert file_state() == original, "the interrupted operation replaced authorized_keys"
    expect(client.request("status", plan), "prepared")
    expect(client.request("apply", plan), "prepared")
    assert file_state() == original, "replay resumed an interrupted write"

    expect(client.request("rollback", plan), "rolled_back")
    expect(client.request("status", plan), "rolled_back")
    assert file_state() == original, "closing a prepared operation changed authorized_keys"


def lost_after_replace(client):
    original = file_state()
    plan = client.prepare()
    assert not client.prove("candidate"), "candidate can already log in before installation"

    expect(client.request("apply", plan, fault="after_replace"), "lost")
    installed = file_state()
    assert installed.contents == installed_contents(original.contents, plan), "interrupted apply installed wrong data"
    expect_permissions(installed, original)
    expect(client.request("status", plan), "pending")
    expect(client.request("apply", plan), "pending")
    assert file_state() == installed, "replay after losing the apply response wrote again"
    assert client.prove("login"), "the original login key cannot open a new connection during recovery"
    assert client.prove("candidate"), "the installed key cannot open a new connection after apply"

    expect(client.request("rollback", plan), "rolled_back")
    restored = file_state()
    assert restored.contents == original.contents, "rollback failed to restore the original contents"
    expect_permissions(restored, original)
    expect(client.request("status", plan), "rolled_back")
    expect(client.request("apply", plan), "rolled_back")
    expect(client.request("rollback", plan), "rolled_back")
    assert file_state() == restored, "replay after rollback wrote again"
    assert client.prove("login"), "the original login key cannot open a new connection after rollback"
    assert not client.prove("candidate"), "the rolled-back key still opens a new connection"


def rollback_preserves_foreign_edit(client):
    plan = client.prepare()
    expect(client.request("apply", plan), "pending")
    edit_target()
    edited = file_state()

    expect(client.request("rollback", plan), "unknown")
    expect(client.request("status", plan), "unknown")
    expect(client.request("apply", plan), "unknown")
    fresh = client.prepare("other")
    expect(client.request("apply", fresh), "busy")
    assert file_state() == edited, "recovery or a new plan overwrote the foreign edit"


def reject_acl(client):
    plan = client.prepare()
    subprocess.run(["/usr/bin/setfacl", "-m", "u:nobody:r--", TARGET], check=True)
    with_acl = file_state()
    assert any(name == "system.posix_acl_access" for name, _ in with_acl.attributes), "test ACL was not installed"

    try:
        expect(client.request("apply", plan), "rejected")
        expect(client.request("status", plan), "rejected")
        assert file_state() == with_acl, "apply changed a file with an ACL"
    finally:
        subprocess.run(["/usr/bin/setfacl", "-b", TARGET], check=True)


def reject_symlink(client):
    plan = client.prepare()
    referent = TARGET.with_name("authorized_keys.fixture")
    TARGET.rename(referent)
    TARGET.symlink_to(referent.name)
    link_before, referent_before = file_state(), file_state(referent)

    try:
        expect(client.request("apply", plan), "rejected")
        expect(client.request("status", plan), "rejected")
        assert file_state() == link_before, "apply replaced the symbolic link"
        assert file_state(referent) == referent_before, "apply changed the symbolic link's referent"
    finally:
        referent.replace(TARGET)


def run(client):
    for scenario in (
        cancellation,
        stale_preview,
        edit_before_replace,
        concurrent_apply_and_commit,
        lost_before_replace,
        lost_after_replace,
        rollback_preserves_foreign_edit,
        reject_acl,
        reject_symlink,
    ):
        client.reset()
        print(f"Running {scenario.__name__}", flush=True)
        scenario(client)
