"""Loss of a client or a journal, and limits of a cooperative file lock."""
import json
import os
import stat
from pathlib import Path

from scenarios import STATE, TARGET, edit_target, expect, file_state, pause_apply


def rollback_interruptions(client):
    for fault in ("before_rollback", "after_rollback"):
        client.reset()
        original = file_state()
        plan = client.prepare()
        expect(client.request("apply", plan), "pending")
        installed = file_state()
        expect(client.request("rollback", plan, fault), "lost")
        interrupted = file_state()
        if fault == "before_rollback":
            assert interrupted == installed
        else:
            assert interrupted.contents == original.contents
        fresh = type(client)()
        expect(fresh.recover(plan), "rolling_back")
        expect(fresh.commit(plan), "rejected")
        expect(fresh.request("apply", plan), "rejected")
        assert file_state() == interrupted
        expect(fresh.request("rollback", plan), "rolled_back")
        restored = file_state()
        assert restored.contents == original.contents
        assert restored.version[:2] == original.version[:2]
        if fault == "after_rollback":
            assert restored == interrupted, "already restored file was replaced twice"
        assert fresh.prove("login")


def lost_transport(client):
    plan = client.prepare()
    expect(client.request("apply", plan, "disconnect"), "lost")
    installed = file_state()
    # Discard local session state. Only the reviewed plan crosses the restart.
    restarted = type(client)()
    expect(restarted.recover(json.loads(json.dumps(plan))), "pending")
    expect(restarted.request("apply", plan), "rejected")
    expect(restarted.commit(plan), "committed")
    assert installed == file_state()
    assert [row["action"] for row in restarted.attempts] == [
        "status", "status", "prove", "prove", "commit"
    ]


def new_file(client):
    # This dedicated listener has a second, root-owned source of login keys.
    reserve = type(client)(2223)
    TARGET.unlink()
    assert reserve.prove("login")
    plan = reserve.prepare()
    assert plan["snapshot"]["content"] is None
    expect(reserve.request("apply", plan, "after_replace"), "lost")
    expect(reserve.request("status", plan), "pending")
    assert TARGET.read_text() == plan["line"] + "\n"
    assert stat.S_IMODE(TARGET.stat().st_mode) == 0o600
    assert TARGET.stat().st_uid == TARGET.parent.stat().st_uid
    assert not (STATE / (plan["id"] + ".backup")).exists()
    assert reserve.prove("candidate") and reserve.prove("login")
    expect(reserve.request("rollback", plan), "rolled_back")
    assert not os.path.lexists(TARGET)
    assert reserve.prove("login")
    assert not reserve.prove("candidate")


def late_edit(client):
    plan = client.prepare()
    # Deliberately insert an uncooperative edit *after* the final version
    # check. Linux renameat2 has no compare-and-swap by file version.
    with pause_apply(client, plan, "pause_at_exchange") as applying:
        edit_target()
        foreign = file_state()
    expect(applying.result(), "unknown")
    displaced = file_state(STATE / (plan["id"] + ".candidate"))
    assert displaced.contents == foreign.contents and displaced.version[:2] == foreign.version[:2]
    installed = file_state()
    expect(client.request("rollback", plan), "unknown")
    expect(client.request("apply", client.prepare("other")), "busy")
    assert file_state() == installed


def tampered_backup(client):
    plan = client.prepare()
    expect(client.request("apply", plan), "pending")
    installed = file_state()
    (STATE / (plan["id"] + ".backup")).write_bytes(b"damaged\n")
    expect(client.request("rollback", plan), "unknown")
    expect(client.request("status", plan), "unknown")
    assert file_state() == installed


def lost_journal(client):
    plan = client.prepare()
    expect(client.request("apply", plan), "pending")
    installed = file_state()
    journal = STATE / "journal.json"
    alternative = client.prepare("other")
    journal.unlink()
    for data in (None, b"{}", b"{broken"):
        if data is not None:
            journal.write_bytes(data)
            os.chown(journal, STATE.stat().st_uid, STATE.stat().st_gid)
        expect(client.request("status", plan), "unknown")
        expect(client.request("apply", alternative), "unknown")
        assert file_state() == installed


def expired_contender(client):
    winner = client.prepare()
    peer = type(client)()
    other = peer.prepare("other")
    with pause_apply(client, winner) as applying:
        expect(peer.request("apply", other), "busy")
    expect(applying.result(), "pending")
    peer.previews[other["id"]]["deadline"] = 0
    before = peer.count
    expect(peer.request("apply", other), "rejected")
    assert peer.count == before
    # Changing the line under an old ID must also fail on a fresh client.
    modified = dict(winner, line=other["line"])
    expect(type(client)().recover(modified), "rejected")
    expect(client.request("rollback", winner), "rolled_back")


def candidate_denied(client):
    revoked = Path("/fixture-data/revoked")
    plan = client.prepare()
    expect(client.request("apply", plan), "pending")
    installed = file_state()
    try:
        # Keep the authorized_keys row intact. The server independently
        # denies this key, so presence alone must never pass verification.
        revoked.write_text(plan["line"] + "\n")
        expect(client.commit(plan), "rejected")
        expect(client.attempts[-1], dict(action="prove", key="candidate", result="denied"))
        expect(client.request("status", plan), "pending")
        assert file_state() == installed
        expect(client.request("rollback", plan), "rolled_back")
        assert client.prove("login")
    finally:
        revoked.write_bytes(b"")


def reject_hardlink_and_attributes(client):
    for change in ("hardlink", "attribute"):
        client.reset()
        plan = client.prepare()
        if change == "hardlink":
            os.link(TARGET, TARGET.with_name("another-name"))
        else:
            os.setxattr(TARGET, "user.fixture", b"do not discard")
        before = file_state()
        expect(client.request("apply", plan), "rejected")
        assert file_state() == before


def interrupted_staging(client):
    original = file_state()
    plan = client.prepare()
    expect(client.request("apply", plan, "during_staging"), "lost")
    before = client.count
    expect(client.request("apply", plan), "rejected")
    assert client.count == before, "uncertain plan restarted without a status check"
    expect(client.request("status", plan), "staging")
    expect(client.request("apply", plan), "staging")
    expect(client.request("rollback", plan), "rolled_back")
    assert file_state() == original


def edit_after_commit(client):
    plan = client.prepare()
    expect(client.request("apply", plan), "pending")
    expect(client.commit(plan, "after_commit"), "lost")
    edit_target()
    edited = file_state()
    fresh = type(client)()
    expect(fresh.recover(plan), "committed_changed")
    expect(fresh.commit(plan), "committed_changed")
    expect(fresh.request("rollback", plan), "committed_changed")
    assert file_state() == edited


def run(client):
    for scenario in (rollback_interruptions, lost_transport, new_file, late_edit,
                     tampered_backup, expired_contender, lost_journal,
                     reject_hardlink_and_attributes, interrupted_staging, edit_after_commit,
                     candidate_denied):
        client.reset()
        print(f"Running {scenario.__name__}", flush=True)
        scenario(client)
