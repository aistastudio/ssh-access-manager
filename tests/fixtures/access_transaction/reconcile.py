"""ST-3.1i. Restart the disposable controller and reconcile without resubmitting."""
from concurrent.futures import ThreadPoolExecutor
import os
from pathlib import Path
import secrets
import shutil
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).parent))
from backup_catalog import Catalog, read_evidence, RETENTION
from backups import START, approval, assert_not_dispatched, evidence, inspect, logged_probes
from backups import refused, remove, restore, test_args
from coord_tls import client, issue
from coordinated import coordinator
from managed import authority
from reconcile_service import DENIED
from restart import image, process, receive, rpc, send, test_binary
from trust import BLOCKED
from typed import MARKER

CLIENT = "audit::typed_fixture::reconcile_client"


def interrupt(guest, binary, db, witness, after):
    """Prepare a real interrupted ST-3.1h batch, then drop the writer objects."""
    with authority(db, create=True):
        pass
    catalog = Catalog.create(db)
    owners = ["left", "right"] if after else ["left", "right", "left"]
    plans = [restore(guest, binary, db, catalog, owner, START + i)
             for i, owner in enumerate(owners)]
    ids = [p["id"] for p in plans]
    now = START + RETENTION + len(plans)
    catalog.seal(witness)
    view = catalog.preview(plans[0]["context"], now)
    assert [row["plan"]["id"] for row in view["items"]] == ids
    inspect(guest, view)
    shutil.copyfile(db, db.with_suffix(".old"))
    decisions = []
    interrupted = []
    with approval(binary, view) as gate, logged_probes(guest, binary) as transport:
        assert gate

        def step(item, index):
            if after:
                remove(guest, transport, gate, view, item, index, decisions)
                if index == 0:
                    return
                # The guest deleted the file, but the reply never reached
                # the durable catalog. A later absence is insufficient proof.
            else:
                # The guest asked for permission but never received it. Close
                # the exchange negatively and drop the reply to the catalog.
                query = evidence(item["plan"], item["terminal"], view["head"])
                reply = transport(guest, "remove_backup", **query, identity=item["identity"])
                assert reply["confirm"]["id"] == ids[index]
                send(guest, {})
                assert receive(guest) == BLOCKED
            interrupted.append(index)
            raise ConnectionError("Simulated lost reply")

        with refused():
            catalog.apply(view, now, step)
    assert interrupted == ([1] if after else [0])
    assert decisions == ([{"approved": True}] * 2 if after else [])
    assert rpc(guest, "inventory") == ([] if after else sorted(ids))
    if not after:
        catalog.hold(ids[1], True)
        item = view["items"][2]
        query = evidence(item["plan"], item["terminal"], view["head"])
        assert rpc(guest, "substitute_backup", **query, identity=item["identity"]) == {"substituted": True}
    assert_not_dispatched(Catalog(db, witness=witness), view, now)
    return ids


def ask(tls, port, owner, request):
    with client(tls, port, owner) as channel:
        channel.send(request)
        return channel.receive()


def report(binary, tls, port, owner, mode="unlock", *, replay=None):
    env = dict(os.environ, SSH_ACCESS_TYPED_FIXTURE="1")
    with process(test_args(binary, CLIENT), env=env) as rust:
        send(rust, dict(owner=owner, mode=mode))
        request = receive(rust, MARKER)
        if mode == "locked":
            assert request == DENIED
            return DENIED, None
        assert request["action"] == "observe"
        reply = ask(tls, port, owner, request)
        send(rust, reply if replay is None else replay)
        return receive(rust, MARKER), reply


def expect_rows(result, expected):
    assert set(result) == {"items", "write"} and result["write"] is False
    rows = result["items"]
    assert [(r["id"], r["status"], r["held"], r["observation"], r["result"], r["reason"])
            for r in rows] == expected, rows
    labels = {"confirmed": "Подтверждено", "unknown": "Неизвестно",
              "intervention": "Нужна проверка"}
    observations = {"absent": "файла нет", "present": "файл совпадает", "changed": "файл изменён"}
    for row in rows:
        assert row["action_ru"] and row["action_en"]
        print(f'  {row["id"][:8]} · {labels[row["result"]]} · {observations[row["observation"]]}')
        print(f'    {row["action_ru"]}')
        print(f'    {row["result"].capitalize()} · {row["observation"]} · {row["action_en"]}')


def exercise(guest, binary, directory, after):
    db = directory / "authority.db"
    witness = directory / "anchor" / "version"
    witness.parent.mkdir()
    tls = directory / "tls"
    tls.mkdir()
    issue(tls)
    ids = interrupt(guest, binary, db, witness, after)
    print("Interrupted", "after" if after else "before", "removal")
    snapshot = rpc(guest, "witness")
    assert "digest" in snapshot
    state = db.read_bytes(), witness.read_bytes()
    assert rpc(guest, "restart_reader") == {"reader": True}
    assert rpc(guest, "witness") == snapshot
    # The replacement guest controller has no write or SSH command surface.
    for action in ("apply", "rolled_back", "remove_backup", "substitute_backup", "review"):
        assert rpc(guest, action) == BLOCKED
    if not after:
        saved = read_evidence(db, witness, "left")
        first = saved["items"][0]
        query = evidence(first["plan"], first["terminal"], saved["head"])
        query["identity"] = first["identity"]
        assert query["plan"]["id"] == ids[0]
        assert rpc(guest, "observe_backup", **query) == {"observation": "present"}
        assert rpc(guest, "remove_backup", **query) == BLOCKED
        for field in ("anchor", "terminal"):
            stale = dict(query, **{field: first["plan"]["base"]})
            assert rpc(guest, "observe_backup", **stale) == BLOCKED
        assert rpc(guest, "witness") == snapshot

    with coordinator(guest, directory, binary, read_backups=True, crash=True) as port:
        assert report(binary, tls, port, "left", "locked")[0] == DENIED
        assert report(binary, tls, port, "right", "relock")[0] == DENIED
        for extra in ({"owner": "right"}, {"id": ids[1]}, {"action": "remove_backup"}):
            message = dict(action="observe", nonce=secrets.token_hex(16))
            message.update(extra)
            assert ask(tls, port, "left", message) == DENIED
        with ThreadPoolExecutor(max_workers=2) as pool:
            (left, previous), (right, _) = pool.map(
                lambda owner: report(binary, tls, port, owner), ("left", "right"))
        if after:
            expect_rows(left, [(ids[0], "removed", False, "absent", "confirmed", "acknowledged_removal")])
            expect_rows(right, [(ids[1], "unknown", False, "absent", "unknown", "unknown_absent")])
        else:
            expect_rows(left, [(ids[0], "unknown", False, "present", "unknown", "unknown_present"),
                               (ids[2], "pending", False, "changed", "intervention", "identity_changed")])
            expect_rows(right, [(ids[1], "pending", True, "present", "intervention", "hold")])

    assert rpc(guest, "witness") == snapshot
    assert rpc(guest, "restart_reader") == {"reader": True}
    assert rpc(guest, "witness") == snapshot
    with coordinator(guest, directory, binary, read_backups=True) as port:
        assert report(binary, tls, port, "left", replay=previous)[0] == DENIED
        assert report(binary, tls, port, "left")[0] == left
        assert report(binary, tls, port, "right")[0] == right
    assert (db.read_bytes(), witness.read_bytes()) == state
    assert rpc(guest, "witness") == snapshot
    print("PASS two authenticated owners, AppLock, stable read-only reports after restart, replay refused")

    shutil.copyfile(db.with_suffix(".old"), db)
    stale = db.read_bytes()
    with coordinator(guest, directory, binary, read_backups=True) as port:
        for owner in ("left", "right"):
            assert report(binary, tls, port, owner) == (DENIED, DENIED)
    assert db.read_bytes() == stale and witness.read_bytes() == state[1]
    assert rpc(guest, "witness") == snapshot
    print("PASS restored catalog refused without changing the witness, catalog or guest")


if __name__ == "__main__":
    suites = sys.argv[1:] or ["bookworm", "trixie"]
    if not __debug__ or not set(suites) <= {"bookworm", "trixie"}:
        raise SystemExit("Run without -O and use bookworm or trixie")
    binary = test_binary()
    for suite in suites:
        print("Reconciliation fixture", suite)
        args = ["docker", "run", "--rm", "--init", "--network", "none", "-i",
                "-e", "ACCESS_MANAGED_LAB=1", "-e", "ACCESS_BACKUP_LAB=1",
                "-e", "ACCESS_RECONCILE_LAB=1", "--entrypoint", "/bin/bash",
                image(suite, managed=True, backups=True, reconcile=True), "start.sh"]
        for after in (True, False):
            with tempfile.TemporaryDirectory(prefix="access-reconcile-") as tmp, process(args) as guest:
                exercise(guest, binary, Path(tmp).resolve(), after)
