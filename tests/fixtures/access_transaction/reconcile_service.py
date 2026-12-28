"""Read-only mTLS endpoint for the disposable backup reconciliation lab."""
import os
from pathlib import Path
import re
import select
import sys
import threading
import time
from types import SimpleNamespace

sys.path.insert(0, str(Path(__file__).parent))
from backup_catalog import read_evidence, Refused
from backups import evidence
from coord_tls import decode_frame, server
from restart import send
from trust import encode

DENIED = {"blocked": True}
GUEST_TIMEOUT = 10


def rpc(guest, action, **args):
    """Exactly one outstanding request. A partial reply must not stall the reader."""
    send(guest, dict(action=action, **args))
    deadline = time.monotonic() + GUEST_TIMEOUT
    data = bytearray()
    while len(data) < 16384:
        remaining = deadline - time.monotonic()
        if remaining <= 0 or not select.select([guest.stdout], [], [], remaining)[0]:
            raise TimeoutError("Guest reply timed out")
        chunk = os.read(guest.stdout.fileno(), 16384 - len(data))
        if not chunk:
            break
        data.extend(chunk)
        if b"\n" in chunk:
            if data.index(b"\n") != len(data) - 1:
                raise ValueError("Unexpected trailing frame")
            return decode_frame(data[:-1])
    raise ValueError("Incomplete or oversized guest reply")


class Reader:
    def __init__(self, directory, guest):
        self.catalog = directory / "authority.db"
        self.anchor = directory / "anchor" / "version"
        self.guest = guest
        self.lock = threading.Lock()
        self.offline = False

    def snapshot(self):
        reply = rpc(self.guest, "witness")
        if (type(reply) is not dict or set(reply) != {"digest"} or not isinstance(reply["digest"], str)
                or not re.fullmatch("[a-f0-9]{64}", reply["digest"])):
            raise Refused("Unverified guest")
        return reply["digest"]

    def inspect(self, owner, nonce):
        # The authenticated client can ask only for its own rows. The
        # certificate determines the owner. No path or plan comes from TLS.
        saved = read_evidence(self.catalog, self.anchor, owner)
        before = self.snapshot()
        items = []
        for record in saved["items"]:
            plan = record["plan"]
            if plan["client"] != owner:
                raise Refused("Unexpected owner")
            proof = evidence(plan, record["terminal"], saved["head"])
            reply = rpc(self.guest, "observe_backup", **proof, identity=record["identity"])
            if (type(reply) is not dict or set(reply) != {"observation"}
                    or reply["observation"] not in ("present", "absent", "changed")):
                raise Refused("Unverified observation")
            items.append(dict(id=plan["id"], status=record["status"], held=record["held"],
                              observation=reply["observation"]))
        if (not items or self.snapshot() != before
                or encode(saved) != encode(read_evidence(self.catalog, self.anchor, owner))):
            raise Refused("Evidence changed while reading")
        return dict(owner=owner, nonce=nonce, items=items)

    def handle(self, owner, channel):
        request = channel.receive()
        nonce = request.get("nonce") if type(request) is dict else None
        if (not isinstance(nonce, str) or not re.fullmatch("[0-9a-f]{32}", nonce)
                or set(request) != {"action", "nonce"} or request["action"] != "observe"):
            channel.send(DENIED)
            return
        with self.lock:
            reply = DENIED
            if not self.offline:
                try:
                    reply = self.inspect(owner, nonce)
                except Refused:
                    pass
                except (OSError, RuntimeError, ValueError):
                    # An interrupted guest exchange can leave an unread reply
                    # in the pipe. Never use that stream for another request.
                    self.offline = True
        channel.send(reply)


def serve(directory, writer, reader):
    guest = SimpleNamespace(stdin=os.fdopen(int(writer), "wb", buffering=0),
                            stdout=os.fdopen(int(reader), "rb", buffering=0))
    with server(directory / "tls", Reader(directory, guest).handle) as port:
        print(port, flush=True)
        sys.stdin.buffer.read(1)


if __name__ == "__main__":
    if not __debug__ or os.environ.get("SSH_ACCESS_COORDINATOR_FIXTURE") != "1":
        raise SystemExit("Use scripts/test-access-reconcile.sh")
    serve(Path(sys.argv[1]), *sys.argv[3:])
