"""One disposable ST-3.1g coordinator. Only it can use the offline guest pipe."""
import os
from pathlib import Path
import re
import secrets
import sys
import threading
from types import SimpleNamespace

sys.path.insert(0, str(Path(__file__).parent))
from coord_store import check_plan, Refused, Store
from coord_tls import ChannelClosed, FrameError, server
from restart import process, receive, rpc, send
from trust import advance, BLOCKED
from typed import event, MARKER


def require(condition):
    if not condition:
        raise Refused("Unexpected transition")


def verify(binary, frame, state, challenge, owner):
    require(set(frame) == {"action", "context", "base", "reference", "created_at_ms"})
    plan = {key: frame[key] for key in ("context", "reference", "base")}
    check_plan(owner, plan, state["context"], state["head"])
    require(type(frame["created_at_ms"]) is int and 0 <= frame["created_at_ms"] < 2 ** 64)
    args = [binary, "--ignored", "--exact", "audit::typed_fixture::verify_dispatch",
            "--nocapture", "--test-threads=1"]
    with process(args, env=dict(os.environ, SSH_ACCESS_TYPED_FIXTURE="1")) as verifier:
        send(verifier, dict(plan=plan, created_at_ms=frame["created_at_ms"],
                            context=state["context"], base=state["head"], coordinated=challenge))
        require(receive(verifier, MARKER).get("valid") is True)
    return plan


def guest_call(guest, channel, action, **args):
    """Return a negative acknowledgement to the guest even if TLS goes away."""
    send(guest, dict(action=action, **args))
    while True:
        reply = receive(guest)
        if "probe" not in reply:
            require(reply != BLOCKED)
            return reply
        for key in ("logged", "continue"):
            try:
                step = secrets.token_hex(16)
                channel.send(dict(reply, proof_step=step))
                ack = channel.receive()
                require(ack.pop("proof_step", None) == step)
                require(set(ack) == {key} and ack[key] is True)
            except (ChannelClosed, FrameError, Refused):
                send(guest, {key: False})
                require(receive(guest) == BLOCKED)
                raise
            send(guest, ack)
            if key == "logged":
                reply = receive(guest)
                require(type(reply.get("verified")) is bool)


class Coordinator:
    def __init__(self, store, guest, binary):
        self.store = store
        self.guest = guest
        self.binary = binary
        # The guest has one request stream. SQLite and the witness separately
        # arbitrate durable ownership, including across service restarts.
        self.pipe = threading.Lock()

    def handle(self, owner, channel):
        try:
            self.session(owner, channel)
        except Refused:
            channel.send(BLOCKED)

    def session(self, owner, channel):
        state = self.store.read()
        active = state["active"]
        challenge = secrets.token_hex(32)
        if active:
            require(active["owner"] == owner and active["stage"] == "pending_apply")
        base = active["plan"]["base"] if active else state["head"]
        channel.send(dict(context=state["context"], base=base, coordinated=challenge))
        if active:
            self.observe(channel, state)
            return
        for _ in range(2):
            require(channel.receive() == {"action": "review"})
            with self.pipe:
                require(self.store.read() == state)
                ctx = guest_call(self.guest, channel, "review")
                require(ctx == state["context"])
            channel.send({"reply": dict(context=ctx, base=base)})

        frame = channel.receive()
        require(frame.get("action") == "dispatch")
        with self.pipe:
            require(self.store.read() == state)
            require(rpc(self.guest, "context") == state["context"])
            plan = verify(self.binary, frame, state, challenge, owner)
            reservation = event(plan)
            self.store.claim(owner, plan)
            try:
                head = guest_call(self.guest, channel, "reserve", plan=plan,
                                  anchor=base, event=reservation)
                require(head == advance(base, reservation))
                self.store.reserved(owner, plan, head)
                result = guest_call(self.guest, channel, "apply", plan=plan,
                                    anchor=head, event=reservation)
                require(result == {"state": "applied"})
            except Refused:
                # Once claimed, even a failed check must leave an unknown
                # outcome. BLOCKED is reserved for definite pre-claim refusal.
                return
            # Fault injection: close this connection without delivering the
            # result. There is deliberately no resume or write-retry route.

    def observe(self, channel, state):
        plan = state["active"]["plan"]
        frame = channel.receive()
        require(set(frame) == {"action", "reference", "session"})
        require(frame["action"] == "pending" and frame["reference"] == plan["reference"])
        require(isinstance(frame["session"], str) and re.fullmatch("[0-9a-f]{32}", frame["session"]))
        reservation = event(plan)
        require(state["head"] == advance(plan["base"], reservation))
        with self.pipe:
            require(self.store.read() == state)
            reply = guest_call(self.guest, channel, "pending", plan=plan, event=reservation,
                               anchor=state["head"], session=frame["session"])
        channel.send({"reply": reply})
        require(channel.receive() == {"action": "reload"})
        with self.pipe:
            require(self.store.read() == state)
            ctx = rpc(self.guest, "context")
            require(ctx == state["context"])
        channel.send({"reply": dict(context=ctx, base=plan["base"])})


def serve(directory, binary, writer, reader):
    guest = SimpleNamespace(stdin=os.fdopen(int(writer), "wb", buffering=0),
                            stdout=os.fdopen(int(reader), "rb", buffering=0))
    store = Store(directory / "coordinator.db", directory / "anchor" / "version")
    service = Coordinator(store, guest, binary)
    with server(directory / "tls", service.handle) as port:
        print(port, flush=True)
        sys.stdin.buffer.read(1)


if __name__ == "__main__":
    if not __debug__ or os.environ.get("SSH_ACCESS_COORDINATOR_FIXTURE") != "1":
        raise SystemExit("Use scripts/test-access-coordinated.sh")
    serve(Path(sys.argv[1]), *sys.argv[2:])
