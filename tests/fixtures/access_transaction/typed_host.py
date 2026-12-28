"""ST-3.1f guest. The trust boundary is the isolated lab control pipe."""
import json
import re
import sys

# The lab controller is the entry point, with its guarded imports initialized.
from __main__ import Host, digest, files, ledger, registrar


class LoggedHost(Host):
    def probe(self, stage, key, *, reserve=False, nonce=None):
        if stage == "setup":
            return super().probe(stage, key, reserve=reserve)
        # Never launch a login until the Rust client has persisted the attempt.
        print(json.dumps({"probe": stage, "port": 2223 if reserve else 2222}), flush=True)
        if json.loads(sys.stdin.buffer.readline(64)).get("logged") is not True:
            raise ValueError("Missing connection history")
        verified = super().probe(stage, key, reserve=reserve, nonce=nonce)
        print(json.dumps({"verified": verified}), flush=True)
        if json.loads(sys.stdin.buffer.readline(64)).get("continue") is not True:
            raise ValueError("Session changed during proof")
        return verified


class TypedHost(LoggedHost):
    def check(self, request):
        plan = request["plan"]
        ref = plan["reference"]
        if (set(plan) != {"context", "base", "reference"} or plan["context"] != self.context
                or self.current() != self.context or set(ref) != {"id", "digest"}
                or not re.fullmatch("[a-f0-9]{32}", ref["id"])
                or not re.fullmatch("[a-f0-9]{64}", ref["digest"])):
            raise ValueError("Changed typed plan")
        event = dict(id=ref["id"], plan=ref["digest"], phase="reserved", binding=digest(plan))
        if request["event"] != event:
            raise ValueError("Changed reservation")
        return plan, event

    def execute(self, request):
        action = request["action"]
        if action in ("review", "witness", "attempts", "reserve", "apply"):
            return super().execute(request)
        if action == "context":
            return self.current()
        if action != "pending":
            raise ValueError("Unsupported typed operation")
        plan, event = self.check(request)
        anchor = request["anchor"]
        if anchor != ledger._advance(plan["base"], event):
            raise ValueError("Unexpected reservation version")
        nonce = request["session"]
        if not self.probe("pending", "login", nonce=nonce) or self.client.last_proof_nonce != nonce:
            raise ValueError("Unverified status session")
        registrar(lambda: ledger.require_reservation(anchor, event))
        state = files.inspect(event, self.context["before"], self.context["after"])
        if state != "applied" or self.current() != self.context:
            raise ValueError("Unexpected file or policy")
        return dict(reference=plan["reference"], status="pending", session=nonce,
                    content=files.snapshot())
