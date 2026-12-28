"""JSON lines coordinator for the Rust recovery acceptance case."""
import base64
import hashlib
import json
import os
from pathlib import Path
import re
import sys
import subprocess


LAB = Path("/opt/access-lab")
DIGEST = re.compile(r"[0-9a-f]{64}")
REQUEST_LIMIT = 16384


def fingerprint(data, name):
    blob = base64.b64decode((data / (name + ".pub")).read_bytes().split()[1], validate=True)
    digest = hashlib.sha256(blob).digest()
    return "SHA256:" + base64.b64encode(digest).decode("ascii").rstrip("=")


class Bridge:
    def __init__(self, driver, edit_target):
        self.driver = driver
        self.edit_target = edit_target
        self.client = driver.Client()
        self.plan = None
        self.committed = False

    def fingerprints(self):
        data = self.driver.DATA
        return {
            "pin": fingerprint(data, "host"),
            "login": fingerprint(data, "login"),
            "candidate": fingerprint(data, "candidate"),
        }

    def start(self, plan_id, digest):
        if (self.plan is None or self.plan["id"] != plan_id or "rust_digest" in self.plan
                or not isinstance(digest, str) or not DIGEST.fullmatch(digest)):
            return {"status": "rejected"}
        self.plan["rust_digest"] = digest
        self.client.previews[plan_id]["digest"] = self.driver.digest(self.plan)
        return {"status": self.client.request("apply", self.plan, "disconnect")}

    def status(self, plan_id, digest, session):
        client = self.driver.Client()
        request = {"action": "receipt_status", "id": plan_id, "digest": digest}
        try:
            result = client._exchange("login", request, session)
        except (OSError, RuntimeError, subprocess.TimeoutExpired):
            return {"status": "unknown"}
        assert [(a["action"], a["key"]) for a in client.attempts] == [("receipt_status", "login")]
        return result if isinstance(result, dict) else {"status": "unknown"}

    def proof(self, sessions, drop_candidate):
        client = self.driver.Client()
        result = {}
        for key, nonce in zip(("login", "candidate"), sessions, strict=True):
            try:
                verified = client.prove(key, nonce, disconnect=drop_candidate and key == "candidate")
            except (OSError, RuntimeError, subprocess.TimeoutExpired):
                # Failure to obtain a proof leaves the journal evidence intact.
                verified = False
            result[key] = fingerprint(self.driver.DATA, key) if verified else None
            result[key + "_session"] = client.last_proof_nonce if verified else None
        assert [(a["action"], a["key"]) for a in client.attempts] == [
            ("prove", "login"), ("prove", "candidate")
        ]
        return result

    def run(self, request):
        if request == {"action": "prepare"}:
            if self.plan is not None:
                return {"status": "rejected"}
            self.plan = self.client.prepare()
            return {
                "id": self.plan["id"],
                "snapshot": self.plan["snapshot"],
                **self.fingerprints(),
            }
        if request == {"action": "context"}:
            return {"host": "127.0.0.1", "port": self.client.port, "user": "tester", **self.fingerprints()}
        if request == {"action": "recheck"} and self.plan is not None:
            snapshot = self.client._exchange("login", {"action": "preview", "line": self.plan["line"]})
            return {"snapshot": snapshot}
        if request == {"action": "commit"} and self.plan is not None and "rust_digest" in self.plan:
            status = self.client.commit(self.plan)
            self.committed = self.committed or status == "committed"
            return {"status": status}
        if request == {"action": "metadata"} and self.committed:
            self.driver.TARGET.chmod(0o640)
            return {"status": "edited"}
        if request == {"action": "edit"} and self.committed:
            self.edit_target()
            return {"status": "edited"}
        if isinstance(request, dict) and request.get("action") == "proof":
            assert self.plan and "rust_digest" in self.plan, "premature proof request"
            return self.proof(request["sessions"], request.get("drop_candidate", False))
        if isinstance(request, dict) and set(request) == {"action", "id", "digest", "session"}:
            if request["action"] == "status":
                return self.status(request["id"], request["digest"], request["session"])
        if request == {"action": "witness"}:
            return {"digest": self.client.witness()}
        if isinstance(request, dict) and set(request) == {"action", "id", "digest"}:
            if request["action"] == "start":
                return self.start(request["id"], request["digest"])
        return {"status": "rejected"}


def main():
    if Path(__file__).parent != LAB:
        raise SystemExit("Requires the isolated test container")
    sys.path.insert(0, str(LAB))
    import access_preview
    import driver
    from scenarios import edit_target

    driver.require_fixture()
    if any(os.path.lexists(path) for path in (driver.SSH, driver.JOURNAL)):
        raise SystemExit("Recovery fixture already initialized")
    bridge = Bridge(driver, edit_target)
    bridge.client.reset()
    if os.environ.get("ACCESS_TRUST_LAB") == "1":
        from trust_fixture import TrustLab
        bridge = TrustLab(bridge)
    while raw := sys.stdin.buffer.readline(REQUEST_LIMIT + 1):
        if len(raw) > REQUEST_LIMIT:
            raise SystemExit("Recovery request too large")
        try:
            request = json.loads(raw, object_pairs_hook=access_preview.unique_fields)
        except ValueError:
            response = {"status": "rejected"}
        else:
            response = bridge.run(request)
        print(json.dumps(response, allow_nan=False, separators=(",", ":")), flush=True)


if __name__ == "__main__":
    main()
