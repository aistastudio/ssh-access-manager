"""Restricted backup checks for the disposable managed-file controller."""
import json
import secrets
import sys

from __main__ import BACKUPS, TARGET, digest, files, ledger, registrar, require_reconcile, restart_reader
from typed_host import LoggedHost


class BackupHost(LoggedHost):
    def __init__(self):
        super().__init__()
        self.captured = {}

    def restored(self, request):
        plan, event = self.check(request)
        anchor, terminal = request["anchor"], request["terminal"]
        registrar(lambda: ledger.require_rollback(anchor, plan["base"], event, terminal))
        identity = files.backup_identity(event, self.original_version)
        if (self.captured.get(plan["id"]) != (event, identity)
                or files.snapshot() != self.original_version or TARGET.read_bytes() != self.original):
            raise ValueError("Unverified restoration")
        return event, identity

    def execute(self, request):
        action = request["action"]
        if action == "restart_reader":
            if request != {"action": action}:
                raise ValueError("Invalid reader restart")
            return restart_reader()
        if action == "substitute_backup":
            require_reconcile()
            from backup_reader import EVIDENCE_FIELDS
            if set(request) != EVIDENCE_FIELDS:
                raise ValueError("Invalid backup evidence")
            event, _ = self.restored(request)
            files.substitute_backup(event, self.original_version, request["identity"])
            return {"substituted": True}
        if action == "inventory":
            return sorted(p.name for p in BACKUPS.iterdir())
        if action == "apply":
            result = super().execute(request)
            event = request["event"]
            if result != {"state": "applied"} or event["id"] in self.captured:
                raise ValueError("Unexpected apply result")
            identity = files.backup_identity(event, self.original_version)
            self.captured[event["id"]] = (event, identity)
            return result
        if action == "rolled_back":
            plan, event = self.check(request)
            if self.captured.get(plan["id"]) != (event, files.backup_identity(event, self.original_version)):
                raise ValueError("Backup changed before rollback")
            if not self.probe("rolled_back", "other", reserve=True):
                raise ValueError("No emergency access before rollback")
            result = super().execute(request)
            self.restored(dict(request, anchor=result, terminal=result))
            return result
        if action not in ("inspect_backup", "remove_backup", "guard_cases"):
            return super().execute(request)

        event, identity = self.restored(request)
        if action == "inspect_backup":
            return identity
        if action == "guard_cases":
            from backup_guard_cases import exercise_backup_guards
            exercise_backup_guards(event, self.original_version)
            return {"checked": True}

        if digest(identity) != digest(request["identity"]):
            raise ValueError("Unexpected backup revision")
        if not self.probe("cleanup", "other", reserve=True):
            raise ValueError("Independent login unavailable")
        # Only the trusted test controller can answer on this pipe. The host
        # must receive a fresh decision from the still-live AppLock process.
        challenge = dict(id=event["id"], nonce=secrets.token_hex(16), binding=digest(request))
        print(json.dumps({"confirm": challenge}), flush=True)
        if json.loads(sys.stdin.buffer.readline(256)) != challenge:
            raise ValueError("Missing approval")
        self.restored(request)
        files.remove_backup(event, self.original_version, identity)
        if files.snapshot() != self.original_version:
            raise ValueError("Changed live access")
        return {"removed": event["id"]}
