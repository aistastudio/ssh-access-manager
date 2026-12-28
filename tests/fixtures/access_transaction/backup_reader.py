"""Read-only backup observations after the disposable controller restarts."""

from __main__ import check_review, current_context, files, ledger, registrar, restart_reader, witness


EVIDENCE_FIELDS = {"action", "plan", "terminal", "anchor", "event", "identity"}


class BackupReader:
    def __init__(self, client):
        self.client = client

    def execute(self, request):
        if request == {"action": "restart_reader"}:
            return restart_reader()
        if request == {"action": "witness"}:
            return {"digest": witness(self.client)}
        if (type(request) is not dict or set(request) != EVIDENCE_FIELDS
                or request["action"] != "observe_backup"):
            raise ValueError("Unsupported backup reader request")

        original = (self.client.line("login") + "\n").encode()
        context = current_context(self.client, original)
        plan, event = check_review(request, context)
        registrar(lambda: ledger.require_rollback(request["anchor"], plan["base"], event,
                                                  request["terminal"], read_only=True))
        return {"observation": files.observe_backup(event, context["before"], request["identity"])}
