import type { AccessAudit, AccessSnapshot } from "./audit";
import type { MessageKey } from "../i18n";
import { assessPermissions, auditFindings } from "./auditFindings.ts";
import { matrixPrivileges, reportPrivileges } from "./privileges.ts";
import { extraCoverage } from "./keyFiles.ts";
import { loginPath } from "./loginPath.ts";
import { visibleComparisonChanges } from "./loginRuleChanges.ts";
import { hasAddressDifferences } from "./addressProbe.ts";
import { matrixSessionGroupChanges, reportSessionGroupChanges } from "./sessionGroupChanges.ts";
import { journalHasEvidence, journalSummary } from "./sshJournal.ts";

export const reviewTopics = ["login", "account", "keys", "changes", "sessions"] as const;
export type ReviewTopic = typeof reviewTopics[number];
type AdviceId = { [K in MessageKey]: K extends `review.title.${infer Id}`
  ? `review.hint.${Id}` extends MessageKey ? Id : never : never }[MessageKey];

export interface Advice {
  id: AdviceId;
  topic: ReviewTopic;
  detail?: string | number;
  kind: "attention" | "change" | "gap" | "info";
}

// The first item also appears in the profile list. Keep confirmed findings and
// comparable changes ahead of gaps. A missing observation never means success.
export function reviewSummary(snapshot: AccessAudit | AccessSnapshot): Advice[] {
  const { report, comparison } = snapshot;
  const findings = new Set(auditFindings(report).map(f => f.label));
  const groups = "previous_ms" in snapshot
    ? reportSessionGroupChanges(snapshot.report, snapshot.group_changes)
    : matrixSessionGroupChanges(snapshot);
  const privileges = "previous_ms" in snapshot ? reportPrivileges(snapshot.report) : matrixPrivileges(snapshot);
  const journal = "previous_ms" in snapshot
    ? snapshot.report.ssh_journal && journalSummary(snapshot.report.ssh_journal)
    : snapshot.journal_summary;
  const changes = visibleComparisonChanges(comparison);
  const path = loginPath(report);
  const results: Advice[] = [];
  function add(id: AdviceId, topic: ReviewTopic, kind: Advice["kind"], detail?: string | number) {
    results.push({ id, topic, kind, detail });
  }

  const { risky, unknown } = assessPermissions(report);
  if (risky.length) add("permissions", "keys", "attention", risky.map(p => p.path).join(", "));
  if (groups?.uidChanged) add("uid", "account", "change");
  if (findings.has("audit.finding.emptyPasswords")) add("emptyPasswords", "login", "attention");
  if (findings.has("audit.finding.strictModesOff")) add("strict", "login", "attention");
  if (snapshot.comparable && !snapshot.coverage_lost) {
    if (snapshot.added.length) add("added", "changes", "change", snapshot.added.length);
    if (snapshot.removed.length) add("removed", "changes", "change", snapshot.removed.length);
    if (snapshot.option_changes?.length) add("options", "changes", "change");
  }
  if (changes.some(c => c.after !== null)) add("policyChange", "changes", "change");
  if (groups?.changed && !groups.uidChanged) add("groups", "account", "change");
  if (report.accounts?.status !== "unavailable" && report.accounts?.users.some(user => user.uid === 0 && user.name !== "root"))
    add("extraRoot", "account", "attention");
  if (findings.has("audit.finding.privileged")) add("privileged", "account", "attention");
  else if (privileges?.adminGroup || privileges?.dockerGroup || privileges?.rootGroup || privileges?.gidZero)
    add("adminGroup", "account", "attention");
  if (findings.has("audit.finding.passwordOnly")) add("password", "login", "attention");
  if (report.root_policy?.permit_root_login === "yes") add("root", "login", "attention");
  if (path.status === "blocked" && path.steps.some(s => s.check === "rules" && s.state === "blocked"))
    add("rules", "login", "attention");
  if (findings.has("audit.finding.standardExcluded")) add("excluded", "login", "attention");
  else if (path.status === "blocked" && path.steps.some(s => s.check === "method" && s.state === "blocked"))
    add("method", "login", "attention");
  else if (report.keys_state === "missing" || (report.keys_state === "ok" && !report.keys.length))
    add(report.keys_state === "missing" ? "missingFile" : "noKeys", "keys", "info");
  else if (path.status === "blocked" && path.steps.some(s => s.reason === "caOnly"))
    add("ca", "keys", "info");
  if (journal && journalHasEvidence(journal.status) && journal.failed) add("failed", "sessions", "attention", journal.failed);
  if (hasAddressDifferences(report)) add("address", "login", "info");

  if (snapshot.coverage_lost || comparison?.policy_lost || changes.some(c => c.after === null))
    add("lost", "changes", "gap");
  if (report.accounts && (report.accounts.status !== "read" || report.accounts.groups_status !== "read"))
    add("accounts", "account", "gap");
  if (report.root_policy?.source === "unavailable") add("rootMissing", "login", "gap");
  if (report.address_probe && report.address_probe.status !== "ok") add("addressMissing", "login", "gap");
  if (extraCoverage(report) === "partial") add("extra", "keys", "gap");
  if (findings.has("audit.finding.keysIncomplete")) add("incomplete", "keys", "gap");
  else if (report.keys_state === "ok" && !risky.length && unknown)
    add("unknownPermissions", "keys", "gap");
  if (findings.has("audit.finding.globalPolicy") || findings.has("audit.finding.policyUnknown"))
    add("policy", "login", "gap");
  else if (findings.has("audit.finding.policyIncomplete") ||
    path.steps.some(s => s.state === "unknown" && s.check !== "permissions" && s.check !== "keys"))
    add("partial", "login", "gap");
  if (journal && journal.status !== "read") add("journal", "sessions", "gap");
  if (groups?.coverageChange === "lost") add("membership", "account", "gap");
  if (!results.length && path.steps.some(s => s.reason === "additional" || s.reason === "repeated"))
    add("additional", "login", "info");
  if (!results.length) add(path.status === "conditional" || findings.has("options.incomplete") ? "conditions" : "review", "keys", "info");
  return results;
}
