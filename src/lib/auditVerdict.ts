import type { MessageKey } from "../i18n";
import type { AccessAudit } from "./audit";
import { assessPermissions } from "./auditFindings.ts";
import { extraCoverage } from "./keyFiles.ts";
import { reviewSummary, type ReviewTopic } from "./reviewSummary.ts";
import { isWatchedFingerprint } from "./watchedFingerprints.ts";

export type VerdictGroup = "ok" | "attention" | "gap";
export interface VerdictItem {
  topic: ReviewTopic;
  title: MessageKey;
  hint?: MessageKey;
  detail?: string | number;
  line?: number;
}

export function profileKeyMatch(audit: AccessAudit) {
  const { profile_key_fingerprint: fp, report } = audit;
  if (!fp || !isWatchedFingerprint(fp)) return { state: "local" } as const;
  const files = [
    { path: "~/.ssh/authorized_keys", state: report.keys_state, keys: report.keys },
    ...(report.extra_keys?.files ?? []),
  ];
  let ca = false;
  for (const [index, file] of files.entries()) {
    if (file.state !== "ok" && file.state !== "partial") continue;
    for (const key of file.keys) {
      if (key.fingerprint !== fp) continue;
      if (key.options?.includes("cert-authority")) {
        ca = true;
        continue;
      }
      const only = index === 0 && file.state === "ok" && file.keys.length === 1 &&
        (!key.restricted || key.options != null);
      return { state: "match", only, path: file.path, line: key.line } as const;
    }
  }
  const coverage = extraCoverage(report);
  if (report.keys_state === "unavailable" || report.keys_state === "partial" || coverage === "partial")
    return { state: "partial" } as const;
  if (ca) return { state: "ca" } as const;
  return { state: "miss" } as const;
}

export function auditVerdict(audit: AccessAudit, cached: boolean) {
  const { report } = audit;
  const groups: Record<VerdictGroup, VerdictItem[]> = { ok: [], attention: [], gap: [] };
  const key = profileKeyMatch(audit);
  if (key.state === "match") {
    groups.ok.push({
      topic: "keys", title: cached ? "verdict.matchCached" : key.only ? "verdict.only" : "verdict.match",
      detail: !cached && key.only ? undefined : key.path, line: key.line,
    });
  } else {
    groups[key.state === "miss" || key.state === "ca" ? "attention" : "gap"].push({
      topic: "keys", title: `verdict.${key.state}`, hint: `verdict.${key.state}Hint`,
    });
  }
  groups.ok.push({ topic: "login", title: "verdict.session" });
  const permissions = assessPermissions(report);
  if (!permissions.risky.length && !permissions.unknown && report.keys_state === "ok")
    groups.ok.push({ topic: "keys", title: "verdict.permissions" });
  if (audit.comparable && !audit.coverage_lost && !audit.added.length && !audit.removed.length)
    groups.ok.push({ topic: "changes", title: "verdict.same" });

  for (const item of reviewSummary(audit)) {
    if (item.id === "review") continue;
    if (item.id === "policy") {
      const probe = report.policy_gap;
      const canRetry = !report.sudo_policy && probe?.reason === "probe" &&
        (probe.test === "no_host_keys" || probe.test === "denied");
      groups.gap.push({ topic: "login", title: "verdict.policy",
        hint: probe?.reason === "uid_zero" ? "verdict.rootHint" : canRetry ? "verdict.sudoHint" :
          report.policy ? "review.hint.policy" : "verdict.policyHint" });
      continue;
    }
    groups[item.kind === "gap" ? "gap" : "attention"].push({
      topic: item.topic, title: `review.title.${item.id}`, detail: item.detail, hint: `review.hint.${item.id}`,
    });
  }
  if (report.sudo_policy && !["ok", "manual", "not_needed", "uid_zero"].includes(report.sudo_policy))
    groups.gap.push({ topic: "login", title: "verdict.sudo", hint: report.sudo_policy === "password_required" ? "policyGap.sudoNext.password_required" :
      report.sudo_policy === "manual_unavailable" ? "policyGap.sudoNext.manual_unavailable" : "verdict.sudoHintFailed" });
  if (report.login_quality?.who !== "read" || report.login_quality?.last !== "read")
    groups.gap.push({ topic: "sessions", title: "verdict.sessions", hint: "verdict.sessionsHint" });
  if (!report.session_groups?.complete && !groups.gap.some(item => item.title === "review.title.membership"))
    groups.gap.push({ topic: "account", title: "verdict.groups", hint: "verdict.privilege" });
  const optional: MessageKey[] = [];
  if (!report.root_policy) optional.push("verdict.root");
  if (!report.accounts) optional.push("verdict.users");
  if (!report.address_probe) optional.push("verdict.address");
  if (!report.ssh_journal) optional.push("verdict.journal");
  return { groups, optional };
}
