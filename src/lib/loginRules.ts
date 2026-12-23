import type { AccessReport, LoginRuleEvidence, LoginRulesEvidence } from "./audit";

export const loginRuleFields = ["allow_users", "deny_users", "allow_groups", "deny_groups"] as const;

export const loginRuleLabels = {
  allow_users: "AllowUsers", deny_users: "DenyUsers", allow_groups: "AllowGroups", deny_groups: "DenyGroups",
} as const;

export type LoginRulesStatus = "blocked" | "matched" | "absent" | "unknown" | "global" | "missing";
type RuleReport = Pick<AccessReport, "policy" | "uid">;

const contextualStates: LoginRuleEvidence[] = ["absent", "match", "no_match", "unknown"];
const globalStates: LoginRuleEvidence[] = ["absent", "configured", "unknown"];

export function loginRulesEvidence(report: RuleReport): LoginRulesEvidence | undefined {
  const details = report.policy?.details;
  if (report.uid === 0 || !details?.login_rules || !details.restrictions) return;
  const global = details.source === "sshd_global";
  if (global ? details.restrictions.context_id !== null :
    !details.restrictions.context_id || (details.source !== "sshd_t" && details.source !== "sshd_g")) return;
  const states = global ? globalStates : contextualStates;
  if (loginRuleFields.every(field => states.includes(details.login_rules![field]))) {
    return details.login_rules;
  }
}

export function loginRuleBlocks(field: keyof LoginRulesEvidence, value: LoginRuleEvidence): boolean {
  return field === "deny_users" || field === "deny_groups" ? value === "match" : value === "no_match";
}

export function loginRulesStatus(report: RuleReport): LoginRulesStatus {
  const rules = loginRulesEvidence(report);
  if (!rules) return "missing";
  if (report.policy?.details?.source === "sshd_global") return "global";
  if (loginRuleFields.some(field => loginRuleBlocks(field, rules[field]))) return "blocked";
  if (loginRuleFields.some(field => rules[field] === "unknown")) return "unknown";
  return loginRuleFields.every(field => rules[field] === "absent") ? "absent" : "matched";
}
