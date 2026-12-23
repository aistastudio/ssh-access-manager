import type { AccessChange, AccessComparison, AccessField, LoginRuleEvidence, LoginRulesEvidence } from "./audit";
import { loginRuleBlocks, loginRuleFields } from "./loginRules.ts";

type RuleChangeKind = "restricted" | "relaxed" | "changed" | "global" | "lost";

export function isLoginRuleField(field: AccessField): field is keyof LoginRulesEvidence {
  return loginRuleFields.some(rule => rule === field);
}

export function loginRuleChangeKind(comparison: AccessComparison, change: AccessChange): RuleChangeKind | undefined {
  const { field, before, after } = change;
  if (!isLoginRuleField(field) || comparison.policy_status !== "compared") return;
  const { policy_scope: scope } = comparison;
  if (scope !== "context" && scope !== "global") return;
  const known = scope === "context" ? ["absent", "match", "no_match"] : ["absent", "configured"];
  if (!known.includes(before) || before === after) return;
  if (after === null) return "lost";
  if (!known.includes(after)) return;
  if (scope === "global") return "global";
  const wasBlocked = loginRuleBlocks(field, before as LoginRuleEvidence);
  const isBlocked = loginRuleBlocks(field, after as LoginRuleEvidence);
  if (!wasBlocked && isBlocked) return "restricted";
  if (wasBlocked && !isBlocked) return "relaxed";
  return "changed";
}

export function loginRuleChanges(comparison?: AccessComparison | null) {
  const flags = { changed: false, restricted: false, relaxed: false, lost: false };
  if (!comparison || !Array.isArray(comparison.changes)) return flags;
  for (const change of comparison.changes) {
    if (!change) continue;
    const kind = loginRuleChangeKind(comparison, change);
    if (!kind) continue;
    if (kind === "lost") flags.lost = true;
    else {
      flags.changed = true;
      if (kind === "restricted" || kind === "relaxed") flags[kind] = true;
    }
  }
  return flags;
}

export function visibleComparisonChanges(comparison?: AccessComparison | null): AccessChange[] {
  if (!comparison || !Array.isArray(comparison.changes)) return [];
  return comparison.changes.filter(change => change && (
    !isLoginRuleField(change.field) || loginRuleChangeKind(comparison, change)
  ));
}
