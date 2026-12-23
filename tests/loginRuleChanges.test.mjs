import { test } from "node:test";
import assert from "node:assert/strict";
import { loginRuleChanges, loginRuleChangeKind, visibleComparisonChanges } from "../src/lib/loginRuleChanges.ts";

const change = (field, before, after) => ({ field, before, after, previous_ms: 123 });
const comparison = (changes, policy_scope = "context", policy_status = "compared") => ({
  changes, policy_scope, policy_status,
});
const flags = (changed = false, restricted = false, relaxed = false, lost = false) => ({
  changed, restricted, relaxed, lost,
});

test("each contextual rule uses its own allow/deny semantics", () => {
  for (const field of ["allow_users", "allow_groups", "deny_users", "deny_groups"]) {
    const blocking = field.startsWith("allow") ? "no_match" : "match";
    const other = blocking === "match" ? "no_match" : "match";
    for (const before of ["absent", other]) {
      assert.deepEqual(loginRuleChanges(comparison([change(field, before, blocking)])), flags(true, true));
      assert.deepEqual(loginRuleChanges(comparison([change(field, blocking, before)])), flags(true, false, true));
    }
    assert.deepEqual(loginRuleChanges(comparison([change(field, "absent", other)])), flags(true));
    assert.deepEqual(loginRuleChanges(comparison([change(field, blocking, null)])), flags(false, false, false, true));
  }
});

test("multiple rules may have independent directions and visibility", () => {
  assert.deepEqual(loginRuleChanges(comparison([
    change("allow_users", "match", "no_match"),
    change("deny_users", "match", "absent"),
    change("allow_groups", "match", null),
    change("deny_groups", "absent", "no_match"),
  ])), flags(true, true, true, true));
});

test("global presence changes never establish direction for the account", () => {
  const global = comparison([
    change("allow_users", "absent", "configured"),
    change("deny_groups", "configured", "absent"),
    change("allow_groups", "configured", null),
  ], "global");
  assert.deepEqual(loginRuleChanges(global), flags(true, false, false, true));
  assert.equal(loginRuleChangeKind(global, global.changes[0]), "global");
});

test("legacy and incompatible scopes, fields and invalid values are ignored", () => {
  const valid = [change("allow_users", "absent", "no_match")];
  for (const input of [
    undefined, null, comparison([]), comparison(valid, "context", "initial"),
    comparison(valid, "context", "different_context"), comparison(valid, "unavailable", "unavailable"),
    comparison(valid, "legacy", "legacy"), comparison(valid, "global"),
    comparison([change("password", "yes", "no"), change("unknown", "absent", "no_match")]),
    comparison([change("allow_users", "unknown", "no_match"), change("allow_groups", "absent", "unknown")]),
    comparison([change("deny_groups", "absent", "configured"), change("deny_users", "absent", "absent")]),
    comparison([change("allow_users", null, "match"), change("deny_groups", "configured", null)]),
  ]) {
    assert.deepEqual(loginRuleChanges(input), flags());
  }
});

test("general comparison lists keep ordinary changes and ignore invalid rule comparisons", () => {
  const ordinary = change("home_mode", "0755", "0775");
  const restricted = change("allow_users", "absent", "no_match");
  const lost = change("deny_groups", "match", null);
  const invalid = change("allow_groups", "configured", "match");
  assert.deepEqual(visibleComparisonChanges(comparison([ordinary, restricted, lost, invalid])), [ordinary, restricted, lost]);
  assert.deepEqual(visibleComparisonChanges(comparison([ordinary, restricted, lost], "context", "different_context")), [ordinary]);
  assert.deepEqual(visibleComparisonChanges(comparison([ordinary, restricted, lost], "global")), [ordinary]);
  assert.deepEqual(visibleComparisonChanges(undefined), []);
  assert.deepEqual(loginRuleChanges({}), flags());
});
