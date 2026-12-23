import { test } from "node:test";
import assert from "node:assert/strict";
import { loginRulesStatus } from "../src/lib/loginRules.ts";

const absent = { allow_users: "absent", deny_users: "absent", allow_groups: "absent", deny_groups: "absent" };
const report = (rules = {}, source = "sshd_t", context_id = "context", uid = 1000) => ({
  uid,
  policy: { details: { source, restrictions: { context_id }, login_rules: { ...absent, ...rules } } },
});
const status = (rules) => loginRulesStatus(report(rules));

test("known block overrides ambiguity in other user or group rules", () => {
  assert.equal(status({ deny_users: "match", allow_users: "match", allow_groups: "unknown" }), "blocked");
  assert.equal(status({ deny_groups: "match", allow_users: "match", allow_groups: "match" }), "blocked");
  assert.equal(status({ allow_groups: "no_match", allow_users: "match", deny_groups: "unknown" }), "blocked");
  assert.equal(status({ allow_users: "no_match", deny_users: "unknown", allow_groups: "match" }), "blocked");
});

test("contextual status distinguishes configured lists, absence, and incomplete evidence", () => {
  assert.equal(status({}), "absent");
  assert.equal(status({ allow_users: "match", deny_groups: "no_match" }), "matched");
  assert.equal(status({ deny_groups: "no_match" }), "matched");
  assert.equal(status({ allow_users: "match", deny_users: "unknown" }), "unknown");
  assert.equal(status({ allow_groups: "unknown" }), "unknown");
  assert.equal(loginRulesStatus(report({ allow_groups: "match" }, "sshd_g")), "matched");
});

test("global evidence only establishes presence, even when every list is absent", () => {
  for (const rules of [{}, { allow_users: "configured" }, { deny_groups: "unknown" }]) {
    assert.equal(loginRulesStatus(report(rules, "sshd_global", null)), "global");
  }
  assert.equal(loginRulesStatus(report({ deny_users: "match" }, "sshd_global", null)), "missing");
});

test("old, missing, invalid scope, and UID 0 evidence never yield an account judgement", () => {
  const legacy = report();
  delete legacy.policy.details.login_rules;
  for (const input of [legacy, { uid: 1000, policy: null }, report({}, "sshd_t", null),
    report({}, "sshd_global", "context"), report({}, "sshd_t", "context", 0),
    report({}, "sshd_global", null, 0),
    report({ allow_users: "configured" }), report({ allow_groups: undefined })]) {
    assert.equal(loginRulesStatus(input), "missing");
  }
});
