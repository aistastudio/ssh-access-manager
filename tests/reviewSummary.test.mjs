import { test } from "node:test";
import assert from "node:assert/strict";
import { reviewSummary } from "../src/lib/reviewSummary.ts";

function snapshot(fields = {}, overrides = {}) {
  return {
    comparable: false, coverage_lost: false, added: [], removed: [],
    report: {
      uid: 1000, user: "alex", keys_state: "ok", keys: [{ algorithm: "ssh-ed25519" }],
      home_owner_ok: true, file_owner_ok: true, dir_owner_ok: true,
      home_mode: "0755", dir_mode: "0700", file_mode: "0600", policy: null, ...fields,
    },
    ...overrides,
  };
}
const ids = result => reviewSummary(result).map(item => item.id);

test("prioritises risky paths and comparable key changes without repeating the permissions gap", () => {
  const result = snapshot({ file_mode: "0664", home_owner_ok: null }, {
    comparable: true, added: ["first", "second"], removed: ["old"],
  });
  const advice = reviewSummary(result);
  assert.deepEqual(advice.map(item => item.id), ["permissions", "added", "removed", "policy"]);
  assert.equal(advice[0].detail, "~/.ssh/authorized_keys");
  assert.equal(advice[0].topic, "keys");
  assert.equal(advice[1].detail, 2);
  assert.equal(advice[1].topic, "changes");
});

test("incomplete observations do not imply missing keys or confirmed removals", () => {
  for (const keys_state of ["unavailable", "partial"]) {
    const result = snapshot({ keys_state, keys: [] }, {
      comparable: true, coverage_lost: true, removed: ["old"], option_changes: [{}],
    });
    assert.deepEqual(ids(result), ["lost", "incomplete", "policy"]);
  }
  assert.equal(ids(snapshot({ keys: [], keys_state: "missing" }))[0], "missingFile");
  assert.equal(ids(snapshot({ keys: [] }))[0], "noKeys");
  assert(!ids(snapshot({}, { added: ["uncompared"] })).includes("added"));
});

test("does not apply global password or root settings to a specific login", () => {
  const policy = { password: "yes", methods: "any", root: "yes", details: { source: "sshd_global" } };
  assert.deepEqual(ids(snapshot({ policy })), ["policy"]);
  policy.details.source = "sshd_t";
  const contextual = ids(snapshot({ policy, root_policy: { source: "sshd_t", permit_root_login: "yes" } }));
  assert(contextual.includes("password"));
  assert(contextual.includes("root"));
  policy.methods = "configured";
  policy.pubkey = "yes";
  policy.details.chains = [["publickey", "password"]];
  assert(!ids(snapshot({ policy })).includes("password"));
});

test("same actionable facts for a live report and a redacted matrix snapshot", () => {
  const live = snapshot({
    groups: ["sudo"], session_groups: { complete: true, gid_zero: false },
    ssh_journal: { status: "partial", events: [{ outcome: "failed", source: "private-address" }] },
  }, {
    previous_ms: 100,
    group_changes: { previous_uid: 1001, previous_complete: true, previous_gid_zero: false, added: ["sudo"], removed: [] },
  });
  const matrix = snapshot({}, {
    privilege_summary: { complete: true, gid_zero: false, admin_group: true },
    group_changes: { uid_changed: true, previous_complete: true, gid_zero_changed: false, added_count: 1, removed_count: 0 },
    journal_summary: { status: "partial", failed: 1 },
  });
  assert.deepEqual(reviewSummary(live), reviewSummary(matrix));
  assert.deepEqual(ids(matrix), ["uid", "adminGroup", "failed", "policy", "journal"]);
  assert.equal(reviewSummary(matrix).find(item => item.id === "failed").detail, 1);
  assert.doesNotMatch(JSON.stringify(reviewSummary(live)), /private-address/);
});

test("reports optional coverage gaps without fabricating observed access", () => {
  const result = snapshot({
    accounts: { status: "unavailable", groups_status: "unavailable", users: [] },
    root_policy: { source: "unavailable", permit_root_login: null },
    address_probe: { status: "no_context" },
    extra_keys: { skipped: true, files: [] },
  }, {
    comparison: { changes: [{ field: "strict_modes", after: null }] },
    journal_summary: { status: "unavailable", failed: 0 },
  });
  assert.deepEqual(ids(result), ["lost", "accounts", "rootMissing", "addressMissing", "extra", "policy", "journal"]);
  assert(reviewSummary(result).every(item => item.kind === "gap"));
});
