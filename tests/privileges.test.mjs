import { test } from "node:test";
import assert from "node:assert/strict";
import { localGroupComparison, matrixPrivileges, reportPrivileges } from "../src/lib/privileges.ts";
import { auditFindings } from "../src/lib/auditFindings.ts";
import { serverRisk } from "../src/lib/authorizationRisk.ts";

function report(overrides = {}) {
  return {
    user: "alex", uid: 1000, groups: ["users"],
    session_groups: { complete: true, gid_zero: false, count: 1 },
    ...overrides,
  };
}

function localAccount(overrides = {}) {
  return { name: "alex", uid: 1000, gid: 1000, primary_group: "users", groups: [], ...overrides };
}

function accounts(users, overrides = {}) {
  return { status: "read", groups_status: "read", users, ...overrides };
}

test("UID, numeric GID, exact group names and the successful sudo result are independent indicators", () => {
  const baseline = reportPrivileges(report());
  assert.equal(baseline.hasSignals, false);
  assert.equal(baseline.hasGap, false);
  for (const [field, overrides] of [
    ["uidZero", { uid: 0 }],
    ["gidZero", { session_groups: { complete: true, gid_zero: true, count: 1 } }],
    ["adminGroup", { groups: ["sudo"] }],
    ["adminGroup", { groups: ["wheel"] }],
    ["rootGroup", { groups: ["root"] }],
    ["dockerGroup", { groups: ["docker"] }],
    ["sudoOk", { sudo_policy: "ok" }],
  ]) {
    assert.deepEqual(reportPrivileges(report({
      root_policy: { source: "sshd_t", permit_root_login: "no" },
      ...overrides,
    })), { ...baseline, [field]: true, hasSignals: true });
  }
  assert.equal(reportPrivileges(report({ groups: ["Docker", "rootless", "sudoers", "Wheel"] })).hasSignals, false);
  for (const sudo_policy of ["not_needed", "uid_zero", "invalid_context", "skipped", "unsafe", "missing", "password_required", "denied", "timeout", "limit", "invalid_output", "dns", "failed"]) {
    assert.equal(reportPrivileges(report({ sudo_policy })).hasSignals, false);
  }
});

test("partial and legacy snapshots preserve observed names and keep unobserved names inconclusive", () => {
  const input = report({ groups: ["docker"], session_groups: { complete: false, gid_zero: false, count: 3 } });
  assert.deepEqual(reportPrivileges(input), {
    uidZero: false, sudoOk: false, gidZero: false, adminGroup: null, dockerGroup: true, rootGroup: null,
    coverage: "partial", hasSignals: true, hasGap: true,
  });
  input.session_groups.gid_zero = true;
  assert.equal(reportPrivileges(input).gidZero, true);
  delete input.session_groups;
  assert.deepEqual(reportPrivileges(input), {
    uidZero: false, sudoOk: false, gidZero: null, adminGroup: null, dockerGroup: true, rootGroup: null,
    coverage: "legacy", hasSignals: true, hasGap: true,
  });
  input.groups = [];
  assert.equal(reportPrivileges(input).hasSignals, false);
  assert.equal(reportPrivileges(input).hasGap, true);
});

test("matrix summary carries the same signals and coverage without full lists, and missing snapshots are excluded", () => {
  assert.equal(matrixPrivileges(null), null);
  assert.equal(matrixPrivileges(undefined), null);
  for (const complete of [true, false, null]) {
    const groups = ["docker", "root", "wheel"];
    const full = report({
      groups,
      session_groups: complete === null ? undefined : { complete, gid_zero: true, count: 3 },
      sudo_policy: "ok",
    });
    const { groups: _groups, session_groups: _, ...shortReport } = full;
    const summary = {
      complete, gid_zero: complete === null ? null : true,
      admin_group: true, docker_group: true, root_group: true,
    };
    assert.deepEqual(matrixPrivileges({ report: shortReport, privilege_summary: summary }), reportPrivileges(full));
  }
  assert.equal(matrixPrivileges({ report: { uid: 1000 } }).hasGap, true);
  assert.equal(matrixPrivileges({ report: { uid: 1000 } }).hasSignals, false);
  assert.equal(matrixPrivileges({ report: { uid: 0 } }).hasSignals, true);
});

test("local group comparison requires matching name and UID and never contributes privilege signals", () => {
  const input = report({ accounts: accounts([
    localAccount({ name: "Alex", groups: ["wheel"] }),
    localAccount({ name: "root", uid: 0, groups: ["root"] }),
    localAccount({ uid: 1001, groups: ["sudo"] }),
  ]) });
  assert.equal(localGroupComparison(input), null);
  assert.equal(reportPrivileges(input).hasSignals, false);
  input.accounts.users = [localAccount({ primary_group: "docker", groups: ["root", "wheel"] })];
  assert.equal(localGroupComparison(input).status, "different");
  assert.equal(reportPrivileges(input).hasSignals, false);
});

test("compare local primary and supplementary names with the process names as sets", () => {
  const input = report({
    groups: ["docker", "staff"], session_groups: { complete: true, gid_zero: false, count: 2 },
    accounts: accounts([localAccount({ primary_group: "staff", groups: ["docker"] })]),
  });
  assert.deepEqual(localGroupComparison(input), {
    status: "equal", localComplete: true, sessionComplete: true,
    localGroups: ["docker", "staff"], sessionOnly: [], localOnly: [],
  });
  input.accounts.users[0].groups = ["wheel"];
  const before = structuredClone(input);
  assert.deepEqual(localGroupComparison(input), {
    status: "different", localComplete: true, sessionComplete: true,
    localGroups: ["staff", "wheel"], sessionOnly: ["docker"], localOnly: ["wheel"],
  });
  assert.deepEqual(input, before);
});

test("group discrepancies require complete evidence for the source in which a name is missing", () => {
  const input = report({
    groups: ["docker"], session_groups: { complete: false, gid_zero: false, count: 2 },
    accounts: accounts([localAccount({ primary_group: "staff" })]),
  });
  assert.deepEqual(localGroupComparison(input).localOnly, []);
  assert.deepEqual(localGroupComparison(input).sessionOnly, ["docker"]);
  delete input.session_groups;
  assert.deepEqual(localGroupComparison(input).localOnly, []);
  input.accounts.groups_status = "partial";
  assert.equal(localGroupComparison(input).status, "incomplete");
  input.session_groups = { complete: true, gid_zero: false, count: 1 };
  assert.deepEqual(localGroupComparison(input).sessionOnly, []);
  assert.deepEqual(localGroupComparison(input).localOnly, ["staff"]);
  input.accounts.status = "partial";
  input.accounts.groups_status = "read";
  assert.equal(localGroupComparison(input).localComplete, false);
  input.accounts = accounts([localAccount({ primary_group: null })], { groups_status: "unavailable" });
  assert.equal(localGroupComparison(input).status, "incomplete");
});

test("privilege indicators do not change the existing server findings or risk", () => {
  const baseline = report({
    keys_state: "ok", keys: [], policy: null, file_mode: "0600", dir_mode: "0700",
    home_mode: "0755", file_owner_ok: true, dir_owner_ok: true, home_owner_ok: true,
  });
  const changed = {
    ...baseline, groups: ["docker", "root", "sudo", "wheel"],
    session_groups: { complete: false, gid_zero: true, count: 10 },
  };
  assert.equal(reportPrivileges(changed).hasSignals, true);
  assert.deepEqual(auditFindings(changed), auditFindings(baseline));
  assert.deepEqual(serverRisk(changed), serverRisk(baseline));
});
