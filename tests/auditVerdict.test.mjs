import { test } from "node:test";
import assert from "node:assert/strict";
import { auditVerdict, profileKeyMatch } from "../src/lib/auditVerdict.ts";

const fp = "SHA256:" + "Aa".repeat(21) + "A";
const other = "SHA256:" + "aa".repeat(21) + "A";
const key = { fingerprint: fp, algorithm: "ssh-ed25519", restricted: false, line: 12 };
function audit(report = {}, fields = {}) {
  return {
    previous_ms: null, comparable: false, added: [], removed: [], coverage_lost: false,
    profile_key_fingerprint: fp,
    report: {
      uid: 1000, groups: ["test"], session_groups: { complete: true, gid_zero: false },
      keys_state: "ok", keys: [key], policy: null,
      home_owner_ok: true, home_mode: "0755", dir_owner_ok: true, dir_mode: "0700",
      file_owner_ok: true, file_mode: "0600", login_quality: { who: "read", last: "read" },
      ...report,
    },
    ...fields,
  };
}

test("single matching key is recognised independently of sshd policy or sudo", () => {
  const result = audit({ policy_gap: { reason: "probe", test: "no_host_keys" } });
  const { groups, optional } = auditVerdict(result, false);
  assert.deepEqual(groups.ok.map(i => i.title), ["verdict.only", "verdict.session", "verdict.permissions"]);
  assert.equal(groups.ok[0].line, 12);
  assert.equal(groups.attention.length, 0);
  assert.deepEqual(groups.gap.map(i => i.title), ["verdict.policy"]);
  assert.equal(groups.gap[0].hint, "verdict.sudoHint");
  assert.equal(optional.length, 4);
  assert.equal(auditVerdict(result, true).groups.ok[0].title, "verdict.matchCached");
  result.report.sudo_policy = "denied";
  assert(!auditVerdict(result, false).groups.gap.some(i => i.hint === "verdict.sudoHint"));
});

test("never guesses from a single row, the host pin, case-insensitive or partial fingerprints", () => {
  for (const profile_key_fingerprint of [null, undefined, fp.slice(0, -1), "", "unreadable"]) {
    const data = audit({}, { profile_key_fingerprint, host_key_fingerprint: fp });
    assert.equal(profileKeyMatch(data).state, "local");
    assert.equal(auditVerdict(data, false).groups.gap[0].title, "verdict.local");
  }
  const mismatch = audit({}, { profile_key_fingerprint: other, host_key_fingerprint: fp });
  assert.equal(auditVerdict(mismatch, false).groups.attention[0].title, "verdict.miss");
  assert(!auditVerdict(mismatch, false).groups.ok.some(item => item.topic === "keys" && item.line));
});

test("additional files, duplicates and partial coverage never imply a sole key", () => {
  const path = "/etc/ssh/keys/test";
  const extra_keys = { skipped: false, files: [{ path, state: "ok", keys: [key] }] };
  assert.deepEqual(profileKeyMatch(audit({ keys_state: "missing", keys: [], extra_keys })),
    { state: "match", only: false, path, line: 12 });
  assert.equal(profileKeyMatch(audit({ keys: [key, { ...key, line: 18 }] })).only, false);
  assert.equal(profileKeyMatch(audit({ keys_state: "partial" })).only, false);
  for (const state of ["partial", "unavailable"]) {
    const data = audit({ keys_state: state, keys: [] });
    assert.equal(profileKeyMatch(data).state, "partial");
    assert.equal(auditVerdict(data, false).groups.gap[0].title, "verdict.partial");
  }
  assert.equal(profileKeyMatch(audit({ keys: [], extra_keys: { skipped: true, files: [] } })).state, "partial");
});

test("a CA entry does not count as a direct key, a later ordinary entry does", () => {
  const ca = { ...key, restricted: true, options: ["cert-authority"] };
  assert.equal(profileKeyMatch(audit({ keys: [ca] })).state, "ca");
  assert.equal(profileKeyMatch(audit({ keys: [ca, { ...key, line: 19 }] })).line, 19);
});

test("known risks and missing evidence never become positive statements", () => {
  const data = audit({
    file_mode: "0664", login_quality: { who: "read", last: "unavailable" },
    policy: { password: "no", keyboard: "no", details: { source: "sshd_global" } },
  });
  const { groups } = auditVerdict(data, false);
  assert.deepEqual(groups.ok.map(i => i.title), ["verdict.only", "verdict.session"]);
  assert.equal(groups.attention[0].title, "review.title.permissions");
  assert.deepEqual(groups.gap.map(i => i.title), ["verdict.policy", "verdict.sessions"]);
});
