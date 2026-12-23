import { test } from "node:test";
import assert from "node:assert/strict";
import { fingerprintPath, loginPath } from "../src/lib/loginPath.ts";

const target = "SHA256:AbC";
const other = "SHA256:abc";

function key(line, { fingerprint = target, algorithm = "ssh-ed25519", options = [], restricted = !!options?.length } = {}) {
  return { fingerprint, algorithm, line, restricted, options };
}

function report(overrides = {}, policy = {}, details = {}) {
  return {
    user: "test", uid: 1000, keys_state: "ok", keys: [key(1)],
    home_mode: "0755", dir_mode: "0700", file_mode: "0600",
    home_owner_ok: true, dir_owner_ok: true, file_owner_ok: true,
    policy: {
      pubkey: "yes", password: "yes", keyboard: "yes", root: "no", methods: "any",
      authorized_file: "standard", keys_command: false, ca: false, ...policy,
      details: {
        source: "sshd_t", standard_keys: true, chains: null, strict_modes: "yes", revoked_keys: false,
        restrictions: { context_id: "a".repeat(64) },
        login_rules: { allow_users: "absent", deny_users: "absent", allow_groups: "absent", deny_groups: "absent" },
        ...details,
      },
    },
    ...overrides,
  };
}

function assertPath(input, expectedReason, expectedState, expectedStatus = expectedState) {
  const result = fingerprintPath(input, target);
  assert.deepEqual(result.steps.find(({ check }) => check === "keys"),
    { check: "keys", reason: expectedReason, state: expectedState });
  assert.equal(result.status, expectedStatus);
  const selected = loginPath({ ...input, keys: input.keys.filter(({ fingerprint }) => fingerprint === target) });
  assert.deepEqual({ status: result.status, steps: result.steps }, selected);
  return result;
}

test("only exact case-sensitive fingerprint matches return a path, even in incomplete snapshots", () => {
  for (const keys_state of ["ok", "partial", "unavailable", "missing"]) {
    const input = report({ keys_state, keys: [key(1, { fingerprint: other })] });
    for (const absent of [target, "SHA256:ab", " " + other, ""]) {
      assert.equal(fingerprintPath(input, absent), null);
    }
    assert.equal(fingerprintPath({ ...input, keys: [] }, other), null);
  }
  assert.equal(fingerprintPath(report(), target).status, "clear");
});

test("an ordinary line for another fingerprint cannot clear the selected key", () => {
  for (const [entry, reason, state] of [
    [key(4, { options: ["from", "expiry-time"] }), "options", "conditional"],
    [key(4, { options: null, restricted: true }), "optionsUnknown", "unknown"],
    [key(4, { options: ["cert-authority"] }), "caOnly", "blocked"],
    [key(4, { algorithm: "sk-ssh-ed25519-cert-v01@openssh.com" }), "caOnly", "blocked"],
  ]) {
    const input = report({ keys: [key(2, { fingerprint: other }), entry] });
    assert.equal(loginPath(input).status, "clear");
    const result = assertPath(input, reason, state);
    assert.deepEqual(result.lines.map(({ line }) => line), [4]);
  }
});

test("all exact duplicates preserve report order and expose only line numbers and roles", () => {
  const keys = [
    key(11, { options: ["from"] }),
    key(99, { fingerprint: other }),
    key(3, { options: ["cert-authority", "principals"] }),
    key(19, { options: null, restricted: true }),
    key(7, { algorithm: "ssh-rsa-cert-v01@openssh.com", options: ["cert-authority"] }),
    key(42),
  ];
  const expected = [
    { line: 11, kind: "options" }, { line: 3, kind: "ca" },
    { line: 19, kind: "optionsUnknown" }, { line: 7, kind: "certificate" },
    { line: 42, kind: "plain" },
  ];
  const input = report({ keys });
  const result = assertPath(input, "plain", "clear");
  assert.deepEqual(result.lines, expected);

  const withoutPlain = report({ keys: keys.slice(0, -1) });
  assert.deepEqual(assertPath(withoutPlain, "optionsUnknown", "unknown").lines, expected.slice(0, -1));
  assertPath(report({ keys: keys.slice(0, 3) }), "options", "conditional");
  assertPath(report({ keys: [keys[2], keys[4]] }), "caOnly", "blocked");
});

test("legacy absent or null option names only mean unknown for restricted ordinary lines", () => {
  for (const options of [null, undefined]) {
    const restricted = key(1, { options: null, restricted: true });
    const plain = key(8, { options: null, restricted: false });
    restricted.options = options;
    plain.options = options;
    assert.deepEqual(assertPath(report({ keys: [restricted] }), "optionsUnknown", "unknown").lines,
      [{ line: 1, kind: "optionsUnknown" }]);
    assert.deepEqual(assertPath(report({ keys: [plain] }), "plain", "clear").lines,
      [{ line: 8, kind: "plain" }]);
  }
});

test("incomplete key reads preserve observed roles but cannot decide the ordinary-key path", () => {
  for (const entry of [key(1), key(2, { options: ["cert-authority"] }), key(3, { options: ["no-pty"] })]) {
    const partial = { keys_state: "partial", keys: [entry] };
    assertPath(report(partial), "partial", "unknown");
    assertPath(report(partial, { pubkey: "no" }), "partial", "unknown", "blocked");
    assertPath(report(partial, { authorized_file: "none" }, { standard_keys: false }), "partial", "unknown", "blocked");
    assertPath(report({ ...partial, keys_state: "unavailable" }), "unavailable", "unknown");
    assertPath(report({ ...partial, keys_state: "missing" }), "missingFile", "blocked");
  }
});

test("shared contextual steps retain the blocked, unknown, conditional, clear priority", () => {
  const keys = [key(1, { options: ["no-pty"] }), key(2, { fingerprint: other })];
  const input = { keys };
  assertPath(report(input), "options", "conditional");
  assertPath(report(input, {}, { revoked_keys: true }), "options", "conditional", "unknown");
  assertPath(report({ ...input, home_mode: "0777" }), "options", "conditional", "unknown");
  assertPath(report(input, { pubkey: "no" }, { revoked_keys: true }), "options", "conditional", "blocked");
  const rules = report().policy.details.login_rules;
  assertPath(report(input, {}, { login_rules: { ...rules, deny_users: "match" } }), "options", "conditional", "blocked");
  assertPath(report(input, { methods: "configured" }, { chains: [["publickey", "password"]] }), "options", "conditional");
  const certificate = { keys: [key(1, { algorithm: "ssh-ed25519-cert-v01@openssh.com" })] };
  assertPath(report(certificate, {}, { revoked_keys: true }), "caOnly", "blocked");
  assertPath(report(certificate, { pubkey: "no" }, { source: "sshd_global" }), "caOnly", "blocked", "unknown");
  assertPath(report({ ...certificate, uid: 0 }), "caOnly", "blocked", "unknown");
  assertPath(report({ ...certificate, policy: null }), "caOnly", "blocked", "unknown");
});

test("external authorization sources do not change the path for the selected standard-file line", () => {
  const keys = [key(1, { options: ["cert-authority"] })];
  assertPath(report({ keys }, { ca: true, keys_command: true, authorized_file: "other" }), "caOnly", "blocked");
  assertPath(report({}, { ca: true, keys_command: true, authorized_file: "other" }), "plain", "clear");
  assertPath(report({}, { ca: true, keys_command: true, authorized_file: "other" }, { standard_keys: false }), "plain", "clear", "blocked");
});
