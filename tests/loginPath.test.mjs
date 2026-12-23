import { test } from "node:test";
import assert from "node:assert/strict";
import { loginPath } from "../src/lib/loginPath.ts";

function key(options = [], algorithm = "ssh-ed25519", restricted = !!options?.length) {
  return { fingerprint: "synthetic", algorithm, line: 1, restricted, options };
}

function report(overrides = {}, policy = {}, details = {}) {
  return {
    user: "test", uid: 1000, keys_state: "ok", keys: [key()],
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

function step(result, check) {
  const { reason, state } = result.steps.find((item) => item.check === check);
  return [reason, state];
}

test("ordinary contextual probes and a successful sudo probe explain the clear path in the same order", () => {
  for (const input of [
    report({}, {}, { source: "sshd_t" }),
    report({}, {}, { source: "sshd_g" }),
    report({ sudo_policy: "ok" }, {}, { source: "sshd_t" }),
  ]) {
    assert.deepEqual(loginPath(input), {
      status: "clear", steps: [
        { check: "scope", reason: "account", state: "clear" },
        { check: "rules", reason: "absent", state: "clear" },
        { check: "method", reason: "single", state: "clear" },
        { check: "source", reason: "included", state: "clear" },
        { check: "keys", reason: "plain", state: "clear" },
        { check: "permissions", reason: "safe", state: "clear" },
        { check: "revocation", reason: "noList", state: "clear" },
      ],
    });
  }
});

test("non-account and legacy reports keep the file facts, but never decide the overall path", () => {
  for (const [input, reason] of [
    [report({ uid: 0, keys: [] }), "root"],
    [report({ keys: [] }, { pubkey: "no" }, { source: "sshd_global" }), "global"],
    [report({ keys: [] }, { pubkey: "no" }, { restrictions: null }), "missing"],
    [report({ keys: [] }, { pubkey: "no" }, { restrictions: { context_id: null } }), "missing"],
    [report({ keys: [], policy: null }), "missing"],
    [report({ keys: [], policy: { pubkey: "no" } }), "missing"],
  ]) {
    const result = loginPath(input);
    assert.equal(result.status, "unknown");
    assert.deepEqual(step(result, "scope"), [reason, "unknown"]);
    assert.deepEqual(step(result, "rules"), ["rulesUnknown", "unknown"]);
    assert.deepEqual(step(result, "method"), ["methodUnknown", "unknown"]);
    assert.deepEqual(step(result, "source"), ["sourceUnknown", "unknown"]);
    assert.deepEqual(step(result, "keys"), ["empty", "blocked"]);
    assert.deepEqual(step(result, "revocation"), ["revocationUnknown", "unknown"]);
  }
});

test("account rules distinguish a definite denial from unknown evidence and matched rules", () => {
  const base = report().policy.details.login_rules;
  for (const [fields, expected, state] of [
    [{ allow_users: "no_match", deny_groups: "unknown" }, "denied", "blocked"],
    [{ deny_users: "match" }, "denied", "blocked"],
    [{ allow_users: "match", deny_groups: "no_match" }, "matched", "clear"],
    [{ deny_groups: "unknown" }, "rulesUnknown", "unknown"],
  ]) {
    const result = loginPath(report({}, {}, { login_rules: { ...base, ...fields } }));
    assert.deepEqual(step(result, "rules"), [expected, state]);
    assert.equal(result.status, state);
  }
  assert.equal(loginPath(report({}, {}, { login_rules: undefined })).status, "unknown");
});

test("key methods and the standard-file source are assessed independently", () => {
  for (const [changes, details, reason, state] of [
    [{ pubkey: "no" }, {}, "disabled", "blocked"],
    [{ methods: "configured" }, { chains: [["password"]] }, "absentMethod", "blocked"],
    [{ methods: "configured", password: "no" }, { chains: [["publickey", "password"]] }, "blockedMethod", "blocked"],
    [{ methods: "configured" }, { chains: [["publickey", "password"]] }, "additional", "conditional"],
    [{ methods: "configured" }, { chains: [["publickey", "publickey"]] }, "repeated", "conditional"],
    [{ methods: "configured" }, { chains: [["publickey", "password"], ["publickey"]] }, "single", "clear"],
    [{ methods: "configured" }, {}, "methodUnknown", "unknown"],
  ]) {
    const result = loginPath(report({}, changes, details));
    assert.deepEqual(step(result, "method"), [reason, state]);
    assert.deepEqual(step(result, "source"), ["included", "clear"]);
    assert.equal(result.status, state);
  }
  for (const [standard_keys, reason, state] of [[false, "excluded", "blocked"], [true, "included", "clear"], [null, "sourceUnknown", "unknown"]]) {
    const result = loginPath(report({}, { authorized_file: "other", ca: true, keys_command: true }, { standard_keys }));
    assert.deepEqual(step(result, "source"), [reason, state]);
    assert.equal(result.status, state);
  }
});

test("only complete ordinary-key evidence supports direct entry by the standard file", () => {
  for (const [keys_state, keys, reason, state] of [
    ["partial", [key()], "partial", "unknown"],
    ["partial", [], "partial", "unknown"],
    ["unavailable", [], "unavailable", "unknown"],
    ["missing", [], "missingFile", "blocked"],
    ["ok", [], "empty", "blocked"],
    ["ok", [key(["cert-authority"]), key([], "ssh-ed25519-cert-v01@openssh.com")], "caOnly", "blocked"],
    ["ok", [key(null, "ssh-ed25519", true)], "optionsUnknown", "unknown"],
    ["ok", [key(["cert-authority"]), key(["from", "expiry-time"])], "options", "conditional"],
    ["ok", [key(["cert-authority"]), key(null, "ssh-ed25519", true), key()], "plain", "clear"],
    ["ok", [key(null)], "plain", "clear"],
  ]) {
    const result = loginPath(report({ keys_state, keys }));
    assert.deepEqual(step(result, "keys"), [reason, state]);
    assert.equal(result.status, state);
  }
});

test("permissions risk and configured revocation list remain unknown, with blocking evidence first", () => {
  for (const strict_modes of ["yes", "no", null]) {
    const result = loginPath(report({ home_mode: "0775" }, {}, { strict_modes }));
    assert.equal(result.status, "unknown");
    assert.deepEqual(step(result, "permissions"), ["unsafe", "unknown"]);
  }
  for (const result of [loginPath(report({ home_mode: undefined, home_owner_ok: undefined })), loginPath(report({}, {}, { strict_modes: null }))]) {
    assert.deepEqual(step(result, "permissions"), ["permissionsUnknown", "unknown"]);
    assert.equal(result.status, "unknown");
  }
  for (const [revoked_keys, reason] of [[true, "revokedList"], [null, "revocationUnknown"]]) {
    const result = loginPath(report({ keys: [key(["from"])] }, {}, { revoked_keys }));
    assert.equal(result.status, "unknown");
    assert.deepEqual(step(result, "revocation"), [reason, "unknown"]);
  }
  const blocked = loginPath(report({ keys: [key(["from"])], dir_mode: "0777" }, { pubkey: "no" }, { revoked_keys: true }));
  assert.equal(blocked.status, "blocked");
  assert.equal(blocked.steps.length, 7);
});
