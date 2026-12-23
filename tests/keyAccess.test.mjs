import { test } from "node:test";
import assert from "node:assert/strict";
import { keyAccess } from "../src/lib/keyAccess.ts";

function snapshot(policy = {}, details = {}, report = {}) {
  return {
    uid: 1000, user: "test", keys_state: "ok", keys: [],
    file_mode: "600", dir_mode: "700", file_owner_ok: true, dir_owner_ok: true,
    policy: {
      password: "yes", keyboard: "yes", root: null, pubkey: "yes",
      methods: "any", authorized_file: "standard", keys_command: false, ca: false,
      ...policy,
      details: {
        source: "sshd_t", use_pam: "yes", empty_passwords: null, strict_modes: null,
        principals_file: null, principals_command: null, revoked_keys: null,
        standard_keys: true, chains: null, ...details,
      },
    },
    ...report,
  };
}

test("the assessment depends on account policy rather than file read or key metadata", () => {
  const expected = {
    status: "single", source: "included", method: "single", context: "account",
    external: false, repeated: false,
  };
  for (const state of ["ok", "missing", "partial", "unavailable"]) {
    assert.deepEqual(keyAccess(snapshot({}, {}, {
      keys_state: state, file_owner_ok: false,
      keys: [{ fingerprint: "synthetic", options: ["cert-authority"] }],
    })), expected);
  }
  assert.deepEqual(keyAccess(snapshot({}, { source: "sshd_g" })), expected);
});

test("global, legacy, missing and UID 0 policies do not establish an account assessment", () => {
  const cases = [
    [snapshot({ pubkey: "no" }, { source: "sshd_global" }), "global"],
    [snapshot({}, {}, { policy: null }), "unknown"],
    [snapshot({}, {}, { policy: { pubkey: "no" } }), "unknown"],
    [snapshot({}, {}, { uid: 0 }), "unknown"],
  ];
  for (const [report, context] of cases) {
    assert.deepEqual(keyAccess(report), {
      status: "unknown", source: "unknown", method: "unknown", context,
      external: false, repeated: false,
    });
  }
});

test("standard file inclusion is independent of method and other sources", () => {
  const cases = [
    ["none", false, false, "excluded"],
    ["other", false, true, "excluded"],
    ["other", true, true, "included"],
    ["other", null, true, "unknown"],
    ["standard", true, false, "included"],
    ["standard", false, false, "unknown"],
    ["standard", null, false, "unknown"],
    ["none", true, false, "unknown"],
    [null, true, false, "unknown"],
  ];
  for (const [authorized_file, standard_keys, external, source] of cases) {
    const result = keyAccess(snapshot({ authorized_file }, { standard_keys }));
    assert.equal(result.source, source);
    assert.equal(result.method, "single");
    assert.equal(result.external, external);
    assert.equal(result.status, source === "included" ? "single" : source);
  }
  for (const policy of [{ keys_command: true }, { ca: true }]) {
    assert.equal(keyAccess(snapshot(policy)).external, true);
  }
});

test("configured alternatives distinguish absent, disabled, blocked and unknown key paths", () => {
  const cases = [
    [[], {}, "unknown"],
    [[[]], {}, "unknown"],
    [[["unsupported"]], {}, "unknown"],
    [[["password"]], {}, "absent"],
    [[["publickey"]], { pubkey: "no" }, "disabled"],
    [[["publickey", "password"]], { password: "no" }, "blocked"],
    [[["publickey", "password"], ["publickey", "keyboard-interactive:pam"]], { password: "no", keyboard: "no" }, "blocked"],
    [[["publickey", "keyboard-interactive:pam"]], {}, "additional"],
    [[["publickey", "keyboard-interactive:bsdauth"]], {}, "unknown"],
    [[["publickey", "hostbased"]], {}, "unknown"],
    [[["publickey", "password"]], { password: null }, "unknown"],
    [[["publickey"]], { pubkey: null }, "unknown"],
    [[["publickey", "publickey"]], {}, "additional"],
    [[["publickey", "password"], ["publickey"]], { password: "no" }, "single"],
    [[["password", "publickey"]], {}, "additional"],
    [[["password"], ["publickey", "password"]], {}, "additional"],
    [[["publickey", "publickey"], ["publickey", "hostbased"]], {}, "additional"],
  ];
  for (const [chains, policy, method] of cases) {
    const actual = keyAccess(snapshot({ methods: "configured", ...policy }, { chains }));
    assert.equal(actual.method, method, JSON.stringify({ chains, policy }));
    assert.equal(actual.status, ["absent", "disabled", "blocked"].includes(method) ? "excluded" : method);
  }
  assert.equal(keyAccess(snapshot({ methods: "configured" }, {
    chains: [["publickey", "keyboard-interactive:pam"]], use_pam: "no",
  })).method, "blocked");
  assert.equal(keyAccess(snapshot({ methods: "configured" }, {
    chains: [["publickey", "keyboard-interactive:pam"]], use_pam: null,
  })).method, "unknown");
});

test("missing and contradictory chain evidence remains unknown", () => {
  for (const report of [
    snapshot({ methods: "configured" }),
    snapshot({ methods: null }),
    snapshot({ pubkey: null }),
    snapshot({}, { chains: [["publickey"]] }),
  ]) {
    assert.equal(keyAccess(report).status, "unknown");
  }
  assert.equal(keyAccess(snapshot({ pubkey: "no", methods: null })).status, "excluded");
  assert.equal(keyAccess(snapshot({ authorized_file: "none", methods: null }, { standard_keys: false })).status, "excluded");
});

test("repeated publickey applies only if every viable additional path needs it", () => {
  const cases = [
    [[["publickey", "publickey"]], {}, true],
    [[["publickey", "publickey"], ["publickey", "password"]], { password: "no" }, true],
    [[["publickey", "publickey"], ["publickey", "password"]], { password: null }, false],
    [[["publickey", "publickey"], ["publickey", "hostbased"]], {}, false],
    [[["publickey", "publickey"], ["publickey"]], {}, false],
    [[["publickey", "publickey"]], { pubkey: null }, false],
  ];
  for (const [chains, policy, expected] of cases) {
    assert.equal(keyAccess(snapshot({ methods: "configured", ...policy }, { chains })).repeated, expected);
  }
});
