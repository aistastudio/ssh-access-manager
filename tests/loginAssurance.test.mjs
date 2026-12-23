import { test } from "node:test";
import assert from "node:assert/strict";
import { loginAssurance } from "../src/lib/loginAssurance.ts";

const fp = "SHA256:" + "Aa".repeat(21) + "A";
const key = { fingerprint: fp, algorithm: "ssh-ed25519", restricted: false, line: 1 };
const other = { ...key, fingerprint: fp.toLowerCase().replace("sha256", "SHA256"), line: 2 };

function audit(policy = {}, details = {}, report = {}) {
  return {
    profile_key_fingerprint: fp,
    report: {
      uid: 1000, keys_state: "ok", keys: [key],
      file_mode: "0600", dir_mode: "0700", home_mode: "0755",
      file_owner_ok: true, dir_owner_ok: true, home_owner_ok: true,
      policy: {
        password: "no", keyboard: "no", pubkey: "yes", methods: "any",
        authorized_file: "standard", keys_command: false, ca: false, ...policy,
        details: {
          source: "sshd_t", hostbased: "no", gssapi: "no", use_pam: "yes",
          empty_passwords: "no", revoked_keys: false, standard_keys: true, chains: null,
          restrictions: { context_id: "a".repeat(64) },
          login_rules: { allow_users: "absent", deny_users: "absent", allow_groups: "absent", deny_groups: "absent" },
          ...details,
        },
      },
      ...report,
    },
  };
}

test("a single matching file row is insufficient without policy for this user and address", () => {
  for (const input of [
    audit({}, {}, { policy: null }), audit({}, {}, { uid: 0 }), audit({}, {}, { policy_gap: { reason: "probe" } }),
    audit({}, { source: "sshd_global" }), audit({}, { restrictions: null }), audit({}, { restrictions: { context_id: "" } }),
  ]) assert.deepEqual(loginAssurance(input), { password: "unknown", key: "unknown" });
  for (const source of ["sshd_t", "sshd_g"])
    assert.deepEqual(loginAssurance(audit({}, { source })), { password: "off", key: "only" });
});

test("distinguish password login, interactive prompts, additional steps and explicit publickey rules", () => {
  assert.deepEqual(loginAssurance(audit({ password: "yes" })), { password: "allowed", key: "alternative" });
  assert.deepEqual(loginAssurance(audit({ keyboard: "yes" })), { password: "interactive", key: "alternative" });
  const configured = { methods: "configured", password: "yes", keyboard: "yes" };
  const check = chains => loginAssurance(audit(configured, { chains, gssapi: "yes" }));
  assert.deepEqual(check([["publickey"]]), { password: "excluded", key: "only" });
  assert.deepEqual(check([["publickey", "password"]]), { password: "factor", key: "additional" });
  assert.deepEqual(check([["publickey", "keyboard-interactive:pam"]]), { password: "interactive", key: "additional" });
  assert.equal(check([["publickey"], ["publickey", "password"]]).key, "mixed");
  assert.equal(check([["publickey"], ["gssapi-with-mic"]]).key, "alternative");
  assert.equal(check([["publickey"], ["none"]]).key, "methods");
  assert.deepEqual(check(null), { password: "unknown", key: "methods" });
});

test("any requires explicit evidence against alternate methods and external key sources", () => {
  for (const name of ["hostbased", "gssapi"]) {
    assert.equal(loginAssurance(audit({}, { [name]: "yes" })).key, "alternative");
    assert.equal(loginAssurance(audit({}, { [name]: undefined })).key, "methods");
  }
  for (const policy of [{ keys_command: true }, { ca: true }, { ca: null }])
    assert.equal(loginAssurance(audit(policy)).key, "external");
  for (const details of [{ empty_passwords: "yes" }, { revoked_keys: true }, { login_rules: null }, { standard_keys: null }])
    assert.notEqual(loginAssurance(audit({}, details)).key, "only");
  assert.equal(loginAssurance(audit({ pubkey: "no" })).key, "methods");
  assert.equal(loginAssurance({ ...audit(), profile_key_fingerprint: null }).key, "identity");
});

test("compare exact fingerprints across all configured files and reject ambiguous approvals", () => {
  const check = report => loginAssurance(audit({}, {}, report)).key;
  assert.equal(check({ keys: [key, other] }), "others");
  assert.equal(check({ keys: [key, { ...key, line: 2 }] }), "only");
  assert.equal(check({ keys: [other] }), "missing");
  assert.equal(check({ keys: [{ ...key, restricted: true, options: ["cert-authority"] }] }), "certificates");
  assert.equal(check({ keys: [{ ...key, restricted: true, options: ["from"] }] }), "options");
  assert.equal(check({ keys_state: "partial" }), "coverage");
  assert.equal(check({ file_mode: "0666" }), "permissions");
  const extra = (keys, state = "ok", skipped = false) => loginAssurance(audit({ authorized_file: "other" }, {},
    { extra_keys: { files: [{ path: ".ssh/authorized_keys2", state, keys }], skipped } })).key;
  assert.equal(extra([], "missing"), "only");
  assert.equal(extra([other]), "others");
  assert.equal(extra([], "unavailable"), "coverage");
  assert.equal(extra([], "ok", true), "coverage");
  assert.equal(loginAssurance(audit({ authorized_file: "other" })).key, "coverage");
});
