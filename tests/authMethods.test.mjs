import { test } from "node:test";
import assert from "node:assert/strict";
import { authMethods } from "../src/lib/authMethods.ts";
import { auditFindings, chainState } from "../src/lib/auditFindings.ts";

function report(policy = {}, details = {}, fields = {}) {
  return {
    uid: 1000, keys_state: "ok", keys: [],
    home_mode: "755", dir_mode: "700", file_mode: "600",
    home_owner_ok: true, dir_owner_ok: true, file_owner_ok: true,
    policy: {
      methods: "any", pubkey: "yes", password: "yes", keyboard: "yes",
      root: "no", authorized_file: "standard", keys_command: false, ca: false,
      ...policy,
      details: { source: "sshd_g", use_pam: "yes", chains: null, ...details },
    },
    ...fields,
  };
}

const assess = (chains, switches = {}, details = {}) => authMethods(report(
  { methods: "configured", ...switches }, { chains, ...details },
));

const blank = { scope: "account", steps: "unknown", passwordAlone: false,
  passwordChain: false, pamPossible: false, incomplete: true };

function expected(fields) {
  return { ...blank, ...fields };
}

test("any allows individually enabled methods and reports partially known switches", () => {
  assert.deepEqual(authMethods(report()), expected({
    steps: "single", passwordAlone: true, pamPossible: true, incomplete: false,
  }));
  assert.deepEqual(authMethods(report({ keyboard: "no", password: null })), expected({ steps: "single" }));
  assert.deepEqual(authMethods(report({ keyboard: "no", password: "no", pubkey: "no" })), blank);
  assert.deepEqual(authMethods(report({ keyboard: null, password: "no", pubkey: "no" })), expected({ pamPossible: true }));
  assert.deepEqual(authMethods(report({ keyboard: "yes", password: "no", pubkey: undefined }, { use_pam: "no" })), expected({ steps: "single" }));
});

test("configured chains distinguish required, alternative and single methods", () => {
  assert.deepEqual(assess([["publickey", "password"]]), expected({
    steps: "required", passwordChain: true, incomplete: false,
  }));
  assert.deepEqual(assess([["password"], ["publickey", "password"]]), expected({
    steps: "alternative", passwordAlone: true, passwordChain: true, incomplete: false,
  }));
  assert.deepEqual(assess([["publickey"], ["publickey", "password"]], { password: "no" }), expected({
    steps: "single", incomplete: false,
  }));
  assert.deepEqual(assess([["publickey", "publickey"]]), expected({ steps: "required", incomplete: false }));
  assert.deepEqual(assess([["publickey", "publickey"]], { pubkey: "no" }), blank);
});

test("an uncertain viable path changes steps only if its length could change the classification", () => {
  assert.deepEqual(assess([["password"], ["publickey", "hostbased"]]), expected({ passwordAlone: true }));
  assert.deepEqual(assess([["publickey", "password"], ["hostbased"]]), expected({ passwordChain: true }));
  assert.deepEqual(assess([["password"], ["hostbased"]]), expected({ steps: "single", passwordAlone: true }));
  assert.deepEqual(assess([["publickey", "password"], ["publickey", "hostbased"]]), expected({ steps: "required", passwordChain: true }));
  assert.deepEqual(assess([["publickey"], ["publickey", "hostbased"]], { pubkey: "no" }), blank);
  assert.deepEqual(assess([["publickey"], ["password", "hostbased"]], { password: "no" }), expected({ steps: "single", incomplete: false }));
  assert.deepEqual(assess([["password"], ["publickey", "password"], ["hostbased"]]), expected({ steps: "alternative", passwordAlone: true, passwordChain: true }));
  assert.deepEqual(assess([["publickey", "password"]], { password: null }), blank);
});

test("PAM possibility depends on viable interactive paths, its switch and scope", () => {
  assert.deepEqual(assess([["publickey", "keyboard-interactive:pam"]]), expected({ steps: "required", pamPossible: true, incomplete: false }));
  assert.deepEqual(assess([["publickey", "keyboard-interactive:pam"]], {}, { use_pam: null }), expected({ pamPossible: true }));
  assert.deepEqual(assess([["keyboard-interactive"]], {}, { use_pam: null }), expected({ steps: "single", pamPossible: true }));
  assert.deepEqual(assess([["keyboard-interactive"]], {}, { use_pam: "no" }), expected({ steps: "single", incomplete: false }));
  assert.deepEqual(assess([["keyboard-interactive:pam"]], {}, { use_pam: "no" }), blank);
  assert.deepEqual(assess([["keyboard-interactive:bsdauth"]]), blank);
  assert.deepEqual(assess([["publickey", "keyboard-interactive"]], { pubkey: "no" }), blank);
  assert.deepEqual(assess([["keyboard-interactive"]], { keyboard: "no" }), blank);
  assert.deepEqual(assess([["publickey"]], {}, { use_pam: null }), expected({ steps: "single", incomplete: false }));
});

test("unavailable, legacy, root, global and contradictory order evidence stays conservative", () => {
  for (const [value, scope] of [
    [null, "missing"], [undefined, "missing"],
    [report({}, {}, { policy: null }), "missing"], [report({}, {}, { uid: null }), "missing"],
    [report({}, {}, { policy: { password: "yes" } }), "legacy"],
    [report({}, {}, { uid: 0 }), "root"], [report({}, { source: "sshd_global" }), "global"],
  ]) assert.deepEqual(authMethods(value), expected({ scope }));
  assert.deepEqual(authMethods(report({ methods: null })), blank);
  assert.deepEqual(authMethods(report({ methods: "configured" })), blank);
  assert.deepEqual(authMethods(report({}, { chains: [["publickey"]] })), blank);
  assert.deepEqual(assess([]), blank);
  assert.deepEqual(assess([[], ["password"]]), expected({ passwordAlone: true }));
  assert.equal(chainState(report().policy, []), "unknown");
});

test("audit findings share context and viable-path semantics", () => {
  const findings = (...args) => auditFindings(report(...args));
  const labels = result => result.map(({ label }) => label.replace("audit.finding.", ""));
  assert.deepEqual(labels(findings({}, {}, { policy: { password: "yes" } })), ["policyUnknown"]);
  assert.deepEqual(labels(findings({}, { source: "sshd_global" })), ["globalPolicy"]);
  assert.deepEqual(labels(findings({}, {}, { uid: 0 })), ["privileged", "policyUnknown"]);
  const configured = (chains, policy = {}, details = {}) => findings({ methods: "configured", ...policy }, { chains, ...details });
  const uncertain = configured([["publickey", "password"], ["password"]], { pubkey: "yes", password: null });
  assert(!labels(uncertain).includes("passwordAfterKey"));
  assert(uncertain.some(({ label, level }) => label.endsWith("passwordOnlyUnknown") && level === "unknown"));
  const enabled = configured([["publickey", "password"], ["password"], ["publickey", "publickey"], ["publickey", "keyboard-interactive:pam"]]);
  assert(enabled.some(({ label, level }) => label.endsWith("passwordOnly") && level === "attention"));
  for (const label of ["passwordAfterKey", "repeatedKey", "pamAfterKey"]) assert(labels(enabled).includes(label));
  const disabled = configured([["publickey", "password"]], { pubkey: "no" });
  assert(!labels(disabled).includes("passwordAfterKey"));
  assert(disabled.some(({ label, level }) => label.endsWith("disabledMethod") && level === "unknown"));
  assert(labels(configured([["publickey", "keyboard-interactive:bsdauth"]])).includes("interactiveAfterKey"));
  assert(!labels(findings({ methods: null })).includes("pamPossible"));
});

test("PAM and other interactive devices have independent ordering findings", () => {
  const cases = [
    [ [["keyboard-interactive:bsdauth"], ["publickey", "keyboard-interactive:pam"]], ["pamAfterKey", "interactivePossible"] ],
    [ [["keyboard-interactive:pam"], ["publickey", "keyboard-interactive:bsdauth"]], ["pamPossible", "interactiveAfterKey"] ],
    [ [["keyboard-interactive:bsdauth", "publickey", "keyboard-interactive:pam"]], ["pamAfterKey", "interactivePossible"] ],
    [ [["keyboard-interactive:pam", "publickey", "keyboard-interactive:bsdauth"]], ["pamPossible", "interactiveAfterKey"] ],
    [ [["publickey", "keyboard-interactive:pam"], ["keyboard-interactive"]], ["pamPossible"] ],
    [ [["publickey", "keyboard-interactive:bsdauth", "keyboard-interactive"]], ["pamAfterKey", "interactiveAfterKey"] ],
  ];
  for (const [chains, expected] of cases) {
    const findings = auditFindings(report({ methods: "configured" }, { chains }));
    const interactive = findings.filter(({ label }) => /^audit\.finding\.(pam|interactive)/.test(label));
    assert.deepEqual(interactive, expected.map(label => ({ label: `audit.finding.${label}`, level: "unknown" })), JSON.stringify(chains));
  }
});
