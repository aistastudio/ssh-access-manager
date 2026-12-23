import { test } from "node:test";
import assert from "node:assert/strict";
import { addressComparison, hasAddressDifferences } from "../src/lib/addressProbe.ts";
import { authMethods } from "../src/lib/authMethods.ts";
import { loginPath } from "../src/lib/loginPath.ts";
import { keyAccess } from "../src/lib/keyAccess.ts";
import { auditFindings } from "../src/lib/auditFindings.ts";
import { serverRisk } from "../src/lib/authorizationRisk.ts";

function policy(context = "a", source = "sshd_t") {
  return {
    password: "yes", keyboard: "no", root: "no", pubkey: "yes", methods: "any",
    authorized_file: "standard", keys_command: false, ca: false,
    details: {
      source, hostbased: "no", gssapi: "no", use_pam: "no", empty_passwords: "no", strict_modes: "yes", principals_file: false,
      principals_command: false, revoked_keys: false, standard_keys: true, chains: null,
      restrictions: {
        context_id: context.repeat(64), keys_command_user: null, principals_command_user: null,
        disable_forwarding: "no", agent_forwarding: "yes", x11_forwarding: "no", permit_tty: "yes",
        user_rc: "no", tcp_forwarding: "yes", streamlocal_forwarding: "local", gateway_ports: "no", force_command: "none",
      },
      login_rules: { allow_users: "absent", deny_users: "absent", allow_groups: "absent", deny_groups: "absent" },
    },
  };
}
function report(source = "sshd_t") {
  return {
    uid: 1000, policy: policy("a", source),
    address_probe: { status: "ok", address: "192.0.2.1", policy: policy("b", source) },
    keys_state: "ok", keys: [{ fingerprint: "fingerprint", algorithm: "ssh-ed25519", line: 1, restricted: false, options: [] }],
    file_mode: "0600", dir_mode: "0700", home_mode: "0755", file_owner_ok: true, dir_owner_ok: true, home_owner_ok: true,
  };
}
function differences(input, kind = "changed") {
  return Object.fromEntries(addressComparison(input).fields.filter(field => field.difference === kind)
    .map(({ field, primary, synthetic }) => [field, [primary, synthetic]]));
}

test("only requested and valid contextual observations can produce a comparison", () => {
  assert.equal(addressComparison(undefined), undefined);
  assert.equal(addressComparison({ uid: 1000, policy: policy() }), undefined);
  assert.equal(hasAddressDifferences({ uid: 1000, policy: policy() }), false);
  for (const status of ["no_context", "unavailable", "limit", "dns", "invalid_output", "timeout", "unsafe"]) {
    const input = { ...report(), address_probe: { status } };
    assert.deepEqual(addressComparison(input), { status });
    assert.equal(hasAddressDifferences(input), false);
  }
  for (const mutate of [
    input => { input.uid = 0; },
    input => { input.policy = null; },
    input => { input.policy.details.source = "sshd_global"; },
    input => { input.policy_gap = { reason: "probe" }; },
    input => { input.policy.details.restrictions.context_id = null; },
    input => { input.address_probe.policy.details.source = "sshd_g"; },
    input => { input.address_probe.policy.details.restrictions.context_id = "a".repeat(64); },
    input => { input.address_probe.policy.details.restrictions.context_id = "B".repeat(64); },
    input => { input.address_probe.policy.details.restrictions.context_id = null; },
    input => { input.address_probe.policy.details.restrictions = null; },
  ]) {
    const input = report();
    mutate(input);
    assert.deepEqual(addressComparison(input), { status: "no_context" });
    assert.equal(hasAddressDifferences(input), false);
  }
  const input = report("sshd_g");
  input.address_probe.address = "2001:db8::1";
  input.sudo_policy = "not_needed";
  assert.equal(addressComparison(input).address, "2001:db8::1");
  assert.equal(addressComparison(input).sudo, false);
  input.sudo_policy = "ok";
  assert.deepEqual(addressComparison(input), { status: "no_context" });
  const sudo = { ...report(), sudo_policy: "ok" };
  assert.equal(addressComparison(sudo).sudo, true);
});

test("a different context ID alone is not a difference; unknown context values are distinguished", () => {
  const input = report();
  assert.deepEqual(differences(input), {});
  assert.deepEqual(differences(input, "unknown"), {});
  assert.equal(hasAddressDifferences(input), false);
  assert(!JSON.stringify(addressComparison(input)).includes("a".repeat(64)));
  assert(!JSON.stringify(addressComparison(input)).includes("b".repeat(64)));
  const target = input.address_probe.policy;
  target.password = null;
  target.details.login_rules.allow_users = "unknown";
  target.details.chains = null;
  target.methods = null;
  target.details.restrictions.permit_tty = null;
  assert.deepEqual(differences(input, "unknown"), {
    password: ["yes", null], methods: ["any", null], permit_tty: ["yes", null], allow_users: ["absent", null],
  });
  assert.equal(hasAddressDifferences(input), false);
});

test("known switches, sources, contextual login verdicts and restrictions are compared", () => {
  const input = report();
  const target = input.address_probe.policy;
  target.password = "no";
  target.pubkey = "no";
  target.authorized_file = "none";
  target.ca = true;
  target.keys_command = true;
  target.details.standard_keys = false;
  target.details.principals_command = true;
  target.details.restrictions.keys_command_user = "specified";
  target.details.restrictions.principals_command_user = null;
  target.details.restrictions.tcp_forwarding = "remote";
  target.details.login_rules.allow_users = "no_match";
  target.details.login_rules.deny_groups = "match";
  assert.deepEqual(differences(input), {
    password: ["yes", "no"], pubkey: ["yes", "no"], authorized_file: ["standard", "none"], ca: ["false", "true"],
    keys_command: ["false", "true"], standard_keys: ["true", "false"], principals_command: ["false", "true"],
    keys_command_user: ["not_applicable", "specified"], tcp_forwarding: ["yes", "remote"],
    allow_users: ["absent", "no_match"], deny_groups: ["absent", "match"],
  });
  assert.deepEqual(differences(input, "unknown"), { principals_command_user: ["not_applicable", null] });
  assert.equal(hasAddressDifferences(input), true);
});

test("chain alternatives have no order, steps keep their order and repetition", () => {
  const input = report();
  const target = input.address_probe.policy;
  input.policy.methods = target.methods = "configured";
  input.policy.details.chains = [["publickey", "password"], ["keyboard-interactive:pam"], ["publickey", "password"]];
  target.details.chains = [["keyboard-interactive:pam"], ["publickey", "password"]];
  assert.deepEqual(differences(input), {});
  target.details.chains[1] = ["password", "publickey"];
  assert.deepEqual(differences(input).methods, ["keyboard-interactive:pam publickey,password", "keyboard-interactive:pam password,publickey"]);
  target.details.chains = null;
  assert.deepEqual(differences(input, "unknown").methods, ["keyboard-interactive:pam publickey,password", "configured"]);
  assert.equal(hasAddressDifferences(input), false);
  input.policy.methods = "any";
  input.policy.details.chains = null;
  assert.deepEqual(differences(input).methods, ["any", "configured"]);
});

test("comparison leaves real authorization and risk calculations isolated", () => {
  const input = report();
  const { address_probe: probe, ...actual } = input;
  probe.policy.password = "no";
  probe.policy.pubkey = "no";
  probe.policy.details.login_rules.deny_users = "match";
  probe.policy.details.strict_modes = "no";
  const original = structuredClone(input);
  assert.equal(hasAddressDifferences(input), true);
  for (const analyze of [authMethods, loginPath, keyAccess, auditFindings, serverRisk]) {
    assert.deepEqual(analyze(input), analyze(actual));
  }
  assert.deepEqual(input, original);
});

test("contextual comparison covers alternate SSH methods without assuming legacy values", () => {
  const input = report();
  Object.assign(input.address_probe.policy.details, { hostbased: "yes", gssapi: "yes" });
  assert.deepEqual(differences(input), { hostbased: ["no", "yes"], gssapi: ["no", "yes"] });
  delete input.policy.details.hostbased;
  assert.deepEqual(differences(input, "unknown").hostbased, [null, "yes"]);
});
