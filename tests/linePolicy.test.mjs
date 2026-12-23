import { test } from "node:test";
import assert from "node:assert/strict";
import { linePolicy } from "../src/lib/linePolicy.ts";

function report(restrictions = {}, policy = {}, details = {}, uid = 1000) {
  return {
    uid,
    policy: {
      pubkey: "yes", password: "yes", methods: "any", authorized_file: "standard", ...policy,
      details: { source: "sshd_t", standard_keys: true, chains: null, restrictions, ...details },
    },
  };
}

function line(options, restricted = Boolean(options?.length)) {
  return { fingerprint: "synthetic", algorithm: "ssh-ed25519", line: 1, restricted, options };
}

const assess = (options, restrictions) => linePolicy(report(restrictions), line(options));
const states = (result) => Object.fromEntries(result.items.map(({ feature, state }) => [feature, state]));

test("only relevant explicit options in direct-key rows are compared", () => {
  for (const options of [undefined, null, [], ["permitopen", "permitlisten", "from", "tunnel", "environment"]]) {
    assert.deepEqual(linePolicy({ policy: null, uid: 1000 }, line(options)), {
      reason: "noOptions", conflict: false, incomplete: false, items: [],
    });
  }
  assert.deepEqual(assess(["cert-authority", "pty", "command"], { permit_tty: "no", force_command: "other" }), {
    reason: "ca", conflict: false, incomplete: false, items: [],
  });
  for (const options of [undefined, null]) {
    assert.deepEqual(linePolicy(report(), line(options, true)), {
      reason: "unknownOptions", conflict: false, incomplete: true, items: [],
    });
  }
});

test("comparison requires an applicable account policy with a viable key route", () => {
  const row = line(["pty"]);
  for (const input of [report({}, { pubkey: "no" }), report({}, { authorized_file: "none" }, { standard_keys: false }),
    report({}, { methods: "configured" }, { chains: [["password"]] })]) {
    assert.deepEqual(linePolicy(input, row), { reason: "excluded", conflict: false, incomplete: false, items: [] });
  }
  for (const input of [report({}, {}, { source: "sshd_global" }), report({}, {}, {}, 0),
    { policy: { pubkey: "yes" }, uid: 1000 }, report({}, {}, { standard_keys: null })]) {
    assert.deepEqual(linePolicy(input, row), { reason: "unknownPolicy", conflict: false, incomplete: true, items: [] });
  }
  for (const input of [report({ permit_tty: "no" }, {}, { source: "sshd_g" }),
    report({ permit_tty: "no" }, { methods: "configured" }, { chains: [["publickey", "password"]] })]) {
    assert.equal(linePolicy(input, row).conflict, true);
  }
});

test("restrict resets flags and later applicable option wins", () => {
  const allDenied = {
    pty: "keyDenied", userRc: "keyDenied", agent: "keyDenied", x11: "keyDenied",
    tcpLocal: "keyDenied", tcpRemote: "keyDenied", socketLocal: "keyDenied", socketRemote: "keyDenied",
  };
  const restrictions = { disable_forwarding: "yes", permit_tty: "no", user_rc: "no" };
  const reset = assess(["pty", "agent-forwarding", "port-forwarding", "user-rc", "restrict"], restrictions);
  assert.deepEqual(states(reset), allDenied);
  assert.equal(reset.conflict, false);
  assert.equal(reset.incomplete, false);
  assert.ok(reset.items.every(({ option }) => option === "restrict"));
  const reopened = assess(["restrict", "pty", "no-pty", "pty", "user-rc", "agent-forwarding", "no-agent-forwarding", "x11-forwarding", "port-forwarding"], restrictions);
  assert.deepEqual(states(reopened), {
    ...allDenied,
    pty: "serverDenied", userRc: "serverDenied", x11: "serverDenied", tcpLocal: "serverDenied",
    tcpRemote: "serverDenied", socketLocal: "serverDenied", socketRemote: "serverDenied",
  });
  assert.equal(reopened.conflict, true);
  assert.equal(reopened.incomplete, false);
  assert.deepEqual(reopened.items.find(({ feature }) => feature === "x11"), {
    feature: "x11", option: "x11-forwarding", directive: "DisableForwarding", value: "yes", state: "serverDenied",
  });
});

test("DisableForwarding affects only forwarding options and a specific denial suffices", () => {
  const disabled = assess(["pty", "user-rc", "agent-forwarding", "x11-forwarding"], {
    disable_forwarding: "yes", permit_tty: "yes", user_rc: "yes", agent_forwarding: "yes", x11_forwarding: "yes",
  });
  assert.deepEqual(states(disabled), { pty: "notDenied", userRc: "notDenied", agent: "serverDenied", x11: "serverDenied" });
  const partial = assess(["agent-forwarding", "x11-forwarding", "pty"], { agent_forwarding: "no", x11_forwarding: "yes" });
  assert.deepEqual(states(partial), { pty: "unknown", agent: "serverDenied", x11: "unknown" });
  assert.equal(partial.conflict, true);
  assert.equal(partial.incomplete, true);
  assert.deepEqual(partial.items.find(({ feature }) => feature === "agent"), {
    feature: "agent", option: "agent-forwarding", directive: "AllowAgentForwarding", value: "no", state: "serverDenied",
  });
});

test("TCP and StreamLocal forwarding retain independent directions", () => {
  for (const disable_forwarding of ["no", null]) {
    const permittedState = disable_forwarding === "no" ? "notDenied" : "unknown";
    assert.deepEqual(states(assess(["port-forwarding"], { disable_forwarding, tcp_forwarding: "local", streamlocal_forwarding: "remote" })), {
      tcpLocal: permittedState, tcpRemote: "serverDenied", socketLocal: "serverDenied", socketRemote: permittedState,
    });
  }
  assert.deepEqual(states(assess(["port-forwarding"], { disable_forwarding: "no", tcp_forwarding: "yes", streamlocal_forwarding: "no" })), {
    tcpLocal: "notDenied", tcpRemote: "notDenied", socketLocal: "serverDenied", socketRemote: "serverDenied",
  });
  assert.deepEqual(states(assess(["port-forwarding", "no-port-forwarding"], { disable_forwarding: "yes" })), {
    tcpLocal: "keyDenied", tcpRemote: "keyDenied", socketLocal: "keyDenied", socketRemote: "keyDenied",
  });
});

test("command comparison identifies priority without inferring command contents or PTY", () => {
  for (const [value, state] of [["other", "overridden"], ["internal-sftp", "overridden"], ["none", "notDenied"], [null, "unknown"]]) {
    const result = assess(["command"], { force_command: value, permit_tty: "no" });
    assert.deepEqual(result.items, [{ feature: "command", option: "command", directive: "ForceCommand", value, state }]);
    assert.equal(result.conflict, state === "overridden");
    assert.equal(result.incomplete, state === "unknown");
  }
});

test("unavailable policy precludes comparison even for explicit positive options and command", () => {
  const row = line(["pty", "user-rc", "agent-forwarding", "x11-forwarding", "port-forwarding", "command"]);
  assert.deepEqual(linePolicy({ policy: null, uid: 1000 }, row), {
    reason: "unknownPolicy", conflict: false, incomplete: true, items: [],
  });
});

test("legacy account policy without restrictions still compares all explicit relevant options as unknown", () => {
  const legacy = report();
  delete legacy.policy.details.restrictions;
  assert.equal(Object.hasOwn(legacy.policy.details, "restrictions"), false);
  const row = line(["pty", "user-rc", "agent-forwarding", "x11-forwarding", "port-forwarding", "command"]);
  for (const input of [legacy, report(null)]) {
    const result = linePolicy(input, row);
    assert.equal(result.reason, "compared");
    assert.equal(result.incomplete, true);
    assert.equal(result.conflict, false);
    assert.deepEqual(states(result), {
      pty: "unknown", userRc: "unknown", agent: "unknown", x11: "unknown", tcpLocal: "unknown",
      tcpRemote: "unknown", socketLocal: "unknown", socketRemote: "unknown", command: "unknown",
    });
    assert.ok(result.items.every(({ value }) => value === null));
  }
});

test("missing and unexpected restriction values never establish a permission or expose their content", () => {
  for (const restrictions of [{}, { force_command: "unexpected", permit_tty: "unexpected", streamlocal_forwarding: "unexpected" }]) {
    const result = assess(["pty", "user-rc", "agent-forwarding", "x11-forwarding", "port-forwarding", "command"], restrictions);
    assert.equal(result.reason, "compared");
    assert.equal(result.incomplete, true);
    assert.equal(result.conflict, false);
    assert.equal(result.items.length, 9);
    assert.ok(result.items.every(({ state, value }) => state === "unknown" && value === null));
  }
  const result = assess(["no-pty", "no-user-rc", "no-agent-forwarding", "no-x11-forwarding"], {});
  assert.ok(result.items.every(({ state }) => state === "keyDenied"));
  assert.equal(result.incomplete, false);
});
