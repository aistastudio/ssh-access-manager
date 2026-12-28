import { test } from "node:test";
import assert from "node:assert/strict";
import { assessReceiptAccess, assessRecovery } from "../src/lib/receiptRecovery.ts";

const receipt = {
  receipt_id: "a".repeat(64),
  started_at_ms: 1000,
  checked_at_ms: null,
  verified_at_ms: null,
  outcome: "unassessed",
  historical_outcome: null,
  held: false,
  pin_matches: true,
};

const result = result => ({ kind: "result", result });
const failed = message => ({ kind: "error", message });
const file = (changes = {}) => result({
  checked_at_ms: 2000, file: "desired", listed: true, login: "profile", context_changed: false, ...changes,
});
const signIn = (changes = {}) => result({ checked_at_ms: 2500, login: "candidate", ...changes });
const marker = (changes = {}) => result({
  checked_at_ms: 3000, status: "matched", phase: "committed", updated_at_ms: 1500, ...changes,
});

test("saved history and a retention hold are separate from live observations", () => {
  for (const outcome of ["unassessed", "unknown", "committed", "rolled_back"]) {
    const saved = { ...receipt, outcome, held: true, checked_at_ms: 1200, verified_at_ms: 1100 };
    assert.equal(assessRecovery(saved), "checkFile");
  }
  assert.equal(assessRecovery({ ...receipt, held: true }, { state: file(), login: signIn(), marker: marker() }), "consistent");
});

test("the current file, separate candidate sign-in and matching terminal marker corroborate the proposed contents", () => {
  assert.equal(assessRecovery(receipt, { marker: marker(), login: signIn() }), "checkFile");
  for (const login of ["profile", "candidate"]) {
    const state = file({ login });
    assert.equal(assessRecovery(receipt, { state }), "checkMarker");
    assert.equal(assessRecovery(receipt, { state, marker: marker() }), "checkCandidate");
    assert.equal(assessRecovery(receipt, { state, login: signIn({ login: "profile" }), marker: marker() }), "checkCandidate");
    assert.equal(assessRecovery(receipt, { state, login: signIn() }), "checkMarker");
    assert.equal(assessRecovery(receipt, { state, login: signIn(), marker: marker() }), "consistent");
  }
});

test("rollback corroboration requires observed original contents and separate original sign-in", () => {
  const state = file({ file: "original", listed: false });
  const rolledBack = marker({ phase: "rolled_back" });
  assert.equal(assessRecovery(receipt, { state, marker: rolledBack }), "checkLogin");
  assert.equal(assessRecovery(receipt, { state, login: signIn(), marker: rolledBack }), "checkLogin");
  const login = signIn({ login: "profile" });
  assert.equal(assessRecovery(receipt, { state, login }), "checkMarker");
  assert.equal(assessRecovery(receipt, { state, login, marker: rolledBack }), "rolledBack");
  const absent = file({ file: "absent", listed: false });
  assert.equal(assessRecovery(receipt, { state: absent, login, marker: rolledBack }), "incomplete");
});

test("trust and context invalidation block recommendations even during a check", () => {
  const evidence = { state: file(), login: signIn(), marker: marker() };
  assert.equal(assessRecovery(receipt, evidence, "marker", true), "blocked");
  assert.equal(assessRecovery({ ...receipt, pin_matches: false, outcome: "disputed" }, evidence), "blocked");
  for (const message of ["checkHostKeyChanged", "checkProfileChanged", "checkSessionChanged"]) {
    const error = failed(`accessReceipts.${message}`);
    assert.equal(assessRecovery(receipt, { ...evidence, login: error }, "state"), "blocked");
  }
  assert.equal(assessRecovery(receipt, {}, "state"), "pending");
  assert.equal(assessRecovery(receipt, { state: file() }, "login"), "pending");
  assert.equal(assessRecovery(receipt, { state: file(), login: signIn() }, "marker"), "pending");
});

test("disputes and contradictory observations take precedence over a check in progress", () => {
  assert.equal(assessRecovery({ ...receipt, outcome: "disputed" }, {}, "state"), "conflict");
  assert.equal(assessRecovery(receipt, {
    marker: marker({ status: "conflict", phase: null, updated_at_ms: null }),
  }, "state"), "conflict");
  for (const historical of [
    { outcome: "committed", historical_outcome: null },
    { outcome: "unknown", historical_outcome: "committed" },
  ]) {
    const saved = { ...receipt, ...historical, checked_at_ms: 1200 };
    assert.equal(assessRecovery(saved, { marker: marker({ phase: "rolled_back" }) }, "login"), "conflict");
    assert.equal(assessRecovery(saved, { state: file({ file: "original", listed: false }) }), "conflict");
  }
  assert.equal(assessRecovery({ ...receipt, outcome: "rolled_back" }, { state: file() }), "conflict");
  for (const evidence of [
    { state: file({ listed: false }) },
    { state: file({ file: "original" }) },
    { state: file({ file: "absent" }) },
    { state: file({ file: "different" }), marker: marker() },
    { state: file(), marker: marker({ phase: "rolled_back" }) },
    { state: file({ file: "original", listed: false }), marker: marker() },
  ]) {
    assert.equal(assessRecovery(receipt, evidence, "login"), "conflict");
  }
});

test("changed file context and inconsistent timestamps make evidence stale", () => {
  assert.equal(assessRecovery(receipt, {
    state: file({ file: "different", context_changed: true }), marker: marker(),
  }, "login"), "stale");
  for (const evidence of [
    { state: file({ checked_at_ms: 999 }) },
    { login: signIn({ checked_at_ms: NaN }) },
    { marker: marker({ status: "stale", phase: null, updated_at_ms: null }) },
    { marker: marker({ updated_at_ms: 999 }) },
    { marker: marker({ updated_at_ms: 3001 }) },
  ]) {
    assert.equal(assessRecovery(receipt, evidence), "stale");
  }
  assert.equal(assessRecovery({ ...receipt, checked_at_ms: 999 }), "stale");
  assert.equal(assessRecovery({ ...receipt, checked_at_ms: 1200, verified_at_ms: 1201 }), "stale");
  assert.equal(assessRecovery({ ...receipt, checked_at_ms: 2200 }, { state: file() }), "stale");
});

test("a later marker update or file check prompts the corresponding observations again", () => {
  const updated = marker({ updated_at_ms: 2600 });
  assert.equal(assessRecovery(receipt, { state: file(), login: signIn(), marker: updated }), "checkFile");
  assert.equal(assessRecovery(receipt, {
    state: file(), login: signIn(), marker: updated, latestMarkerUpdate: 1500,
  }), "checkFile");
  const rechecked = file({ checked_at_ms: 2700 });
  assert.equal(assessRecovery(receipt, { state: rechecked, login: signIn(), marker: updated }), "checkCandidate");
  assert.equal(assessRecovery(receipt, {
    state: rechecked, login: signIn({ checked_at_ms: 2700 }), marker: updated,
  }), "consistent");
  assert.equal(assessRecovery(receipt, {
    state: file({ file: "original", listed: false }), marker: updated,
  }), "checkFile");
});

test("missing, pending, cancelled and failed evidence remains incomplete", () => {
  const state = file();
  const login = signIn();
  for (const status of ["missing", "unavailable"]) {
    const observed = marker({ status, phase: null, updated_at_ms: null });
    assert.equal(assessRecovery(receipt, { state, marker: observed }), "checkCandidate");
    assert.equal(assessRecovery(receipt, {
      state, login, marker: observed,
    }), "incomplete");
  }
  for (const changes of [{ phase: "pending" }, { phase: null }, { updated_at_ms: null }]) {
    assert.equal(assessRecovery(receipt, { state, login, marker: marker(changes) }), "incomplete");
  }
  assert.equal(assessRecovery(receipt, { state: file({ file: "different" }) }), "incomplete");
  assert.equal(assessRecovery(receipt, { state: failed("accessReceipts.checkCancelled") }), "incomplete");
  assert.equal(assessRecovery(receipt, {
    state, login: failed("accessReceipts.loginAuthRejected"), marker: marker(),
  }), "incomplete");
  assert.equal(assessRecovery(receipt, {
    state, login, marker: failed("accessReceipts.markerCheckUnavailable"),
  }), "incomplete");
});

test("a regressing server record cannot revive earlier observations", () => {
  const observed = { state: file(), login: signIn(), latestMarkerUpdate: 2600 };
  assert.equal(assessRecovery(receipt, { ...observed, marker: marker() }), "stale");
  assert.equal(assessRecovery(receipt, { ...observed, marker: failed("accessReceipts.markerCancelled") }), "checkFile");
  assert.equal(assessRecovery(receipt, { ...observed, marker: marker({ updated_at_ms: 2600 }) }), "checkFile");
});

test("a regressing file check cannot corroborate superseded observations", () => {
  const evidence = { state: file(), login: signIn(), marker: marker(), latestFileCheck: 2600 };
  assert.equal(assessRecovery(receipt, evidence), "stale");
  assert.equal(assessRecovery(receipt, {
    ...evidence, state: file({ checked_at_ms: 2600 }), login: signIn({ checked_at_ms: 2600 }),
  }), "consistent");
});

test("stored outcomes, controller markers and file sessions never confirm signed access", () => {
  for (const outcome of ["unassessed", "unknown", "committed", "rolled_back", "disputed"]) {
    const saved = { ...receipt, outcome, held: true, checked_at_ms: 1200, verified_at_ms: 1100 };
    assert.equal(assessReceiptAccess(saved), "unchecked");
    for (const role of ["profile", "candidate"]) {
      assert.equal(assessReceiptAccess(saved, { state: file({ login: role }), marker: marker() }), "unchecked");
      assert.equal(assessReceiptAccess(saved, { login: signIn({ login: role }) }), role);
    }
  }
});

test("signed access stays independent of the recovery status after each interruption boundary", () => {
  const beforeApproval = {
    state: file({ file: "original", listed: false }),
    marker: marker({ phase: "pending" }),
    login: failed("accessReceipts.loginAuthRejected"),
  };
  assert.equal(assessRecovery(receipt, beforeApproval), "incomplete");
  assert.equal(assessReceiptAccess(receipt, beforeApproval), "failed");

  const replacement = { state: file(), login: signIn() };
  const edited = { ...replacement, state: file({ file: "different" }) };
  const scenarios = [
    ["after replacement", replacement, marker(), "consistent"],
    ["after a manual edit", edited, marker(), "conflict"],
    ["before marker publication", replacement, marker({ phase: "pending" }), "incomplete"],
    ["before publication with a manual edit", edited, marker({ phase: "pending" }), "incomplete"],
    ["after marker publication without journal completion", replacement, marker(), "consistent"],
    ["after marker substitution", replacement, marker({ status: "conflict", phase: null, updated_at_ms: null }), "conflict"],
  ];
  for (const [scenario, observations, marker, recovery] of scenarios) {
    const evidence = { ...observations, marker };
    assert.equal(assessRecovery(receipt, evidence), recovery, scenario);
    assert.equal(assessReceiptAccess(receipt, evidence), "candidate", scenario);
  }
});

test("a signed login for the other role confirms only that role", () => {
  const original = signIn({ login: "profile" });
  const desired = { state: file({ login: "candidate" }), marker: marker(), login: original };
  assert.equal(assessRecovery(receipt, desired), "checkCandidate");
  assert.equal(assessReceiptAccess(receipt, desired), "profile");
  const rollback = {
    state: file({ file: "original", listed: false }), marker: marker({ phase: "rolled_back" }), login: signIn(),
  };
  assert.equal(assessRecovery(receipt, rollback), "checkLogin");
  assert.equal(assessReceiptAccess(receipt, rollback), "candidate");
  assert.equal(assessReceiptAccess(receipt, { login: failed("accessReceipts.loginKeyMismatch") }), "failed");
});

test("newer file reads or marker updates supersede earlier signed access", () => {
  const signed = { login: signIn() };
  const updated = marker({ updated_at_ms: 2600 });
  const rechecked = file({ checked_at_ms: 2600 });
  assert.equal(assessReceiptAccess(receipt, { ...signed, marker: marker() }), "candidate");
  assert.equal(assessReceiptAccess(receipt, { ...signed, marker: updated }), "stale");
  assert.equal(assessReceiptAccess(receipt, { ...signed, state: rechecked }), "stale");
  assert.equal(assessReceiptAccess(receipt, {
    ...signed, state: rechecked, marker: updated, login: signIn({ checked_at_ms: 2600 }),
  }), "candidate");
  assert.equal(assessReceiptAccess(receipt, { ...signed, marker: updated, latestMarkerUpdate: 2400 }), "stale");
  for (const state of [undefined, failed("accessReceipts.checkCancelled"), file()]) {
    assert.equal(assessReceiptAccess(receipt, { ...signed, state, latestFileCheck: 2600 }), "stale");
  }
  for (const markerResult of [undefined, failed("accessReceipts.markerCancelled"), marker()]) {
    assert.equal(assessReceiptAccess(receipt, { ...signed, marker: markerResult, latestMarkerUpdate: 2600 }), "stale");
  }
});

test("bad receipt, login or context times cannot present current access", () => {
  const signInResult = { login: signIn() };
  for (const changes of [
    { started_at_ms: -1 }, { started_at_ms: NaN }, { checked_at_ms: 999 },
    { checked_at_ms: 2600 }, { verified_at_ms: 999 }, { verified_at_ms: 1201, checked_at_ms: 1200 },
  ]) {
    assert.equal(assessReceiptAccess({ ...receipt, ...changes }, signInResult), "stale");
  }
  for (const checked_at_ms of [999, 2500.5, NaN, Number.MAX_SAFE_INTEGER + 1]) {
    assert.equal(assessReceiptAccess(receipt, { login: signIn({ checked_at_ms }) }), "stale");
  }
  assert.equal(assessReceiptAccess(receipt, { ...signInResult, state: file({ context_changed: true }) }), "stale");
});

test("active checks suspend signed access and cancelled login attempts differ from failures", () => {
  const signed = { login: signIn() };
  for (const pending of ["state", "marker", "login"]) {
    assert.equal(assessReceiptAccess(receipt, signed, pending), "checking");
    assert.equal(assessReceiptAccess(receipt, {}, pending), "checking");
  }
  for (const message of ["accessReceipts.checkCancelled", "accessReceipts.loginAgentCancelled"]) {
    assert.equal(assessReceiptAccess(receipt, { login: failed(message) }), "cancelled");
  }
  for (const message of ["accessReceipts.loginAuthRejected", "accessReceipts.loginUnconfirmed", "accessReceipts.loginAgentSignFailed"]) {
    assert.equal(assessReceiptAccess(receipt, { login: failed(message) }), "failed");
  }
  assert.equal(assessReceiptAccess(receipt, {
    ...signed, state: failed("accessReceipts.checkCancelled"), marker: failed("accessReceipts.markerCancelled"),
  }), "candidate");
});

test("AppLock, trust loss and profile or session invalidation override pending checks and signed access", () => {
  const signed = { login: signIn() };
  assert.equal(assessReceiptAccess(receipt, signed, "login", true), "blocked");
  assert.equal(assessReceiptAccess({ ...receipt, pin_matches: false }, signed), "blocked");
  for (const failure of ["checkHostKeyChanged", "checkProfileChanged", "checkSessionChanged"]) {
    for (const source of ["state", "marker", "login"]) {
      const evidence = { ...signed, [source]: failed(`accessReceipts.${failure}`) };
      assert.equal(assessReceiptAccess(receipt, evidence, "login"), "blocked");
    }
  }
});
