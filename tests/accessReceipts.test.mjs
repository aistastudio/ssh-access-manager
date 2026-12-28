import { test } from "node:test";
import assert from "node:assert/strict";
import en from "../src/locales/en.json" with { type: "json" };
import ru from "../src/locales/ru.json" with { type: "json" };
import {
  cancelAccessReceiptCheck,
  checkAccessReceipt,
  checkReceiptMarker,
  earlierReceiptOutcome,
  listAccessReceipts,
  listReceiptLoginKeys,
  newReceiptCheckId,
  receiptAgentLoginLabels,
  receiptCheckFailure,
  receiptFileMatches,
  receiptLoginFailure,
  receiptLoginLabels,
  receiptLoginRoles,
  receiptMarkerPhases,
  receiptMarkerStates,
  receiptOutcomes,
  receiptReadFailure,
  verifyReceiptLogin,
} from "../src/lib/accessReceipts.ts";

test("receipt history reads the shown profile in the current app protection revision", async () => {
  const shown = { id: "profile", host: "server.example", port: 2222, user: "alex" };
  const rows = [{
    receipt_id: "a".repeat(64),
    started_at_ms: 1000,
    checked_at_ms: null,
    verified_at_ms: null,
    outcome: "unassessed",
    historical_outcome: null,
    held: true,
    pin_matches: false,
  }];
  const calls = [];
  globalThis.window = { __TAURI_INTERNALS__: {
    invoke(command, args) {
      calls.push({ command, args });
      return rows;
    },
  } };
  try {
    assert.deepEqual(await listAccessReceipts(shown, 7), rows);
    assert.deepEqual(calls, [{ command: "list_access_receipts", args: { shown, revision: 7 } }]);
  } finally {
    delete globalThis.window;
  }
});

test("saved outcomes have distinct labels in both languages and distinguish follow-up guidance", () => {
  assert.deepEqual(Object.keys(receiptOutcomes).sort(), ["committed", "disputed", "rolled_back", "unassessed", "unknown"]);
  for (const catalog of [en, ru]) {
    const labels = Object.values(receiptOutcomes).map(({ label }) => catalog[label]);
    assert.ok(labels.every(Boolean));
    assert.equal(new Set(labels).size, labels.length);
    for (const outcome of ["unassessed", "unknown", "disputed"]) {
      assert.ok(catalog[receiptOutcomes[outcome].guidance]);
    }
  }
  assert.notEqual(receiptOutcomes.disputed.guidance, receiptOutcomes.unknown.guidance);
  assert.equal(receiptOutcomes.committed.guidance, undefined);
  assert.equal(receiptOutcomes.rolled_back.guidance, undefined);
});

test("unreadable history, changed profiles and invalidated lock sessions have distinct messages", () => {
  assert.equal(receiptReadFailure({ code: "AppLocked" }), "accessReceipts.sessionChanged");
  assert.equal(receiptReadFailure({ code: "PlanStale" }), "accessReceipts.profileChanged");
  assert.equal(receiptReadFailure({ code: "Io", message: "/sensitive/path" }), "accessReceipts.unavailable");
  assert.equal(receiptReadFailure(null), "accessReceipts.unavailable");
});

test("inconclusive outcomes can show earlier evidence without a confirmation timestamp", () => {
  const receipt = { outcome: "unknown", historical_outcome: null, verified_at_ms: null };
  assert.equal(earlierReceiptOutcome(receipt), null);
  const commit = earlierReceiptOutcome({ ...receipt, historical_outcome: "committed" });
  const rollback = earlierReceiptOutcome({ ...receipt, historical_outcome: "rolled_back" });
  assert.equal(commit, "accessReceipts.earlierCommit");
  assert.equal(rollback, "accessReceipts.earlierRollback");
  for (const catalog of [en, ru]) {
    assert.ok(catalog[commit] && catalog[rollback]);
    assert.notEqual(catalog[commit], catalog[receiptOutcomes.committed.label]);
    assert.notEqual(catalog[rollback], catalog[receiptOutcomes.rolled_back.label]);
  }
  assert.equal(earlierReceiptOutcome({ outcome: "disputed", historical_outcome: "committed" }), null);
});

test("live receipt check and cancellation use the same unique request identifier", async () => {
  const shown = { id: "profile", host: "server.example", port: 2222, user: "alex" };
  const receiptId = "a".repeat(64);
  const requestId = newReceiptCheckId();
  assert.match(requestId, /^[0-9a-f]{32}$/);
  assert.notEqual(newReceiptCheckId(), requestId);
  const result = { checked_at_ms: 1000, file: "original", listed: false, login: "profile", context_changed: true };
  const calls = [];
  globalThis.window = { __TAURI_INTERNALS__: {
    invoke(command, args) {
      calls.push({ command, args });
      return command === "check_access_receipt" ? result : undefined;
    },
  } };
  try {
    assert.deepEqual(await checkAccessReceipt(shown, 7, receiptId, requestId), result);
    await cancelAccessReceiptCheck(requestId);
    assert.deepEqual(calls, [
      { command: "check_access_receipt", args: { shown, revision: 7, receiptId, requestId } },
      { command: "cancel_access_receipt_check", args: { requestId } },
    ]);
  } finally {
    delete globalThis.window;
  }
});

test("live file comparisons and check failures have distinct localized messages", () => {
  assert.deepEqual(Object.keys(receiptFileMatches).sort(), ["absent", "desired", "different", "original"]);
  const errors = {
    AppLocked: "accessReceipts.checkSessionChanged",
    PlanStale: "accessReceipts.checkProfileChanged",
    Unavailable: "accessReceipts.checkUnavailable",
    HostKeyChanged: "accessReceipts.checkHostKeyChanged",
    UnsupportedSource: "accessReceipts.checkUnsupportedSource",
    KeyMismatch: "accessReceipts.checkKeyMismatch",
    Incomplete: "accessReceipts.checkIncomplete",
    Cancelled: "accessReceipts.checkCancelled",
    Busy: "accessReceipts.checkBusy",
    MarkerUnavailable: "accessReceipts.markerCheckUnavailable",
  };
  for (const [code, message] of Object.entries(errors)) {
    assert.equal(receiptCheckFailure({ code, message: "/sensitive/path" }), message);
  }
  for (const cause of [null, { code: "toString" }, { code: "Unexpected", message: "/sensitive/path" }]) {
    assert.equal(receiptCheckFailure(cause), errors.Unavailable);
  }
  for (const catalog of [en, ru]) {
    for (const keys of [Object.values(errors), Object.values(receiptFileMatches)]) {
      const translations = keys.map(key => catalog[key]);
      assert.ok(translations.every(Boolean));
      assert.equal(new Set(translations).size, keys.length);
    }
    assert.ok(catalog["history.receipt_check"]);
  }
});

test("marker query uses only the shown profile, revision, receipt and cancellable request ID", async () => {
  const shown = { id: "profile", host: "server.example", port: 2222, user: "alex" };
  const receiptId = "a".repeat(64);
  const requestId = newReceiptCheckId();
  const result = { checked_at_ms: 1000, status: "matched", phase: "pending", updated_at_ms: 999 };
  const calls = [];
  globalThis.window = { __TAURI_INTERNALS__: {
    invoke(command, args) {
      calls.push({ command, args });
      if (command === "check_receipt_marker") return result;
    },
  } };
  try {
    assert.deepEqual(await checkReceiptMarker(shown, 7, receiptId, requestId), result);
    await cancelAccessReceiptCheck(requestId);
    assert.deepEqual(calls, [
      { command: "check_receipt_marker", args: { shown, revision: 7, receiptId, requestId } },
      { command: "cancel_access_receipt_check", args: { requestId } },
    ]);
  } finally {
    delete globalThis.window;
  }
});

test("marker statuses, phases, safe next steps and history have distinct localized copy", () => {
  assert.deepEqual(Object.keys(receiptMarkerStates).sort(), ["conflict", "matched", "missing", "stale", "unavailable"]);
  assert.deepEqual(Object.keys(receiptMarkerPhases).sort(), ["committed", "pending", "rolled_back"]);
  for (const catalog of [en, ru]) {
    const messages = [...Object.values(receiptMarkerStates).flatMap(({ label, guidance }) => [label, guidance]),
      ...Object.values(receiptMarkerPhases), "accessReceipts.markerScope", "accessReceipts.markerNext",
      "history.receipt_marker", "history.markerQueryDone", "history.markerQueryIncomplete"].map(key => catalog[key]);
    assert.ok(messages.every(Boolean));
    assert.equal(new Set(messages).size, messages.length);
  }
});

test("receipt key listing is separate from signed login with one explicit key", async () => {
  const shown = { id: "profile", host: "server.example", port: 2222, user: "alex" };
  const receiptId = "a".repeat(64);
  const requestId = newReceiptCheckId();
  const key = { path: "/approved/id_access", name: "id_access", fingerprint: "SHA256:key", login: "candidate", encrypted: false };
  const protectedKey = { ...key, path: "/approved/id_locked", name: "id_locked", encrypted: true };
  const agentRequestId = newReceiptCheckId();
  const result = { checked_at_ms: 1000, login: "candidate" };
  const calls = [];
  globalThis.window = { __TAURI_INTERNALS__: {
    invoke(command, args) {
      calls.push({ command, args });
      if (command === "list_receipt_login_keys") return [key, protectedKey];
      if (command === "verify_receipt_login") return result;
    },
  } };
  try {
    assert.deepEqual(await listReceiptLoginKeys(shown, 7, receiptId), [key, protectedKey]);
    assert.deepEqual(calls, [{ command: "list_receipt_login_keys", args: { shown, revision: 7, receiptId } }]);
    assert.deepEqual(await verifyReceiptLogin(shown, 7, receiptId, requestId, key, false), result);
    assert.deepEqual(await verifyReceiptLogin(shown, 7, receiptId, agentRequestId, protectedKey, true), result);
    await cancelAccessReceiptCheck(agentRequestId);
    assert.deepEqual(calls.slice(1), [
      { command: "verify_receipt_login", args: {
        shown, revision: 7, receiptId, requestId, privatePath: key.path, fingerprint: key.fingerprint, useAgent: false,
      } },
      { command: "verify_receipt_login", args: {
        shown, revision: 7, receiptId, requestId: agentRequestId, privatePath: protectedKey.path,
        fingerprint: protectedKey.fingerprint, useAgent: true,
      } },
      { command: "cancel_access_receipt_check", args: { requestId: agentRequestId } },
    ]);
  } finally {
    delete globalThis.window;
  }
});

test("receipt sign-in cannot pair a response for another role with the selected key", async () => {
  const key = { path: "/approved/id_access", fingerprint: "SHA256:key", login: "candidate" };
  globalThis.window = { __TAURI_INTERNALS__: {
    invoke() { return { checked_at_ms: 1000, login: "profile" }; },
  } };
  try {
    await assert.rejects(verifyReceiptLogin({}, 7, "a".repeat(64), newReceiptCheckId(), key, false),
      { code: "SelectedKeyMismatch" });
  } finally {
    delete globalThis.window;
  }
});

test("receipt sign-in labels and failures distinguish key role, rejection and incomplete proof", () => {
  const errors = {
    KeyLocked: "accessReceipts.loginKeyLocked",
    AgentUnavailable: "accessReceipts.loginAgentUnavailable",
    AgentKeyMissing: "accessReceipts.loginAgentKeyMissing",
    AgentSignFailed: "accessReceipts.loginAgentSignFailed",
    AuthRejected: "accessReceipts.loginAuthRejected",
    LoginUnconfirmed: "accessReceipts.loginUnconfirmed",
    KeyUnsupported: "accessReceipts.loginKeyUnsupported",
    SelectedKeyMismatch: "accessReceipts.loginKeyMismatch",
  };
  for (const [code, message] of Object.entries(errors)) {
    assert.equal(receiptLoginFailure({ code, message: "/sensitive/path" }), message);
  }
  for (const code of ["AppLocked", "PlanStale", "HostKeyChanged", "Cancelled", "Busy", "toString"]) {
    assert.equal(receiptLoginFailure({ code }), receiptCheckFailure({ code }));
  }
  assert.equal(receiptLoginFailure({ code: "Incomplete" }), errors.LoginUnconfirmed);
  for (const catalog of [en, ru]) {
    const labels = [...Object.values(errors), ...Object.values(receiptLoginLabels), ...Object.values(receiptAgentLoginLabels),
      ...Object.values(receiptLoginRoles), "accessReceipts.loginAgentVerify", "accessReceipts.loginAgentScope",
      "accessReceipts.loginAgentChecking", "history.receipt_login", "history.receipt_agent_login", "history.agentConfirmed",
      "history.AgentUnavailable", "history.AgentKeyMissing", "history.AgentSignFailed"].map(key => catalog[key]);
    assert.ok(labels.every(Boolean));
    assert.equal(new Set(labels).size, labels.length);
  }
});
