import { test } from "node:test";
import assert from "node:assert/strict";
import ru from "../src/locales/ru.json" with { type: "json" };
import {
  cancelAccessPreview,
  cancelPreviewBackup,
  listPreviewBackups,
  prepareAccessPreview,
  previewBackupFailure,
  recheckAccessPreview,
  verifyPreviewBackup,
} from "../src/lib/accessPreview.ts";

test("preview IPC binds both reads to AppLock and keeps native cancellation distinct", async () => {
  const shown = { id: "profile", host: "host.example", port: 2222, user: "alex" };
  const plan = { planId: "preview", digest: "b".repeat(64) };
  const prepared = { plan_id: plan.planId, digest: plan.digest };
  const reviewed = { conflict: false, current: "a".repeat(64), changed: [], backup_checked_at_ms: 1700000000000 };
  const backupRequestId = "ab".repeat(16);
  const calls = [];
  globalThis.window = { __TAURI_INTERNALS__: {
    invoke(command, args) {
      calls.push({ command, args });
      if (command === "prepare_access_preview") return prepared;
      if (command === "recheck_access_preview") return args.language === "ru" ? null : reviewed;
    },
  } };
  try {
    assert.deepEqual(await prepareAccessPreview(shown, "/keys/id_login", "SHA256:fixture", 7), prepared);
    assert.equal(await recheckAccessPreview(plan, shown.host, 7, "ru", null), null);
    const extendedRef = { ...plan, alias: "backup", fingerprint: "SHA256:fixture", checked_at_ms: 123, use_agent: true };
    assert.deepEqual(await recheckAccessPreview(extendedRef, shown.host, 11, "en", backupRequestId), reviewed);
    await cancelAccessPreview(plan);
    assert.deepEqual(calls, [
      { command: "prepare_access_preview", args: { shown, privatePath: "/keys/id_login", keyFingerprint: "SHA256:fixture", revision: 7 } },
      { command: "recheck_access_preview", args: { ...plan, host: shown.host, revision: 7, language: "ru", backupRequestId: null } },
      { command: "recheck_access_preview", args: { ...plan, host: shown.host, revision: 11, language: "en", backupRequestId } },
      { command: "cancel_access_preview", args: plan },
    ]);
  } finally {
    delete globalThis.window;
  }
});

test("recheck keeps observed differences and uses only valid historical sign-in evidence", async () => {
  const plan = { planId: "preview", digest: "b".repeat(64) };
  const observed = { conflict: true, current: null, changed: ["source", "content"] };
  let timestamp = 1700000000000;
  globalThis.window = { __TAURI_INTERNALS__: {
    invoke() { return { ...observed, backup_checked_at_ms: timestamp }; },
  } };
  try {
    const check = (requestId) => recheckAccessPreview(plan, "host.example", 7, "ru", requestId);
    const requestId = "ab".repeat(16);
    assert.deepEqual(await check(requestId), { ...observed, backup_checked_at_ms: timestamp });
    assert.deepEqual(await check(null), { ...observed, backup_checked_at_ms: null });
    for (timestamp of [null, undefined, "1700000000000", -1, 0, 1.5, Number.MAX_SAFE_INTEGER]) {
      assert.deepEqual(await check(requestId), { ...observed, backup_checked_at_ms: null });
    }
  } finally {
    delete globalThis.window;
  }
});

test("backup preview keeps choices local and binds a signed SSH check to its selected key and method", async () => {
  const plan = { planId: "preview", digest: "b".repeat(64) };
  const profile = { id: "backup", alias: "backup-login", host: "host.example", port: 2222, user: "backup" };
  const backup = { profile, fingerprint: "SHA256:fixture", encrypted: false };
  const agentProfile = { ...profile, id: "encrypted", alias: "agent-login" };
  const agentBackup = { profile: agentProfile, fingerprint: "SHA256:protected", encrypted: true };
  const requestId = "ab".repeat(16);
  const agentRequestId = "bc".repeat(16);
  const verified = { checked_at_ms: 123, fingerprint: backup.fingerprint, use_agent: false };
  const agentVerified = { checked_at_ms: 456, fingerprint: agentBackup.fingerprint, use_agent: true };
  const calls = [];
  let result = verified;
  globalThis.window = { __TAURI_INTERNALS__: {
    invoke(command, args) {
      calls.push({ command, args });
      if (command === "list_preview_backups") return [backup, agentBackup];
      if (command === "verify_preview_backup") return result;
    },
  } };
  try {
    assert.deepEqual(await listPreviewBackups(plan, 7), [backup, agentBackup]);
    assert.deepEqual(calls, [{ command: "list_preview_backups", args: { ...plan, revision: 7 } }]);
    assert.deepEqual(await verifyPreviewBackup(plan, 7, backup, requestId, false), verified);
    result = agentVerified;
    assert.deepEqual(await verifyPreviewBackup(plan, 7, agentBackup, agentRequestId, true), agentVerified);
    await cancelPreviewBackup(agentRequestId);
    await assert.rejects(verifyPreviewBackup(plan, 7, agentBackup, "cd".repeat(16), false), { code: "SelectedMethodMismatch" });
    await assert.rejects(verifyPreviewBackup(plan, 7, backup, "cd".repeat(16), true), { code: "SelectedMethodMismatch" });
    assert.deepEqual(calls.slice(1), [
      { command: "verify_preview_backup", args: { ...plan, revision: 7, shown: profile, fingerprint: backup.fingerprint, requestId, useAgent: false } },
      { command: "verify_preview_backup", args: {
        ...plan, revision: 7, shown: agentProfile, fingerprint: agentBackup.fingerprint, requestId: agentRequestId, useAgent: true,
      } },
      { command: "cancel_preview_backup", args: { requestId: agentRequestId } },
    ]);
    result = { ...agentVerified, fingerprint: "SHA256:different" };
    await assert.rejects(verifyPreviewBackup(plan, 7, agentBackup, "de".repeat(16), true), { code: "SelectedKeyMismatch" });
    result = { ...agentVerified, use_agent: false };
    await assert.rejects(verifyPreviewBackup(plan, 7, agentBackup, "ef".repeat(16), true), { code: "SelectedMethodMismatch" });
    result = { checked_at_ms: 123, fingerprint: backup.fingerprint };
    await assert.rejects(verifyPreviewBackup(plan, 7, backup, "fa".repeat(16), false), { code: "SelectedMethodMismatch" });
    result = null;
    await assert.rejects(verifyPreviewBackup(plan, 7, backup, "aa".repeat(16), false), { code: "ResultUnknown" });
    for (const [index, checkedAt] of [undefined, "123", -1, 0, 1.5, Number.MAX_SAFE_INTEGER].entries()) {
      result = { ...verified, checked_at_ms: checkedAt };
      await assert.rejects(verifyPreviewBackup(plan, 7, backup, `bb${index}`.padEnd(32, "0"), false), { code: "ResultUnknown" });
    }
    assert.equal(calls.length, 14);
  } finally {
    delete globalThis.window;
  }
});

test("backup preview errors use localized messages without echoing unknown native details", () => {
  const logFailure = "ipc.message.could.not.save.this.attempt.in.the.connection.log.launch.blocked.check.p";
  const busy = "ipc.message.an.audit.is.already.running.for.this.host.or.the.concurrent.audit.limit";
  assert.equal(previewBackupFailure({ code: "InvalidInput", message: ru[busy] }), busy);
  assert.equal(previewBackupFailure({ code: "InvalidInput", message: "opaque output" }), "accessPreview.backupSelectionChanged");
  assert.equal(previewBackupFailure({ code: "Io", message: ru[logFailure] }), logFailure);
  assert.equal(previewBackupFailure({ code: "Io", message: "/private/fixture/agent" }), "accessPreview.backupFailed");
  assert.equal(previewBackupFailure({ code: "AgentUnavailable", message: "/private/fixture/agent" }), "accessReceipts.loginAgentUnavailable");
  assert.equal(previewBackupFailure({ code: "AgentKeyMissing", message: "opaque output" }), "accessReceipts.loginAgentKeyMissing");
  assert.equal(previewBackupFailure({ code: "AgentSignFailed", message: "opaque output" }), "accessReceipts.loginAgentSignFailed");
});
