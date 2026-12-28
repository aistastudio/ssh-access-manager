import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import { evidence, scenarios, startedAt } from "./fixtures/receiptInterruption.mjs";

const bridge = fileURLToPath(new URL("../scripts/check-receipt-interruption.mjs", import.meta.url));

function runBridge(input) {
  const result = spawnSync(process.execPath, [bridge], { input, encoding: "utf8", timeout: 5000 });
  assert.ifError(result.error);
  return result;
}

function assertRejected(input, label) {
  const { status, signal, stdout, stderr } = runBridge(input);
  assert.equal(signal, null, label);
  assert.equal(status, 1, label);
  assert.equal(stdout, "", label);
  assert.equal(stderr, "FAIL receipt interruption evidence\n", label);
}

test("the receipt interruption bridge runs the recovery assessor for all thirteen scenarios", () => {
  for (const [scenario, { status: expected }] of Object.entries(scenarios)) {
    const { status, signal, stdout, stderr } = runBridge(JSON.stringify(evidence(scenario), null, 2));
    assert.equal(signal, null, scenario);
    assert.equal(status, 0, scenario);
    assert.equal(stdout, `PASS ${scenario} ${expected}\n`);
    assert.equal(stderr, "", scenario);
  }
});

test("the receipt interruption bridge rejects unredacted, extra or missing fields", () => {
  for (const [label, change] of [
    ["unredacted receipt ID", value => { value.receipt.receipt_id = "a".repeat(64); }],
    ["extra top-level field", value => { value.host = "fixture.invalid"; }],
    ["top-level operation identifier", value => { value.operation = "a".repeat(64); }],
    ["top-level plan digest", value => { value.plan_digest = "b".repeat(64); }],
    ["extra receipt field", value => { value.receipt.path = "fixture-path"; }],
    ["extra marker field", value => { value.marker.detail = "fixture-detail"; }],
    ["extra file field", value => { value.file.detail = "fixture-detail"; }],
    ["extra login error field", value => { value.login.message = "fixture-detail"; }],
    ["missing history field", value => { delete value.receipt.historical_outcome; }],
    ["array in place of an object", value => { value.marker = []; }],
  ]) {
    const value = evidence();
    change(value);
    assertRejected(JSON.stringify(value), label);
  }
  const after = evidence("after");
  after.login.detail = "fixture-detail";
  assertRejected(JSON.stringify(after), "extra confirmed login field");

  const json = JSON.stringify(evidence());
  assertRejected(json.replace('"receipt_id":', '"receipt_id":"fixture-detail","receipt_id":'), "duplicate receipt ID");
});

test("the receipt interruption bridge requires fresh evidence of the specified event", () => {
  for (const [scenario, label, change] of [
    ["before", "unknown scenario", value => { value.scenario = "unknown"; }],
    ["before", "saved assessment", value => { value.receipt.outcome = "committed"; }],
    ["before", "pending must match the receipt", value => { value.marker.status = "missing"; }],
    ["before", "pending phase", value => { value.marker.phase = "committed"; }],
    ["before", "observed rejection", value => { value.login.code = "LoginUnconfirmed"; }],
    ["before", "inconsistent listing", value => { value.file.listed = true; }],
    ["before", "file check predates marker", value => { value.file.checked_at_ms = startedAt + 12; }],
    ["after", "signed login predates file check", value => { value.login.checked_at_ms = startedAt + 25; }],
    ["after", "unsafe timestamp", value => { value.marker.checked_at_ms = 2 ** 53; }],
    ["after", "file context changed", value => { value.file.context_changed = true; }],
    ["edited", "file still matches", value => { value.file.file = "desired"; }],
    ["edited", "candidate was not confirmed", value => { value.login.login = "profile"; }],
  ]) {
    const value = evidence(scenario);
    change(value);
    assertRejected(JSON.stringify(value), label);
  }
});

test("the receipt interruption bridge requires fresh observations after an unpublished replacement", () => {
  for (const scenario of ["pending", "lost", "conflict", "version"]) {
    for (const [label, change] of [
      ["committed marker", value => { value.marker.phase = "committed"; }],
      ["unmatched marker", value => { value.marker.status = "missing"; }],
      ["candidate missing from file", value => { value.file.listed = false; }],
      ["file read authenticated as candidate", value => { value.file.login = "candidate"; }],
      ["prior file check", value => { value.file.checked_at_ms = startedAt + 15; }],
      ["rejected candidate login", value => { value.login = { code: "AuthRejected" }; }],
      ["profile login instead of candidate", value => { value.login.login = "profile"; }],
      ["prior candidate login", value => { value.login.checked_at_ms = startedAt + 25; }],
    ]) {
      const value = evidence(scenario);
      change(value);
      assertRejected(JSON.stringify(value), `${scenario}: ${label}`);
    }
  }

  const pendingAsConflict = evidence("pending");
  pendingAsConflict.scenario = "conflict";
  assertRejected(JSON.stringify(pendingAsConflict), "conflict requires different file bytes");

  const conflictAsLost = evidence("conflict");
  conflictAsLost.scenario = "lost";
  assertRejected(JSON.stringify(conflictAsLost), "lost requires matching desired file bytes");

  const conflictAsVersion = evidence("conflict");
  conflictAsVersion.scenario = "version";
  assertRejected(JSON.stringify(conflictAsVersion), "version requires matching desired file bytes");
});

test("the receipt interruption bridge checks matched committed markers and fresh observations", () => {
  for (const [scenario, label, change] of [
    ["published", "pending marker", value => { value.marker.phase = "pending"; }],
    ["published", "null marker update time", value => { value.marker.updated_at_ms = null; }],
    ["confirmed", "marker update predates receipt", value => { value.marker.updated_at_ms = startedAt - 1; }],
    ["copied", "marker check predates update", value => { value.marker.checked_at_ms = startedAt + 5; }],
    ["unlogged", "file check predates marker", value => { value.file.checked_at_ms = startedAt + 15; }],
    ["unlogged", "signed login predates file check", value => { value.login.checked_at_ms = startedAt + 25; }],
    ["modified", "matching desired file", value => { value.file.file = "desired"; }],
    ["modified", "foreign marker with no phase or update", value => { value.marker = evidence("substituted").marker; }],
  ]) {
    const value = evidence(scenario);
    change(value);
    assertRejected(JSON.stringify(value), `${scenario}: ${label}`);
  }
});

test("the receipt interruption bridge requires fresh, redacted observations of a foreign marker", () => {
  for (const [label, change] of [
    ["matched marker", value => { value.marker = evidence("published").marker; }],
    ["reported phase", value => { value.marker.phase = "committed"; }],
    ["reported update time", value => { value.marker.updated_at_ms = startedAt + 10; }],
    ["missing update time", value => { delete value.marker.updated_at_ms; }],
    ["marker operation identifier", value => { value.marker.operation = "a".repeat(64); }],
    ["marker plan digest", value => { value.marker.plan_digest = "b".repeat(64); }],
    ["marker check predates receipt", value => { value.marker.checked_at_ms = startedAt - 1; }],
    ["unsafe marker check time", value => { value.marker.checked_at_ms = 2 ** 53; }],
    ["file check predates marker", value => { value.file.checked_at_ms = startedAt + 15; }],
    ["different file", value => { value.file.file = "different"; }],
    ["candidate missing from file", value => { value.file.listed = false; }],
    ["file read authenticated as candidate", value => { value.file.login = "candidate"; }],
    ["file context changed", value => { value.file.context_changed = true; }],
    ["profile login instead of candidate", value => { value.login.login = "profile"; }],
    ["signed login predates file check", value => { value.login.checked_at_ms = startedAt + 25; }],
  ]) {
    const value = evidence("substituted");
    change(value);
    assertRejected(JSON.stringify(value), label);
  }
  const json = JSON.stringify(evidence("substituted"));
  assertRejected(json.replace('"phase":null', '"phase":"committed","phase":null'), "duplicate marker phase");
});

test("the receipt interruption bridge bounds stdin and requires one UTF-8 JSON object", () => {
  const json = JSON.stringify(evidence());
  assertRejected(json.repeat(2), "concatenated objects");
  assertRejected(`[${json}]`, "array at top level");
  assertRejected(json.slice(0, -1), "truncated input");
  assertRejected(Buffer.concat([Buffer.from(json), Buffer.from([0xff])]), "invalid UTF-8");
  assertRejected(json.padEnd(4097, " "), "oversized input");
});
