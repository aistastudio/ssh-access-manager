import { receiptLoginFailure } from "../src/lib/accessReceipts.ts";
import { assessRecovery } from "../src/lib/receiptRecovery.ts";

const maxInputBytes = 4096;
const redactedReceiptId = "0".repeat(64);
const scenarios = new Map([
  ["before", { phase: "pending", file: "original", listed: false, status: "incomplete" }],
  ["after", { phase: "committed", file: "desired", listed: true, status: "consistent" }],
  ["edited", { phase: "committed", file: "different", listed: true, status: "conflict" }],
  ["pending", { phase: "pending", file: "desired", listed: true, status: "incomplete" }],
  ["lost", { phase: "pending", file: "desired", listed: true, status: "incomplete" }],
  ["conflict", { phase: "pending", file: "different", listed: true, status: "incomplete" }],
  ["version", { phase: "pending", file: "desired", listed: true, status: "incomplete" }],
  ["published", { phase: "committed", file: "desired", listed: true, status: "consistent" }],
  ["confirmed", { phase: "committed", file: "desired", listed: true, status: "consistent" }],
  ["copied", { phase: "committed", file: "desired", listed: true, status: "consistent" }],
  ["unlogged", { phase: "committed", file: "desired", listed: true, status: "consistent" }],
  ["modified", { phase: "committed", file: "different", listed: true, status: "conflict" }],
  ["substituted", { markerStatus: "conflict", phase: null, file: "desired", listed: true, status: "conflict" }],
]);

const inputFields = ["scenario", "receipt", "marker", "file", "login"];
const receiptFields = [
  "receipt_id", "started_at_ms", "checked_at_ms", "verified_at_ms", "outcome", "historical_outcome",
  "held", "pin_matches",
];
const markerFields = ["checked_at_ms", "status", "phase", "updated_at_ms"];
const fileFields = ["checked_at_ms", "file", "listed", "login", "context_changed"];
const rejectedLoginFields = ["code"];
const confirmedLoginFields = ["checked_at_ms", "login"];

function requireEvidence(condition) {
  if (!condition) throw new Error("Invalid receipt interruption evidence");
}

function hasExactFields(value, fields) {
  return value !== null && typeof value === "object" && !Array.isArray(value) &&
    Object.keys(value).length === fields.length && fields.every(field => Object.hasOwn(value, field));
}

function timestampAtOrAfter(value, minimum) {
  return Number.isSafeInteger(value) && value >= minimum;
}

async function readInput() {
  const chunks = [];
  let totalBytes = 0;
  for await (const chunk of process.stdin) {
    totalBytes += chunk.length;
    requireEvidence(totalBytes <= maxInputBytes);
    chunks.push(chunk);
  }
  return new TextDecoder("utf-8", { fatal: true }).decode(Buffer.concat(chunks, totalBytes));
}

function verifyInterruption(raw) {
  const input = JSON.parse(raw);
  requireEvidence(hasExactFields(input, inputFields));
  const { scenario, receipt, marker, file, login } = input;
  const expected = scenarios.get(scenario);
  requireEvidence(expected);

  requireEvidence(hasExactFields(receipt, receiptFields) &&
    receipt.receipt_id === redactedReceiptId && timestampAtOrAfter(receipt.started_at_ms, 0) &&
    receipt.outcome === "unassessed" && receipt.historical_outcome === null &&
    receipt.checked_at_ms === null && receipt.verified_at_ms === null &&
    receipt.held === false && receipt.pin_matches === true);
  requireEvidence(hasExactFields(marker, markerFields) &&
    marker.status === (expected.markerStatus ?? "matched") && marker.phase === expected.phase &&
    timestampAtOrAfter(marker.checked_at_ms, receipt.started_at_ms));
  requireEvidence(marker.status === "matched"
    ? timestampAtOrAfter(marker.updated_at_ms, receipt.started_at_ms) && marker.updated_at_ms <= marker.checked_at_ms
    : marker.updated_at_ms === null);
  requireEvidence(hasExactFields(file, fileFields) &&
    file.file === expected.file && file.listed === expected.listed && file.context_changed === false &&
    file.login === "profile" && timestampAtOrAfter(file.checked_at_ms, marker.checked_at_ms));

  const rejected = scenario === "before";
  const loginFields = rejected ? rejectedLoginFields : confirmedLoginFields;
  requireEvidence(hasExactFields(login, loginFields));
  if (rejected) {
    requireEvidence(login.code === "AuthRejected");
  } else {
    requireEvidence(login.login === "candidate" && timestampAtOrAfter(login.checked_at_ms, file.checked_at_ms));
  }

  // The allowed names and values contain no colons. Each colon must belong to a
  // field, including duplicate fields that JSON.parse would silently discard.
  const fieldCount = inputFields.length + receiptFields.length + markerFields.length + fileFields.length +
    loginFields.length;
  requireEvidence((raw.match(/:/g) ?? []).length === fieldCount);

  const status = assessRecovery(receipt, {
    marker: { kind: "result", result: marker },
    state: { kind: "result", result: file },
    login: rejected ? { kind: "error", message: receiptLoginFailure(login) } : { kind: "result", result: login },
  });
  requireEvidence(status === expected.status);
  return `PASS ${scenario} ${status}\n`;
}

try {
  requireEvidence(process.argv.length === 2);
  process.stdout.write(verifyInterruption(await readInput()));
} catch {
  process.stderr.write("FAIL receipt interruption evidence\n");
  process.exitCode = 1;
}
