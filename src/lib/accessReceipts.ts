import { invoke } from "@tauri-apps/api/core";
import type { MessageKey } from "../i18n";
import type { ServerProfile } from "./connect";

type HistoricalOutcome = "committed" | "rolled_back";
type ReceiptOutcome = "unassessed" | "unknown" | "disputed" | HistoricalOutcome;

export interface AccessReceiptSummary {
  receipt_id: string;
  started_at_ms: number;
  checked_at_ms: number | null;
  verified_at_ms: number | null;
  outcome: ReceiptOutcome;
  historical_outcome: HistoricalOutcome | null;
  held: boolean;
  pin_matches: boolean;
}

export interface AccessReceiptCheck {
  checked_at_ms: number;
  file: "desired" | "original" | "different" | "absent";
  listed: boolean;
  login: "profile" | "candidate";
  context_changed: boolean;
}

export interface AccessReceiptLogin {
  checked_at_ms: number;
  login: "profile" | "candidate";
}

export interface AccessReceiptMarker {
  checked_at_ms: number;
  status: "matched" | "missing" | "conflict" | "stale" | "unavailable";
  phase: "pending" | HistoricalOutcome | null;
  updated_at_ms: number | null;
}

export interface ReceiptLoginKey {
  path: string;
  name: string;
  fingerprint: string;
  login: AccessReceiptLogin["login"];
  encrypted: boolean;
}

export const receiptOutcomes: Record<ReceiptOutcome, { label: MessageKey; guidance?: MessageKey }> = {
  unassessed: { label: "accessReceipts.unassessed", guidance: "accessReceipts.verifyCurrent" },
  unknown: { label: "accessReceipts.unknown", guidance: "accessReceipts.verifyCurrent" },
  committed: { label: "accessReceipts.committed" },
  rolled_back: { label: "accessReceipts.rolledBack" },
  disputed: { label: "accessReceipts.disputed", guidance: "accessReceipts.resolveDispute" },
};

const earlierOutcomes: Record<HistoricalOutcome, MessageKey> = {
  committed: "accessReceipts.earlierCommit",
  rolled_back: "accessReceipts.earlierRollback",
};

export function earlierReceiptOutcome({ outcome, historical_outcome }: Pick<AccessReceiptSummary, "outcome" | "historical_outcome">) {
  return outcome === "unknown" && historical_outcome ? earlierOutcomes[historical_outcome] : null;
}

export function receiptReadFailure(cause: unknown) {
  if (typeof cause === "object" && cause && "code" in cause) {
    if (cause.code === "AppLocked") return "accessReceipts.sessionChanged";
    if (cause.code === "PlanStale") return "accessReceipts.profileChanged";
  }
  return "accessReceipts.unavailable";
}

export const listAccessReceipts = (shown: ServerProfile, revision: number) =>
  invoke<AccessReceiptSummary[]>("list_access_receipts", { shown, revision });

export function newReceiptCheckId(): string {
  return Array.from(crypto.getRandomValues(new Uint8Array(16)), byte => byte.toString(16).padStart(2, "0")).join("");
}

export const checkAccessReceipt = (shown: ServerProfile, revision: number, receiptId: string, requestId: string) =>
  invoke<AccessReceiptCheck>("check_access_receipt", { shown, revision, receiptId, requestId });

export const checkReceiptMarker = (shown: ServerProfile, revision: number, receiptId: string, requestId: string) =>
  invoke<AccessReceiptMarker>("check_receipt_marker", { shown, revision, receiptId, requestId });

export async function verifyReceiptLogin(
  shown: ServerProfile, revision: number, receiptId: string, requestId: string, key: ReceiptLoginKey, useAgent: boolean,
) {
  const result = await invoke<AccessReceiptLogin>("verify_receipt_login", {
    shown, revision, receiptId, requestId, privatePath: key.path, fingerprint: key.fingerprint, useAgent,
  });
  // Never label a signed response with a different key from the picker.
  if (result.login !== key.login) throw { code: "SelectedKeyMismatch" };
  return result;
}

export const listReceiptLoginKeys = (shown: ServerProfile, revision: number, receiptId: string) =>
  invoke<ReceiptLoginKey[]>("list_receipt_login_keys", { shown, revision, receiptId });

export const cancelAccessReceiptCheck = (requestId: string) =>
  invoke<void>("cancel_access_receipt_check", { requestId });

const checkFailures = {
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
} as const satisfies Record<string, MessageKey>;

export function receiptCheckFailure(cause: unknown) {
  const code = typeof cause === "object" && cause && "code" in cause ? cause.code : undefined;
  return typeof code === "string" && Object.hasOwn(checkFailures, code)
    ? checkFailures[code as keyof typeof checkFailures]
    : checkFailures.Unavailable;
}

const loginFailures = {
  KeyLocked: "accessReceipts.loginKeyLocked",
  AgentUnavailable: "accessReceipts.loginAgentUnavailable",
  AgentKeyMissing: "accessReceipts.loginAgentKeyMissing",
  AgentSignFailed: "accessReceipts.loginAgentSignFailed",
  AuthRejected: "accessReceipts.loginAuthRejected",
  LoginUnconfirmed: "accessReceipts.loginUnconfirmed",
  KeyUnsupported: "accessReceipts.loginKeyUnsupported",
  SelectedKeyMismatch: "accessReceipts.loginKeyMismatch",
  Incomplete: "accessReceipts.loginUnconfirmed",
} as const satisfies Record<string, MessageKey>;

export function receiptLoginFailure(cause: unknown) {
  const code = typeof cause === "object" && cause && "code" in cause ? cause.code : undefined;
  return typeof code === "string" && Object.hasOwn(loginFailures, code)
    ? loginFailures[code as keyof typeof loginFailures]
    : receiptCheckFailure(cause);
}

export const receiptLoginLabels = {
  profile: "accessReceipts.loginOriginalConfirmed",
  candidate: "accessReceipts.loginCandidateConfirmed",
} as const satisfies Record<AccessReceiptLogin["login"], MessageKey>;

export const receiptAgentLoginLabels = {
  profile: "accessReceipts.loginAgentOriginalConfirmed",
  candidate: "accessReceipts.loginAgentCandidateConfirmed",
} as const satisfies Record<AccessReceiptLogin["login"], MessageKey>;

export const receiptLoginRoles = {
  profile: "accessReceipts.loginOriginalKey",
  candidate: "accessReceipts.loginCandidateKey",
} as const satisfies Record<AccessReceiptLogin["login"], MessageKey>;

export const receiptFileMatches = {
  desired: "accessReceipts.fileDesired",
  original: "accessReceipts.fileOriginal",
  different: "accessReceipts.fileDifferent",
  absent: "accessReceipts.fileAbsent",
} as const satisfies Record<AccessReceiptCheck["file"], MessageKey>;

export const receiptMarkerStates: Record<AccessReceiptMarker["status"], { label: MessageKey; guidance: MessageKey }> = {
  matched: { label: "accessReceipts.markerMatched", guidance: "accessReceipts.markerMatchedGuidance" },
  missing: { label: "accessReceipts.markerMissing", guidance: "accessReceipts.markerMissingGuidance" },
  conflict: { label: "accessReceipts.markerConflict", guidance: "accessReceipts.markerConflictGuidance" },
  stale: { label: "accessReceipts.markerStale", guidance: "accessReceipts.markerStaleGuidance" },
  unavailable: { label: "accessReceipts.markerUnavailable", guidance: "accessReceipts.markerUnavailableGuidance" },
};

export const receiptMarkerPhases = {
  pending: "accessReceipts.markerPending",
  committed: "accessReceipts.markerCommitted",
  rolled_back: "accessReceipts.markerRolledBack",
} as const satisfies Record<NonNullable<AccessReceiptMarker["phase"]>, MessageKey>;
