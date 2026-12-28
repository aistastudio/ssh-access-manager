import type { AccessReceiptCheck, AccessReceiptLogin, AccessReceiptMarker, AccessReceiptSummary } from "./accessReceipts";

type RecoveryFeedback<Result> =
  | { kind: "result"; result: Result }
  | { kind: "error"; message: string };

export type RecoveryEvidence = {
  latestFileCheck?: number;
  latestMarkerUpdate?: number;
  state?: RecoveryFeedback<AccessReceiptCheck>;
  login?: RecoveryFeedback<AccessReceiptLogin>;
  marker?: RecoveryFeedback<AccessReceiptMarker>;
};

export type RecoveryPending = "state" | "login" | "marker";

export type ReceiptAccess =
  | "unchecked"
  | "checking"
  | "blocked"
  | "stale"
  | "failed"
  | "cancelled"
  | "candidate"
  | "profile";

export type RecoveryStatus =
  | "blocked"
  | "conflict"
  | "stale"
  | "pending"
  | "checkFile"
  | "checkLogin"
  | "checkCandidate"
  | "checkMarker"
  | "incomplete"
  | "consistent"
  | "rolledBack";

function resultOf<Result>(feedback: RecoveryFeedback<Result> | undefined): Result | undefined {
  return feedback?.kind === "result" ? feedback.result : undefined;
}

function invalidatesContext(feedback: RecoveryEvidence[RecoveryPending]): boolean {
  return feedback?.kind === "error" && (
    feedback.message === "accessReceipts.checkHostKeyChanged" ||
    feedback.message === "accessReceipts.checkProfileChanged" ||
    feedback.message === "accessReceipts.checkSessionChanged"
  );
}

function atOrAfter(ms: number, minimum: number): boolean {
  return Number.isSafeInteger(ms) && ms >= minimum;
}

function validReceiptTimes({ started_at_ms: started, checked_at_ms, verified_at_ms: verified }: AccessReceiptSummary): boolean {
  const checked = checked_at_ms ?? started;
  return atOrAfter(started, 0) && atOrAfter(checked, started) &&
    (verified === null || (atOrAfter(verified, started) && verified <= checked));
}

export function assessReceiptAccess(
  receipt: AccessReceiptSummary,
  evidence: RecoveryEvidence = {},
  pending?: RecoveryPending,
  blocked?: boolean,
): ReceiptAccess {
  const { state: fileFeedback, login: loginFeedback, marker: markerFeedback } = evidence;
  if (blocked || !receipt.pin_matches || [fileFeedback, loginFeedback, markerFeedback].some(invalidatesContext)) {
    return "blocked";
  }
  if (!validReceiptTimes(receipt)) return "stale";
  if (pending) return "checking";
  if (!loginFeedback) return "unchecked";
  if (loginFeedback.kind === "error") {
    return loginFeedback.message === "accessReceipts.checkCancelled" ||
      loginFeedback.message === "accessReceipts.loginAgentCancelled" ? "cancelled" : "failed";
  }

  const file = resultOf(fileFeedback);
  const marker = resultOf(markerFeedback);
  const login = loginFeedback.result;
  // A marker may be read again without publishing an update. Use the update
  // time and retain known newer observations when a later read fails.
  const latest = Math.max(
    receipt.checked_at_ms ?? receipt.started_at_ms,
    file?.checked_at_ms ?? 0,
    evidence.latestFileCheck ?? 0,
    (marker?.status === "matched" ? marker.updated_at_ms : null) ?? 0,
    evidence.latestMarkerUpdate ?? 0,
  );
  if (file?.context_changed || !atOrAfter(login.checked_at_ms, latest)) return "stale";
  return login.login;
}

function fileConflicts(state: AccessReceiptCheck, phase: AccessReceiptMarker["phase"]): boolean {
  if (state.file === "desired" && !state.listed) return true;
  if ((state.file === "original" || state.file === "absent") && state.listed) return true;
  if (phase === "committed") return state.file !== "desired";
  // An absent file could have been absent before the operation as well.
  return phase === "rolled_back" && state.file !== "original" && state.file !== "absent";
}

export function assessRecovery(
  receipt: AccessReceiptSummary,
  evidence: RecoveryEvidence = {},
  pending?: RecoveryPending,
  blocked?: boolean,
): RecoveryStatus {
  const { state: fileFeedback, login: loginFeedback, marker: markerFeedback } = evidence;
  if (blocked || !receipt.pin_matches || [fileFeedback, loginFeedback, markerFeedback].some(invalidatesContext)) {
    return "blocked";
  }

  const state = resultOf(fileFeedback);
  const login = resultOf(loginFeedback);
  const marker = resultOf(markerFeedback);
  if (receipt.outcome === "disputed" || marker?.status === "conflict") return "conflict";

  const started = receipt.started_at_ms;
  const checked = receipt.checked_at_ms ?? started;
  const matched = marker?.status === "matched" ? marker : undefined;
  const markerTime = matched?.updated_at_ms ?? undefined;
  const newestUpdate = Math.max(evidence.latestMarkerUpdate ?? 0, markerTime ?? 0);
  if (!validReceiptTimes(receipt) ||
      [state, login, marker].some(result => result && !atOrAfter(result.checked_at_ms, checked)) ||
      (state && evidence.latestFileCheck !== undefined && state.checked_at_ms < evidence.latestFileCheck) ||
      marker?.status === "stale" ||
      (markerTime !== undefined && markerTime < newestUpdate) ||
      (matched && markerTime !== undefined && (!atOrAfter(markerTime, started) || markerTime > matched.checked_at_ms))) {
    return "stale";
  }

  const phase = markerTime !== undefined ? matched?.phase ?? null : null;
  const historical = receipt.outcome === "committed" || receipt.outcome === "rolled_back"
    ? receipt.outcome : receipt.historical_outcome;
  if ((phase === "committed" || phase === "rolled_back") && historical && phase !== historical) return "conflict";
  if (state?.context_changed) return "stale";

  const currentFile = state && state.checked_at_ms >= newestUpdate ? state : undefined;
  if (currentFile && (fileConflicts(currentFile, phase) ||
      (historical === "committed" && currentFile.file === "original") ||
      (historical === "rolled_back" && currentFile.file === "desired"))) {
    return "conflict";
  }
  if (pending) return "pending";
  if ([fileFeedback, loginFeedback, markerFeedback].some(item => item?.kind === "error" &&
      ["accessReceipts.checkKeyMismatch", "accessReceipts.checkUnavailable", "accessReceipts.checkUnsupportedSource"].includes(item.message))) {
    return "incomplete";
  }
  if (!currentFile) return fileFeedback?.kind === "error" ? "incomplete" : "checkFile";
  if (currentFile.file === "absent" || currentFile.file === "different") return "incomplete";
  if (!markerFeedback) return "checkMarker";

  const desired = currentFile.file === "desired";
  const expectedLogin = desired ? "candidate" : "profile";
  // The key used for the file read identifies its SSH session. Use the
  // separate signed check to confirm the intended key after observing the file.
  if (loginFeedback?.kind === "error") return "incomplete";
  if (login?.login !== expectedLogin || login.checked_at_ms < currentFile.checked_at_ms) {
    return desired ? "checkCandidate" : "checkLogin";
  }
  if (phase !== "committed" && phase !== "rolled_back") return "incomplete";
  return desired ? "consistent" : "rolledBack";
}
