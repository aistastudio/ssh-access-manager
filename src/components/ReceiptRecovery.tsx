import type { ReactNode } from "react";
import { AlertTriangle, CheckCircle2, ChevronDown, CircleHelp, Clock3, Undo2 } from "lucide-react";
import { formatTimestamp, t, type MessageKey } from "../i18n";
import {
  earlierReceiptOutcome,
  receiptMarkerPhases,
  receiptOutcomes,
  type AccessReceiptSummary,
} from "../lib/accessReceipts";
import { assessReceiptAccess, assessRecovery, type RecoveryEvidence, type RecoveryPending, type RecoveryStatus } from "../lib/receiptRecovery";

const outcomeIcons = {
  unassessed: Clock3,
  unknown: CircleHelp,
  committed: CheckCircle2,
  rolled_back: Undo2,
  disputed: AlertTriangle,
} satisfies Record<AccessReceiptSummary["outcome"], typeof Clock3>;

const nextAction: Record<Exclude<RecoveryStatus, "blocked" | "stale" | "incomplete">, MessageKey> = {
  conflict: "accessReceipts.recovery.next.conflict",
  pending: "accessReceipts.recovery.next.pending",
  checkFile: "accessReceipts.recovery.next.file",
  checkLogin: "accessReceipts.recovery.next.original",
  checkCandidate: "accessReceipts.recovery.next.candidate",
  checkMarker: "accessReceipts.recovery.next.marker",
  consistent: "accessReceipts.recovery.next.keep",
  rolledBack: "accessReceipts.recovery.next.keep",
};

export function receiptCheckWasCancelled(message: string) {
  return message === "accessReceipts.checkCancelled" || message === "accessReceipts.loginAgentCancelled" ||
    message === "accessReceipts.markerCancelled";
}

interface RecoveryProps {
  identifier?: string;
  receipt: AccessReceiptSummary;
  evidence?: RecoveryEvidence;
  pending?: RecoveryPending;
  blockReason?: MessageKey;
  roles?: ("profile" | "candidate")[];
  pickerError?: MessageKey;
}

function recommendedAction(status: RecoveryStatus, { receipt, evidence = {}, blockReason, roles, pickerError }: RecoveryProps): MessageKey {
  const file = evidence.state?.kind === "result" ? evidence.state.result : undefined;
  const marker = evidence.marker?.kind === "result" ? evidence.marker.result : undefined;
  if (status === "blocked") {
    if (!receipt.pin_matches) return "accessReceipts.verifyPin";
    switch (blockReason) {
      case "accessReceipts.checkSessionChanged": return "accessReceipts.recovery.next.unlock";
      case "accessReceipts.checkProfileChanged": return "accessReceipts.recovery.next.refresh";
      case "accessReceipts.checkNeedsKey":
      case "accessReceipts.checkKeyMismatch": return "accessReceipts.recovery.next.key";
      default: return "accessReceipts.verifyPin";
    }
  }
  if (status === "stale") {
    if (marker?.status === "matched" && marker.updated_at_ms !== null && marker.updated_at_ms < (evidence.latestMarkerUpdate ?? 0)) {
      return "accessReceipts.recovery.next.older";
    }
    if (file?.context_changed) return "accessReceipts.recovery.next.context";
    if (marker?.status === "stale") return "accessReceipts.recovery.next.clock";
    return "accessReceipts.recovery.next.recheck";
  }
  if (status === "conflict" || status === "pending") return nextAction[status];
  const errors = [evidence.state, evidence.marker, evidence.login].map(item => item?.kind === "error" ? item.message : undefined);
  if (errors.includes("accessReceipts.checkKeyMismatch") || pickerError === "accessReceipts.checkKeyMismatch") return "accessReceipts.recovery.next.key";
  if (errors.includes("accessReceipts.checkUnavailable") || pickerError === "accessReceipts.loginKeysUnavailable") return "accessReceipts.recovery.next.reread";
  if (errors.includes("accessReceipts.checkUnsupportedSource") || pickerError === "accessReceipts.checkUnsupportedSource") return "accessReceipts.recovery.next.review";
  if (errors.includes("accessReceipts.checkBusy")) return nextAction.pending;
  if (status === "checkFile" && file && (evidence.latestMarkerUpdate ?? 0) > file.checked_at_ms) return "accessReceipts.recovery.next.fileAfterMarker";
  if (status === "checkCandidate" || status === "checkLogin") {
    if (pickerError || (roles && !roles.includes(status === "checkCandidate" ? "candidate" : "profile"))) {
      return "accessReceipts.recovery.next.locate";
    }
  }
  if (status === "incomplete") {
    if (errors.includes("accessReceipts.checkIncomplete")) return "accessReceipts.recovery.next.connection";
    if (evidence.login?.kind === "error" && !receiptCheckWasCancelled(evidence.login.message)) {
      return "accessReceipts.recovery.next.loginFailure";
    }
    if (evidence.state?.kind === "error") return nextAction.checkFile;
    if (evidence.marker?.kind === "error" && receiptCheckWasCancelled(evidence.marker.message)) return nextAction.checkMarker;
    if (evidence.login?.kind === "error" && file?.file === "desired") return nextAction.checkCandidate;
    if (evidence.login?.kind === "error" && file?.file === "original") return nextAction.checkLogin;
    if (marker?.status === "missing") return "accessReceipts.recovery.next.markerMissing";
    if (marker?.status === "unavailable" || errors.includes("accessReceipts.markerCheckUnavailable")) {
      return "accessReceipts.recovery.next.markerUnavailable";
    }
    if (marker?.status === "matched" && marker.phase === "pending" && marker.updated_at_ms !== null) {
      return "accessReceipts.recovery.next.markerPending";
    }
    if (evidence.marker && (file?.file === "desired" || file?.file === "original")) return "accessReceipts.recovery.next.markerSource";
    return "accessReceipts.recovery.next.review";
  }
  return nextAction[status];
}

export function ReceiptRecovery(props: RecoveryProps) {
  const { receipt, evidence = {}, pending, blockReason } = props;
  const blocked = Boolean(blockReason) || !receipt.pin_matches;
  const assessment = assessRecovery(receipt, evidence, pending, blocked);
  const access = assessReceiptAccess(receipt, evidence, pending, blocked);
  const status = props.pickerError && (assessment === "checkFile" || assessment === "checkMarker") ? "incomplete" : assessment;
  const { state, marker, login } = evidence;
  const OutcomeIcon = outcomeIcons[receipt.outcome];
  const earlier = earlierReceiptOutcome(receipt);
  const markerResult = marker?.kind === "result" ? marker.result : undefined;
  const fileResult = state?.kind === "result" ? state.result : undefined;
  const loginResult = login?.kind === "result" ? login.result : undefined;
  const markerMatches = markerResult?.status === "matched";
  const markerPending = markerMatches && markerResult.phase === "pending" && markerResult.updated_at_ms !== null &&
    status !== "blocked" && status !== "stale" && status !== "conflict";

  return (
    <div className="receipt-recovery" data-status={status} data-access={access}>
      <dl className="receipt-recovery-summary">
        <div data-source="stored" data-state={receipt.outcome}>
          <dt>{t("accessReceipts.recovery.stored")}</dt>
          <dd>
            <b className={`access-receipt-outcome receipt-outcome-${receipt.outcome}`}>
              <OutcomeIcon size={15} aria-hidden="true" />
              {t(receiptOutcomes[receipt.outcome].label)}
            </b>
          </dd>
        </div>
        <div data-source="login" data-state={access} aria-live="polite" aria-atomic="true">
          <dt>{t("accessReceipts.recovery.access")}</dt>
          <dd>
            {access === "candidate" || access === "profile"
              ? <span className="receipt-recovery-signed">
                <b>{t(`accessReceipts.recovery.access.${access}`)}</b>
                {loginResult && <ObservedTime ms={loginResult.checked_at_ms} />}
              </span>
              : t(`accessReceipts.recovery.access.${access}`)}
          </dd>
        </div>
        <div data-source="completion" data-state="unconfirmed">
          <dt>{t("accessReceipts.recovery.completion")}</dt>
          <dd className="receipt-recovery-completion">
            <b>{t("accessReceipts.recovery.completion.unconfirmed")}</b>
            {markerPending && <span>{t("accessReceipts.recovery.completion.markerPending")}</span>}
          </dd>
        </div>
      </dl>
      <div className="receipt-recovery-status" role="status">
        <h3>{t(`accessReceipts.recovery.status.${status}`)}</h3>
        <p className="receipt-recovery-next">{t(recommendedAction(status, props))}</p>
      </div>
      <p className="receipt-recovery-warning">
        <AlertTriangle size={14} aria-hidden="true" />{t("accessReceipts.recovery.warning")}
      </p>
      <details className="receipt-recovery-details">
        <summary aria-describedby={props.identifier}>
          <ChevronDown size={14} aria-hidden="true" />{t("accessReceipts.recovery.details")}
        </summary>
        <dl className="receipt-recovery-evidence">
          <div data-source="stored" data-state={receipt.outcome}>
            <dt>{t("accessReceipts.recovery.stored")}</dt>
            <dd>
              {earlier && <p className="receipt-recovery-note">{t(earlier)}</p>}
              {receipt.outcome === "disputed" && blocked && <p className="receipt-recovery-note">{t("accessReceipts.resolveDispute")}</p>}
              <div className="receipt-recovery-times">
                <EvidenceTime label="accessReceipts.started" ms={receipt.started_at_ms} />
                {receipt.checked_at_ms !== null && <EvidenceTime label="accessReceipts.checked" ms={receipt.checked_at_ms} />}
                {receipt.verified_at_ms !== null && <EvidenceTime label="accessReceipts.verified" ms={receipt.verified_at_ms} />}
              </div>
            </dd>
          </div>
          <LiveEvidenceRow source="marker" attempt={marker} pending={pending === "marker"} blocked={blocked} resultState={markerResult?.status}>
            {markerResult && <>
              <span>{t(`accessReceipts.recovery.marker.${markerResult.status}`)}</span>
              {markerMatches && <>
                {" · "}<span>{t(markerResult.phase ? receiptMarkerPhases[markerResult.phase] : "accessReceipts.recovery.marker.noPhase")}</span>
              </>}
              <div className="receipt-recovery-times">
                <EvidenceTime label="accessReceipts.checkedNow" ms={markerResult.checked_at_ms} />
                {markerMatches && <EvidenceTime label="accessReceipts.markerUpdated" ms={markerResult.updated_at_ms} />}
              </div>
            </>}
          </LiveEvidenceRow>
          <LiveEvidenceRow source="file" attempt={state} pending={pending === "state"} blocked={blocked} resultState={fileResult?.file}>
            {fileResult && <>
              <span>{t(`accessReceipts.recovery.file.${fileResult.file}`)}</span>
              {" · "}<span>{t(fileResult.listed ? "accessReceipts.recovery.file.listed" : "accessReceipts.recovery.file.unlisted")}</span>
              {fileResult.context_changed && <p className="receipt-recovery-note">{t("accessReceipts.recovery.file.context")}</p>}
              <div className="receipt-recovery-times"><EvidenceTime label="accessReceipts.checkedNow" ms={fileResult.checked_at_ms} /></div>
            </>}
          </LiveEvidenceRow>
          <LiveEvidenceRow source="login" attempt={login} pending={pending === "login"} blocked={blocked} resultState={loginResult?.login}>
            {loginResult && <>
              <span>{t(`accessReceipts.recovery.login.${loginResult.login}`)}</span>
              <div className="receipt-recovery-times"><EvidenceTime label="accessReceipts.checkedNow" ms={loginResult.checked_at_ms} /></div>
            </>}
          </LiveEvidenceRow>
        </dl>
      </details>
    </div>
  );
}

function LiveEvidenceRow({ source, attempt, pending, blocked, resultState, children }: {
  source: "marker" | "file" | "login";
  attempt: RecoveryEvidence[RecoveryPending];
  pending: boolean;
  blocked: boolean;
  resultState?: string;
  children?: ReactNode;
}) {
  const placeholder = blocked ? "blocked" : pending ? "pending" : attempt?.kind === "error"
    ? receiptCheckWasCancelled(attempt.message) ? "cancelled" : "failed"
    : attempt?.kind === "result" ? undefined : "unchecked";
  return (
    <div data-source={source} data-state={placeholder ?? resultState} aria-live="polite" aria-atomic="true">
      <dt>{t(`accessReceipts.recovery.source.${source}`)}</dt>
      <dd>{placeholder ? t(`accessReceipts.recovery.evidence.${placeholder}`) : children}</dd>
    </div>
  );
}

function EvidenceTime({ label, ms }: { label: MessageKey; ms: number | null }) {
  return <span>{t(label)}{" "}<ObservedTime ms={ms} /></span>;
}

function ObservedTime({ ms }: { ms: number | null }) {
  const time = ms === null ? null : new Date(ms);
  return !time || Number.isNaN(time.getTime())
    ? t("accessReceipts.dateUnavailable")
    : <time dateTime={time.toISOString()}>{formatTimestamp(time)}</time>;
}
