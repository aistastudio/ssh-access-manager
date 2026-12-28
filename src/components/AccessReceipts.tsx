import { useCallback, useId, useLayoutEffect, useRef, useState, type ReactNode } from "react";
import { CheckCircle2, ChevronDown, FileSearch, KeyRound, ListChecks, ReceiptText, RefreshCw } from "lucide-react";
import { formatTimestamp, t, type MessageKey } from "../i18n";
import {
  cancelAccessReceiptCheck,
  checkAccessReceipt,
  checkReceiptMarker,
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
  receiptReadFailure,
  verifyReceiptLogin,
  type AccessReceiptCheck,
  type AccessReceiptLogin,
  type AccessReceiptMarker,
  type AccessReceiptSummary,
  type ReceiptLoginKey,
} from "../lib/accessReceipts";
import type { HostTrust, ServerProfile } from "../lib/connect";
import { assessReceiptAccess } from "../lib/receiptRecovery";
import { isWatchedFingerprint } from "../lib/watchedFingerprints";
import { ReceiptRecovery, receiptCheckWasCancelled } from "./ReceiptRecovery";
import "./accessReceipts.css";

type State =
  | { kind: "closed" | "requiresLock" | "loading" }
  | { kind: "error"; message: ReturnType<typeof receiptReadFailure> }
  | { kind: "ready"; receipts: AccessReceiptSummary[] };

type CheckFailure = ReturnType<typeof receiptLoginFailure> |
  "accessReceipts.loginAgentCancelled" | "accessReceipts.markerCancelled";
type CheckFeedback<Result> =
  | { kind: "error"; message: CheckFailure }
  | { kind: "result"; result: Result };
type LoginAction = { key: ReceiptLoginKey; useAgent: boolean };
type LoginEvidence = AccessReceiptLogin & LoginAction;
type ReceiptEvidence = {
  keyGeneration?: number;
  latestMarkerUpdate?: number;
  latestFileCheck?: number;
  state?: CheckFeedback<AccessReceiptCheck>;
  login?: CheckFeedback<LoginEvidence>;
  marker?: CheckFeedback<AccessReceiptMarker>;
};
type CheckAction = "state" | "marker" | LoginAction;
type ActiveCheck = { requestId: string; receiptId: string } & (
  { kind: "state" | "marker" } | { kind: "login"; useAgent: boolean }
);

const closed: State = { kind: "closed" };

export function AccessReceipts({ profile, revision, enabled, disabled, trust, trustFailure, onTrustLost }: {
  profile: ServerProfile;
  revision: number;
  enabled: boolean;
  disabled: boolean;
  trust: HostTrust | "failed" | null;
  trustFailure: string | null;
  onTrustLost: (message: string) => void;
}) {
  const [state, setState] = useState<State>(closed);
  const [results, setResults] = useState<Record<string, ReceiptEvidence>>({});
  const [checking, setChecking] = useState<ActiveCheck>();
  const [invalidated, setInvalidated] = useState<MessageKey>();
  const activeCheck = useRef<ActiveCheck | null>(null);
  const readRequest = useRef(0);
  const titleId = useId();
  const sourceId = useId();
  const fileScopeId = useId();
  const markerScopeId = useId();
  const panelId = useId();
  const open = state.kind !== "closed";
  const loading = state.kind === "loading";
  const checkBlocked = invalidated ?? (
    trustFailure || !trust || trust === "failed" || trust.status !== "Verified" ||
    !profile.host_key_verified || !isWatchedFingerprint(profile.host_key_fingerprint ?? "")
      ? "accessReceipts.checkNeedsTrust"
      : profile.method !== "key" || !profile.identity_path
        ? "accessReceipts.checkNeedsKey"
        : undefined
  );

  const cancelPending = useCallback(() => {
    const pending = activeCheck.current;
    if (pending) {
      activeCheck.current = null;
      void cancelAccessReceiptCheck(pending.requestId).catch(() => {});
    }
    return pending;
  }, []);

  // Reset before painting on a profile refresh or trust change. Cleanup also
  // invalidates outstanding requests when a lock or navigation unmounts the section.
  useLayoutEffect(() => {
    setState(closed);
    setChecking(undefined);
    setResults({});
    setInvalidated(undefined);
    return () => {
      readRequest.current++;
      cancelPending();
    };
  }, [profile, revision, enabled, trust, trustFailure, cancelPending]);

  async function read() {
    cancelPending();
    setChecking(undefined);
    setResults({});
    const id = ++readRequest.current;
    setState({ kind: "loading" });
    try {
      const receipts = await listAccessReceipts(profile, revision);
      if (id === readRequest.current) setState({ kind: "ready", receipts });
    } catch (cause) {
      if (id === readRequest.current) setState({ kind: "error", message: receiptReadFailure(cause) });
    }
  }

  function toggle() {
    if (open) {
      readRequest.current++;
      cancelPending();
      setChecking(undefined);
      setResults({});
      setState(closed);
    } else if (enabled) {
      void read();
    } else {
      setState({ kind: "requiresLock" });
    }
  }

  function report(receiptId: string, update: Partial<ReceiptEvidence>) {
    setResults(results => {
      const row = { ...results[receiptId], ...update };
      // Replacing, cancelling or failing a marker request must not let an
      // earlier server record make superseded file and login checks current.
      const marker = update.marker?.kind === "result" ? update.marker.result : undefined;
      if (marker?.status === "matched" && marker.updated_at_ms !== null) {
        row.latestMarkerUpdate = Math.max(row.latestMarkerUpdate ?? 0, marker.updated_at_ms);
      }
      // Starting another read clears the displayed file. Its cancellation
      // must not make a sign-in from before the last successful read current.
      if (update.state?.kind === "result") {
        row.latestFileCheck = Math.max(row.latestFileCheck ?? 0, update.state.result.checked_at_ms);
      }
      // A context change makes the prior login historical. Discard it when
      // its context warning is cleared, including on a cancelled reread.
      const previousFile = results[receiptId]?.state;
      if ("state" in update && previousFile?.kind === "result" && previousFile.result.context_changed) {
        row.login = undefined;
      }
      return { ...results, [receiptId]: row };
    });
  }

  function invalidateOnFailure(receiptId: string, message: CheckFailure, completed?: ActiveCheck) {
    // The local key picker and an SSH check can finish in either order. If
    // this receipt lost its binding, discard its observations as a unit.
    if (message === "accessReceipts.checkKeyMismatch" || message === "accessReceipts.checkUnavailable") {
      if (!completed && activeCheck.current?.receiptId === receiptId && cancelPending()) setChecking(undefined);
      setResults(previous => ({ ...previous, [receiptId]: {
        keyGeneration: (previous[receiptId]?.keyGeneration ?? 0) + (completed ? 1 : 0),
        latestMarkerUpdate: previous[receiptId]?.latestMarkerUpdate,
        latestFileCheck: previous[receiptId]?.latestFileCheck,
      } }));
      return false;
    }
    if (message !== "accessReceipts.checkHostKeyChanged" && message !== "accessReceipts.checkProfileChanged" &&
      message !== "accessReceipts.checkSessionChanged") return false;
    if (activeCheck.current !== completed && cancelPending()) setChecking(undefined);
    setResults({});
    setInvalidated(message);
    if (message === "accessReceipts.checkHostKeyChanged") onTrustLost(t(message));
    return true;
  }

  async function check(receipt: AccessReceiptSummary, action: CheckAction) {
    if (!enabled || disabled || checkBlocked || !receipt.pin_matches || activeCheck.current) return;
    if (typeof action === "object" && action.useAgent !== action.key.encrypted) return;
    const receiptId = receipt.receipt_id;
    const requestId = newReceiptCheckId();
    const pending: ActiveCheck = typeof action === "string"
      ? { requestId, receiptId, kind: action }
      : { requestId, receiptId, kind: "login", useAgent: action.useAgent };
    activeCheck.current = pending;
    setChecking(pending);
    report(receiptId, { [pending.kind]: undefined });
    try {
      if (typeof action === "object") {
        const result = await verifyReceiptLogin(profile, revision, receiptId, requestId, action.key, action.useAgent);
        if (activeCheck.current === pending) report(receiptId, { login: { kind: "result", result: { ...result, ...action } } });
      } else if (action === "marker") {
        const result = await checkReceiptMarker(profile, revision, receiptId, requestId);
        if (activeCheck.current === pending) report(receiptId, { marker: { kind: "result", result } });
      } else {
        const result = await checkAccessReceipt(profile, revision, receiptId, requestId);
        if (activeCheck.current === pending) report(receiptId, { state: { kind: "result", result } });
      }
    } catch (cause) {
      if (activeCheck.current !== pending) return;
      const failure = pending.kind === "login" ? receiptLoginFailure(cause) : receiptCheckFailure(cause);
      const message = pending.kind === "marker" && failure === "accessReceipts.checkCancelled"
        ? "accessReceipts.markerCancelled" : failure;
      if (!invalidateOnFailure(receiptId, message, pending)) {
        report(receiptId, { [pending.kind]: { kind: "error", message } });
      }
    } finally {
      if (activeCheck.current === pending) {
        activeCheck.current = null;
        setChecking(undefined);
      }
    }
  }

  function cancel() {
    const pending = cancelPending();
    if (!pending) return;
    setChecking(undefined);
    const message = pending.kind === "marker" ? "accessReceipts.markerCancelled"
      : pending.kind === "login" && pending.useAgent ? "accessReceipts.loginAgentCancelled"
      : "accessReceipts.checkCancelled";
    report(pending.receiptId, { [pending.kind]: { kind: "error", message } });
  }

  const canReread = state.kind === "ready" || loading ||
    (state.kind === "error" && state.message === "accessReceipts.unavailable");
  return (
    <section className="access-receipts">
      <button type="button" className="install-link access-receipts-toggle"
        aria-labelledby={titleId} aria-describedby={sourceId} aria-expanded={open} aria-controls={panelId}
        disabled={disabled && !open} onClick={toggle}>
        <ReceiptText size={20} aria-hidden="true" />
        <span>
          <b id={titleId}>{t("accessReceipts.title")}</b>
          <small id={sourceId}>{t("accessReceipts.source")}</small>
        </span>
        <ChevronDown className="access-receipts-chevron" size={17} aria-hidden="true" />
      </button>
      <div id={panelId} className="access-receipts-body" hidden={!open}>
        {open && <>
          <div className="access-receipts-tools">
            <p>{t("accessReceipts.scope")}</p>
            {canReread && (
              <button type="button" className="btn" disabled={disabled || loading} onClick={() => void read()}>
                <RefreshCw size={14} aria-hidden="true" />{t("accessReceipts.reread")}
              </button>
            )}
          </div>
          {state.kind === "requiresLock" && <p className="feedback" role="status">{t("accessReceipts.enableLock")}</p>}
          {loading && <p className="feedback" role="status">{t("accessReceipts.loading")}</p>}
          {state.kind === "error" && <p className="feedback warning" role="alert">{t(state.message)}</p>}
          {state.kind === "ready" && (state.receipts.length ? (
            <>
              {checkBlocked
                ? <p className="feedback warning" role={invalidated ? "alert" : undefined}>{t(checkBlocked)}</p>
                : <details className="receipt-result-details access-receipts-about">
                  <summary><ChevronDown size={14} aria-hidden="true" />{t("accessReceipts.aboutChecks")}</summary>
                  <p>{t("accessReceipts.recovery.scope")}</p>
                  <p className="access-receipt-hint" id={fileScopeId}>{t("accessReceipts.checkScope")}</p>
                  <p className="access-receipt-hint" id={markerScopeId}>{t("accessReceipts.markerScope")}</p>
                </details>}
              <ul className="access-receipts-list" aria-labelledby={titleId}>
                {state.receipts.map(receipt => <ReceiptRow key={receipt.receipt_id + ":" + (results[receipt.receipt_id]?.keyGeneration ?? 0)} receipt={receipt}
                  disabled={disabled || !!checking} blockReason={checkBlocked}
                  checking={checking?.receiptId === receipt.receipt_id ? checking : undefined}
                  feedback={results[receipt.receipt_id]}
                  fileScopeId={fileScopeId} markerScopeId={markerScopeId}
                  onCheck={action => void check(receipt, action)} onCancel={cancel}
                  onListKeys={() => listReceiptLoginKeys(profile, revision, receipt.receipt_id)}
                  onListFailure={message => invalidateOnFailure(receipt.receipt_id, message)}
                  onClearLogin={() => report(receipt.receipt_id, { login: undefined })} />)}
              </ul>
            </>
          ) : <p className="feedback" role="status">{t("accessReceipts.empty")}</p>)}
        </>}
      </div>
    </section>
  );
}

type LoginChoices = ReceiptLoginKey[] | "loading" |
  { error: CheckFailure | "accessReceipts.loginKeysUnavailable" } | null;

function ReceiptRow({ receipt, disabled, blockReason, checking, feedback, fileScopeId, markerScopeId, onCheck, onCancel, onClearLogin, onListKeys, onListFailure }: {
  receipt: AccessReceiptSummary;
  disabled: boolean;
  blockReason: MessageKey | undefined;
  checking: ActiveCheck | undefined;
  feedback?: ReceiptEvidence;
  fileScopeId: string;
  markerScopeId: string;
  onCheck: (action: CheckAction) => void;
  onCancel: () => void;
  onClearLogin: () => void;
  onListKeys: () => Promise<ReceiptLoginKey[]>;
  onListFailure: (message: CheckFailure) => boolean;
}) {
  const blocked = Boolean(blockReason) || !receipt.pin_matches;
  const [keys, setKeys] = useState<LoginChoices>(null);
  const identifier = useId();
  const state = feedback?.state;
  const login = feedback?.login;
  const marker = feedback?.marker;
  const candidateVerified = assessReceiptAccess(receipt, feedback, checking?.kind, blocked) === "candidate";
  return (
    <li className="access-receipt">
      <span className="access-receipt-id" id={identifier}>
        {t("accessReceipts.identifier")} <code>{receipt.receipt_id.slice(0, 12)}</code>
      </span>
      <ReceiptRecovery identifier={identifier} receipt={receipt} evidence={feedback} pending={checking?.kind} blockReason={blockReason}
        roles={Array.isArray(keys) ? keys.map(key => key.login) : undefined}
        pickerError={keys && typeof keys === "object" && "error" in keys ? keys.error : undefined} />
      {!receipt.pin_matches && <p className="access-receipt-flag">
        <b>{t("accessReceipts.pinMismatch")}</b>
      </p>}
      {receipt.held && <p className="access-receipt-flag">
        <b>{t("accessReceipts.held")}</b>{" "}{t("accessReceipts.preserve")}
      </p>}
      <div className="access-receipt-check-actions">
        <button type="button" className="btn" aria-describedby={blocked ? identifier : identifier + " " + fileScopeId}
          disabled={blocked || disabled} onClick={() => onCheck("state")}>
          <FileSearch size={14} aria-hidden="true" />{t("accessReceipts.checkCurrent")}
        </button>
        {checking?.kind === "state" && <button type="button" className="btn" onClick={onCancel}>{t("accessReceipts.cancelCheck")}</button>}
      </div>
      <div className="access-receipt-check-feedback" aria-live="polite">
        {checking?.kind === "state" && <p className="access-receipt-hint">{t("accessReceipts.checking")}</p>}
        {state?.kind === "error" && <ReceiptCheckError message={state.message} />}
      </div>
      <ReceiptResultDetails source="file" identifier={identifier}>
        {!blocked && state?.kind === "result" && <ReceiptCheckResult result={state.result} candidateVerified={candidateVerified} />}
      </ReceiptResultDetails>
      <ReceiptLogin identifier={identifier} disabled={disabled} blocked={blocked} keys={keys} setKeys={setKeys}
        checking={checking?.kind === "login" ? checking : undefined}
        feedback={login} onCheck={onCheck} onCancel={onCancel} onClear={onClearLogin}
        onListKeys={onListKeys} onListFailure={onListFailure} />
      <div className="access-receipt-marker">
        <div className="access-receipt-check-actions">
          <button type="button" className="btn" aria-describedby={blocked ? identifier : identifier + " " + markerScopeId}
            disabled={blocked || disabled} onClick={() => onCheck("marker")}>
            <ListChecks size={14} aria-hidden="true" />{t("accessReceipts.markerCheck")}
          </button>
          {checking?.kind === "marker" && <button type="button" className="btn" onClick={onCancel}>{t("accessReceipts.cancelCheck")}</button>}
        </div>
        <div className="access-receipt-check-feedback" aria-live="polite">
          {checking?.kind === "marker" && <p className="access-receipt-hint">{t("accessReceipts.markerChecking")}</p>}
          {marker?.kind === "error" && <ReceiptCheckError message={marker.message} />}
        </div>
        <ReceiptResultDetails source="marker" identifier={identifier}>
          {!blocked && marker?.kind === "result" && <ReceiptMarkerResult result={marker.result} />}
        </ReceiptResultDetails>
      </div>
    </li>
  );
}

function ReceiptCheckError({ message }: { message: CheckFailure }) {
  return <p className={receiptCheckWasCancelled(message) ? "feedback" : "feedback warning"}>{t(message)}</p>;
}

function ReceiptResultDetails({ source, identifier, children }: { source: "file" | "marker" | "login"; identifier: string; children: ReactNode }) {
  return (
    <details className="receipt-result-details" data-source={source} hidden={!children}>
      <summary aria-describedby={identifier}>
        <ChevronDown size={14} aria-hidden="true" />
        {t(`accessReceipts.recovery.details.${source}`)}
      </summary>
      {children}
    </details>
  );
}

function ReceiptCheckResult({ result, candidateVerified }: { result: AccessReceiptCheck; candidateVerified: boolean }) {
  return (
    <div className="access-receipt-check-result">
      <h3>{t("accessReceipts.currentState")}</h3>
      <dl>
        <ReceiptTime label="accessReceipts.checkedNow" ms={result.checked_at_ms} />
        <div>
          <dt><code>~/.ssh/authorized_keys</code></dt>
          <dd>{t(receiptFileMatches[result.file])}</dd>
        </div>
        <div>
          <dt>{t("accessReceipts.candidateFingerprint")}</dt>
          <dd>{t(result.listed ? "accessReceipts.candidateListed" : "accessReceipts.candidateUnlisted")}</dd>
        </div>
        <div>
          <dt>{t("accessReceipts.sshSession")}</dt>
          <dd>
            {t("accessReceipts.profileSessionOpened")}{" "}
            {result.login === "candidate" && <>{t("accessReceipts.profileKeyMatches")}{" "}</>}
            {!candidateVerified && t("accessReceipts.candidateLoginUnchecked")}
          </dd>
        </div>
      </dl>
      {result.context_changed && <p className="access-receipt-flag"><b>{t("accessReceipts.contextChanged")}</b></p>}
    </div>
  );
}

function ReceiptMarkerResult({ result }: { result: AccessReceiptMarker }) {
  const { label, guidance } = receiptMarkerStates[result.status];
  return (
    <div className="access-receipt-marker-result">
      <h3>{t(label)}</h3>
      <dl>
        <ReceiptTime label="accessReceipts.checkedNow" ms={result.checked_at_ms} />
        {result.status === "matched" && <>
          {result.phase !== null && <div>
            <dt>{t("accessReceipts.markerPhase")}</dt>
            <dd>{t(receiptMarkerPhases[result.phase])}</dd>
          </div>}
          {result.updated_at_ms !== null && <ReceiptTime label="accessReceipts.markerUpdated" ms={result.updated_at_ms} />}
        </>}
      </dl>
      <p className="access-receipt-hint">{t(guidance)}{" "}{t("accessReceipts.markerNext")}</p>
    </div>
  );
}

function ReceiptLogin({ identifier, disabled, blocked, checking, feedback, keys, setKeys, onCheck, onCancel, onClear, onListKeys, onListFailure }: {
  keys: LoginChoices;
  setKeys: (value: LoginChoices) => void;
  identifier: string;
  disabled: boolean;
  blocked: boolean;
  checking: Extract<ActiveCheck, { kind: "login" }> | undefined;
  feedback?: CheckFeedback<LoginEvidence>;
  onCheck: (login: LoginAction) => void;
  onCancel: () => void;
  onClear: () => void;
  onListKeys: () => Promise<ReceiptLoginKey[]>;
  onListFailure: (message: CheckFailure) => boolean;
}) {
  const [selection, setSelection] = useState("");
  const generation = useRef(0);
  const panel = useId();
  const scope = useId();
  const agentScope = useId();
  const open = keys !== null && !blocked;
  const key = Array.isArray(keys) ? keys.find(entry => entry.path === selection) : undefined;
  const result = feedback?.kind === "result" ? feedback.result : undefined;

  useLayoutEffect(() => () => { generation.current++; }, []);

  async function toggleKeys() {
    const current = ++generation.current;
    setSelection("");
    if (open) {
      setKeys(null);
      if (checking) onCancel();
      return;
    }
    if (blocked || disabled) return;
    onClear();
    setKeys("loading");
    try {
      const available = await onListKeys();
      if (current === generation.current) setKeys(available);
    } catch (cause) {
      if (current !== generation.current) return;
      const message = receiptLoginFailure(cause);
      setKeys(onListFailure(message) ? null : {
        error: message === "accessReceipts.checkUnavailable" ? "accessReceipts.loginKeysUnavailable" : message,
      });
    }
  }

  return (
    <div className="access-receipt-login">
      <button type="button" className="btn access-receipt-login-toggle"
        aria-describedby={identifier} aria-expanded={open} aria-controls={panel}
        disabled={!open && (disabled || blocked)} onClick={() => void toggleKeys()}>
        <KeyRound size={14} aria-hidden="true" />
        {t("accessReceipts.loginTitle")}
        <ChevronDown size={14} aria-hidden="true" />
      </button>
      <div id={panel} className="access-receipt-login-panel" hidden={!open}>
        {open && <>
          <p className="access-receipt-hint" id={scope}>{t("accessReceipts.loginScope")}</p>
          {keys === "loading" && <p role="status">{t("accessReceipts.loginLoadingKeys")}</p>}
          {keys && typeof keys === "object" && "error" in keys && <p className="feedback warning" role="alert">{t(keys.error)}</p>}
          {Array.isArray(keys) && (keys.length ? <>
            <label>
              {t("accessReceipts.loginSelectKey")}
              <select className="control" disabled={disabled} value={selection} onChange={(event) => {
                setSelection(event.currentTarget.value);
                onClear();
              }}>
                <option value="">{t("accessReceipts.loginChooseKey")}</option>
                {keys.map(entry => <option key={entry.path} value={entry.path}>
                  {t(receiptLoginRoles[entry.login])} · {entry.path} · {entry.fingerprint}
                </option>)}
              </select>
            </label>
            {key && !result && <ReceiptLoginKeyDetails identity={key} />}
            {key?.encrypted && <p className="access-receipt-hint" id={agentScope}>{t("accessReceipts.loginAgentScope")}</p>}
            <div className="access-receipt-check-actions">
              {key?.encrypted
                ? <button type="button" className="btn" aria-describedby={scope + " " + agentScope} disabled={disabled}
                    onClick={() => onCheck({ key, useAgent: true })}>{t("accessReceipts.loginAgentVerify")}</button>
                : <button type="button" className="btn" aria-describedby={scope} disabled={!key || disabled}
                    onClick={() => { if (key) onCheck({ key, useAgent: false }); }}>{t("accessReceipts.loginVerify")}</button>}
              {checking && <button type="button" className="btn" onClick={onCancel}>{t("accessReceipts.cancelCheck")}</button>}
            </div>
          </> : <p role="status">{t("accessReceipts.loginNoKeys")}</p>)}
        </>}
      </div>
      <div className="access-receipt-check-feedback" aria-live="polite">
        {checking && <p className="access-receipt-hint">{t(checking.useAgent ? "accessReceipts.loginAgentChecking" : "accessReceipts.loginChecking")}</p>}
        {feedback?.kind === "error" && <ReceiptCheckError message={feedback.message} />}
      </div>
      <ReceiptResultDetails source="login" identifier={identifier}>
        {!blocked && result && <div className="access-receipt-login-result">
          <h3><CheckCircle2 size={15} aria-hidden="true" />{t((result.useAgent ? receiptAgentLoginLabels : receiptLoginLabels)[result.login])}</h3>
          <dl><ReceiptTime label="accessReceipts.checkedNow" ms={result.checked_at_ms} /></dl>
          <ReceiptLoginKeyDetails identity={result.key} />
        </div>}
      </ReceiptResultDetails>
    </div>
  );
}

function ReceiptLoginKeyDetails({ identity }: { identity: ReceiptLoginKey }) {
  return (
    <dl className="access-receipt-login-key">
      <div><dt>{t("accessReceipts.loginLocalKey")}</dt><dd><code title={identity.path}>{identity.name}</code></dd></div>
      <div><dt>{t("accessReceipts.loginFingerprint")}</dt><dd><code>{identity.fingerprint}</code></dd></div>
    </dl>
  );
}

function ReceiptTime({ label, ms }: { label: MessageKey; ms: number }) {
  const time = new Date(ms);
  return (
    <div>
      <dt>{t(label)}</dt>
      <dd>{Number.isNaN(time.getTime()) ? t("accessReceipts.dateUnavailable") : (
        <time dateTime={time.toISOString()}>{formatTimestamp(time)}</time>
      )}</dd>
    </div>
  );
}
