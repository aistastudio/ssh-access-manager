import { useCallback, useContext, useEffect, useLayoutEffect, useRef, useState } from "react";
import { ChevronDown, X } from "lucide-react";
import { formatTimestamp, getLanguage, t, type MessageKey } from "../i18n";
import {
  cancelAccessPreview,
  cancelPreviewBackup,
  listPreviewBackups,
  prepareAccessPreview,
  previewBackupFailure,
  recheckAccessPreview,
  verifyPreviewBackup,
  type AccessPreview,
  type AccessPreviewChange,
  type AccessPreviewRef,
  type AccessPreviewReview,
  type PreviewBackup,
  type PreviewBackupCheck,
} from "../lib/accessPreview";
import { AccessContext } from "../lib/appLock";
import type { ServerProfile } from "../lib/connect";
import { inventoryKeys, keySettings, type KeyEntry } from "../lib/keys";
import { describeError, endpoint } from "./Ui";
import "./accessPreview.css";

const changes: Record<AccessPreviewChange, MessageKey> = {
  source: "accessPreview.changedSource",
  policy: "accessPreview.changedSshContext",
  authorization: "accessPreview.changedAuthorization",
  home: "accessPreview.changedHome",
  ".ssh": "accessPreview.changedDirectory",
  content: "accessPreview.changedContent",
  metadata: "accessPreview.changedMetadata",
  identity: "accessPreview.changedIdentity",
};

type BackupRequest =
  | { kind: "list" }
  | { kind: "verify"; requestId: string; useAgent: boolean; cancelled: boolean };

type BackupPending =
  | { kind: "list" }
  | { kind: "verify" | "cancel"; useAgent: boolean };

type BackupFeedback =
  | { kind: "verified"; result: PreviewBackupCheck }
  | { kind: "cancelled"; useAgent: boolean }
  | { kind: "error"; message: MessageKey };

type ReviewSummary =
  | { kind: "complete"; result: AccessPreviewReview }
  | { kind: "failed"; message: string };

function version(hash: string | null) {
  return hash === null ? t("accessPreview.fileAbsent") : <code>{hash}</code>;
}

function discard(plan: AccessPreviewRef) {
  void cancelAccessPreview(plan).catch(() => {
    // The local reference is gone. Native plans also expire if cancellation is unavailable.
  });
}

function stopBackup(requestId: string) {
  void cancelPreviewBackup(requestId).catch(() => {
    // The local reference is gone. Native checks and evidence expire with the plan.
  });
}

function AccessPreviewSummary({ review }: { review: ReviewSummary }) {
  const heading = useRef<HTMLHeadingElement>(null);
  useLayoutEffect(() => heading.current?.focus(), []);

  const result = review.kind === "complete" ? review.result : null;
  const backupTime = result?.backup_checked_at_ms ?? null;
  return (
    <section className="access-preview-result" aria-labelledby="access-preview-result-title">
      <div className="access-preview-outcome" role={!result || result.conflict ? "alert" : "status"}>
        <h3 id="access-preview-result-title" tabIndex={-1} ref={heading}>
          {t(!result ? "accessPreview.reviewUnknown" : result.conflict ? "accessPreview.conflict" : "accessPreview.matchTitle")}
        </h3>
        {review.kind === "failed" && <p className="access-preview-scope">{review.message}</p>}
        <p>{t(!result ? "accessPreview.reviewUnknownHint" : result.conflict ? "accessPreview.conflictHint" : "accessPreview.match")}</p>
        {!!result?.changed.length && (
          <ul>{result.changed.map((change) => <li key={change}>{t(changes[change])}</li>)}</ul>
        )}
        {!!result && !result.conflict && <p>{t("accessPreview.matchNext")}</p>}
      </div>
      <p className="access-preview-backup-evidence">
        {backupTime === null ? t("accessPreview.reviewBackupUnavailable") : <>
          <strong>{t("accessPreview.reviewBackupEarlier")}</strong>{" · "}
          <time dateTime={new Date(backupTime).toISOString()}>{formatTimestamp(backupTime)}</time>
        </>}
      </p>
      <p className="access-preview-scope">{t("accessPreview.reviewScope")}</p>
    </section>
  );
}

export function AccessPreviewPanel({ profile, onClose, onTrustLost }: {
  profile: ServerProfile;
  onClose: () => void;
  onTrustLost: (message: string) => void;
}) {
  const { status } = useContext(AccessContext);
  const [keys, setKeys] = useState<KeyEntry[] | null>(null);
  const [selected, setSelected] = useState("");
  const [host, setHost] = useState("");
  const [plan, setPlan] = useState<AccessPreview | null>(null);
  const [review, setReview] = useState<ReviewSummary | { kind: "cancelled" } | null>(null);
  const [pending, setPending] = useState<"prepare" | "recheck" | null>(null);
  const [error, setError] = useState("");
  const [backupOptions, setBackupOptions] = useState<PreviewBackup[] | null>(null);
  const [backupSelection, setBackupSelection] = useState("");
  const [backupFeedback, setBackupFeedback] = useState<BackupFeedback | null>(null);
  const [backupPending, setBackupPending] = useState<BackupPending | null>(null);
  const backupRequest = useRef<BackupRequest | null>(null);
  const backupEvidence = useRef<{ requestId: string; plan: AccessPreviewRef; profileId: string } | null>(null);
  const generation = useRef(0);
  const active = useRef<{ plan: AccessPreviewRef; rechecking: boolean } | null>(null);
  const selectedKey = keys?.find((entry) => entry.path === selected);
  const awaitingRecheck = plan && !!plan.plan_id && !review && !error;
  const canCheckBackup = awaitingRecheck && !plan.already_present && !pending && !status.locked;
  const backup = backupOptions?.find(({ profile }) => profile.id === backupSelection);
  const summary = review?.kind === "cancelled" ? null : review;

  const discardBackupEvidence = useCallback(() => {
    const evidence = backupEvidence.current;
    backupEvidence.current = null;
    if (evidence) stopBackup(evidence.requestId);
  }, []);

  const invalidate = useCallback(() => {
    generation.current++;
    const request = backupRequest.current;
    backupRequest.current = null;
    if (request?.kind === "verify" && !request.cancelled) stopBackup(request.requestId);
    discardBackupEvidence();
    if (active.current) discard(active.current.plan);
    active.current = null;
  }, [discardBackupEvidence]);

  // The dialog unmounts when its profile or app protection revision changes.
  useLayoutEffect(() => invalidate, [invalidate]);

  const clearBackup = useCallback(() => {
    setBackupOptions(null);
    setBackupSelection("");
    setBackupFeedback(null);
    setBackupPending(null);
  }, []);

  const expirePlan = useCallback((planId: string) => {
    if (active.current?.plan.planId !== planId) return;
    invalidate();
    clearBackup();
    setPending(null);
    setHost("");
    setError(t("accessPreview.expired"));
  }, [clearBackup, invalidate]);

  useEffect(() => {
    if (!awaitingRecheck || !plan?.plan_id || plan.expires_at_ms === null) return;
    const { plan_id: id, expires_at_ms: deadline } = plan;
    const timer = window.setTimeout(() => expirePlan(id), Math.max(0, deadline - Date.now()));
    function checkDeadline() {
      if (Date.now() >= deadline) expirePlan(id);
    }
    window.addEventListener("focus", checkDeadline);
    document.addEventListener("visibilitychange", checkDeadline);
    return () => {
      window.clearTimeout(timer);
      window.removeEventListener("focus", checkDeadline);
      document.removeEventListener("visibilitychange", checkDeadline);
    };
  }, [awaitingRecheck, plan, expirePlan]);

  useEffect(() => {
    let mounted = true;
    void keySettings()
      .then(({ key_directories }) => inventoryKeys(key_directories))
      .then((entries) => {
        if (!mounted) return;
        const usable = entries.filter((entry) =>
          entry.is_private_file && entry.link_status === "VerifiedPair" && entry.fingerprint && entry.public_part,
        );
        setKeys(usable);
        if (usable.length === 1) setSelected(usable[0].path);
      })
      .catch((cause) => {
        if (!mounted) return;
        setKeys([]);
        setError(describeError(cause));
      });
    return () => {
      mounted = false;
    };
  }, []);

  function close() {
    invalidate();
    onClose();
  }

  function reset() {
    invalidate();
    clearBackup();
    setPlan(null);
    setReview(null);
    setHost("");
    setError("");
  }

  function showError(cause: unknown, report: (message: string) => void = setError) {
    const code = (cause as { code?: string } | null)?.code;
    if (code === "HostKeyChanged") {
      onTrustLost(describeError(cause));
      return;
    }
    report(code === "PlanStale" ? t("accessPreview.stale") : describeError(cause));
  }

  function expired() {
    if (!plan?.plan_id || plan.expires_at_ms === null || Date.now() < plan.expires_at_ms) return false;
    expirePlan(plan.plan_id);
    return true;
  }

  function backupPlan() {
    const reference = active.current;
    if (!canCheckBackup || !reference || reference.rechecking || backupRequest.current || expired()) return null;
    return reference.plan;
  }

  function showBackupError(cause: unknown) {
    const code = (cause as { code?: string } | null)?.code;
    if (code === "PlanStale" || code === "AppLocked" || code === "HostKeyChanged") {
      invalidate();
      clearBackup();
      setHost("");
      if (code === "HostKeyChanged") onTrustLost(t("ipc.code.HostKeyChanged"));
      else setError(t(code === "PlanStale" ? "accessPreview.stale" : "ipc.code.AppLocked"));
      return;
    }
    setBackupFeedback({ kind: "error", message: previewBackupFailure(cause) });
  }

  function finishBackup(request: BackupRequest) {
    if (backupRequest.current !== request) return;
    backupRequest.current = null;
    setBackupPending(null);
  }

  async function loadBackups() {
    const reference = backupPlan();
    if (!reference) return;
    const request: BackupRequest = { kind: "list" };
    backupRequest.current = request;
    discardBackupEvidence();
    clearBackup();
    setBackupPending({ kind: "list" });
    try {
      const options = await listPreviewBackups(reference, status.revision);
      if (backupRequest.current === request && !expired()) setBackupOptions(options);
    } catch (cause) {
      if (backupRequest.current === request && !expired()) showBackupError(cause);
    } finally {
      finishBackup(request);
    }
  }

  async function verifyBackup(useAgent: boolean) {
    const reference = backupPlan();
    if (!reference || !backup) return;
    discardBackupEvidence();
    const requestId = Array.from(crypto.getRandomValues(new Uint8Array(16)), byte => byte.toString(16).padStart(2, "0")).join("");
    const request: BackupRequest = { kind: "verify", requestId, useAgent, cancelled: false };
    backupRequest.current = request;
    setBackupFeedback(null);
    setBackupPending({ kind: "verify", useAgent });
    try {
      const result = await verifyPreviewBackup(reference, status.revision, backup, requestId, useAgent);
      if (backupRequest.current === request && !request.cancelled && !expired()) {
        backupEvidence.current = { requestId, plan: reference, profileId: backup.profile.id };
        setBackupFeedback({ kind: "verified", result });
      }
    } catch (cause) {
      if (backupRequest.current === request && !request.cancelled) {
        finishBackup(request);
        stopBackup(requestId);
        if (!expired()) showBackupError(cause);
      }
    } finally {
      finishBackup(request);
    }
  }

  function cancelBackupCheck() {
    const request = backupRequest.current;
    if (request?.kind !== "verify" || request.cancelled) return;
    request.cancelled = true;
    setBackupPending({ kind: "cancel", useAgent: request.useAgent });
    setBackupFeedback({ kind: "cancelled", useAgent: request.useAgent });
    stopBackup(request.requestId);
  }

  async function prepare() {
    if (status.locked || pending || !selectedKey?.fingerprint) return;
    reset();
    const request = generation.current;
    setPending("prepare");
    try {
      const prepared = await prepareAccessPreview(profile, selectedKey.path, selectedKey.fingerprint, status.revision);
      const ref = prepared.plan_id && prepared.digest ? { planId: prepared.plan_id, digest: prepared.digest } : null;
      if (request !== generation.current) {
        if (ref) discard(ref);
        return;
      }
      active.current = ref && { plan: ref, rechecking: false };
      setPlan(prepared);
    } catch (cause) {
      if (request === generation.current) showError(cause);
    } finally {
      if (request === generation.current) setPending(null);
    }
  }

  async function recheck() {
    const reference = active.current;
    if (status.locked || pending || !plan || !reference || reference.rechecking ||
        backupRequest.current || host !== plan.host || expired()) return;
    const evidence = backupEvidence.current;
    const backupRequestId = evidence?.plan === reference.plan && evidence.profileId === backup?.profile.id
      ? evidence.requestId
      : null;
    reference.rechecking = true;
    clearBackup();
    const request = generation.current;
    setPending("recheck");
    try {
      const result = await recheckAccessPreview(reference.plan, host, status.revision, getLanguage(), backupRequestId);
      if (request !== generation.current || expired()) return;
      active.current = null;
      setHost("");
      setReview(result === null ? { kind: "cancelled" } : { kind: "complete", result });
    } catch (cause) {
      if (request !== generation.current || expired()) return;
      discard(reference.plan);
      active.current = null;
      setHost("");
      showError(cause, (message) => setReview({ kind: "failed", message }));
    } finally {
      if (request === generation.current) {
        discardBackupEvidence();
        setPending(null);
      }
    }
  }

  return (
    <section className="access-preview">
      <header className="access-preview-heading">
        <div>
          <h2 id="access-preview-title">{t("accessPreview.title")}</h2>
          <code>{endpoint(plan ?? profile)}</code>
        </div>
        <button type="button" className="icon-btn" data-close aria-label={t("common.close")} onClick={close}>
          <X size={18} aria-hidden="true" />
        </button>
      </header>
      {summary && <AccessPreviewSummary review={summary} />}
      {!summary && <div className="access-preview-intro">
        <p>{t("accessPreview.request")}</p>
        <p className="access-preview-scope">{t("accessPreview.scope")}</p>
      </div>}

      <label className="field">
        {t("accessPreview.key")}
        <select value={selected} disabled={!!pending || !keys?.length} onChange={(event) => {
          setSelected(event.target.value);
          reset();
        }}>
          {!selected && <option value="">{t(!keys ? "state.loading" : keys.length ? "accessPreview.chooseKey" : "accessPreview.noKeys")}</option>}
          {keys?.map((entry) => <option key={entry.path} value={entry.path}>{entry.path} · {entry.fingerprint}</option>)}
        </select>
      </label>

      {plan && !summary && <div className="access-preview-file">
        <h3><code>~/.ssh/authorized_keys</code></h3>
        <p>{t(plan.already_present ? "accessPreview.alreadyPresent" : "accessPreview.addLine")}</p>
        <code className="fingerprint">{plan.key_fingerprint}</code>
      </div>}

      {canCheckBackup && <section className="access-preview-backup" aria-labelledby="access-preview-backup-status">
        <p id="access-preview-backup-status" className="access-preview-backup-status" role="status">
          <strong>{t(backupFeedback?.kind === "verified"
            ? backupFeedback.result.use_agent ? "accessPreview.backupAgentVerified" : "accessPreview.backupVerified"
            : "accessPreview.backupUnverified")}</strong>
          {backupFeedback?.kind === "verified" && <> · {formatTimestamp(backupFeedback.result.checked_at_ms)}</>}
        </p>
        <p className="access-preview-scope">{t("accessPreview.backupLimitation")}</p>
        <details className="access-preview-backup-details">
          <summary>{t("accessPreview.backupDetails")}<ChevronDown size={16} aria-hidden="true" /></summary>
          <p className="access-preview-scope">{t("accessPreview.backupScope")}</p>
        </details>
        <div className="actions">
          <button type="button" className="btn access-preview-backup-options" disabled={!!backupPending} onClick={() => void loadBackups()}>
            {t(backupPending?.kind === "list" ? "state.loading" : backupOptions ? "accessPreview.backupReload" : "accessPreview.backupLoad")}
          </button>
        </div>
        {backupOptions?.length === 0 && (
          <p className="access-preview-backup-feedback" role="status">{t("accessPreview.backupEmpty")}</p>
        )}
        {!!backupOptions?.length && <label className="field">
          {t("accessPreview.backupProfile")}
          <select className="access-preview-backup-select" value={backupSelection} disabled={backupPending?.kind === "cancel"}
            onChange={(event) => {
              cancelBackupCheck();
              discardBackupEvidence();
              setBackupSelection(event.target.value);
              setBackupFeedback(null);
            }}>
            <option value="">{t("accessPreview.backupChoose")}</option>
            {backupOptions.map(({ profile }) =>
              <option key={profile.id} value={profile.id}>{profile.alias} · {endpoint(profile)}</option>
            )}
          </select>
        </label>}
        {backup && <>
          <dl className="access-preview-backup-target">
            <dt>{t("connect.endpoint")}</dt><dd><code>{endpoint(backup.profile)}</code></dd>
            <dt>{t("connect.alias")}</dt><dd><code>{backup.profile.alias}</code></dd>
            <dt>{t("accessPreview.backupFingerprint")}</dt><dd><code>{backup.fingerprint}</code></dd>
            <dt>{t("accessPreview.backupMethod")}</dt>
            <dd className="access-preview-backup-method">
              {t(backup.encrypted ? "accessPreview.backupAgentMethod" : "accessPreview.backupDirectMethod")}
            </dd>
          </dl>
          {backup.encrypted && <p id="access-preview-backup-agent-scope" className="access-preview-scope">
            {t("accessPreview.backupAgentScope")}
          </p>}
          <div className="actions">
            {backup.encrypted
              ? <button type="button" className="btn access-preview-backup-verify access-preview-backup-agent-verify"
                  aria-describedby="access-preview-backup-agent-scope" disabled={!!backupPending}
                  onClick={() => void verifyBackup(true)}>{t("accessPreview.backupAgentVerify")}</button>
              : <button type="button" className="btn access-preview-backup-verify" disabled={!!backupPending}
                  onClick={() => void verifyBackup(false)}>{t("accessPreview.backupVerify")}</button>}
            {backupPending?.kind === "verify" && <button type="button" className="btn access-preview-backup-cancel"
              onClick={cancelBackupCheck}>{t("accessPreview.backupCancel")}</button>}
          </div>
        </>}
        {backupPending?.kind === "verify" && <p className="access-preview-backup-feedback" role="status">
          {t(backupPending.useAgent ? "accessPreview.backupAgentChecking" : "accessPreview.backupChecking")}
        </p>}
        {backupPending?.kind === "cancel" && <p className="access-preview-backup-feedback" role="status">
          {t(backupPending.useAgent ? "accessPreview.backupAgentCancelling" : "accessPreview.backupCancelling")}
        </p>}
        {!backupPending && backupFeedback?.kind === "cancelled" && (
          <p className="access-preview-backup-feedback" role="status">
            {t(backupFeedback.useAgent ? "accessPreview.backupAgentCancelled" : "accessPreview.backupCancelled")}
          </p>
        )}
        {backupFeedback?.kind === "error" && (
          <p className="access-preview-backup-feedback feedback error" role="alert">{t(backupFeedback.message)}</p>
        )}
      </section>}

      {review?.kind === "cancelled" && <p className="feedback" role="status">{t("accessPreview.cancelled")}</p>}

      {plan && (
        <details className="access-preview-details" key={`${plan.plan_id ?? plan.created_at_ms}:${!!summary}`}>
          <summary>{t("accessPreview.details")}<ChevronDown size={16} aria-hidden="true" /></summary>
          <dl className="access-preview-technical">
            <dt>{t("connect.hostKey")}</dt><dd><code>{plan.host_fingerprint}</code></dd>
            {summary && <><dt>{t("accessPreview.backupFingerprint")}</dt><dd><code>{plan.key_fingerprint}</code></dd></>}
            <dt>{t("accessPreview.source")}</dt><dd><code>{plan.source}</code></dd>
            <dt>{t("accessPreview.created")}</dt><dd>{formatTimestamp(plan.created_at_ms)}</dd>
            {plan.expires_at_ms !== null && <>
              <dt>{t("accessPreview.expires")}</dt><dd>{formatTimestamp(plan.expires_at_ms)}</dd>
            </>}
          </dl>
          <p className="access-preview-scope">{t("accessPreview.contentHashes")}</p>
          <dl className="access-preview-versions">
            <div><dt>{t("accessPreview.before")}</dt><dd>{version(plan.before)}</dd></div>
            {summary?.kind === "complete" && (
              <div><dt>{t("accessPreview.current")}</dt><dd>{version(summary.result.current)}</dd></div>
            )}
            <div><dt>{t("accessPreview.proposed")}</dt><dd>{version(plan.proposed)}</dd></div>
          </dl>
          {(plan.create_directory || plan.create_file || plan.separator) && <ul>
            {plan.create_directory && <li>{t("accessPreview.createDirectory")}</li>}
            {plan.create_file && <li>{t("accessPreview.createFile")}</li>}
            {plan.separator && <li>{t("accessPreview.separator")}</li>}
          </ul>}
          <p className="access-preview-scope">{t("accessPreview.scriptHint")}</p>
          <pre>{plan.script}</pre>
        </details>
      )}

      {awaitingRecheck && <div className="access-preview-confirm">
        <p id="access-preview-consent">{t("accessPreview.consent")} {t("accessPreview.backupReview")}</p>
        <label className="field">
          <span>{t("accessPreview.enterHost")} <code>{plan.host}</code></span>
          <input type="text" aria-describedby="access-preview-consent" value={host} disabled={!!pending}
            autoComplete="off" autoCapitalize="none" spellCheck={false}
            onChange={(event) => setHost(event.target.value)} />
        </label>
        {host && host !== plan.host && <p className="warning" role="status">{t("accessPreview.hostMismatch")}</p>}
      </div>}

      {pending && <div className="feedback" role="status">
        <p>{t(pending === "prepare" ? "accessPreview.preparing" : "accessPreview.reviewPending")}</p>
        <p className="access-preview-scope">{t(pending === "prepare" ? "accessPreview.closeDuringRequest" : "accessPreview.closeDuringReview")}</p>
      </div>}
      {error && <p className="feedback error" role="alert">{error}</p>}
      <div className="actions end">
        <button type="button" className="btn" onClick={close}>{t("common.cancel")}</button>
        {awaitingRecheck ? (
          <button type="button" className="btn primary" disabled={!!pending || !!backupPending || host !== plan.host} onClick={() => void recheck()}>
            {t("accessPreview.recheck")}
          </button>
        ) : (
          <button type="button" className="btn primary" disabled={!!pending || !selectedKey?.fingerprint} onClick={() => void prepare()}>
            {t(plan ? "accessPreview.newPlan" : "accessPreview.prepare")}
          </button>
        )}
      </div>
    </section>
  );
}
