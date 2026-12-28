import { useCallback, useContext, useEffect, useLayoutEffect, useRef, useState } from "react";
import { AccessContext } from "../lib/appLock";
import { AlertTriangle, CheckCircle2, Upload } from "lucide-react";
import { KeyCreatePanel } from "./KeyCreatePanel";
import { Modal, endpoint } from "./Ui";
import { formatTimestamp, t } from "../i18n";
import { describeError, describeIpcMessage } from "../lib/ipcErrors";
import {
  applyInstallOwnKey,
  cancelInstallOwnKey,
  applyChange,
  planInstallOwnKey,
  type InstallPlan,
  type InstallResult,
  type ServerProfile,
} from "../lib/connect";
import { inventoryKeys, keySettings, type KeyEntry } from "../lib/keys";

interface InstallKeyPanelProps {
  profile: ServerProfile;
  revision: number;
  onTrustLost: (message: string) => void;
  onChanged: (profile: ServerProfile) => void;
  onClose: () => void;
}

/** Установка собственного открытого ключа на сервер. */
export function InstallKeyPanel({ profile, revision, onTrustLost, onClose, onChanged }: InstallKeyPanelProps) {
  const { status } = useContext(AccessContext);
  const [keys, setKeys] = useState<KeyEntry[]>([]);
  const [selected, setSelected] = useState<string>("");
  const [plan, setPlan] = useState<InstallPlan | null>(null);
  const [result, setResult] = useState<InstallResult | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [conflict, setConflict] = useState<InstallPlan | null>(null);

  const [host, setHost] = useState("");
  const [notice, setNotice] = useState("");
  const active = useRef<InstallPlan | null>(null);
  const mounted = useRef(false);
  const discard = useCallback(() => {
    const current = active.current;
    active.current = null;
    if (current && !current.blocked) void cancelInstallOwnKey(current).catch(() => {});
  }, []);
  useLayoutEffect(() => {
    mounted.current = true;
    return () => {
      mounted.current = false;
      discard();
    };
  }, [discard]);

  function clearPlan() {
    discard();
    setPlan(null);
    setResult(null);
    setError(null);
    setConflict(null);
    setNotice("");
    setHost("");
  }

  useEffect(() => {
    if (!plan || plan.blocked) return;
    function expire() {
      if (active.current !== plan || !plan || plan.expires_at_ms > Date.now()) return;
      discard();
      setPlan(null);
      setError(t("accessPreview.expired"));
    }
    const timer = window.setTimeout(expire, Math.max(0, plan.expires_at_ms - Date.now()));
    window.addEventListener("focus", expire);
    return () => {
      window.clearTimeout(timer);
      window.removeEventListener("focus", expire);
    };
  }, [plan, discard]);

  const [creating, setCreating] = useState(false);
  const [createdPath, setCreatedPath] = useState("");
  const [loadingKeys, setLoadingKeys] = useState(true);
  useEffect(() => {
    if (creating) return;
    let current = true;
    keySettings()
      .then((settings) => inventoryKeys(settings.key_directories))
      .then((entries) => {
        if (!current) return;
        // В установку идут только пары с открытой частью.
        const usable = entries.filter(
          (entry) => entry.fingerprint && entry.is_private_file && entry.public_part && entry.link_status === "VerifiedPair",
        );
        setKeys(usable);
        setSelected(createdPath ? (usable.find(k => k.path === createdPath)?.path ?? "")
          : usable.length === 1 ? usable[0].path : "");
      })
      .catch((err) => {
        if (current) setError(describeError(err));
      })
      .finally(() => { if (current) setLoadingKeys(false); });
    return () => {
      current = false;
    };
  }, [createdPath, creating]);

  function failure(err: unknown, attempted?: InstallPlan) {
    if (!mounted.current) return;
    const message = describeError(err);
    const code = (err as { code?: string } | null)?.code;
    if (code === "HostKeyChanged") onTrustLost(message);
    else if (code === "PlanStale" && attempted && !attempted.already_present) {
      setConflict(attempted);
      setError(t("install.conflict"));
    } else if (code === "ResultUnknown") setError(message + " " + t("install.unknown"));
    else setError(message);
  }

  async function prepare() {
    const key = keys.find(k => k.path === selected);
    if (busy || loadingKeys || !key?.fingerprint) return;
    clearPlan();
    setBusy(true);
    try {
      const prepared = await planInstallOwnKey(profile, selected, key.fingerprint, revision);
      if (!mounted.current || prepared.fingerprint !== key.fingerprint) {
        if (!prepared.blocked) void cancelInstallOwnKey(prepared).catch(() => {});
        if (mounted.current) setError(t("accessPreview.backupKeyMismatch"));
        return;
      }
      active.current = prepared;
      setPlan(prepared);
    } catch (err) {
      failure(err);
    } finally {
      if (mounted.current) setBusy(false);
    }
  }

  async function install() {
    if (!plan || busy || active.current !== plan || plan.blocked) return;
    if (!plan.already_present && host !== profile.host) return;
    if (plan.expires_at_ms <= Date.now()) {
      clearPlan();
      setError(t("accessPreview.expired"));
      return;
    }
    setBusy(true);
    setPlan(null);
    setHost("");
    try {
      const applied = await applyInstallOwnKey(plan, plan.already_present ? profile.host : host, revision);
      if (mounted.current && active.current === plan) {
        if (applied) setResult(applied);
        else setNotice(t("install.cancelled"));
      }
    } catch (err) {
      discard();
      failure(err, plan);
    } finally {
      active.current = null;
      if (mounted.current) setBusy(false);
    }
  }

  return (
    <div className="rounded-card border border-border bg-surface p-4">
      <div className="flex items-start justify-between gap-3">
        <div>
          <h2 id="install-title">{t("install.title")}</h2>
          <code>{endpoint(profile)}</code>
          <p className="mt-1 text-sm text-muted-foreground">{t("install.hint")}</p>
        </div>
        <button
          type="button"
          data-close
          disabled={busy}
          onClick={onClose}
          className="transition-motion h-9 rounded-control border border-border px-3 text-sm hover:bg-surface-muted"
        >
          {t("common.close")}
        </button>
      </div>

      <p className="my-2 text-sm">{t("install.help")}</p>
      {!status.mac && <p className="my-2 text-sm">{t("install.windows")}</p>}
      <button
        disabled={busy}
        className="underline text-sm"
        onClick={() => {
          setCreating(true);
          setLoadingKeys(true);
          setKeys([]);
          setSelected("");
          setCreatedPath("");
          clearPlan();
        }}
      >
        {t("install.new")}
      </button>
      {creating && (
        <Modal titleId="keygen-title">
          <KeyCreatePanel
            onClose={() => setCreating(false)}
            onCreated={(path) => {
              setCreatedPath(path);
              setCreating(false);
            }}
          />
        </Modal>
      )}
      <label className="mt-3 block text-sm">
        <span className="text-muted-foreground">{t("install.key")}</span>
        <select
          disabled={busy || creating || loadingKeys}
          value={selected}
          onChange={(event) => {
            setSelected(event.target.value);
            clearPlan();
          }}
          className="transition-motion mt-1 h-10 w-full rounded-control border border-border bg-background px-3"
        >
          {!selected && (
            <option value="">{t(loadingKeys ? "state.loading" : keys.length ? "connect.pickKey" : "connect.noKeys")}</option>
          )}
          {keys.map((entry) => (
            <option key={entry.path} value={entry.path}>
              {entry.path} · {entry.fingerprint}
            </option>
          ))}
        </select>
      </label>

      {error && (
        <p
          role="alert"
          className="mt-3 rounded-control border border-danger px-3 py-2 text-sm text-danger"
        >
          {error}
        </p>
      )}
      {conflict && (
        <dl className="mt-2 grid gap-1 text-sm">
          <div><dt className="font-medium">{t("accessPreview.before")}</dt><dd>{t("install.wasAbsent")}</dd></div>
          <div><dt className="font-medium">{t("accessPreview.current")}</dt><dd>{t("install.nowUnknown")}</dd></div>
          <div><dt className="font-medium">{t("accessPreview.proposed")}</dt>
            <dd>{t("install.proposed")} <code className="break-all">{conflict.fingerprint}</code></dd>
          </div>
        </dl>
      )}

      {plan && (
        <div className="mt-3 space-y-2 text-sm">
          <p role="status" className="font-medium">
            {t(plan.blocked ? "install.blocked" : plan.already_present ? "install.alreadyPresent" : "install.create")}
          </p>
          <code className="block break-all">{plan.fingerprint}</code>
          {plan.blocked ? (
            <>
              <p>{t("install.manual")}</p>
              <pre className="whitespace-pre-wrap break-all rounded-control bg-surface-muted p-2 text-xs">{plan.public_key}</pre>
              <button type="button" className="btn" onClick={async () => {
                try {
                  await navigator.clipboard.writeText(plan.public_key);
                  if (active.current === plan) setNotice(t("keys.copied"));
                } catch {
                  if (active.current === plan) setError(t("install.copyFailed"));
                }
              }}>{t("install.copy")}</button>
            </>
          ) : !plan.already_present && (
            <>
              {plan.create_directory && <p>{t("install.directory")}</p>}
              <p>{t("install.keepSession")}</p>
              <label className="field">
                <span>{t("accessPreview.enterHost")} <code>{profile.host}</code></span>
                <input value={host} onChange={event => setHost(event.target.value)} autoComplete="off"
                  spellCheck={false} autoCapitalize="none" />
              </label>
            </>
          )}
          <details>
            <summary>{t("install.command")}</summary>
            {plan.diff && <pre className="my-2 whitespace-pre-wrap break-all rounded-control bg-surface-muted p-2 text-xs">{plan.diff}</pre>}
            <p className="mt-2 break-all">{t("install.hostKey")} <code>{plan.host_fingerprint}</code></p>
            {!plan.blocked && (
              <>
                <p>{t("install.expires")} {formatTimestamp(plan.expires_at_ms)}</p>
                <p className="break-all">{t("install.digest")} <code>{plan.digest}</code></p>
                {!plan.already_present && <p>{t("install.undo")}</p>}
              </>
            )}
            <p>{t("install.execution")}</p>
            {!plan.blocked && <p>{t("install.loginCommand")}</p>}
            {plan.script && <pre className="my-2 max-h-52 overflow-auto whitespace-pre-wrap break-all rounded-control bg-surface-muted p-2 text-xs">{plan.script}</pre>}
          </details>
        </div>
      )}
      {notice && <p role="status" className="mt-2 text-sm">{notice}</p>}

      {result && (
        <p
          role="status"
          className="mt-3 flex items-start gap-2 rounded-control border border-border bg-surface-muted px-3 py-2 text-sm"
        >
          {result.verified ? (
            <CheckCircle2 size={16} className="text-accent" />
          ) : (
            <AlertTriangle className="text-warning" size={16} />
          )}
          {describeIpcMessage(result.message)}
        </p>
      )}

      {busy && <p role="status">{t("install.wait")}</p>}
      {result?.profile_plan && (
        <div className="mt-3 space-y-2 text-sm">
          <pre className="whitespace-pre-wrap break-all">{result.profile_plan.diff}</pre>
          <button
            className="btn primary"
            disabled={busy}
            onClick={async () => {
              if (!result.profile_plan) return;
              setBusy(true);
              try {
                const updated = await applyChange(result.profile_plan.plan_id);
                if (!mounted.current) return;
                onChanged(updated);
                onClose();
              } catch (e) {
                setResult({ ...result, profile_plan: null });
                failure(e);
              } finally {
                setBusy(false);
              }
            }}
          >
            {t("install.switch")}
          </button>
        </div>
      )}
      <div className="mt-3 flex flex-wrap gap-2">
        {(!plan || plan.blocked) && !result?.profile_plan && (
          <button
            type="button"
            onClick={() => void prepare()}
            disabled={busy || creating || loadingKeys || !selected}
            className="btn primary"
          >
            {t(plan?.blocked ? "install.checkAgain" : "install.prepare")}
          </button>
        )}
        {plan && !plan.blocked && (
          <button
            type="button"
            onClick={() => void install()}
            disabled={busy || (!plan.already_present && host !== profile.host)}
            className="transition-motion flex h-10 items-center gap-2 rounded-control bg-accent px-4 text-sm font-medium text-accent-foreground disabled:opacity-50"
          >
            <Upload size={16} aria-hidden="true" />
            {plan.already_present ? t("install.login") : t("install.apply")}
          </button>
        )}
      </div>
    </div>
  );
}
