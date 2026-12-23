import { useCallback, useEffect, useState } from "react";
import { AlertTriangle, CheckCircle2, Upload } from "lucide-react";
import { KeyCreatePanel } from "./KeyCreatePanel";
import { Modal, endpoint } from "./Ui";
import { t } from "../i18n";
import { describeError, describeIpcMessage } from "../lib/ipcErrors";
import {
  applyInstallOwnKey,
  applyChange,
  planInstallOwnKey,
  type InstallPlan,
  type InstallResult,
  type ServerProfile,
} from "../lib/connect";
import { inventoryKeys, keySettings, type KeyEntry } from "../lib/keys";

interface InstallKeyPanelProps {
  profile: ServerProfile;
  onChanged: (profile: ServerProfile) => void;
  onClose: () => void;
}

/** Установка собственного открытого ключа на сервер. */
export function InstallKeyPanel({ profile, onClose, onChanged }: InstallKeyPanelProps) {
  const [keys, setKeys] = useState<KeyEntry[]>([]);
  const [selected, setSelected] = useState<string>("");
  const [plan, setPlan] = useState<InstallPlan | null>(null);
  const [result, setResult] = useState<InstallResult | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const [creating, setCreating] = useState(false);
  const [createdPath, setCreatedPath] = useState("");
  useEffect(() => {
    if (creating) return;
    let current = true;
    keySettings()
      .then((settings) => inventoryKeys(settings.key_directories))
      .then((entries) => {
        if (!current) return;
        // В установку идут только пары с открытой частью.
        const usable = entries.filter(
          (entry) => entry.fingerprint && entry.is_private_file && entry.public_part,
        );
        setKeys(usable);
        setSelected(
          usable.find((k) => k.path === createdPath)?.path ??
            (usable.length === 1 ? usable[0].path : ""),
        );
      })
      .catch((err) => {
        if (current) setError(describeError(err));
      });
    return () => {
      current = false;
    };
  }, [createdPath, creating]);

  const prepare = useCallback(async () => {
    setBusy(true);
    setError(null);
    setResult(null);
    try {
      setPlan(null);
      setPlan(await planInstallOwnKey(profile.alias, selected));
    } catch (err) {
      setError(describeError(err));
    } finally {
      setBusy(false);
    }
  }, [profile.alias, selected]);

  const install = useCallback(async () => {
    if (!plan) {
      return;
    }
    setBusy(true);
    setError(null);
    try {
      setPlan(null);
      setResult(await applyInstallOwnKey(plan.plan_id));
    } catch (err) {
      setError(describeError(err));
    } finally {
      setBusy(false);
    }
  }, [plan]);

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
      <button
        disabled={busy}
        className="underline text-sm"
        onClick={() => {
          setCreating(true);
          setPlan(null);
          setResult(null);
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
          disabled={busy || creating}
          value={selected}
          onChange={(event) => {
            setSelected(event.target.value);
            setPlan(null);
            setResult(null);
          }}
          className="transition-motion mt-1 h-10 w-full rounded-control border border-border bg-background px-3"
        >
          {!selected && (
            <option value="">{keys.length ? t("connect.pickKey") : t("connect.noKeys")}</option>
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

      {plan && (
        <div className="mt-3 space-y-2">
          <h4 className="text-sm font-medium">{t("install.diff")}</h4>
          <p className="font-mono break-all">{plan.fingerprint}</p>
          <pre className="overflow-x-auto whitespace-pre-wrap rounded-control bg-surface-muted p-2 font-mono text-xs">
            {plan.diff}
          </pre>
          <p className="text-xs text-muted-foreground">{t("install.command")}</p>
          <pre className="overflow-x-auto whitespace-pre-wrap rounded-control bg-surface-muted p-2 font-mono text-xs">
            {plan.command_preview}
          </pre>
          {plan.already_present && (
            <p className="flex items-start gap-2 text-sm text-warning">
              <AlertTriangle size={16} className="mt-0.5 shrink-0" aria-hidden="true" />
              {t("install.alreadyPresent")}
            </p>
          )}
        </div>
      )}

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
                onChanged(await applyChange(result.profile_plan.plan_id));
                onClose();
              } catch (e) {
                setResult({ ...result, profile_plan: null });
                setError(describeError(e));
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
        {!plan && !result?.profile_plan && (
          <button
            type="button"
            onClick={() => void prepare()}
            disabled={busy || creating || !selected}
            className="btn primary"
          >
            {t("install.prepare")}
          </button>
        )}
        {plan && (
          <button
            type="button"
            onClick={() => void install()}
            disabled={busy || !plan}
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
