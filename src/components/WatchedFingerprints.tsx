import { useId, useRef, useState, type FormEvent } from "react";
import { ChevronDown } from "lucide-react";
import { formatLocalTime, t } from "../i18n";
import type { WatchedFingerprint } from "../lib/audit";
import { watchedFingerprintError } from "../lib/watchedFingerprints";

type ErrorKind = NonNullable<ReturnType<typeof watchedFingerprintError>> | "failed";

export function WatchedFingerprints({ watched, matches, complete, total, disabled, writable, available, onChange, onShow }: {
  watched: WatchedFingerprint[];
  matches: ReadonlyMap<string, number>;
  complete: number;
  total: number;
  disabled: boolean;
  writable: boolean;
  available: boolean;
  onChange: (fingerprint: string, add: boolean) => Promise<boolean>;
  onShow: (fingerprint: string) => void;
}) {
  const errorId = useId();
  const detailsRef = useRef<HTMLDetailsElement>(null);
  const inputRef = useRef<HTMLInputElement>(null);
  const pendingRef = useRef(false);
  const [pending, setPending] = useState(false);
  const [error, setError] = useState<ErrorKind | null>(null);
  const [confirm, setConfirm] = useState<string | null>(null);
  const blocked = disabled || pending || !writable || !available;
  const sorted = [...watched].sort((a, b) => b.added_ms - a.added_ms);

  async function change(fingerprint: string, add: boolean) {
    if (blocked || pendingRef.current) return false;
    pendingRef.current = true;
    setPending(true);
    setError(null);
    try {
      const ok = await onChange(fingerprint, add);
      if (!ok) setError("failed");
      return ok;
    } catch {
      setError("failed");
      return false;
    } finally {
      pendingRef.current = false;
      setPending(false);
    }
  }

  async function add(event: FormEvent) {
    event.preventDefault();
    const input = inputRef.current;
    if (!input || blocked || pendingRef.current) return;
    const fingerprint = input.value;
    input.value = "";
    const problem = watchedFingerprintError(fingerprint, watched.map(item => item.fingerprint));
    if (problem) {
      setError(problem);
      input.focus();
      return;
    }
    setConfirm(null);
    await change(fingerprint, true);
  }

  return <details className="watched-fingerprints" ref={detailsRef}>
    <summary><span>{t("watched.title")} · {available ? watched.length : t("watched.unavailable")}</span><ChevronDown size={16} aria-hidden="true" /></summary>
    <div className="watched-body">
      <p className="audit-source">{t("watched.limits")}</p>
      <form className="watched-form" onSubmit={event => void add(event)} autoComplete="off">
        <label className="field" htmlFor="watched-fingerprint">{t("watched.label")}
          <input id="watched-fingerprint" ref={inputRef} placeholder="SHA256:…" autoComplete="off" autoCapitalize="none" spellCheck={false} disabled={blocked} aria-invalid={error === "invalid" || error === "duplicate"} aria-describedby={error ? errorId : undefined} onChange={() => setError(null)} />
        </label>
        <button type="submit" className="btn watched-add" disabled={blocked}>{t("watched.add")}</button>
      </form>
      {error && <p id={errorId} role="alert" className="watched-error">{t(`watched.error.${error}`)}</p>}
      {available && !watched.length && <p className="audit-source">{t("watched.empty")}</p>}
      {available && !!watched.length && <ul className="watched-list">
        {sorted.map(({ fingerprint, added_ms }) => {
          const count = matches.get(fingerprint) ?? 0;
          return <li className="watched-entry" key={fingerprint} data-fingerprint={fingerprint}>
            <code>{fingerprint}</code>
            <div className="watched-meta">
              <span>{t("watched.added")} {formatLocalTime(new Date(added_ms).toISOString())}</span>
              <span>{count > 0 ? `${t("watched.matches")} ${count}` : t("watched.noMatches")}</span>
              {total === 0 ? <span className="watched-coverage">{t("watched.noProfiles")}</span> : complete < total && <span className="watched-coverage">{t("watched.incomplete")} ({complete}/{total})</span>}
            </div>
            <div className="watched-actions">
              {count > 0 && <button type="button" className="link watched-match" aria-label={`${t("watched.show")} ${fingerprint}`} disabled={disabled || pending} onClick={() => { if (detailsRef.current) detailsRef.current.open = false; onShow(fingerprint); }}>{t("watched.show")}</button>}
              {confirm === fingerprint ? <>
                <span className="watched-question">{t("watched.confirmQuestion")}</span>
                <button type="button" className="btn destructive watched-confirm" aria-label={`${t("watched.confirm")} ${fingerprint}`} disabled={blocked} onClick={async () => { setConfirm(null); await change(fingerprint, false); }}>{t("watched.confirm")}</button>
                <button type="button" className="btn watched-cancel" disabled={disabled || pending} onClick={() => setConfirm(null)}>{t("common.cancel")}</button>
              </> : <button type="button" className="link watched-remove" aria-label={`${t("watched.remove")} ${fingerprint}`} disabled={blocked} onClick={() => { setConfirm(fingerprint); setError(null); }}>{t("watched.remove")}</button>}
            </div>
          </li>;
        })}
      </ul>}
    </div>
  </details>;
}
