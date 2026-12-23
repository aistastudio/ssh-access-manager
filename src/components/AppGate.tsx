import { LanguagePicker } from "./LanguagePicker";
import { useCallback, useEffect, useRef, useState, type ReactNode } from "react";
import { invoke } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";
import { Fingerprint, LockKeyhole, UnlockKeyhole } from "lucide-react";
import { AppMark } from "./AppMark";
import { AccessContext, pauseSessions, type LockStatus } from "../lib/appLock";
import { isDesktop } from "../lib/keys";
import { getLanguage, t } from "../i18n";
import { describeError } from "./Ui";

export function AppGate({ children }: { children: ReactNode }) {
  return isDesktop() ? <DesktopGate>{children}</DesktopGate> : children;
}

function DesktopGate({ children }: { children: ReactNode }) {
  const [status, setStatus] = useState<LockStatus>();
  const [error, setError] = useState<{ cause: unknown } | null>(null);
  const [started, setStarted] = useState(false);
  // A new lock can invalidate an outstanding native request (e.g. on sleep).
  // Wait for that request to finish before prompting for the new revision.
  const [authenticating, setAuthenticating] = useState(false);
  const revision = useRef(-1);
  const apply = useCallback((next: LockStatus) => {
    if (next.revision < revision.current) return;
    revision.current = next.revision;
    pauseSessions(next.locked);
    setError(null);
    setStatus(prev => prev?.revision === next.revision ? prev : next);
    if (!next.locked) setStarted(true);
  }, []);
  const fail = useCallback((e: unknown) => {
    pauseSessions(true);
    setError({ cause: e });
  }, []);
  const refresh = useCallback(() => {
    void invoke<LockStatus>("app_lock_status").then(apply, fail);
  }, [apply, fail]);
  const lock = useCallback(() => {
    void invoke<LockStatus>("lock_app").then(apply, fail);
  }, [apply, fail]);
  useEffect(() => {
    // Listen first. Status polling also covers dropped events and suspended windows.
    const subscription = listen<LockStatus>("app-locked", () => refresh()).catch(() => undefined);
    refresh();
    window.addEventListener("focus", refresh);
    document.addEventListener("visibilitychange", refresh);
    return () => {
      void subscription.then(stop => stop?.()).catch(() => {});
      window.removeEventListener("focus", refresh);
      document.removeEventListener("visibilitychange", refresh);
    };
  }, [refresh]);
  useEffect(() => {
    const poll = window.setInterval(refresh, status?.enabled ? 1000 : 5000);
    return () => clearInterval(poll);
  }, [status?.enabled, refresh]);
  const locked = !status || status.locked || !!error;
  useEffect(() => {
    if (!status?.enabled || locked) return;
    let sent = -Infinity;
    function activity(event: Event) {
      if (!event.isTrusted || !document.hasFocus()) return;
      if (event instanceof KeyboardEvent && (event.metaKey || event.ctrlKey) && event.shiftKey && event.code === "KeyL") {
        event.preventDefault();
        event.stopImmediatePropagation();
        lock();
        return;
      }
      const now = performance.now();
      if (now - sent < 500) return;
      sent = now;
      void invoke("app_activity").catch(refresh);
    }
    const events = ["keydown", "pointerdown", "pointermove", "wheel", "input"];
    events.forEach(type => window.addEventListener(type, activity, true));
    return () => events.forEach(type => window.removeEventListener(type, activity, true));
  }, [status?.enabled, locked, lock, refresh]);

  return <>
    {started && status && <AccessContext.Provider value={{status: locked ? {...status, locked: true} : status, apply, lock}}>
      <div className="protected-workspace" hidden={locked}>{children}</div>
    </AccessContext.Provider>}
    {locked && <main className="lock-screen">
      <section className="lock-panel" aria-labelledby="lock-title">
        <div className="lock-brand"><AppMark />SSH Access<LanguagePicker /></div>
        {error ? <>
          <h1 id="lock-title">{t("security.unavailable")}</h1>
          <p role="alert" className="feedback error">{describeError(error.cause) || t("security.unavailable")}</p>
          <button className="btn" onClick={refresh}>{t("security.retry")}</button>
        </> : !status ? <p role="status">{t("state.loading")}</p> :
          <UnlockForm key={status.revision} touch={status.mac && status.touch} apply={apply}
            manual={status.manual} busy={authenticating} setBusy={setAuthenticating}/>}
      </section>
    </main>}
  </>;
}

function UnlockForm({touch, manual, apply, busy, setBusy}: {
  touch: boolean;
  manual: boolean;
  apply: (status: LockStatus) => void;
  busy: boolean;
  setBusy: (busy: boolean) => void;
}) {
  const [password, setPassword] = useState("");
  const [error, setError] = useState<{ cause: unknown } | null>(null);
  const attempted = useRef(false);
  const input = useRef<HTMLInputElement>(null);
  const unlock = useCallback(async (secret: string | null) => {
    if (busy) return;
    attempted.current = true;
    setBusy(true);
    setError(null);
    setPassword("");
    try {
      apply(await invoke<LockStatus>("app_unlock", {password: secret, language: getLanguage()}));
    } catch (e) {
      setError({ cause: e });
      requestAnimationFrame(() => input.current?.focus());
    } finally { setBusy(false); }
  }, [apply, busy, setBusy]);

  useEffect(() => {
    if (!touch || busy || attempted.current) return;
    // The system sheet itself can blur and refocus the app. A cancellation
    // must leave the password field usable until the next lock or manual retry.
    let frame = 0;
    let away = document.hidden || !document.hasFocus();
    function schedule() {
      if (frame) return;
      frame = requestAnimationFrame(() => {
        frame = 0;
        if (attempted.current || document.hidden || !document.hasFocus()) return;
        away = false;
        if (input.current?.value) return;
        void unlock(null);
      });
    }
    function leave() { away = true; }
    function resume() {
      if (document.hidden) return leave();
      if (away || !manual) schedule();
    }
    function interact(event: Event) {
      // Ignore the lock shortcut's repeats and let the user choose a password
      // or activate the explicit Touch ID button without a second request.
      if (!event.isTrusted || (event.target instanceof Element && event.target.closest("label, input, button"))) return;
      if (event instanceof KeyboardEvent && (event.repeat || event.metaKey || event.ctrlKey || event.altKey ||
          ["Shift", "Tab", "Escape", "CapsLock"].includes(event.key))) return;
      schedule();
    }
    const actions = manual ? ["pointerdown", "wheel", "keydown"] : [];
    if (!manual) schedule();
    actions.forEach(type => window.addEventListener(type, interact));
    window.addEventListener("blur", leave);
    window.addEventListener("focus", resume);
    document.addEventListener("visibilitychange", resume);
    return () => {
      cancelAnimationFrame(frame);
      actions.forEach(type => window.removeEventListener(type, interact));
      window.removeEventListener("blur", leave);
      window.removeEventListener("focus", resume);
      document.removeEventListener("visibilitychange", resume);
    };
  }, [touch, manual, busy, unlock]);

  return <form className="lock-form" onSubmit={e => {e.preventDefault(); if (password) void unlock(password);}}>
    <h1 id="lock-title"><LockKeyhole size={21}/>{t("security.locked")}</h1>
    {touch && <button className="btn primary" type="button" disabled={busy} onClick={() => void unlock(null)}>
      <Fingerprint size={19}/>{t("security.finger")}
    </button>}
    {touch && <div className="lock-divider">{t("security.or")}</div>}
    <label>{t("security.password")}
      <input ref={input} autoFocus={!manual || !touch} disabled={busy} type="password" autoComplete="current-password"
        value={password} onChange={e => setPassword(e.target.value)}/>
    </label>
    {error && <p className="feedback error" role="alert">{describeError(error.cause)}</p>}
    <button className={touch ? "btn" : "btn primary"} disabled={busy || !password}>
      <UnlockKeyhole size={16}/>{t("security.unlock")}
    </button>
  </form>;
}
