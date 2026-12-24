import { useContext, useCallback, useEffect, useRef, useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import { Terminal } from "@xterm/xterm";
import { FitAddon } from "@xterm/addon-fit";
import "@xterm/xterm/css/xterm.css";
import { ChevronDown, CircleDot, History, Plus, RotateCw, SquareTerminal, X } from "lucide-react";
import { AccessContext, lockError, sessionPaused } from "../lib/appLock";
import { Transcript, type CaptureStatus } from "../lib/transcript";
import { TerminalClipboard, type ClipboardReceiver } from "./TerminalClipboard";
import { SessionPicker } from "./SessionPicker";
import { ConnectionHistory } from "./ConnectionHistory";
import { getLanguage, t } from "../i18n";
import { defaultAppearance, acquireFont, terminalOptions, themes, type Appearance } from "../lib/terminalAppearance";
import type { ServerProfile } from "../lib/connect";
import { readSessionTabs, saveSessionTabs, sessionLimit } from "../lib/workspaceState";
import { describeError, endpoint, Modal } from "./Ui";

type Status = "paused" | "opening" | "running" | "ended" | "failed";
type Tab = { key: number; profile: ServerProfile; status: Status; error?: () => string };
type Frame = { data: string; exit: number | null };
const live = (tab: Tab) => tab.status === "running" || tab.status === "opening";
const eligible = (profile: ServerProfile, mac: boolean) =>
  !profile.is_demo && profile.host_key_verified && (mac || !!profile.identity_path);

type TabState = { tabs: Tab[]; active: number; serial: number; restored: boolean };
export function useSessionTabs(profiles: ServerProfile[], ready: boolean, enabled: boolean, mac: boolean) {
  const [state, setState] = useState<TabState>({ tabs: [], active: 0, serial: 0, restored: false });
  const { tabs, active, restored } = state;
  useEffect(() => {
    if (!enabled || !ready || restored) return;
    const saved = readSessionTabs();
    const valid = saved.tabs.flatMap(({ key, profileId }): Tab[] => {
      const profile = profiles.find((p) => p.id === profileId && eligible(p, mac));
      return profile ? [{ key, profile, status: "paused" }] : [];
    });
    setState((old) => old.restored ? old : {
      tabs: valid,
      active: valid.find((tab) => tab.key === saved.active)?.key ?? valid[0]?.key ?? 0,
      serial: Math.max(0, ...saved.tabs.map((tab) => tab.key)),
      restored: true,
    });
  }, [enabled, ready, restored, profiles, mac]);
  useEffect(() => {
    if (!enabled || !ready || !restored) return;
    // Keep paused tabs aligned with the latest successful profile list. Live
    // consoles also retain the profile snapshot used to start their process.
    setState((old) => {
      const valid = old.tabs.flatMap((tab): Tab[] => {
        if (tab.status !== "paused") return [tab];
        const profile = profiles.find((p) => p.id === tab.profile.id && eligible(p, mac));
        return profile ? [profile === tab.profile ? tab : { ...tab, profile }] : [];
      });
      if (valid.length === old.tabs.length && valid.every((tab, index) => tab === old.tabs[index])) return old;
      return { ...old, tabs: valid, active: valid.find((tab) => tab.key === old.active)?.key ?? valid[0]?.key ?? 0 };
    });
  }, [enabled, ready, restored, profiles, mac]);
  useEffect(() => {
    if (!enabled || !restored) return;
    saveSessionTabs({ tabs: tabs.map(({ key, profile }) => ({ key, profileId: profile.id })), active });
  }, [enabled, restored, tabs, active]);
  const update = useCallback((key: number, status: Status, error?: () => string) => {
    setState((old) => ({ ...old, tabs: old.tabs.map((tab) => tab.key === key ? { ...tab, status, error } : tab) }));
  }, []);
  function select(key: number) {
    setState((old) => old.tabs.some((tab) => tab.key === key) ? { ...old, active: key } : old);
  }
  function open(profile: ServerProfile, replacing?: number) {
    if (!enabled || !eligible(profile, mac)) return;
    setState((old) => {
      const previous = old.tabs.find((tab) => tab.key === replacing);
      if (!old.restored || (replacing ? !previous || live(previous) : old.tabs.length >= sessionLimit)) return old;
      const serial = previous?.status === "paused" ? old.serial : old.serial + 1;
      const next: Tab = { key: previous?.status === "paused" ? previous.key : serial, profile, status: "opening" };
      return {
        ...old, serial, active: next.key,
        tabs: replacing ? old.tabs.map((tab) => tab.key === replacing ? next : tab) : [...old.tabs, next],
      };
    });
  }
  function close(key: number) {
    setState((old) => {
      const index = old.tabs.findIndex((tab) => tab.key === key);
      if (index === -1) return old;
      return {
        ...old,
        active: key === old.active ? old.tabs[index + 1]?.key ?? old.tabs[index - 1]?.key ?? 0 : old.active,
        tabs: old.tabs.filter((tab) => tab.key !== key),
      };
    });
  }
  return { tabs, active, select, open, close, update, full: tabs.length >= sessionLimit, restored };
}

type Tabs = ReturnType<typeof useSessionTabs>;
type Props = {
  model: Tabs;
  appearance: Appearance;
  settingsOpen: boolean;
  profiles: ServerProfile[];
  visible: boolean;
  onServers: () => void;
  mac: boolean;
  profilesLoading: boolean;
  profilesError: string;
  retryProfiles: () => void;
};

export function Sessions({ model, profiles, visible, onServers, mac, appearance, settingsOpen, profilesLoading, profilesError, retryProfiles }: Props) {
  const { tabs, active, select, open, close, update, full, restored } = model;
  const { status } = useContext(AccessContext);
  const [history, setHistory] = useState(false);
  const [picking, setPicking] = useState(false);
  const launcher = useRef<HTMLDivElement>(null);
  const [confirm, setConfirm] = useState<number>();
  const current = tabs.find((tab) => tab.key === active);
  const target = tabs.find((tab) => tab.key === confirm);
  const available = profiles.filter((p) => eligible(p, mac));
  const disabled = full || !restored || profilesLoading || !!profilesError || !available.length;
  const canPick = visible && !history && !disabled && !status.locked && !settingsOpen && !target;
  const showPicker = picking && canPick;
  const blocked = !!target || settingsOpen || status.locked || showPicker;

  useEffect(() => {
    if (!canPick) setPicking(false);
    if (!showPicker) return;
    function outside(event: Event) {
      if (!launcher.current?.contains(event.target as Node)) setPicking(false);
    }
    document.addEventListener("pointerdown", outside, true);
    document.addEventListener("focusin", outside);
    return () => {
      document.removeEventListener("pointerdown", outside, true);
      document.removeEventListener("focusin", outside);
    };
  }, [canPick, showPicker]);
  const reconnect = available.find((p) => p.id === current?.profile.id);
  const strip = useRef<HTMLDivElement>(null);
  const [overflow, setOverflow] = useState(false);

  useEffect(() => {
    if (!visible) setHistory(false);
    const list = strip.current;
    if (!visible || history || !list) return;
    const reveal = () => {
      // Measure against the full row slot, including any overflow button.
      setOverflow(list.scrollWidth > list.parentElement!.clientWidth);
      list.querySelector('[data-active="true"]')?.scrollIntoView({ block: "nearest", inline: "nearest" });
    };
    reveal();
    const observer = new ResizeObserver(reveal);
    observer.observe(list);
    return () => observer.disconnect();
  }, [visible, active, history, tabs.length]);

  const tools = (
    <header className="session-tools">
      {!current && <h1>{t("nav.sessions")}</h1>}
      <button className={current ? "icon-btn" : "btn"} onClick={() => setHistory(true)}
        aria-label={t("sessions.history")} title={t("sessions.history")}>
        <History size={16} />{!current && t("sessions.history")}
      </button>
      {available.length ? (
        <div className="session-launch" ref={launcher}>
          <button className="btn primary" disabled={disabled} aria-haspopup="dialog" aria-expanded={showPicker}
            aria-label={t("sessions.add")} title={t("sessions.add")} onClick={() => setPicking(!picking)}>
            <Plus size={17} />{!current && t("sessions.add")}
          </button>
          {showPicker && <SessionPicker profiles={available} choose={profile => {
            setPicking(false);
            open(profile);
          }} dismiss={() => {
            setPicking(false);
            launcher.current?.querySelector("button")?.focus();
          }} />}
        </div>
      ) : <button className="btn" onClick={onServers}>{t("nav.servers")}</button>}
    </header>
  );

  return <>
    {visible && history && <ConnectionHistory terminals={{
      profiles: !restored || profilesLoading || profilesError ? [] : available, full,
      onBack: () => setHistory(false),
      onOpen: (profile) => { open(profile); setHistory(false); },
    }} />}
    <section className="sessions" hidden={!visible || history} aria-label={t("nav.sessions")}>
      {!current && tools}
      {full && <p className="feedback" role="status">{t("sessions.limit")}</p>}
      {profilesError && <p role="alert" className="feedback error">{profilesError} <button className="link" disabled={profilesLoading} onClick={retryProfiles}>{t("state.retry")}</button></p>}
      {!restored ? (!profilesError && <p className="feedback" role="status">{t("state.loading")}</p>) : current ? (
        <div className="terminal-frame">
          <div className="session-tabs">
            <div className="tab-strip" ref={strip} role="tablist" aria-label={t("sessions.list")}>
              {tabs.map((tab, index) => (
                <div className="session-tab" key={tab.key} data-active={active === tab.key}>
                  <button role="tab" id={"tab-" + tab.key} aria-controls={"panel-" + tab.key}
                    aria-selected={active === tab.key} tabIndex={active === tab.key ? 0 : -1}
                    onClick={() => select(tab.key)}
                    onKeyDown={(e) => {
                      if (e.key !== "ArrowLeft" && e.key !== "ArrowRight") return;
                      e.preventDefault();
                      const next = tabs[(index + (e.key === "ArrowLeft" ? -1 : 1) + tabs.length) % tabs.length];
                      select(next.key);
                      document.getElementById("tab-" + next.key)?.focus();
                    }} title={endpoint(tab.profile) + " · " + t(`sessions.${tab.status}` as const)}>
                    <i data-state={tab.status} />
                    <span>{tab.profile.alias}</span>
                    <small>#{tab.key}</small>
                  </button>
                  <button className="close-tab" aria-label={t("sessions.close") + " " + tab.profile.alias + " #" + tab.key}
                    onClick={() => live(tab) ? setConfirm(tab.key) : close(tab.key)}>
                    <X size={15} />
                  </button>
                </div>
              ))}
            </div>
            {overflow && <label className="tab-picker" title={t("sessions.list")}>
              <ChevronDown size={16} aria-hidden="true" />
              <select aria-label={t("sessions.list")} value={active} onChange={event => select(Number(event.target.value))}>
                {tabs.map(tab => <option key={tab.key} value={tab.key}>
                  {tab.profile.alias} #{tab.key} · {endpoint(tab.profile)}
                </option>)}
              </select>
            </label>}
          </div>
          {tools}
          {tabs.map((tab) => (
            tab.status === "paused" ? (
              <PausedPane key={tab.key} tab={tab} visible={visible && !history && active === tab.key}
                connect={active === tab.key && reconnect === tab.profile && !profilesLoading && !profilesError ? () => open(tab.profile, tab.key) : undefined}
                blocked={blocked} appearance={appearance} />
            ) : (
              <ConsolePane key={tab.key} tab={tab} update={update} restart={reconnect && active === tab.key ? () => open(reconnect, active) : undefined} visible={visible && !history && active === tab.key} blocked={blocked} appearance={appearance} />
            )
          ))}
        </div>
      ) : (
        <div className="sessions-empty">
          <SquareTerminal size={38} />
          <h2>{t("sessions.empty")}</h2>
          <p>{t(available.length ? "sessions.start" : "sessions.noServers")}</p>
          {!mac && <p>{t("sessions.keyOnly")}</p>}
        </div>
      )}
      {target && (
        <Modal titleId="close-session">
          <div className="stack">
            <h2 id="close-session">{t("sessions.closeTitle")}</h2>
            <code>{endpoint(target.profile)} · #{target.key}</code>
            <p>{t("sessions.closeHint")}</p>
            <div className="actions end">
              <button data-close className="btn" onClick={() => setConfirm(undefined)}>{t("common.cancel")}</button>
              <button className="btn destructive" onClick={() => { close(target.key); setConfirm(undefined); }}>
                {t("sessions.disconnect")}
              </button>
            </div>
          </div>
        </Modal>
      )}
    </section>
  </>;
}

function PausedPane({ tab, visible, connect, blocked, appearance }: {
  tab: Tab; visible: boolean; connect?: () => void; blocked: boolean; appearance: Appearance;
}) {
  return <>
    {visible && <div className="session-meta">
      <span role="status">{t("sessions.paused")}</span>
    </div>}
    <div id={"panel-" + tab.key} role="tabpanel" aria-labelledby={"tab-" + tab.key}
      className="session-screen paused-session" style={{ backgroundColor: themes[appearance.scheme].background }} hidden={!visible}>
      <div className="sessions-empty" style={{ color: themes[appearance.scheme].foreground }}>
        <SquareTerminal size={38} style={{ color: themes[appearance.scheme].cursor }} />
        <code>{endpoint(tab.profile)}</code>
        <p>{t("sessions.pausedHint")}</p>
        <button className="btn primary" disabled={blocked || !connect} onClick={connect}>
          <RotateCw size={15} />{t("sessions.resume")}
        </button>
      </div>
    </div>
  </>;
}

// Вкладки остаются смонтированными при навигации. Новый процесс создаётся
// только для новой вкладки или явного переподключения.
function ConsolePane({ tab, visible, blocked, update, appearance, restart }: {
  restart?: () => void;
  tab: Tab;
  visible: boolean;
  blocked: boolean;
  update: Tabs["update"];
  appearance: Appearance;
}) {
  const { status } = useContext(AccessContext);
  const clipboard = useRef<ClipboardReceiver>(null);
  const [recordId, setRecordId] = useState<string>();
  const [consent, setConsent] = useState(false);
  const [capture, setCapture] = useState<CaptureStatus>();
  const recording = useRef<Transcript | undefined>(undefined);
  const consoleRef = useRef<{ term: Terminal; resize: () => void } | null>(null);
  const container = useRef<HTMLDivElement>(null);
  const focus = useRef<() => void>(() => {});
  const { key, profile } = tab;
  useEffect(() => {
    const host = container.current!;
    const term = new Terminal({
      ...terminalOptions(defaultAppearance),
      logLevel: "off",
      macOptionClickForcesSelection: true,
      disableStdin: true,
    });
    const fit = new FitAddon();
    term.loadAddon(fit);
    let disposed = false;
    let id: string | undefined;
    for (const code of [0, 1, 2, 8]) term.parser.registerOscHandler(code, () => true);
    // Let xterm assemble OSC across PTY frames. Consume all requests, including
    // queries, so no other handler can read or respond with clipboard contents.
    term.parser.registerOscHandler(52, data => {
      if (id && !disposed) clipboard.current?.(data);
      return true;
    });
    term.open(host);
    let pending = Promise.resolve();
    const encoder = new TextEncoder();
    const stop = () => {
      if (!id) return;
      const session = id;
      id = undefined;
      void invoke("session_close", { id: session }).catch(() => {});
    };
    const fail = (error: unknown) => {
      if (disposed || !id || lockError(error)) return;
      stop();
      term.options.disableStdin = true;
      update(key, "failed", () => describeError(error));
    };
    const send = (bytes: Uint8Array) => {
      if (!id || sessionPaused()) return;
      pending = pending.then(async () => {
        for (let i = 0; i < bytes.length && id && !sessionPaused(); i += 16384) {
          await invoke("session_write", { id, data: Array.from(bytes.subarray(i, i + 16384)) });
        }
      }).catch(fail);
    };
    term.onData((data) => send(encoder.encode(data)));
    term.onBinary((data) => send(Uint8Array.from(data, (c) => c.charCodeAt(0))));
    term.onResize(({ cols, rows }) => {
      if (id && !sessionPaused()) void invoke("session_resize", { id, cols, rows }).catch(fail);
    });
    const resize = () => {
      if (host.clientWidth && host.clientHeight) fit.fit();
    };
    consoleRef.current = { term, resize };
    focus.current = () => { resize(); term.focus(); };
    const observer = new ResizeObserver(resize);
    observer.observe(host);
    async function start() {
      if (disposed) return;
      try {
        resize();
        const cols = term.cols, rows = term.rows;
        id = await invoke<string>("session_open", { shown: profile, cols, rows, language: getLanguage() });
        if (disposed) return stop();
        setRecordId(id);
        if (sessionPaused()) await sessionPaused();
        if (disposed || !id) return;
        if (cols !== term.cols || rows !== term.rows)
          await invoke("session_resize", { id, cols: term.cols, rows: term.rows }).catch(fail);
        if (disposed || !id) return;
        term.options.disableStdin = false;
        update(key, "running");
        if (host.clientWidth && !document.querySelector("dialog[open], .session-picker")) term.focus();
        while (id && !disposed) {
          if (sessionPaused()) await sessionPaused();
          if (disposed || !id) return;
          let frame: Frame;
          try {
            frame = await invoke<Frame>("session_read", { id });
          } catch (error) {
            if (!lockError(error)) throw error;
            // Native idle lock can precede the UI notification.
            await new Promise(resolve => setTimeout(resolve, 300));
            continue;
          }
          if (sessionPaused()) await sessionPaused();
          if (disposed || !id) return;
          if (frame.exit !== null) {
            id = undefined;
            term.options.disableStdin = true;
            if (frame.exit === 0) update(key, "ended");
            else update(key, "failed", () => t("sessions.exitCode").replace("{code}", String(frame.exit)));
            return;
          }
          const bytes = Uint8Array.from(atob(frame.data), (c) => c.charCodeAt(0));
          await new Promise<void>((done) => term.write(bytes, done));
          recording.current?.changed();
        }
      } catch (e) {
        if (disposed) return;
        stop();
        term.options.disableStdin = true;
        update(key, "failed", () => describeError(e));
      }
    }
    // Не запускаем SSH дважды при диагностическом перемонтировании StrictMode.
    queueMicrotask(() => void start());
    return () => {
      disposed = true;
      recording.current?.close();
      stop();
      consoleRef.current = null;
      observer.disconnect();
      term.dispose();
    };
  }, [key, profile, update]);

  const language = getLanguage();
  useEffect(() => {
    const input = consoleRef.current?.term.textarea;
    input?.setAttribute("aria-label", t("sessions.input"));
  }, [language]);

  // Настройки меняют только эмулятор. Эффект запуска SSH от них не зависит.
  useEffect(() => {
    const pane = consoleRef.current;
    if (!pane) return;
    let active = true;
    const apply = () => {
      if (!active) return;
      pane.term.options = terminalOptions(appearance);
      pane.resize();
    };
    const font = acquireFont(appearance.font);
    void font.ready.then(apply, apply);
    return () => { active = false; font.release(); };
  }, [appearance]);

  useEffect(() => {
    if (!live(tab) && capture === "recording") recording.current?.finish();
  }, [tab, capture]);
  useEffect(() => { if (visible && !blocked && !consent) focus.current(); }, [visible, blocked, consent]);
  const recordLabel = t(capture ? `record.${capture}` : live(tab) ? "record.enable" : "record.keep");
  return <>
    <div className="session-meta" hidden={!visible}>
      <code title={endpoint(tab.profile)}>{endpoint(tab.profile)}</code>
      <span role="status" className={tab.status === "running" ? "sr-only" : undefined}>{t(`sessions.${tab.status}` as const)}</span>
      {recordId && tab.status === "running" && !status.locked &&
        <TerminalClipboard ref={clipboard} id={recordId} active={visible && !blocked && !consent}
          focusTerminal={() => focus.current()} />}
      {recordId && <button className="record-control" aria-label={recordLabel} title={recordLabel} data-state={capture ?? "off"}
        disabled={capture === "saving" || capture === "saved"}
        onClick={() => capture ? recording.current?.finish() : setConsent(true)}>
        <CircleDot size={16} /><span>{recordLabel}</span>
      </button>}
      {!live(tab) && restart && (
        <button className="session-reconnect" aria-label={t("sessions.reconnect")} title={t("sessions.reconnect")} onClick={restart}>
          <RotateCw size={14} /><span>{t("sessions.reconnect")}</span>
        </button>
      )}
    </div>
    {visible && tab.error && <p role="alert" className="terminal-error">{tab.error()}</p>}
    {consent && <Modal titleId="record-consent-title">
      <div className="stack">
        <h2 id="record-consent-title">{t(live(tab) ? "record.startTitle" : "record.keep")}</h2>
        <code>{endpoint(profile)} · #{key}</code>
        <p>{t(live(tab) ? "record.help" : "record.endedHelp")}</p>
        <p className="feedback warning">{t("record.warning")}</p>
        <div className="actions end">
          <button data-close className="btn" onClick={() => setConsent(false)}>{t("common.cancel")}</button>
          <button className="btn primary" onClick={() => {
            const pane = consoleRef.current;
            if (!pane || !recordId) return;
            const session = new Transcript(pane.term, recordId, setCapture);
            recording.current = session;
            setConsent(false);
            if (live(tab)) session.start();
            else session.finish();
          }}>{t(live(tab) ? "record.start" : "record.keep")}</button>
        </div>
      </div>
    </Modal>}
    <div id={"panel-" + key} role="tabpanel" aria-labelledby={"tab-" + key}
    className="session-screen" style={{ backgroundColor: themes[appearance.scheme].background }} hidden={!visible}>
    {/* FitAddon measures its parent including padding. Give it only the usable area. */}
    <div className="session-grid" ref={container} />
    </div>
  </>;
}
