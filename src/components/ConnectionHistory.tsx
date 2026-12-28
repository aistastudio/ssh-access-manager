import { invoke } from "@tauri-apps/api/core";
import { ChevronLeft, ChevronRight, Plus, RefreshCw } from "lucide-react";
import { useEffect, useRef, useState } from "react";
import { t, locale, formatTimestamp } from "../i18n";
import type { ServerProfile, Target } from "../lib/connect";
import { matchTerminalProfile } from "../lib/terminalProfiles";
import { TranscriptViewer } from "./TranscriptViewer";
import { describeError, endpoint, SearchField } from "./Ui";

type Entry = Target & {
  id: string;
  started: number;
  recorded?: boolean;
  ended: number | null;
  alias: string | null;
  kind:
    | "scan"
    | "pin"
    | "draft"
    | "login"
    | "audit"
    | "audit_manual"
    | "audit_extended"
    | "inspect_keys"
    | "install_key"
    | "access_preview"
    | "preview_backup"
    | "preview_backup_agent"
    | "receipt_check"
    | "receipt_marker"
    | "receipt_login"
    | "receipt_agent_login"
    | "embedded"
    | "external";
  status: "running" | "done" | "failed" | "unknown" | "stopped" | "handed_off" | "exited";
  error: string | null;
  exit: number | null;
};
type Page = { entries: Entry[]; more: boolean; skipped: number };
function outcome({ kind, status, error }: Entry) {
  if (kind === "receipt_marker") {
    if (status === "done") return t("history.markerQueryDone");
    if (status === "failed" && error === "PartialCoverage") return t("history.markerQueryIncomplete");
  }
  if (status === "done" && (kind === "receipt_agent_login" || kind === "preview_backup_agent")) {
    return t("history.agentConfirmed");
  }
  if (status === "failed" && error === "PartialCoverage" && (kind === "preview_backup" || kind === "preview_backup_agent")) {
    return t("history.additionalAuthRequired");
  }
  if (status === "done" && ["login", "draft", "receipt_login", "preview_backup"].includes(kind)) {
    return t("history.confirmed");
  }
  if (status === "failed") {
    switch (error) {
      case "KeyLocked":
        return t("history.KeyLocked");
      case "AgentUnavailable":
      case "AGENT_UNAVAILABLE":
        return t(kind === "receipt_login" || kind === "preview_backup" ? "history.KeyLocked" : "history.AgentUnavailable");
      case "AgentKeyMissing":
      case "AGENT_KEY_MISSING":
        return t("history.AgentKeyMissing");
      case "AgentSignFailed":
      case "AGENT_SIGN_FAILED":
        return t("history.AgentSignFailed");
      case "HostKeyChanged":
      case "AuthRejected":
      case "InvalidInput":
      case "PlanStale":
      case "Unsupported":
      case "Io":
        return t(`history.${error}`);
    }
    if (kind === "scan") return t("history.noKey");
  }
  return t(`history.${status}`);
}

function elapsed(ms: number) {
  if (ms < 1000) return ms + " " + t("history.ms");
  if (ms < 60000) return (ms / 1000).toLocaleString(locale(), { maximumFractionDigits: 1 }) + " " + t("history.s");
  const seconds = Math.floor(ms / 1000);
  const minutes = Math.floor(seconds / 60);
  return minutes >= 60
    ? Math.floor(minutes / 60) + " " + t("history.hour") + " " + minutes % 60 + " " + t("history.minute")
    : minutes + " " + t("history.minute") + " " + seconds % 60 + " " + t("history.s");
}

function Result({ entry }: { entry: Entry }) {
  const { status, exit, started, ended } = entry;
  const duration = ended === null ? null : ended - started;
  const details = [];
  if (exit !== null) details.push(t("history.code") + " " + exit);
  if (duration !== null && duration >= 0 && status !== "handed_off")
    details.push(elapsed(duration));
  return (
    <td title={status === "handed_off" ? t("history.handoff") : undefined}>
      <strong className={"log-" + status}>{outcome(entry)}</strong>
      {details.length > 0 && <small>{details.join(" · ")}</small>}
    </td>
  );
}

type TerminalHistory = {
  profiles: ServerProfile[];
  full: boolean;
  onBack: () => void;
  onOpen: (profile: ServerProfile) => void;
};

function OpenTab({ entry, history }: { entry: Entry; history: TerminalHistory }) {
  const profile = matchTerminalProfile(history.profiles, entry);
  if (!profile) return <small>{t("history.unavailable")}</small>;
  return <button className="link" disabled={history.full}
    aria-label={t("sessions.add") + " · " + endpoint(profile)}
    onClick={() => history.onOpen(profile)}>
    <Plus size={15} aria-hidden="true" />{t("sessions.add")}
  </button>;
}

export function ConnectionHistory({ terminals }: { terminals?: TerminalHistory }) {
  const [view, setView] = useState<Entry>();
  const [filter, setFilter] = useState("all");
  const scope = terminals ? filter : null;
  const [query, setQuery] = useState("");
  const [problems, setProblems] = useState(false);
  const [cursors, setCursors] = useState<string[]>([]);
  const [revision, refresh] = useState(0);
  const [page, setPage] = useState<Page>();
  const [error, setError] = useState("");
  const pane = useRef<HTMLElement>(null);
  const before = cursors.at(-1) ?? null;
  const next = page?.more ? page.entries.at(-1)?.id : undefined;

  useEffect(() => {
    let cancelled = false;
    let timer: number;
    async function read() {
      try {
        const data = await invoke<Page>("connection_history", { query, problems, before, terminals: scope });
        if (cancelled) return;
        setPage(data);
        setError("");
        if (
          !before ||
          data.entries.some((e) => e.status === "running" || e.status === "handed_off")
        )
          timer = window.setTimeout(read, 5000);
      } catch (e) {
        if (!cancelled) setError(describeError(e));
      }
    }
    setError("");
    setPage(undefined);
    pane.current?.scrollTo(0, 0);
    timer = window.setTimeout(read, query ? 200 : 0);
    return () => {
      cancelled = true;
      window.clearTimeout(timer);
    };
  }, [before, query, problems, scope, revision]);

  return (
    <section className={terminals ? "connection-log terminal-history" : "connection-log"} ref={pane}>
      <header>
        <div className="row-between">
          <div className="actions">
            {terminals && <button className="btn" autoFocus onClick={terminals.onBack}>
              <ChevronLeft size={15} />{t("history.back")}
            </button>}
            <h1>{t(terminals ? "history.terminals" : "history.title")}</h1>
          </div>
          <button className="btn" onClick={() => refresh((n) => n + 1)}>
            <RefreshCw size={15} />
            {t("common.reload")}
          </button>
        </div>
        <p>{t(terminals ? "history.terminalInfo" : "history.info")}</p>
        <div className="log-filters">
          <SearchField
            value={query}
            label={t("history.search")}
            onChange={(value) => {
              setQuery(value);
              setCursors([]);
            }}
          />
          {terminals && <select className="control" aria-label={t("history.filter")} value={filter}
            onChange={(e) => { setFilter(e.target.value); setCursors([]); }}>
            <option value="all">{t("history.allTerminals")}</option>
            <option value="embedded">{t("history.embedded")}</option>
            <option value="external">{t("history.external")}</option>
          </select>}
          <label>
            <input
              type="checkbox"
              checked={problems}
              onChange={(e) => {
                setProblems(e.target.checked);
                setCursors([]);
              }}
            />
            {t("history.problems")}
          </label>
        </div>
      </header>
      {terminals?.full && <p className="feedback" role="status">{t("sessions.limit")}</p>}
      {error && (
        <div role="alert" className="feedback error">
          {error}
        </div>
      )}
      {!page && !error && <p role="status">{t("state.loading")}</p>}
      {!!page?.skipped && (
        <p className="feedback warning">
          {t("history.skipped")} · {page.skipped}
        </p>
      )}
      {page &&
        (page.entries.length ? (
          <table>
            <thead>
              <tr>
                <th>{t("history.time")}</th>
                <th>{t("history.server")}</th>
                {!terminals && <th>{t("history.action")}</th>}
                <th>{t("history.result")}</th>
                {terminals && <th>{t("history.action")}</th>}
              </tr>
            </thead>
            <tbody>
              {page.entries.map((entry) => {
                const date = new Date(entry.started);
                return (
                  <tr key={entry.id}>
                    <td>
                      <time dateTime={date.toISOString()} title={date.toISOString()}>
                        {formatTimestamp(date)}
                      </time>
                    </td>
                    <td>
                      {entry.alias && <b>{entry.alias}</b>}
                      <code>{endpoint(entry)}</code>
                      {terminals && <small>{t(`history.${entry.kind}`)}</small>}
                    </td>
                    {!terminals && <td>{t(`history.${entry.kind}`)}</td>}
                    <Result entry={entry} />
                    {terminals && <td>
                      {entry.recorded && entry.status !== "running" &&
                        <button className="link view-record" onClick={() => setView(entry)}>{t("record.view")}</button>}
                      <OpenTab history={terminals} entry={entry} />
                    </td>}
                  </tr>
                );
              })}
            </tbody>
          </table>
        ) : (
          <p className="feedback" role="status">
            {t(problems || query || before || filter !== "all" ? "history.none" : terminals ? "history.noTerminals" : "history.empty")}
          </p>
        ))}
      {view && <TranscriptViewer id={view.id} label={endpoint(view) + " · " + formatTimestamp(new Date(view.started))}
        close={(removed) => { setView(undefined); if (removed) refresh(n => n + 1); }} />}
      {(before || page?.more) && (
        <footer className="row-between">
          <button
            className="btn"
            disabled={!before}
            onClick={() => setCursors((c) => c.slice(0, -1))}
          >
            <ChevronLeft size={15} />
            {t("history.newer")}
          </button>
          <button
            className="btn"
            disabled={!next}
            onClick={() => next && setCursors([...cursors, next])}
          >
            {t("history.older")}
            <ChevronRight size={15} />
          </button>
        </footer>
      )}
    </section>
  );
}
