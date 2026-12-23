import { AccessContext } from "../lib/appLock";
import { useContext, useCallback, useEffect, useState } from "react";
import { KeyRound, Loader2, Trash2 } from "lucide-react";
import { t } from "../i18n";
import { describeError } from "../lib/ipcErrors";
import {
  agentAddKey,
  agentAddKeyInTerminal,
  agentRemoveKey,
  agentState,
  agentTerminalStatus,
  TTL_CHOICES,
  type AgentState as AgentStateModel,
} from "../lib/agent";
import { demoAgent, type KeyEntry } from "../lib/keys";

// Ожидание Terminal принадлежит окну приложения. Переход на другой экран
// не прерывает учёт срока и не блокирует работу с другими серверами.
export function useAgentTask(demo: boolean) {
  const [task, setTask] = useState<{ id: string; path: string } | null>(null);
  const [result, setResult] = useState<{ ok: boolean; message: string } | null>(null);
  useEffect(() => {
    if (!task || demo) return;
    const taskId = task.id;
    let current = true;
    let timer = window.setTimeout(poll, 1200);
    async function poll() {
      try {
        const status = await agentTerminalStatus(taskId);
        if (!current) return;
        if (status !== "ok" && status !== "failed") {
          timer = window.setTimeout(poll, 1200);
          return;
        }
        setTask(null);
        setResult({
          ok: status === "ok",
          message: t(status === "ok" ? "agent.loaded" : "agent.failed"),
        });
      } catch (e) {
        if (!current) return;
        setTask(null);
        setResult({ ok: false, message: describeError(e) });
      }
    }
    return () => {
      current = false;
      window.clearTimeout(timer);
    };
  }, [task, demo]);
  return { task, result, setTask, setResult };
}
export type AgentTask = ReturnType<typeof useAgentTask>;
interface AgentPanelProps {
  operation: AgentTask;
  keys: KeyEntry[];
  onLock: (v: boolean) => void;
  demo: boolean;
}

/** Панель агента ключей: состояние, загрузка со сроком и выгрузка. */
export function AgentPanel({ keys, onLock, demo, operation }: AgentPanelProps) {
  const { task, result, setTask, setResult } = operation;
  const [state, setState] = useState<AgentStateModel | null>(null);
  const [ttl, setTtl] = useState(900);
  const [busyPath, setBusyPath] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  const { status: { locked } } = useContext(AccessContext);
  const load = useCallback(async () => {
    if (locked) return;
    if (demo) {
      // Вне настольного приложения показывается демонстрационное состояние.
      setState(demoAgent);
      return;
    }
    try {
      setState(await agentState());
    } catch (err) {
      setError(describeError(err));
    }
  }, [demo, locked]);

  useEffect(() => {
    void load();
  }, [load, result]);

  useEffect(() => {
    onLock(busyPath !== null);
    if (demo || busyPath !== null) return;
    const timer = window.setInterval(() => {
      if (!document.hidden) void load();
    }, 15000);
    window.addEventListener("focus", load);
    return () => {
      window.clearInterval(timer);
      window.removeEventListener("focus", load);
    };
  }, [busyPath, demo, onLock, load]);

  const add = useCallback(
    async (entry: KeyEntry) => {
      setBusyPath(entry.path);
      setError(null);
      setNotice(null);
      setResult(null);
      try {
        if (entry.encrypted !== false) {
          // Защищённый ключ: фразу вводит пользователь в системном терминале.
          const task = await agentAddKeyInTerminal(entry.path, ttl);
          setTask({ id: task.id, path: entry.path });
        } else {
          await agentAddKey(entry.path, ttl);
          await load();

          setNotice(t("agent.loaded"));
        }
      } catch (err) {
        setError(describeError(err));
      } finally {
        setBusyPath(null);
      }
    },
    [load, ttl, setTask, setResult],
  );

  const remove = useCallback(
    async (fingerprint: string) => {
      setNotice(null);
      setResult(null);
      setBusyPath(fingerprint);
      setError(null);
      try {
        await agentRemoveKey(fingerprint);
        await load();

        setNotice(t("agent.unloaded"));
      } catch (err) {
        setError(describeError(err));
      } finally {
        setBusyPath(null);
      }
    },
    [load, setResult],
  );

  const inAgent = new Set((state?.identities ?? []).map((item) => item.fingerprint));

  return (
    <div className="rounded-card border border-border bg-surface p-4">
      <div className="flex flex-wrap items-baseline justify-between gap-2">
        <h3 className="text-sm font-medium">{t("agent.title")}</h3>
        <span className="break-all font-mono text-xs text-muted-foreground">
          {state?.socket ?? t("agent.noSocket")}
        </span>
      </div>

      <p className="mt-1 text-sm text-muted-foreground">{availabilityLabel(state)}</p>

      {!demo && task && (
        <p role="status" className="feedback">
          {t("agent.terminalHint")} <code>{task.path}</code>
        </p>
      )}
      {!demo && result && (
        <p
          role={result.ok ? "status" : "alert"}
          className={result.ok ? "feedback success" : "feedback error"}
        >
          {result.message}
        </p>
      )}
      {notice && (
        <p
          role="status"
          className="mt-3 rounded-control border border-border bg-surface-muted px-3 py-2 text-sm"
        >
          {notice}
        </p>
      )}
      {error && (
        <p
          role="alert"
          className="mt-3 rounded-control border border-danger px-3 py-2 text-sm text-danger"
        >
          {error}
        </p>
      )}

      {(state?.identities.length ?? 0) > 0 && (
        <ul className="mt-3 space-y-2">
          {(state?.identities ?? []).map((identity) => (
            <li key={identity.fingerprint} className="rounded-control border border-border p-3">
              <p className="fingerprint">{identity.fingerprint}</p>
              <p className="mt-1 text-xs text-muted-foreground">
                {identity.key_type ?? "—"}
                {identity.known_ttl_seconds !== null
                  ? ` · ${t("agent.remaining")}: ${Math.ceil(identity.known_ttl_seconds / 60)} ${t("agent.minute")}`
                  : ` · ${t("agent.ttlUnknown")}`}
              </p>
              {identity.comment && (
                <p className="mt-1 truncate font-mono text-xs text-muted-foreground">
                  {identity.comment}
                </p>
              )}

              <button
                type="button"
                onClick={() => void remove(identity.fingerprint)}
                disabled={demo || !!task || busyPath !== null}
                className="transition-motion mt-2 flex h-8 items-center gap-2 rounded-control border border-border px-2 text-xs hover:bg-surface-muted disabled:opacity-50"
              >
                <Trash2 size={14} aria-hidden="true" />
                {t("agent.unload")}
              </button>
            </li>
          ))}
        </ul>
      )}

      {busyPath && !notice && <p role="status">{t("agent.working")}</p>}
      {!demo && !keys.length && <p className="feedback">{t("agent.noKeys")}</p>}
      {!demo &&
        keys.some((k) => k.fingerprint && !inAgent.has(k.fingerprint)) &&
        (state?.availability === "Empty" || state?.availability === "Available") && (
          <div className="mt-4">
            <div className="flex flex-wrap items-end gap-2">
              <label className="text-sm">
                <span className="text-muted-foreground">{t("agent.ttl")}</span>
                <select
                  disabled={!!task || !!busyPath}
                  value={ttl}
                  onChange={(event) => setTtl(Number(event.target.value))}
                  className="transition-motion mt-1 block h-10 rounded-control border border-border bg-background px-3"
                >
                  {TTL_CHOICES.map((choice) => (
                    <option key={choice.value} value={choice.value}>
                      {choice.label}
                    </option>
                  ))}
                </select>
              </label>
            </div>

            <ul className="mt-3 space-y-2">
              {keys
                .filter((entry) => entry.fingerprint && !inAgent.has(entry.fingerprint))
                .map((entry) => (
                  <li
                    key={entry.path}
                    className="flex flex-wrap items-center justify-between gap-2 rounded-control border border-border p-3"
                  >
                    <span className="min-w-0 flex-1 truncate font-mono text-xs">{entry.path}</span>
                    <button
                      type="button"
                      onClick={() => void add(entry)}
                      disabled={demo || !!task || busyPath !== null}
                      className="transition-motion flex h-8 items-center gap-2 rounded-control border border-border px-3 text-xs hover:bg-surface-muted disabled:opacity-50"
                    >
                      {busyPath === entry.path || task?.path === entry.path ? (
                        <Loader2 size={14} className="animate-spin" aria-hidden="true" />
                      ) : (
                        <KeyRound size={14} aria-hidden="true" />
                      )}
                      {t("agent.load")}
                    </button>
                  </li>
                ))}
            </ul>
          </div>
        )}
    </div>
  );
}

function availabilityLabel(state: AgentStateModel | null): string {
  if (!state) {
    return t("agent.unknown");
  }
  switch (state.availability) {
    case "Available":
      return t("agent.available");
    case "Empty":
      return t("agent.empty");
    case "Unavailable":
      return t("agent.unavailable");
    default:
      return t("agent.unknown");
  }
}
