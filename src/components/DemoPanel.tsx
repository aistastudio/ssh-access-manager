import { AlertTriangle } from "lucide-react";
import { formatLocalTime, t } from "../i18n";
import type { DemoServer } from "../lib/demo";

interface DemoPanelProps {
  servers: DemoServer[];
  usedFallback: boolean;
  /** Открыть демонстрационную карточку сервера. */
  onSelect?: (server: DemoServer) => void;
}

/** Демонстрационный пример: локальные вымышленные данные без сети. */
export function DemoPanel({ servers, usedFallback, onSelect }: DemoPanelProps) {
  return (
    <section aria-labelledby="demo-title" className="space-y-3">
      <div className="flex flex-wrap items-baseline justify-between gap-2">
        <h2 id="demo-title" className="text-lg font-semibold">
          {t("demo.title")}
        </h2>
        <p className="text-sm text-muted-foreground">
          {usedFallback ? t("demo.fallback") : t("demo.note")}
        </p>
      </div>

      {servers.length === 0 ? (
        <p className="rounded-card border border-border bg-surface p-4 text-sm text-muted-foreground">
          {t("state.emptyTitle")}
        </p>
      ) : (
        <ul className="grid gap-3 lg:grid-cols-2">
          {servers.map((server) => (
            <li
              key={server.alias}
              className="rounded-card border border-border bg-surface p-4 shadow-xs"
            >
              <div className="flex items-baseline justify-between gap-2">
                <button
                  type="button"
                  onClick={() => onSelect?.(server)}
                  className="transition-motion rounded-control px-1 font-mono text-sm font-medium hover:bg-surface-muted"
                >
                  {server.alias}
                </button>
                <span className="tnum text-xs text-muted-foreground">
                  {t("demo.lastLogin")}: {formatLocalTime(server.last_login)}
                </span>
              </div>

              <dl className="mt-3 grid grid-cols-[auto_1fr] gap-x-3 gap-y-1 text-sm">
                <dt className="text-muted-foreground">{t("demo.server")}</dt>
                <dd className="font-mono">
                  {server.host_name}:{server.port}
                </dd>
                <dt className="text-muted-foreground">{t("demo.user")}</dt>
                <dd>{server.user}</dd>
              </dl>

              {server.warnings.length > 0 && (
                <div className="mt-3 border-t border-border pt-3">
                  <h3 className="flex items-center gap-2 text-sm font-medium text-warning">
                    <AlertTriangle size={16} aria-hidden="true" />
                    {t("demo.warnings")}
                  </h3>
                  <ul className="mt-2 space-y-1 text-sm text-muted-foreground">
                    {server.warnings.map((warning) => (
                      <li key={warning}>{warning}</li>
                    ))}
                  </ul>
                </div>
              )}
            </li>
          ))}
        </ul>
      )}
    </section>
  );
}
