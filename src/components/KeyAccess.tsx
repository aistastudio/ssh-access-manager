import { ChevronDown } from "lucide-react";
import { t } from "../i18n";
import type { AccessReport } from "../lib/audit";
import { keyAccess } from "../lib/keyAccess";
import { chainState } from "../lib/auditFindings";

type Report = Pick<AccessReport, "uid" | "policy">;

export function KeyAccess({ report, compact = false }: { report: Report; compact?: boolean }) {
  const result = keyAccess(report);
  const context = result.context === "global" ? "keyAccess.global" :
    report.uid === 0 ? "keyAccess.root" :
    result.context !== "account" ? (report.policy ? "keyAccess.legacy" : "keyAccess.noPolicy") : null;
  const methodReason = result.method === "unknown" && result.context === "account"
    ? report.policy?.pubkey == null ? "keyAccess.pubkeyUnknown"
      : report.policy?.methods == null || (report.policy.methods === "configured" && !report.policy.details?.chains?.length)
        ? "keyAccess.chainsUnknown" : "keyAccess.method.unknown"
    : `keyAccess.method.${result.method}` as const;
  const policy = report.policy;
  const paths = result.method === "additional" && policy
    ? (policy.details?.chains ?? []).filter(chain => chain.includes("publickey") && chainState(policy, chain) === "enabled")
    : [];
  const evidence = <div className="key-access-evidence">
    {compact && <code>~/.ssh/authorized_keys</code>}
    {context ? <p>{t(context)} {t("keyAccess.contextLimits")}</p> : <>
      <p>{t(`keyAccess.source.${result.source}`)}</p>
      {(result.status !== "additional" || paths.length === 0) && <p>{t(methodReason)}</p>}
      {paths.length > 0 && <div className="key-access-paths">
        <small>{t("keyAccess.paths")}</small>
        {paths.map((chain, index) => <div key={index}>
          {index > 0 && <span>{t("audit.chainOr")} </span>}
          <code>{chain.join(" → ")}</code>
        </div>)}
      </div>}
    </>}
    {result.repeated && <p>{t("keyAccess.repeated")}</p>}
    {result.external && <p>{t("keyAccess.external")}</p>}
    <p className="audit-source">{t("keyAccess.limits")}</p>
  </div>;
  const status = t(`keyAccess.status.${result.status}`);
  if (compact) return <details className="key-access key-access--compact" data-key-access={result.status}>
    <summary>
      <span>{t("keyAccess.shortTitle")} · <strong>{status}</strong></span>
      <ChevronDown size={14} aria-hidden="true" />
    </summary>
    {evidence}
  </details>;
  return <section className="key-access key-access--full" data-key-access={result.status}>
    <h4>{t("keyAccess.title")}</h4>
    <strong>{status}</strong>
    {evidence}
  </section>;
}
