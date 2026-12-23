import { useState } from "react";
import { ChevronDown, ShieldAlert } from "lucide-react";
import { t } from "../i18n";
import type { AccessSnapshot } from "../lib/audit";
import { serverRisk } from "../lib/authorizationRisk";

interface Props {
  report: AccessSnapshot["report"];
  compact?: boolean;
  risk?: ReturnType<typeof serverRisk>;
}

function RiskEvidence({ report, paths }: {
  report: Props["report"];
  paths: ReturnType<typeof serverRisk>["paths"];
}) {
  return <>
    <dl className="server-risk-paths">
      {paths.map(({ path, mode, owner, groupWrite, otherWrite }) => (
        <div className="audit-path" key={path}>
          <dt><code>{path}</code></dt>
          <dd>
            <div>
              {mode === null ? t("audit.unknown") : <code>{mode}</code>} ·{" "}
              {owner === null ? t("audit.ownerUnknown") : t(owner ? "audit.ownerOk" : "audit.ownerOther")}
            </div>
            {groupWrite && <span className="warning">{t("serverRisk.groupWrite")}</span>}
            {otherWrite && <span className="warning">{t("serverRisk.otherWrite")}</span>}
          </dd>
        </div>
      ))}
    </dl>
    {report.keys_state === "unavailable" && <p className="audit-source">{t("serverRisk.fileUnavailable")}</p>}
    <p className="audit-source">{t("audit.riskLimits")}</p>
    <p className="audit-source">{t("serverRisk.limits")}</p>
  </>;
}

export function ServerRisk({ report, compact = false, risk = serverRisk(report) }: Props) {
  const [expanded, setExpanded] = useState(false);
  const { paths, tamper, incomplete } = risk;
  const flags = { "data-tamper": tamper, "data-incomplete": incomplete };
  if (compact) {
    return (
      <details className="server-risk server-risk--compact" {...flags} onToggle={(event) => setExpanded(event.currentTarget.open)}>
        <summary>
          <span className={tamper || incomplete ? "warning" : ""}>
            {t(tamper ? "serverRisk.tamper" : incomplete ? "serverRisk.unknown" : "serverRisk.noSigns")}
            {tamper && incomplete && <small>{t("serverRisk.incomplete")}</small>}
          </span>
          <ChevronDown size={14} aria-hidden="true" />
        </summary>
        {expanded && <div className="server-risk-body"><RiskEvidence report={report} paths={paths} /></div>}
      </details>
    );
  }

  return (
    <section className="audit-permissions server-risk" {...flags}>
      <h4>{t("audit.permissions")}</h4>
      <p className={`audit-risk ${tamper || incomplete ? "warning" : ""}`}>
        {(tamper || incomplete) && <ShieldAlert size={16} aria-hidden="true" />}
        <span>{t(tamper ? "audit.riskFound" : incomplete ? "audit.riskUnknown" : "audit.riskNoWrite")}</span>
      </p>
      {tamper && incomplete && <p className="warning">{t("serverRisk.incomplete")}</p>}
      <RiskEvidence report={report} paths={paths} />
    </section>
  );
}
