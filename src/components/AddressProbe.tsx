import { useState } from "react";
import { ChevronDown } from "lucide-react";
import { t } from "../i18n";
import { addressComparison, type AddressFieldComparison, type AddressProbeReport } from "../lib/addressProbe";
import { fieldLabels, fieldValue } from "./AuditComparison";

function comparisonValue(field: AddressFieldComparison["field"], value: string | null) {
  if (value === "not_applicable") return t("audit.restrictions.notApplicable");
  if (field === "methods" && value === "configured") return t("audit.methods.configured");
  return fieldValue(field, value);
}

export function AddressProbe({ report, compact = false }: { report: AddressProbeReport; compact?: boolean }) {
  const [expanded, setExpanded] = useState(false);
  const result = addressComparison(report);
  if (!result) return null;
  const changed = result.status === "ok" ? result.fields.filter(item => item.difference === "changed") : [];
  const unknown = result.status === "ok" ? result.fields.filter(item => item.difference === "unknown") : [];
  const counts = result.status === "ok" && <div className="address-probe-counts">
    <span className={changed.length ? "address-probe-changed" : ""}>{t("addressProbe.changed")} · {changed.length}</span>
    <span className={unknown.length ? "warning" : ""}>{t("addressProbe.unknown")} · {unknown.length}</span>
  </div>;
  const fields = (!compact || expanded) && result.status === "ok" && <>
    {changed.length === 0 && <p className="audit-source">{t("addressProbe.noChanges")}</p>}
    {[changed, unknown].map((items, index) => items.length > 0 && <div key={index}>
      <h4>{t(index === 0 ? "addressProbe.changedTitle" : "addressProbe.unknownTitle")}</h4>
      <ul className="audit-diff-list address-probe-fields">
        {items.map(({ field, primary, synthetic, difference }) => <li key={field} data-address-field={field} data-address-difference={difference}>
          <b>{fieldLabels[field]}</b>
          <dl>
            <div><dt>{t("addressProbe.actual")}</dt><dd>{comparisonValue(field, primary)}</dd></div>
            <div><dt>{t("addressProbe.synthetic")}</dt><dd>{comparisonValue(field, synthetic)}</dd></div>
          </dl>
        </li>)}
      </ul>
    </div>)}
  </>;
  const failureMessage = result.status !== "ok" && t(result.status === "no_context" && report.sudo_policy === "ok" ?
    "addressProbe.status.sudo_context" : `addressProbe.status.${result.status}`);
  const context = result.status === "ok" ? <>
    <p>{t("addressProbe.simulation")} · <code>{result.address}</code></p>
    <p className="audit-source">{t(result.sudo ? "addressProbe.usedSudo" : "addressProbe.noSudo")}</p>
  </> : <p className="warning">{failureMessage}</p>;
  const limits = <p className="audit-source">{t("addressProbe.limits")}</p>;
  if (compact) return <details className="address-probe address-probe--compact" data-address-probe={result.status}
    data-address-sudo={result.status === "ok" ? result.sudo : undefined}
    onToggle={event => setExpanded(event.currentTarget.open)}>
    <summary>
      <div>
        <strong>{t("addressProbe.title")}</strong>
        {result.status === "ok" ? <>
          <small>{t("addressProbe.simulation")} · <code>{result.address}</code></small>
          {result.sudo && <small>{t("addressProbe.compactSudo")}</small>}
          {counts}
        </> : <small className="warning">{failureMessage}</small>}
      </div>
      <ChevronDown size={14} aria-hidden="true" />
    </summary>
    {result.status === "ok" && <p className="audit-source">{t(result.sudo ? "addressProbe.usedSudo" : "addressProbe.noSudo")}</p>}
    {fields}
    {limits}
  </details>;
  return <section className="audit-section address-probe" data-address-probe={result.status}
    data-address-sudo={result.status === "ok" ? result.sudo : undefined}>
    <h3>{t("addressProbe.title")}</h3>
    {context}
    {counts}
    {fields}
    {limits}
  </section>;
}
