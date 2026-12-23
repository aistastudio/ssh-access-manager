import { t } from "../i18n";
import type { AccessReport } from "../lib/audit";

export function RootPolicy({ report, compact = false }: {
  report: Pick<AccessReport, "root_policy" | "uid">;
  compact?: boolean;
}) {
  const policy = report.root_policy;
  if (!policy) return null;
  const value = policy.permit_root_login ?? "unavailable";
  const status = t(`rootPolicy.status.${value}`);
  const details = (
    <div className="root-policy-details">
      <p>{t(`rootPolicy.meaning.${value}`)}</p>
      <p className="audit-source">{t(`rootPolicy.source.${policy.source}`)}</p>
      <p className="audit-source">{t("rootPolicy.scope")}</p>
      {report.uid === 0 && <p className="audit-source">{t("rootPolicy.uidZero")}</p>}
      <p className="audit-source">{t("rootPolicy.limits")}</p>
    </div>
  );
  return compact ? (
    <details className="root-policy root-policy-compact" data-root-policy={value}>
      <summary>{t("rootPolicy.titleCompact")} · <b>{status}</b></summary>
      {details}
    </details>
  ) : (
    <section className="audit-section root-policy" data-root-policy={value}>
      <h3>{t("rootPolicy.title")}</h3>
      <p><code>PermitRootLogin</code> · <b>{status}</b></p>
      {details}
    </section>
  );
}
