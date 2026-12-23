import type { ReactNode } from "react";
import { t } from "../i18n";
import type { AccessReport, ExtraKeyFile } from "../lib/audit";
import { extraCoverage } from "../lib/keyFiles";

export function ExtraCoverage({ report }: { report: Pick<AccessReport, "keys" | "extra_keys" | "uid" | "policy"> }) {
  const coverage = extraCoverage(report);
  return <div className="extra-key-coverage" data-extra-coverage={coverage}>
    <small className={coverage === "unknown" || coverage === "partial" ? "warning" : ""}>{t(`extraKeys.coverage.${coverage}`)}</small>
    {report.extra_keys?.skipped && <small className="warning">{t("extraKeys.skipped")}</small>}
  </div>;
}

export function ExtraKeyFileGroup({ file, count, children }: {
  file: ExtraKeyFile; count?: number; children?: ReactNode;
}) {
  return <div className="extra-key-file" data-file-state={file.state}>
    <div className="extra-key-file-heading">
      <code>{file.path}</code>
      <small className={file.state === "partial" || file.state === "unavailable" ? "warning" : ""}>
        {t(`audit.keys.${file.state}`)}
        {(file.state === "ok" || file.state === "partial") &&
          ` · ${t(count === undefined ? "audit.lines" : "extraKeys.matchingLines")} ${count ?? file.keys.length}`}
      </small>
    </div>
    {children}
  </div>;
}
