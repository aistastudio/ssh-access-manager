import { formatLocalTime, t } from "../i18n";
import type { AccessReport, AccessSnapshot, SessionGroupChanges as Changes } from "../lib/audit";
import { matrixSessionGroupChanges, reportSessionGroupChanges } from "../lib/sessionGroupChanges";

type Comparison = NonNullable<ReturnType<typeof reportSessionGroupChanges>>;

function comparisonAttributes(result: Comparison | null) {
  if (!result) return { "data-status": "unavailable" };
  return {
    "data-status": result.status,
    "data-changed": result.changed,
    "data-uid-changed": result.uidChanged,
    "data-gid-zero-changed": result.gidZeroChanged,
    "data-membership-comparable": result.membershipComparable,
    "data-coverage-change": result.coverageChange,
    "data-added-count": result.membershipComparable ? result.addedCount : undefined,
    "data-removed-count": result.membershipComparable ? result.removedCount : undefined,
  };
}

function ComparisonDate({ result }: { result: Comparison }) {
  const iso = new Date(result.previousMs).toISOString();
  return <p className="audit-source">{t("sessionGroupChanges.previous")} · <time dateTime={iso}>{formatLocalTime(iso)}</time>
    {" · "}{t(result.previousComplete ? "sessionGroupChanges.previousFull" : "sessionGroupChanges.previousPartial")}</p>;
}

function CoverageChanges({ result }: { result: Comparison }) {
  return <>
    {result.coverageChange === "lost" && <p className="warning">{t("sessionGroupChanges.lost")}</p>}
    {result.coverageChange === "restored" && <p>{t("sessionGroupChanges.restored")}</p>}
    {!result.membershipComparable && !result.uidChanged && <p className="audit-source">{t("sessionGroupChanges.partial")}</p>}
  </>;
}

export function SessionGroupChanges({ report, changes }: { report: AccessReport; changes?: Changes }) {
  const result = reportSessionGroupChanges(report, changes);
  return <div className="session-group-changes" {...comparisonAttributes(result)}>
    <h4>{t("sessionGroupChanges.title")}</h4>
    {result && changes ? <>
      <ComparisonDate result={result} />
      {result.uidChanged ? <>
        <p className="warning" data-group-change="uid">{t("sessionGroupChanges.uidChanged")} · UID {changes.previous_uid} → UID {report.uid}</p>
        <p className="audit-source">{t("sessionGroupChanges.uidScope")}</p>
      </> : <>
        <CoverageChanges result={result} />
        {result.membershipComparable && <>
          {result.addedCount > 0 && <p data-group-change="added">{t("sessionGroupChanges.added")} · <code>{changes.added.join(", ")}</code></p>}
          {result.removedCount > 0 && <p data-group-change="removed">{t("sessionGroupChanges.removed")} · <code>{changes.removed.join(", ")}</code></p>}
          {!result.addedCount && !result.removedCount && <p>{t("sessionGroupChanges.namesEqual")}</p>}
        </>}
        <p className={result.gidZeroChanged ? "warning" : undefined} data-group-change="gid-zero">
          {t(!result.gidZeroChanged ? "sessionGroupChanges.gidEqual" : report.session_groups?.gid_zero ?
            "sessionGroupChanges.gidAdded" : "sessionGroupChanges.gidRemoved")}
        </p>
      </>}
    </> : <p className="audit-source">{t(report.session_groups ? "sessionGroupChanges.unavailable" : "sessionGroupChanges.legacy")}</p>}
  </div>;
}

export function MatrixSessionGroupChanges({ snapshot }: { snapshot: AccessSnapshot }) {
  const result = matrixSessionGroupChanges(snapshot);
  return <div className="matrix-group-changes" {...comparisonAttributes(result)}>
    <b>{t("sessionGroupChanges.title")}</b>
    {result ? <>
      <ComparisonDate result={result} />
      {result.uidChanged ? <>
        <p className="warning" data-group-change="uid">{t("sessionGroupChanges.uidChanged")}</p>
        <p className="audit-source">{t("sessionGroupChanges.uidScope")}</p>
      </> : <>
        <CoverageChanges result={result} />
        {result.membershipComparable && <p>
          {t("sessionGroupChanges.counts").replace("{added}", String(result.addedCount)).replace("{removed}", String(result.removedCount))}
        </p>}
        <p className={result.gidZeroChanged ? "warning" : undefined} data-group-change="gid-zero">
          {t(!result.gidZeroChanged ? "sessionGroupChanges.gidEqual" : "sessionGroupChanges.gidChanged")}
        </p>
      </>}
    </> : <p className="audit-source">
      {t(snapshot.privilege_summary?.complete == null ? "sessionGroupChanges.legacy" : "sessionGroupChanges.unavailable")}
    </p>}
  </div>;
}
