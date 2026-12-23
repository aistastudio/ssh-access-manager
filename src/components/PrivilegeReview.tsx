import { useId } from "react";
import { t } from "../i18n";
import type { AccessReport, AccessSnapshot, SessionGroupChanges as Changes } from "../lib/audit";
import { localGroupComparison, matrixPrivileges, reportPrivileges } from "../lib/privileges";
import { MatrixSessionGroupChanges, SessionGroupChanges } from "./SessionGroupChanges";

function factState(value: boolean | null) {
  return value === true ? "observed" : value === false ? "absent" : "unknown";
}

function GroupFact({ name, label, value, names, meaning }: {
  name: string;
  label: string;
  value: boolean | null;
  names?: string[];
  meaning: string;
}) {
  const state = factState(value);
  return <div className="privilege-fact" data-privilege-fact={name} data-status={state}>
    <dt>{label}</dt>
    <dd>
      <b className={value ? "warning" : undefined}>{value && names ? names.join(", ") : t(`privileges.group.${state}`)}</b>
      <small>{meaning}</small>
    </dd>
  </div>;
}

function LocalGroupComparison({ report }: { report: AccessReport }) {
  const comparison = localGroupComparison(report);
  return <div className="privilege-local-comparison" data-status={comparison?.status ?? "unavailable"}>
    <h4>{t("privileges.localTitle")}</h4>
    {comparison ? <>
      <p className="audit-source">{t("privileges.localIdentity")}</p>
      <p>{t("privileges.localGroups")} · {comparison.localGroups.join(", ") || t("privileges.localGroupsUnknown")}</p>
      {comparison.sessionOnly.length > 0 && <p className="warning" data-group-difference="session">{t("privileges.sessionOnly")} · {comparison.sessionOnly.join(", ")}</p>}
      {comparison.localOnly.length > 0 && <p className="warning" data-group-difference="local">{t("privileges.localOnly")} · {comparison.localOnly.join(", ")}</p>}
      {comparison.status === "equal" && <p>{t("privileges.localEqual")}</p>}
      {(!comparison.localComplete || !comparison.sessionComplete) && <p className="audit-source">{t("privileges.localIncomplete")}</p>}
      <p className="audit-source">{t("privileges.localScope")}</p>
    </> : <p className="audit-source">{t(report.accounts ? "privileges.localUnavailable" : "privileges.localNotRequested")}</p>}
  </div>;
}

export function PrivilegeReview({ report, groupChanges }: { report: AccessReport; groupChanges?: Changes }) {
  const titleId = useId();
  const result = reportPrivileges(report);
  return <section className="audit-section privilege-review" aria-labelledby={titleId}
    data-group-coverage={result.coverage} data-privilege-signals={result.hasSignals}>
    <h3 id={titleId}>{t("privileges.title")}</h3>
    <p className="audit-source">{t("privileges.scope")}</p>
    <p className={result.hasGap ? "warning" : undefined}>
      {t(`privileges.coverage.${result.coverage}`)}
      {report.session_groups && ` · ${t("privileges.groupCount").replace("{count}", String(report.session_groups.count)).replace("{names}", String(report.groups.length))}`}
    </p>
    <dl className="privilege-facts">
      <div className="privilege-fact" data-privilege-fact="uid-zero" data-status={factState(result.uidZero)}>
        <dt>{t("privileges.uid")}</dt>
        <dd>
          <b className={result.uidZero ? "warning" : undefined}>UID {report.uid}</b>
          <small>{t(result.uidZero ? "privileges.uidZero" : "privileges.uidOther")}</small>
        </dd>
      </div>
      <div className="privilege-fact" data-privilege-fact="gid-zero" data-status={factState(result.gidZero)}>
        <dt>{t("privileges.gidZero")}</dt>
        <dd>
          <b className={result.gidZero ? "warning" : undefined}>{t(`privileges.gid.${factState(result.gidZero)}`)}</b>
          <small>{t("privileges.gidMeaning")}</small>
        </dd>
      </div>
      <GroupFact name="admin-group" label={t("privileges.adminGroup")} value={result.adminGroup}
        names={report.groups.filter(group => group === "sudo" || group === "wheel")} meaning={t("privileges.adminMeaning")} />
      <GroupFact name="docker-group" label={t("privileges.dockerGroup")} value={result.dockerGroup} meaning={t("privileges.dockerMeaning")} />
      <GroupFact name="root-group" label={t("privileges.rootGroup")} value={result.rootGroup} meaning={t("privileges.rootMeaning")} />
      <div className="privilege-fact" data-privilege-fact="sudo" data-status={result.sudoOk ? "observed" : "unknown"}>
        <dt>{t("privileges.sudo")}</dt>
        <dd>
          <b className={result.sudoOk ? "warning" : undefined}>{report.sudo_policy ? t(`policyGap.sudo.${report.sudo_policy}`) : t("privileges.sudoUnknown")}</b>
          <small>{t(result.sudoOk ? "privileges.sudoConfirmed" : "privileges.sudoUnconfirmed")}</small>
        </dd>
      </div>
    </dl>
    <p className="audit-source">{t(report.root_policy?.permit_root_login === "no" ? "privileges.rootDenied" : "privileges.rootLoginScope")}</p>
    <SessionGroupChanges report={report} changes={groupChanges} />
    <LocalGroupComparison report={report} />
  </section>;
}

export function MatrixPrivileges({ snapshot }: { snapshot: AccessSnapshot }) {
  const result = matrixPrivileges(snapshot)!;
  const labels = [
    result.uidZero && "UID 0",
    result.gidZero && "GID 0",
    result.adminGroup && t("privileges.adminGroup"),
    result.dockerGroup && t("privileges.dockerGroup"),
    result.rootGroup && t("privileges.rootGroup"),
    result.sudoOk && t("privileges.sudoShort"),
  ].filter(Boolean);
  return <div className="matrix-privileges" data-group-coverage={result.coverage} data-privilege-signals={result.hasSignals}>
    <b>{t("privileges.titleCompact")}</b>
    <small className={result.hasSignals ? "warning" : undefined}>{labels.join(" · ") || t("privileges.noSignals")}</small>
    <small className={result.hasGap ? "warning" : undefined}>{t(`privileges.coverage.${result.coverage}`)}</small>
    <MatrixSessionGroupChanges snapshot={snapshot} />
  </div>;
}
