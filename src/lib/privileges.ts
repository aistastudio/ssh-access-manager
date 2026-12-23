import type { AccessReport, AccessSnapshot, PrivilegeSummary } from "./audit";

type PrivilegeReport = Pick<AccessReport, "uid" | "sudo_policy">;
type GroupReport = Pick<AccessReport, "user" | "uid" | "groups" | "session_groups" | "accounts">;

function assess(report: PrivilegeReport, summary?: PrivilegeSummary) {
  const uidZero = report.uid === 0;
  const sudoOk = report.sudo_policy === "ok";
  const gidZero = summary?.gid_zero ?? null;
  // An unobserved group name is inconclusive unless the list is complete.
  const adminGroup = summary?.admin_group ? true : summary?.complete ? false : null;
  const dockerGroup = summary?.docker_group ? true : summary?.complete ? false : null;
  const rootGroup = summary?.root_group ? true : summary?.complete ? false : null;
  const coverage = summary?.complete === true ? "complete" : summary?.complete === false ? "partial" : "legacy";
  return {
    uidZero, sudoOk, gidZero, adminGroup, dockerGroup, rootGroup, coverage,
    hasSignals: uidZero || sudoOk || gidZero === true || adminGroup === true || dockerGroup === true || rootGroup === true,
    hasGap: coverage !== "complete",
  } as const;
}

export function reportPrivileges(report: GroupReport & PrivilegeReport) {
  return assess(report, {
    complete: report.session_groups?.complete ?? null,
    gid_zero: report.session_groups?.gid_zero ?? null,
    admin_group: report.groups.includes("sudo") || report.groups.includes("wheel"),
    docker_group: report.groups.includes("docker"),
    root_group: report.groups.includes("root"),
  });
}

export function matrixPrivileges(snapshot: Pick<AccessSnapshot, "report" | "privilege_summary"> | null | undefined) {
  return snapshot ? assess(snapshot.report, snapshot.privilege_summary) : null;
}

// Local account files are a different source from process groups. Compare only
// the same observed name and UID, and infer a name missing from a source only
// when that source is complete.
export function localGroupComparison(report: GroupReport) {
  const evidence = report.accounts;
  if (!evidence || evidence.status === "unavailable") return null;
  const account = evidence.users.find(user => user.name === report.user && user.uid === report.uid);
  if (!account) return null;

  const localGroups = [...new Set([...(account.primary_group ? [account.primary_group] : []), ...account.groups])].sort();
  const localComplete = evidence.status === "read" && evidence.groups_status === "read" && account.primary_group !== null;
  const sessionComplete = report.session_groups?.complete === true;
  const sessionOnly = localComplete ? report.groups.filter(group => !localGroups.includes(group)) : [];
  const localOnly = sessionComplete ? localGroups.filter(group => !report.groups.includes(group)) : [];
  const status = sessionOnly.length || localOnly.length ? "different" :
    localComplete && sessionComplete ? "equal" : "incomplete";
  return { localGroups, sessionOnly, localOnly, localComplete, sessionComplete, status } as const;
}
