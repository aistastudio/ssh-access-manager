import type { AccessReport, AccessSnapshot, MatrixGroupChanges, SessionGroupChanges } from "./audit";

function assess(changes: MatrixGroupChanges, currentComplete: boolean) {
  const { previous_ms, uid_changed, previous_complete } = changes;
  const membershipComparable = !uid_changed && previous_complete && currentComplete;
  const gidZeroChanged = !uid_changed && changes.gid_zero_changed;
  const addedCount = membershipComparable ? changes.added_count : 0;
  const removedCount = membershipComparable ? changes.removed_count : 0;
  const changed = uid_changed || gidZeroChanged || addedCount > 0 || removedCount > 0;
  const coverageChange = uid_changed ? "unavailable" :
    previous_complete === currentComplete ? "unchanged" : currentComplete ? "restored" : "lost";
  const status = uid_changed ? "uid-changed" : !membershipComparable ? "partial" :
    changed ? "changed" : "unchanged";
  return {
    previousMs: previous_ms, uidChanged: uid_changed, gidZeroChanged, membershipComparable,
    previousComplete: previous_complete, currentComplete, addedCount, removedCount,
    changed, coverageChange, status,
  } as const;
}

export function reportSessionGroupChanges(
  report: Pick<AccessReport, "uid" | "session_groups">, changes?: SessionGroupChanges,
) {
  if (!changes || !report.session_groups) return null;
  return assess({
    previous_ms: changes.previous_ms,
    uid_changed: changes.previous_uid !== report.uid,
    previous_complete: changes.previous_complete,
    gid_zero_changed: changes.previous_gid_zero !== report.session_groups.gid_zero,
    added_count: changes.added.length,
    removed_count: changes.removed.length,
  }, report.session_groups.complete);
}

export function matrixSessionGroupChanges(snapshot?: Pick<AccessSnapshot, "group_changes" | "privilege_summary"> | null) {
  const complete = snapshot?.privilege_summary?.complete;
  if (!snapshot?.group_changes || typeof complete !== "boolean") return null;
  return assess(snapshot.group_changes, complete);
}
