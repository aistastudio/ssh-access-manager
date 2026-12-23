import type { AccessSnapshot, LocalAccount, LocalAccountEvidence, MatrixRow } from "./audit";

export const accountCoverageKinds = ["noSnapshot", "notRequested", "unavailable", "partial", "read"] as const;
export type AccountCoverage = typeof accountCoverageKinds[number];

export const accountFilters = ["all", "uidZero", "sharedUid", "adminGroup", "dockerGroup"] as const;
export type AccountFilter = typeof accountFilters[number];

export interface AccountProfile {
  row: MatrixRow;
  snapshot: AccessSnapshot | null;
  evidence: LocalAccountEvidence | null;
  coverage: AccountCoverage;
}

export interface AccountEntry {
  profile: AccountProfile;
  account: LocalAccount;
  sharedUid: boolean;
  adminGroups: string[];
  dockerGroup: boolean;
}

function accountCoverage(snapshot: AccessSnapshot | null, evidence: LocalAccountEvidence | null): AccountCoverage {
  if (!snapshot) return "noSnapshot";
  if (!evidence) return "notRequested";
  if (evidence.status === "unavailable") return "unavailable";
  if (evidence.status === "read" && evidence.groups_status === "read") return "read";
  return "partial";
}

export function accountInventory(rows: MatrixRow[]) {
  const profiles: AccountProfile[] = [];
  const entries: AccountEntry[] = [];
  const coverageCounts = { noSnapshot: 0, notRequested: 0, unavailable: 0, partial: 0, read: 0 } satisfies Record<AccountCoverage, number>;

  for (const row of rows) {
    // Only the current, trusted snapshot can contribute account evidence.
    const snapshot = row.state === "available" ? row.snapshot : null;
    const evidence = snapshot?.report.accounts ?? null;
    const coverage = accountCoverage(snapshot, evidence);
    const profile = { row: snapshot === row.snapshot ? row : { ...row, snapshot }, snapshot, evidence, coverage };
    profiles.push(profile);
    coverageCounts[coverage]++;
    if (!evidence || evidence.status === "unavailable") continue;

    const uidCounts = new Map<number, number>();
    for (const account of evidence.users) {
      uidCounts.set(account.uid, (uidCounts.get(account.uid) ?? 0) + 1);
    }
    for (const account of evidence.users) {
      const groups = account.primary_group === null ? account.groups : [account.primary_group, ...account.groups];
      entries.push({
        profile, account,
        sharedUid: uidCounts.get(account.uid)! > 1,
        adminGroups: groups.filter(name => name === "sudo" || name === "wheel" || name === "root"),
        dockerGroup: groups.includes("docker"),
      });
    }
  }
  return { profiles, entries, coverageCounts };
}

export function searchAccounts(entries: AccountEntry[], query: string) {
  const needle = query.trim().toLowerCase();
  if (!needle) return entries;
  if (needle.startsWith("uid:")) {
    const uid = needle.slice(4).trim();
    return entries.filter(({ account }) => String(account.uid) === uid);
  }
  return entries.filter(({ account, profile: { row } }) =>
    String(account.uid) === needle ||
    [account.name, account.primary_group, ...account.groups, row.name, row.host, row.alias]
      .some(value => value?.toLowerCase().includes(needle)));
}

export function matchesAccountFilter(entry: AccountEntry, filter: AccountFilter) {
  switch (filter) {
    case "uidZero": return entry.account.uid === 0;
    case "sharedUid": return entry.sharedUid;
    case "adminGroup": return entry.adminGroups.length > 0;
    case "dockerGroup": return entry.dockerGroup;
    default: return true;
  }
}

export function accountFilterCounts(entries: AccountEntry[]) {
  const counts = { all: entries.length, uidZero: 0, sharedUid: 0, adminGroup: 0, dockerGroup: 0 } satisfies Record<AccountFilter, number>;
  for (const entry of entries) {
    if (entry.account.uid === 0) counts.uidZero++;
    if (entry.sharedUid) counts.sharedUid++;
    if (entry.adminGroups.length > 0) counts.adminGroup++;
    if (entry.dockerGroup) counts.dockerGroup++;
  }
  return counts;
}

export const accountPageSize = 25;

export function accountPage<T>(items: T[], requestedPage: number) {
  const totalPages = Math.max(1, Math.ceil(items.length / accountPageSize));
  const page = Math.max(1, Math.min(requestedPage, totalPages));
  const offset = (page - 1) * accountPageSize;
  const end = Math.min(offset + accountPageSize, items.length);
  return { items: items.slice(offset, end), page, totalPages, start: items.length ? offset + 1 : 0, end };
}

export function groupAccountPage(entries: AccountEntry[]) {
  const groups = new Map<AccountProfile, AccountEntry[]>();
  for (const entry of entries) {
    const group = groups.get(entry.profile) ?? [];
    group.push(entry);
    groups.set(entry.profile, group);
  }
  return [...groups].map(([profile, entries]) => ({ profile, entries }));
}
