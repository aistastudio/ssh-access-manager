import { useEffect, useMemo, useRef, useState } from "react";
import { ArrowUpRight, ChevronDown, Database, KeyRound, RefreshCw, ShieldAlert, Trash2 } from "lucide-react";
import { t, formatLocalTime } from "../i18n";
import { accessMatrix, clearAccessAudits, updateWatchedFingerprint, type AccessMatrix, type MatrixRow, type AccessSnapshot, type ExtraKeyFile } from "../lib/audit";
import { listProfiles, type ServerProfile } from "../lib/connect";
import { agentState, inventoryKeys, keySettings, demoEntry } from "../lib/keys";
import { endpoint, Modal, SearchField } from "./Ui";
import { reviewSummary } from "../lib/reviewSummary";
import { ReviewAdvice } from "./ReviewSummary";
import { auditFindings } from "../lib/auditFindings";
import { AuthSummary, FindingsList, PolicyEvidence } from "./AuditPolicy";
import { authMethods } from "../lib/authMethods";
import { KeyOptions, optionNames, differentOptions, OptionChanges } from "./KeyOptions";
import { AuditComparison } from "./AuditComparison";
import { keyAccess } from "../lib/keyAccess";
import { KeyAccess } from "./KeyAccess";
import { LinePolicy } from "./LinePolicy";
import { linePolicy } from "../lib/linePolicy";
import { RootPolicy } from "./RootPolicy";
import { LoginRules } from "./LoginRules";
import { loginRulesStatus, type LoginRulesStatus } from "../lib/loginRules";
import { loginRuleChanges, visibleComparisonChanges } from "../lib/loginRuleChanges";
import { policyCoverage } from "../lib/policyCoverage";
import { PolicyGap, SudoPolicyOutcome } from "./PolicyGap";
import { LoginPath, FingerprintPath } from "./LoginPath";
import { loginPath, fingerprintPath, type FingerprintPath as FingerprintPathResult, type LoginPathStatus } from "../lib/loginPath";
import { localIndex, serverRisk, type LocalIndex, type ServerRisk as ServerRiskResult } from "../lib/authorizationRisk";
import { ServerRisk } from "./ServerRisk";
import { WatchedFingerprints } from "./WatchedFingerprints";
import { ClipboardKeySearch, useClipboardKeySearch } from "./ClipboardKeySearch";
import { extraCoverage, observedKeys } from "../lib/keyFiles";
import { ExtraCoverage, ExtraKeyFileGroup } from "./ExtraKeyFiles";
import { AccountMatrix } from "./AccountMatrix";
import { LocalAccounts } from "./LocalAccounts";
import { AddressProbe } from "./AddressProbe";
import { hasAddressDifferences } from "../lib/addressProbe";
import { MatrixJournalSummary } from "./SshJournal";
import { hasJournalFailures } from "../lib/sshJournal";
import { matrixPrivileges } from "../lib/privileges";
import { MatrixPrivileges } from "./PrivilegeReview";
import { matrixSessionGroupChanges } from "../lib/sessionGroupChanges";

type KeyLine = AccessSnapshot["report"]["keys"][number];
type View = "profiles" | "fingerprints" | "accounts";
const accessFilters = ["accessExcluded", "accessAdditional", "accessSingle", "accessUnknown"] as const;
type AccessFilter = typeof accessFilters[number];
const authFilters = ["authPasswordAlone", "authPasswordChain", "authPamPossible", "authRequired", "authAlternative", "authIncomplete"] as const;
type AuthFilter = typeof authFilters[number];
const rootFilters = ["rootYes", "rootNo", "rootProhibitPassword", "rootForcedCommands", "rootUnavailable", "rootMissing"] as const;
type RootFilter = typeof rootFilters[number];
const loginRulesFilters = {
  loginRulesBlocked: "blocked", loginRulesMatched: "matched", loginRulesAbsent: "absent",
  loginRulesUnknown: "unknown", loginRulesGlobal: "global", loginRulesMissing: "missing",
} as const satisfies Record<string, LoginRulesStatus>;
type LoginRulesFilter = keyof typeof loginRulesFilters;
const policyFilters = {
  policyContext: "context", policyGlobal: "global", policyFile: "file",
  policyUnavailable: "unavailable", policyLegacy: "legacy", policyMissing: "missing",
} as const satisfies Record<string, ReturnType<typeof policyCoverage> | "missing">;
const sudoFilters = ["sudoRequested", "sudoSuccess", "sudoNotNeeded", "sudoNoResult"] as const;
type SudoFilter = typeof sudoFilters[number];
const privilegeFilters = ["privilegeSignals", "privilegeGaps"] as const;
type PrivilegeFilter = typeof privilegeFilters[number];
const sessionGroupFilters = ["sessionGroupsChanged", "sessionGroupsLost"] as const;
type SessionGroupFilter = typeof sessionGroupFilters[number];
const loginPathFilters = {
  loginPathBlocked: "blocked", loginPathUnknown: "unknown",
  loginPathConditional: "conditional", loginPathClear: "clear",
} as const satisfies Record<string, LoginPathStatus>;
type LoginPathFilter = keyof typeof loginPathFilters;
const fingerprintPathFilters = {
  fingerprintPathBlocked: "blocked", fingerprintPathUnknown: "unknown",
  fingerprintPathConditional: "conditional", fingerprintPathClear: "clear",
} as const satisfies Record<string, LoginPathStatus>;
type FingerprintPathFilter = keyof typeof fingerprintPathFilters;
type PolicyFilter = keyof typeof policyFilters;
const policyOptions = Object.keys(policyFilters) as PolicyFilter[];
const loginChangesFilters = {
  loginRulesChanged: "changed", loginRulesRestricted: "restricted",
  loginRulesRelaxed: "relaxed", loginRulesLost: "lost",
} as const satisfies Record<string, keyof ReturnType<typeof loginRuleChanges>>;
type LoginChangesFilter = keyof typeof loginChangesFilters;
const loginChangesOptions = Object.keys(loginChangesFilters) as LoginChangesFilter[];
type LineFilter = "lineConflicts" | "lineGaps";
const serverFilters = ["serverTamper", "serverIncomplete"] as const;
type ServerFilter = typeof serverFilters[number];
const localFilters = ["localWarnings", "privateRead", "unencrypted", "privateUnknown", "bothRisks"] as const;
type LocalFilter = typeof localFilters[number];
type ProfileFilter = "all" | "complete" | "partial" | "unknown" | "attention" | "uncertain" | "changed" | "visibilityLost" | "visibleSessions" | "loginGaps" | "uidZero" | "addressDifferences" | "journalFailed" | AccessFilter | LineFilter | AuthFilter | RootFilter | LoginRulesFilter | LoginChangesFilter | PolicyFilter | SudoFilter | LoginPathFilter | ServerFilter | PrivilegeFilter | SessionGroupFilter;
type KeyFilter = "all" | "watched" | "shared" | "duplicates" | "differentOptions" | "ca" | "optionChanges" | LocalFilter | ServerFilter | AccessFilter | LineFilter | FingerprintPathFilter;
type Placement = {
  row: MatrixRow;
  snapshot: AccessSnapshot;
  lines: KeyLine[];
  standardLines: KeyLine[];
  extraFiles: { file: ExtraKeyFile; lines: KeyLine[] }[];
};
type KeyGroup = { fingerprint: string; placements: Placement[] };
type FingerprintGroupData = { fingerprint: string; placements: (Placement & { path: FingerprintPathResult | null; risk: ServerRiskResult })[] };
type LocalMatch = { inventory: LocalIndex | null; agent: Set<string> | null; checked: number };

function observed(row: MatrixRow) {
  return row.state === "available" ? row.snapshot : null;
}

function profilePolicyCoverage(row: MatrixRow) {
  const report = observed(row)?.report;
  return report ? policyCoverage(report) : "missing";
}

function matchesServerRisk(risk: ServerRiskResult | undefined, filter: ProfileFilter | KeyFilter) {
  if (filter !== "serverTamper" && filter !== "serverIncomplete" && filter !== "bothRisks") return true;
  if (!risk) return false;
  return filter === "serverIncomplete" ? risk.incomplete : risk.tamper;
}

function serverFilterOptions() {
  return <optgroup label={t("matrix.serverRiskGroup")}>
    {serverFilters.map(filter => <option key={filter} value={filter}>{t(`matrix.${filter}`)}</option>)}
  </optgroup>;
}

function matchesSudo(row: MatrixRow, filter: ProfileFilter) {
  const result = observed(row)?.report.sudo_policy;
  switch (filter) {
    case "sudoRequested": return result !== undefined;
    case "sudoSuccess": return result === "ok" || result === "manual";
    case "sudoNotNeeded": return result === "not_needed";
    case "sudoNoResult": return result !== undefined && result !== "ok" && result !== "manual" && result !== "not_needed";
    default: return true;
  }
}

function matchesPrivileges(row: MatrixRow, filter: ProfileFilter) {
  const result = matrixPrivileges(observed(row));
  switch (filter) {
    case "privilegeSignals": return result?.hasSignals === true;
    case "privilegeGaps": return result?.hasGap === true;
    default: return true;
  }
}

function matchesSessionGroups(row: MatrixRow, filter: ProfileFilter) {
  const result = matrixSessionGroupChanges(observed(row));
  switch (filter) {
    case "sessionGroupsChanged": return result?.changed === true;
    case "sessionGroupsLost": return result?.coverageChange === "lost";
    default: return true;
  }
}

function matchesRoot(row: MatrixRow, filter: ProfileFilter) {
  const report = observed(row)?.report;
  const policy = report?.root_policy;
  switch (filter) {
    case "rootYes": return policy?.permit_root_login === "yes";
    case "rootNo": return policy?.permit_root_login === "no";
    case "rootProhibitPassword": return policy?.permit_root_login === "prohibit-password";
    case "rootForcedCommands": return policy?.permit_root_login === "forced-commands-only";
    case "rootUnavailable": return policy?.source === "unavailable";
    case "rootMissing": return !policy;
    case "uidZero": return report?.uid === 0;
    default: return true;
  }
}

function profileLoginRulesStatus(row: MatrixRow): LoginRulesStatus {
  const report = observed(row)?.report;
  return report ? loginRulesStatus(report) : "missing";
}

function matchesLoginRules(row: MatrixRow, filter: ProfileFilter) {
  return !(filter in loginRulesFilters) || profileLoginRulesStatus(row) === loginRulesFilters[filter as LoginRulesFilter];
}

function accessStatus(row: MatrixRow) {
  const report = observed(row)?.report;
  return report ? keyAccess(report).status : "unknown";
}

function matchesAccess(row: MatrixRow, filter: ProfileFilter | KeyFilter) {
  switch (filter) {
    case "accessExcluded": return accessStatus(row) === "excluded";
    case "accessAdditional": return accessStatus(row) === "additional";
    case "accessSingle": return accessStatus(row) === "single";
    case "accessUnknown": return accessStatus(row) === "unknown";
    default: return true;
  }
}

function accessFilterOptions() {
  return <optgroup label={t("matrix.accessFilterGroup")}>
    {accessFilters.map((filter) => <option key={filter} value={filter}>{t(`matrix.${filter}`)}</option>)}
  </optgroup>;
}

function matchesAuth(methods: ReturnType<typeof authMethods>, filter: ProfileFilter) {
  switch (filter) {
    case "authPasswordAlone": return methods.passwordAlone;
    case "authPasswordChain": return methods.passwordChain;
    case "authPamPossible": return methods.pamPossible;
    case "authRequired": return methods.steps === "required";
    case "authAlternative": return methods.steps === "alternative";
    case "authIncomplete": return methods.incomplete;
    default: return true;
  }
}

function isLineFilter(filter: ProfileFilter | KeyFilter): filter is LineFilter {
  return filter === "lineConflicts" || filter === "lineGaps";
}

function matchesLinePolicy(report: AccessSnapshot["report"], line: KeyLine, filter: LineFilter) {
  const result = linePolicy(report, line);
  return filter === "lineConflicts" ? result.conflict : result.incomplete;
}

function lineFilterOptions() {
  return <optgroup label={t("matrix.lineFilterGroup")}>
    <option value="lineConflicts">{t("matrix.lineConflicts")}</option>
    <option value="lineGaps">{t("matrix.lineGaps")}</option>
  </optgroup>;
}

function complete(row: MatrixRow) {
  const state = observed(row)?.report.keys_state;
  return state === "ok" || state === "missing";
}

function partial(row: MatrixRow) {
  return observed(row)?.report.keys_state === "partial";
}

function groupKeys(rows: MatrixRow[]) {
  const groups = new Map<string, KeyGroup>();
  for (const row of rows) {
    const snapshot = observed(row);
    if (!snapshot) continue;
    const byFingerprint = new Map<string, KeyLine[]>();
    for (const line of observedKeys(snapshot.report)) {
      const entries = byFingerprint.get(line.fingerprint) ?? [];
      entries.push(line);
      byFingerprint.set(line.fingerprint, entries);
    }
    for (const [fingerprint, lines] of byFingerprint) {
      const group = groups.get(fingerprint) ?? { fingerprint, placements: [] };
      group.placements.push({
        row, snapshot, lines,
        standardLines: snapshot.report.keys.filter(line => line.fingerprint === fingerprint),
        extraFiles: (snapshot.report.extra_keys?.files ?? []).flatMap(file => {
          const matching = file.keys.filter(line => line.fingerprint === fingerprint);
          return matching.length ? [{ file, lines: matching }] : [];
        }),
      });
      groups.set(fingerprint, group);
    }
  }
  return [...groups.values()].sort((a, b) => b.placements.length - a.placements.length || a.fingerprint.localeCompare(b.fingerprint));
}

function demoMatrix(profiles: ServerProfile[]): AccessMatrix {
  return {
    storage: "empty", revision: "demo",
    rows: profiles.map((profile, index) => ({
      id: profile.id, host: profile.host, port: profile.port, user: profile.user,
      name: profile.name, alias: profile.alias, state: "available",
      snapshot: {
        stored: false, checked_ms: profile.last_checked_ms ?? 0,
        coverage_lost: index !== 0, comparable: false, added: [], removed: [],
        privilege_summary: { complete: index === 0, gid_zero: false, admin_group: index === 0, docker_group: false, root_group: false },
        login_summary: {
          who: { count: index === 0 ? 1 : 0, quality: "read" },
          last: index === 0 ? { count: 10, quality: "limited" } : { count: null, quality: "unavailable" },
        },
        report: {
          user: profile.user, uid: 1000,
          accounts: index === 0 ? {
            status: "read", groups_status: "read", users: [
              { name: "root", uid: 0, gid: 0, primary_group: "root", groups: [], home: "/root", shell: "/bin/bash" },
              { name: profile.user, uid: 1000, gid: 1000, primary_group: profile.user, groups: ["sudo"], home: `/home/${profile.user}`, shell: "/bin/bash" },
              { name: "backup", uid: 1002, gid: 1002, primary_group: "backup", groups: ["docker"], home: "/srv/backup", shell: "/usr/sbin/nologin" },
            ],
          } : undefined,
          keys_state: index === 0 ? "ok" : "partial",
          keys: [{ fingerprint: demoEntry.fingerprint!, algorithm: "ssh-ed25519", line: 1, restricted: index !== 0, options: index === 0 ? [] : ["restrict", "from"] }],
          file_mode: "0600", dir_mode: "0700", file_owner_ok: true, dir_owner_ok: true,
          home_mode: "0755", home_owner_ok: true,
          policy: index === 0 ? { password: "no", keyboard: "yes", root: "no", pubkey: "yes", methods: "configured", authorized_file: "standard", keys_command: false, ca: false,
            details: { source: "sshd_t", use_pam: "yes", empty_passwords: "no", strict_modes: "yes", principals_file: false, principals_command: false, revoked_keys: false, standard_keys: true, chains: [["publickey", "keyboard-interactive:pam"]] },
          } : null,
        },
      },
    })),
  };
}

function time(ms: number) {
  return formatLocalTime(new Date(ms).toISOString());
}

function profileMatches(row: MatrixRow, query: string) {
  return [row.name, row.alias, row.host, row.user, endpoint(row)].some((value) => value.toLocaleLowerCase().includes(query.toLocaleLowerCase()));
}

export function AccessMatrixScreen({ demo, profiles, onOpen, onLock }: {
  demo: boolean;
  profiles: ServerProfile[];
  onOpen: (id: string, latest?: ServerProfile[]) => void;
  onLock: (locked: boolean) => void;
}) {
  const [matrix, setMatrix] = useState<AccessMatrix>();
  const [detailed, setDetailed] = useState(false);
  const [view, setView] = useState<View>("profiles");
  const [query, setQuery] = useState("");
  const [exactFingerprint, setExactFingerprint] = useState<string>();
  const [savingWatched, setSavingWatched] = useState(false);
  const [profileFilter, setProfileFilter] = useState<ProfileFilter>("all");
  const [keyFilter, setKeyFilter] = useState<KeyFilter>("all");
  const [busy, setBusy] = useState(true);
  const [refreshError, setRefreshError] = useState(false);
  const [actionError, setActionError] = useState("");
  const [clearRevision, setClearRevision] = useState<string>();
  const [opening, setOpening] = useState(false);
  const [matching, setMatching] = useState(false);
  const [local, setLocal] = useState<LocalMatch>();
  const generation = useRef(0);
  const mounted = useRef(false);
  const writing = useRef(false);
  const keyResults = useRef<HTMLUListElement>(null);
  const clipboardContext = useMemo(() => ({}), [demo, matrix, view, query, exactFingerprint, profileFilter, keyFilter, busy, savingWatched, clearRevision, opening, matching]);
  const clipboardSearch = useClipboardKeySearch(clipboardContext, fingerprint => {
    setView("fingerprints");
    setProfileFilter("all");
    showFingerprint(fingerprint);
  });

  function showFingerprint(fingerprint: string) {
    setExactFingerprint(fingerprint);
    setQuery(fingerprint);
    setKeyFilter("all");
    requestAnimationFrame(() => keyResults.current?.focus());
  }

  async function load() {
    const id = ++generation.current;
    setLocal(undefined);
    setMatching(false);
    setKeyFilter(filter => localFilters.some(option => option === filter) ? "all" : filter);
    setBusy(true);
    setRefreshError(false);
    setMatrix(undefined);
    try {
      const result = demo ? demoMatrix(profiles) : await accessMatrix();
      if (id === generation.current) {
        if (result.storage === "conflict" || result.storage === "unavailable") {
          setKeyFilter(filter => filter === "watched" ? "all" : filter);
        }
        setMatrix(result);
      }
    } catch {
      if (id === generation.current) setRefreshError(true);
    } finally {
      if (id === generation.current) setBusy(false);
    }
  }

  useEffect(() => {
    mounted.current = true;
    void load();
    return () => { mounted.current = false; generation.current++; };
    // The real matrix is loaded from current profile identities independently of the server list.
  }, [demo]);

  async function open(row: MatrixRow) {
    if (writing.current) return;
    if (demo) { onOpen(row.id); return; }
    setOpening(true);
    setActionError("");
    try {
      const latest = await listProfiles();
      if (!mounted.current) return;
      const profile = latest.find((item) => item.id === row.id);
      if (!profile) {
        setActionError(t("matrix.profileGone"));
      } else if (profile.alias !== row.alias || profile.host !== row.host || profile.user !== row.user || profile.port !== row.port) {
        setActionError(t("matrix.profileChanged"));
      } else {
        onOpen(row.id, latest);
      }
    } catch {
      if (mounted.current) setActionError(t("matrix.profileError"));
    } finally {
      if (mounted.current) setOpening(false);
    }
  }

  async function matchLocal() {
    if (matching || writing.current) return;
    const id = generation.current;
    setLocal(undefined);
    setKeyFilter(filter => localFilters.some(option => option === filter) ? "all" : filter);
    setMatching(true);
    try {
      if (demo) {
        setLocal({ inventory: localIndex([demoEntry]), agent: new Set(), checked: Date.now() });
        return;
      }
      const [inventory, agent] = await Promise.allSettled([
        keySettings().then(async ({ key_directories }) => {
          if (!mounted.current || id !== generation.current) return null;
          return localIndex(await inventoryKeys(key_directories));
        }),
        agentState().then((state) => state.availability === "Available" || state.availability === "Empty"
          ? new Set(state.identities.map((identity) => identity.fingerprint)) : null),
      ]);
      if (mounted.current && id === generation.current) setLocal({
        inventory: inventory.status === "fulfilled" ? inventory.value : null,
        agent: agent.status === "fulfilled" ? agent.value : null,
        checked: Date.now(),
      });
    } finally {
      if (mounted.current && id === generation.current) setMatching(false);
    }
  }

  async function clear() {
    if (clearRevision === undefined || busy || demo || writing.current) return;
    writing.current = true;
    const revision = clearRevision;
    setClearRevision(undefined);
    setActionError("");
    setMatrix(undefined);
    setBusy(true);
    onLock(true);
    try {
      await clearAccessAudits(revision);
    } catch {
      if (mounted.current) setActionError(t("matrix.clearFailed"));
    } finally {
      if (mounted.current) await load();
      writing.current = false;
      onLock(false);
    }
  }

  async function changeWatched(fingerprint: string, add: boolean): Promise<boolean> {
    if (!matrix || !canWatch || busy || opening || matching || clearRevision !== undefined || writing.current) return false;
    const id = generation.current;
    writing.current = true;
    setSavingWatched(true);
    setActionError("");
    onLock(true);
    try {
      const result = await updateWatchedFingerprint(matrix.revision, fingerprint, add);
      if (!mounted.current || id !== generation.current) return false;
      setMatrix(current => current ? { ...current, ...result } : current);
      return true;
    } catch {
      if (mounted.current && id === generation.current) {
        setActionError(t("matrix.watchedFailed"));
        await load();
      }
      return false;
    } finally {
      writing.current = false;
      if (mounted.current) setSavingWatched(false);
      onLock(false);
    }
  }

  const rows = matrix?.rows ?? [];
  const accountRows = useMemo(() => (matrix?.rows ?? []).map(row =>
    row.state === "available" ? row : { ...row, snapshot: null }
  ), [matrix]);
  const riskBySnapshot = useMemo(() => {
    const risks = new Map<AccessSnapshot, ServerRiskResult>();
    for (const row of matrix?.rows ?? []) {
      const snapshot = observed(row);
      if (snapshot && !risks.has(snapshot)) risks.set(snapshot, serverRisk(snapshot.report));
    }
    return risks;
  }, [matrix]);
  const methodsByRow = useMemo(() => new Map((matrix?.rows ?? []).map(row => [row, authMethods(observed(row)?.report)])), [matrix]);
  const authCounts = useMemo(() => new Map(authFilters.map(filter =>
    [filter, [...methodsByRow.values()].filter(methods => matchesAuth(methods, filter)).length])), [methodsByRow]);
  const loginChangesByRow = useMemo(() => new Map((matrix?.rows ?? []).map(row =>
    [row, loginRuleChanges(observed(row)?.comparison)])), [matrix]);
  const loginChangesCounts = useMemo(() => new Map(loginChangesOptions.map(filter =>
    [filter, [...loginChangesByRow.values()].filter(flags => flags[loginChangesFilters[filter]]).length])), [loginChangesByRow]);
  const fullCount = rows.filter(complete).length;
  const partialCount = rows.filter(partial).length;
  const extraFullCount = rows.filter(row => extraCoverage(observed(row)?.report) === "complete").length;
  const extraPartialCount = rows.filter(row => extraCoverage(observed(row)?.report) === "partial").length;
  const extraNotConfiguredCount = rows.filter(row => extraCoverage(observed(row)?.report) === "not_configured").length;
  const fullKeyCount = rows.filter(row => complete(row) &&
    ["complete", "not_configured"].includes(extraCoverage(observed(row)?.report))).length;
  const accessCount = rows.filter((row) => accessStatus(row) !== "unknown").length;
  const rootCount = rows.filter(row => observed(row)?.report.root_policy?.permit_root_login != null).length;
  const loginRulesCount = rows.filter(row => ["blocked", "matched", "absent"].includes(profileLoginRulesStatus(row))).length;
  const policyCounts = new Map(policyOptions.map(filter =>
    [filter, rows.filter(row => profilePolicyCoverage(row) === policyFilters[filter]).length]));
  const sudoCounts = new Map(sudoFilters.map(filter => [filter, rows.filter(row => matchesSudo(row, filter)).length]));
  const privilegeCounts = new Map(privilegeFilters.map(filter => [filter, rows.filter(row => matchesPrivileges(row, filter)).length]));
  const sessionGroupCounts = new Map(sessionGroupFilters.map(filter => [filter, rows.filter(row => matchesSessionGroups(row, filter)).length]));
  const addressDifferenceRows = useMemo(() => new Set((matrix?.rows ?? []).filter(row =>
    hasAddressDifferences(observed(row)?.report))), [matrix]);
  const journalFailedCount = rows.filter(row => hasJournalFailures(observed(row)?.journal_summary)).length;
  const groups = useMemo(() => groupKeys(matrix?.rows ?? []), [matrix]);
  const watchedAvailable = matrix?.storage === "protected" || matrix?.storage === "empty";
  const watched = watchedAvailable ? matrix?.watched ?? [] : [];
  const watchedSet = new Set(watched.map(item => item.fingerprint));
  const watchedMatches = new Map(groups.map(group => [group.fingerprint, new Set(group.placements.map(({ row }) => row.id)).size]));
  const fingerprintGroups = useMemo(() => view === "fingerprints" ? groups.map(group => ({
    ...group,
    placements: group.placements.map(placement => ({
      ...placement,
      risk: riskBySnapshot.get(placement.snapshot)!,
      path: fingerprintPath(placement.snapshot.report, group.fingerprint),
    })),
  })) : [], [groups, view, riskBySnapshot]);
  const needle = query.trim();
  const matchesFingerprint = (line: KeyLine) => exactFingerprint === undefined
    ? line.fingerprint.includes(needle) : line.fingerprint === exactFingerprint;
  const matchedRows = rows.filter((row) => {
    if (profileFilter in loginPathFilters) {
      const report = observed(row)?.report;
      if (!report || loginPath(report).status !== loginPathFilters[profileFilter as LoginPathFilter]) return false;
    }
    const snapshot = observed(row);
    if (!matchesServerRisk(snapshot ? riskBySnapshot.get(snapshot) : undefined, profileFilter)) return false;
    if (!matchesAccess(row, profileFilter)) return false;
    if (!matchesAuth(methodsByRow.get(row)!, profileFilter)) return false;
    if (!matchesRoot(row, profileFilter)) return false;
    if (!matchesSudo(row, profileFilter)) return false;
    if (!matchesPrivileges(row, profileFilter)) return false;
    if (!matchesSessionGroups(row, profileFilter)) return false;
    if (profileFilter === "addressDifferences" && !addressDifferenceRows.has(row)) return false;
    if (!matchesLoginRules(row, profileFilter)) return false;
    if (profileFilter in policyFilters && profilePolicyCoverage(row) !== policyFilters[profileFilter as PolicyFilter]) return false;
    if (profileFilter in loginChangesFilters && !loginChangesByRow.get(row)?.[loginChangesFilters[profileFilter as LoginChangesFilter]]) return false;
    const matchesProfile = exactFingerprint === undefined && profileMatches(row, needle);
    if (isLineFilter(profileFilter)) {
      const report = snapshot?.report;
      return report?.keys.some((line) => (matchesProfile || matchesFingerprint(line))
        && matchesLinePolicy(report, line, profileFilter)) ?? false;
    }
    const login = observed(row)?.login_summary;
    if (profileFilter === "visibleSessions" && !(login?.who.count && login.who.count > 0)) return false;
    if (profileFilter === "loginGaps" && login?.who.quality === "read" && login.last.quality === "read") return false;
    if (profileFilter === "journalFailed" && !hasJournalFailures(snapshot?.journal_summary)) return false;
    if (profileFilter === "complete" && !complete(row)) return false;
    if (profileFilter === "partial" && !partial(row)) return false;
    if (profileFilter === "unknown" && (complete(row) || partial(row))) return false;
    if (profileFilter === "changed" || profileFilter === "visibilityLost") {
      const comparison = observed(row)?.comparison;
      const changes = visibleComparisonChanges(comparison);
      const matches = profileFilter === "changed"
        ? changes.some(({ after }) => after !== null)
        : comparison?.policy_lost || changes.some(({ after }) => after === null);
      if (!matches) return false;
    }
    if (profileFilter === "attention" || profileFilter === "uncertain") {
      const report = observed(row)?.report;
      const matches = report ? auditFindings(report).some(({ level }) => level === (profileFilter === "attention" ? "attention" : "unknown")) : profileFilter === "uncertain";
      if (!matches) return false;
    }
    if (matchesProfile) return true;
    if (!snapshot) return false;
    // These profile filters evaluate the standard file. A fingerprint from
    // another file cannot be used to attach that result to the fingerprint.
    const standardFilter = accessFilters.some(filter => filter === profileFilter) ||
      serverFilters.some(filter => filter === profileFilter) || profileFilter in loginPathFilters;
    return (standardFilter ? snapshot.report.keys : observedKeys(snapshot.report)).some(matchesFingerprint);
  });
  const matchedGroups = view === "fingerprints" ? fingerprintGroups.flatMap((group) => {
    if (exactFingerprint !== undefined && group.fingerprint !== exactFingerprint) return [];
    if (keyFilter === "watched" && !watchedSet.has(group.fingerprint)) return [];
    if (keyFilter === "shared" && group.placements.length < 2) return [];
    if (localFilters.some(filter => filter === keyFilter)) {
      if (!local?.inventory) return [];
      const flags = local.inventory.get(group.fingerprint);
      if (keyFilter === "localWarnings" && !flags?.attention) return [];
      if ((keyFilter === "privateRead" || keyFilter === "bothRisks") && !flags?.privateRead) return [];
      if (keyFilter === "unencrypted" && !flags?.unencrypted) return [];
      if (keyFilter === "privateUnknown" && flags && !flags.privateUnknown) return [];
    }
    const matches = group.placements.filter(({ row, lines, standardLines, snapshot, path, risk }) => {
      if (!group.fingerprint.includes(needle) && !profileMatches(row, needle)) return false;
      if (keyFilter in fingerprintPathFilters) {
        return path?.status === fingerprintPathFilters[keyFilter as FingerprintPathFilter];
      }
      if (!matchesServerRisk(standardLines.length ? risk : undefined, keyFilter)) return false;
      if (accessFilters.some(filter => filter === keyFilter) && !standardLines.length) return false;
      if (!matchesAccess(row, keyFilter)) return false;
      if (isLineFilter(keyFilter)) return standardLines.some((line) => matchesLinePolicy(snapshot.report, line, keyFilter));
      if (keyFilter === "duplicates") return lines.length > 1;
      if (keyFilter === "differentOptions") return differentOptions(lines);
      if (keyFilter === "ca") return lines.some((line) => optionNames(line)?.includes("cert-authority"));
      if (keyFilter === "optionChanges") return standardLines.length > 0 &&
        snapshot.option_changes?.some((change) => change.fingerprint === group.fingerprint);
      return true;
    });
    return matches.length ? [{ group, matchingIds: new Set(matches.map(({ row }) => row.id)) }] : [];
  }) : [];
  const canWatch = !demo && !!matrix && watchedAvailable;
  const canClear = canWatch && (matrix.has_snapshots ?? (matrix.storage === "protected" || rows.some(row => observed(row))));
  const locked = busy || savingWatched || clearRevision !== undefined;
  const optionCoverage = rows.filter((row) => complete(row) &&
    observed(row)?.report.keys.every((line) => optionNames(line) !== null)).length;
  const optionComparisonCoverage = rows.filter((row) => observed(row)?.option_changes != null).length;
  const extraOptionCoverage = rows.filter(row => {
    const report = observed(row)?.report;
    const coverage = extraCoverage(report);
    return coverage === "not_configured" || coverage === "complete" &&
      report?.extra_keys?.files.every(file => file.keys.every(line => optionNames(line) !== null));
  }).length;
  const optionFilterCoverage = keyFilter === "optionChanges"
    ? t("options.coverageComparison").replace("{count}", String(optionComparisonCoverage))
    : t("options.coverageNames").replace("{count}", String(optionCoverage));
  const standardCoverage = t("matrix.coverage").replace("{full}", String(fullCount)).replace("{total}", String(rows.length));
  const keysCoverage = t("matrix.keysCoverage").replace("{full}", String(fullKeyCount)).replace("{total}", String(rows.length));
  const coverage = `${standardCoverage} · ${keysCoverage}`;

  return (
    <section className="matrix-page" data-compact={!detailed} aria-labelledby="matrix-title">
      <header className="matrix-header">
        <div className="row-between">
          <h1 id="matrix-title">{t("nav.access")}</h1>
          <button className="btn" disabled={locked || opening || matching} onClick={() => { setActionError(""); void load(); }}>
            <RefreshCw size={15} className={busy ? "animate-spin" : ""} />{t("matrix.refresh")}
          </button>
        </div>
        <p>{t(view === "accounts" ? "matrix.accountsIntro" : detailed ? "matrix.intro" : "review.intro")}</p>
      </header>
      {actionError && <p role="alert" className="feedback error">{actionError}</p>}
      {busy && <p role="status" className="empty">{t("matrix.loading")}</p>}
      {refreshError && <p role="alert" className="feedback error">{t("matrix.loadError")}</p>}
      {matrix && !busy && <>
        <div className="matrix-toolbar">
          <div className="matrix-tabs" role="group" aria-label={t("matrix.view")}>
            <button type="button" aria-pressed={view === "profiles"} disabled={locked} onClick={() => setView("profiles")}>{t("matrix.profiles")}</button>
            <button type="button" aria-pressed={view === "fingerprints"} disabled={locked} onClick={() => setView("fingerprints")}>{t("matrix.fingerprints")}</button>
            <button type="button" aria-pressed={view === "accounts"} disabled={locked} onClick={() => setView("accounts")}>{t("matrix.accounts")}</button>
          </div>
          {view !== "accounts" && <button type="button" className="btn"
            onClick={() => setDetailed(!detailed)}>{t(detailed ? "review.compact" : "review.full")}</button>}
          {view === "fingerprints" && <button className="btn" disabled={matching || locked || opening} onClick={() => void matchLocal()}><KeyRound size={15} />{t(matching ? "matrix.matching" : "matrix.match")}</button>}
        </div>
        {view !== "accounts" && detailed && <>
        <div className="matrix-coverage" aria-label={t("matrix.coverageTitle")}>
          <div>
            <small>{t("matrix.full")}</small>
            <b>{fullCount} <span>/ {rows.length}</span></b>
            <small>{t("matrix.fullNote")}</small>
          </div>
          <div>
            <small>{t("matrix.part")}</small>
            <b>{partialCount}</b>
            <small>{t("matrix.partNote")}</small>
          </div>
          <div>
            <small>{t("matrix.unknown")}</small>
            <b>{rows.length - fullCount - partialCount}</b>
            <small>{t("matrix.unknownNote")}</small>
          </div>
          <div>
            <small>{t("matrix.unique")}</small>
            <b>{groups.length}</b>
            <small>{t("matrix.uniqueNote")}</small>
          </div>
        </div>
        <p className="matrix-caption">{t("matrix.standardCoverageScope")}</p>
        <p className="matrix-caption matrix-extra-coverage">{t("extraKeys.matrixCoverage")
          .replace("{complete}", String(extraFullCount))
          .replace("{partial}", String(extraPartialCount))
          .replace("{notConfigured}", String(extraNotConfiguredCount))
          .replace("{unknown}", String(rows.length - extraFullCount - extraPartialCount - extraNotConfiguredCount))}</p>
        </>}
        <div className="matrix-storage">
          <Database size={17} />
          <div>
            <b>{t(demo ? "matrix.storage.demo" : `matrix.storage.${matrix.storage}`)}</b>
            {(detailed || (!demo && ["conflict", "unavailable"].includes(matrix.storage))) &&
              <small>{t(demo ? "matrix.storage.demoNote" : `matrix.storage.${matrix.storage}Note`)}</small>}
          </div>
          {!demo && <button className="link" disabled={!canClear || opening || matching || locked} onClick={() => setClearRevision(matrix.revision)}><Trash2 size={14} />{t("matrix.clear")}</button>}
        </div>
        {view === "accounts" ? (
          <AccountMatrix rows={accountRows} open={row => void open(row)} disabled={locked || opening} demo={demo} />
        ) : <>
        {view === "fingerprints" && <>
          <WatchedFingerprints watched={watched} matches={watchedMatches} complete={fullKeyCount} total={rows.length}
            disabled={locked || matching || opening} writable={canWatch} available={watchedAvailable} onChange={changeWatched}
            onShow={fingerprint => {
              clipboardSearch.invalidate();
              showFingerprint(fingerprint);
            }} />
          {!canWatch && <small className="matrix-caption">{t(demo ? "matrix.watchedDemo" : "matrix.watchedUnavailable")}</small>}
        </>}
        <div className="matrix-filters">
          <ClipboardKeySearch state={clipboardSearch} hidden={demo} disabled={locked || opening || matching}>
            <SearchField value={query} onChange={value => {
              clipboardSearch.invalidate();
              setExactFingerprint(undefined);
              setQuery(value);
            }} label={t("matrix.search")} />
          </ClipboardKeySearch>
          {view === "profiles" ? <select aria-label={t("matrix.filter")} className="control" value={profileFilter} onChange={(e) => setProfileFilter(e.target.value as ProfileFilter)}>
            <option value="all">{t("matrix.allProfiles")}</option>
            <option value="complete">{t("matrix.full")}</option>
            <option value="partial">{t("matrix.part")}</option>
            <option value="unknown">{t("matrix.unknown")}</option>
            <option value="attention">{t("matrix.attention")}</option>
            <option value="uncertain">{t("matrix.uncertain")}</option>
            <option value="changed">{t("matrix.policyChanged")}</option>
            <option value="visibilityLost">{t("matrix.policyVisibilityLost")}</option>
            <option value="addressDifferences">{t("matrix.addressDifferences")} · {addressDifferenceRows.size}</option>
            <option value="visibleSessions">{t("matrix.visibleSessions")}</option>
            <option value="loginGaps">{t("matrix.loginGaps")}</option>
            <option value="journalFailed">{t("matrix.journalFailed")} · {journalFailedCount}</option>
            {accessFilterOptions()}
            {serverFilterOptions()}
            <optgroup label={t("matrix.loginPathTitle")}>
              {(Object.keys(loginPathFilters) as LoginPathFilter[]).map(filter => <option key={filter} value={filter}>{t(`loginPath.status.${loginPathFilters[filter]}`)}</option>)}
            </optgroup>
            {lineFilterOptions()}
            <optgroup label={t("matrix.authTitle")}>
              {authFilters.map(filter => <option key={filter} value={filter}>{t(`matrix.${filter}`)}</option>)}
            </optgroup>
            <optgroup label={t("matrix.policyCoverageTitle")}>
              {policyOptions.map(filter => <option key={filter} value={filter}>{t(`matrix.${filter}`)}</option>)}
            </optgroup>
            <optgroup label={t("matrix.sudoTitle")}>
              {sudoFilters.map(filter => <option key={filter} value={filter}>{t(`matrix.${filter}`)}</option>)}
            </optgroup>
            <optgroup label={t("privileges.titleCompact")}>
              {privilegeFilters.map(filter => <option key={filter} value={filter}>{t(`matrix.${filter}`)} · {privilegeCounts.get(filter)}</option>)}
            </optgroup>
            <optgroup label={t("sessionGroupChanges.title")}>
              {sessionGroupFilters.map(filter => <option key={filter} value={filter}>{t(`matrix.${filter}`)} · {sessionGroupCounts.get(filter)}</option>)}
            </optgroup>
            <optgroup label={t("matrix.rootFilterGroup")}>
              {rootFilters.map(filter => <option key={filter} value={filter}>{t(`matrix.${filter}`)}</option>)}
            </optgroup>
            <optgroup label={t("matrix.loginRulesGroup")}>
              {(Object.keys(loginRulesFilters) as LoginRulesFilter[]).map(filter => <option key={filter} value={filter}>{t(`matrix.${filter}`)}</option>)}
            </optgroup>
            <optgroup label={t("matrix.loginChangesGroup")}>
              {loginChangesOptions.map(filter => <option key={filter} value={filter}>{t(`matrix.${filter}`)} · {loginChangesCounts.get(filter)}</option>)}
            </optgroup>
            <option value="uidZero">{t("matrix.uidZero")}</option>
          </select> : <select aria-label={t("matrix.filter")} className="control" value={keyFilter} onChange={(e) => setKeyFilter(e.target.value as KeyFilter)}>
            <option value="all">{t("matrix.allKeys")}</option>
            <option value="watched" disabled={!watchedAvailable}>{t("matrix.watchedOnly")}</option>
            <option value="shared">{t("matrix.shared")}</option>
            <option value="duplicates">{t("matrix.duplicateFilter")}</option>
            <option value="differentOptions">{t("options.duplicates")}</option>
            <option value="ca">{t("options.caFilter")}</option>
            <option value="optionChanges">{t("extraKeys.optionChangesFilter")}</option>
            {local?.inventory && <optgroup label={t("matrix.localRiskGroup")}>
              {localFilters.map(filter => <option key={filter} value={filter}>{t(`matrix.${filter}`)}</option>)}
            </optgroup>}
            {accessFilterOptions()}
            {serverFilterOptions()}
            <optgroup label={t("matrix.fingerprintPathTitle")}>
              {(Object.keys(fingerprintPathFilters) as FingerprintPathFilter[]).map(filter => <option key={filter} value={filter}>{t(`loginPath.status.${fingerprintPathFilters[filter]}`)}</option>)}
            </optgroup>
            {lineFilterOptions()}
          </select>}
        </div>
        {detailed && <>
        <p className="matrix-caption">{t("extraKeys.searchScope")}</p>
        {view === "profiles" && <section className="matrix-auth-summary" aria-labelledby="matrix-auth-title">
          <div className="row-between">
            <b id="matrix-auth-title">{t("matrix.authTitle")}</b>
            <button type="button" className="link" disabled={profileFilter === "all"} onClick={() => setProfileFilter("all")}>{t("matrix.authReset")}</button>
          </div>
          <div className="matrix-auth-filters" role="group" aria-labelledby="matrix-auth-title">
            {authFilters.map(filter => <button key={filter} type="button" className="btn"
              data-auth-filter={filter} aria-pressed={profileFilter === filter}
              onClick={() => setProfileFilter(profileFilter === filter ? "all" : filter)}>
              {t(`matrix.${filter}`)} <strong>{authCounts.get(filter)}</strong>
            </button>)}
          </div>
          <small>{t("matrix.authScope").replace("{total}", String(rows.length))}</small>
        </section>}
        <p className="matrix-caption">{t("matrix.accessCoverage").replace("{count}", String(accessCount)).replace("{total}", String(rows.length))} · {t("matrix.accessScope")}</p>
        {isLineFilter(view === "profiles" ? profileFilter : keyFilter) &&
          <p className="matrix-caption">{t("matrix.linePolicyCoverage")}</p>}
        </>}
        {view === "profiles" ? <>
          <p role="status" className="matrix-caption">{t("matrix.shownProfiles").replace("{shown}", String(matchedRows.length)).replace("{total}", String(rows.length))}
            {detailed && ` · ${coverage}`}</p>
          {detailed ? <>
          <div className="matrix-caption matrix-policy-counts" role="group" aria-label={t("matrix.policyCoverageTitle")}>
            <span>{t("matrix.policyCoverageTitle")}</span>
            {policyOptions.map(filter => <span key={filter} data-policy-count={policyFilters[filter]}>
              {t(`matrix.${filter}`)} <strong>{policyCounts.get(filter)}</strong>
            </span>)}
          </div>
          {(sudoCounts.get("sudoRequested")! > 0 || sudoFilters.some(filter => filter === profileFilter)) &&
          <div className="matrix-caption matrix-sudo-counts" role="group" aria-label={t("matrix.sudoTitle")}>
            <span>{t("matrix.sudoTitle")}</span>
            {sudoFilters.map(filter => <span key={filter} data-sudo-count={filter}>
              {t(`matrix.${filter}`)} <strong>{sudoCounts.get(filter)}</strong>
            </span>)}
          </div>}
          <div className="matrix-caption matrix-privilege-counts" role="group" aria-label={t("privileges.titleCompact")}>
            {privilegeFilters.map(filter => <span key={filter} data-privilege-count={filter}>
              {t(`matrix.${filter}`)} <strong>{privilegeCounts.get(filter)}</strong>
            </span>)}
            <small>{t("matrix.privilegeScope")}</small>
          </div>
          <p className="matrix-caption">{t("matrix.rootCoverage").replace("{count}", String(rootCount)).replace("{total}", String(rows.length))}</p>
          <p className="matrix-caption">{t("matrix.loginRulesCoverage").replace("{count}", String(loginRulesCount)).replace("{total}", String(rows.length))}</p>
          <p className="matrix-caption" data-address-differences-count={addressDifferenceRows.size}>{t("matrix.addressDifferences")} · {addressDifferenceRows.size} / {rows.length}</p>
          <p className="matrix-caption matrix-login-changes">{t("matrix.loginChangesCounts")
            .replace("{changed}", String(loginChangesCounts.get("loginRulesChanged")))
            .replace("{restricted}", String(loginChangesCounts.get("loginRulesRestricted")))
            .replace("{relaxed}", String(loginChangesCounts.get("loginRulesRelaxed")))
            .replace("{lost}", String(loginChangesCounts.get("loginRulesLost")))}</p>
          <p className="matrix-caption">{t("matrix.loginScope")}</p>
          {(profileFilter === "journalFailed" || rows.some(row => observed(row)?.journal_summary)) && <p className="matrix-caption">{t("matrix.journalScope")}</p>}
          <div className="matrix-table" role="table" aria-label={t("matrix.profiles")}>
            <div className="matrix-table-head" role="row">
              <span role="columnheader">{t("matrix.profile")}</span>
              <span role="columnheader">{t("matrix.file")}</span>
              <span role="columnheader">{t("matrix.policy")}</span>
              <span role="columnheader">{t("matrix.snapshot")}</span>
            </div>
            {matchedRows.map((row) => <ProfileRow key={row.id} row={row} risk={row.snapshot ? riskBySnapshot.get(row.snapshot) : undefined} open={() => void open(row)} opening={opening} demo={demo} />)}
          </div>
          </> : matchedRows.length > 0 && <ul className="review-profiles">
            {matchedRows.map(row => <ShortProfile key={row.id} row={row} open={() => void open(row)}
              disabled={locked || opening} demo={demo} />)}
          </ul>}
          {!matchedRows.length && <p className="empty">{t(rows.length ? "matrix.noMatches" : "matrix.noProfiles")} {detailed && rows.length > 0 && coverage}</p>}
        </> : <>
          <p role="status" className="matrix-caption">{t("matrix.shownKeys").replace("{shown}", String(matchedGroups.length)).replace("{total}", String(groups.length))} · {detailed ? coverage : keysCoverage}</p>
          {["ca", "differentOptions", "optionChanges"].includes(keyFilter) &&
            <>
              <p role="status" className="matrix-caption">{optionFilterCoverage.replace("{total}", String(rows.length))}</p>
              <p className="matrix-caption">{t("extraKeys.standardOptions")}</p>
              {keyFilter !== "optionChanges" && <p className="matrix-caption">{t("extraKeys.optionsCoverage")
                .replace("{count}", String(extraOptionCoverage)).replace("{total}", String(rows.length))}</p>}
            </>}
          {local && <div className="matrix-match-info">
            <b>{t("matrix.matchedAt")} · {time(local.checked)}</b>
            <small>{t("matrix.matchScope")}</small>
            <small>{t("matrix.protectionScope")}</small>
            {local.inventory && <small>{t("matrix.riskScope")}</small>}
            {local.inventory && <small>{t("matrix.protectionCoverage")
              .replace("{count}", String(groups.filter(group => (local.inventory?.get(group.fingerprint)?.copies ?? 0) > 0).length))
              .replace("{total}", String(groups.length))}</small>}
            {local.inventory && <small className="warning">{t("matrix.incompleteProtectionCoverage")
              .replace("{count}", String(groups.filter(group => {
                const flags = local.inventory?.get(group.fingerprint);
                return !flags?.privateFile || flags.invalid || flags.unknown > 0;
              }).length))
              .replace("{total}", String(groups.length))}</small>}
            {(!local.inventory || !local.agent) && <p className="warning">{t(!local.inventory && !local.agent ? "matrix.localBothUnknown" : !local.inventory ? "matrix.localUnknown" : "matrix.agentUnknown")}</p>}
          </div>}
          <ul className="matrix-key-groups" ref={keyResults} tabIndex={-1} aria-label={t("matrix.fingerprints")}>
            {matchedGroups.map(({ group, matchingIds }) => <FingerprintGroup detailed={detailed} key={group.fingerprint} group={group} matchingIds={matchingIds} total={rows.length} watched={watchedSet.has(group.fingerprint)} local={local} open={open} opening={opening || locked} demo={demo} />)}
          </ul>
          {!matchedGroups.length && <p className="empty">{t("matrix.noKeyMatches")} {coverage}</p>}
        </>}
        <details className="review-details" open={detailed}>
          <summary>{t("review.explain")}</summary>
          <p className="matrix-limit"><ShieldAlert size={16} /><span>{t("matrix.limits")}</span></p>
          <p>{t("options.limits")}</p>
        </details>
        </>}
      </>}
      {clearRevision !== undefined && <Modal titleId="matrix-clear-title">
        <div className="stack">
          <h2 id="matrix-clear-title">{t("matrix.clearTitle")}</h2>
          <p>{t("matrix.clearHelp")}</p>
          <div className="actions end">
            <button className="btn" data-close onClick={() => setClearRevision(undefined)}>{t("common.cancel")}</button>
            <button className="btn destructive" onClick={() => void clear()}>{t("matrix.clear")}</button>
          </div>
        </div>
      </Modal>}
    </section>
  );
}

function ShortProfile({ row, open, disabled, demo }: { row: MatrixRow; open: () => void; disabled: boolean; demo: boolean }) {
  const snapshot = observed(row);
  const items = useMemo(() => snapshot && reviewSummary(snapshot), [snapshot]);
  return <li>
    <div className="matrix-profile">
      <b>{row.name}</b>
      <code>{endpoint(row)}</code>
      {snapshot && <div className="review-date"><SnapshotSource snapshot={snapshot} demo={demo} /></div>}
    </div>
    {items ? <div>
      <ReviewAdvice item={items[0]} />
      {items.length > 1 && <details className="review-details">
        <summary>{t("review.more").replace("{count}", String(items.length - 1))}</summary>
        {items.slice(1).map(item => <ReviewAdvice item={item} key={item.id} />)}
      </details>}
    </div> : <div>
      <b>{t(`matrix.state.${row.state}`)}</b>
      <p>{t(`review.${row.state}`)}</p>
    </div>}
    <OpenProfile row={row} open={open} disabled={disabled} />
  </li>;
}

function OpenProfile({ row, open, disabled }: { row: MatrixRow; open: () => void; disabled: boolean }) {
  return <button className="link matrix-open" aria-label={t("matrix.openProfile") + " · " + row.name} onClick={open} disabled={disabled}>
    {t("matrix.openProfile")} <ArrowUpRight size={13} />
  </button>;
}

function SnapshotSource({ snapshot, demo }: { snapshot: AccessSnapshot; demo: boolean }) {
  return <>
    <time dateTime={new Date(snapshot.checked_ms).toISOString()}>{time(snapshot.checked_ms)}</time>
    <small>{t(demo ? "matrix.sourceDemo" : snapshot.stored ? "audit.stored" : "audit.sessionOnly")}</small>
  </>;
}

function ProfileRow({ row, risk, open, opening, demo }: { row: MatrixRow; risk?: ServerRiskResult; open: () => void; opening: boolean; demo: boolean }) {
  const snapshot = observed(row);
  const state = snapshot?.report.keys_state;
  const comparisons = snapshot?.report.keys.map((line) => linePolicy(snapshot.report, line)) ?? [];
  const conflicts = comparisons.filter((result) => result.conflict).length;
  const gaps = comparisons.filter((result) => result.incomplete).length;
  return <div className="matrix-row" role="row">
    <div role="cell" className="matrix-profile">
      <b>{row.name}</b>
      <code>{endpoint(row)}</code>
      <small>{row.alias}</small>
      <OpenProfile row={row} open={open} disabled={opening} />
      {snapshot && <MatrixPrivileges snapshot={snapshot} />}
      {snapshot?.report.accounts && <LocalAccounts key={snapshot.checked_ms} accounts={snapshot.report.accounts} compact />}
    </div>
    <div role="cell" className="matrix-file">
      <code className="matrix-file-path">~/.ssh/authorized_keys</code>
      <b className={!complete(row) ? "warning" : ""}>{t(state ? `audit.keys.${state}` : `matrix.state.${row.state}`)}</b>
      {snapshot && (state === "ok" || state === "partial") && <small>{t("matrix.lineCount")} {snapshot.report.keys.length} · {t("matrix.fingerprintCount")} {new Set(snapshot.report.keys.map((line) => line.fingerprint)).size}</small>}
      {conflicts > 0 && <small className="warning matrix-line-conflicts">{t("matrix.lineConflictCount").replace("{count}", String(conflicts))}</small>}
      {gaps > 0 && <small className="warning matrix-line-gaps">{t("matrix.lineGapCount").replace("{count}", String(gaps))}</small>}
      {snapshot?.coverage_lost ? <small className="warning">{t("matrix.coverageLost")}</small> : snapshot?.comparable && <small>{t("audit.added")} {snapshot.added.length} · {t("audit.removed")} {snapshot.removed.length}</small>}
      {snapshot && risk && <ServerRisk report={snapshot.report} risk={risk} compact />}
      {snapshot && <small>{snapshot.option_changes == null ? t("options.notCompared") :
        snapshot.option_changes.length ? t("options.changes") + " · " + snapshot.option_changes.length :
          t(snapshot.report.keys.some((line) => !snapshot.added.includes(line.fingerprint)) ? "options.noChanges" : "options.noCommon")}</small>}
      {snapshot && <div className="matrix-extra-keys">
        <b>{t("extraKeys.title")}</b>
        <ExtraCoverage report={snapshot.report} />
        {snapshot.report.extra_keys?.files.map(file => <ExtraKeyFileGroup key={file.path} file={file} />)}
      </div>}
    </div>
    <div role="cell" className="matrix-policy">
      {snapshot ? <>
        <LoginPath report={snapshot.report} compact />
        <SudoPolicyOutcome report={snapshot.report} />
        <details className="matrix-policy-gap" data-policy-status={policyCoverage(snapshot.report)}>
          <summary><span>{t(`policyGap.coverage.${policyCoverage(snapshot.report)}`)}</span><ChevronDown size={14} aria-hidden="true" /></summary>
          <PolicyGap report={snapshot.report} compact />
        </details>
        <KeyAccess report={snapshot.report} compact />
        <AuthSummary report={snapshot.report} compact />
        <LoginRules report={snapshot.report} compact />
        <RootPolicy report={snapshot.report} compact />
        <AddressProbe report={snapshot.report} compact />
        <AuditComparison snapshot={snapshot} />
        <FindingsList report={snapshot.report} hideScopeFinding={!!snapshot.report.policy_gap} />
        <PolicyEvidence report={snapshot.report} checkedMs={snapshot.checked_ms} compact />
      </> : <small className="matrix-access-gap">{t("matrix.accessMissing")}</small>}
    </div>
    <div role="cell" className="matrix-date">
      {snapshot ? <SnapshotSource snapshot={snapshot} demo={demo} /> : <small>{t("matrix.noSnapshot")}</small>}
      {snapshot && <div className="matrix-login-summary">
        {snapshot.login_summary ? (["who", "last"] as const).map((source) => {
          const { count, quality } = snapshot.login_summary![source];
          return <small key={source}>{source} · {count ?? "—"} · {t(`audit.loginQuality.${quality}`)}</small>;
        }) : <small>{t("matrix.loginSummaryMissing")}</small>}
      </div>}
      {snapshot?.journal_summary && <MatrixJournalSummary summary={snapshot.journal_summary} />}
    </div>
  </div>;
}

function FingerprintGroup({ detailed, group, matchingIds, total, watched, local, open, opening, demo }: { detailed: boolean; group: FingerprintGroupData; matchingIds: Set<string>; total: number; watched: boolean; local?: LocalMatch; open: (row: MatrixRow) => Promise<void>; opening: boolean; demo: boolean }) {
  const { fingerprint, placements } = group;
  const algorithms = [...new Set(placements.flatMap(({ lines }) => lines.map((line) => line.algorithm)))];
  const duplicate = placements.some(({ lines }) => lines.length > 1);
  const mixed = placements.some(({ lines }) => lines.some((line) => line.restricted) && lines.some((line) => !line.restricted));
  return <li className="matrix-key-group">
    <div className="matrix-key-heading">
      <div>
        <code className="fingerprint">{fingerprint}</code>
        {watched && <small className="matrix-watched-label">{t("matrix.watchedLabel")}</small>}
        <small>{algorithms.join(", ")} · {t("matrix.placements").replace("{count}", String(placements.length)).replace("{total}", String(total))}</small>
        {matchingIds.size < placements.length && <small>{t("matrix.matchingPlacements").replace("{count}", String(matchingIds.size)).replace("{total}", String(placements.length))}</small>}
      </div>
      {(duplicate || mixed) && <span className="matrix-badge warning">{t(mixed ? "matrix.mixed" : "matrix.duplicates")}</span>}
    </div>
    {local && <LocalEvidence fingerprint={fingerprint} local={local} />}
    <details className="review-details" open={detailed}>
      <summary>{t("review.placements")} · {placements.length}</summary>
    <ul className="matrix-placements">
      {placements.map(({ row, lines, standardLines, extraFiles, snapshot, path, risk }) => <li key={row.id}>
        <div className="matrix-profile">
          <b>{row.name}</b><code>{endpoint(row)}</code>
          <small>{row.alias}</small>
          {!matchingIds.has(row.id) && <small className="matrix-context-placement">{t("matrix.contextPlacement")}</small>}
          <OpenProfile row={row} open={() => void open(row)} disabled={opening} />
        </div>
        <div className="matrix-placement-lines">
          {differentOptions(lines) && <small className="warning">{t("options.duplicates")}</small>}
          {!!standardLines.length && <div className="matrix-standard-lines">
            <code>~/.ssh/authorized_keys</code>
            {standardLines.map((line) => <div key={line.line} className="matrix-option-line">
              <small>{t("audit.line")} {line.line}</small>
              <KeyOptions line={line}/>
              <LinePolicy report={snapshot.report} line={line}/>
            </div>)}
            {snapshot.added.includes(fingerprint) ? <small>{t("options.newFingerprint")}</small> :
              <OptionChanges changes={snapshot.option_changes?.filter((item) => item.fingerprint === fingerprint) ?? null} showFingerprint={false} />}
          </div>}
          {!!extraFiles.length && <div className="matrix-extra-lines">
            <b>{t("extraKeys.title")}</b>
            {extraFiles.map(({ file, lines: fileLines }) => <ExtraKeyFileGroup key={file.path} file={file} count={fileLines.length}>
              {fileLines.map(line => <div key={line.line} className="matrix-option-line">
                <small>{t("audit.line")} {line.line}</small>
                <KeyOptions line={line} />
              </div>)}
            </ExtraKeyFileGroup>)}
            <small>{t("extraKeys.observedOnly")}</small>
          </div>}
        </div>
        <div className="matrix-date">
          {!!standardLines.length && <KeyAccess report={snapshot.report} compact />}
          <small className={`matrix-standard-state${complete(row) ? "" : " warning"}`}>
            {t("extraKeys.standardFile")} · {t(`audit.keys.${snapshot.report.keys_state}`)}
          </small>
          <ExtraCoverage report={snapshot.report} />
          <SnapshotSource snapshot={snapshot} demo={demo} />
        </div>
        {!!standardLines.length && (risk.tamper || risk.incomplete) && <ServerRisk report={snapshot.report} risk={risk} compact />}
        {!!standardLines.length && <FingerprintPath report={snapshot.report} path={path} compact />}
      </li>)}
    </ul>
    </details>
  </li>;
}

function LocalEvidence({ fingerprint, local }: { fingerprint: string; local: LocalMatch }) {
  const flags = local.inventory?.get(fingerprint);
  const labels = flags ? [
    flags.publicFile && t("matrix.localPublic"),
    flags.privateFile && t("matrix.localPrivate"),
    flags.verified && t("matrix.localPair"),
    flags.invalid && t("matrix.localInvalid"),
  ].filter(Boolean) : [t(local.inventory ? "matrix.localMissing" : "matrix.localUnknown")];
  const agent = local.agent ? t(local.agent.has(fingerprint) ? "matrix.agentFound" : "matrix.agentMissing") : t("matrix.agentUnknown");
  return <div className="matrix-local">
    <small>{labels.join(" · ")}</small><small>{agent}</small>
    {local.inventory && <div className="matrix-local-risk">
      {flags && (flags.privateRead > 0 || !flags.privateUnknown) &&
        <small className={flags.privateRead ? "warning" : ""}>{t("matrix.privateReadCount").replace("{count}", String(flags.privateRead))}</small>}
      {flags && (flags.unencrypted > 0 || !flags.privateUnknown) &&
        <small className={flags.unencrypted ? "warning" : ""}>{t("matrix.unencryptedCount").replace("{count}", String(flags.unencrypted))}</small>}
      {(!flags || flags.privateUnknown) && <small className="warning">{t("matrix.privateUnknown")}</small>}
    </div>}
    <div className="matrix-protection">
      {flags && flags.copies > 0 ? <>
        <b>{t("matrix.protectionCount").replace("{count}", String(flags.copies))}</b>
        <small className={flags.attention ? "warning" : ""}>{t("matrix.protectionWarnings").replace("{count}", String(flags.attention))}</small>
        {flags.unknown > 0 && <small className="warning">{t("matrix.protectionUnknownCount").replace("{count}", String(flags.unknown))}</small>}
        {flags.findings.size > 0 && <ul>
          {[...flags.findings].map(([label, count]) => <li key={label} className="warning">{t(label)} · {count}</li>)}
        </ul>}
      </> : <small>{t("matrix.protectionUnknown")}</small>}
      {!flags?.privateFile && <small>{t("matrix.privateProtectionUnknown")}</small>}
      {flags?.invalid && flags.privateFile && <small>{t("matrix.unverifiedProtectionUnknown")}</small>}
    </div>
  </div>;
}
