import { invoke } from "@tauri-apps/api/core";
import type { Language } from "../i18n";
import type { ServerProfile } from "./connect";

type Switch = "yes" | "no" | null;

export interface AccessRestrictions {
  context_id: string | null;
  keys_command_user: "root" | "specified" | null;
  principals_command_user: "root" | "specified" | null;
  disable_forwarding: Switch;
  agent_forwarding: Switch;
  x11_forwarding: Switch;
  permit_tty: Switch;
  user_rc: Switch;
  tcp_forwarding: Switch | "local" | "remote";
  streamlocal_forwarding: Switch | "local" | "remote";
  gateway_ports: Switch | "clientspecified";
  force_command: "internal-sftp" | "other" | "none" | null;
}

export type AccessMethod =
  | "publickey"
  | "password"
  | "keyboard-interactive"
  | "keyboard-interactive:pam"
  | "keyboard-interactive:bsdauth"
  | "hostbased"
  | "gssapi-with-mic"
  | "none";

export type LoginRuleEvidence = "absent" | "match" | "no_match" | "unknown" | "configured";

export interface LoginRulesEvidence {
  allow_users: LoginRuleEvidence;
  deny_users: LoginRuleEvidence;
  allow_groups: LoginRuleEvidence;
  deny_groups: LoginRuleEvidence;
}

export interface AccessPolicyDetails {
  source: "sshd_t" | "sshd_g" | "sshd_global";
  use_pam: Switch;
  empty_passwords: Switch;
  strict_modes: Switch;
  hostbased?: Switch;
  gssapi?: Switch;
  principals_file: boolean | null;
  principals_command: boolean | null;
  revoked_keys: boolean | null;
  standard_keys: boolean | null;
  chains: AccessMethod[][] | null;
  restrictions?: AccessRestrictions | null;
  login_rules?: LoginRulesEvidence;
}

export interface AccessPolicy {
  password: Switch;
  keyboard: Switch;
  root: "yes" | "no" | "prohibit-password" | "forced-commands-only" | null;
  pubkey: Switch;
  methods: "any" | "configured" | null;
  authorized_file: "standard" | "other" | "none" | null;
  keys_command: boolean | null;
  ca: boolean | null;
  details?: AccessPolicyDetails | null;
}

export type LoginQuality = "read" | "limited" | "partial" | "unavailable";
export type LoginSummary = { count: number | null; quality: LoginQuality | "legacy" };

export interface LoginRecord {
  tty: string;
  source: string | null;
  time: string;
  history?: {
    utc_offset: string;
    status: "ended" | "still_logged_in" | "unknown";
    end_time: string | null;
    end_utc_offset: string | null;
  };
}

export type JournalHours = 1 | 24 | 168;
export type JournalStatus = "read" | "partial" | "limited" | "unavailable" | "timeout" | "unsafe" | "invalid";
export type JournalOutcome = "accepted" | "failed" | "partial";

export interface SshJournalEvent {
  time_us: number;
  outcome: JournalOutcome;
  method: Exclude<AccessMethod, "keyboard-interactive:bsdauth">;
  source: string;
  port: number;
  fingerprint: string | null;
}

export interface SshJournal {
  hours: JournalHours;
  end_s: number | null;
  status: JournalStatus;
  events: SshJournalEvent[];
}

export interface JournalSummary {
  hours: JournalHours;
  status: JournalStatus;
  accepted: number;
  failed: number;
  partial: number;
}

export type RootPolicyValue = "yes" | "no" | "prohibit-password" | "forced-commands-only";

export type PolicyProbe = "no_host_keys" | "unsupported" | "denied" | "missing" |
  "timeout" | "limit" | "failed" | "invalid_output" | "dns" | "ok";

export type PolicyFileEvidence =
  | { status: "unreadable" | "unsafe" | "too_large" | "invalid" }
  | { status: "read"; include: boolean; match_block: boolean;
      password: Switch; keyboard: Switch; pubkey: Switch; root: RootPolicyValue | null };

export interface PolicyGapEvidence {
  reason: "uid_zero" | "invalid_context" | "probe";
  test: PolicyProbe | null;
  contextual: PolicyProbe | null;
  global: PolicyProbe | null;
  file: PolicyFileEvidence | null;
}

export type RootPolicyResult =
  | { source: "sshd_t" | "sshd_g"; permit_root_login: RootPolicyValue }
  | { source: "unavailable"; permit_root_login: null };

export type SudoPolicy =
  | "manual" | "manual_unavailable"
  | "ok" | "not_needed" | "uid_zero" | "invalid_context" | "skipped"
  | "unsafe" | "missing" | "password_required" | "denied" | "timeout"
  | "limit" | "invalid_output" | "dns" | "failed";

export type AddressProbe =
  | { status: "ok"; address: "192.0.2.1" | "2001:db8::1"; policy: AccessPolicy }
  | { status: "no_context" | "unavailable" | "limit" | "dns" | "invalid_output" | "timeout" | "unsafe" };

export type KeyFileState = "ok" | "missing" | "unavailable" | "partial";

export interface KeyLine {
  fingerprint: string;
  algorithm: string;
  line: number;
  restricted: boolean;
  options?: string[] | null;
}

export interface ExtraKeyFile {
  path: string;
  state: KeyFileState;
  keys: KeyLine[];
}

export interface ExtraKeys {
  files: ExtraKeyFile[];
  skipped: boolean;
}

export type AccountReadStatus = "read" | "partial" | "unavailable";

export interface LocalAccount {
  name: string;
  uid: number;
  gid: number;
  primary_group: string | null;
  groups: string[];
  home: string | null;
  shell: string | null;
}

export interface LocalAccountEvidence {
  status: AccountReadStatus;
  groups_status: AccountReadStatus;
  users: LocalAccount[];
}

export interface SessionGroups {
  complete: boolean;
  gid_zero: boolean;
  count: number;
}

export interface PrivilegeSummary {
  complete: boolean | null;
  gid_zero: boolean | null;
  admin_group: boolean;
  docker_group: boolean;
  root_group: boolean;
}

export interface SessionGroupChanges {
  previous_ms: number;
  previous_uid: number;
  previous_complete: boolean;
  previous_gid_zero: boolean;
  added: string[];
  removed: string[];
}

export interface MatrixGroupChanges {
  previous_ms: number;
  uid_changed: boolean;
  previous_complete: boolean;
  gid_zero_changed: boolean;
  added_count: number;
  removed_count: number;
}

export interface AccessReport {
  user: string;
  uid: number;
  groups: string[];
  session_groups?: SessionGroups;
  keys_state: KeyFileState;
  keys: KeyLine[];
  extra_keys?: ExtraKeys;
  accounts?: LocalAccountEvidence;
  file_mode: string | null;
  dir_mode: string | null;
  file_owner_ok: boolean | null;
  dir_owner_ok: boolean | null;
  home_mode?: string | null;
  home_owner_ok?: boolean | null;
  policy: AccessPolicy | null;
  policy_gap?: PolicyGapEvidence;
  root_policy?: RootPolicyResult;
  sudo_policy?: SudoPolicy;
  address_probe?: AddressProbe;
  sessions: LoginRecord[] | null;
  recent: LoginRecord[] | null;
  login_quality?: { who: LoginQuality; last: LoginQuality } | null;
  ssh_journal?: SshJournal;
}

export interface AuditSummary {
  checked_ms: number;
  sudo_policy?: SudoPolicy | null;
  has_policy: boolean;
  uid: number;
}

export interface ReportSelection {
  previous: { report: AccessReport; checked_ms: number; scan_key: string | null } | null;
  selected: AccessAudit;
}

export interface AccessAudit {
  history?: AuditSummary[];
  // Local profile identity at scan/load time, separate from the server and host key.
  profile_key_fingerprint?: string | null;
  report: AccessReport;
  stored: boolean;
  checked_ms: number;
  previous_ms: number | null;
  added: string[];
  removed: string[];
  coverage_lost: boolean;
  comparable: boolean;
  comparison?: AccessComparison | null;
  option_changes?: KeyOptionChange[] | null;
  group_changes?: SessionGroupChanges;
}

export interface KeyOptionChange {
  fingerprint: string;
  before: string[][];
  after: string[][];
}

export type AccessField =
  | "home_mode" | "dir_mode" | "file_mode"
  | "home_owner_ok" | "dir_owner_ok" | "file_owner_ok"
  | Exclude<keyof AccessPolicy, "details">
  | Exclude<keyof AccessPolicyDetails, "source" | "chains" | "restrictions" | "login_rules">
  | Exclude<keyof AccessRestrictions, "context_id">
  | keyof LoginRulesEvidence;

export interface AccessChange {
  field: AccessField;
  before: string;
  after: string | null;
  previous_ms: number;
}

export interface AccessComparison {
  policy_scope: "context" | "global" | "unavailable" | "legacy";
  policy_status: "initial" | "compared" | "different_context" | "unavailable" | "legacy";
  policy_lost?: boolean;
  changes: AccessChange[];
}

export interface AccessSnapshot extends Omit<AccessAudit, "report" | "previous_ms" | "group_changes" | "profile_key_fingerprint"> {
  report: Omit<AccessReport, "sessions" | "recent" | "groups" | "session_groups" | "login_quality" | "ssh_journal">;
  login_summary?: { who: LoginSummary; last: LoginSummary };
  journal_summary?: JournalSummary;
  privilege_summary?: PrivilegeSummary;
  group_changes?: MatrixGroupChanges;
}

export interface MatrixRow {
  id: string;
  alias: string;
  host: string;
  user: string;
  port: number;
  name: string;
  state: "untrusted" | "unsupported" | "unchecked" | "available";
  snapshot: AccessSnapshot | null;
}

export interface WatchedFingerprint {
  fingerprint: string;
  added_ms: number;
}

export interface AccessMatrix {
  storage: "empty" | "protected" | "unavailable" | "conflict";
  revision: string;
  rows: MatrixRow[];
  watched?: WatchedFingerprint[];
  has_snapshots?: boolean;
}

export interface WatchedUpdate {
  revision: string;
  storage: "protected" | "empty";
  watched: WatchedFingerprint[];
  has_snapshots: boolean;
}

export const accessMatrix = () => invoke<AccessMatrix>("access_matrix");
export const updateWatchedFingerprint = (revision: string, fingerprint: string, add: boolean) =>
  invoke<WatchedUpdate>("update_watched_fingerprint", { revision, fingerprint, add });
export const clearAccessAudits = (revision: string) =>
  invoke<void>("clear_access_audits", { revision });

export const prepareAccessAudit = (
  shown: ServerProfile, checkRoot = false, checkSudo = false, checkAccounts = false,
  compareAddress = false, compareAddressSudo = false, journalHours?: JournalHours, manualPolicy?: string,
) => invoke<string>("prepare_access_audit", {
  shown, checkRoot, checkSudo, checkAccounts, compareAddress, compareAddressSudo,
  ...(journalHours === undefined ? {} : { journalHours }),
  ...(manualPolicy ? { manualPolicy } : {}),
});
export const auditAccess = (shown: ServerProfile, ticket: string) =>
  invoke<AccessAudit>("audit_access", { shown, ticket });
export const lastAccessAudit = (shown: ServerProfile) =>
  invoke<AccessAudit | null>("last_access_audit", { shown });
export const cancelAccessAudit = (shown: ServerProfile, ticket: string) =>
  invoke<void>("cancel_access_audit", { shown, ticket });

export type ExportFormat = "markdown" | "json";
export interface ReportQuery {
  shown: ServerProfile;
  checked: number;
  before: number | null;
}
export interface ExportPreview {
  text: string;
  revision: string;
}
export const openAccessReport = (query: ReportQuery) =>
  invoke<ReportSelection>("open_access_report", { ...query });
export const previewAccessReport = (query: ReportQuery, format: ExportFormat, full: boolean, language: Language) =>
  invoke<ExportPreview>("preview_access_report", { ...query, format, full, language });
export const exportAccessReport = (query: ReportQuery, format: ExportFormat, full: boolean, revision: string, language: Language) =>
  invoke<string>("export_access_report", { ...query, format, full, revision, language });
