import { invoke } from "@tauri-apps/api/core";
import { getLanguage, t } from "../i18n";
import { isDesktop } from "./keys";

export interface Target {
  host: string;
  port: number;
  user: string | null;
}

export type LoginMethod =
  { kind: "existing_key"; identity_path: string } | { kind: "new_key" } | { kind: "password" };

export interface ConnectDraft {
  name: string;
  target: Target;
  method: LoginMethod;
}

export interface ConnectionPlan {
  name: string;
  alias: string;
  host: string;
  port: number;
  user: string;
  command: string;
  needs_new_key: boolean;
  uses_password: boolean;
  next_step: string;
}

export interface ServerProfile {
  id: string;
  /** Демонстрационная запись: реальные действия с ней недоступны. */
  is_demo?: boolean;
  config_source?: string | null;
  alias: string;
  name: string;
  host: string;
  port: number;
  user: string;
  method: string;
  identity_path: string | null;
  host_key_fingerprint: string | null;
  host_key_verified: boolean;
  created_at_ms: number;
  last_checked_ms: number | null;
}

export interface HostKeyObservation {
  observed: boolean;
  fingerprint: string | null;
  key_type: string | null;
  known_before: boolean;
  known_fingerprints: string[];
  trusted_fingerprint?: string | null;
  changed: boolean;
  observed_fingerprints: string[];
  scan_complete: boolean;
  note: string;
}

export function isHostKeyChanged(error: unknown): boolean {
  return typeof error === "object" && error !== null && "code" in error &&
    error.code === "HostKeyChanged";
}

function ensureDesktop(): void {
  if (!isDesktop()) {
    throw new Error(t("error.desktopOnly"));
  }
}

export async function parseTarget(address: string, port: number): Promise<Target> {
  ensureDesktop();
  return invoke<Target>("parse_target", { address, port });
}

export async function connectionPlan(draft: ConnectDraft): Promise<ConnectionPlan> {
  ensureDesktop();
  return invoke<ConnectionPlan>("connection_plan", { draft });
}

export interface Preview {
  plan_id: string;
  alias: string;
  diff: string;
  config_source: string | null;
  updating: boolean;
}
export const planChange = (
  draft: ConnectDraft | null,
  alias: string | null,
  fingerprint: string | null,
  verifyIdentity?: string,
  source?: ImportedHost["source"],
  hostKeyType?: string,
) => invoke<Preview>("plan_profile_change", { draft, alias, fingerprint, verifyIdentity, source, hostKeyType });
export const applyChange = (planId: string) =>
  invoke<ServerProfile>("apply_profile_change", { planId });
export interface ParsedConfig {
  entries: { patterns: string[]; params: { keyword: string; value: string | null }[] }[];
  risks: { detail: string }[];
}
export const importConfig = () => invoke<{ config: ParsedConfig }>("import_ssh_config");
export interface LoginKey {
  path: string;
  encrypted?: boolean | null;
  fingerprint: string;
  public_part: string | null;
}
export interface ImportedHost {
  source: { alias: string; file: string; revision: string };
  host: string;
  port: string;
  user: string;
  explicit: boolean;
  keys: LoginKey[];
  warnings: string[];
}
export const importHost = (alias: string) => invoke<ImportedHost>("import_host", { alias });

export async function listProfiles(): Promise<ServerProfile[]> {
  ensureDesktop();
  return invoke<ServerProfile[]>("list_profiles");
}

export async function observeHostKey(host: string, port: number): Promise<HostKeyObservation> {
  ensureDesktop();
  return invoke<HostKeyObservation>("observe_host_key", { host, port });
}

export async function accessRequest(
  draft: ConnectDraft,
  hostFingerprint: string | null,
): Promise<string> {
  ensureDesktop();
  return invoke<string>("access_request", { draft, hostFingerprint });
}

export async function openTerminalSsh(alias: string): Promise<void> {
  ensureDesktop();
  return invoke<void>("open_terminal_ssh", { alias });
}

export async function sshCommandFor(alias: string): Promise<string> {
  ensureDesktop();
  return invoke<string>("ssh_command_for", { alias });
}

export const verifyLogin = (alias: string) =>
  invoke<ServerProfile>("verify_profile_login", { alias });

export interface IncludePlan {
  line: string;
  insert_after_line: number;
  diff: string;
  already_included: boolean;
  standalone_recommended: boolean;
  reasons: string[];
  conflicts: string[];
}

export interface IncludePlanView {
  plan: IncludePlan;
  /** Идентификатор плана: по нему выполняется запись. */
  plan_id: string;
}

export interface HostTrust {
  status: "Unverified" | "Verified" | "Withdrawn" | "Compromised";
  fingerprint: string | null;
  source: string | null;
}

export interface ContactStep {
  name: string;
  status: string;
  detail: string;
}

export async function includePlan(): Promise<IncludePlanView> {
  ensureDesktop();
  return invoke<IncludePlanView>("include_in_main_config_plan");
}

export async function includeApply(planId: string): Promise<IncludePlanView> {
  ensureDesktop();
  return invoke<IncludePlanView>("include_in_main_config_apply", { planId });
}

export async function resolveHostAddresses(host: string, port: number): Promise<string[]> {
  ensureDesktop();
  return invoke<string[]>("resolve_host_addresses", { host, port });
}

export async function hostTrust(profile: ServerProfile): Promise<HostTrust> {
  ensureDesktop();
  return invoke<HostTrust>("host_trust", { profile });
}

export async function firstContactSteps(profile: ServerProfile): Promise<ContactStep[]> {
  ensureDesktop();
  return invoke<ContactStep[]>("first_contact_steps", { profile });
}

export interface InstallPlan {
  plan_id: string;
  digest: string;
  expires_at_ms: number;
  host_fingerprint: string;
  public_key: string;
  script: string;
  blocked: boolean;
  create_directory: boolean;
  diff: string;
  already_present: boolean;
  fingerprint: string;
  command_preview: string;
}
export interface InstallResult {
  installed: boolean;
  verified: boolean;
  fingerprint: string;
  message: string;
  profile_plan: Preview | null;
}
export const planInstallOwnKey = (shown: ServerProfile, privatePath: string, keyFingerprint: string, revision: number) =>
  invoke<InstallPlan>("plan_install_own_key", { shown, privatePath, keyFingerprint, revision, language: getLanguage() });
export const applyInstallOwnKey = (plan: InstallPlan, host: string, revision: number) =>
  invoke<InstallResult | null>("apply_install_own_key", {
    planId: plan.plan_id, digest: plan.digest, host, revision, language: getLanguage(),
  });
export const cancelInstallOwnKey = (plan: InstallPlan) =>
  invoke<void>("cancel_install_own_key", { planId: plan.plan_id, digest: plan.digest });
