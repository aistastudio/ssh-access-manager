import { invoke } from "@tauri-apps/api/core";
import { t } from "../i18n";

/** Команды доступны только внутри настольного приложения. */
function ensureDesktop(): void {
  if (typeof window === "undefined" || !("__TAURI_INTERNALS__" in window)) {
    throw new Error(t("keygen.desktopOnly"));
  }
}

export type KeyAlgorithm = "Ed25519" | "Rsa3072" | "Rsa4096" | "EcdsaP256" | "Fido2";
export type PassphraseMode = "Prompt" | "WithoutPassphrase";
export type TaskState = "Waiting" | "Staged" | "Failed" | "Published";

export interface KeygenRequest {
  algorithm: KeyAlgorithm;
  comment: string;
  target_base: string;
  passphrase_mode: PassphraseMode;
  acknowledged_no_passphrase_risk: boolean;
}

export interface PreflightIssue {
  level: "Blocking" | "Warning";
  code: string;
  message: string;
}

export interface PreflightReport {
  issues: PreflightIssue[];
  filesystem: "Local" | "Network" | "Synced";
}

export interface KeygenPlan {
  algorithm: KeyAlgorithm;
  key_type: string;
  comment: string;
  private_path: string;
  public_path: string;
  staging_dir: string;
  args: string[];
  preflight: PreflightReport;
}

export interface GeneratedPair {
  private_path: string;
  public_path: string;
  key_type: string;
  fingerprint: string;
  comment: string | null;
  private_mode: number;
  public_mode: number;
}

export interface TerminalTask {
  id: string;
  state: TaskState;
  private_path: string;
  public_path: string;
  staging_dir: string;
  status_file: string;
  log_file: string;
  error: string | null;
}

export function planKeygen(request: KeygenRequest): Promise<KeygenPlan> {
  ensureDesktop();
  return invoke<KeygenPlan>("plan_keygen", { request });
}

export function generateWithoutPassphrase(request: KeygenRequest): Promise<GeneratedPair> {
  ensureDesktop();
  return invoke<GeneratedPair>("generate_key_without_passphrase", { request });
}

export function startInTerminal(request: KeygenRequest): Promise<TerminalTask> {
  ensureDesktop();
  return invoke<TerminalTask>("start_keygen_in_terminal", { request });
}

export function checkTask(id: string): Promise<TerminalTask> {
  ensureDesktop();
  return invoke<TerminalTask>("check_keygen_task", { id });
}

export function publishTask(id: string): Promise<GeneratedPair> {
  ensureDesktop();
  return invoke<GeneratedPair>("publish_keygen_task", { id });
}

export function cancelTask(id: string): Promise<void> {
  ensureDesktop();
  return invoke<void>("cancel_keygen_task", { id });
}
