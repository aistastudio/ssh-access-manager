import { invoke } from "@tauri-apps/api/core";
import type { Language, MessageKey } from "../i18n";
import ru from "../locales/ru.json" with { type: "json" };
import type { ServerProfile } from "./connect";

export interface AccessPreview {
  plan_id: string | null;
  digest: string | null;
  created_at_ms: number;
  expires_at_ms: number | null;
  host: string;
  port: number;
  user: string;
  host_fingerprint: string;
  key_fingerprint: string;
  source: string;
  already_present: boolean;
  create_directory: boolean;
  create_file: boolean;
  separator: boolean;
  before: string | null;
  proposed: string;
  script: string;
}

export type AccessPreviewChange =
  "source" | "policy" | "authorization" | "home" | ".ssh" | "content" | "metadata" | "identity";

export interface AccessPreviewReview {
  conflict: boolean;
  current: string | null;
  changed: AccessPreviewChange[];
  backup_checked_at_ms: number | null;
}

export interface AccessPreviewRef {
  planId: string;
  digest: string;
}

export interface PreviewBackup {
  profile: ServerProfile;
  fingerprint: string;
  encrypted: boolean;
}

export interface PreviewBackupCheck {
  checked_at_ms: number;
  fingerprint: string;
  use_agent: boolean;
}

export const prepareAccessPreview = (shown: ServerProfile, privatePath: string, keyFingerprint: string, revision: number) =>
  invoke<AccessPreview>("prepare_access_preview", { shown, privatePath, keyFingerprint, revision });

function isCheckTime(value: unknown): value is number {
  return typeof value === "number" && Number.isSafeInteger(value) && value > 0 && Number.isFinite(new Date(value).getTime());
}

export async function recheckAccessPreview(
  { planId, digest }: AccessPreviewRef, host: string, revision: number, language: Language, backupRequestId: string | null,
) {
  const result = await invoke<AccessPreviewReview | null>("recheck_access_preview", { planId, digest, host, revision, language, backupRequestId });
  if (result === null) return null;
  return {
    ...result,
    backup_checked_at_ms: backupRequestId && isCheckTime(result.backup_checked_at_ms)
      ? result.backup_checked_at_ms
      : null,
  };
}

export const cancelAccessPreview = (plan: AccessPreviewRef) =>
  invoke<void>("cancel_access_preview", { ...plan });

export const listPreviewBackups = (plan: AccessPreviewRef, revision: number) =>
  invoke<PreviewBackup[]>("list_preview_backups", { ...plan, revision });

export async function verifyPreviewBackup(
  plan: AccessPreviewRef, revision: number, backup: PreviewBackup, requestId: string, useAgent: boolean,
) {
  if (useAgent !== backup.encrypted) throw { code: "SelectedMethodMismatch" };
  const result = await invoke<PreviewBackupCheck>("verify_preview_backup", {
    ...plan, revision, shown: backup.profile, fingerprint: backup.fingerprint, requestId, useAgent,
  });
  if (!result) throw { code: "ResultUnknown" };
  if (result.fingerprint !== backup.fingerprint) throw { code: "SelectedKeyMismatch" };
  if (result.use_agent !== useAgent) throw { code: "SelectedMethodMismatch" };
  if (!isCheckTime(result.checked_at_ms)) throw { code: "ResultUnknown" };
  return result;
}

export const cancelPreviewBackup = (requestId: string) =>
  invoke<void>("cancel_preview_backup", { requestId });

const backupFailures = {
  KeyLocked: "ipc.message.accessPreview.backupKeyLocked",
  AgentUnavailable: "accessReceipts.loginAgentUnavailable",
  AgentKeyMissing: "accessReceipts.loginAgentKeyMissing",
  AgentSignFailed: "accessReceipts.loginAgentSignFailed",
  AuthRejected: "ipc.message.receiptAuth.signInRejected",
  PartialCoverage: "ipc.message.receiptAuth.additionalAuthentication",
  ResultUnknown: "ipc.message.receiptAuth.resultUnknown",
  Unsupported: "accessReceipts.loginKeyUnsupported",
  InvalidInput: "accessPreview.backupSelectionChanged",
  SelectedKeyMismatch: "accessPreview.backupKeyMismatch",
  SelectedMethodMismatch: "accessPreview.backupMethodMismatch",
} as const satisfies Record<string, MessageKey>;

const backupWireFailures = [
  "ipc.message.accessPreview.backupBusy",
  "ipc.message.accessPreview.backupCancelled",
  "ipc.message.accessPreview.backupIneligible",
  "ipc.message.an.audit.is.already.running.for.this.host.or.the.concurrent.audit.limit",
  "ipc.message.receiptAuth.connectionFailed",
  "ipc.message.could.not.save.this.attempt.in.the.connection.log.launch.blocked.check.p",
] as const satisfies readonly MessageKey[];

export function previewBackupFailure(cause: unknown): MessageKey {
  const { code, message } = typeof cause === "object" && cause
    ? cause as { code?: unknown; message?: unknown }
    : { code: undefined, message: cause };
  const wireFailure = backupWireFailures.find((key) => ru[key] === message);
  if (wireFailure) return wireFailure;
  return typeof code === "string" && Object.hasOwn(backupFailures, code)
    ? backupFailures[code as keyof typeof backupFailures]
    : "accessPreview.backupFailed";
}
