import type { MessageKey } from "../i18n";
import type { KeyEntry } from "./keys";

export interface ProtectionFinding {
  code: string;
  label: MessageKey;
}

export function keyProtection(entry: KeyEntry) {
  const fileMode = entry.mode ?? 0;
  const directoryMode = entry.directory_mode ?? 0;
  const readRisk = entry.is_private_file && Boolean(fileMode & 0o044);
  const fileWrite = Boolean(fileMode & 0o022);
  const directoryWrite = Boolean(directoryMode & 0o022);
  const findings: ProtectionFinding[] = [];
  function add(condition: boolean, code: string, label: MessageKey) {
    if (condition) findings.push({ code, label });
  }
  add(readRisk, "read", "protection.read");
  add(fileWrite, "write", "protection.write");
  add(directoryWrite, "directoryWrite", "protection.directoryWrite");
  add(entry.owner_is_current_user === false, "owner", "protection.owner");
  add(entry.directory_owner_is_current_user === false, "directoryOwner", "protection.directoryOwner");
  add((entry.hard_links ?? 0) > 1, "hardLinks", "protection.hardLinks");
  add(entry.is_private_file && entry.encrypted === false, "unencrypted", "protection.unencrypted");
  add(entry.is_private_file && Boolean(fileMode & 0o011), "privateBits", "protection.privateBits");
  const unknown = entry.mode == null || entry.directory_mode == null ||
    entry.owner_is_current_user == null || entry.directory_owner_is_current_user == null ||
    entry.hard_links == null || (entry.is_private_file && entry.encrypted == null);
  return {
    readRisk,
    writeRisk: fileWrite || directoryWrite,
    attention: findings.length > 0,
    unknown,
    findings,
  };
}
