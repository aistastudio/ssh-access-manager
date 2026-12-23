import type { MessageKey } from "../i18n";
import type { AccessSnapshot } from "./audit";
import type { KeyEntry } from "./keys";
import { assessPermissions } from "./auditFindings.ts";
import { keyProtection } from "./keyProtection.ts";

export type LocalFlags = {
  publicFile: boolean; privateFile: boolean; verified: boolean; invalid: boolean;
  copies: number; attention: number; unknown: number;
  findings: Map<MessageKey, number>;
  privateRead: number; unencrypted: number; privateUnknown: boolean;
};
export type LocalIndex = Map<string, LocalFlags>;

export function localIndex(entries: KeyEntry[]): LocalIndex {
  const result: LocalIndex = new Map();
  for (const item of entries) {
    if (!item.fingerprint) continue;
    const flags = result.get(item.fingerprint) ?? {
      publicFile: false, privateFile: false, verified: false, invalid: false,
      copies: 0, attention: 0, unknown: 0, findings: new Map<MessageKey, number>(),
      privateRead: 0, unencrypted: 0, privateUnknown: false,
    };
    const confirmedPrivate = item.is_private_file && (item.link_status === "VerifiedPair" || item.link_status === "PrivateOnly");
    if (item.is_private_file) {
      if (confirmedPrivate) flags.privateFile = true;
    } else flags.publicFile = true;
    if (item.link_status === "VerifiedPair") flags.verified = true;
    if (item.link_status === "InvalidPair" || item.link_status === "PairedByName") flags.invalid = true;
    if (!item.is_private_file || confirmedPrivate) {
      const protection = keyProtection(item);
      flags.copies++;
      if (protection.attention) flags.attention++;
      if (protection.unknown) flags.unknown++;
      for (const { label } of protection.findings) {
        flags.findings.set(label, (flags.findings.get(label) ?? 0) + 1);
      }
      if (confirmedPrivate) {
        if (protection.readRisk) flags.privateRead++;
        if (item.encrypted === false) flags.unencrypted++;
        if (protection.unknown) flags.privateUnknown = true;
      }
    }
    result.set(item.fingerprint, flags);
  }
  for (const flags of result.values()) {
    flags.privateUnknown ||= !flags.privateFile || flags.invalid;
  }
  return result;
}

export type ServerRisk = {
  tamper: boolean;
  incomplete: boolean;
  paths: { path: string; mode: string | null; owner: boolean | null; groupWrite: boolean; otherWrite: boolean }[];
};

export function serverRisk(report: AccessSnapshot["report"]): ServerRisk {
  const { paths, risky, unknown } = assessPermissions(report);
  return {
    tamper: risky.length > 0,
    incomplete: unknown,
    paths: paths.map((path) => {
      const mode = path.mode === null ? 0 : Number.parseInt(path.mode, 8);
      return { ...path, groupWrite: Boolean(mode & 0o020), otherWrite: Boolean(mode & 0o002) };
    }),
  };
}
