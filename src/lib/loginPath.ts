import type { AccessSnapshot, KeyLine } from "./audit";
import { assessPermissions } from "./auditFindings.ts";
import { keyAccess } from "./keyAccess.ts";
import { loginRulesStatus } from "./loginRules.ts";

export type LoginPathStatus = "blocked" | "unknown" | "conditional" | "clear";
export type LoginPathCheck = "scope" | "rules" | "method" | "source" | "keys" | "permissions" | "revocation";
export type LoginPathReason =
  | "account" | "global" | "root" | "missing"
  | "denied" | "matched" | "absent" | "rulesUnknown"
  | "disabled" | "absentMethod" | "blockedMethod" | "additional" | "repeated" | "single" | "methodUnknown"
  | "included" | "excluded" | "sourceUnknown"
  | "missingFile" | "empty" | "caOnly" | "partial" | "unavailable" | "optionsUnknown" | "options" | "plain"
  | "unsafe" | "permissionsUnknown" | "safe"
  | "revokedList" | "revocationUnknown" | "noList";

interface LoginPathStep {
  check: LoginPathCheck;
  reason: LoginPathReason;
  state: LoginPathStatus;
}

export interface LoginPath {
  status: LoginPathStatus;
  steps: LoginPathStep[];
}

type KeyLineKind = "plain" | "options" | "optionsUnknown" | "ca" | "certificate";

export interface FingerprintPath extends LoginPath {
  lines: { line: number; kind: KeyLineKind }[];
}

// The same fields are present in live reports and in saved matrix snapshots.
export type LoginPathReport = AccessSnapshot["report"];

function scope(report: LoginPathReport): LoginPathReason {
  const details = report.policy?.details;
  if (report.uid === 0) return "root";
  if (report.uid > 0) {
    if (details?.source === "sshd_global") return "global";
    if ((details?.source === "sshd_t" || details?.source === "sshd_g") && details.restrictions?.context_id) return "account";
  }
  return "missing";
}

function lineKind(line: KeyLine): KeyLineKind {
  if (line.algorithm.endsWith("-cert-v01@openssh.com")) return "certificate";
  const options = line.options ?? (line.restricted ? null : []);
  if (options === null) return "optionsUnknown";
  if (options.includes("cert-authority")) return "ca";
  return options.length ? "options" : "plain";
}

function keysStep(report: LoginPathReport, kinds: ReadonlySet<KeyLineKind>): LoginPathStep {
  const check = "keys";
  if (report.keys_state === "missing") return { check, reason: "missingFile", state: "blocked" };
  if (report.keys_state === "unavailable") return { check, reason: "unavailable", state: "unknown" };
  if (report.keys_state === "partial") return { check, reason: "partial", state: "unknown" };
  if (!kinds.size) return { check, reason: "empty", state: "blocked" };
  if (kinds.has("plain")) return { check, reason: "plain", state: "clear" };
  if (kinds.has("optionsUnknown")) return { check, reason: "optionsUnknown", state: "unknown" };
  if (kinds.has("options")) return { check, reason: "options", state: "conditional" };
  return { check, reason: "caOnly", state: "blocked" };
}

function permissionsStep(report: LoginPathReport, account: boolean): LoginPathStep {
  const check = "permissions";
  const { risky, unknown } = assessPermissions(report);
  if (risky.length) return { check, reason: "unsafe", state: "unknown" };
  const strictModes = account ? report.policy?.details?.strict_modes : null;
  if (unknown || (strictModes !== "yes" && strictModes !== "no")) {
    return { check, reason: "permissionsUnknown", state: "unknown" };
  }
  return { check, reason: "safe", state: "clear" };
}

// Explain the observed ordinary-key path through this account's standard file.
export function loginPath(report: LoginPathReport): LoginPath {
  const kinds = new Set<KeyLineKind>();
  for (const key of report.keys) kinds.add(lineKind(key));
  return assessPath(report, kinds);
}

// Evaluate the same path for the exact observed fingerprint, including duplicate lines.
export function fingerprintPath(report: LoginPathReport, fingerprint: string): FingerprintPath | null {
  const lines: FingerprintPath["lines"] = [];
  const kinds = new Set<KeyLineKind>();
  for (const key of report.keys) {
    if (key.fingerprint !== fingerprint) continue;
    const kind = lineKind(key);
    lines.push({ line: key.line, kind });
    kinds.add(kind);
  }
  if (!lines.length) return null;
  return { ...assessPath(report, kinds), lines };
}

function assessPath(report: LoginPathReport, kinds: ReadonlySet<KeyLineKind>): LoginPath {
  const context = scope(report);
  const account = context === "account";
  const rules = account ? loginRulesStatus(report) : "unknown";
  const access = account ? keyAccess(report) : null;
  const revoked = account ? report.policy?.details?.revoked_keys : null;

  const steps: LoginPathStep[] = [
    { check: "scope", reason: context, state: account ? "clear" : "unknown" },
    { check: "rules", reason: rules === "blocked" ? "denied" : rules === "matched" || rules === "absent" ? rules : "rulesUnknown",
      state: rules === "blocked" ? "blocked" : rules === "matched" || rules === "absent" ? "clear" : "unknown" },
    { check: "method", ...methodStep(access) },
    { check: "source", reason: access?.source === "included" || access?.source === "excluded" ? access.source : "sourceUnknown",
      state: access?.source === "included" ? "clear" : access?.source === "excluded" ? "blocked" : "unknown" },
    keysStep(report, kinds),
    permissionsStep(report, account),
    { check: "revocation", reason: revoked === true ? "revokedList" : revoked === false ? "noList" : "revocationUnknown",
      state: revoked === false ? "clear" : "unknown" },
  ];
  const priority: LoginPathStatus[] = ["blocked", "unknown", "conditional", "clear"];
  const status = account ? priority.find((state) => steps.some((step) => step.state === state)) ?? "unknown" : "unknown";
  return { status, steps };
}

function methodStep(access: ReturnType<typeof keyAccess> | null): Omit<LoginPathStep, "check"> {
  switch (access?.method) {
    case "disabled": return { reason: "disabled", state: "blocked" };
    case "absent": return { reason: "absentMethod", state: "blocked" };
    case "blocked": return { reason: "blockedMethod", state: "blocked" };
    case "additional": return { reason: access.repeated ? "repeated" : "additional", state: "conditional" };
    case "single": return { reason: "single", state: "clear" };
    default: return { reason: "methodUnknown", state: "unknown" };
  }
}
