import type { AccessMethod, AccessPolicy, AccessSnapshot } from "./audit";
import type { MessageKey } from "../i18n";
import { authenticationPaths, authMethods, isInteractive, isPamInteractive } from "./authMethods.ts";
export { chainState } from "./authMethods.ts";

type Report = AccessSnapshot["report"];
export type FindingLevel = "attention" | "unknown" | "info";
export interface AuditFinding {
  label: MessageKey;
  level: FindingLevel;
}

export function assessPermissions(report: Report) {
  const paths = [
    { path: "~", mode: report.home_mode ?? null, owner: report.home_owner_ok ?? null },
    { path: "~/.ssh", mode: report.dir_mode, owner: report.dir_owner_ok },
    { path: "~/.ssh/authorized_keys", mode: report.file_mode, owner: report.file_owner_ok },
  ];
  const risky = paths.filter(({ mode, owner }) =>
    owner === false || (mode !== null && (Number.parseInt(mode, 8) & 0o022) !== 0),
  );
  const unknown = report.keys_state === "unavailable" ||
    paths.some(({ mode, owner }) => mode === null || owner === null);
  return { paths, risky, unknown };
}

function followsKey(chain: AccessMethod[], matches: (method: AccessMethod) => boolean) {
  const first = chain.findIndex(matches);
  return first >= 0 && chain.slice(0, first).includes("publickey");
}

function authenticationFindings(policy: AccessPolicy, assessment: ReturnType<typeof authMethods>): AuditFinding[] {
  const findings: AuditFinding[] = [];
  const paths = authenticationPaths(policy);
  const possible = paths?.filter(({ state }) => state !== "disabled") ?? [];
  const passwordPaths = possible.filter(({ chain }) => chain.includes("password"));
  const enabledPasswords = passwordPaths.filter(({ state }) => state === "enabled");
  const interactivePaths = possible.filter(({ chain }) => chain.some(isInteractive));
  if (assessment.passwordAlone) {
    findings.push({ level: "attention", label: "audit.finding.passwordOnly" });
  } else if (passwordPaths.some(({ chain }) => chain.length === 1)) {
    findings.push({ level: "unknown", label: "audit.finding.passwordOnlyUnknown" });
  }
  if (enabledPasswords.some(({ chain }) => followsKey(chain, (method) => method === "password"))) {
    findings.push({ level: "info", label: "audit.finding.passwordAfterKey" });
  }
  if (enabledPasswords.some(({ chain }) => chain.length > 1 && !followsKey(chain, (method) => method === "password"))) {
    findings.push({ level: "info", label: "audit.finding.passwordSequence" });
  }
  if (!paths && policy.password === "yes") {
    findings.push({ level: "unknown", label: "audit.finding.passwordOrderUnknown" });
  }
  if (assessment.pamPossible) {
    const pamPaths = interactivePaths.filter(({ chain }) => chain.some(isPamInteractive));
    const afterKey = pamPaths.every(({ chain }) => followsKey(chain, isPamInteractive));
    findings.push({ level: "unknown", label: afterKey ? "audit.finding.pamAfterKey" : "audit.finding.pamPossible" });
  }
  // Even if PAM requires a preceding key, another interactive device may be
  // possible without one, including within the same configured sequence.
  const otherInteractive = (method: AccessMethod) => isInteractive(method) &&
    (!assessment.pamPossible || !isPamInteractive(method));
  const otherPaths = interactivePaths.filter(({ chain }) => chain.some(otherInteractive));
  if (otherPaths.length) {
    const afterKey = otherPaths.every(({ chain }) => followsKey(chain, otherInteractive));
    findings.push({ level: "unknown", label: afterKey ? "audit.finding.interactiveAfterKey" : "audit.finding.interactivePossible" });
  }
  if (policy.password === "no" && policy.keyboard === "no") {
    findings.push({ level: "info", label: "audit.finding.passwordSwitchesOff" });
  } else if (paths && !passwordPaths.length && !interactivePaths.length) {
    findings.push({ level: "info", label: "audit.finding.passwordNoPath" });
  }
  if (!paths) findings.push({ level: "unknown", label: "audit.finding.methodsUnknown" });
  if (paths?.some(({ chain, state }) => state === "enabled" && chain.filter((method) => method === "publickey").length > 1)) {
    findings.push({ level: "info", label: "audit.finding.repeatedKey" });
  }
  if (paths?.some(({ state }) => state === "disabled") && policy.methods === "configured") {
    findings.push({ level: "unknown", label: "audit.finding.disabledMethod" });
  }
  if (paths?.some(({ state }) => state === "unknown") && policy.methods === "configured") {
    findings.push({ level: "unknown", label: "audit.finding.unknownMethod" });
  }
  return findings;
}

export function auditFindings(report: Report): AuditFinding[] {
  const findings: AuditFinding[] = [];
  const { risky, unknown } = assessPermissions(report);
  if (report.uid === 0) findings.push({ level: "attention", label: "audit.finding.privileged" });
  if (risky.length) findings.push({ level: "attention", label: "audit.finding.permissions" });
  if (unknown) findings.push({ level: "unknown", label: "audit.finding.permissionsUnknown" });
  if (report.keys_state === "partial" || report.keys_state === "unavailable") {
    findings.push({ level: "unknown", label: "audit.finding.keysIncomplete" });
  }
  if (report.keys.some((line) => line.restricted && line.options == null)) {
    findings.push({ level: "unknown", label: "options.incomplete" });
  }
  const policy = report.policy;
  const assessment = authMethods(report);
  if (assessment.scope === "global") {
    return [...findings, { level: "unknown", label: "audit.finding.globalPolicy" }];
  }
  if (!policy || assessment.scope !== "account") {
    return [...findings, { level: "unknown", label: "audit.finding.policyUnknown" }];
  }
  findings.push(...authenticationFindings(policy, assessment));
  const details = policy.details;
  if (details?.strict_modes === "no") findings.push({ level: "attention", label: "audit.finding.strictModesOff" });
  if (details?.empty_passwords === "yes") findings.push({ level: "attention", label: "audit.finding.emptyPasswords" });
  if (details?.standard_keys === false || policy.authorized_file === "none") {
    findings.push({ level: "attention", label: "audit.finding.standardExcluded" });
  } else if (policy.authorized_file === "other") {
    findings.push({
      level: "unknown",
      label: details?.standard_keys === true ? "audit.finding.mixedFiles" : "audit.finding.otherFiles",
    });
  }
  if ([policy.keys_command, policy.ca, details?.principals_file, details?.principals_command].some((value) => value === true)) {
    findings.push({ level: "unknown", label: "audit.finding.externalSources" });
  }
  const restrictions = details?.restrictions;
  const restrictionsIncomplete = !restrictions ||
    (policy.keys_command !== false && restrictions.keys_command_user == null) ||
    (details?.principals_command !== false && restrictions.principals_command_user == null) ||
    [
      restrictions.disable_forwarding, restrictions.agent_forwarding, restrictions.x11_forwarding,
      restrictions.permit_tty, restrictions.user_rc, restrictions.tcp_forwarding,
      restrictions.streamlocal_forwarding, restrictions.gateway_ports, restrictions.force_command,
    ].some((value) => value == null);
  if (assessment.incomplete || !details || restrictionsIncomplete || [policy.password, policy.keyboard, policy.root, policy.pubkey, policy.authorized_file,
    policy.keys_command, policy.ca, details.use_pam, details.empty_passwords, details.strict_modes,
    details.principals_file, details.principals_command, details.revoked_keys, details.standard_keys,
  ].some((value) => value == null)) {
    findings.push({ level: "unknown", label: "audit.finding.policyIncomplete" });
  }
  return findings;
}
