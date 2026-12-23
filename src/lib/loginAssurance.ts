import type { AccessAudit, AccessPolicy, KeyLine } from "./audit";
import { assessPermissions } from "./auditFindings.ts";
import { authenticationPaths, isInteractive } from "./authMethods.ts";
import { extraCoverage } from "./keyFiles.ts";
import { loginRulesStatus } from "./loginRules.ts";
import { isWatchedFingerprint } from "./watchedFingerprints.ts";

type Paths = ReturnType<typeof authenticationPaths>;

// PasswordAuthentication alone does not cover keyboard-interactive prompts.
// Distinguish an enabled standalone method from a factor in a longer chain.
function passwordStatus(policy: AccessPolicy, paths: Paths) {
  if (policy.password === "no" && policy.keyboard === "no") return "off";
  if (!paths) return "unknown";
  const possible = paths.filter(path => path.state !== "disabled");
  const password = possible.filter(path => path.chain.includes("password"));
  if (password.some(path => path.state === "enabled" && path.chain.length === 1)) return "allowed";
  if (possible.some(path => path.chain.some(isInteractive))) return "interactive";
  if (password.some(path => path.state === "unknown")) return "unknown";
  if (password.length) return "factor";
  return policy.methods === "configured" && possible.length ? "excluded" : "unknown";
}

function configuredKeys({ report }: AccessAudit, policy: AccessPolicy): KeyLine[] | undefined {
  const standard = policy.details?.standard_keys;
  if (standard == null || !policy.authorized_file || policy.authorized_file === "none") return;
  if (policy.authorized_file === "standard" && !standard) return;
  const keys: KeyLine[] = [];
  if (standard) {
    if (report.keys_state !== "ok" && report.keys_state !== "missing") return;
    keys.push(...report.keys);
  }
  if (policy.authorized_file === "other") {
    if (!report.extra_keys || extraCoverage(report) !== "complete") return;
    for (const file of report.extra_keys.files) keys.push(...file.keys);
  }
  return keys;
}

// A positive result is scoped to the effective sshd configuration for this
// account and connection. It is never a statement about every user on the host.
function onlyProfileKey(audit: AccessAudit, policy: AccessPolicy, paths: Paths) {
  const { report, profile_key_fingerprint: fp } = audit;
  const details = policy.details;
  if (!details || !paths) return "methods";
  const possible = paths.filter(path => path.state !== "disabled");
  if (possible.some(path => path.state === "enabled" && !path.chain.includes("publickey"))) return "alternative";
  if (policy.methods === "any") {
    if (details.hostbased === "yes" || details.gssapi === "yes") return "alternative";
    if (details.hostbased !== "no" || details.gssapi !== "no" || details.empty_passwords !== "no") return "methods";
  }
  if (possible.some(path => path.state === "unknown")) return "methods";
  if (!possible.some(path => path.chain.length === 1 && path.chain[0] === "publickey"))
    return possible.length ? "additional" : "methods";
  if (possible.some(path => path.chain.length > 1)) return "mixed";
  if (policy.keys_command !== false || policy.ca !== false) return "external";
  if (!fp || !isWatchedFingerprint(fp)) return "identity";

  const keys = configuredKeys(audit, policy);
  if (!keys) return "coverage";
  if (keys.some(key => key.options?.includes("cert-authority") || key.algorithm.endsWith("-cert-v01@openssh.com")))
    return "certificates";
  if (!keys.some(key => key.fingerprint === fp)) return "missing";
  if (keys.some(key => key.fingerprint !== fp)) return "others";
  if (!keys.some(key => !key.restricted) || keys.some(key => key.restricted && key.options == null))
    return "options";
  const rules = loginRulesStatus(report);
  if (rules !== "absent" && rules !== "matched") return "rules";
  if (details.revoked_keys !== false) return "revocation";
  if (details.standard_keys && report.keys_state === "ok") {
    const permissions = assessPermissions(report);
    if (permissions.unknown || permissions.risky.length) return "permissions";
  }
  return "only";
}

export function loginAssurance(audit: AccessAudit) {
  const { uid, policy, policy_gap } = audit.report;
  const details = policy?.details;
  if (!Number.isInteger(uid) || uid <= 0 || !policy || policy_gap || !details ||
      (details.source !== "sshd_t" && details.source !== "sshd_g") ||
      !/^[a-f0-9]{64}$/.test(details.restrictions?.context_id ?? "")) {
    return { password: "unknown", key: "unknown" } as const;
  }
  const paths = authenticationPaths(policy);
  return { password: passwordStatus(policy, paths), key: onlyProfileKey(audit, policy, paths) } as const;
}
