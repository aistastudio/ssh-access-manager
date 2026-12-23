import type { AccessMethod, AccessPolicy, AccessPolicyDetails, AccessReport } from "./audit";
import { chainState } from "./auditFindings.ts";

type Source = "included" | "excluded" | "unknown";
type Method = "disabled" | "absent" | "blocked" | "additional" | "single" | "unknown";
type Context = "account" | "global" | "unknown";

export interface KeyAccessAssessment {
  status: "excluded" | "additional" | "single" | "unknown";
  source: Source;
  method: Method;
  context: Context;
  external: boolean;
  repeated: boolean;
}

function standardSource(policy: AccessPolicy, details: AccessPolicyDetails): Source {
  if (policy.authorized_file === "standard" && details.standard_keys === true) return "included";
  if (policy.authorized_file === "none" && details.standard_keys === false) return "excluded";
  if (policy.authorized_file === "other") {
    if (details.standard_keys === true) return "included";
    if (details.standard_keys === false) return "excluded";
  }
  return "unknown";
}

const knownMethods = new Set<AccessMethod>([
  "publickey", "password", "keyboard-interactive", "keyboard-interactive:pam",
  "keyboard-interactive:bsdauth", "hostbased", "gssapi-with-mic", "none",
]);

function authenticationMethod(policy: AccessPolicy, details: AccessPolicyDetails): { method: Method; repeated: boolean } {
  if (policy.pubkey === "no") return { method: "disabled", repeated: false };
  if (policy.methods === "any" && details.chains == null && policy.pubkey === "yes") {
    return { method: "single", repeated: false };
  }
  const chains = details.chains;
  if (policy.methods !== "configured" || !chains?.length || chains.some(
    (chain) => !chain.length || chain.some((method) => !knownMethods.has(method)),
  )) {
    return { method: "unknown", repeated: false };
  }
  const keyChains = chains.filter((chain) => chain.includes("publickey"));
  if (!keyChains.length) return { method: "absent", repeated: false };

  const viable = keyChains.map((chain) => ({ chain, state: chainState(policy, chain) }))
    .filter(({ state }) => state !== "disabled");
  if (!viable.length) return { method: "blocked", repeated: false };
  if (viable.some(({ chain, state }) => chain.length === 1 && state === "enabled")) {
    return { method: "single", repeated: false };
  }
  if (viable.every(({ chain }) => chain.length > 1) && viable.some(({ state }) => state === "enabled")) {
    return {
      method: "additional",
      repeated: viable.every(({ chain }) => chain.filter((method) => method === "publickey").length > 1),
    };
  }
  return { method: "unknown", repeated: false };
}

// Evaluate the role of the standard file and configured authentication methods
// independently of the observed file contents and any real login outcome.
export function keyAccess(report: Pick<AccessReport, "uid" | "policy">): KeyAccessAssessment {
  const policy = report.policy;
  const details = policy?.details;
  if (!policy || !details || report.uid === 0 || !["sshd_t", "sshd_g"].includes(details.source)) {
    return {
      status: "unknown", source: "unknown", method: "unknown",
      context: report.uid !== 0 && details?.source === "sshd_global" ? "global" : "unknown",
      external: false, repeated: false,
    };
  }
  const source = standardSource(policy, details);
  const { method, repeated } = authenticationMethod(policy, details);
  const excluded = source === "excluded" || method === "disabled" || method === "absent" || method === "blocked";
  const status = excluded ? "excluded" : source === "included" && (method === "single" || method === "additional")
    ? method : "unknown";
  return {
    status, source, method, context: "account", repeated,
    external: policy.authorized_file === "other" || policy.keys_command === true || policy.ca === true,
  };
}
