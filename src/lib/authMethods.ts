import type { AccessMethod, AccessPolicy, AccessReport } from "./audit";

function methodSwitch(policy: AccessPolicy, method: AccessMethod) {
  if (method === "hostbased") return policy.details?.hostbased ?? null;
  if (method === "gssapi-with-mic") return policy.details?.gssapi ?? null;
  if (method === "password") return policy.password;
  if (method === "publickey") return policy.pubkey;
  if (method === "keyboard-interactive:pam") {
    if (policy.keyboard === "no" || policy.details?.use_pam === "no") return "no";
    return policy.keyboard === "yes" && policy.details?.use_pam === "yes" ? "yes" : null;
  }
  if (method === "keyboard-interactive:bsdauth") return policy.keyboard === "no" ? "no" : null;
  if (isInteractive(method)) return policy.keyboard;
  return null; // No per-method switch was collected for the remaining methods.
}

export function isPamInteractive(method: AccessMethod) {
  return method === "keyboard-interactive" || method === "keyboard-interactive:pam";
}

export function isInteractive(method: AccessMethod) {
  return isPamInteractive(method) || method === "keyboard-interactive:bsdauth";
}

export function chainState(policy: AccessPolicy, chain: AccessMethod[]) {
  if (!chain.length) return "unknown";
  const switches = chain.map((method) => methodSwitch(policy, method));
  if (switches.includes("no")) return "disabled";
  return switches.every((value) => value === "yes") ? "enabled" : "unknown";
}

export function authenticationPaths(policy: AccessPolicy) {
  const chains = policy.details?.chains;
  const paths: AccessMethod[][] | null = policy.methods === "any" && chains == null
    ? [["password"], ["keyboard-interactive"], ["publickey"]]
    : policy.methods === "configured" && chains?.length ? chains : null;
  return paths?.map(chain => ({ chain, state: chainState(policy, chain) })) ?? null;
}

type AuthScope = "account" | "global" | "legacy" | "root" | "missing";
type AuthSteps = "single" | "required" | "alternative" | "unknown";

export interface AuthMethodsAssessment {
  scope: AuthScope;
  steps: AuthSteps;
  passwordAlone: boolean;
  passwordChain: boolean;
  pamPossible: boolean;
  incomplete: boolean;
}

function authScope(report: Pick<AccessReport, "uid" | "policy"> | null | undefined): AuthScope {
  if (!report || !Number.isInteger(report.uid) || report.uid < 0) return "missing";
  if (report.uid === 0) return "root";
  if (!report.policy) return "missing";
  const source = report.policy.details?.source;
  if (source === "sshd_global") return "global";
  if (source === "sshd_t" || source === "sshd_g") return "account";
  return "legacy";
}

export function authMethods(report: Pick<AccessReport, "uid" | "policy"> | null | undefined): AuthMethodsAssessment {
  const scope = authScope(report);
  const result: AuthMethodsAssessment = {
    scope, steps: "unknown", passwordAlone: false, passwordChain: false,
    pamPossible: false, incomplete: true,
  };
  const policy = report?.policy;
  if (scope !== "account" || !policy) return result;
  const paths = authenticationPaths(policy);
  if (!paths) return result;

  const enabled = paths.filter(({ state }) => state === "enabled");
  const uncertain = paths.filter(({ state }) => state === "unknown");
  const single = enabled.some(({ chain }) => chain.length === 1);
  const multi = enabled.some(({ chain }) => chain.length > 1);
  const unknownSingle = uncertain.some(({ chain }) => chain.length <= 1);
  const unknownMulti = uncertain.some(({ chain }) => chain.length !== 1);
  if (single && multi) result.steps = "alternative";
  else if (single && !unknownMulti) result.steps = "single";
  else if (multi && !unknownSingle) result.steps = "required";

  const passwordPaths = enabled.filter(({ chain }) => chain.includes("password"));
  result.passwordAlone = passwordPaths.some(({ chain }) => chain.length === 1);
  result.passwordChain = passwordPaths.some(({ chain }) => chain.length > 1);
  const pamPath = paths.some(({ chain, state }) => state !== "disabled" &&
    chain.some(isPamInteractive));
  const pam = policy.details?.use_pam;
  result.pamPossible = pamPath && pam !== "no";
  result.incomplete = !enabled.length || uncertain.length > 0 || (pamPath && pam !== "no" && pam !== "yes");
  return result;
}
