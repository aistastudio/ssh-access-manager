import type { AccessField, AccessPolicy, AccessReport, AddressProbe } from "./audit";
import { loginRuleFields, loginRulesEvidence } from "./loginRules.ts";

export type AddressProbeReport = Pick<AccessReport, "policy" | "uid" | "policy_gap" | "sudo_policy" | "address_probe">;
type AddressField = Exclude<AccessField, "home_mode" | "dir_mode" | "file_mode" | "home_owner_ok" | "dir_owner_ok" | "file_owner_ok">;
export type AddressFieldComparison = {
  field: AddressField;
  primary: string | null;
  synthetic: string | null;
  difference: "same" | "changed" | "unknown";
};

type AddressComparison =
  | { status: "ok"; address: Extract<AddressProbe, { status: "ok" }>["address"]; fields: AddressFieldComparison[]; sudo: boolean }
  | { status: Exclude<AddressProbe["status"], "ok"> };

const policyFields = ["password", "keyboard", "root", "pubkey", "authorized_file", "keys_command", "ca"] as const;
const detailFields = ["use_pam", "empty_passwords", "strict_modes", "hostbased", "gssapi", "principals_file", "principals_command", "revoked_keys", "standard_keys"] as const;
const restrictionFields = ["disable_forwarding", "agent_forwarding", "x11_forwarding", "permit_tty", "user_rc", "tcp_forwarding", "streamlocal_forwarding", "gateway_ports", "force_command"] as const;

function scalar(value: string | boolean | null | undefined): string | null {
  return value == null ? null : String(value);
}

// Alternative chains are a set, while the order and repetition of steps in a chain matter.
function methods(policy: AccessPolicy): string | null {
  if (policy.methods !== "configured") return policy.methods;
  const chains = policy.details?.chains;
  return chains?.length ? [...new Set(chains.map(chain => chain.join(",")))].sort().join(" ") : "configured";
}

function commandUser(command: boolean | null | undefined, user: string | null | undefined) {
  return command === false ? "not_applicable" : command === true ? scalar(user) : null;
}

function normalizedFields(policy: AccessPolicy, uid: number): Map<AddressField, string | null> {
  const values = new Map<AddressField, string | null>();
  for (const field of policyFields) values.set(field, scalar(policy[field]));
  values.set("methods", methods(policy));
  for (const field of detailFields) values.set(field, scalar(policy.details?.[field]));
  const restrictions = policy.details?.restrictions;
  values.set("keys_command_user", commandUser(policy.keys_command, restrictions?.keys_command_user));
  values.set("principals_command_user", commandUser(policy.details?.principals_command, restrictions?.principals_command_user));
  for (const field of restrictionFields) values.set(field, scalar(restrictions?.[field]));
  const rules = loginRulesEvidence({ policy, uid });
  for (const field of loginRuleFields) values.set(field, rules?.[field] === "unknown" ? null : scalar(rules?.[field]));
  return values;
}

function contextualId(policy: AccessPolicy | null) {
  const source = policy?.details?.source;
  const id = policy?.details?.restrictions?.context_id;
  return (source === "sshd_t" || source === "sshd_g") && id && /^[0-9a-f]{64}$/.test(id) ? id : null;
}

function difference(field: AddressField, primary: string | null, synthetic: string | null): AddressFieldComparison["difference"] {
  if (primary === null || synthetic === null) return "unknown";
  if (field === "methods" && (primary === "configured" || synthetic === "configured")) {
    // The change from unrestricted methods to configured chains is known,
    // even if the exact chains were unavailable on the configured side.
    return primary === "any" || synthetic === "any" ? "changed" : "unknown";
  }
  return primary === synthetic ? "same" : "changed";
}

export function addressComparison(report: AddressProbeReport | undefined | null): AddressComparison | undefined {
  const probe = report?.address_probe;
  if (!probe) return;
  if (probe.status !== "ok") return { status: probe.status };
  const policy = report.policy;
  const primaryId = contextualId(policy);
  const syntheticId = contextualId(probe.policy);
  const sudo = report.sudo_policy === "ok";
  if (!policy || !Number.isInteger(report.uid) || report.uid <= 0 || report.policy_gap ||
    !primaryId || !syntheticId || primaryId === syntheticId || policy.details?.source !== probe.policy.details?.source ||
    sudo && policy.details?.source !== "sshd_t") return { status: "no_context" };
  const primary = normalizedFields(policy, report.uid);
  const synthetic = normalizedFields(probe.policy, report.uid);
  const fields = [...primary].map(([field, value]) => {
    const other = synthetic.get(field) ?? null;
    return { field, primary: value, synthetic: other, difference: difference(field, value, other) };
  });
  return { status: "ok", address: probe.address, fields, sudo };
}

export function hasAddressDifferences(report: AddressProbeReport | undefined | null) {
  const result = addressComparison(report);
  return result?.status === "ok" && result.fields.some(field => field.difference === "changed");
}
