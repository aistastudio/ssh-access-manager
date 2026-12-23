import type { AccessReport, AccessRestrictions, KeyLine } from "./audit";
import { keyAccess } from "./keyAccess.ts";

export type LinePolicyItem = {
  feature: "pty" | "userRc" | "agent" | "x11" | "tcpLocal" | "tcpRemote" | "socketLocal" | "socketRemote" | "command";
  option: string;
  directive: string;
  value: string | null;
  state: "keyDenied" | "serverDenied" | "notDenied" | "overridden" | "unknown";
};

type LinePolicyReason = "compared" | "noOptions" | "ca" | "excluded" | "unknownOptions" | "unknownPolicy";
type Assessment = { reason: LinePolicyReason; conflict: boolean; incomplete: boolean; items: LinePolicyItem[] };
type Feature = {
  feature: Exclude<LinePolicyItem["feature"], "command">;
  positive: string;
  field: "permit_tty" | "user_rc" | "agent_forwarding" | "x11_forwarding" | "tcp_forwarding" | "streamlocal_forwarding";
  directive: string;
  forwarding: boolean;
  direction?: "local" | "remote";
};

const features: Feature[] = [
  { feature: "pty", positive: "pty", field: "permit_tty", directive: "PermitTTY", forwarding: false },
  { feature: "userRc", positive: "user-rc", field: "user_rc", directive: "PermitUserRC", forwarding: false },
  { feature: "agent", positive: "agent-forwarding", field: "agent_forwarding", directive: "AllowAgentForwarding", forwarding: true },
  { feature: "x11", positive: "x11-forwarding", field: "x11_forwarding", directive: "X11Forwarding", forwarding: true },
  { feature: "tcpLocal", positive: "port-forwarding", field: "tcp_forwarding", directive: "AllowTcpForwarding", forwarding: true, direction: "local" },
  { feature: "tcpRemote", positive: "port-forwarding", field: "tcp_forwarding", directive: "AllowTcpForwarding", forwarding: true, direction: "remote" },
  { feature: "socketLocal", positive: "port-forwarding", field: "streamlocal_forwarding", directive: "AllowStreamLocalForwarding", forwarding: true, direction: "local" },
  { feature: "socketRemote", positive: "port-forwarding", field: "streamlocal_forwarding", directive: "AllowStreamLocalForwarding", forwarding: true, direction: "remote" },
];

function switchValue(value: unknown): "yes" | "no" | null {
  return value === "yes" || value === "no" ? value : null;
}

function compareFlag(feature: Feature, option: string, restrictions?: AccessRestrictions | null): LinePolicyItem {
  const raw = restrictions?.[feature.field];
  const value = feature.direction && (raw === "local" || raw === "remote") ? raw : switchValue(raw);
  const item = { feature: feature.feature, option, directive: feature.directive, value };
  if (option !== feature.positive) return { ...item, state: "keyDenied" };

  const disableForwarding = switchValue(restrictions?.disable_forwarding);
  if (feature.forwarding && disableForwarding === "yes") {
    return { ...item, directive: "DisableForwarding", value: disableForwarding, state: "serverDenied" };
  }
  if (value === "no" || (value !== null && value !== "yes" && value !== feature.direction)) {
    return { ...item, state: "serverDenied" };
  }
  if (value === null) return { ...item, state: "unknown" };
  if (feature.forwarding && disableForwarding === null) {
    return { ...item, directive: "DisableForwarding", value: null, state: "unknown" };
  }
  return { ...item, state: "notDenied" };
}

function compareCommand(restrictions?: AccessRestrictions | null): LinePolicyItem {
  const raw = restrictions?.force_command;
  const value = raw === "none" || raw === "other" || raw === "internal-sftp" ? raw : null;
  return {
    feature: "command", option: "command", directive: "ForceCommand", value,
    state: value === null ? "unknown" : value === "none" ? "notDenied" : "overridden",
  };
}

function assessment(reason: LinePolicyReason, items: LinePolicyItem[] = []): Assessment {
  return {
    reason, items,
    conflict: items.some(({ state }) => state === "serverDenied" || state === "overridden"),
    incomplete: reason === "unknownOptions" || reason === "unknownPolicy" || items.some(({ state }) => state === "unknown"),
  };
}

// Compare only explicit option names against the applicable account policy.
export function linePolicy(report: Pick<AccessReport, "uid" | "policy">, line: KeyLine): Assessment {
  const options = line.options ?? (line.restricted ? null : []);
  if (options === null) return assessment("unknownOptions");
  if (options.includes("cert-authority")) return assessment("ca");

  // Option order determines the effective flag, including the reset by restrict.
  const reversed = [...options].reverse();
  const flags = features.flatMap((feature) => {
    const option = reversed.find((name) => name === "restrict" || name === feature.positive || name === `no-${feature.positive}`);
    return option ? [{ feature, option }] : [];
  });
  const command = options.includes("command");
  if (!flags.length && !command) return assessment("noOptions");

  const access = keyAccess(report);
  if (access.status === "excluded") return assessment("excluded");
  if (access.status === "unknown") return assessment("unknownPolicy");

  const restrictions = report.policy?.details?.restrictions;
  const items = flags.map(({ feature, option }) => compareFlag(feature, option, restrictions));
  if (command) items.push(compareCommand(restrictions));
  return assessment("compared", items);
}
