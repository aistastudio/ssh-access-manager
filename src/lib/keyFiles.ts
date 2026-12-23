import type { AccessReport } from "./audit";

type KeyFileReport = Pick<AccessReport, "keys" | "extra_keys" | "uid" | "policy">;

export function observedKeys(report: Pick<AccessReport, "keys" | "extra_keys">) {
  return [...report.keys, ...(report.extra_keys?.files ?? []).flatMap(file => file.keys)];
}

export function extraCoverage(report?: KeyFileReport): "unknown" | "partial" | "complete" | "not_configured" {
  const extra = report?.extra_keys;
  if (!extra) {
    const policy = report?.policy;
    const details = policy?.details;
    if (report && report.uid > 0 && details?.restrictions?.context_id &&
        (details.source === "sshd_t" || details.source === "sshd_g") &&
        (policy?.authorized_file === "standard" || policy?.authorized_file === "none")) {
      return "not_configured";
    }
    return "unknown";
  }
  return extra.skipped || extra.files.some(file => file.state === "partial" || file.state === "unavailable")
    ? "partial" : "complete";
}
