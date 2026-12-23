import type { AccessReport } from "./audit";

export type PolicyCoverageReport = Pick<AccessReport, "policy" | "policy_gap" | "uid">;
export type PolicyCoverage = "context" | "global" | "file" | "unavailable" | "legacy";

export function policyCoverage(report: PolicyCoverageReport): PolicyCoverage {
  const details = report.policy?.details;
  if ((details?.source === "sshd_t" || details?.source === "sshd_g") && details.restrictions?.context_id)
    return "context";
  if (details?.source === "sshd_global") return "global";
  if (report.policy === null && report.policy_gap?.file?.status === "read") return "file";
  return report.policy_gap ? "unavailable" : "legacy";
}
