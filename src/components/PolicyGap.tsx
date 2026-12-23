import { Fragment } from "react";
import { t } from "../i18n";
import type { AccessReport, PolicyGapEvidence } from "../lib/audit";
import { policyCoverage, type PolicyCoverageReport } from "../lib/policyCoverage";

const probes = [
  ["test", "sshd -T -C"],
  ["contextual", "sshd -G -C"],
  ["global", "sshd -G"],
] as const;

const fileParameters = [
  ["password", "PasswordAuthentication"],
  ["keyboard", "KbdInteractiveAuthentication"],
  ["pubkey", "PubkeyAuthentication"],
  ["root", "PermitRootLogin"],
] as const;

function GapDetails({ gap }: { gap: PolicyGapEvidence }) {
  const file = gap.file;
  const explicitParameters = file?.status === "read"
    ? fileParameters.filter(([field]) => file[field] !== null)
    : [];
  return <>
    <p>{t(`policyGap.reason.${gap.reason}`)}</p>
    {gap.reason === "probe" && <dl className="policy-gap-values">
      {probes.map(([field, label]) => <Fragment key={field}>
        <dt>{label}</dt>
        <dd data-probe={field} data-result={gap[field] ?? "skipped"}>
          {t(`policyGap.probe.${gap[field] ?? "skipped"}`)}
        </dd>
      </Fragment>)}
    </dl>}
    {file && <div className="policy-gap-file" data-file-status={file.status}>
      <h5>{t("policyGap.file.title")}</h5>
      <p>{t(`policyGap.file.${file.status}`)}</p>
      {file.status === "read" && <>
        {explicitParameters.length > 0 ? <dl className="policy-gap-values">
          {explicitParameters.map(([field, label]) =>
            <Fragment key={field}><dt>{label}</dt><dd><code>{file[field]}</code></dd></Fragment>)}
        </dl> : <p>{t("policyGap.file.empty")}</p>}
        <p>{t(file.include ? "policyGap.file.include" : "policyGap.file.noInclude")}</p>
        <p>{t(file.match_block ? "policyGap.file.match" : "policyGap.file.noMatch")}</p>
        <p>{t("policyGap.file.limits")}</p>
      </>}
    </div>}
    <p>{t(`policyGap.next.${gap.reason}`)}</p>
  </>;
}

export function SudoPolicyOutcome({ report }: { report: Pick<AccessReport, "sudo_policy"> }) {
  const result = report.sudo_policy;
  if (!result) return null;
  return <section className="sudo-policy-outcome" data-sudo-policy={result}>
    <strong>{t(`policyGap.sudo.${result}`)}</strong>
    <p>{t(`policyGap.sudoNext.${result}`)}</p>
    {result !== "ok" && result !== "manual" && <p>{t("policyGap.sudoRetained")}</p>}
    <p>{t("policyGap.sudoLimits")}</p>
  </section>;
}

export function PolicyGap({ report, compact = false }: { report: PolicyCoverageReport & Pick<AccessReport, "sudo_policy">; compact?: boolean }) {
  const coverage = policyCoverage(report);
  const sudoContext = !compact && (report.sudo_policy === "ok" || report.sudo_policy === "manual" || report.sudo_policy === "not_needed");
  return <section className={`policy-gap${compact ? " policy-gap--compact" : ""}`} data-policy-coverage={coverage}>
    {sudoContext && <SudoPolicyOutcome report={report} />}
    {!compact && !sudoContext && <strong>{t(`policyGap.coverage.${coverage}`)}</strong>}
    {!sudoContext && (coverage === "context" || coverage === "global" || coverage === "legacy") &&
      <p>{t(`policyGap.scope.${coverage}`)}</p>}
    {report.policy_gap && <GapDetails gap={report.policy_gap} />}
  </section>;
}
