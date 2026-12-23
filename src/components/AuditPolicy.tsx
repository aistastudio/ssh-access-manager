import { Fragment } from "react";
import { ChevronDown, CircleAlert, Info, ShieldAlert } from "lucide-react";
import { formatLocalTime, t } from "../i18n";
import type { AccessPolicy, AccessReport, AccessRestrictions, AccessSnapshot } from "../lib/audit";
import { assessPermissions, auditFindings, chainState } from "../lib/auditFindings";
import { authMethods } from "../lib/authMethods";
import { fieldLabels, fieldValue } from "./AuditComparison";
import { PolicyGap, SudoPolicyOutcome } from "./PolicyGap";

export function FindingsList({ report, hideScopeFinding = false }: {
  report: AccessSnapshot["report"];
  hideScopeFinding?: boolean;
}) {
  const findings = auditFindings(report).filter(({ label }) => !hideScopeFinding ||
    (label !== "audit.finding.policyUnknown" && label !== "audit.finding.globalPolicy"));
  if (!findings.length) return null;
  return (
    <ul className="audit-findings">
      {findings.map(({ label, level }) => (
        <li key={label} className={level === "attention" || label === "audit.finding.globalPolicy" ? "warning" : level === "unknown" ? "audit-uncertain" : ""}>
          {level === "attention" ? <ShieldAlert size={16} /> : level === "unknown" ? <CircleAlert size={16} /> : <Info size={16} />}
          <span>{t(label)}</span>
        </li>
      ))}
    </ul>
  );
}

export function AuthSummary({ report, compact = false }: {
  report: Pick<AccessReport, "uid" | "policy">;
  compact?: boolean;
}) {
  const methods = authMethods(report);
  return (
    <div className={`auth-summary${compact ? " auth-summary--compact" : ""}`}
      data-auth-steps={methods.steps} data-auth-incomplete={methods.incomplete} data-auth-scope={methods.scope}>
      {!compact && <h4>{t("auth.title")}</h4>}
      <strong>{compact && <>{t("auth.titleCompact")} · </>}{t(`auth.steps.${methods.steps}`)}</strong>
      {!compact && <div className="auth-summary-flags">
        {methods.passwordAlone && <span>{t("auth.passwordAlone")}</span>}
        {methods.passwordChain && <span>{t("auth.passwordChain")}</span>}
        {methods.pamPossible && <span>{t("auth.pamPossible")}</span>}
        {!methods.incomplete && !methods.passwordAlone && !methods.passwordChain &&
          <span>{t("auth.noPasswordPaths")}</span>}
      </div>}
      {methods.incomplete && (!compact || (methods.scope !== "global" && methods.scope !== "missing")) &&
        <small className="auth-summary-incomplete">{t(`auth.scope.${methods.scope}`)}</small>}
      {!compact && <small className="audit-source">{t("auth.limits")}</small>}
    </div>
  );
}

function switchLabel(value: "yes" | "no" | null | undefined) {
  return value == null ? t("audit.unknown") : t(value === "yes" ? "audit.on" : "audit.off");
}

function configuredLabel(value: boolean | null | undefined) {
  return value == null ? t("audit.unknown") : t(value ? "audit.configured" : "audit.notConfigured");
}

function AuthChains({ policy }: { policy: AccessPolicy }) {
  const chains = policy.details?.chains;
  if (!chains?.length) return <>{t(`audit.methods.${policy.methods ?? "unknown"}`)}</>;
  return (
    <div className="audit-chains">
      <p className="audit-source">{t("audit.chainsHelp")}</p>
      <ul>
        {chains.map((chain, index) => (
          <li key={index}>
            {index > 0 && <small>{t("audit.chainOr")}</small>}
            <div className="audit-chain-path">
              {chain.map((method, step) => (
                <span key={step}>
                  {step > 0 && <span aria-hidden="true">→ </span>}
                  <code>{method}</code>
                </span>
              ))}
            </div>
            <small>{t(`audit.chain.${chainState(policy, chain)}`)}</small>
          </li>
        ))}
      </ul>
    </div>
  );
}

function policySource(policy: AccessPolicy) {
  if (policy.details?.source === "sshd_global") return t("audit.sourceGlobal");
  if (policy.details?.source === "sshd_g") return t("audit.sourceG");
  if (policy.details?.source === "sshd_t") return t("audit.sourceT");
  return t("audit.sourceLegacy");
}

const restrictionFields: Exclude<keyof AccessRestrictions, "context_id">[] = [
  "keys_command_user", "principals_command_user", "disable_forwarding",
  "agent_forwarding", "x11_forwarding", "tcp_forwarding", "streamlocal_forwarding",
  "gateway_ports", "permit_tty", "user_rc", "force_command",
];

function RestrictionEvidence({ policy }: { policy: AccessPolicy }) {
  const restrictions = policy.details?.restrictions;
  return <>
    <h4>{t("audit.restrictions.title")}</h4>
    {!restrictions && (
      <p className="audit-source">{t("audit.restrictions.unknown")}</p>
    )}
    <dl className="audit-policy-values">
      {restrictionFields.map((field) => {
        const command = field === "keys_command_user" ? policy.keys_command :
          field === "principals_command_user" ? policy.details?.principals_command : true;
        const value = command === false ? t("audit.restrictions.notApplicable") :
          command == null ? t("audit.unknown") : fieldValue(field, restrictions?.[field]);
        return (
          <Fragment key={field}>
            <dt>{fieldLabels[field]}</dt>
            <dd>{value}</dd>
          </Fragment>
        );
      })}
    </dl>
    <p>{t("audit.restrictions.forwardingHelp")}</p>
    <p>{t("audit.restrictions.limits")}</p>
  </>;
}

export function PolicyEvidence({ report, checkedMs, compact = false }: {
  report: AccessSnapshot["report"];
  checkedMs: number;
  compact?: boolean;
}) {
  const policy = report.policy;
  const details = policy?.details;
  const scope = authMethods(report).scope;
  return (
    <details className="audit-policy-evidence">
      <summary>{t("audit.policyEvidence")} <ChevronDown size={15} /></summary>
      <div className="audit-evidence-body">
        <p className="audit-source">
          {report.sudo_policy === "manual" ? t("manual.source") : report.sudo_policy === "ok" ? t("policyGap.sudoSource") : policy ? policySource(policy) : t("audit.sourceUnavailable")} · {formatLocalTime(new Date(checkedMs).toISOString())}
        </p>
        {policy && <>
          {details?.source === "sshd_global" && <p className="audit-source">{t("audit.policySourceGlobal")}</p>}
          {scope === "account" && <>
            <p className="audit-source">{t("audit.policySource")}</p>
            <p className="audit-source">{t("audit.rootContext")}</p>
          </>}
          <dl className="audit-policy-values">
            <dt>PasswordAuthentication</dt><dd>{switchLabel(policy.password)}</dd>
            <dt>KbdInteractiveAuthentication</dt><dd>{switchLabel(policy.keyboard)}</dd>
            <dt>UsePAM</dt><dd>{switchLabel(details?.use_pam)}</dd>
            <dt>PermitEmptyPasswords</dt><dd>{switchLabel(details?.empty_passwords)}</dd>
            <dt>PermitRootLogin</dt><dd>{t(`audit.root.${policy.root ?? "unknown"}`)}</dd>
            <dt>PubkeyAuthentication</dt><dd>{switchLabel(policy.pubkey)}</dd>
            <dt>HostbasedAuthentication</dt><dd>{switchLabel(details?.hostbased)}</dd>
            <dt>GSSAPIAuthentication</dt><dd>{switchLabel(details?.gssapi)}</dd>
            <dt>StrictModes</dt><dd>{switchLabel(details?.strict_modes)}</dd>
            <dt>AuthorizedKeysFile</dt><dd>{policy.authorized_file === "other" && details?.standard_keys === true ? t("audit.finding.mixedFiles") : t(`audit.authorizedFile.${policy.authorized_file ?? "unknown"}`)}</dd>
            <dt>{t("audit.standardIncluded")}</dt><dd>{details?.standard_keys == null ? t("audit.unknown") : t(details.standard_keys ? "audit.standardYes" : "audit.standardNo")}</dd>
            <dt>AuthorizedKeysCommand</dt><dd>{configuredLabel(policy.keys_command)}</dd>
            <dt>TrustedUserCAKeys</dt><dd>{configuredLabel(policy.ca)}</dd>
            <dt>AuthorizedPrincipalsFile</dt><dd>{configuredLabel(details?.principals_file)}</dd>
            <dt>AuthorizedPrincipalsCommand</dt><dd>{configuredLabel(details?.principals_command)}</dd>
            <dt>RevokedKeys</dt><dd>{configuredLabel(details?.revoked_keys)}</dd>
          </dl>
          {(compact || !details?.chains) && <><h4>AuthenticationMethods</h4><AuthChains policy={policy} /></>}
          <RestrictionEvidence policy={policy} />
          <p>{t("audit.passwordLimits")}</p>
          <p>{t("audit.externalLimits")}</p>
          <p>{t(report.sudo_policy === "ok" ? "policyGap.sudoRootLimits" : "audit.rootLimits")}</p>
        </>}
        {compact && <>
          <h4>{t("audit.permissions")}</h4>
          <ul className="matrix-permissions">
            {assessPermissions(report).paths.map(({ path, mode, owner }) => <li key={path}><code>{path}</code><span>{mode ?? t("audit.unknown")} · {t(owner == null ? "audit.ownerUnknown" : owner ? "audit.ownerOk" : "audit.ownerOther")}</span></li>)}
          </ul>
          <p>{t("audit.riskLimits")}</p>
        </>}
      </div>
    </details>
  );
}

export function AuditPolicy({ report, checkedMs }: { report: AccessSnapshot["report"]; checkedMs: number }) {
  return (
    <section className="audit-section audit-policy-summary">
      <h3>{t("audit.policy")}</h3>
      <p className="audit-source">{t("audit.findingsScope")}</p>
      {report.sudo_policy !== "ok" && report.sudo_policy !== "manual" && report.sudo_policy !== "not_needed" && <SudoPolicyOutcome report={report} />}
      <PolicyGap report={report} />
      {report.policy && <AuthSummary report={report} />}
      <FindingsList report={report} hideScopeFinding />
      {report.policy === null && !report.policy_gap && <p className="feedback warning">{t("audit.policyUnknown")}</p>}
      {report.policy?.details?.chains && <div className="audit-chains-section"><h4>AuthenticationMethods</h4><AuthChains policy={report.policy} /></div>}
      <PolicyEvidence report={report} checkedMs={checkedMs} />
    </section>
  );
}
