import { useState } from "react";
import { ChevronDown } from "lucide-react";
import { t } from "../i18n";
import { loginPath, type FingerprintPath as FingerprintPathResult, type LoginPath as LoginPathResult, type LoginPathReport } from "../lib/loginPath";
import { loginRuleBlocks, loginRuleFields, loginRuleLabels, loginRulesEvidence } from "../lib/loginRules";

export function LoginPath({ report, compact = false }: { report: LoginPathReport; compact?: boolean }) {
  const path = loginPath(report);
  return <details className={`login-path${compact ? " login-path--compact" : ""}`} data-status={path.status}>
    <summary>
      <span className="login-path-heading">
        <span>{t("loginPath.title")}</span>
        <strong className="login-path-status">{t(`loginPath.status.${path.status}`)}</strong>
      </span>
      <ChevronDown size={16} aria-hidden="true" />
    </summary>
    <PathBody report={report} path={path} />
  </details>;
}

export function FingerprintPath({ report, path, compact = false, profileMatch = false }: { report: LoginPathReport; path: FingerprintPathResult | null; compact?: boolean; profileMatch?: boolean }) {
  const [expanded, setExpanded] = useState(false);
  if (!path) return null;
  return <details className={`fingerprint-path${compact ? " fingerprint-path--compact" : ""}`} data-status={path.status}
    onToggle={event => setExpanded(event.currentTarget.open)}>
    <summary>
      <span className="login-path-heading">
        <span>{t(profileMatch ? "verdict.conditions" : "fingerprintPath.title")}</span>
        <strong className="login-path-status">{t(profileMatch && !report.policy && path.status === "unknown"
          ? "verdict.conditionsUnknown" : `loginPath.status.${path.status}`)}</strong>
      </span>
      <ChevronDown size={16} aria-hidden="true" />
    </summary>
    {expanded && <PathBody report={report} path={path} fingerprint={path} />}
  </details>;
}

type FingerprintKeyReason = "missingFile" | "empty" | "caOnly" | "partial" | "unavailable" | "optionsUnknown" | "options" | "plain";

function PathBody({ report, path, fingerprint }: { report: LoginPathReport; path: LoginPathResult; fingerprint?: FingerprintPathResult }) {
  const account = path.steps.some(step => step.check === "scope" && step.reason === "account");
  const rules = account ? loginRulesEvidence(report) : undefined;
  const blockingRules = rules ? loginRuleFields.filter(field => loginRuleBlocks(field, rules[field])) : [];
  const unknownRules = rules ? loginRuleFields.filter(field => rules[field] === "unknown") : [];
  return <div className="login-path-body">
      <p className="audit-source">{t(fingerprint ? "fingerprintPath.scopeNote" : "loginPath.scopeNote")}</p>
      <ol className="login-path-steps">
        {path.steps.map(({ check, state, reason }) => <li className="login-path-step" key={check} data-check={check} data-state={state}>
          <div className="login-path-step-heading">
            <strong>{t(`loginPath.check.${check}`)}</strong>
            <span className="login-path-step-status">{t(`loginPath.stepState.${state}`)}</span>
          </div>
          <p>{t(fingerprint && check === "keys" ? `fingerprintPath.reason.${reason as FingerprintKeyReason}` : `loginPath.reason.${reason}`)}</p>
          {check === "keys" && fingerprint && <>
            <div className="fingerprint-path-lines">
              {fingerprint.lines.map(({ line, kind }) => <p key={line} data-line={line} data-kind={kind}>
                <strong>{t("audit.line")} {line}</strong> · {t(`fingerprintPath.kind.${kind}`)}
              </p>)}
            </div>
            {fingerprint.lines.length > 1 && <p className="audit-source">{t("fingerprintPath.duplicates")}</p>}
          </>}
          {check === "rules" && <>
            {blockingRules.length > 0 && <p className="login-path-directives" data-directives="blocked">
              {t("loginPath.blockingRules")} <code>{blockingRules.map(field => loginRuleLabels[field]).join(", ")}</code>
            </p>}
            {unknownRules.length > 0 && <p className="login-path-directives" data-directives="unknown">
              {t("loginPath.unknownRules")} <code>{unknownRules.map(field => loginRuleLabels[field]).join(", ")}</code>
            </p>}
          </>}
        </li>)}
      </ol>
      <p className="audit-source">{t(fingerprint ? "fingerprintPath.limits" : "loginPath.limits")}</p>
    </div>;
}
