import { ChevronDown } from "lucide-react";
import { t } from "../i18n";
import type { AccessReport } from "../lib/audit";
import { loginRuleBlocks, loginRuleFields, loginRuleLabels, loginRulesEvidence, loginRulesStatus } from "../lib/loginRules";

export function LoginRules({ report, compact = false }: {
  report: Pick<AccessReport, "policy" | "uid">;
  compact?: boolean;
}) {
  const status = loginRulesStatus(report);
  const rules = loginRulesEvidence(report);
  const body = <div className="login-rules-body">
    <p className="audit-source">{t(`loginRules.scope.${status === "global" ? "global" : status === "missing" ? "missing" : "account"}`)}</p>
    {rules && <dl className="login-rules-list">
      {loginRuleFields.map(field => <div key={field} data-rule={field} data-rule-state={rules[field]}>
        <dt><code>{loginRuleLabels[field]}</code><small>{t(`loginRules.rule.${field}`)}</small></dt>
        <dd>
          <span>{t(`loginRules.state.${rules[field]}`)}</span>
          {loginRuleBlocks(field, rules[field]) && <strong className="login-rule-block">{t("loginRules.ruleBlocked")}</strong>}
        </dd>
      </div>)}
    </dl>}
    {rules && status !== "global" && <p className="audit-source">{t("loginRules.priority")}</p>}
    <p className="audit-source">{t("loginRules.limits")}</p>
  </div>;
  const summary = <strong className="login-rules-status">{t(`loginRules.status.${status}`)}</strong>;
  if (compact) return <details className="login-rules login-rules--compact" data-login-rules={status}>
    <summary><span>{t("loginRules.title")} · {summary}</span><ChevronDown size={14} aria-hidden="true" /></summary>
    {body}
  </details>;
  return <section className="audit-section login-rules" data-login-rules={status}>
    <h3>{t("loginRules.title")}</h3>
    {summary}
    {body}
  </section>;
}
