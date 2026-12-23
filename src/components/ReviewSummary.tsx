import { CheckCircle2, ChevronDown, ChevronRight, CircleAlert, CircleHelp, Info, RefreshCw } from "lucide-react";
import { t } from "../i18n";
import type { AccessAudit } from "../lib/audit";
import { loginAssurance } from "../lib/loginAssurance";
import type { VerdictGroup, VerdictItem } from "../lib/auditVerdict";
import type { Advice } from "../lib/reviewSummary";

const icons = { attention: CircleAlert, gap: CircleHelp, change: RefreshCw, info: Info };

export function ReviewAdvice({ item }: { item: Advice }) {
  const Icon = icons[item.kind];
  return <span className="review-advice" data-kind={item.kind}>
    <Icon size={17} aria-hidden="true" />
    <span>
      <strong>{t(`review.title.${item.id}`)}{item.detail != null && ` · ${item.detail}`}</strong>
      <span>{t(`review.hint.${item.id}`)}</span>
    </span>
  </span>;
}

const groupIcons = { ok: CheckCircle2, attention: CircleAlert, gap: CircleHelp };

export function LoginAssurance({ audit }: { audit: AccessAudit }) {
  const result = loginAssurance(audit);
  return <section className="login-assurance" aria-labelledby="access-scope">
    <h3 id="access-scope">{t("accessCheck.scope").replace("{user}", () => audit.report.user)}</h3>
    {(["password", "key"] as const).map(check => {
      const status = result[check];
      const kind = ["off", "excluded", "only"].includes(status) ? "ok" :
        ["allowed", "alternative", "others", "certificates", "missing", "permissions"].includes(status) ? "attention" : "gap";
      const Icon = groupIcons[kind];
      return <details key={check} data-check={check} data-status={status} data-kind={kind}>
        <summary>
          <span>{t(`accessCheck.${check}`)}</span>
          <strong><Icon size={15} aria-hidden="true" />{t(`accessCheck.${status}`)}</strong>
          <ChevronDown size={14} aria-hidden="true" />
        </summary>
        <p>{t(`accessCheck.${status}Help`)}</p>
      </details>;
    })}
  </section>;
}

export function ReviewSummary({ groups, show }: {
  groups: Record<VerdictGroup, VerdictItem[]>;
  show: (item: VerdictItem) => void;
}) {
  function action(item: VerdictItem) {
    return <button key={item.title} type="button" className="review-action"
      aria-controls={`review-${item.topic}`} onClick={() => show(item)}>
      <span>
        <span>{t(item.title)}{item.detail != null && ` · ${item.detail}`}
          {item.line != null && ` · ${t("verdict.line").replace("{line}", String(item.line))}`}</span>
        {item.hint && <small>{t(item.hint)}</small>}
      </span>
      <ChevronRight size={15} aria-hidden="true" />
    </button>;
  }
  return <div className="review-summary">
    {(["ok", "attention", "gap"] as const).map(kind => {
      const items = groups[kind];
      if (!items.length) return null;
      const Icon = groupIcons[kind];
      const limit = kind === "ok" ? 3 : 1;
      return <section className="review-result" key={kind} data-verdict={kind} aria-labelledby={`verdict-${kind}`}>
        <h3 id={`verdict-${kind}`}><Icon size={16} aria-hidden="true" />{t(`verdict.${kind}`)}
          <span>{items.length}</span>
        </h3>
        {items.slice(0, limit).map(action)}
        {items.length > limit && <details className="review-details">
          <summary>{t("review.more").replace("{count}", String(items.length - limit))}</summary>
          {items.slice(limit).map(action)}
        </details>}
      </section>;
    })}
  </div>;
}
