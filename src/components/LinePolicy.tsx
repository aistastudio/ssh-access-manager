import { ChevronDown } from "lucide-react";
import { t } from "../i18n";
import type { AccessReport, KeyLine } from "../lib/audit";
import { linePolicy, type LinePolicyItem } from "../lib/linePolicy";

type Props = {
  report: Pick<AccessReport, "uid" | "policy">;
  line: KeyLine;
};

export function LinePolicy({ report, line }: Props) {
  const result = linePolicy(report, line);
  if (result.reason === "noOptions" || result.reason === "ca") return null;

  const denied = result.items.some(item => item.state === "serverDenied");
  const overridden = result.items.some(item => item.state === "overridden");
  const summary = [
    denied && t("linePolicy.denied"),
    overridden && t("linePolicy.overridden"),
    result.incomplete && t("linePolicy.incomplete"),
  ].filter(Boolean).join(" · ");
  const priority = { serverDenied: 0, overridden: 0, unknown: 1, keyDenied: 2, notDenied: 2 };
  const items = [...result.items].sort((a, b) => priority[a.state] - priority[b.state]);
  const groupedDenials = new Map<string, LinePolicyItem[]>();
  for (const item of items) {
    if (item.state !== "keyDenied") continue;
    const group = groupedDenials.get(item.option) ?? [];
    group.push(item);
    groupedDenials.set(item.option, group);
  }

  return <details
    className="line-policy"
    data-line-conflict={result.conflict ? "true" : undefined}
    data-line-incomplete={result.incomplete ? "true" : undefined}
  >
    <summary>
      <span>{t("linePolicy.title")} · <strong>{summary || t(
        result.reason === "excluded" ? "linePolicy.excluded" : "linePolicy.compared",
      )}</strong></span>
      <ChevronDown size={14} aria-hidden="true" />
    </summary>
    <div className="line-policy-evidence">
      {result.reason !== "compared" ? <p>{t(`linePolicy.reason.${result.reason}`)}</p> :
        items.map(item => {
          const group = item.state === "keyDenied" ? groupedDenials.get(item.option) : undefined;
          if (group && group.length > 1) {
            if (group[0] !== item) return null;
            return <div className="line-policy-item" key={item.feature} data-line-state={item.state}>
              <span className="line-policy-setting"><code>{item.option}</code></span>
              <small>{t("linePolicy.state.keyDenied")}</small>
              <span>{group.map(({ feature }) => t(`linePolicy.feature.${feature}`)).join(" · ")}</span>
            </div>;
          }
          return <div className="line-policy-item" key={item.feature} data-line-state={item.state}>
          <strong>{t(`linePolicy.feature.${item.feature}`)}</strong>
          <span className="line-policy-setting">
            <code>{item.option}</code>
            <span aria-hidden="true">·</span>
            <code>{item.directive} {item.value === "other" ? "· " + t("linePolicy.otherCommand") : item.value ?? t("linePolicy.unknownValue")}</code>
          </span>
          <small>{t(`linePolicy.state.${item.state}`)}</small>
          </div>;
        })}
      <p className="audit-source">{t("linePolicy.limits")}</p>
    </div>
  </details>;
}
