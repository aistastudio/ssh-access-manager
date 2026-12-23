import { useEffect, useState, type ReactNode } from "react";
import { Download, History, ShieldCheck } from "lucide-react";
import { getLanguage, t, formatTimestamp, type Language } from "../i18n";
import {
  exportAccessReport, openAccessReport, previewAccessReport, type AccessAudit,
  type AuditSummary, type ExportFormat, type ExportPreview, type ReportQuery, type ReportSelection,
} from "../lib/audit";
import { loginAssurance } from "../lib/loginAssurance";
import { visibleComparisonChanges } from "../lib/loginRuleChanges";
import { copyFromCommand } from "../lib/clipboard";
import type { ServerProfile } from "../lib/connect";
import { fieldLabels, fieldValue } from "./AuditComparison";
import { Modal, describeError } from "./Ui";

export const reportTime = formatTimestamp;

function label({ checked_ms, sudo_policy: sudo, has_policy }: AuditSummary) {
  const kind = !sudo ? "plain" : sudo === "manual" ? "manual" : sudo === "ok" ? "extended" :
    sudo === "not_needed" ? "skipped" : "failed";
  return [reportTime(checked_ms), t(`archive.${kind}`), !has_policy && t("archive.gap")].filter(Boolean).join(" · ");
}

export function ReportHistory({ latest, profile, disabled, onTrustLost, children }: {
  latest: AccessAudit;
  profile: ServerProfile;
  disabled: boolean;
  onTrustLost: (message: string) => void;
  children: (audit: AccessAudit, comparing: boolean) => ReactNode;
}) {
  const [historyOpen, setOpen] = useState(false);
  const [view, setView] = useState<ReportSelection>();
  const [pending, setPending] = useState(false);
  const [error, setError] = useState("");
  const [exporting, setExporting] = useState(false);
  const rows: AuditSummary[] = [{
    checked_ms: latest.checked_ms, sudo_policy: latest.report.sudo_policy,
    uid: latest.report.uid, has_policy: !!latest.report.policy,
  }, ...latest.history ?? []];
  const sudo = rows.find(row => row.sudo_policy === "ok" || row.sudo_policy === "manual");
  const selected = view?.selected ?? latest;
  const checked = selected.checked_ms;
  const before = view?.previous?.checked_ms ?? null;
  const earlier = rows.slice(rows.findIndex(row => row.checked_ms === checked) + 1);
  const locked = disabled || pending;
  async function show(next: number, base: number | null = null) {
    setError("");
    if (next === latest.checked_ms && base === null) {
      setView(undefined);
      return;
    }
    setPending(true);
    try {
      setView(await openAccessReport({ shown: profile, checked: next, before: base }));
    } catch (e) {
      if ((e as {code?: string})?.code === "HostKeyChanged") onTrustLost(describeError(e));
      setError(t("archive.error"));
      setView(undefined);
    } finally { setPending(false); }
  }
  return <>
    <div className="report-history" aria-busy={pending}>
      <div className="history-tools">
        <button className="link" aria-expanded={historyOpen} disabled={locked}
          onClick={() => setOpen(!historyOpen)}><History size={16}/>{t("archive.title")} · {rows.length}</button>
        {view && <button className="link" disabled={locked} onClick={() => void show(latest.checked_ms)}>{t(checked === latest.checked_ms ? "archive.end" : "archive.latest")}</button>}
        <button className="btn" disabled={locked} onClick={() => setExporting(true)}>
          <Download size={15}/>{t("archive.export")}
        </button>
      </div>
      {sudo && sudo !== rows[0] && sudo.checked_ms !== checked && !view?.previous &&
        <button className="history-sudo" disabled={locked} onClick={() => {setOpen(true); void show(sudo.checked_ms);}}>
          <ShieldCheck size={16}/>{t("archive.sudo")} · {reportTime(sudo.checked_ms)}
        </button>}
      {historyOpen && <>
        <div className="history-fields">
          <label>{t("archive.show")}
            <select disabled={locked} value={checked} onChange={e => void show(Number(e.target.value))}>
              {rows.map(row => <option key={row.checked_ms} value={row.checked_ms}>{label(row)}</option>)}
            </select>
          </label>
          <label>{t("archive.compare")}
            <select disabled={locked || !earlier.length} value={before ?? ""}
              onChange={e => void show(checked, e.target.value ? Number(e.target.value) : null)}>
              <option value="">{t("archive.none")}</option>
              {earlier.map(row => <option key={row.checked_ms} value={row.checked_ms}>{label(row)}</option>)}
            </select>
          </label>
        </div>
        <p className="audit-source">{t(!earlier.length && rows.length > 1 ? "archive.first" : "archive.keep")}</p>
      </>}
      {pending && <p role="status">{t("archive.loading")}</p>}
      {error && <p role="alert" className="feedback error">{error}</p>}
      {view?.previous && <Comparison previous={view.previous} selected={selected}/>}
      {view && !selected.profile_key_fingerprint && <p className="audit-source">{t("archive.unknownKey")}</p>}
    </div>
    {children(selected, before !== null)}
    {exporting && <ExportDialog query={{ shown: profile, checked, before }} close={() => setExporting(false)} />}
  </>;
}

function Comparison({ previous, selected }: {previous: NonNullable<ReportSelection["previous"]>; selected: AccessAudit}) {
  const old = loginAssurance({ ...selected, report: previous.report, profile_key_fingerprint: previous.scan_key });
  const current = loginAssurance(selected);
  const changes = visibleComparisonChanges(selected.comparison);
  const groups = selected.group_changes;
  const comparableGroups = groups?.previous_complete && selected.report.session_groups?.complete;
  const changedUid = previous.report.uid !== selected.report.uid;
  const keyChanged = previous.scan_key && selected.profile_key_fingerprint && previous.scan_key !== selected.profile_key_fingerprint;
  const status = selected.comparison?.policy_status ?? "legacy";
  return <section className="history-comparison" aria-label={t("archive.delta")} aria-live="polite">
    <h3>{t("archive.delta")}</h3>
    <div className="history-table">
      <b>{t("audit.report")}</b>
      <time>{reportTime(previous.checked_ms)}</time><time>{reportTime(selected.checked_ms)}</time>
      {(["password", "key"] as const).map(item =>
        <div className="history-check" key={item}>
          <span>{t(`accessCheck.${item}`)}</span>
          <span>{t(`accessCheck.${old[item]}`)}</span>
          <span>{t(`accessCheck.${current[item]}`)}</span>
        </div>)}
    </div>
    {changedUid && <p className="warning">{t("archive.uid")} · {previous.report.uid} → {selected.report.uid}</p>}
    {keyChanged && <p className="warning">{t("archive.changedKey")}</p>}
    <p>{t("archive.keys")} · {selected.comparable ?
      `+${selected.added.length} / −${selected.removed.length}` : t("archive.unavailable")}</p>
    {!changedUid && <p>{t("audit.groups")} · {comparableGroups ?
      `+${groups.added.length} / −${groups.removed.length}` : t("archive.unavailable")}</p>}
    {!!selected.option_changes?.length && <p>{t("options.changes")} · {selected.option_changes.length}</p>}
    {!changedUid && groups && selected.report.session_groups && groups.previous_gid_zero !== selected.report.session_groups.gid_zero &&
      <p className="warning">{t("sessionGroupChanges.gidChanged")}</p>}
    <p>{t("archive.fields")} · {changes.filter(c => c.after !== null).length}</p>
    {changes.some(c => c.after === null) && <p className="warning">{t("audit.diff.lost")} · {changes.filter(c => c.after === null).length}</p>}
    <p className="audit-source">{t(`audit.diff.status.${status}`)}</p>
    <details className="review-details">
      <summary>{t("archive.details")}</summary>
      {changes.map(({ field, before, after }) => <p key={field}>
        {fieldLabels[field]} · {fieldValue(field, before)} → {fieldValue(field, after)}
      </p>)}
      {selected.option_changes?.map(change => <p key={change.fingerprint}>
        <code>{change.fingerprint}</code> · {change.before.map(v => v.join(", ") || "—").join(" / ")} → {change.after.map(v => v.join(", ") || "—").join(" / ")}
      </p>)}
      {[...selected.added, ...groups?.added ?? []].map(v => <p key={v}><code>+ {v}</code></p>)}
      {[...selected.removed, ...groups?.removed ?? []].map(v => <p key={v}><code>− {v}</code></p>)}
      <p className="audit-source">{t("archive.scope")}</p>
    </details>
  </section>;
}

function ExportDialog({query, close}: {query: ReportQuery; close: () => void}) {
  const [format, setFormat] = useState<ExportFormat>("markdown");
  const [full, setFull] = useState(false);
  const [localizedPreview, setPreview] = useState<ExportPreview & {language: Language}>();
  const [path, setPath] = useState("");
  const [error, setError] = useState("");
  const [saving, setSaving] = useState(false);
  const [copied, setCopied] = useState(false);
  const {shown, checked, before} = query;
  const language = getLanguage();
  const preview = localizedPreview?.language === language ? localizedPreview : undefined;
  useEffect(() => {
    let active = true;
    setPreview(undefined);
    setError("");
    previewAccessReport({shown, checked, before}, format, full, language)
      .then(value => {if (active) setPreview({...value, language});})
      .catch(e => {if (active) setError(describeError(e));});
    return () => {active = false;};
  }, [shown, checked, before, format, full, language]);
  async function save() {
    if (!preview || saving) return;
    setError("");
    setSaving(true);
    try { setPath(await exportAccessReport(query, format, full, preview.revision, language)); }
    catch (e) { setError(describeError(e)); }
    finally { setSaving(false); }
  }
  return <Modal titleId="report-export-title">
    <div className="stack report-export">
      <h2 id="report-export-title">{t(before !== null ? "archive.exportPair" : "archive.exportTitle")}</h2>
      <p>{before !== null && reportTime(before) + " → "}{reportTime(checked)}</p>
      {path ? <div role="status"><b>{t("archive.done")}</b><code>{path}</code></div> : <>
        <select aria-label={t("archive.format")} value={format} disabled={saving}
          onChange={e => setFormat(e.target.value as ExportFormat)}>
          <option value="markdown">Markdown (.md)</option><option value="json">JSON (.json)</option>
        </select>
        <label><input type="checkbox" checked={full} disabled={saving}
          onChange={e => setFull(e.target.checked)}/>{t("archive.full")}</label>
        <p className={full ? "warning" : "audit-source"}>{t(full ? "archive.warn" : "archive.masked")} {t("archive.plaintext")}</p>
        <pre aria-label={t("archive.preview")} tabIndex={0}>{preview?.text ?? (error ? "" : t("archive.loading"))}</pre>
      </>}
      {error && <p role="alert" className="feedback error">{error}</p>}
      <div className="history-tools">
        <button className="btn" data-close disabled={saving} onClick={close}>{t(path ? "common.close" : "common.cancel")}</button>
        {path ? <button className="btn" onClick={() => void copyFromCommand(Promise.resolve(path))
          .then(() => setCopied(true)).catch(e => setError(describeError(e)))}>
          {t(copied ? "archive.copied" : "archive.copy")}</button> :
          <button className="btn primary" disabled={!preview || saving} onClick={() => void save()}>{t("archive.save")}</button>}
      </div>
    </div>
  </Modal>;
}
