import { useEffect, useMemo, useRef, useState } from "react";
import {
  ClipboardCheck,
  RefreshCw,
  Search,
  ChevronDown,
  ChevronUp,
} from "lucide-react";
import { t, formatLocalTime, type MessageKey } from "../i18n";
import {
  auditAccess,
  prepareAccessAudit,
  lastAccessAudit,
  cancelAccessAudit,
  type AccessAudit,
  type AccessReport,
  type LoginRecord,
  type LoginQuality,
  type KeyLine,
  type JournalHours,
} from "../lib/audit";
import type { ServerProfile } from "../lib/connect";
import { fingerprintPath } from "../lib/loginPath";
import { ManualPolicy, newTransfer } from "./ManualPolicy";
import { AuditPolicy } from "./AuditPolicy";
import { LoginRules } from "./LoginRules";
import { RootPolicy } from "./RootPolicy";
import { KeyAccess } from "./KeyAccess";
import { FingerprintPath, LoginPath } from "./LoginPath";
import { KeyOptions, differentOptions, OptionChanges } from "./KeyOptions";
import { LinePolicy } from "./LinePolicy";
import { ReportHistory, reportTime } from "./ReportHistory";
import { AuditComparison } from "./AuditComparison";
import { ServerRisk } from "./ServerRisk";
import { Modal, describeError, endpoint } from "./Ui";
import { ClipboardKeySearch, useClipboardKeySearch } from "./ClipboardKeySearch";
import { observedKeys } from "../lib/keyFiles";
import { ExtraCoverage, ExtraKeyFileGroup } from "./ExtraKeyFiles";
import { LocalAccounts } from "./LocalAccounts";
import { AddressProbe } from "./AddressProbe";
import { JournalConsent, SshJournalSection } from "./SshJournal";
import { auditVerdict, type VerdictItem } from "../lib/auditVerdict";
import { reviewTopics, type ReviewTopic } from "../lib/reviewSummary";
import { LoginAssurance, ReviewSummary } from "./ReviewSummary";
import { PrivilegeReview } from "./PrivilegeReview";

interface Props {
  profile: ServerProfile;
  allowed: boolean;
  busy: boolean;
  run: (task: () => Promise<void>) => Promise<void>;
  onTrustLost: (message: string) => void;
}

function auditTime(ms: number) {
  return formatLocalTime(new Date(ms).toISOString());
}

export function AccessAuditPanel({
  profile,
  allowed,
  busy,
  run,
  onTrustLost,
}: Props) {
  if (!allowed) {
    return (
      <section className="check-box" aria-labelledby="audit-title">
        <div>
          <h3 id="audit-title">
            <ClipboardCheck size={17} />
            {t("audit.title")}
          </h3>
          <p>{t("audit.unavailable")}</p>
        </div>
        <button className="btn" disabled>
          {t("audit.open")}
        </button>
      </section>
    );
  }
  return (
    <AvailableAudit
      key={JSON.stringify(profile)}
      profile={profile}
      busy={busy}
      run={run}
      onTrustLost={onTrustLost}
    />
  );
}

function isHostKeyChanged(e: unknown) {
  return (
    !!e && typeof e === "object" && "code" in e && e.code === "HostKeyChanged"
  );
}

interface ActiveAudit {
  id: number;
  stopping: boolean;
  ticket?: string;
}

function AvailableAudit({
  profile,
  busy,
  run,
  onTrustLost,
}: Omit<Props, "allowed">) {
  const [confirm, setConfirm] = useState(false);
  const [manual, setManual] = useState<string>();
  const [ready, setReady] = useState(false);
  const [checkRoot, setCheckRoot] = useState(false);
  const [checkSudo, setCheckSudo] = useState(false);
  const [checkAccounts, setCheckAccounts] = useState(false);
  const [compareAddress, setCompareAddress] = useState(false);
  const [compareAddressSudo, setCompareAddressSudo] = useState(false);
  const [journalHours, setJournalHours] = useState<JournalHours>();
  const [audit, setAudit] = useState<AccessAudit | null>(null);
  const [status, setStatus] = useState<
    "loading" | "idle" | "running" | "stopping" | "stopped"
  >("loading");
  const [error, setError] = useState("");
  const [cache, setCache] = useState(false);
  const generation = useRef(0);
  const active = useRef<ActiveAudit | null>(null);
  useEffect(() => {
    const id = ++generation.current;
    lastAccessAudit(profile)
      .then((value) => {
        if (id !== generation.current) return;
        setAudit(value);
        setCache(!!value);
        setStatus("idle");
      })
      .catch((e) => {
        if (id !== generation.current) return;
        if (isHostKeyChanged(e)) {
          onTrustLost(describeError(e));
          return;
        }
        setError(t("audit.cacheError"));
        setStatus("idle");
      });
    return () => {
      generation.current++;
      const scan = active.current;
      active.current = null;
      if (scan?.ticket && !scan.stopping) {
        void cancelAccessAudit(profile, scan.ticket).catch(() => {});
      }
    };
  }, [profile, onTrustLost]);

  function resetConsents() {
    setManual(undefined);
    setReady(false);
    setCheckRoot(false);
    setCheckSudo(false);
    setCheckAccounts(false);
    setCompareAddress(false);
    setCompareAddressSudo(false);
    setJournalHours(undefined);
  }

  function closeConfirm() {
    resetConsents();
    setConfirm(false);
  }

  function start() {
    if (!confirm || (manual && !ready) || busy || status === "loading" || active.current) return;
    const id = ++generation.current;
    const scan: ActiveAudit = { id, stopping: false };
    active.current = scan;
    const requestedRoot = checkRoot;
    const requestedSudo = checkSudo;
    const requestedAccounts = checkAccounts;
    const requestedAddress = compareAddress;
    const requestedAddressSudo = checkSudo && compareAddress && compareAddressSudo;
    const requestedJournal = journalHours;
    closeConfirm();
    setStatus("running");
    setError("");
    // Keep an earlier snapshot explicitly labelled as such if the new scan is stopped or fails.
    setCache(!!audit);
    void run(async () => {
      try {
        const ticket = await prepareAccessAudit(profile, requestedRoot, requestedSudo, requestedAccounts, requestedAddress, requestedAddressSudo, requestedJournal, manual);
        scan.ticket = ticket;
        if (id !== generation.current || scan.stopping) {
          await cancelAccessAudit(profile, ticket);
          if (id === generation.current) setStatus("stopped");
          return;
        }
        const value = await auditAccess(profile, ticket);
        if (id !== generation.current) return;
        setAudit(value);
        setCache(false);
        setError("");
        setStatus("idle");
      } catch (e) {
        if (id !== generation.current) return;
        if (isHostKeyChanged(e)) {
          onTrustLost(describeError(e));
        } else if (describeError(e) === t("audit.cancelled")) {
          setStatus("stopped");
          setError("");
        } else {
          setError(describeError(e));
          setStatus("idle");
        }
      } finally {
        if (active.current?.id === id) active.current = null;
      }
    });
  }

  async function stop() {
    const scan = active.current;
    if (!scan || scan.stopping) return;
    scan.stopping = true;
    setStatus("stopping");
    setError("");
    if (!scan.ticket) return;
    try {
      await cancelAccessAudit(profile, scan.ticket);
    } catch (e) {
      if (active.current !== scan) return;
      scan.stopping = false;
      setError(describeError(e));
      setStatus("running");
    }
  }
  const scanning = status === "running" || status === "stopping";
  return (
    <section className="audit-panel" aria-labelledby="audit-title">
      <div className="check-box">
        <div>
          <h3 id="audit-title">
            <ClipboardCheck size={17} />
            {t("audit.title")}
          </h3>
          <p>{t("audit.hint")}</p>
        </div>
        {scanning ? (
          <button
            className="btn"
            disabled={status === "stopping"}
            onClick={() => void stop()}
          >
            {t("audit.stop")}
          </button>
        ) : (
          <button
            className="btn"
            disabled={busy || status === "loading"}
            onClick={() => { resetConsents(); setConfirm(true); }}
          >
            {!!audit && <RefreshCw size={15} />}
            {t(audit ? "audit.again" : "audit.open")}
          </button>
        )}
      </div>
      {status === "loading" && !error && (
        <p role="status" className="audit-source">
          {t("audit.loading")}
        </p>
      )}
      {scanning && (
        <p role="status" className="feedback">
          {t(status === "stopping" ? "audit.stopping" : "audit.running")}
        </p>
      )}
      {status === "stopped" && (
        <p role="status" className="feedback">
          {t("audit.cancelled")}
        </p>
      )}
      {error && (
        <p role="alert" className="feedback error">
          {error}
        </p>
      )}
      {audit && !scanning && (
        <ReportHistory latest={audit} profile={profile} disabled={busy || confirm} key={audit.checked_ms} onTrustLost={onTrustLost}>
          {(selected, comparing) => <AuditResult audit={selected} cached={cache}
            archived={selected.checked_ms !== audit.checked_ms} comparing={comparing}
            searchDisabled={busy || confirm} key={JSON.stringify([selected.checked_ms, comparing, selected.previous_ms])} />}
        </ReportHistory>
      )}
      {confirm && (
        <Modal titleId="confirm-audit-title">
          <div className="stack audit-confirm">
            <div className="row-between">
              <h2 id="confirm-audit-title">{t("audit.confirm")}</h2>
              <button className="link" onClick={() => {
                resetConsents();
                if (!manual) setManual(newTransfer());
              }}>{t(manual ? "manual.back" : "manual.open")}</button>
            </div>
            {manual ? <ManualPolicy token={manual} target={endpoint(profile)} ready={ready} onReady={setReady}/> : <>
            <div className="audit-confirm-scope" role="region" aria-label={t("audit.scopeTitle")} tabIndex={0}>
              <p>
                <b>{profile.name}</b> · <code>{endpoint(profile)}</code>
              </p>
              <div className="review-scope">
                <p>{t("review.start")}</p>
                <p className="audit-source">{t("review.storage")}</p>
              </div>
              <JournalConsent hours={journalHours} onChange={setJournalHours} />
              <details className="review-details">
                <summary>{t("review.details")}</summary>
                <p>{t("audit.confirmHelp")}</p>
                <ul className="audit-scope">
                  <li>{t("audit.scopeAccount")}</li>
                  <li>{t("audit.scopeKeys")}</li>
                  <li>{t("extraKeys.consent")}</li>
                  <li>{t("audit.scopePolicy")}</li>
                  <li>{t("audit.scopeSessions")}</li>
                  <li>{t("accounts.consentScope")}</li>
                  <li>{t("addressProbe.consentScope")}</li>
                </ul>
                <p>{t("sudoConsent.storage")}</p>
                <p>{t("sshJournal.consentHelp")}</p>
              </details>
            </div>
            <div className="audit-consents" role="group" aria-labelledby="audit-optional">
              <b id="audit-optional">{t("review.optional")}</b>
              <div className="root-consent">
                <label>
                  <input type="checkbox" checked={checkRoot} onChange={(e) => setCheckRoot(e.target.checked)} aria-describedby="root-consent-help" />
                  <span>{t("rootPolicy.check")}</span>
                </label>
                <p hidden={!checkRoot} id="root-consent-help" className="audit-source">{t("rootPolicy.checkHelp")}</p>
              </div>
              <div className="root-consent">
                <label>
                  <input type="checkbox" checked={checkSudo} onChange={(e) => {
                    setCheckSudo(e.target.checked);
                    if (!e.target.checked) setCompareAddressSudo(false);
                  }} aria-describedby="sudo-consent-help sudo-consent-command" />
                  <span>{t("sudoConsent.check")}</span>
                </label>
                <p hidden={!checkSudo} id="sudo-consent-help" className="audit-source">{t("sudoConsent.help")}</p>
                <code hidden={!checkSudo} id="sudo-consent-command">/usr/bin/sudo -n -k -u root -- /usr/sbin/sshd -T -C &lt;{t("audit.contextPlaceholder")}&gt;</code>
              </div>
              <div className="root-consent">
                <label>
                  <input type="checkbox" checked={checkAccounts} onChange={(e) => setCheckAccounts(e.target.checked)} aria-describedby="accounts-consent-help" />
                  <span>{t("accounts.check")}</span>
                </label>
                <p hidden={!checkAccounts} id="accounts-consent-help" className="audit-source">{t("accounts.checkHelp")}</p>
              </div>
              <div className="root-consent">
                <label>
                  <input id="address-consent" type="checkbox" checked={compareAddress} onChange={(e) => {
                    setCompareAddress(e.target.checked);
                    if (!e.target.checked) setCompareAddressSudo(false);
                  }} aria-describedby="address-consent-help" />
                  <span>{t("addressProbe.check")}</span>
                </label>
                <p hidden={!compareAddress} id="address-consent-help" className="audit-source">{t("addressProbe.checkHelp")}</p>
              </div>
              {checkSudo && compareAddress && <div className="root-consent address-sudo-consent">
                <label>
                  <input id="address-sudo-consent" type="checkbox" checked={compareAddressSudo}
                    onChange={(e) => setCompareAddressSudo(e.target.checked)} aria-describedby="address-sudo-consent-help sudo-consent-command" />
                  <span>{t("addressProbe.sudoCheck")}</span>
                </label>
                <p id="address-sudo-consent-help" className="audit-source">{t("addressProbe.sudoHelp")}</p>
              </div>}
            </div>
            </>}
            <p className="feedback warning">{t(manual ? "manual.warning" : checkSudo ? "sudoConsent.warning" : "audit.confirmWarning")}</p>
            <div className="actions end">
              <button
                className="btn"
                data-close
                onClick={closeConfirm}
              >
                {t("common.cancel")}
              </button>
              <button
                className="btn primary"
                disabled={busy || scanning || status === "loading" || (!!manual && !ready)}
                onClick={start}
              >
                {t("audit.start")}
              </button>
            </div>
          </div>
        </Modal>
      )}
    </section>
  );
}

function AuditResult({
  audit,
  cached,
  archived,
  comparing,
  searchDisabled,
}: {
  audit: AccessAudit;
  cached: boolean;
  archived: boolean;
  comparing: boolean;
  searchDisabled: boolean;
}) {
  const { report } = audit;
  const { groups, optional } = useMemo(() => auditVerdict(audit, cached && !archived && !comparing), [audit, cached, archived, comparing]);
  const [opened, setOpened] = useState<readonly ReviewTopic[]>([]);
  const expanded = opened.length === reviewTopics.length;
  const headings = useRef<Partial<Record<ReviewTopic, HTMLButtonElement>>>({});
  const [keySelection, setKeySelection] = useState(0);
  function part(...titles: MessageKey[]) {
    return { className: "review-part review-details", open: expanded, "data-for": titles.join(" ") };
  }
  function show({ topic, title, line }: VerdictItem) {
    // Drop an old search filter so the matched line is always reachable.
    if (line != null) setKeySelection(value => value + 1);
    setOpened(current => current.includes(topic) ? current : [...current, topic]);
    requestAnimationFrame(() => {
      const button = headings.current[topic];
      const parts = button?.parentElement?.querySelectorAll<HTMLDetailsElement>(".review-part");
      parts?.forEach(part => {
        if (part.dataset.for?.split(" ").includes(title)) part.open = true;
      });
      const badge = line != null && button?.parentElement?.querySelector<HTMLElement>(".profile-key-badge[data-direct]");
      const target = badge || button;
      target?.focus({ preventScroll: true });
      target?.scrollIntoView({ block: badge ? "center" : "start" });
    });
  }
  const content = {
    login: <>
      <LoginPath report={report} />
      <details {...part("verdict.policy", "review.title.partial", "review.title.password", "review.title.emptyPasswords", "review.title.strict", "review.title.method", "review.title.excluded", "verdict.sudo", "review.title.additional")}>
        <summary>{t("audit.policy")}</summary>
        <AuditPolicy report={report} checkedMs={audit.checked_ms} />
      </details>
      <details {...part("review.title.rules")}>
        <summary>{t("loginRules.title")}</summary>
        <LoginRules report={report} />
      </details>
      {report.root_policy && <details {...part("review.title.root", "review.title.rootMissing")}>
        <summary>{t("rootPolicy.titleCompact")}</summary>
        <RootPolicy report={report} />
      </details>}
      {report.address_probe && <details {...part("review.title.address", "review.title.addressMissing")}>
        <summary>{t("addressProbe.title")}</summary>
        <AddressProbe report={report} />
      </details>}
    </>,
    account: <>
      <section className="audit-section">
        <h3>{t("audit.account")}</h3>
        <dl>
          <dt>{t("server.login")}</dt>
          <dd><code>{report.user}</code> · UID {report.uid}</dd>
          <dt>{t("audit.groups")}</dt>
          <dd>{report.groups.length ? report.groups.join(", ") : t("audit.noGroups")}</dd>
        </dl>
      </section>
      <details {...part("review.title.adminGroup", "review.title.privileged", "review.title.uid", "review.title.groups", "review.title.membership", "verdict.groups")}>
        <summary>{t("privileges.titleCompact")}</summary>
        <p>{t("audit.accountSource")}</p>
        <PrivilegeReview report={report} groupChanges={audit.group_changes} />
      </details>
      {report.accounts && <details {...part("review.title.accounts", "review.title.extraRoot")}>
        <summary>{t("accounts.title")}</summary>
        <LocalAccounts accounts={report.accounts} />
      </details>}
    </>,
    keys: <>
      <KeyState report={report} />
      <details {...part("verdict.permissions", "review.title.permissions", "review.title.unknownPermissions")}>
        <summary>{t("audit.permissions")}</summary>
        <ServerRisk report={report} />
      </details>
      <KeyList key={keySelection} report={report} profileKey={audit.profile_key_fingerprint} detailed={expanded} searchDisabled={searchDisabled} />
      <details {...part()}>
        <summary>{t(report.policy ? "verdict.keyHelp" : "verdict.keyUnknown")}</summary>
        <KeyAccess report={report} />
      </details>
      <details {...part()}>
        <summary>{t("verdict.keyDetails")}</summary>
        <p>{t("verdict.keyRule")}</p>
        <p>~/.ssh/authorized_keys · {t("audit.keysSource")}</p>
        <p>{t("extraKeys.searchScope")}</p>
        <p>{t("extraKeys.scope")}</p>
        <p>{t("extraKeys.observedOnly")}</p>
        <p>{t("options.limits")}</p>
      </details>
    </>,
    changes: <>
      {archived && !comparing ? <p>{t("archive.chooseBase")}</p> : <>
        <AuditComparison snapshot={audit} />
        <Changes audit={audit} />
      </>}
    </>,
    sessions: <>
      <details {...part("verdict.sessions")}>
        <summary>{t("audit.logins")}</summary>
        <LoginEvidence report={report} checkedMs={audit.checked_ms} />
      </details>
      {report.ssh_journal && <details {...part("review.title.journal", "review.title.failed")}>
        <summary>{t("sshJournal.title")}</summary>
        <SshJournalSection journal={report.ssh_journal} />
      </details>}
    </>,
  };
  return (
    <div className="audit-report">
      <header className="audit-overview">
        <div className="row-between">
          <div aria-live="polite">
            <h3>{t(archived ? "archive.saved" : comparing ? "audit.report" : cached ? "audit.cached" : "audit.report")}</h3>
            <time dateTime={new Date(audit.checked_ms).toISOString()}>
              {reportTime(audit.checked_ms)}
            </time>
            <p className="audit-source">
              {t(audit.stored ? "audit.stored" : "audit.sessionOnly")}
            </p>
          </div>
          <button
            className="btn"
            aria-expanded={expanded}
            aria-controls="audit-report-body"
            onClick={() => setOpened(expanded ? [] : reviewTopics)}
          >
            {expanded ? <ChevronUp size={15} /> : <ChevronDown size={15} />}
            {t(expanded ? "audit.collapse" : "audit.expand")}
          </button>
        </div>
      </header>
      {report.sudo_policy === "manual" && <p className="audit-source">{t("manual.source")}</p>}
      <LoginAssurance audit={audit} />
      <ReviewSummary groups={groups} show={show} />
      <div className="audit-report-body" id="audit-report-body">
        {reviewTopics.map(topic => {
          const open = opened.includes(topic);
          return <div key={topic} className="review-topic">
            <button type="button" aria-expanded={open} aria-controls={`review-${topic}`}
              ref={node => { headings.current[topic] = node ?? undefined; }}
              onClick={() => setOpened(open ? opened.filter(id => id !== topic) : [...opened, topic])}>
              {t(`review.${topic}`)}
              <ChevronDown size={16} aria-hidden="true" />
            </button>
            <div className="review-content" id={`review-${topic}`} hidden={!open}>
              {open && content[topic]}
            </div>
          </div>;
        })}
        <details className="review-details">
          <summary>{t("verdict.limits")}</summary>
          {!!optional.length && <p><b>{t("verdict.optional")}</b> · {optional.map(t).join(", ")}</p>}
          <p>{t("verdict.keyRule")}</p>
          <p className="audit-source">{t("audit.evidence")}</p>
          <p className="audit-source">
            {t(report.sudo_policy ? "sudoConsent.gaps" : "audit.gaps")}
            {!report.ssh_journal && ` ${t("sshJournal.notRequested")}`}
          </p>
        </details>
      </div>
    </div>
  );
}

function KeyState({ report }: { report: AccessReport }) {
  const state = report.keys_state;
  return (
    <p
      className={
        "audit-key-state " +
        (state === "partial" || state === "unavailable" ? "warning" : "")
      }
    >
      {t(`audit.keys.${state}`)}
      {state === "ok" || state === "partial"
        ? ` · ${t("audit.lines")} ${report.keys.length}`
        : ""}
    </p>
  );
}

function KeyList({ report, profileKey, detailed, searchDisabled }: {
  report: AccessReport; profileKey?: string | null; detailed: boolean; searchDisabled: boolean;
}) {
  const [query, setQuery] = useState("");
  const [exactFingerprint, setExactFingerprint] = useState<string>();
  const results = useRef<HTMLDivElement>(null);
  const clipboardContext = useMemo(() => ({}), [report, searchDisabled, query, exactFingerprint]);
  const clipboardSearch = useClipboardKeySearch(clipboardContext, fingerprint => {
    setExactFingerprint(fingerprint);
    setQuery(fingerprint);
    requestAnimationFrame(() => {
      const lists = results.current?.querySelectorAll<HTMLUListElement>(".audit-key-rows");
      if (lists) (Array.from(lists).find(list => list.childElementCount > 0) ?? lists[0])?.focus();
    });
  });
  const needle = query.trim();
  const allKeys = observedKeys(report);
  const matchesQuery = (key: KeyLine) => exactFingerprint === undefined
    ? key.fingerprint.includes(needle) : key.fingerprint === exactFingerprint;
  const matches = allKeys.filter(matchesQuery);
  const grouped = new Map<string, KeyLine[]>();
  const standardGrouped = new Map<string, KeyLine[]>();
  for (const key of allKeys) {
    const lines = grouped.get(key.fingerprint) ?? [];
    lines.push(key);
    grouped.set(key.fingerprint, lines);
  }
  for (const key of report.keys) {
    const lines = standardGrouped.get(key.fingerprint) ?? [];
    lines.push(key);
    standardGrouped.set(key.fingerprint, lines);
  }

  function renderRows(lines: KeyLine[], standard: boolean) {
    return lines.filter(matchesQuery).map(key => {
      const allLines = grouped.get(key.fingerprint) ?? [];
      const standardLines = standardGrouped.get(key.fingerprint) ?? [];
      const profileMatch = !!profileKey && profileKey === key.fingerprint;
      const isCA = key.options?.includes("cert-authority");
      return <li key={key.line}>
        {profileMatch && <strong tabIndex={-1} data-direct={isCA ? undefined : true} className="profile-key-badge">
          {t(isCA ? "verdict.caBadge" : "verdict.badge")}
        </strong>}
        <code className="fingerprint">{key.fingerprint}</code>
        <small>{key.algorithm} · {t("audit.line")} {key.line}</small>
        <KeyOptions line={key} />
        {standard && <>
          <LinePolicy report={report} line={key} />
          {standardLines[0] === key &&
            <FingerprintPath report={report} profileMatch={profileMatch} path={fingerprintPath(report, key.fingerprint)} />}
        </>}
        {differentOptions(allLines) ? <small className="warning">{t("options.duplicates")}</small> :
          allLines.length > 1 && <small>{t("extraKeys.repeated")}</small>}
      </li>;
    });
  }

  return (
    <div className="audit-key-list" ref={results}>
      <ClipboardKeySearch state={clipboardSearch} disabled={searchDisabled}>
        <label className="field">
          {t("audit.search")}
          <div className="search-field">
            <Search size={16} />
            <input
              type="search"
              value={query}
              onChange={(e) => {
                clipboardSearch.invalidate();
                setExactFingerprint(undefined);
                setQuery(e.target.value);
              }}
              placeholder="SHA256:…"
            />
          </div>
        </label>
      </ClipboardKeySearch>
      {needle && (
        <p role="status" className="audit-source">
          {t("audit.matches")
            .replace("{matches}", String(matches.length))
            .replace("{total}", String(allKeys.length))}
        </p>
      )}
      <div className="audit-standard-keys">
        <h4><code>~/.ssh/authorized_keys</code></h4>
        <ul className="audit-key-rows" tabIndex={-1} aria-label="~/.ssh/authorized_keys">
          {renderRows(report.keys, true)}
        </ul>
      </div>
      {(detailed || !!report.extra_keys) && <section className="audit-extra-keys" aria-labelledby="audit-extra-keys-title">
        <h4 id="audit-extra-keys-title">{t("extraKeys.title")}</h4>
        <ExtraCoverage report={report} />
        {report.extra_keys?.files.map(file => <ExtraKeyFileGroup key={file.path} file={file}>
          <ul className="audit-key-rows" tabIndex={-1} aria-label={file.path}>
            {renderRows(file.keys, false)}
          </ul>
        </ExtraKeyFileGroup>)}
      </section>}
      {needle && !matches.length && <p className="feedback">{t("audit.noMatches")}</p>}
    </div>
  );
}

function Changes({ audit }: { audit: AccessAudit }) {
  return (
    <section className="audit-section">
      <h3>{t("audit.changes")}</h3>
      <p className="audit-source">{t("extraKeys.comparisonScope")}</p>
      {audit.previous_ms !== null && (
        <p className="audit-source">
          {t("audit.previous")} · {auditTime(audit.previous_ms)}
        </p>
      )}
      <OptionChanges changes={audit.option_changes} hasCommon={audit.report.keys.some((line) => !audit.added.includes(line.fingerprint))} />
      {audit.coverage_lost ? (
        <p className="feedback warning">{t("audit.coverageLost")}</p>
      ) : !audit.comparable ? (
        <p>{t("audit.noBaseline")}</p>
      ) : (
        <>
          <p className="audit-source">{t("audit.changeScope")}</p>
          <div className="audit-changes">
            <div>
              <b>
                {t("audit.added")} · {audit.added.length}
              </b>
              <ul>
                {audit.added.map((v) => (
                  <li key={v}>
                    <code>{v}</code>
                  </li>
                ))}
              </ul>
            </div>
            <div>
              <b>
                {t("audit.removed")} · {audit.removed.length}
              </b>
              <ul>
                {audit.removed.map((v) => (
                  <li key={v}>
                    <code>{v}</code>
                  </li>
                ))}
              </ul>
            </div>
          </div>
        </>
      )}
    </section>
  );
}

function LoginEvidence({ report, checkedMs }: { report: AccessReport; checkedMs: number }) {
  const [query, setQuery] = useState("");
  return (
    <section className="audit-section audit-login-evidence">
      <h3>{t("audit.logins")}</h3>
      <p className="audit-source">
        {t("audit.loginChecked")} · <time dateTime={new Date(checkedMs).toISOString()}>{reportTime(checkedMs)}</time>
      </p>
      <p className="audit-source">{t("audit.loginsSource")}</p>
      <label className="field">
        {t("audit.loginSearch")}
        <div className="search-field">
          <Search size={16} />
          <input type="search" value={query} onChange={(e) => setQuery(e.target.value)} placeholder={t("audit.loginSearchExample")} />
        </div>
      </label>
      <Logins title={t("audit.sessions")} records={report.sessions} quality={report.login_quality?.who} query={query} />
      <Logins title={t("audit.recent")} records={report.recent} quality={report.login_quality?.last} query={query} />
    </section>
  );
}

function Logins({ title, records, quality, query }: {
  title: string;
  records: LoginRecord[] | null;
  quality?: LoginQuality;
  query: string;
}) {
  const needle = query.trim().toLowerCase();
  const matches = records?.filter((item) =>
    [item.tty, item.source].some((value) => value?.toLowerCase().includes(needle))) ?? [];
  const state = quality ?? (records === null ? "unavailable" : "legacy");
  return (
    <div className="audit-logins">
      <h4>{title}</h4>
      <p className="audit-source">
        {records !== null && <>{t("audit.loginCount")} · {records.length} · </>}
        {t(`audit.loginQuality.${state}`)}
      </p>
      {records === null ? (
        <p>{t("audit.loginsUnknown")}</p>
      ) : records.length === 0 ? (
        <p>{t("audit.loginsEmpty")}</p>
      ) : (
        <>
          {needle && <p role="status" className="audit-source">
            {t("audit.matches").replace("{matches}", String(matches.length)).replace("{total}", String(records.length))}
          </p>}
          {records.some((item) => !item.history) && <p className="audit-source">{t("audit.loginTimezone")}</p>}
          {matches.length ? <ul>
            {matches.map((item, index) => (
              <li key={`${item.tty}-${item.time}-${index}`}>
                <div className="audit-login-identity">
                  <code>{item.tty}</code>
                  <span>{item.source ?? t("audit.sourceUnknown")}</span>
                </div>
                <small>{t("audit.loginStart")} · {item.time}{item.history && ` UTC${item.history.utc_offset}`}</small>
                {item.history?.status === "ended" && <small>{t("audit.loginEnd")} · {item.history.end_time} UTC{item.history.end_utc_offset}</small>}
                {item.history && <small>{t(`audit.loginStatus.${item.history.status}`)}</small>}
              </li>
            ))}
          </ul> : <p>{t("audit.loginNoMatches")}</p>}
        </>
      )}
    </div>
  );
}
