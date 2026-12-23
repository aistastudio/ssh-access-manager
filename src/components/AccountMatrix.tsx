import { useEffect, useLayoutEffect, useMemo, useRef, useState } from "react";
import { ArrowUpRight, ChevronDown, ChevronLeft, ChevronRight, Search } from "lucide-react";
import { formatLocalTime, t } from "../i18n";
import type { MatrixRow } from "../lib/audit";
import {
  accountCoverageKinds, accountFilters, accountFilterCounts, accountInventory, accountPage,
  groupAccountPage, matchesAccountFilter, searchAccounts,
  type AccountEntry, type AccountFilter, type AccountProfile,
} from "../lib/accountMatrix";
import { endpoint } from "./Ui";
import "./accountMatrix.css";

type Props = { rows: MatrixRow[]; open: (row: MatrixRow) => void; disabled: boolean; demo?: boolean };
type ProfileProps = Pick<Props, "open" | "disabled" | "demo"> & { profile: AccountProfile };

function ProfileSummary({ profile, open, disabled, demo }: ProfileProps) {
  const { row, snapshot, evidence, coverage } = profile;
  return <div className="account-matrix-profile" data-profile-id={row.id} data-account-coverage={coverage}
    data-status={evidence?.status} data-groups-status={evidence?.groups_status}>
    <div className="account-matrix-profile-identity">
      <b>{row.name}</b>
      <code>{endpoint(row)}</code>
      <small>{row.alias}</small>
    </div>
    <div className="account-matrix-profile-coverage">
      <b>{t(`accountMatrix.coverage.${coverage}`)}</b>
      {evidence && <>
        <small><code>/etc/passwd</code> · {t(`accounts.status.${evidence.status}`)}</small>
        <small><code>/etc/group</code> · {t(`accounts.status.${evidence.groups_status}`)}</small>
        <small>{t("accounts.observedCount").replace("{count}", String(evidence.users.length))}</small>
      </>}
      {!snapshot && <small>{t(`matrix.state.${row.state}`)}</small>}
    </div>
    <div className="account-matrix-profile-source">
      {snapshot && <>
        <time dateTime={new Date(snapshot.checked_ms).toISOString()}>
          {formatLocalTime(new Date(snapshot.checked_ms).toISOString())}
        </time>
        <small>{t(demo ? "matrix.sourceDemo" : snapshot.stored ? "audit.stored" : "audit.sessionOnly")}</small>
      </>}
      <button type="button" className="link matrix-open" aria-label={`${t("matrix.openProfile")} · ${row.name}`}
        disabled={disabled} onClick={() => open(row)}>
        {t("matrix.openProfile")} <ArrowUpRight size={13} aria-hidden="true" />
      </button>
    </div>
  </div>;
}

function AccountRow({ entry }: { entry: AccountEntry }) {
  const { account, profile, sharedUid, adminGroups, dockerGroup } = entry;
  const completeGroups = profile.evidence?.groups_status === "read";
  return <li className="account-matrix-row" data-account-name={account.name} data-profile-id={profile.row.id}
    data-uid={account.uid} data-shared-uid={sharedUid} data-admin-group={adminGroups.length > 0} data-docker-group={dockerGroup}>
    <div className="account-matrix-account-identity">
      <code>{account.name}</code>
      <span>UID {account.uid} · GID {account.gid}</span>
      {(account.uid === 0 || sharedUid || adminGroups.length > 0 || dockerGroup) &&
        <ul className="account-matrix-flags" aria-label={t("accountMatrix.flags")}>
          {account.uid === 0 && <li data-account-flag="uidZero" className="warning">UID 0</li>}
          {sharedUid && <li data-account-flag="sharedUid">{t("accountMatrix.sharedUidFlag")}</li>}
          {adminGroups.length > 0 && <li data-account-flag="adminGroup">{t("accountMatrix.adminGroupFlag").replace("{names}", adminGroups.join(", "))}</li>}
          {dockerGroup && <li data-account-flag="dockerGroup">{t("accountMatrix.dockerGroupFlag")}</li>}
        </ul>}
    </div>
    <dl className="account-matrix-groups">
      <dt>{t("accounts.primaryGroup")}</dt>
      <dd>{account.primary_group ?? t("accounts.unknown")}</dd>
      <dt>{t("accounts.groups")}</dt>
      <dd>{account.groups.length ? account.groups.join(", ") : t(completeGroups ? "accounts.noGroups" : "accounts.unknown")}</dd>
      {!completeGroups && <dd className="account-matrix-group-note warning">{t("accountMatrix.incompleteGroups")}</dd>}
    </dl>
  </li>;
}

function PageControls({ page, totalPages, onPage, kind, disabled }: {
  page: number; totalPages: number; onPage: (page: number) => void; kind: "coverage" | "records"; disabled: boolean;
}) {
  if (totalPages <= 1) return null;
  return <nav className="account-matrix-pagination" data-account-pagination={kind} aria-label={t(`accountMatrix.pagination.${kind}`)}>
    <button type="button" className="btn" data-page-action="previous" disabled={disabled || page === 1} onClick={() => onPage(page - 1)}>
      <ChevronLeft size={15} aria-hidden="true" />{t("accountMatrix.previousPage")}
    </button>
    <span role="status">{t("accountMatrix.page").replace("{page}", String(page)).replace("{total}", String(totalPages))}</span>
    <button type="button" className="btn" data-page-action="next" disabled={disabled || page === totalPages} onClick={() => onPage(page + 1)}>
      {t("accountMatrix.nextPage")}<ChevronRight size={15} aria-hidden="true" />
    </button>
  </nav>;
}

export function AccountMatrix({ rows, open, disabled, demo }: Props) {
  const [query, setQuery] = useState("");
  const [filter, setFilter] = useState<AccountFilter>("all");
  const [recordPage, setRecordPage] = useState(1);
  const [coveragePage, setCoveragePage] = useState(1);
  const coverageList = useRef<HTMLUListElement>(null);
  const recordList = useRef<HTMLUListElement>(null);
  const pageFocus = useRef<"coverage" | "records" | null>(null);
  const inventory = useMemo(() => accountInventory(rows), [rows]);
  const searched = useMemo(() => searchAccounts(inventory.entries, query), [inventory, query]);
  const counts = useMemo(() => accountFilterCounts(searched), [searched]);
  const matched = useMemo(() => searched.filter(entry => matchesAccountFilter(entry, filter)), [searched, filter]);
  const coverage = accountPage(inventory.profiles, coveragePage);
  const records = accountPage(matched, recordPage);
  const groups = groupAccountPage(records.items);

  function changePage(kind: "coverage" | "records", page: number) {
    pageFocus.current = kind;
    if (kind === "coverage") setCoveragePage(page);
    else setRecordPage(page);
  }
  useLayoutEffect(() => {
    if (pageFocus.current === null) return;
    const list = pageFocus.current === "coverage" ? coverageList.current : recordList.current;
    pageFocus.current = null;
    list?.focus({ preventScroll: true });
    list?.scrollIntoView({ block: "start", inline: "nearest" });
  }, [coveragePage, recordPage]);

  function reset() {
    setQuery("");
    setFilter("all");
    setRecordPage(1);
  }
  useEffect(() => {
    reset();
    setCoveragePage(1);
  }, [rows]);

  return <section className="account-matrix" aria-label={t("accountMatrix.title")}>
    <div className="account-matrix-overview">
      <h3>{t("accountMatrix.title")}</h3>
      <div className="account-matrix-coverage" role="group" aria-label={t("accountMatrix.coverageTitle")}>
        {accountCoverageKinds.map(kind => <div key={kind} data-account-coverage-count={kind}>
          <strong>{inventory.coverageCounts[kind]}</strong>
          <span>{t(`accountMatrix.coverage.${kind}`)}</span>
        </div>)}
      </div>
      <details className="review-details">
        <summary>{t("review.explain")}</summary>
      <p className="account-matrix-note">{t("accounts.scope")}</p>
      <p className="account-matrix-note">{t("accountMatrix.coverageScope").replace("{total}", String(inventory.profiles.length))}</p>
        <p className="account-matrix-note">{t("accountMatrix.filterScope")}</p>
      </details>
      {inventory.profiles.length > 0 && <details className="account-matrix-coverage-details">
        <summary>{t("accountMatrix.coverageDetails")}<ChevronDown size={16} aria-hidden="true" /></summary>
        <ul className="account-matrix-coverage-list" ref={coverageList} tabIndex={-1} aria-label={t("accountMatrix.coverageTitle")}>
          {coverage.items.map(profile => <li key={profile.row.id}>
            <ProfileSummary profile={profile} open={open} disabled={disabled} demo={demo} />
          </li>)}
        </ul>
        <PageControls {...coverage} kind="coverage" onPage={page => changePage("coverage", page)} disabled={disabled} />
      </details>}
    </div>
    <div className="account-matrix-controls">
      <div className="search-field">
        <Search size={16} aria-hidden="true" />
        <input type="search" aria-label={t("accountMatrix.search")} placeholder={t("accountMatrix.search")}
          value={query} disabled={disabled} onChange={event => {
            setQuery(event.target.value);
            setRecordPage(1);
          }} />
      </div>
      <select className="control" aria-label={t("accountMatrix.filter")} value={filter} disabled={disabled}
        onChange={event => {
          setFilter(event.target.value as AccountFilter);
          setRecordPage(1);
        }}>
        {accountFilters.map(value => <option key={value} value={value}>{t(`accountMatrix.filter.${value}`)} · {counts[value]}</option>)}
      </select>
      <button type="button" className="link" data-account-reset disabled={disabled || (!query && filter === "all")}
        onClick={reset}>{t("accountMatrix.reset")}</button>
    </div>
    <p className="account-matrix-count" role="status" data-account-total={inventory.entries.length} data-account-matched={matched.length}>
      {t("accountMatrix.resultCount").replace("{matched}", String(matched.length)).replace("{total}", String(inventory.entries.length))}
      {matched.length > 0 && <> · {t("accountMatrix.resultRange").replace("{start}", String(records.start)).replace("{end}", String(records.end))}</>}
    </p>
    {groups.length > 0 ? <ul className="account-matrix-results" ref={recordList} tabIndex={-1} aria-label={t("accountMatrix.title")}>
      {groups.map(({ profile, entries }) => <li className="account-matrix-profile-result" key={profile.row.id}>
        <ProfileSummary profile={profile} open={open} disabled={disabled} demo={demo} />
        <ul aria-label={`${t("accounts.title")} · ${profile.row.name}`}>
          {entries.map(entry => <AccountRow key={entry.account.name} entry={entry} />)}
        </ul>
      </li>)}
    </ul> : <p className="empty">{t(inventory.entries.length > 0 ? "accounts.noMatches" : "accounts.noRecords")}</p>}
    <PageControls {...records} kind="records" onPage={page => changePage("records", page)} disabled={disabled} />
  </section>;
}
