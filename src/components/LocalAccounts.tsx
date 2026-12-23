import { useId, useState } from "react";
import { ChevronDown, Search } from "lucide-react";
import { t } from "../i18n";
import type { AccountReadStatus, LocalAccount, LocalAccountEvidence } from "../lib/audit";

function matches(user: LocalAccount, needle: string) {
  return String(user.uid) === needle ||
    [user.name, user.primary_group, ...user.groups].some(value => value?.toLowerCase().includes(needle));
}

function AccountRow({ user, groupsStatus }: { user: LocalAccount; groupsStatus: AccountReadStatus }) {
  const shellName = user.shell?.split("/").pop();
  return (
    <li className={`local-account${user.uid === 0 ? " local-account--uid-zero" : ""}`}>
      <div className="local-account-identity">
        <code>{user.name}</code>
        <span><b className={user.uid === 0 ? "warning" : undefined}>UID {user.uid}</b> · GID {user.gid}</span>
      </div>
      <dl className="local-account-facts">
        <dt>{t("accounts.primaryGroup")}</dt>
        <dd>{user.primary_group ?? t("accounts.unknown")}</dd>
        <dt>{t("accounts.groups")}</dt>
        <dd>{user.groups.length ? user.groups.join(", ") : t(groupsStatus === "read" ? "accounts.noGroups" : "accounts.unknown")}</dd>
        <dt>{t("accounts.home")}</dt>
        <dd>{user.home === null ? t("accounts.unknown") : <code>{user.home}</code>}</dd>
        <dt>{t("accounts.shell")}</dt>
        <dd>{user.shell === null ? t("accounts.unknown") : <code>{user.shell}</code>}</dd>
      </dl>
      {(shellName === "nologin" || shellName === "false") &&
        <small className="local-account-shell-note">{t("accounts.shellHint")}</small>}
    </li>
  );
}

export function LocalAccounts({ accounts, compact = false }: { accounts: LocalAccountEvidence; compact?: boolean }) {
  const headingId = useId();
  const [query, setQuery] = useState("");
  const [expanded, setExpanded] = useState(false);
  const visible = !compact || expanded;
  const needle = query.trim().toLowerCase();
  const shown = visible ? accounts.users.filter(user => matches(user, needle)) : [];
  const privileged = accounts.users.filter(user => user.uid === 0).length;
  const incomplete = accounts.status !== "read" || accounts.groups_status !== "read";

  const body = visible && (
    <div className="local-accounts-body">
      <p className="audit-source">{t("accounts.scope")}</p>
      <div className="local-accounts-coverage">
        <p data-source="passwd" data-status={accounts.status} className={accounts.status === "read" ? "" : "warning"}>
          <code>/etc/passwd</code> · {t(`accounts.status.${accounts.status}`)}
        </p>
        <p data-source="group" data-status={accounts.groups_status} className={accounts.groups_status === "read" ? "" : "warning"}>
          <code>/etc/group</code> · {t(`accounts.status.${accounts.groups_status}`)}
        </p>
      </div>
      {incomplete && <p className="warning local-accounts-incomplete">{t("accounts.incomplete")}</p>}
      {privileged > 0 && <p className="warning">{t("accounts.uidZeroCount").replace("{count}", String(privileged))}</p>}
      {accounts.users.length > 0 && <label className="local-accounts-search">
        <span>{t("accounts.search")}</span>
        <div className="search-field">
          <Search size={16} aria-hidden="true" />
          <input type="search" value={query} onChange={(e) => setQuery(e.target.value)} placeholder={t("accounts.searchExample")} />
        </div>
      </label>}
      <p role="status" className="audit-source local-accounts-count">
        {t("accounts.count").replace("{shown}", String(shown.length)).replace("{total}", String(accounts.users.length))}
      </p>
      {shown.length > 0 ? <ul className="local-accounts-list" aria-label={t("accounts.title")} tabIndex={0}>
        {shown.map(user => <AccountRow key={user.name} user={user} groupsStatus={accounts.groups_status} />)}
      </ul> : <p className="audit-source">{t(needle ? "accounts.noMatches" : "accounts.noRecords")}</p>}
    </div>
  );

  return compact ? (
    <details className="matrix-accounts local-accounts" data-status={accounts.status} data-groups-status={accounts.groups_status}
      onToggle={e => setExpanded(e.currentTarget.open)}>
      <summary>
        <span className="matrix-accounts-heading">
          <span>{t("accounts.title")}</span>
          <small>{t("accounts.observedCount").replace("{count}", String(accounts.users.length))}</small>
          {privileged > 0 && <small className="warning">UID 0 · {privileged}</small>}
          {incomplete && <small className="warning">{t("accounts.incompleteShort")}</small>}
        </span>
        <ChevronDown size={14} aria-hidden="true" />
      </summary>
      {body}
    </details>
  ) : (
    <section className="audit-section local-accounts" aria-labelledby={headingId} data-status={accounts.status} data-groups-status={accounts.groups_status}>
      <h3 id={headingId}>{t("accounts.title")}</h3>
      {body}
    </section>
  );
}
