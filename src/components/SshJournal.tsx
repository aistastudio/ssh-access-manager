import { useState } from "react";
import { Search } from "lucide-react";
import { t, locale } from "../i18n";
import type { JournalHours, JournalOutcome, JournalSummary, SshJournal, SshJournalEvent } from "../lib/audit";
import { filterJournalEvents, journalEndpoint, journalHasEvidence, journalOutcomes, journalPeriods, journalSummary, journalTime } from "../lib/sshJournal";

export function JournalConsent({ hours, onChange }: { hours?: JournalHours; onChange: (hours?: JournalHours) => void }) {
  return <div className="journal-consent">
    <div className="journal-consent-control">
      <label htmlFor="journal-hours">{t("sshJournal.consent")}</label>
      <select id="journal-hours" className="control" aria-describedby="journal-consent-help"
        value={hours ?? ""} onChange={event => onChange(journalPeriods.find(hour => String(hour) === event.target.value))}>
        <option value="">{t("sshJournal.off")}</option>
        {journalPeriods.map(hour => <option key={hour} value={hour}>{t(`sshJournal.period.${hour}`)}</option>)}
      </select>
    </div>
    <p hidden={!hours} id="journal-consent-help" className="audit-source">{t("review.journal")}</p>
  </div>;
}

function JournalCounts({ summary }: { summary: JournalSummary }) {
  return <div className="ssh-journal-counts" role="group" aria-label={t("sshJournal.observed")}>
    {journalOutcomes.map(outcome => <span key={outcome} data-outcome={outcome}>
      {t(`sshJournal.outcome.${outcome}`)} <strong>{summary[outcome]}</strong>
    </span>)}
  </div>;
}

export function MatrixJournalSummary({ summary }: { summary: JournalSummary }) {
  return <div className="matrix-journal-summary" data-journal-status={summary.status}>
    <b>{t("sshJournal.title")} · {t(`sshJournal.period.${summary.hours}`)}</b>
    <small className={summary.status === "read" ? "" : "warning"}>{t(`sshJournal.status.${summary.status}`)}</small>
    {journalHasEvidence(summary.status) && <JournalCounts summary={summary} />}
  </div>;
}

function EventRow({ event }: { event: SshJournalEvent }) {
  const { local, utc } = journalTime(event.time_us, locale());
  return <li className="ssh-journal-event" data-outcome={event.outcome}>
    <div className="ssh-journal-identity">
      <b>{t(`sshJournal.outcome.${event.outcome}`)}</b>
      <code>{event.method}</code>
      <code>{journalEndpoint(event)}</code>
    </div>
    <small>{t("sshJournal.localTime")} · <time dateTime={utc}>{local}</time></small>
    <small>UTC · <time dateTime={utc}>{utc}</time></small>
    {event.fingerprint && <code className="fingerprint">{event.fingerprint}</code>}
  </li>;
}

export function SshJournalSection({ journal }: { journal: SshJournal }) {
  const [query, setQuery] = useState("");
  const [outcome, setOutcome] = useState<JournalOutcome | "all">("all");
  const matches = filterJournalEvents(journal.events, query, outcome);
  const summary = journalSummary(journal);
  const start = journal.end_s === null ? null : journalTime((journal.end_s - journal.hours * 3600) * 1_000_000, locale()).utc;
  const end = journal.end_s === null ? null : journalTime(journal.end_s * 1_000_000, locale()).utc;
  const readable = journalHasEvidence(journal.status);
  return <section className="audit-section ssh-journal" data-journal-status={journal.status} aria-labelledby="ssh-journal-title">
    <h3 id="ssh-journal-title">{t("sshJournal.title")}</h3>
    <div className="ssh-journal-period">
      <b>{t(`sshJournal.period.${journal.hours}`)}</b>
      {start && end && <p className="audit-source">
        {t("sshJournal.serverClock")} <time dateTime={start}>{start}</time> — <time dateTime={end}>{end}</time>
      </p>}
      <p className={journal.status === "read" ? "audit-source" : "warning"}>{t(`sshJournal.status.${journal.status}`)}</p>
      {readable && <JournalCounts summary={summary} />}
    </div>
    <p className="audit-source">{t("sshJournal.coverage")}</p>
    {!readable && <p>{t("sshJournal.unknown")}</p>}
    {readable && journal.events.length === 0 && <p>{t("sshJournal.empty")}</p>}
    {readable && journal.events.length > 0 && <>
      <div className="ssh-journal-controls">
        <label className="field" htmlFor="ssh-journal-search">{t("sshJournal.search")}
          <div className="search-field">
            <Search size={16} aria-hidden="true" />
            <input id="ssh-journal-search" type="search" value={query} onChange={event => setQuery(event.target.value)} placeholder="192.0.2.1 / SHA256:…" />
          </div>
        </label>
        <label className="field" htmlFor="ssh-journal-outcome">{t("sshJournal.filter")}
          <select id="ssh-journal-outcome" value={outcome} onChange={event => setOutcome(event.target.value as JournalOutcome | "all")}>
            <option value="all">{t("sshJournal.all")}</option>
            {journalOutcomes.map(value => <option key={value} value={value}>{t(`sshJournal.outcome.${value}`)}</option>)}
          </select>
        </label>
      </div>
      <p role="status" className="audit-source">{t("sshJournal.matches").replace("{matches}", String(matches.length)).replace("{total}", String(journal.events.length))}</p>
      {matches.length > 0 ? <ul className="ssh-journal-events">
        {matches.map((event, index) => <EventRow key={`${event.time_us}-${index}`} event={event} />)}
      </ul> : <p>{t("sshJournal.noMatches")}</p>}
    </>}
  </section>;
}
