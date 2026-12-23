import type { JournalHours, JournalOutcome, JournalStatus, JournalSummary, SshJournal, SshJournalEvent } from "./audit";

export const journalPeriods: readonly JournalHours[] = [1, 24, 168];
export const journalOutcomes: readonly JournalOutcome[] = ["accepted", "failed", "partial"];

export function journalHasEvidence(status: JournalStatus) {
  return status === "read" || status === "partial" || status === "limited";
}

export function journalSummary(journal: SshJournal): JournalSummary {
  const summary = { hours: journal.hours, status: journal.status, accepted: 0, failed: 0, partial: 0 };
  for (const event of journal.events) summary[event.outcome]++;
  return summary;
}

export function hasJournalFailures(summary?: JournalSummary) {
  return (summary?.failed ?? 0) > 0;
}

export function filterJournalEvents(events: SshJournalEvent[], query: string, outcome: JournalOutcome | "all") {
  const needle = query.trim();
  return events.filter(event =>
    (outcome === "all" || event.outcome === outcome) &&
    (event.source.toLowerCase().includes(needle.toLowerCase()) || event.fingerprint?.includes(needle)));
}

export function journalEndpoint(event: SshJournalEvent) {
  return `${event.source.includes(":") ? `[${event.source}]` : event.source}:${event.port}`;
}

function journalFormatter(languageLocale: string) {
  const localTime = new Intl.DateTimeFormat(languageLocale, {
    year: "numeric", month: "2-digit", day: "2-digit", hour: "2-digit", minute: "2-digit", second: "2-digit",
    timeZoneName: "short",
  });
  const decimal = new Intl.NumberFormat(languageLocale).formatToParts(1.1)
    .find(part => part.type === "decimal")?.value ?? ".";
  return { localTime, decimal };
}

const formatters = new Map<string, ReturnType<typeof journalFormatter>>();
export function journalTime(timeUs: number, languageLocale: "ru-RU" | "en-US" = "ru-RU") {
  let formatter = formatters.get(languageLocale);
  if (!formatter) {
    formatter = journalFormatter(languageLocale);
    formatters.set(languageLocale, formatter);
  }
  const { localTime, decimal } = formatter;
  const date = new Date(Math.floor(timeUs / 1000));
  // JS Date keeps only milliseconds. Use the original integral microseconds
  // for the display fraction, including in the machine-readable UTC value.
  const fraction = String(timeUs % 1_000_000).padStart(6, "0");
  const utc = date.toISOString().replace(/\.\d{3}Z$/, `.${fraction}Z`);
  const local = localTime.formatToParts(date)
    .map(part => part.type === "second" ? `${part.value}${decimal}${fraction}` : part.value).join("");
  return { utc, local };
}
