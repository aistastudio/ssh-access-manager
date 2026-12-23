import { test } from "node:test";
import assert from "node:assert/strict";
import {
  filterJournalEvents, hasJournalFailures, journalEndpoint, journalHasEvidence,
  journalOutcomes, journalPeriods, journalSummary, journalTime,
} from "../src/lib/sshJournal.ts";

const accepted = {
  time_us: 1760000000123456,
  outcome: "accepted", method: "publickey", source: "192.0.2.1", port: 43210,
  fingerprint: `SHA256:${"a".repeat(42)}A`,
};
const failed = {
  time_us: 1760000000123456,
  outcome: "failed", method: "password", source: "2001:db8::1", port: 32100, fingerprint: null,
};
const partial = {
  time_us: 1760000000120001,
  outcome: "partial", method: "publickey", source: "2001:db8::2", port: 43210,
  fingerprint: `SHA256:${"A".repeat(43)}`,
};
const events = [accepted, failed, { ...failed }, partial];

test("journal filters preserve order and duplicate visible events", () => {
  const original = structuredClone(events);
  assert.deepEqual(filterJournalEvents(events, "", "all"), events);
  assert.deepEqual(filterJournalEvents(events, " 2001:DB8 ", "failed"), [failed, failed]);
  assert.deepEqual(filterJournalEvents(events, " 2001:db8 ", "all"), [failed, failed, partial]);
  assert.deepEqual(filterJournalEvents(events, "SHA256:aaa", "accepted"), [accepted]);
  assert.deepEqual(filterJournalEvents(events, "SHA256:AAA", "all"), [partial]);
  assert.deepEqual(filterJournalEvents(events, "SHA256:aaa", "partial"), []);
  assert.deepEqual(filterJournalEvents(events, "43210", "all"), []);
  assert.deepEqual(filterJournalEvents(events, "198.51.100.1", "all"), []);
  assert.deepEqual(events, original);
});

test("journal summary contains only the requested period, status and visible event counts", () => {
  assert.deepEqual(journalPeriods, [1, 24, 168]);
  assert.deepEqual(journalOutcomes, ["accepted", "failed", "partial"]);
  for (const status of ["read", "limited", "partial"]) {
    const journal = { hours: 24, end_s: 1760000100, status, events };
    const summary = journalSummary(journal);
    assert.deepEqual(summary, { hours: 24, status, accepted: 1, failed: 2, partial: 1 });
    assert(journalHasEvidence(status));
    assert(hasJournalFailures(summary));
    assert(!hasJournalFailures(journalSummary({ ...journal, events: [accepted, partial] })));
    assert(!hasJournalFailures(journalSummary({ ...journal, events: [] })));
  }
  for (const status of ["unavailable", "timeout", "unsafe", "invalid"]) {
    const summary = journalSummary({ hours: 168, end_s: status === "invalid" ? null : 1760000100, status, events: [] });
    assert.deepEqual(summary, { hours: 168, status, accepted: 0, failed: 0, partial: 0 });
    assert(!journalHasEvidence(status));
    assert(!hasJournalFailures(summary));
  }
  assert(!hasJournalFailures(undefined));
});

test("journal displays numeric endpoints and full microsecond precision in local and UTC time", () => {
  assert.equal(journalEndpoint(accepted), "192.0.2.1:43210");
  assert.equal(journalEndpoint(failed), "[2001:db8::1]:32100");
  for (const [timeUs, utc, fraction] of [
    [1704067200000001, "2024-01-01T00:00:00.000001Z", "000001"],
    [1704067200123456, "2024-01-01T00:00:00.123456Z", "123456"],
    [4102444799999999, "2099-12-31T23:59:59.999999Z", "999999"],
  ]) {
    const result = journalTime(timeUs);
    assert.equal(result.utc, utc);
    assert(result.local.includes(fraction));
  }
});
