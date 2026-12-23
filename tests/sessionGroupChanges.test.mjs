import { test } from "node:test";
import assert from "node:assert/strict";
import { matrixSessionGroupChanges, reportSessionGroupChanges } from "../src/lib/sessionGroupChanges.ts";

const previous = {
  previous_ms: 123,
  previous_uid: 1000,
  previous_complete: true,
  previous_gid_zero: false,
  added: [],
  removed: [],
};
const report = (complete, gid_zero = false, uid = 1000) => ({
  uid, session_groups: { complete, gid_zero, count: 2 },
});
const projection = (current, changes) => ({
  privilege_summary: { complete: current.session_groups?.complete },
  group_changes: changes && {
    previous_ms: changes.previous_ms,
    uid_changed: changes.previous_uid !== current.uid,
    gid_zero_changed: changes.previous_gid_zero !== current.session_groups?.gid_zero,
    previous_complete: changes.previous_complete,
    added_count: changes.added.length,
    removed_count: changes.removed.length,
  },
});

function compare(current, changes) {
  const result = reportSessionGroupChanges(current, changes);
  assert.deepEqual(matrixSessionGroupChanges(projection(current, changes)), result);
  return result;
}

test("first or legacy observations supply no comparison flags", () => {
  assert.equal(compare(report(true), undefined), null);
  assert.equal(compare({ uid: 1000 }, previous), null);
  assert.equal(matrixSessionGroupChanges(null), null);
  assert.equal(matrixSessionGroupChanges(undefined), null);
  assert.equal(matrixSessionGroupChanges({ privilege_summary: { complete: null } }), null);
});

test("both complete lists with the same UID compare names and numeric GID 0 independently", () => {
  const differences = { ...previous, added: ["docker"], removed: ["some-group", "wheel"] };
  const changed = compare(report(true), differences);
  assert.equal(changed.previousMs, 123);
  assert.equal(changed.uidChanged, false);
  assert.equal(changed.membershipComparable, true);
  assert.equal(changed.gidZeroChanged, false);
  assert.equal(changed.changed, true);
  assert.equal(changed.status, "changed");
  assert.equal(changed.addedCount, 1);
  assert.equal(changed.removedCount, 2);
  assert.equal(changed.coverageChange, "unchanged");
  // The result exposes only counts, even when full report changes are available.
  assert(!JSON.stringify(changed).includes("some-group"));
  const equal = compare(report(true), previous);
  assert.equal(equal.changed, false);
  assert.equal(equal.status, "unchanged");
  const gidChange = compare(report(true, true), previous);
  assert.equal(gidChange.changed, true);
  assert.equal(gidChange.gidZeroChanged, true);
  assert.equal(gidChange.addedCount, 0);
  assert.equal(gidChange.removedCount, 0);
});

test("incomplete lists cannot establish name-set differences, while numeric GID 0 remains comparable", () => {
  for (const [before, after, coverageChange] of [
    [true, false, "lost"],
    [false, true, "restored"],
    [false, false, "unchanged"],
  ]) {
    // Both renderers must suppress name counts when the comparison is incomplete.
    const changes = { ...previous, previous_complete: before, added: ["docker"], removed: ["wheel"] };
    const sameGid = compare(report(after), changes);
    assert.equal(sameGid.status, "partial");
    assert.equal(sameGid.changed, false);
    assert.equal(sameGid.membershipComparable, false);
    assert.equal(sameGid.coverageChange, coverageChange);
    assert.equal(sameGid.addedCount, 0);
    assert.equal(sameGid.removedCount, 0);
    const differentGid = compare(report(after, true), changes);
    assert.equal(differentGid.changed, true);
    assert.equal(differentGid.gidZeroChanged, true);
    assert.equal(differentGid.coverageChange, coverageChange);
  }
});

test("UID replacement is a change and invalidates membership and coverage comparisons", () => {
  for (const before of [true, false]) {
    for (const after of [true, false]) {
      const result = compare(report(after, true, 0), {
        ...previous, previous_complete: before, added: ["root"], removed: ["wheel"],
      });
      assert.equal(result.status, "uid-changed");
      assert.equal(result.changed, true);
      assert.equal(result.uidChanged, true);
      assert.equal(result.membershipComparable, false);
      assert.equal(result.gidZeroChanged, false);
      assert.equal(result.coverageChange, "unavailable");
      assert.equal(result.addedCount, 0);
      assert.equal(result.removedCount, 0);
    }
  }
});
