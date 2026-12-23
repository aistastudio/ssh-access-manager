import { test } from "node:test";
import assert from "node:assert/strict";
import {
  accountFilterCounts, accountInventory, accountPage, accountPageSize,
  groupAccountPage, matchesAccountFilter, searchAccounts,
} from "../src/lib/accountMatrix.ts";

function account(name, uid, overrides = {}) {
  return { name, uid, gid: 100, primary_group: "users", groups: [], home: `/home/${name}`, shell: "/bin/bash", ...overrides };
}

function evidence(users, status = "read", groups_status = "read") {
  return { users, status, groups_status };
}

function row(id, accounts, overrides = {}) {
  return {
    id, name: `Profile ${id}`, alias: `Alias-${id}`, host: `host-${id}.test`, user: "session-login", port: 22,
    state: "available",
    snapshot: { checked_ms: 123, stored: true, report: { user: "session-root", uid: 0, accounts } },
    ...overrides,
  };
}

function matches(entries, filter) {
  return entries.filter(entry => matchesAccountFilter(entry, filter)).map(entry => [entry.profile.row.id, entry.account.name]);
}

test("coverage classifies every current profile and excludes hidden or missing snapshots", () => {
  const hidden = evidence([account("hidden", 0, { groups: ["docker", "wheel"] })]);
  const rows = [
    row("untrusted", hidden, { state: "untrusted" }),
    row("unsupported", hidden, { state: "unsupported" }),
    row("unchecked", hidden, { state: "unchecked" }),
    row("available-no-snapshot", hidden, { snapshot: null }),
    row("legacy", undefined),
    row("unavailable", evidence([], "unavailable", "unavailable")),
    row("passwd-partial", evidence([account("part", 501)], "partial")),
    row("groups-partial", evidence([account("groupspart", 502)], "read", "partial")),
    row("groups-unavailable", evidence([account("nogroups", 503, { primary_group: null })], "read", "unavailable")),
    row("both-read", evidence([account("local", 504)])),
  ];
  const before = structuredClone(rows);
  const inventory = accountInventory(rows);
  assert.deepEqual(inventory.coverageCounts, { noSnapshot: 4, notRequested: 1, unavailable: 1, partial: 3, read: 1 });
  assert.equal(inventory.profiles.length, rows.length);
  assert.deepEqual(inventory.entries.map(entry => entry.account.name), ["part", "groupspart", "nogroups", "local"]);
  for (const profile of inventory.profiles.slice(0, 4)) {
    assert.equal(profile.snapshot, null);
    assert.equal(profile.row.snapshot, null);
    assert.equal(profile.evidence, null);
  }
  assert.deepEqual(rows, before);
  assert.equal(accountInventory([]).entries.length, 0);
});

test("same name and same UID across profiles remain distinct; duplicates are scoped to one inventory", () => {
  const rows = [
    row("one", evidence([account("root", 0), account("other", 0), account("common", 100)])),
    row("two", evidence([account("root", 0), account("common", 100)]), {
      name: "Profile one", host: "host-one.test", alias: "Alias-one",
    }),
  ];
  const { entries } = accountInventory(rows);
  assert.deepEqual(matches(entries, "all"), [["one", "root"], ["one", "other"], ["one", "common"], ["two", "root"], ["two", "common"]]);
  assert.deepEqual(matches(entries, "uidZero"), [["one", "root"], ["one", "other"], ["two", "root"]]);
  assert.deepEqual(matches(entries, "sharedUid"), [["one", "root"], ["one", "other"]]);
  assert.deepEqual(matches(searchAccounts(entries, "ROOT"), "sharedUid"), [["one", "root"]]);
  assert.deepEqual(groupAccountPage(entries).map(group => [group.profile.row.id, group.entries.length]), [["one", 3], ["two", 2]]);
  assert.deepEqual(accountFilterCounts(entries), { all: 5, uidZero: 3, sharedUid: 2, adminGroup: 0, dockerGroup: 0 });
});

test("group filters use exact observed primary and supplementary names with independent flags", () => {
  const rows = [row("one", evidence([
    account("a", 100, { primary_group: "sudo", groups: ["docker", "wheel"] }),
    account("b", 101, { primary_group: "docker", groups: ["root"] }),
    account("c", 102, { primary_group: "wheel" }),
    account("d", 103, { primary_group: "root" }),
    account("e", 104, { groups: ["sudo"] }),
    account("f", 105, { gid: 0, primary_group: "sudoers", groups: ["Docker", "Wheel", "rootless"] }),
    account("g", 106, { primary_group: null }),
  ], "partial", "partial"))];
  const { entries } = accountInventory(rows);
  assert.deepEqual(matches(entries, "adminGroup"), ["a", "b", "c", "d", "e"].map(name => ["one", name]));
  assert.deepEqual(matches(entries, "dockerGroup"), [["one", "a"], ["one", "b"]]);
  assert.deepEqual(matches(entries, "uidZero"), []);
  assert.deepEqual(entries[0].adminGroups, ["sudo", "wheel"]);
  assert.deepEqual(accountFilterCounts(entries), { all: 7, uidZero: 0, sharedUid: 0, adminGroup: 5, dockerGroup: 2 });
  assert.equal(matches(searchAccounts(entries, "DOCKER"), "all").length, 3);
  assert.equal(matches(searchAccounts(entries, "DOCKER"), "dockerGroup").length, 2);
});

test("search is local, case-insensitive, covers account and profile fields and supports exact UID syntax", () => {
  const { entries } = accountInventory([
    row("a", evidence([
      account("ALICE", 1337, { primary_group: "Research", groups: ["Engineering"] }),
      account("bob", 1000),
    ]), { name: "Primary Server", host: "192.168.10.100", alias: "SSH-Lab-1337" }),
    row("b", evidence([account("other", 2000, { groups: ["user1337"] })])),
  ]);
  for (const needle of [" ALIce ", "research", "ENGINEER", "uid:1337", " UID: 1337 "] ) {
    assert.deepEqual(searchAccounts(entries, needle).map(entry => entry.account.name), ["ALICE"], needle);
  }
  for (const needle of ["pRIMARY", "168.10.100", "ssh-lab"]) {
    assert.deepEqual(searchAccounts(entries, needle).map(entry => entry.account.name), ["ALICE", "bob"], needle);
  }
  assert.equal(searchAccounts(entries, "1337").length, 3);
  assert.equal(searchAccounts(entries, "uid:133").length, 0);
  assert.equal(searchAccounts(entries, "uid:").length, 0);
  assert.equal(searchAccounts(entries, "session-root").length, 0);
  assert.equal(searchAccounts(entries, "session-login").length, 0);
  assert.equal(searchAccounts(entries, " ").length, 3);
});

test("paging bounds rendered entries, keeps complete-inventory UID flags, and clamps to available pages", () => {
  const users = Array.from({ length: 60 }, (_, i) => account(`local${i}`, i === 59 ? 0 : i));
  const { entries, profiles } = accountInventory([row("one", evidence(users)), row("two", evidence([account("local0", 0)]))]);
  assert.equal(accountPageSize, 25);
  const first = accountPage(entries, 1);
  assert.equal(first.items.length, 25);
  assert.equal(first.items[0].sharedUid, true);
  assert.deepEqual([first.start, first.end, first.totalPages], [1, 25, 3]);
  const last = accountPage(entries, 99);
  assert.deepEqual([last.page, last.start, last.end], [3, 51, 61]);
  assert.equal(last.items.length, 11);
  assert.equal(last.items[9].sharedUid, true);
  assert.equal(last.items[10].sharedUid, false);
  assert.deepEqual(groupAccountPage(last.items).map(group => group.entries.length), [10, 1]);
  assert.equal(accountPage(profiles, -1).page, 1);
  assert.deepEqual(accountPage([], 4), { items: [], page: 1, totalPages: 1, start: 0, end: 0 });
});
