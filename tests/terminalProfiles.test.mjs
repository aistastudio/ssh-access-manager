import { test } from "node:test";
import assert from "node:assert/strict";
import { recentTerminalProfiles } from "../src/lib/terminalProfiles.ts";

const profiles = Array.from({length: 7}, (_, id) => ({
  id: String(id), name: "Server " + id, alias: "test" + id, host: "test.example", port: 22, user: "alex",
}));

test("recent terminals use current profiles, ordered by latest launch, without repeats", () => {
  const entries = [3, 3, 4, 1, 3, 0, 5, 6].map(i => ({...profiles[i], name:"old"}));
  const recent = recentTerminalProfiles(profiles, entries);
  assert.deepEqual(recent.map(p => p.id), ["3", "4", "1", "0", "5"]);
  assert.equal(recent[0], profiles[3]);
});

test("stale, unavailable and mismatched terminal targets do not appear in recents", () => {
  const stale = [{alias:null}, {host:"other.example"}, {port:2222}, {user:"root"}]
    .map(change => ({...profiles[0], ...change}));
  assert.deepEqual(recentTerminalProfiles([profiles[0]], [...stale, profiles[2]]), []);
});
