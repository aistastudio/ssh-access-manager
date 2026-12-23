import { test } from "node:test";
import assert from "node:assert/strict";
import { localIndex, serverRisk } from "../src/lib/authorizationRisk.ts";

const fingerprint = "SHA256:synthetic/full/identity";
const privateFile = (overrides = {}) => ({
  path: "/synthetic/private", file_name: "private", fingerprint,
  is_private_file: true, private_present: true, link_status: "VerifiedPair",
  mode: 0o600, owner_is_current_user: true, hard_links: 1,
  directory_mode: 0o700, directory_owner_is_current_user: true,
  encrypted: true, ...overrides,
});
const publicFile = (overrides = {}) => privateFile({
  path: "/synthetic/private.pub", file_name: "private.pub", is_private_file: false,
  mode: 0o644, encrypted: null, ...overrides,
});
const assessLocal = (...entries) => localIndex(entries).get(fingerprint);

test("read and encryption counts use only confirmed private copies with an exact identity", () => {
  const flags = assessLocal(
    publicFile({ encrypted: false }),
    privateFile({ mode: 0o640, encrypted: false }),
    privateFile({ path: "/synthetic/other", link_status: "PrivateOnly", mode: 0o604 }),
    privateFile({ path: "/synthetic/third", mode: 0o622 }),
    privateFile({ path: "/synthetic/fourth", mode: 0o644, fingerprint: `${fingerprint}x` }),
    privateFile({ fingerprint: null, mode: 0o644, encrypted: false }),
  );
  assert.equal(flags.privateRead, 2);
  assert.equal(flags.unencrypted, 1);
  assert.equal(flags.privateUnknown, false);
  assert.equal(flags.copies, 4);
  assert.equal(flags.attention, 3);
  assert.equal(flags.findings.get("protection.read"), 2);
  assert.equal(flags.findings.get("protection.unencrypted"), 1);
  assert.equal(flags.privateFile, true);
  assert.equal(flags.publicFile, true);
  assert.equal(flags.verified, true);
  assert.ok(!JSON.stringify(flags).includes("/synthetic/"));
});

test("unconfirmed pairs and public entries alone cannot establish private access rights", () => {
  for (const status of ["PairedByName", "InvalidPair"]) {
    const flags = assessLocal(privateFile({ link_status: status, mode: 0o644, encrypted: false }),
      publicFile({ link_status: status, mode: 0o644 }));
    assert.equal(flags.privateFile, false);
    assert.equal(flags.privateRead, 0);
    assert.equal(flags.unencrypted, 0);
    assert.equal(flags.privateUnknown, true);
    assert.equal(flags.invalid, true);
    assert.equal(flags.copies, 1);
    assert.equal(flags.attention, 0);
  }
  assert.equal(assessLocal(publicFile()).privateUnknown, true);
  assert.equal(assessLocal(publicFile({ link_status: "PublicOnly", private_present: false })).privateUnknown, true);
  assert.equal(localIndex([privateFile({ fingerprint: `${fingerprint}x` })]).has(fingerprint), false);
});

test("known private risk persists beside incomplete metadata or an unverified pair", () => {
  const exposed = privateFile({ mode: 0o644, encrypted: false });
  for (const other of [
    privateFile({ path: "/synthetic/unknown", directory_mode: null }),
    privateFile({ path: "/synthetic/unknown", encrypted: null }),
    publicFile({ path: "/synthetic/unknown.pub", link_status: "PairedByName" }),
  ]) {
    for (const entries of [[exposed, other], [other, exposed]]) {
      const flags = assessLocal(...entries);
      assert.equal(flags.privateRead, 1);
      assert.equal(flags.unencrypted, 1);
      assert.equal(flags.privateUnknown, true);
    }
  }
  const knownPrivate = assessLocal(publicFile({ mode: null, hard_links: null }), exposed);
  assert.equal(knownPrivate.unknown, 1);
  assert.equal(knownPrivate.privateUnknown, false);
  assert.equal(assessLocal(privateFile({ mode: null, encrypted: false })).privateUnknown, true);
});

const report = (overrides = {}) => ({
  keys_state: "ok", home_mode: "0755", home_owner_ok: true,
  dir_mode: "0700", dir_owner_ok: true, file_mode: "0644", file_owner_ok: true, ...overrides,
});

test("ordinary public key permissions on the server do not establish tampering risk", () => {
  assert.deepEqual(serverRisk(report()), {
    tamper: false, incomplete: false,
    paths: [
      { path: "~", mode: "0755", owner: true, groupWrite: false, otherWrite: false },
      { path: "~/.ssh", mode: "0700", owner: true, groupWrite: false, otherWrite: false },
      { path: "~/.ssh/authorized_keys", mode: "0644", owner: true, groupWrite: false, otherWrite: false },
    ],
  });
});

test("server rights keep ownership and each write bit distinct per path", () => {
  const risk = serverRisk(report({ home_mode: "0775", dir_mode: "0702" }));
  assert.equal(risk.tamper, true);
  assert.equal(risk.incomplete, false);
  assert.deepEqual(risk.paths.map(({ owner, groupWrite, otherWrite }) => [owner, groupWrite, otherWrite]), [
    [true, true, false], [true, false, true], [true, false, false],
  ]);
  for (const [overrides, pathIndex] of [
    [{ home_owner_ok: false, dir_mode: null, dir_owner_ok: null, file_mode: null, file_owner_ok: null }, 0],
    [{ dir_owner_ok: false, file_mode: null, file_owner_ok: null }, 1],
    [{ file_owner_ok: false }, 2],
  ]) {
    const ownerRisk = serverRisk(report({ ...overrides, keys_state: "unavailable" }));
    assert.equal(ownerRisk.tamper, true);
    assert.equal(ownerRisk.incomplete, true);
    assert.equal(ownerRisk.paths[pathIndex].owner, false);
    assert.ok(ownerRisk.paths.every(({ groupWrite, otherWrite }) => !groupWrite && !otherWrite));
  }
  assert.equal(serverRisk(report({ dir_mode: "0722" })).tamper, true);
});

test("server permission gaps coexist with known risks and legacy snapshots", () => {
  const legacy = report({ home_mode: undefined, home_owner_ok: undefined });
  const risk = serverRisk({ ...legacy, dir_mode: "0720" });
  assert.equal(risk.tamper, true);
  assert.equal(risk.incomplete, true);
  assert.deepEqual(risk.paths[0], { path: "~", mode: null, owner: null, groupWrite: false, otherWrite: false });
  assert.equal(serverRisk(legacy).tamper, false);
  assert.equal(serverRisk(legacy).incomplete, true);
  assert.equal(serverRisk(report({ keys_state: "unavailable" })).incomplete, true);
  const unavailable = report({ keys_state: "unavailable", file_mode: null, file_owner_ok: null, dir_mode: "0720" });
  assert.equal(serverRisk(unavailable).tamper, true);
  assert.equal(serverRisk(unavailable).incomplete, true);
});
