import { test } from "node:test";
import assert from "node:assert/strict";
import { hostFingerprintInput, isWatchedFingerprint, watchedFingerprintError } from "../src/lib/watchedFingerprints.ts";

const fingerprint = bytes => `SHA256:${Buffer.from(bytes).toString("base64").slice(0, -1)}`;
const zero = fingerprint(new Uint8Array(32));
const ff = fingerprint(new Uint8Array(32).fill(255));

test("host verification accepts one full OpenSSH line and never selects between fingerprints", () => {
  for (const line of [zero, `ssh-ed25519 ${zero}`, `256 ${zero} host key (ED25519)\r\n`]) {
    assert.equal(hostFingerprintInput(line), zero);
  }
  for (const line of [`ssh-rsa ${zero}\nssh-ed25519 ${ff}`, `256 ${zero} ${ff} (RSA)`, "ssh-rsa SHA256:short", `comment ${zero}`]) {
    assert.equal(hostFingerprintInput(line), line);
  }
});

test("only canonical OpenSSH SHA256 fingerprints are accepted", () => {
  for (const valid of [zero, ff, fingerprint(Uint8Array.from({ length: 32 }, (_, i) => i))]) {
    assert.equal(isWatchedFingerprint(valid), true);
  }
  for (const invalid of ["", ` ${zero}`, `${zero}\n`, `${zero}=`, `${zero} note`, zero.slice(0, -1),
    `${zero.slice(0, -1)}B`, zero.replace("SHA256", "sha256"), ff.replaceAll("/", "_"),
    fingerprint(new Uint8Array(31)), `SHA256:${Buffer.alloc(33).toString("base64")}`, "ssh-ed25519 AAAA test", "/tmp/key", "password"]) {
    assert.equal(isWatchedFingerprint(invalid), false);
  }
});

test("duplicates are exact, and the 100-entry capacity is enforced before new additions", () => {
  assert.equal(watchedFingerprintError(zero, [zero]), "duplicate");
  const distinctCase = `${zero.slice(0, 7)}a${zero.slice(8)}`;
  assert.equal(watchedFingerprintError(distinctCase, [zero]), null);
  const existing = Array.from({ length: 100 }, (_, i) => fingerprint(new Uint8Array(32).fill(i)));
  assert.equal(watchedFingerprintError(ff, existing.slice(1)), null);
  assert.equal(watchedFingerprintError(ff, existing), "limit");
  assert.equal(watchedFingerprintError(zero, existing), "duplicate");
  assert.equal(watchedFingerprintError("password", existing), "invalid");
});
