import { test } from "node:test";
import assert from "node:assert/strict";
import { policyCoverage } from "../src/lib/policyCoverage.ts";
import { authMethods } from "../src/lib/authMethods.ts";

const file = { status: "read", include: true, match_block: true,
  password: "no", keyboard: "no", pubkey: "yes", root: "no" };
const gap = { reason: "probe", test: "no_host_keys", contextual: "unsupported",
  global: "failed", file };
const report = { policy: null, uid: 1000 };

test("coverage describes source and preserves distinct legacy and unavailable states", () => {
  assert.equal(policyCoverage(report), "legacy");
  assert.equal(policyCoverage({ ...report, policy_gap: gap }), "file");
  assert.equal(policyCoverage({ ...report, policy_gap: { ...gap, file: {
    ...file, password: null, keyboard: null, pubkey: null, root: null,
  } } }), "file");
  assert.equal(policyCoverage({ ...report, policy_gap: { ...gap, file: { status: "unsafe" } } }), "unavailable");
  assert.equal(policyCoverage({ ...report, uid: 0, policy_gap: { reason: "uid_zero" } }), "unavailable");
  for (const source of ["sshd_t", "sshd_g"]) {
    assert.equal(policyCoverage({ ...report, policy: { details: { source } } }), "legacy");
    assert.equal(policyCoverage({ ...report, policy: { details: { source, restrictions: { context_id: "id" } } } }), "context");
  }
  assert.equal(policyCoverage({ ...report, policy: { details: { source: "sshd_global" } }, policy_gap: gap }), "global");
});

test("file-only declarations do not become effective authentication methods", () => {
  assert.deepEqual(authMethods({ ...report, policy_gap: gap }), authMethods(report));
});
