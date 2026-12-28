import assert from "node:assert/strict";
import { after, before, test } from "node:test";
import { fileURLToPath } from "node:url";
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { createServer } from "vite";
import en from "../src/locales/en.json" with { type: "json" };
import ru from "../src/locales/ru.json" with { type: "json" };
import { receiptLoginFailure } from "../src/lib/accessReceipts.ts";
import { evidence, scenarios } from "./fixtures/receiptInterruption.mjs";

const languages = { en, ru };
const safetyCopy = {
  en: {
    completion: "Operation completion",
    unconfirmed: "Unconfirmed",
    consistent: "Evidence supports the change",
    noRepeat: "Do not repeat the change.",
  },
  ru: {
    completion: "Завершение операции",
    unconfirmed: "Не подтверждено",
    consistent: "Данные указывают на применение изменения",
    noRepeat: "Не применяйте изменение повторно.",
  },
};

let vite;
let ReceiptRecovery;
let setLanguage;
const previousDocument = globalThis.document;

before(async () => {
  vite = await createServer({
    root: fileURLToPath(new URL("../", import.meta.url)),
    configFile: false,
    appType: "custom",
    optimizeDeps: { noDiscovery: true, include: [] },
    server: { middlewareMode: true, ws: false, watch: null, preTransformRequests: false },
  });
  ({ ReceiptRecovery } = await vite.ssrLoadModule("/src/components/ReceiptRecovery.tsx"));
  ({ setLanguage } = await vite.ssrLoadModule("/src/i18n.ts"));
  globalThis.document = { documentElement: {} };
});

after(async () => {
  if (previousDocument === undefined) delete globalThis.document;
  else globalThis.document = previousDocument;
  await vite?.close();
});

const result = result => ({ kind: "result", result });
const error = message => ({ kind: "error", message });

function interruptionProps(scenario) {
  const { receipt, marker, file, login } = evidence(scenario);
  return {
    receipt,
    evidence: {
      marker: result(marker),
      state: result(file),
      login: "code" in login ? error(receiptLoginFailure(login)) : result(login),
    },
  };
}

const htmlEntities = { "&amp;": "&", "&lt;": "<", "&gt;": ">", "&quot;": '"', "&#x27;": "'" };

function plainText(markup) {
  return markup.replace(/<[^>]*>/g, " ")
    .replace(/&(?:amp|lt|gt|quot|#x27);/g, entity => htmlEntities[entity])
    .replace(/\s+/gu, " ").trim();
}

function row(markup, source, state) {
  const record = markup.match(new RegExp(
    `<[^>]+\\bdata-source="${source}"[^>]*>\\s*<dt\\b[^>]*>(.*?)</dt>\\s*<dd\\b[^>]*>(.*?)</dd>`,
    "s",
  ));
  assert.ok(record, `${source} row`);
  assert.ok(record[0].slice(0, record[0].indexOf(">")).includes(`data-state="${state}"`), `${source} state is ${state}`);
  return { label: plainText(record[1]), text: plainText(record[2]), body: record[2] };
}

function renderView(language, props) {
  setLanguage(language);
  const html = renderToStaticMarkup(createElement(ReceiptRecovery, props));
  const disclosures = [...html.matchAll(/<details\b([^>]*)>\s*<summary\b[^>]*>(.*?)<\/summary>(.*?)<\/details>/gs)];
  assert.equal(disclosures.length, 1, "one evidence disclosure");
  const [disclosure, attributes, summary, details] = disclosures[0];
  assert.doesNotMatch(attributes, /(?:^|\s)open(?:[=\s]|$)/, "details start collapsed");
  assert.equal(plainText(summary), languages[language]["accessReceipts.recovery.details"]);
  return { details, visible: html.replace(disclosure, summary) };
}

function assertSummary(language, props, { status, access, next, markerPending = false, saved = "unassessed" }) {
  const catalog = languages[language];
  const copy = safetyCopy[language];
  const { details, visible } = renderView(language, props);
  const text = plainText(visible);
  const frame = visible.slice(0, visible.indexOf(">"));
  assert.ok(frame.includes(`data-status="${status}"`), `guidance status is ${status}`);
  assert.ok(frame.includes(`data-access="${access}"`), `access status is ${access}`);
  const heading = visible.match(/<h3\b[^>]*>(.*?)<\/h3>/s);
  assert.equal(plainText(heading?.[1] ?? ""), status === "consistent" ? copy.consistent : catalog[`accessReceipts.recovery.status.${status}`]);
  const instruction = visible.match(/<p\b[^>]*class="[^"<>]*\breceipt-recovery-next\b[^"<>]*"[^>]*>(.*?)<\/p>/s);
  const nextKey = next.startsWith("accessReceipts.") ? next : `accessReceipts.recovery.next.${next}`;
  assert.equal(plainText(instruction?.[1] ?? ""), catalog[nextKey]);

  const savedOutcome = row(visible, "stored", props.receipt.outcome);
  assert.equal(savedOutcome.label, catalog["accessReceipts.recovery.stored"]);
  assert.ok(savedOutcome.text.includes(catalog[`accessReceipts.${saved}`]), "saved outcome is visible");

  const login = row(visible, "login", access);
  assert.equal(login.label, catalog["accessReceipts.recovery.access"]);
  assert.ok(login.text.includes(catalog[`accessReceipts.recovery.access.${access}`]), "the localized sign-in state is visible");
  if (access === "candidate" || access === "profile") {
    const checkedAt = new Date(props.evidence.login.result.checked_at_ms).toISOString();
    assert.equal(login.body.match(/<time\b[^>]*\bdatetime="([^"]+)"/i)?.[1], checkedAt,
      "the confirmed sign-in shows when it was checked");
  } else {
    assert.doesNotMatch(login.body, /<time\b/, "a failed or unavailable check shows no confirmation time");
  }

  const completion = row(visible, "completion", "unconfirmed");
  assert.equal(completion.label, copy.completion);
  const pendingCopy = catalog["accessReceipts.recovery.completion.markerPending"];
  assert.equal(completion.text, markerPending ? `${copy.unconfirmed} ${pendingCopy}` : copy.unconfirmed);
  assert.ok(text.includes(copy.noRepeat), "the no-repeat instruction is visible with details closed");
  assert.doesNotMatch(visible, /data-source="(?:file|marker)"/, "raw observations stay in the disclosure");
  return details;
}

for (const language of Object.keys(languages)) {
  test(`receipt recovery renders all thirteen interruption scenarios (${language})`, async t => {
    for (const [scenario, { status, phase, file, markerStatus = "matched" }] of Object.entries(scenarios)) {
      await t.test(scenario, () => {
        const props = interruptionProps(scenario);
        const markerPending = phase === "pending";
        const nextByStatus = { consistent: "keep", conflict: "conflict", incomplete: "markerPending" };
        const details = assertSummary(language, props, {
          status,
          access: scenario === "before" ? "failed" : "candidate",
          next: scenario === "before" ? "loginFailure" : nextByStatus[status],
          markerPending,
        });
        assert.ok(row(details, "marker", markerStatus).text.includes(languages[language][`accessReceipts.recovery.marker.${markerStatus}`]));
        assert.ok(row(details, "file", file).text.includes(languages[language][`accessReceipts.recovery.file.${file}`]));
      });
    }
  });

  test(`receipt recovery explains missing, unavailable and older marker evidence (${language})`, async t => {
    const { receipt, evidence: live } = interruptionProps("pending");
    const catalog = languages[language];
    for (const [status, next] of [["missing", "markerMissing"], ["unavailable", "markerUnavailable"]]) {
      await t.test(`candidate sign-in with marker status ${status}`, () => {
        const marker = result({ ...live.marker.result, status, phase: null, updated_at_ms: null });
        const details = assertSummary(language, { receipt, evidence: { ...live, marker } }, {
          status: "incomplete", access: "candidate", next,
        });
        assert.ok(row(details, "marker", status).text.includes(catalog[`accessReceipts.recovery.marker.${status}`]));
      });
    }
    await t.test("older pending marker stays out of the visible completion summary", () => {
      const evidence = { ...live, latestMarkerUpdate: live.marker.result.updated_at_ms + 1 };
      const details = assertSummary(language, { receipt, evidence }, {
        status: "stale", access: "candidate", next: "older", markerPending: false,
      });
      assert.ok(row(details, "marker", "matched").text.includes(catalog["accessReceipts.markerPending"]));
    });
  });

  test(`receipt recovery distinguishes saved history and independent access checks (${language})`, async t => {
    const { receipt, evidence: live } = interruptionProps("after");
    const committed = { ...receipt, outcome: "committed" };
    const props = { receipt: committed, evidence: live };
    const rollbackEvidence = {
      marker: result({ ...live.marker.result, phase: "rolled_back" }),
      state: result({ ...live.state.result, file: "original", listed: false }),
      login: result({ ...live.login.result, login: "profile" }),
    };
    const cases = [
      ["saved applied without fresh evidence", { receipt: committed }, "checkFile", "unchecked", "file"],
      ["saved applied and a consistent live check", props, "consistent", "candidate", "keep"],
      ["file read using the profile key", { ...props, evidence: { ...live, login: undefined } },
        "checkCandidate", "unchecked", "candidate"],
      ["signed check in progress", { ...props, pending: "login" }, "pending", "checking", "pending"],
      ["signed check cancelled", { ...props, evidence: { ...live, login: error("accessReceipts.loginAgentCancelled") } },
        "incomplete", "cancelled", "candidate"],
      ["changed file context", { ...props, evidence: { ...live, state: result({ ...live.state.result, context_changed: true }) } },
        "stale", "stale", "context"],
      ["session changed", { ...props, blockReason: "accessReceipts.checkSessionChanged" }, "blocked", "blocked", "unlock"],
      ["host pin changed", { ...props, receipt: { ...committed, pin_matches: false } },
        "blocked", "blocked", "accessReceipts.verifyPin"],
    ];
    for (const [label, input, status, access, next] of cases) {
      await t.test(label, () => assertSummary(language, input, { status, access, next, saved: "committed" }));
    }
    await t.test("original key confirmed when evidence supports a rollback", () => {
      assertSummary(language, { receipt, evidence: rollbackEvidence }, { status: "rolledBack", access: "profile", next: "keep" });
    });
  });
}
