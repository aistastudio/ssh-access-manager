import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import ru from "../src/locales/ru.json" with { type: "json" };
import en from "../src/locales/en.json" with { type: "json" };
import { getLanguage, locale, setLanguage, subscribeLanguage, t } from "../src/i18n.ts";
import { describeError, describeIpcMessage } from "../src/lib/ipcErrors.ts";

test("both catalogs have unique keys, nonempty translations and matching placeholders", () => {
  for (const [language, catalog] of Object.entries({ru, en})) {
    const source = readFileSync(new URL(`../src/locales/${language}.json`, import.meta.url), "utf8");
    assert.equal([...source.matchAll(/^\s*"[^"]+"\s*:/gm)].length, Object.keys(catalog).length);
  }
  assert.deepEqual(Object.keys(en).sort(), Object.keys(ru).sort());
  const slots = text => (text.match(/\{[^{}]+\}/g) ?? []).sort();
  for (const [key, value] of Object.entries(ru)) {
    assert.ok(value.trim() && en[key].trim(), key);
    assert.doesNotMatch(en[key], /\p{Script=Cyrillic}/u, key);
    assert.deepEqual(slots(en[key]), slots(value), key);
  }
});

test("in-memory language switching works without storage and preserves IPC parameters", () => {
  globalThis.document = {documentElement: {}};
  let changes = 0;
  const unsubscribe = subscribeLanguage(() => changes++);
  try {
    assert.equal(getLanguage(), "ru");
    assert.equal(t("nav.servers"), "Серверы");
    setLanguage("en");
    setLanguage("en");
    assert.equal(changes, 1);
    assert.equal(locale(), "en-US");
    assert.equal(t("nav.servers"), "Servers");
    const sample = "Сервер $& [test] / folder";
    const expand = text => text.replace(/\{(\d+)\}/g, (_, i) => sample + i);
    for (const [key, source] of Object.entries(ru)) {
      if (!key.startsWith("ipc.message.")) continue;
      assert.equal(describeIpcMessage(expand(source)), expand(en[key]), key);
    }
    assert.equal(describeError({message: sample}), sample);
    assert.ok(describeError({code:"Io", message:sample}).endsWith(sample));
    unsubscribe();
    setLanguage("ru");
    assert.equal(changes, 1);
    assert.equal(locale(), "ru-RU");
    assert.equal(describeError({message: "Неверный пароль приложения."}), "Неверный пароль приложения.");
  } finally {
    unsubscribe();
    setLanguage("ru");
    delete globalThis.document;
  }
});
