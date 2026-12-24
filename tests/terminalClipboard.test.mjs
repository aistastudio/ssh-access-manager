import { test } from "node:test";
import assert from "node:assert/strict";
import { decodeClipboardWrite } from "../src/lib/terminalClipboard.ts";

const encode = text => Buffer.from(text).toString("base64");

test("tmux default and explicit OSC 52 clipboard selections preserve UTF-8", () => {
  assert.deepEqual(decodeClipboardWrite(";SGVsbG8gdG11eCA0Mg=="), { text: "Hello tmux 42", bytes: 13 });
  const text = "один\tдва\r\n🔑\n";
  assert.deepEqual(decodeClipboardWrite("c;" + encode(text)), { text, bytes: Buffer.byteLength(text) });
  assert.equal(decodeClipboardWrite("c;YQ")?.text, "a");
});

test("OSC 52 reads, clears, unsupported selections, malformed and control data are ignored", () => {
  for (const payload of [";?", "c;?", ";", "c;", "p;YQ==", "0;YQ==", "cc;YQ==", "c;YQ==;", "YQ==",
    ";Y", ";YQ===", ";Y Q==", "c;/w==", "c;" + encode("a\x00b"), "c;" + encode("\x1b[0m"),
    ";" + encode("\u009b")]) {
    assert.equal(decodeClipboardWrite(payload), undefined, payload);
  }
});

test("terminal clipboard writes are limited by byte length, including multibyte text", () => {
  const full = "я".repeat(51200);
  assert.equal(decodeClipboardWrite(";" + encode(full))?.bytes, 102400);
  assert.equal(decodeClipboardWrite(";" + encode(full + "x")), undefined);
  assert.equal(decodeClipboardWrite("c;" + "A".repeat(140000)), undefined);
});
