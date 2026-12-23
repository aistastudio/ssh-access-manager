import { lockError, sessionPaused } from "./appLock";
import { invoke } from "@tauri-apps/api/core";
import type { Terminal } from "@xterm/xterm";
import { t } from "../i18n";

export type CaptureStatus = "recording" | "saving" | "saved" | "error";
const limit = 1024 * 1024;

// Read rendered cells only. Neither keyboard events nor SSH control sequences
// are inputs. Preserve completed lines even if a later command clears the screen.
export class Transcript {
  private text = "";
  private clipped = false;
  private first = true;
  private timer?: number;
  private writing?: Promise<void>;
  private final?: string;
  private readonly subscription;

  constructor(private term: Terminal, private id: string, private status: (s: CaptureStatus) => void) {
    const buffer = term.buffer.normal;
    const cursor = buffer.baseY + buffer.cursorY;
    for (let i = 0; i < cursor; i++) {
      if (!buffer.getLine(i + 1)?.isWrapped) this.append(i);
    }
    this.subscription = term.onLineFeed(() => {
      const current = term.buffer.active;
      if (current.type === "normal") this.append(current.baseY + current.cursorY - 1);
    });
  }

  private logicalLine(end: number) {
    const buffer = this.term.buffer.normal;
    let start = end;
    while (start > 0 && buffer.getLine(start)?.isWrapped) start--;
    const rows = [];
    for (let i = start; i <= end; i++) {
      rows.push(buffer.getLine(i)?.translateToString(i === end) ?? "");
    }
    return rows.join("");
  }

  private append(index: number) {
    if (index < 0) return;
    this.text += this.logicalLine(index) + "\n";
    if (this.text.length > limit + 16384) {
      this.text = this.text.slice(-limit);
      this.clipped = true;
    }
  }

  private snapshot() {
    const buffer = this.term.buffer.normal;
    const last = this.logicalLine(buffer.baseY + buffer.cursorY);
    const text = this.text + last;
    if (!this.clipped && text.length <= limit) return text;
    // Do not tear a UTF-16 surrogate pair at the retention boundary.
    return t("record.clipped") + "\n" + text.slice(-limit).replace(/^[\uDC00-\uDFFF]/, "");
  }

  start() {
    this.status("recording");
    void this.save();
  }

  changed() {
    if (this.timer == null && this.final == null) {
      this.timer = window.setTimeout(() => {
        this.timer = undefined;
        void this.save();
      }, 5000);
    }
  }

  close() {
    if (this.final == null) this.finish();
  }

  finish() {
    if (this.final == null) {
      this.subscription.dispose();
      window.clearTimeout(this.timer);
      this.final = this.snapshot();
      this.text = "";
    }
    this.status("saving");
    void this.save();
  }

  private async save() {
    // A scheduled checkpoint can fall inside an app lock. Resume the same
    // recording after unlock, without duplicating a final save.
    const paused = sessionPaused();
    if (paused) {
      const checkpoint = this.final == null;
      await paused;
      if (checkpoint && this.final != null) return;
    }
    if (this.writing) {
      if (this.final == null) { this.changed(); return; }
      await this.writing.catch(() => {});
    }
    const final = this.final != null;
    const text = this.final ?? this.snapshot();
    if (!text) {
      if (final) this.status("error");
      return;
    }
    try {
      this.writing = invoke<void>("save_transcript", { id: this.id, text, create: this.first });
      await this.writing;
      this.first = false;
      if (final) {
        this.final = "";
        this.status("saved");
      }
    } catch (error) {
      if (lockError(error) && this.final == null) {
        this.changed();
        return;
      }
      if (this.final == null) {
        this.subscription.dispose();
        window.clearTimeout(this.timer);
        this.final = this.snapshot();
        this.text = "";
      }
      this.status("error");
    } finally {
      this.writing = undefined;
    }
  }
}
