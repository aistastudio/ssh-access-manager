import { useImperativeHandle, useLayoutEffect, useRef, useState, type Ref } from "react";
import { invoke } from "@tauri-apps/api/core";
import { ClipboardCheck, X } from "lucide-react";
import { locale, t } from "../i18n";
import { sessionPaused } from "../lib/appLock";
import { decodeClipboardWrite } from "../lib/terminalClipboard";

export type ClipboardReceiver = (payload: string) => void;

type Props = {
  ref: Ref<ClipboardReceiver>;
  id: string;
  active: boolean;
  focusTerminal: () => void;
};

// This component lives for one unlocked session only. Never persist its
// permission, pending text or errors in tab history, transcripts or settings.
export function TerminalClipboard({ ref, id, active, focusTerminal }: Props) {
  const [allowed, setAllowed] = useState(false);
  const [prompt, setPrompt] = useState<ReturnType<typeof decodeClipboardWrite>>();
  const [notice, setNotice] = useState<"copied" | "failed">();
  const busy = useRef(false);
  const queued = useRef<string | undefined>(undefined);
  const generation = useRef(0);

  function cancel() {
    generation.current++;
    queued.current = undefined;
    setPrompt(undefined);
    setNotice(undefined);
  }

  useLayoutEffect(() => {
    if (!active) return;
    window.addEventListener("blur", cancel);
    document.addEventListener("visibilitychange", cancel);
    return () => {
      window.removeEventListener("blur", cancel);
      document.removeEventListener("visibilitychange", cancel);
      cancel();
    };
  }, [active]);

  useLayoutEffect(() => {
    if (!prompt && !notice) return;
    const timeout = window.setTimeout(cancel, prompt ? 20000 : 2500);
    return () => window.clearTimeout(timeout);
  }, [prompt, notice]);

  function canCopy() {
    return active && !sessionPaused() && !document.hidden &&
      document.hasFocus() && !document.querySelector("dialog[open]");
  }

  async function write(text: string, remember: boolean) {
    if (!canCopy()) return;
    if (busy.current) {
      // Only an existing grant permits another write. Keep at most the latest.
      if (allowed) queued.current = text;
      return;
    }
    const current = ++generation.current;
    busy.current = true;
    setPrompt(undefined);
    setNotice(undefined);
    try {
      do {
        await invoke("session_copy_text", { id, text });
        if (current !== generation.current || !canCopy()) return;
        if (!queued.current) break;
        text = queued.current;
        queued.current = undefined;
      } while (true);
      if (remember) setAllowed(true);
      setNotice("copied");
    } catch {
      if (current !== generation.current) return;
      setAllowed(false);
      setNotice("failed");
    } finally {
      queued.current = undefined;
      busy.current = false;
    }
  }

  useImperativeHandle(ref, () => data => {
    if (!canCopy() || prompt || (busy.current && !allowed)) return;
    const request = decodeClipboardWrite(data);
    if (!request) return;
    if (allowed) void write(request.text, false);
    else {
      setNotice(undefined);
      // Multiple requests can arrive in one xterm frame before React renders.
      setPrompt(first => first ?? request);
    }
  });

  if (!active) return null;
  return <>
    {allowed && <button className="clipboard-grant" title={t("sessionCopy.revoke")}
      aria-label={t("sessionCopy.revoke")} onClick={() => {
        cancel();
        setAllowed(false);
        focusTerminal();
      }}>
      <ClipboardCheck size={15} />{t("sessionCopy.enabled")}<X size={12} />
    </button>}
    {notice && <span className="clipboard-notice" role="status">
      {t(notice === "copied" ? "common.copied" : "sessionCopy.failed")}
    </span>}
    {prompt && <div className="clipboard-request" role="group" aria-label={t("sessionCopy.title")}>
      <strong role="status">{t("sessionCopy.title")} · {prompt.bytes.toLocaleString(locale())} {t("sessionCopy.bytes")}</strong>
      <p>{t("sessionCopy.hint")}</p>
      <div className="actions end">
        <button className="btn" onClick={() => { cancel(); focusTerminal(); }}>{t("common.cancel")}</button>
        <button className="btn" onClick={() => { void write(prompt.text, true); focusTerminal(); }}>
          {t("sessionCopy.session")}
        </button>
        <button className="btn primary" onClick={() => { void write(prompt.text, false); focusTerminal(); }}>
          {t("sessionCopy.once")}
        </button>
      </div>
    </div>}
  </>;
}
