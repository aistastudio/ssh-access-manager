import { useLayoutEffect, useRef, useState, type ReactNode } from "react";
import { invoke } from "@tauri-apps/api/core";
import { Clipboard } from "lucide-react";
import { t } from "../i18n";
import { isWatchedFingerprint } from "../lib/watchedFingerprints";

/** Retire a pending search when its query or surrounding report changes. */
export function useClipboardKeySearch(context: object, onFingerprint: (fingerprint: string) => void) {
  const generation = useRef(0);
  const mounted = useRef(false);
  const reading = useRef(false);
  const [pending, setPending] = useState(false);
  const [failed, setFailed] = useState(false);

  useLayoutEffect(() => {
    mounted.current = true;
    return () => { mounted.current = false; };
  }, []);

  useLayoutEffect(() => {
    setFailed(false);
    return () => { generation.current++; };
  }, [context]);

  function invalidate() {
    generation.current++;
    setFailed(false);
  }

  async function search() {
    if (reading.current) return;
    reading.current = true;
    const id = generation.current;
    setPending(true);
    setFailed(false);
    try {
      const fingerprint = await invoke<string>("read_clipboard_fingerprint");
      if (id !== generation.current) return;
      if (isWatchedFingerprint(fingerprint)) onFingerprint(fingerprint);
      else setFailed(true);
    } catch {
      if (id === generation.current) setFailed(true);
    } finally {
      reading.current = false;
      if (mounted.current) setPending(false);
    }
  }

  return { pending, failed, search, invalidate };
}

export function ClipboardKeySearch({ children, state, disabled = false, hidden = false }: {
  children: ReactNode;
  state: ReturnType<typeof useClipboardKeySearch>;
  disabled?: boolean;
  hidden?: boolean;
}) {
  return <div className="clipboard-key-field">
    <div className="clipboard-key-controls">
      {children}
      {!hidden && <button type="button" className="btn clipboard-key-search" disabled={disabled || state.pending}
        aria-busy={state.pending} onClick={() => void state.search()}>
        <Clipboard size={15} aria-hidden="true" />{t("search.clipboardKey")}
      </button>}
    </div>
    {!hidden && state.failed && <p className="feedback error" role="alert">{t("search.clipboardKeyError")}</p>}
  </div>;
}
