import { invoke } from "@tauri-apps/api/core";
import { useEffect, useMemo, useState } from "react";
import { Trash2, X } from "lucide-react";
import { t } from "../i18n";
import { describeError, Modal, SearchField } from "./Ui";

export function TranscriptViewer({ id, label, close }: {
  id: string; label: string; close: (removed: boolean) => void;
}) {
  const [text, setText] = useState<string>();
  const [query, setQuery] = useState("");
  const [error, setError] = useState("");
  const [confirm, setConfirm] = useState(false);
  const [busy, setBusy] = useState(false);
  useEffect(() => {
    let cancelled = false;
    invoke<string>("read_transcript", { id }).then(value => {
      if (!cancelled) setText(value);
    }).catch(e => { if (!cancelled) setError(describeError(e)); });
    return () => { cancelled = true; };
  }, [id]);
  const result = useMemo(() => {
    const needle = query.trim().toLowerCase();
    if (!needle || !text) return text;
    return text.split("\n").filter(line => line.toLowerCase().includes(needle)).join("\n");
  }, [text, query]);
  async function remove() {
    setBusy(true);
    try {
      await invoke("delete_transcript", { id });
      close(true);
    } catch (e) {
      setError(describeError(e));
      setBusy(false);
      setConfirm(false);
    }
  }
  return <Modal titleId="transcript-title">
    <div className="stack transcript-view">
      <div className="row-between">
        <h2 id="transcript-title">{t("record.title")}</h2>
        <button data-close className="icon-btn" disabled={busy} aria-label={t("common.close")}
          onClick={() => confirm ? setConfirm(false) : close(false)}><X size={18}/></button>
      </div>
      <code>{label}</code>
      {error && <p role="alert" className="feedback error">{error}</p>}
      {confirm ? <>
        <p>{t("record.deleteHelp")}</p>
        <div className="actions end">
          <button className="btn" disabled={busy} onClick={() => setConfirm(false)}>{t("common.cancel")}</button>
          <button className="btn destructive" disabled={busy} onClick={() => void remove()}>{t("record.delete")}</button>
        </div>
      </> : <>
        {text !== undefined ? <>
          <SearchField value={query} onChange={setQuery} label={t("record.search")} />
          <pre tabIndex={0}>{result || t("history.none")}</pre>
        </> : !error && <p role="status">{t("state.loading")}</p>}
        <div className="actions end">
          <button className="link" onClick={() => setConfirm(true)}><Trash2 size={15}/>{t("record.delete")}</button>
        </div>
      </>}
    </div>
  </Modal>;
}
