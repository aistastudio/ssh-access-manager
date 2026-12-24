import { useEffect, useLayoutEffect, useRef, useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import { History, Search, Server, X } from "lucide-react";
import { t } from "../i18n";
import type { ServerProfile, Target } from "../lib/connect";
import { recentTerminalProfiles } from "../lib/terminalProfiles";
import { endpoint } from "./Ui";

type Recent = Target & { alias: string | null };
type Props = {
  profiles: ServerProfile[];
  choose: (profile: ServerProfile) => void;
  dismiss: () => void;
};

export function SessionPicker({ profiles, choose, dismiss }: Props) {
  const [history, setHistory] = useState<Recent[]>();
  const [query, setQuery] = useState("");
  const [index, setIndex] = useState(0);
  const input = useRef<HTMLInputElement>(null);
  const list = useRef<HTMLDivElement>(null);

  useEffect(() => {
    // Don't move a server under the pointer if the journal is slow or unavailable.
    let pending = true;
    function finish(entries: Recent[]) {
      if (pending) setHistory(entries);
      pending = false;
    }
    const timeout = window.setTimeout(() => finish([]), 500);
    void invoke<{ entries: Recent[] }>("connection_history", {
      query: "", problems: false, before: null, terminals: "all",
    }).then(page => finish(page.entries), () => finish([]));
    return () => { pending = false; window.clearTimeout(timeout); };
  }, []);

  const words = query.trim().toLowerCase().split(/\s+/).filter(Boolean);
  const recent = words.length ? [] : recentTerminalProfiles(profiles, history ?? []);
  const loading = history === undefined && !words.length;
  const other = loading ? [] : profiles.filter(profile => {
    if (!words.length) return !recent.includes(profile);
    const text = [profile.name, profile.alias, endpoint(profile)].join(" ").toLowerCase();
    return words.every(word => text.includes(word));
  });
  const results = [...recent, ...other];
  const active = Math.max(0, Math.min(index, results.length - 1));

  useLayoutEffect(() => {
    if (active === 0 && list.current) list.current.scrollTop = 0;
    else list.current?.querySelector('[aria-selected="true"]')?.scrollIntoView({ block: "nearest" });
  }, [active, query, history]);

  function group(items: ServerProfile[], offset: number, label: string, recentGroup: boolean) {
    const Icon = recentGroup ? History : Server;
    if (!items.length) return null;
    return <div role="group" aria-label={label}>
      {!words.length && <h3>{label}</h3>}
      {items.map((profile, i) => {
        const pos = offset + i;
        const name = profile.name || profile.alias;
        const target = endpoint(profile);
        return <div role="option" key={profile.id} id={"session-option-" + pos}
          aria-selected={pos === active} title={[name, profile.alias, target].join(" · ")}
          onMouseDown={event => event.preventDefault()} onClick={() => choose(profile)}>
          <Icon size={16} aria-hidden="true" />
          <div>
            <strong>{name}</strong>
            <code>{profile.alias !== name && profile.alias + " · "}{target}</code>
          </div>
        </div>;
      })}
    </div>;
  }

  return <div className="session-picker" role="dialog" aria-label={t("sessions.pick")}
    onKeyDown={event => {
      if (event.key === "Escape" && !event.nativeEvent.isComposing) {
        event.preventDefault();
        event.stopPropagation();
        dismiss();
      }
    }}>
    <div className="picker-search">
      <Search size={16} aria-hidden="true" />
      <input ref={input} autoFocus autoComplete="off" spellCheck={false} value={query}
        role="combobox" aria-expanded="true" aria-autocomplete="list" aria-controls="session-results"
        aria-activedescendant={results.length ? "session-option-" + active : undefined}
        aria-label={t("sessions.search")} placeholder={t("sessions.search")}
        onChange={event => { setQuery(event.target.value); setIndex(0); }}
        onKeyDown={event => {
          if (event.nativeEvent.isComposing) return;
          if (event.key === "Enter") {
            event.preventDefault();
            if (!event.repeat && results[active]) choose(results[active]);
          } else if (event.key === "ArrowDown" || event.key === "ArrowUp") {
            event.preventDefault();
            const count = results.length;
            if (count) setIndex((active + (event.key === "ArrowDown" ? 1 : -1) + count) % count);
          }
        }} />
      {query && <button className="icon-btn" aria-label={t("common.reset")}
        onMouseDown={event => event.preventDefault()}
        onClick={() => { setQuery(""); setIndex(0); input.current?.focus(); }}><X size={15} /></button>}
    </div>
    <div id="session-results" ref={list} role="listbox" aria-label={t("sessions.pick")} aria-busy={loading}>
      {group(recent, 0, t("sessions.recent"), true)}
      {group(other, recent.length, t("nav.servers"), false)}
    </div>
    {!results.length && <p role="status">{t(loading ? "state.loading" : "home.none")}</p>}
  </div>;
}
