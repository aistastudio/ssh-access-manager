import { useEffect, useMemo, useRef, useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import { Check, ChevronDown, RefreshCw } from "lucide-react";
import { t } from "../i18n";
import { acquireFont, localFamily, type FontId } from "../lib/terminalAppearance";

type Group = "fonts.mono" | "fonts.other" | "fonts.bundled";
type Option = { id: FontId; name: string; group?: Group };

type Family = { name: string; monospace: boolean };

export function FontPicker({
  value,
  platform,
  onChange,
}: {
  value: FontId;
  platform: string;
  onChange: (font: FontId) => void;
}) {
  const [installed, setInstalled] = useState<Option[]>([]);
  const [state, setState] = useState<"loading" | "ready" | "failed">("loading");
  const [unavailable, setUnavailable] = useState(false);
  const [revision, rescan] = useState(0);
  const [query, setQuery] = useState<string | null>(null);
  const [active, setActive] = useState(0);
  const input = useRef<HTMLInputElement>(null);
  const open = query !== null;
  useEffect(() => {
    let current = true;
    setState("loading");
    invoke<Family[]>("terminal_fonts")
      .then((names) => {
        if (!current) return;
        setInstalled(
          names.map(({ name, monospace }) => ({
            name,
            id: ("local:" + name) as FontId,
            group: monospace ? "fonts.mono" : "fonts.other",
          })),
        );
        setState("ready");
      })
      .catch(() => {
        if (current) setState("failed");
      });
    return () => {
      current = false;
    };
  }, [revision]);

  useEffect(() => {
    let current = true;
    setUnavailable(false);
    const font = acquireFont(value);
    void font.ready.catch(() => {
      if (current) setUnavailable(true);
    });
    return () => {
      current = false;
      font.release();
    };
  }, [value, revision]);

  const options = useMemo<Option[]>(
    () => [
      {
        id: "system",
        name: t("settings.system") + (platform === "macos" ? " · Menlo" : " · Consolas"),
      },
      ...installed.filter((opt) => opt.group === "fonts.mono"),
      { id: "jetbrains", name: "JetBrains Mono", group: "fonts.bundled" },
      { id: "fira", name: "Fira Code", group: "fonts.bundled" },
      ...installed.filter((opt) => opt.group === "fonts.other"),
    ],
    [installed, platform],
  );
  const family = localFamily(value);
  const selected = options.find(
    (opt) => opt.id === value || (family && opt.id.startsWith("local:") && opt.name === family),
  );
  const terms = query?.toLowerCase().trim().split(/\s+/) ?? [];
  const results = !query
    ? options
    : options.filter((opt) => terms.every((term) => opt.name.toLowerCase().includes(term)));
  const current = results[active];
  const message =
    state === "failed"
      ? "fonts.failure"
      : state === "ready" && !selected
        ? "fonts.missing"
        : unavailable
          ? "fonts.unavailable"
          : selected?.group === "fonts.other"
            ? "fonts.variable"
            : null;

  useEffect(() => {
    if (open)
      document.getElementById("font-option-" + active)?.scrollIntoView({ block: "nearest" });
  }, [active, open, query, installed]);

  function show() {
    setQuery("");
    setActive(selected ? options.indexOf(selected) : 0);
  }
  function choose(opt: Option) {
    onChange(opt.id);
    setQuery(null);
  }
  return (
    <div className="font-picker">
      <label htmlFor="terminal-font">{t("settings.font")}</label>
      <div className="font-row">
        <div className="font-entry">
          <input
            id="terminal-font"
            className="control"
            ref={input}
            role="combobox"
            aria-autocomplete="list"
            aria-expanded={open}
            aria-controls="font-options"
            aria-activedescendant={open && current ? "font-option-" + active : undefined}
            autoComplete="off"
            autoCorrect="off"
            spellCheck={false}
            placeholder={t("fonts.search")}
            value={query ?? selected?.name ?? family ?? ""}
            onClick={() => {
              if (!open) show();
            }}
            onFocus={(e) => e.currentTarget.select()}
            onBlur={() => setQuery(null)}
            onChange={(e) => {
              setQuery(e.target.value);
              setActive(0);
            }}
            onKeyDown={(e) => {
              if (e.nativeEvent.isComposing) return;
              if (e.key === "Escape" && open) {
                e.preventDefault();
                e.stopPropagation();
                setQuery(null);
              } else if (e.key === "ArrowDown" || e.key === "ArrowUp") {
                e.preventDefault();
                if (!open) show();
                else
                  setActive(
                    Math.max(
                      0,
                      Math.min(results.length - 1, active + (e.key === "ArrowDown" ? 1 : -1)),
                    ),
                  );
              } else if (e.key === "Enter") {
                e.preventDefault();
                if (!open) show();
                else if (current) choose(current);
              }
            }}
          />
          <ChevronDown size={16} aria-hidden="true" />
        </div>
        <button
          className="btn font-refresh"
          disabled={state === "loading"}
          title={t("fonts.rescan")}
          aria-label={t("fonts.rescan")}
          onClick={() => {
            rescan((n) => n + 1);
            input.current?.focus();
            show();
          }}
        >
          <RefreshCw size={15} />
        </button>
        {open && (
          <div
            className="font-options"
            id="font-options"
            role="listbox"
            aria-label={t("settings.font")}
            onMouseDown={(e) => e.preventDefault()}
          >
            {results.map((opt, i) => (
              <div key={opt.id} role="presentation">
                {opt.group && results[i - 1]?.group !== opt.group && (
                  <div className="font-group">{t(opt.group)}</div>
                )}
                <div
                  role="option"
                  id={"font-option-" + i}
                  aria-selected={opt.id === selected?.id}
                  data-active={i === active}
                  onClick={() => choose(opt)}
                >
                  <span>{opt.name}</span>
                  {opt.id === selected?.id && <Check size={15} />}
                </div>
              </div>
            ))}
            {state === "loading" && <div role="status">{t("state.loading")}</div>}
            {state !== "loading" && !results.length && <div role="status">{t("fonts.none")}</div>}
          </div>
        )}
      </div>
      {message && <small role="status">{t(message)}</small>}
    </div>
  );
}
