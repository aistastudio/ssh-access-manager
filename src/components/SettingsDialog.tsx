import { LanguagePicker } from "./LanguagePicker";
import { useEffect, useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import { Check, Minus, Plus, RefreshCw, RotateCcw, SquareTerminal, X } from "lucide-react";
import { locale, t } from "../i18n";
import { defaultAppearance, fontFamily, themes, type Appearance } from "../lib/terminalAppearance";
import { SecuritySettings } from "./SecuritySettings";
import { FontPicker } from "./FontPicker";
import { ThemePicker } from "./ThemePicker";
import { Modal, describeError } from "./Ui";

export interface TerminalCatalog {
  selected: string;
  appearance?: Appearance | null;
  platform: string;
  apps: { id: string; name: string; selectable: boolean }[];
}

export function terminalLabel(app: TerminalCatalog["apps"][number]) {
  if (app.id === "cmd") return t("terminal.cmd");
  if (app.id === "system" && app.name !== "Terminal") return t("terminal.console");
  return app.name;
}

export function terminalCatalog() {
  return invoke<TerminalCatalog>("terminal_catalog");
}

const same = (a: Appearance, b: Appearance) =>
  (Object.keys(a) as (keyof Appearance)[]).every((key) => a[key] === b[key]);

export function SettingsDialog({
  onClose,
  onCatalog,
}: {
  onClose: () => void;
  onCatalog: (data: TerminalCatalog) => void;
}) {
  const [data, setData] = useState<TerminalCatalog>();
  const [choice, setChoice] = useState<string>();
  const [draft, setDraft] = useState<Appearance>();
  const [section, setSection] = useState<"theme" | "internal" | "external" | "security">("internal");
  const external = section === "external";
  const [error, setError] = useState<{ cause: unknown } | null>(null);
  const [saving, setSaving] = useState(false);
  const [loading, setLoading] = useState(true);
  const [revision, setRevision] = useState(0);

  useEffect(() => {
    let active = true;
    setLoading(true);
    setError(null);
    terminalCatalog()
      .then((catalog) => {
        if (!active) return;
        setData(catalog);
        onCatalog(catalog);
        setChoice((previous) =>
          catalog.apps.some((a) => a.selectable && a.id === previous) ? previous : catalog.selected,
        );
      })
      .catch((e) => {
        if (active) setError({ cause: e });
      })
      .finally(() => {
        if (active) setLoading(false);
      });
    return () => {
      active = false;
    };
  }, [revision, onCatalog]);

  const saved = data?.appearance ?? defaultAppearance;
  const style = draft ?? saved;
  const appearanceChanged = !same(style, saved);
  const choices = data?.apps.filter((app) => app.selectable) ?? [];
  const others = data?.apps.filter((app) => !app.selectable).map(terminalLabel) ?? [];
  const externalChanged = choice !== data?.selected && choices.some((a) => a.id === choice);
  const terminalChanged = externalChanged || appearanceChanged;
  const canSave = !!data && !loading && !saving && terminalChanged;

  async function save() {
    if (!data || !canSave) return;
    setSaving(true);
    try {
      await invoke("save_terminal_settings", {
        id: externalChanged ? choice : null,
        appearance: appearanceChanged ? style : null,
      });
      onCatalog({ ...data, selected: choice ?? data.selected, appearance: style });
      onClose();
    } catch (e) {
      setError({ cause: e });
      setSaving(false);
    }
  }

  return (
    <Modal titleId="settings-title">
      <section className="settings-dialog">
        <header className="row-between">
          <h2 id="settings-title">{t("settings.title")}</h2>
          <LanguagePicker />
          <button
            data-close
            className="icon-btn"
            disabled={saving}
            aria-label={t("common.close")}
            onClick={onClose}
          >
            <X size={18} />
          </button>
        </header>
        <div className="settings-sections">
          <button disabled={saving} aria-pressed={section === "theme"} onClick={() => setSection("theme")}>
            {t("theme.title")}
          </button>
          <button disabled={saving} aria-pressed={section === "internal"} onClick={() => setSection("internal")}>
            {t("settings.internal")}
          </button>
          <button disabled={saving} aria-pressed={external} onClick={() => setSection("external")}>
            {t("terminal.label")}
          </button>
          <button disabled={saving} aria-pressed={section === "security"} onClick={() => setSection("security")}>
            {t("security.title")}
          </button>
        </div>
        {section === "theme" ? <>
          <div className="settings-scroll theme-scroll"><ThemePicker /></div>
          {terminalChanged && error && <p role="alert" className="feedback error">{describeError(error.cause)}</p>}
          <footer className="theme-footer">
            {terminalChanged ? <div className="actions">
              <button className="btn" disabled={saving} onClick={onClose}>{t("common.cancel")}</button>
              <button className="btn primary" disabled={!canSave} onClick={save}>{t("terminal.save")}</button>
            </div> : <button className="btn" onClick={onClose}>{t("theme.done")}</button>}
          </footer>
        </> : section === "security" ? <SecuritySettings close={onClose} saving={saving} setSaving={setSaving} /> : <>
          <div className="settings-scroll" key={section}>
            {loading && <p role="status">{t("state.loading")}</p>}
            {data &&
              (external ? (
                <div className="terminal-picker stack">
                  <p>{t(data.platform === "windows" ? "terminal.windowsHint" : "terminal.hint")}</p>
                  {!choices.some((app) => app.id === data.selected) && (
                    <p className="feedback warning" role="alert">
                      {t("terminal.missing")}
                    </p>
                  )}
                  <fieldset aria-label={t("terminal.label")} disabled={saving || loading}>
                    {choices.map((app) => (
                      <label key={app.id}>
                        <input
                          type="radio"
                          name="terminal"
                          checked={choice === app.id}
                          onChange={() => setChoice(app.id)}
                        />
                        <SquareTerminal size={18} />
                        {terminalLabel(app)}
                        {app.id === data.selected && <small>{t("terminal.current")}</small>}
                      </label>
                    ))}
                  </fieldset>
                  {choice === "iterm2" && choices.some((app) => app.id === choice) && (
                    <p>{t("terminal.itermTabs")}</p>
                  )}
                  {others.length > 0 && (
                    <p>
                      {t("terminal.detected")} {others.join(", ")}.
                    </p>
                  )}
                </div>
              ) : (
                <AppearanceEditor
                  value={style}
                  platform={data.platform}
                  disabled={saving}
                  onChange={setDraft}
                />
              ))}
          </div>
          {error && (
            <p role="alert" className="feedback error">
              {describeError(error.cause)}
            </p>
          )}
          <footer className="row-between">
            {external || !data ? (
              <button
                className="link"
                disabled={loading || saving}
                onClick={() => setRevision((n) => n + 1)}
              >
                <RefreshCw size={15} />
                {t("terminal.scan")}
              </button>
            ) : (
              <button
                className="link"
                disabled={saving || same(style, defaultAppearance)}
                onClick={() => setDraft(defaultAppearance)}
              >
                <RotateCcw size={15} />
                {t("settings.reset")}
              </button>
            )}
            <div className="actions">
              <button className="btn" disabled={saving} onClick={onClose}>
                {t("common.cancel")}
              </button>
              <button className="btn primary" disabled={!canSave} onClick={save}>
                {t("terminal.save")}
              </button>
            </div>
          </footer>
        </>}
      </section>
    </Modal>
  );
}

function AppearanceEditor({
  value,
  platform,
  disabled,
  onChange,
}: {
  value: Appearance;
  platform: string;
  disabled: boolean;
  onChange: (style: Appearance) => void;
}) {
  function change(patch: Partial<Appearance>) {
    onChange({ ...value, ...patch });
  }
  const colors = themes[value.scheme];
  return (
    <fieldset className="appearance-editor" disabled={disabled}>
      <div className="style-fields">
        <FontPicker value={value.font} platform={platform} onChange={(font) => change({ font })} />
        <div className="style-pair">
          <div>
            <label htmlFor="terminal-size">{t("settings.size")}</label>
            <div className="size-stepper">
              <button
                aria-label={t("settings.smaller")}
                disabled={value.size <= 10}
                onClick={() => change({ size: value.size - 1 })}
              >
                <Minus size={15} />
              </button>
              <select
                id="terminal-size"
                value={value.size}
                onChange={(e) => change({ size: Number(e.target.value) })}
              >
                {Array.from({ length: 21 }, (_, i) => (
                  <option key={i} value={10 + i}>
                    {10 + i} px
                  </option>
                ))}
              </select>
              <button
                aria-label={t("settings.larger")}
                disabled={value.size >= 30}
                onClick={() => change({ size: value.size + 1 })}
              >
                <Plus size={15} />
              </button>
            </div>
          </div>
          <label>
            {t("settings.height")}
            <select
              className="control"
              value={value.line_height}
              onChange={(e) => change({ line_height: Number(e.target.value) })}
            >
              {[100, 116, 130, 150].map((n) => (
                <option key={n} value={n}>
                  {n}%
                </option>
              ))}
            </select>
          </label>
        </div>
        <label>
          {t("settings.cursor")}
          <select
            className="control"
            value={value.cursor}
            onChange={(e) => change({ cursor: e.target.value as Appearance["cursor"] })}
          >
            <option value="block">{t("settings.block")}</option>
            <option value="bar">{t("settings.bar")}</option>
            <option value="underline">{t("settings.underline")}</option>
          </select>
        </label>
        <label className="blink-setting">
          <input
            type="checkbox"
            checked={value.blink}
            onChange={(e) => change({ blink: e.target.checked })}
          />
          {t("settings.blink")}
        </label>
        <label>
          {t("settings.scrollback")}
          <select
            className="control"
            value={value.scrollback}
            onChange={(e) => change({ scrollback: Number(e.target.value) })}
          >
            {[500, 1000, 3000, 5000, 10000, 20000].map((n) => (
              <option key={n} value={n}>
                {n.toLocaleString(locale())}
              </option>
            ))}
          </select>
        </label>
      </div>
      <div className="style-example">
        <div
          className="terminal-sample"
          aria-label={t("settings.preview")}
          style={{
            backgroundColor: colors.background,
            color: colors.foreground,
            fontFamily: fontFamily(value.font),
            lineHeight: value.line_height / 100,
            fontSize: value.size,
          }}
        >
          <div>
            <span style={{ color: colors.green }}>alex@dev</span>{" "}
            <span className="sample-command" style={{ color: colors.blue }}>
              ~/app
            </span>
            <span className="sample-inline">$ ls</span>
          </div>
          <div className="sample-command">$ ls</div>
          <div>
            <span style={{ color: colors.cyan }}>src/</span>{" "}
            <span style={{ color: colors.yellow }}>{t("settings.sampleFile")}</span>
          </div>
          <div>
            ${" "}
            <i
              style={{ backgroundColor: colors.cursor }}
              data-cursor={value.cursor}
              data-blink={value.blink}
            />
          </div>
        </div>
        <fieldset className="scheme-grid">
          <legend>{t("settings.scheme")}</legend>
          {(Object.keys(themes) as Appearance["scheme"][]).map((key) => {
            const theme = themes[key];
            return (
              <label key={key}>
                <input
                  type="radio"
                  name="scheme"
                  checked={value.scheme === key}
                  onChange={() => change({ scheme: key })}
                />
                <span
                  className="swatch"
                  style={{ backgroundColor: theme.background }}
                  aria-hidden="true"
                >
                  {[theme.red, theme.yellow, theme.green, theme.blue].map((color) => (
                    <i key={color} style={{ backgroundColor: color }} />
                  ))}
                </span>
                {t(`settings.${key}`)}
                {value.scheme === key && <Check size={15} />}
              </label>
            );
          })}
        </fieldset>
        <p>{t("settings.applyHint")}</p>
      </div>
    </fieldset>
  );
}
