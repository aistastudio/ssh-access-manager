import { useContext, useEffect, useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import { Fingerprint, LockKeyhole, Timer } from "lucide-react";
import { AccessContext, type LockStatus } from "../lib/appLock";
import { t } from "../i18n";
import { describeError } from "./Ui";

export function SecuritySettings({close, saving, setSaving}: {
  close: () => void; saving: boolean; setSaving: (value: boolean) => void;
}) {
  const {status, apply} = useContext(AccessContext);
  const [enabled, setEnabled] = useState(status.enabled);
  const [touch, setTouch] = useState(status.touch);
  const [minutes, setMinutes] = useState(status.minutes);
  const [blur, setBlur] = useState(status.blur);
  const [available, setAvailable] = useState<boolean>();
  const [change, setChange] = useState(false);
  const [current, setCurrent] = useState("");
  const [password, setPassword] = useState("");
  const [repeat, setRepeat] = useState("");
  const [error, setError] = useState<{ cause: unknown } | { key: "security.length" | "security.mismatch" } | null>(null);
  const newPassword = enabled && (!status.enabled || change);
  const changed = enabled !== status.enabled || enabled && (change || minutes !== status.minutes ||
    touch !== status.touch || blur !== status.blur);
  useEffect(() => {
    if (status.mac) void invoke<boolean>("touch_available").then(setAvailable, () => setAvailable(false));
  }, [status.mac]);

  async function save() {
    if (saving || !changed) return;
    if (newPassword && [...password.trim()].length < 8) return setError({ key: "security.length" });
    if (newPassword && password !== repeat) return setError({ key: "security.mismatch" });
    setError(null);
    setSaving(true);
    try {
      const next = await invoke<LockStatus>("save_app_lock", {
        options: { enabled, minutes, blur, touch }, current,
        password: newPassword ? password : "",
      });
      apply(next);
      close();
    } catch (e) {
      setCurrent("");
      setError({ cause: e });
    } finally { setSaving(false); }
  }

  return <>
    <div className="settings-scroll">
      <form className="security-settings" id="security-form" onSubmit={e => {e.preventDefault(); void save();}}>
        <fieldset disabled={saving}>
          <div className="security-heading">
            <h3><LockKeyhole size={17}/>{t("security.signIn")}</h3>
            <label className="security-check"><input type="checkbox" checked={enabled}
              onChange={e => {setEnabled(e.target.checked); setError(null);}}/>{t("security.enable")}</label>
          </div>
          <p>{t("security.hint")}</p>
          {enabled && <>
            <div className="security-layout">
              <div>
                {status.enabled && <label className="security-check">
                  <input type="checkbox" checked={change} onChange={e => {
                    setChange(e.target.checked); setPassword(""); setRepeat(""); setError(null);
                  }}/>{t("security.change")}
                </label>}
                {newPassword && <>
                  <label>{t(status.enabled ? "security.new" : "security.password")}
                    <input type="password" autoComplete="new-password" value={password}
                      placeholder={t("security.length")} required onChange={e => setPassword(e.target.value)}/>
                  </label>
                  <label>{t("security.repeat")}
                    <input type="password" required autoComplete="new-password" value={repeat} onChange={e => setRepeat(e.target.value)}/>
                  </label>
                </>}
                {status.mac && <>
                  <label className="security-check">
                    <input type="checkbox" disabled={!available && !touch} checked={touch}
                      onChange={e => setTouch(e.target.checked)}/>
                    <Fingerprint size={16}/> {t("security.touch")}
                  </label>
                  <p>{t(available === false ? "security.noTouch" : "security.fallback")}</p>
                </>}
              </div>
              <div>
                <h3><Timer size={17}/>{t("security.auto")}</h3>
                <label>{t("security.idle")}
                  <select value={minutes} onChange={e => setMinutes(Number(e.target.value))}>
                    {[1,2,5,10,15,30,60,0].map(n => <option key={n} value={n}>{n ? n + " " + t("security.minutes") : t("security.never")}</option>)}
                  </select>
                </label>
                <label className="security-check"><input type="checkbox" checked={blur}
                  onChange={e => setBlur(e.target.checked)}/>{t("security.blur")}</label>
                {status.mac && <p>{t("security.sleep")}</p>}
                <p>{t("security.shortcut")} <kbd>{status.mac ? "⌘ ⇧ L" : "Ctrl + Shift + L"}</kbd></p>
              </div>
            </div>
          </>}
          {status.enabled && !enabled && <p className="feedback warning">{t("security.offHint")}</p>}
          {status.enabled && changed && <label>{t("security.current")}
            <input type="password" required autoComplete="current-password" value={current} onChange={e => setCurrent(e.target.value)}/>
          </label>}
        </fieldset>
      </form>
    </div>
    {error && <p role="alert" className="feedback error">{"key" in error ? t(error.key) : describeError(error.cause)}</p>}
    <footer className="actions end">
      <button className="btn" disabled={saving} onClick={close}>{t("common.cancel")}</button>
      <button className={enabled ? "btn primary" : "btn destructive"} type="submit" form="security-form" disabled={!changed || saving}>
        {t(!enabled && status.enabled ? "security.disable" : "security.save")}
      </button>
    </footer>
  </>;
}
