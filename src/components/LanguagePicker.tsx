import { Languages } from "lucide-react";
import { getLanguage, setLanguage, t } from "../i18n";

export function LanguagePicker() {
  return (
    <label className="language-picker" title={t("language.label")}>
      <Languages size={17} aria-hidden="true" />
      <select aria-label={t("language.label")} value={getLanguage()}
        onChange={event => setLanguage(event.currentTarget.value === "en" ? "en" : "ru")}>
        <option value="ru" lang="ru">Русский</option>
        <option value="en" lang="en">English</option>
      </select>
    </label>
  );
}
