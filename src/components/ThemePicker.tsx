import { Check, Monitor, Moon, Sun } from "lucide-react";
import { useId } from "react";
import { t } from "../i18n";
import { setThemePreference, useTheme, type ResolvedTheme, type ThemePreference } from "../lib/theme";
import "./themePicker.css";

const choices = [
  ["system", Monitor],
  ["light", Sun],
  ["dark", Moon],
] as const;

const previewColors = {
  light: {
    rail: "#f2f3f7", surface: "#ffffff", background: "#f7f7f9", border: "#dedfe5",
    foreground: "#24262d", muted: "#626570", accent: "#4e50cf", tint: "#eeedfb", ok: "#23734c", onAccent: "#fff",
  },
  dark: {
    rail: "#191a1f", surface: "#202126", background: "#1b1c21", border: "#393b44",
    foreground: "#eeeff3", muted: "#aeb0bc", accent: "#b3b0ff", tint: "#32314c", ok: "#8bd1a9", onAccent: "#191a1f",
  },
};

function PreviewWindow({ theme }: { theme: ResolvedTheme }) {
  const c = previewColors[theme];
  return (
    <g strokeLinecap="round" strokeLinejoin="round">
      <rect width="220" height="205" fill={c.surface} />
      <rect width="38" height="205" fill={c.rail} />
      <path d="M38 0v205M104 0v205" stroke={c.border} />

      {/* Навигация */}
      <rect x="5" y="8" width="9" height="9" rx="2" fill="#4e50cf" />
      <path d="m7.5 10 2.5 2-2.5 2m4 0h1" stroke="#fff" fill="none" />
      <path d="M17 12.5h15" stroke={c.foreground} strokeWidth="2.5" />
      <rect x="3" y="27" width="32" height="12" rx="2" fill={c.tint} />
      {[33, 47, 61, 75, 89].map((y, index) => (
        <g key={y} stroke={index === 0 ? c.accent : c.muted} fill="none">
          <rect x="6" y={y - 2.5} width="5" height="5" rx="1" />
          <path d={`M15 ${y}h${[15, 11, 13, 14, 10][index]}`} strokeWidth="2" />
        </g>
      ))}
      <path d="M5 99h28" stroke={c.border} />
      {[107, 121, 171, 185].map((y) => (
        <g key={y} stroke={c.muted} fill="none">
          <circle cx="8.5" cy={y} r="2.5" />
          <path d={`M15 ${y}h14`} strokeWidth="2" />
        </g>
      ))}

      {/* Список серверов */}
      <path d="M43 13h20" stroke={c.foreground} strokeWidth="3" />
      <rect x="78" y="8" width="21" height="9" rx="2" stroke={c.border} fill="none" />
      <path d="M82 12.5h2m-1-1v2m4-1h8" stroke={c.muted} />
      <rect x="43" y="23" width="56" height="11" rx="2" fill={c.background} stroke={c.border} />
      <circle cx="47.5" cy="28" r="1.7" stroke={c.muted} fill="none" />
      <path d="m49 29.5 1 1m3-2h29" stroke={c.muted} />
      <path d="M43 40h20m6 0h23" stroke={c.muted} strokeWidth="1.6" />
      <path d="M38 45h66" stroke={c.border} />
      <path d="M43 45h21" stroke={c.accent} strokeWidth="1.2" />
      <rect x="38" y="48" width="66" height="29" fill={c.tint} />
      <path d="M38.8 48v29" stroke={c.accent} strokeWidth="1.6" />
      {[56, 85, 114, 143].map((y, index) => (
        <g key={y} fill="none">
          <g stroke={index === 0 ? c.accent : c.muted}>
            <rect x="44" y={y - 2.5} width="5.5" height="2.5" rx=".6" />
            <rect x="44" y={y + 1} width="5.5" height="2.5" rx=".6" />
          </g>
          <path d={`M54 ${y}h${[24, 19, 27, 21][index]}`} stroke={c.foreground} strokeWidth="2.1" />
          <path d={`M54 ${y + 6}h32M54 ${y + 12}h15`} stroke={c.muted} strokeWidth="1.5" />
          <path d={`m95 ${y - 2} .9 1.8 2 .3-1.45 1.4.35 2L95 ${y + 2.5}l-1.8 1 .35-2-1.45-1.4 2-.3z`} stroke={c.muted} strokeWidth=".6" />
        </g>
      ))}

      {/* Профиль и проверки */}
      <path d="M111 12h16m4 0h8M205 12h7" stroke={c.muted} strokeWidth="1.6" />
      <path d="M111 29h61" stroke={c.foreground} strokeWidth="4" />
      <path d="M111 37h43" stroke={c.muted} strokeWidth="1.6" />
      <path d="m111 45 2 2 3-4m3 2h30" stroke={c.ok} strokeWidth="1.5" fill="none" />
      <rect x="110" y="53" width="45" height="13" rx="2" fill={c.accent} />
      <path d="m114 57 2 2.5-2 2.5m4 0h2m3-2.5h27" stroke={c.onAccent} strokeWidth="1.4" fill="none" />
      <rect x="158" y="53" width="43" height="13" rx="2" fill="none" stroke={c.border} />
      <path d="M163 59.5h33" stroke={c.foreground} strokeWidth="1.7" />
      <rect x="204" y="53" width="10" height="13" rx="2" fill="none" stroke={c.border} />
      <rect x="207" y="57" width="4" height="5" rx=".5" fill="none" stroke={c.muted} />
      <path d="M110 74h104m-104 72h104m-104 24h104m-104 24h104" stroke={c.border} />
      <path d="M111 83h42" stroke={c.foreground} strokeWidth="2.3" />
      {[94, 103, 112, 121, 130, 139].map((y, index) => (
        <g key={y} strokeWidth="1.6">
          <path d={`M111 ${y}h${[17, 12, 21, 20, 19, 23][index]}`} stroke={c.muted} />
          <path d={`M149 ${y}h${[25, 7, 13, 10, 32, 54][index]}`} stroke={c.foreground} />
        </g>
      ))}
      {[154, 178].map((y) => (
        <g key={y}>
          <path d={`M111 ${y}h40m-40 7h30`} stroke={c.muted} strokeWidth="1.8" />
          <rect x="177" y={y - 2} width="37" height="10" rx="2" fill="none" stroke={c.border} />
          <path d={`M182 ${y + 3}h27`} stroke={c.foreground} strokeWidth="1.3" />
        </g>
      ))}
    </g>
  );
}

function ThemePreview({ preference }: { preference: ThemePreference }) {
  const id = useId();
  return (
    <svg className="theme-preview" viewBox="0 0 220 205" aria-hidden="true" focusable="false">
      <defs>
        <clipPath id={`${id}-window`}><rect width="220" height="205" rx="5" /></clipPath>
        <clipPath id={`${id}-right`}><rect x="110" width="110" height="205" /></clipPath>
      </defs>
      <g clipPath={`url(#${id}-window)`}>
        <PreviewWindow theme={preference === "dark" ? "dark" : "light"} />
        {preference === "system" && (
          <g clipPath={`url(#${id}-right)`}><PreviewWindow theme="dark" /></g>
        )}
      </g>
      <rect x=".5" y=".5" width="219" height="204" rx="4.5" fill="none" stroke="var(--border)" />
    </svg>
  );
}

export function ThemePicker() {
  const { preference } = useTheme();
  return (
    <fieldset className="theme-picker">
      <legend>{t("theme.label")}</legend>
      <div className="theme-choices">
        {choices.map(([value, Icon]) => (
          <label key={value}>
            <input
              type="radio"
              name="app-theme"
              value={value}
              checked={preference === value}
              onChange={() => setThemePreference(value)}
            />
            <ThemePreview preference={value} />
            <span className="theme-choice-caption">
              <Icon size={18} aria-hidden="true" />
              {t(`theme.${value}`)}
              {preference === value && <Check className="theme-choice-check" size={16} aria-hidden="true" />}
            </span>
          </label>
        ))}
      </div>
      <p>{t("theme.hint")}</p>
    </fieldset>
  );
}

export function ThemeToggle() {
  const { resolved } = useTheme();
  const next = resolved === "dark" ? "light" : "dark";
  const Icon = next === "light" ? Sun : Moon;
  const label = t(next === "light" ? "theme.toggleLight" : "theme.toggleDark");
  return (
    <button className="theme-toggle" type="button" title={label} aria-label={label}
      onClick={() => setThemePreference(next)}>
      <Icon size={18} aria-hidden="true" />
      <span>{t(next === "light" ? "theme.lightShort" : "theme.darkShort")}</span>
    </button>
  );
}
