import ru from "./locales/ru.json" with { type: "json" };
import en from "./locales/en.json" with { type: "json" };

export type MessageKey = keyof typeof ru;
const messages = { ru, en } satisfies Record<string, Record<MessageKey, string>>;
export type Language = keyof typeof messages;
const storageKey = "ssh-access.language.v1";
const listeners = new Set<() => void>();

function readLanguage(): Language {
  try {
    return localStorage.getItem(storageKey) === "en" ? "en" : "ru";
  } catch {
    return "ru";
  }
}

let language = readLanguage();
export const getLanguage = () => language;
export const locale = () => language === "en" ? "en-US" : "ru-RU";

function applyLanguage(next: Language) {
  document.documentElement.lang = next;
  if (language === next) return;
  language = next;
  listeners.forEach(listener => listener());
}

export function initializeLanguage() {
  applyLanguage(language);
  window.addEventListener("storage", event => {
    if (event.key === storageKey || event.key === null) applyLanguage(readLanguage());
  });
}

export function setLanguage(next: Language) {
  try {
    localStorage.setItem(storageKey, next);
  } catch {
    // When storage is unavailable, the selection still lasts for this session.
  }
  applyLanguage(next);
}

export function subscribeLanguage(listener: () => void) {
  listeners.add(listener);
  return () => { listeners.delete(listener); };
}

export function t(key: MessageKey): string {
  return messages[language][key] ?? ru[key] ?? ru["state.loading"];
}

const shortTimes = new Map<Language, Intl.DateTimeFormat>();
export function formatTimestamp(date: Date | number) {
  let formatter = shortTimes.get(language);
  if (!formatter) {
    formatter = new Intl.DateTimeFormat(locale(), { dateStyle: "short", timeStyle: "medium" });
    shortTimes.set(language, formatter);
  }
  return formatter.format(date);
}

/** Формат времени в локальном часовом поясе оператора. */
export function formatLocalTime(iso: string): string {
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) {
    return iso;
  }
  return new Intl.DateTimeFormat(locale(), {
    dateStyle: "medium",
    timeStyle: "short",
  }).format(date);
}
