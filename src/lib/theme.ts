import { useSyncExternalStore } from "react";

export type ThemePreference = "system" | "light" | "dark";
export type ResolvedTheme = Exclude<ThemePreference, "system">;

const storageKey = "ssh-access.theme.v1";
const systemScheme = window.matchMedia("(prefers-color-scheme: dark)");
const listeners = new Set<() => void>();

function parsePreference(value: string | null): ThemePreference {
  return value === "light" || value === "dark" ? value : "system";
}

function readPreference(): ThemePreference {
  try {
    return parsePreference(localStorage.getItem(storageKey));
  } catch {
    return "system";
  }
}

function resolve(preference: ThemePreference): ResolvedTheme {
  return preference === "system" ? (systemScheme.matches ? "dark" : "light") : preference;
}

const preference = readPreference();
let state = { preference, resolved: resolve(preference) };

function applyTheme(preference: ThemePreference) {
  const resolved = resolve(preference);
  document.documentElement.dataset.theme = resolved;
  if (state.preference === preference && state.resolved === resolved) return;
  state = { preference, resolved };
  listeners.forEach((listener) => listener());
}

export function initializeTheme() {
  applyTheme(state.preference);
  systemScheme.addEventListener("change", () => applyTheme(state.preference));
  window.addEventListener("storage", (event) => {
    if (event.storageArea === localStorage && (event.key === null || event.key === storageKey)) {
      applyTheme(parsePreference(event.newValue));
    }
  });
}

export function setThemePreference(preference: ThemePreference) {
  applyTheme(preference);
  try {
    localStorage.setItem(storageKey, preference);
  } catch {
    // Keep the selected appearance for this run if storage is unavailable.
  }
}

function subscribe(listener: () => void) {
  listeners.add(listener);
  return () => { listeners.delete(listener); };
}

export function useTheme() {
  return useSyncExternalStore(subscribe, () => state);
}
