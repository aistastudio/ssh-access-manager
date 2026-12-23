import { invoke } from "@tauri-apps/api/core";
import type { ITerminalOptions, ITheme } from "@xterm/xterm";
import "@fontsource-variable/jetbrains-mono";
import "@fontsource-variable/fira-code";

const system = "Menlo, Consolas, monospace";
const fonts = {
  system,
  jetbrains: '"JetBrains Mono Variable", ' + system,
  fira: '"Fira Code Variable", ' + system,
  monaco: "Monaco, " + system,
  courier: '"Courier New", ' + system,
  cascadia: '"Cascadia Mono", ' + system,
};

function palette(
  background: string,
  foreground: string,
  cursor: string,
  selectionBackground: string,
  normal: string[],
  bright: string[],
) {
  const [black, red, green, yellow, blue, magenta, cyan, white] = normal;
  const [
    brightBlack,
    brightRed,
    brightGreen,
    brightYellow,
    brightBlue,
    brightMagenta,
    brightCyan,
    brightWhite,
  ] = bright;
  return {
    background,
    foreground,
    cursor,
    cursorAccent: background,
    selectionBackground,
    black,
    red,
    green,
    yellow,
    blue,
    magenta,
    cyan,
    white,
    brightBlack,
    brightRed,
    brightGreen,
    brightYellow,
    brightBlue,
    brightMagenta,
    brightCyan,
    brightWhite,
  } satisfies ITheme;
}

export const themes = {
  ocean: palette(
    "#101c26",
    "#e5edf3",
    "#80dec7",
    "#37576b",
    ["#172d3a", "#ff9093", "#8cdfae", "#f5cf88", "#87bdff", "#d5a5fa", "#6ed8de", "#ccdce9"],
    ["#8198aa", "#ffabaf", "#aeefc7", "#ffe3ac", "#aad4ff", "#e4bcff", "#91f6ef", "#ffffff"],
  ),
  graphite: palette(
    "#17171b",
    "#eeeeef",
    "#f0ca85",
    "#454452",
    ["#28282d", "#f3818e", "#ace483", "#f3c574", "#a5aff6", "#e292ce", "#8ed6e0", "#e1e1e5"],
    ["#96959b", "#ff9c9e", "#c7f09c", "#ffe59c", "#c5caff", "#fab3e8", "#b1f3fc", "#ffffff"],
  ),
  nord: palette(
    "#2e3440",
    "#eceff4",
    "#88c0d0",
    "#4c566a",
    ["#3b4252", "#e58b95", "#a3be8c", "#ebcb8b", "#81a1c1", "#c499c4", "#88c0d0", "#e5e9f0"],
    ["#929eb4", "#ffa3ab", "#b8dba4", "#ffdfa5", "#a6c9e6", "#e4b7e5", "#9de0ef", "#ffffff"],
  ),
  paper: palette(
    "#fbfcfe",
    "#1a2c39",
    "#116b61",
    "#c5e0f6",
    ["#202a34", "#af2c36", "#196b42", "#805307", "#155fb0", "#923c86", "#006b7c", "#586472"],
    ["#687586", "#c83146", "#177f49", "#9c6202", "#276fca", "#a4429c", "#097c8b", "#445464"],
  ),
};

export type FontId = keyof typeof fonts | `local:${string}`;

export function localFamily(id: FontId): string | undefined {
  if (id.startsWith("local:")) return id.slice(6);
  // IDs written before system font discovery was added.
  if (id === "monaco") return "Monaco";
  if (id === "courier") return "Courier New";
  if (id === "cascadia") return "Cascadia Mono";
}

export function fontFamily(id: FontId) {
  const name = localFamily(id);
  if (name) return alias(name) + ", " + JSON.stringify(name) + ", " + system;
  return fonts[id as keyof typeof fonts] ?? system;
}

export type Appearance = {
  font: FontId;
  size: number;
  line_height: number;
  scheme: keyof typeof themes;
  cursor: "block" | "bar" | "underline";
  blink: boolean;
  scrollback: number;
};

export const defaultAppearance: Appearance = {
  font: "system",
  size: 14,
  line_height: 116,
  scheme: "ocean",
  cursor: "block",
  blink: true,
  scrollback: 3000,
};

export function terminalOptions(style: Appearance): ITerminalOptions {
  return {
    theme: themes[style.scheme],
    fontFamily: fontFamily(style.font),
    fontSize: style.size,
    lineHeight: style.line_height / 100,
    scrollback: style.scrollback,
    cursorStyle: style.cursor,
    cursorBlink: style.blink,
  };
}

// WebKit can substitute an OS font even when the requested family is installed.
// Use a private CSS family name for the face loaded through Core Text.
function alias(name: string) {
  return "SSHFont-" + Array.from(name, (ch) => ch.codePointAt(0)!.toString(16)).join("-");
}

function visibleToWebView(name: string) {
  const ctx = document.createElement("canvas").getContext("2d");
  if (!ctx) return false;
  function width(fallback: string) {
    ctx!.font = "32px " + JSON.stringify(name) + ", " + fallback;
    return ctx!.measureText("WiiM09").width;
  }
  return width("serif") === width("monospace");
}

type LocalFace = { ready: Promise<void>; users: number; face?: FontFace };
const activeFaces = new Map<string, LocalFace>();

// Share one in-memory face across preview and tabs. Release it once the last
// consumer switches fonts, including when a pending preview was cancelled.
export function acquireFont(font: FontId) {
  const name = localFamily(font);
  if (!name) {
    const ready =
      font === "jetbrains" || font === "fira"
        ? document.fonts.load("16px " + fontFamily(font), "WШ").then(() => {})
        : Promise.resolve();
    return { ready, release() {} };
  }
  let entry = activeFaces.get(name);
  if (!entry) {
    const slot: LocalFace = { users: 0, ready: Promise.resolve() };
    if (!visibleToWebView(name)) {
      slot.ready = invoke<ArrayBuffer>("terminal_font_face", { family: name }).then(
        async (bytes) => {
          if (!slot.users) return;
          const face = await new FontFace(alias(name), bytes).load();
          if (!slot.users) return;
          document.fonts.add(face);
          slot.face = face;
        },
      );
    }
    activeFaces.set(name, slot);
    entry = slot;
  }
  const item = entry;
  item.users++;
  return {
    ready: item.ready,
    release() {
      if (--item.users !== 0) return;
      // Saving settings can transfer the same face from preview to the live tabs.
      queueMicrotask(() => {
        if (item.users || activeFaces.get(name) !== item) return;
        if (item.face) document.fonts.delete(item.face);
        activeFaces.delete(name);
      });
    },
  };
}
