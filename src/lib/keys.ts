import { invoke } from "@tauri-apps/api/core";
import { getLanguage, t } from "../i18n";

export type LinkStatus = "PairedByName" | "VerifiedPair" | "InvalidPair" | "PublicOnly" | "PrivateOnly";
export type AgentAvailability = "Unknown" | "Unavailable" | "Empty" | "Available";

export const recoverPublicPart = (privatePath: string) =>
  invoke("recover_public_part", { privatePath, acknowledged: true });

export interface KeyEntry {
  path: string;
  file_name: string;
  /** Запись указывает на приватный файл ключа. */
  is_private_file: boolean;
  kind: string;
  key_type: string | null;
  fingerprint: string | null;
  comment: string | null;
  public_part: string | null;
  private_present: boolean;
  link_status: LinkStatus;
  mode: number | null;
  is_symlink: boolean;
  hard_links: number | null;
  owner_is_current_user: boolean | null;
  directory_mode?: number | null;
  directory_owner_is_current_user?: boolean | null;
  encrypted: boolean | null;
}

export interface AgentIdentity {
  fingerprint: string;
  key_type: string | null;
  comment: string | null;
  bits: number | null;
  known_ttl_seconds: number | null;
}

export interface AgentState {
  availability: AgentAvailability;
  identities: AgentIdentity[];
  socket: string | null;
}

export interface KeySettingsView {
  key_directories: string[];
  default_directory: string;
}

export interface ImportedKey {
  path: string;
  fingerprint: string;
  key_type: string;
  comment: string | null;
}

/** Команды доступны только внутри настольного приложения. */
export function isDesktop(): boolean {
  return typeof window !== "undefined" && "__TAURI_INTERNALS__" in window;
}

function ensureDesktop(): void {
  if (!isDesktop()) {
    throw new Error(t("error.desktopOnly"));
  }
}

export async function keySettings(): Promise<KeySettingsView> {
  ensureDesktop();
  return invoke<KeySettingsView>("key_settings");
}

export const chooseKeyDirectory = () => invoke<KeySettingsView>("choose_key_directory", {language: getLanguage()});
export const removeKeyDirectory = (directory: string) =>
  invoke<KeySettingsView>("remove_key_directory", { directory });

export async function inventoryKeys(directories: string[]): Promise<KeyEntry[]> {
  ensureDesktop();
  return invoke<KeyEntry[]>("inventory_keys", { directories });
}

export async function agentState(): Promise<AgentState> {
  ensureDesktop();
  return invoke<AgentState>("agent_state");
}

export async function importPublicKey(
  directory: string,
  fileName: string,
  content: string,
): Promise<ImportedKey> {
  ensureDesktop();
  return invoke<ImportedKey>("import_public_key", { directory, fileName, content });
}

export interface ClipboardPublicKey {
  public_line: string;
  fingerprint: string;
  key_type: string;
  comment: string | null;
}

/** Читает буфер обмена и проверяет его нативно, до интерфейса. */
export async function readClipboardPublicKey(): Promise<ClipboardPublicKey> {
  ensureDesktop();
  return invoke<ClipboardPublicKey>("read_clipboard_public_key");
}

export async function readPublicKey(path: string): Promise<string> {
  ensureDesktop();
  return invoke<string>("read_public_key", { path });
}

/** Демонстрационная запись для просмотра интерфейса вне настольного приложения. */
export const demoEntry: KeyEntry = {
  path: "/Users/alex/.ssh/id_ed25519_alex_home_laptop.pub",
  file_name: "id_ed25519_alex_home_laptop.pub",
  is_private_file: false,
  kind: "Ed25519",
  key_type: "ssh-ed25519",
  fingerprint: "SHA256:+/CUr/tnlVuLBh6xiMWIWeQwUYrqDMXQwCDl/wa2BVk",
  comment: "alex@laptop",
  public_part: "/Users/alex/.ssh/id_ed25519_alex_home_laptop",
  private_present: true,
  link_status: "PairedByName",
  mode: 420,
  is_symlink: false,
  hard_links: 1,
  owner_is_current_user: true,
  directory_mode: 448,
  directory_owner_is_current_user: true,
  encrypted: true,
};

export const demoAgent: AgentState = {
  availability: "Available",
  identities: [
    {
      fingerprint: "SHA256:+/CUr/tnlVuLBh6xiMWIWeQwUYrqDMXQwCDl/wa2BVk",
      key_type: "ED25519",
      comment: "/Users/alex/.ssh/id_ed25519_alex_home_laptop",
      bits: 256,
      known_ttl_seconds: null,
    },
  ],
  socket: "/private/tmp/com.apple.launchd.xyz/agent.sock",
};
