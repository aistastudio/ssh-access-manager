import { invoke } from "@tauri-apps/api/core";
import { t } from "../i18n";
import { isDesktop } from "./keys";

export type AgentAvailability = "Unknown" | "Unavailable" | "Empty" | "Available";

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

export interface AgentTerminalTask {
  /** Идентификатор задачи: путь к файлу статуса известен только приложению. */
  id: string;
  status_file: string;
  log_file: string;
}

function ensureDesktop(): void {
  if (!isDesktop()) {
    throw new Error(t("error.desktopOnly"));
  }
}

export async function agentState(): Promise<AgentState> {
  ensureDesktop();
  return invoke<AgentState>("agent_state");
}

export async function agentAddKey(
  identityPath: string,
  ttlSeconds: number | null,
): Promise<AgentState> {
  ensureDesktop();
  return invoke<AgentState>("agent_add_key", { identityPath, ttlSeconds });
}

export async function agentAddKeyInTerminal(
  identityPath: string,
  ttlSeconds: number | null,
): Promise<AgentTerminalTask> {
  ensureDesktop();
  return invoke<AgentTerminalTask>("agent_add_key_in_terminal", { identityPath, ttlSeconds });
}

export async function agentTerminalStatus(id: string): Promise<string> {
  ensureDesktop();
  return invoke<string>("agent_terminal_status", { id });
}

export async function agentRemoveKey(fingerprint: string): Promise<AgentState> {
  ensureDesktop();
  return invoke<AgentState>("agent_remove_key", { fingerprint });
}

/** Варианты срока загрузки: 5, 15 и 60 минут. */
export const TTL_CHOICES: { value: number; label: string }[] = [
  { value: 300, get label() { return t("agent.ttlMinutes").replace("{count}", "5"); } },
  { value: 900, get label() { return t("agent.ttlMinutes").replace("{count}", "15"); } },
  { value: 3600, get label() { return t("agent.ttlMinutes").replace("{count}", "60"); } },
];
