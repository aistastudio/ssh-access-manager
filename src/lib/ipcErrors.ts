import ru from "../locales/ru.json" with { type: "json" };
import { getLanguage, t, type MessageKey } from "../i18n.ts";

// Legacy IPC returns Russian text. Use the source catalog as the exact
// wire format. Only numeric slots in known templates may carry dynamic data.
const exactMessages = new Map<string, MessageKey>();
const compiledTemplates: { pattern: RegExp; key: MessageKey }[] = [];
for (const key of Object.keys(ru) as MessageKey[]) {
  if (!key.startsWith("ipc.message.") && key !== "audit.cancelled") continue;
  const source = ru[key];
  if (!/\{\d+\}/.test(source)) {
    exactMessages.set(source, key);
    continue;
  }
  const pattern = source
    .split(/(\{\d+\})/)
    .map(part => /^\{\d+\}$/.test(part)
      ? "([\\s\\S]*?)"
      : part.replace(/[.*+?^${}()|[\]\\]/g, "\\$&"))
    .join("");
  compiledTemplates.push({ pattern: new RegExp(`^${pattern}$`), key });
}

const errorCodes: Readonly<Record<string, MessageKey>> = {
  HostKeyChanged: "ipc.code.HostKeyChanged",
  AgentUnavailable: "ipc.code.AgentUnavailable",
  AuthRejected: "ipc.code.AuthRejected",
  SudoRequired: "ipc.code.SudoRequired",
  Unsupported: "ipc.code.Unsupported",
  PartialCoverage: "ipc.code.PartialCoverage",
  PlanStale: "ipc.code.PlanStale",
  RollbackPending: "ipc.code.RollbackPending",
  ResultUnknown: "ipc.code.ResultUnknown",
  InvalidInput: "ipc.code.InvalidInput",
  Io: "ipc.code.Io",
  AppLocked: "ipc.code.AppLocked",
};

export function describeIpcMessage(message: string, code?: string): string {
  if (getLanguage() === "ru") return message;

  const key = exactMessages.get(message);
  if (key) return t(key);
  for (const { pattern, key } of compiledTemplates) {
    const match = pattern.exec(message);
    if (match) return t(key).replace(/\{(\d+)\}/g, (_, index) => match[Number(index) + 1]);
  }

  // Keep unknown messages as received, with a localized summary for known
  // error codes. Free-form OS output and other details must remain intact.
  return code && Object.hasOwn(errorCodes, code)
    ? `${t(errorCodes[code])}\n${message}`
    : message;
}

export function describeError(error: unknown): string {
  if (typeof error === "string") return describeIpcMessage(error);
  if (error && typeof error === "object" && "message" in error) {
    const code = "code" in error && typeof error.code === "string" ? error.code : undefined;
    return describeIpcMessage(String(error.message), code);
  }
  return t("common.unknown");
}
