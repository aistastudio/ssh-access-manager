import { useState } from "react";
import { Copy } from "lucide-react";
import { t } from "../i18n";
import { copyFromCommand } from "../lib/clipboard";
import script from "../../src-tauri/src/manual_policy.py?raw";

export function newTransfer() {
  const bytes = crypto.getRandomValues(new Uint8Array(16));
  return Array.from(bytes, b => b.toString(16).padStart(2, "0")).join("");
}

export function ManualPolicy({ token, target, ready, onReady }: {
  token: string; target: string; ready: boolean; onReady: (value: boolean) => void;
}) {
  const [copy, setCopy] = useState<"idle" | "ok" | "failed">("idle");
  // Only a fixed script and locally generated hex. No values from a server or profile.
  const command = "/usr/bin/python3 -I -B -S -c '" + script.replaceAll("'", "'\\''") + "' " + token;
  return <section className="manual-transfer">
    <strong>{t("manual.heading")}</strong>
    <ol>
      <li>{t("manual.step1")} <code>{target}</code></li>
      <li>{t("manual.step2")}</li>
      <li>{t("manual.step3")}</li>
    </ol>
    <button className="btn" onClick={() => {
      void copyFromCommand(Promise.resolve(command)).then(() => setCopy("ok"), () => setCopy("failed"));
    }}><Copy size={15}/>{t(copy === "ok" ? "common.copied" : "manual.copy")}</button>
    {copy === "failed" && <p role="alert">{t("manual.copyFailed")}</p>}
    <details className="review-details">
      <summary>{t("manual.inspect")}</summary>
      <p>{t("manual.details")}</p>
      <pre tabIndex={0}>{command}</pre>
    </details>
    <label><input type="checkbox" checked={ready} onChange={e => onReady(e.target.checked)} />{t("manual.ready")}</label>
  </section>;
}
