import { t, type MessageKey } from "../i18n";
import type { KeyLine, KeyOptionChange } from "../lib/audit";

export function optionNames(line: KeyLine): string[] | null {
  return line.options ?? (line.restricted ? null : []);
}

export function differentOptions(lines: KeyLine[]): boolean {
  const known = lines.map(optionNames).filter((names): names is string[] => names !== null);
  return new Set(known.map((names) => JSON.stringify(names))).size > 1 ||
    (lines.some((line) => line.restricted) && lines.some((line) => !line.restricted));
}

const descriptions: Record<string, MessageKey> = {
  "restrict": "options.restrict",
  "agent-forwarding": "options.agentOn",
  "no-agent-forwarding": "options.agentOff",
  "port-forwarding": "options.portOn",
  "no-port-forwarding": "options.portOff",
  "pty": "options.ptyOn",
  "no-pty": "options.ptyOff",
  "user-rc": "options.rcOn",
  "no-user-rc": "options.rcOff",
  "x11-forwarding": "options.x11On",
  "no-x11-forwarding": "options.x11Off",
  "verify-required": "options.verify",
  "no-touch-required": "options.touch",
  "command": "options.command",
  "environment": "options.environment",
  "expiry-time": "options.expiry",
  "from": "options.from",
  "permitlisten": "options.listen",
  "permitopen": "options.open",
  "principals": "options.principals",
  "tunnel": "options.tunnel",
};

function Names({ names }: { names: string[] }) {
  return names.length ? <span className="key-option-names">
    {names.map((name, i) => <code key={i}>{name}</code>)}
  </span> : <small>{t("audit.noOptions")}</small>;
}

export function KeyOptions({ line }: { line: KeyLine }) {
  const names = optionNames(line);
  const ca = names?.includes("cert-authority");
  const certificate = line.algorithm.endsWith("-cert-v01@openssh.com");
  const role = certificate ? "fingerprintPath.kind.certificate" :
    names === null ? "options.unknownRole" : ca ? "options.ca" : "options.direct";
  return <div className="key-options">
    <small className={ca ? "warning" : ""}>{t(role)}</small>
    {names === null ? <small>{t("options.unknown")}</small> : <>
      <Names names={names} />
      {names.some((name) => descriptions[name]) && <small className="key-option-meaning">
        {names.filter((name) => descriptions[name]).map((name) => t(descriptions[name])).join(" · ")}
      </small>}
    </>}
  </div>;
}

export function OptionChanges({ changes, showFingerprint = true, hasCommon = true }: {
  changes?: KeyOptionChange[] | null;
  showFingerprint?: boolean;
  hasCommon?: boolean;
}) {
  return <div className="key-options-changes">
    <b>{t("options.changes")}</b>
    {changes == null ? <small>{t("options.notCompared")}</small> :
      changes.length === 0 ? <small>{t(hasCommon ? "options.noChanges" : "options.noCommon")}</small> :
      changes.map((item) => <div key={item.fingerprint} className="key-option-change">
        {showFingerprint && <code className="fingerprint">{item.fingerprint}</code>}
        <div className="key-option-diff">
          {([["options.before", item.before], ["options.after", item.after]] as const).map(([label, lists]) =>
            <div key={label}>
              <small>{t(label)}</small>
              <ul className="key-option-lists" role="list" aria-label={t(label)}>
                {lists.map((names, i) => <li className="key-option-list" key={i}><Names names={names}/></li>)}
              </ul>
            </div>
          )}
        </div>
      </div>)}
  </div>;
}
