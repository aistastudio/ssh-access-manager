import { useEffect, useState, useCallback } from "react";
import {
  Copy,
  FolderPlus,
  KeyRound,
  RefreshCw,
  ShieldAlert,
  Upload,
  ChevronDown,
  Folder,
  Plus,
  LockKeyhole,
} from "lucide-react";
import { copyFromCommand } from "../lib/clipboard";
import { keyProtection } from "../lib/keyProtection";
import { t } from "../i18n";
import { Modal, SearchField, describeError } from "./Ui";
import { AgentPanel, type AgentTask } from "./AgentPanel";
import type { ServerProfile } from "../lib/connect";
import {
  agentState,
  demoAgent,
  demoEntry,
  importPublicKey,
  inventoryKeys,
  keySettings,
  readClipboardPublicKey,
  readPublicKey,
  recoverPublicPart,
  removeKeyDirectory,
  chooseKeyDirectory,
  type AgentState,
  type KeyEntry,
  type KeySettingsView,
} from "../lib/keys";

interface Props {
  operation: AgentTask;
  onCreateKey: () => void;
  onConnect: (path: string) => void;
  agentOnly: boolean;
  demo: boolean;
  created: string;
  profiles: ServerProfile[];
  onLock: (locked: boolean) => void;
}

function groupPairs(entries: KeyEntry[]) {
  const byPath = new Map(entries.map((e) => [e.path, e]));
  const pairs = new Map<string, KeyEntry>();
  for (const entry of entries) {
    if (!entry.is_private_file || entry.link_status !== "VerifiedPair" || !entry.public_part) continue;
    const pub = byPath.get(entry.public_part);
    if (pub && !pub.is_private_file && pub.link_status === "VerifiedPair" &&
        entry.fingerprint && pub.fingerprint === entry.fingerprint) {
      pairs.set(entry.path, pub);
    }
  }
  const paired = new Set(Array.from(pairs.values(), (pub) => pub.path));
  return entries
    .filter((e) => !paired.has(e.path))
    .map((entry) => {
      const pub = pairs.get(entry.path);
      return {
        entry: pub ? { ...entry, kind: pub.kind, key_type: pub.key_type, comment: pub.comment } : entry,
        members: pub ? [entry, pub] : [entry],
      };
    });
}

type ProtectionFilter = "all" | "attention" | "read" | "write" | "unknown";

function ProtectionDetails({ entry }: { entry: KeyEntry }) {
  const protection = keyProtection(entry);
  const mode = (value?: number | null) => value?.toString(8).padStart(4, "0") ?? t("protection.notKnown");
  const owner = (value?: boolean | null) =>
    value == null ? t("protection.notKnown") : value ? t("protection.current") : t("protection.other");
  return (
    <div className="protection-file">
      <strong>{entry.file_name}</strong>
      <small>
        {t("protection.fileMode")} {mode(entry.mode)} · {t("protection.fileOwner")} {owner(entry.owner_is_current_user)}
        <br />
        {t("protection.parentMode")} {mode(entry.directory_mode)} · {t("protection.parentOwner")} {owner(entry.directory_owner_is_current_user)}
        <br />
        {t("protection.links")} {entry.hard_links ?? t("protection.notKnown")}
      </small>
      {protection.attention && (
        <ul className="protection-findings warning">
          {protection.findings.map((finding) => <li key={finding.code}>{t(finding.label)}</li>)}
        </ul>
      )}
      {protection.unknown && (
        <p className="protection-unknown">{t("protection.unknown")}</p>
      )}
      {!protection.attention && !protection.unknown && <small>{t("protection.noWarnings")}</small>}
    </div>
  );
}
export function MyKeysScreen({
  operation,
  onConnect,
  onCreateKey,
  agentOnly,
  demo,
  created,
  onLock,
  profiles,
}: Props) {
  const [loading, setLoading] = useState(true);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [notice, setNotice] = useState(created ? t("keys.created") : "");
  const [settings, setSettings] = useState<KeySettingsView | null>(null);
  const [entries, setEntries] = useState<KeyEntry[]>([]);
  const [agent, setAgent] = useState<AgentState | null>(null);
  const [recover, setRecover] = useState("");
  const [query, setQuery] = useState("");
  const [protectionFilter, setProtectionFilter] = useState<ProtectionFilter>("all");
  const [importOpen, setImportOpen] = useState(false);
  const [refresh, setRefresh] = useState(0);
  const [agentBusy, setAgentBusy] = useState(false);
  const lockAgent = useCallback(
    (active: boolean) => {
      setAgentBusy(active);
      onLock(active);
    },
    [onLock],
  );
  function reload() {
    setRefresh((n) => n + 1);
  }
  useEffect(() => {
    let active = true;
    async function load() {
      if (demo) {
        setEntries([demoEntry]);
        setAgent(demoAgent);
        setSettings(null);
        setProtectionFilter("all");
        setError("");
        setLoading(false);
        return;
      }
      setLoading(true);
      setError("");
      setSettings(null);
      setEntries([]);
      setAgent(null);
      try {
        const folders = await keySettings();
        if (!active) return;
        setSettings(folders);
        const [files, state] = await Promise.all([
          inventoryKeys(folders.key_directories),
          agentOnly ? null : agentState().catch(() => null),
        ]);
        if (active) {
          setEntries(files);
          setAgent(state);
        }
      } catch (e) {
        if (active) setError(describeError(e));
      } finally {
        if (active) setLoading(false);
      }
    }
    void load();
    return () => {
      active = false;
    };
  }, [demo, agentOnly, refresh, agentOnly ? null : operation.result]);
  async function run(action: () => Promise<void>) {
    if (busy || demo) return;
    setBusy(true);
    onLock(true);
    setError("");
    setNotice("");
    try {
      await action();
    } catch (e) {
      setError(describeError(e));
    } finally {
      setBusy(false);
      onLock(false);
    }
  }
  const dirs = settings?.key_directories ?? [];
  const protections = entries.map(keyProtection);
  const counts = {
    all: protections.length,
    attention: protections.filter((p) => p.attention).length,
    read: protections.filter((p) => p.readRisk).length,
    write: protections.filter((p) => p.writeRisk).length,
    unknown: protections.filter((p) => p.unknown).length,
  };
  const filters: { value: ProtectionFilter; label: string }[] = [
    { value: "all", label: t("protection.all") },
    { value: "attention", label: t("protection.attention") },
    { value: "read", label: t("protection.readRisk") },
    { value: "write", label: t("protection.writeRisk") },
    { value: "unknown", label: t("protection.unknownFilter") },
  ];
  const files = groupPairs(entries).filter(({ members }) =>
    members.some((member) =>
      [member.path, member.file_name, member.comment, member.fingerprint, member.key_type].some(
        (s) => s?.toLowerCase().includes(query.trim().toLowerCase()),
      ),
    ) && members.some((member) => {
      const p = keyProtection(member);
      return protectionFilter === "all" || {
        attention: p.attention, read: p.readRisk, write: p.writeRisk, unknown: p.unknown,
      }[protectionFilter];
    }),
  );
  if (created) files.sort((a, b) => Number(b.entry.path === created) - Number(a.entry.path === created));
  return (
    <section className="keys-page">
      <div className="row-between">
        <h1>{agentOnly ? t("nav.agent") : t("keys.title")}</h1>
        {!demo && (
          <div className="actions">
            <button
              className="icon-btn"
              title={t("common.reload")}
              aria-label={t("common.reload")}
              disabled={busy || loading || agentBusy}
              onClick={() => {
                setNotice("");
                reload();
              }}
            >
              <RefreshCw size={17} />
            </button>
            {!agentOnly && (
              <>
                <button
                  className="btn"
                  disabled={busy}
                  onClick={() =>
                    void run(async () => {
                      await chooseKeyDirectory();
                      reload();
                    })
                  }
                >
                  <FolderPlus size={16} />
                  {t("keys.addFolder")}
                </button>
                <button
                  className="btn"
                  disabled={busy || !dirs.length}
                  onClick={() => setImportOpen(true)}
                >
                  <Upload size={15} />
                  {t("keys.import")}
                </button>
                <button className="btn primary" disabled={busy} onClick={onCreateKey}>
                  <Plus size={16} />
                  {t("keygen.create")}
                </button>
              </>
            )}
          </div>
        )}
      </div>
      {error && (
        <p role="alert" className="feedback error">
          {error}{" "}
          <button className="link" onClick={reload}>
            {t("state.retry")}
          </button>
        </p>
      )}
      {notice && (
        <p role="status" className="feedback success">
          {notice}
        </p>
      )}
      {loading && <p role="status">{t("state.loading")}</p>}
      {agentOnly ? (
        <>
          <p>{t("agent.hint")}</p>
          {!loading && (
            <AgentPanel
              operation={operation}
              keys={entries.filter((e) => e.is_private_file && e.public_part && e.fingerprint)}
              demo={demo}
              onLock={lockAgent}
            />
          )}
        </>
      ) : (
        <>
          <SearchField label={t("keys.search")} value={query} onChange={setQuery} />
          {!demo && !loading && (!error || entries.length > 0) && (
            <section className="protection-overview">
              <h2>{t("protection.title")}</h2>
              <div className="protection-filters" role="group" aria-label={t("protection.filters")}>
                {filters.map(({ value, label }) => (
                  <button className="btn" key={value} aria-pressed={protectionFilter === value}
                    onClick={() => setProtectionFilter(value)}>
                    {label} ({counts[value]})
                  </button>
                ))}
              </div>
              <small>{t("protection.limits")}</small>
              <small>{t("protection.recheck")}</small>
            </section>
          )}
          {!demo && (
            <details className="fold folders">
              <summary>
                <Folder size={17} />
                {t("keys.folders")} ({dirs.length})<ChevronDown size={16} />
              </summary>
              <div className="stack">
                {dirs.map((dir) => (
                  <div key={dir} className="row-between">
                    <code>{dir}</code>
                    {dir === settings?.default_directory ? (
                      <small>{t("keys.default")}</small>
                    ) : (
                      <button
                        className="link"
                        disabled={busy}
                        onClick={() =>
                          void run(async () => {
                            await removeKeyDirectory(dir);
                            reload();
                          })
                        }
                      >
                        {t("keys.removeFolder")}
                      </button>
                    )}
                  </div>
                ))}
                <p>{t("keys.foldersHint")}</p>
              </div>
            </details>
          )}
          {!loading && (!error || entries.length > 0) && !files.length && (
            <div className="empty">
              <KeyRound />
              {query || protectionFilter !== "all" ? t("home.none") : t("keys.keysNone")}
              {(query || protectionFilter !== "all") && (
                <button className="link" onClick={() => { setQuery(""); setProtectionFilter("all"); }}>
                  {t("home.clear")}
                </button>
              )}
            </div>
          )}
          {!loading &&
            files.map(({entry: e, members}) => {
              const invalidPair = e.link_status === "InvalidPair";
              const pub = e.is_private_file ? e.public_part : e.path;
              const used = profiles.filter((s) => s.identity_path === e.path);
              const known = agent?.availability === "Available" || agent?.availability === "Empty";
              const loaded = agent?.identities.some((i) => i.fingerprint === e.fingerprint);
              const risk =
                e.is_private_file &&
                (e.owner_is_current_user === false || (e.mode != null && (e.mode & 63) !== 0));
              return (
                <article className="key-entry" key={e.path}>
                  <div className="row-between">
                    <h3>
                      <KeyRound size={18} />
                      {e.file_name}
                    </h3>
                    <div className="actions">
                      {!demo && e.is_private_file && e.fingerprint && (
                        <button
                          className="btn"
                          disabled={busy || risk}
                          onClick={() => onConnect(e.path)}
                        >
                          {t("keys.connect")}
                        </button>
                      )}
                      {!demo &&
                        !invalidPair &&
                        (pub && e.fingerprint ? (
                          <button
                            className="btn"
                            disabled={busy}
                            onClick={() =>
                              void run(async () => {
                                await copyFromCommand(readPublicKey(pub));
                                setNotice(t("keys.copied") + " · " + e.file_name);
                              })
                            }
                          >
                            <Copy size={15} />
                            {t("keys.copyPub")}
                          </button>
                        ) : (
                          !pub && (
                            <button
                              className="btn"
                              disabled={busy}
                              onClick={() => setRecover(e.path)}
                            >
                              {t("keys.restore")}
                            </button>
                          )
                        ))}
                    </div>
                  </div>
                  <div className="key-summary">
                    <span>{e.key_type ?? (e.kind === "Unknown" ? t("keys.unknown") : e.kind)}</span>
                    {e.is_private_file ? (
                      <span className={e.encrypted === false ? "warning" : ""}>
                        <LockKeyhole size={13} />
                        {e.encrypted == null ? t("protection.encryptionUnknown") :
                          e.encrypted ? t("keygen.withPassphrase") : t("keygen.withoutPassphrase")}
                      </span>
                    ) : (
                      <span>{t("keys.publicOnly")}</span>
                    )}
                    <span>
                      {known
                        ? loaded
                          ? t("keys.inAgent")
                          : t("keys.notInAgent")
                        : t("agent.unknown")}
                    </span>
                  </div>
                  {e.fingerprint && <code className="fingerprint">{e.fingerprint}</code>}
                  {!demo && (
                    <div className="protection-details">
                      {members.map((entry) => <ProtectionDetails key={entry.path} entry={entry} />)}
                    </div>
                  )}
                  {risk && (
                    <p className="warning">
                      <ShieldAlert size={16} />
                      {t("keys.privateRisk")}
                    </p>
                  )}
                  {(invalidPair || (e.is_private_file && !e.fingerprint)) && (
                    <p className="warning">
                      <ShieldAlert size={16} />
                      {pub ? t("keys.invalidPublic") : t("keys.linkUnverified")}
                    </p>
                  )}
                  <details className="fold">
                    <summary>
                      {t("keys.details")}
                      <ChevronDown size={15} />
                    </summary>
                    <dl>
                      <dt>{t("keys.path")}</dt>
                      <dd>
                        <code>{e.path}</code>
                      </dd>
                      {e.comment && (
                        <>
                          <dt>{t("keys.owner")}</dt>
                          <dd>{e.comment}</dd>
                        </>
                      )}
                      <dt>{t("keys.permissions")}</dt>
                      <dd>{e.mode?.toString(8).padStart(4, "0") ?? "—"}</dd>
                      <dt>{t("keys.profiles")}</dt>
                      <dd>{used.map((s) => s.name).join(", ") || "—"}</dd>
                    </dl>
                    {e.link_status === "VerifiedPair" && pub && (
                      <>
                        <p>{t("keys.pairInfo")}</p>
                        <code>{pub}</code>
                      </>
                    )}
                  </details>
                </article>
              );
            })}
          {importOpen && (
            <Modal titleId="import-title">
              <ImportKey
                entries={entries}
                directories={dirs}
                close={() => setImportOpen(false)}
                done={(path) => {
                  setImportOpen(false);
                  setQuery("");
                  setProtectionFilter("all");
                  setNotice(t("keys.imported") + " · " + path);
                  reload();
                }}
              />
            </Modal>
          )}
          {recover && (
            <Modal titleId="restore-title">
              <div className="stack">
                <h2 id="restore-title">{t("keys.restore")}</h2>
                <code>{recover}.pub</code>
                <p>{busy ? t("keys.restoreWait") : t("keys.recoverHelp")}</p>
                <div className="actions end">
                  <button data-close className="btn" disabled={busy} onClick={() => setRecover("")}>
                    {t("common.cancel")}
                  </button>
                  <button
                    className="btn primary"
                    disabled={busy}
                    onClick={() =>
                      void run(async () => {
                        try {
                          await recoverPublicPart(recover);
                          setNotice(t("keys.restored"));
                          reload();
                        } finally {
                          setRecover("");
                        }
                      })
                    }
                  >
                    {t("keys.createPublic")}
                  </button>
                </div>
              </div>
            </Modal>
          )}
        </>
      )}
    </section>
  );
}

function ImportKey({
  entries,
  directories,
  close,
  done,
}: {
  entries: KeyEntry[];
  directories: string[];
  close: () => void;
  done: (path: string) => void;
}) {
  const [dir, setDir] = useState(directories[0]);
  const [suggested, setSuggested] = useState("");
  const [name, setName] = useState("");
  const [line, setLine] = useState("");
  const [fingerprint, setFingerprint] = useState("");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  async function perform(save: boolean) {
    setError("");
    setBusy(true);
    try {
      if (save) {
        done((await importPublicKey(dir, name.trim(), line)).path);
        return;
      }
      setLine("");
      setFingerprint("");
      if (suggested) setName("");
      setSuggested("");
      const key = await readClipboardPublicKey();
      setLine(key.public_line);
      setFingerprint(key.fingerprint);
      const matches = entries.filter(
        (e) => e.is_private_file && !e.public_part && e.fingerprint === key.fingerprint,
      );
      if (matches.length === 1 && (!name || suggested)) {
        const match = matches[0];
        const folder = match.path.slice(0, -match.file_name.length - 1);
        const destination = directories.find(
          (d) => d === folder || d.replaceAll("\\", "/") === folder.replaceAll("\\", "/"),
        );
        if (destination) {
          setDir(destination);
          setName(match.file_name);
          setSuggested(match.path + ".pub");
        }
      }
    } catch (e) {
      setError(describeError(e));
    } finally {
      setBusy(false);
    }
  }
  return (
    <div className="stack">
      <h2 id="import-title">{t("keys.importTitle")}</h2>
      <p>{t("keys.importHint")}</p>
      <fieldset disabled={busy} className="stack">
        <button className="btn" onClick={() => void perform(false)}>
          {t("keys.clipboard")}
        </button>
        <label className="field">
          {t("keys.importText")}
          <textarea readOnly rows={3} value={line} placeholder="ssh-ed25519 AAAA…" />
        </label>
        {fingerprint && <p className="fingerprint">{fingerprint}</p>}
        {suggested && (
          <p className="feedback" role="status">
            {t("keys.matchFound")} <code>{suggested}</code>
          </p>
        )}
        <label className="field">
          {t("keys.destination")}
          <select
            value={dir}
            onChange={(e) => {
              setSuggested("");
              setDir(e.target.value);
            }}
          >
            {directories.map((d) => (
              <option key={d}>{d}</option>
            ))}
          </select>
        </label>
        <label className="field">
          {t("keygen.fileName")}
          <input
            type="text"
            value={name}
            onChange={(e) => {
              setSuggested("");
              setName(e.target.value);
            }}
          />
        </label>
        {error && (
          <p role="alert" className="feedback error">
            {error}
          </p>
        )}
        <div className="actions end">
          <button className="btn" data-close onClick={close}>
            {t("common.cancel")}
          </button>
          <button
            className="btn primary"
            disabled={!name.trim() || !line}
            onClick={() => void perform(true)}
          >
            {t("keys.importAction")}
          </button>
        </div>
      </fieldset>
    </div>
  );
}
