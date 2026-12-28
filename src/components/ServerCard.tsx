import { useCallback, useContext, useEffect, useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import { AccessContext } from "../lib/appLock";
import { hostFingerprintInput, isWatchedFingerprint } from "../lib/watchedFingerprints";
import {
  ShieldCheck,
  ShieldAlert,
  Copy,
  SquareTerminal,
  Terminal,
  Trash2,
  ArrowRight,
  FileSearch,
  KeyRound,
  Globe,
  ChevronDown,
  Activity,
  History,
  CheckCircle2,
} from "lucide-react";
import { copyFromCommand } from "../lib/clipboard";
import { describeIpcMessage } from "../lib/ipcErrors";
import { t, formatLocalTime } from "../i18n";
import { fallbackDataset } from "../lib/demo";
import { InstallKeyPanel } from "./InstallKeyPanel";
import { AccessPreviewPanel } from "./AccessPreviewPanel";
import { AccessAuditPanel } from "./AccessAuditPanel";
import { AccessReceipts } from "./AccessReceipts";
import { Modal, describeError, endpoint } from "./Ui";
import {
  planChange,
  applyChange,
  firstContactSteps,
  hostTrust,
  includeApply,
  includePlan,
  verifyLogin,
  openTerminalSsh,
  sshCommandFor,
  type ContactStep,
  type HostTrust,
  type IncludePlanView,
  type Preview,
  type ServerProfile,
} from "../lib/connect";
interface Props {
  profile: ServerProfile;
  receiptNavigationKey: string;
  terminalName?: string;
  canEmbed: boolean;
  refreshing: boolean;
  onEmbed: () => void;
  onChanged: (profile: ServerProfile) => void;
  onRemoved: () => void;
  onLock: (locked: boolean) => void;
}

export function ServerCard({ profile: p, receiptNavigationKey, terminalName, canEmbed, refreshing, onEmbed, onChanged, onRemoved, onLock }: Props) {
  const [trustResult, setTrust] = useState<{ profile: ServerProfile; value: HostTrust | null } | null>(null);
  const [trustError, setTrustError] = useState<{profile: ServerProfile; message: string} | null>(null);
  const [notice, setNotice] = useState("");
  const [error, setError] = useState("");
  const [working, setWorking] = useState("");
  const [install, setInstall] = useState<{profile: ServerProfile; revision: number} | null>(null);
  const [accessPreview, setAccessPreview] = useState<{ profile: ServerProfile; revision: number } | null>(null);
  const [expected, setExpected] = useState("");
  const [preview, setPreview] = useState<{ plan: Preview; remove: boolean } | null>(null);
  const [steps, setSteps] = useState<ContactStep[] | null>(null);
  const [include, setInclude] = useState<IncludePlanView | null>(null);
  const [command, setCommand] = useState("");
  const [retry, setRetry] = useState(0);
  const demo = p.is_demo;
  const { status } = useContext(AccessContext);
  const [savedLogin, setSavedLogin] = useState<ServerProfile>();
  useEffect(() => {
    let active = true;
    setSavedLogin(undefined);
    if (status.mac && !status.locked && !demo) {
      void invoke<boolean>("session_secret_saved", { shown: p })
        .then(saved => { if (active && saved) setSavedLogin(p); })
        .catch(() => { /* An unavailable store must not prevent a manual login. */ });
    }
    return () => { active = false; };
  }, [p, demo, status.mac, status.locked, retry]);
  const busy = !!working || refreshing;
  const trustSnapshot = trustResult?.profile === p ? trustResult : null;
  const trust = trustSnapshot?.value ?? null;
  const trustFailure = trustError?.profile === p ? trustError.message : null;
  const fingerprint = expected.trim();
  const validFingerprint = isWatchedFingerprint(fingerprint);
  // Rechecking local trust cannot by itself dismiss a failure in a remote pin validation.
  const trusted = !demo && trust?.status === "Verified" && !trustFailure;
  const canPreview = trusted && p.method === "key" && !!p.identity_path && p.host_key_verified && !!p.host_key_fingerprint;
  useEffect(() => {
    setInstall(null);
  }, [p, trusted, status.locked, status.revision]);
  const onTrustLost = useCallback((message: string) => {
    setTrust(null);
    setTrustError({ profile: p, message });
    setNotice("");
    setRetry((n) => n + 1);
  }, [p]);
  useEffect(() => {
    setAccessPreview(null);
  }, [p, canPreview, status.locked, status.revision]);
  useEffect(() => {
    setExpected("");
    setPreview(null);
  }, [p.id, p.host, p.port]);
  useEffect(() => {
    if (demo) return;
    let current = true;
    setTrust(null);
    setSteps(null);
    setInclude(null);
    setCommand("");
    setError("");
    hostTrust(p)
      .then((v) => {
        if (current) setTrust({ profile: p, value: v });
      })
      .catch((e) => {
        if (current) {
          setTrust({ profile: p, value: null });
          setError(describeError(e));
        }
      });
    return () => {
      current = false;
    };
  }, [demo, p, retry]);
  async function run(task: () => Promise<void>, kind = "local") {
    if (busy || demo) return;
    setWorking(kind);
    onLock(true);
    setError("");
    setNotice("");
    try {
      await task();
    } catch (e) {
      setError(describeError(e));
    } finally {
      setWorking("");
      onLock(false);
    }
  }
  const change = (remove: boolean) => {
    if (!remove && !validFingerprint) return;
    return run(async () =>
      setPreview({
        plan: await planChange(null, p.alias, remove ? null : fingerprint),
        remove,
      }),
      remove ? "local" : "pin",
    );
  };
  function confirm() {
    if (!preview) return;
    void run(async () => {
      try {
        const updated = await applyChange(preview.plan.plan_id);
        if (preview.remove) onRemoved();
        else {
          setExpected("");
          onChanged(updated);
          setNotice(t("server.trustOk"));
        }
      } finally {
        setPreview(null);
      }
    }, preview.remove ? "local" : "pin");
  }
  const verify = () =>
    run(async () => {
      const result = await verifyLogin(p.alias);
      onChanged(result);
      setNotice(t("server.welcome").replace("{user}", result.user));
    }, "login");
  const when = p.last_checked_ms
    ? formatLocalTime(new Date(p.last_checked_ms).toISOString())
    : null;
  const warnings = demo ? fallbackDataset.servers.find((s) => s.alias === p.alias)?.warnings : [];
  return (
    <article className="profile" aria-labelledby="server-title">
      <header className="profile-heading">
        <div>
          <h2 id="server-title">{p.name}</h2>
          <code>{endpoint(p)}</code>
          {trusted && (
            <div className="trust-line">
              <ShieldCheck size={17} />
              {t("server.trustOk")}
            </div>
          )}
        </div>
      </header>
      {demo ? (
        <div className="feedback">{t("server.demoHelp")}</div>
      ) : trusted ? null : trust || trustFailure ? (
        <div className="feedback warning">
          <h3>
            <ShieldAlert size={18} />
            {t("server.pinCheck")}
          </h3>
          {trustFailure ? (
            <p role="alert">{trustFailure}</p>
          ) : (
            <p>{trust?.status === "Unverified" ? t("server.pinHelp") : t("server.trustIssue")}</p>
          )}
          <label className="field">
            {t("server.pin")}
            <input
              type="text"
              disabled={busy}
              value={expected}
              placeholder="SHA256:…"
              autoComplete="off"
              autoCapitalize="none"
              spellCheck={false}
              onChange={(e) => {
                setError("");
                setExpected(hostFingerprintInput(e.target.value));
              }}
            />
          </label>
          {fingerprint && !validFingerprint && (
            <p className="warning" role="status">{t("server.pinInvalid")}</p>
          )}
          <button
            className="btn"
            disabled={busy || !validFingerprint}
            onClick={() => void change(false)}
          >
            {t(working === "pin" ? "connect.scanning" : "server.confirmPin")}
          </button>
        </div>
      ) : (
        !error && <p role="status">{t("server.reading")}</p>
      )}
      {!demo && (
        <div className="actions profile-actions">
          <button
            className="btn primary"
            disabled={!trusted || busy}
            onClick={() =>
              void run(async () => {
                await openTerminalSsh(p.alias);
                setNotice(t("server.opened"));
              })
            }
          >
            <Terminal size={17} />
            <span>{terminalName
              ? t("terminal.open").replace("{name}", terminalName)
              : t("server.openTerminal")}</span>
          </button>
          <button className="btn" disabled={!trusted || busy || !canEmbed} onClick={onEmbed}>
            <SquareTerminal size={17} />
            <span>{t("sessions.open")}</span>
          </button>
          <button
            className="btn profile-copy"
            aria-label={t("server.copyCommand")}
            title={t("server.copyCommand")}
            disabled={!trusted || busy}
            onClick={() =>
              void run(async () => {
                await copyFromCommand(
                  sshCommandFor(p.alias).then((text) => {
                    setCommand(text);
                    return text;
                  }),
                );
                setNotice(t("server.commandCopied"));
              })
            }
          >
            <Copy size={16} aria-hidden="true" />
          </button>
        </div>
      )}
      {busy && !preview && working !== "audit" && (
        <p role="status" className="feedback">
          {t(working === "login"
            ? status.mac ? "server.terminalWait" : "connect.waitWindows"
            : working === "pin" ? "connect.confirmingPin" : "common.wait")}
        </p>
      )}
      {notice && (
        <p role="status" className="feedback success">
          {notice}
        </p>
      )}
      {error && (
        <div role="alert" className="feedback error">
          {error}{" "}
          <button className="link" disabled={busy} onClick={() => setRetry((n) => n + 1)}>
            {t("common.reload")}
          </button>
        </div>
      )}
      <div className="facts">
        <h3>{t("server.summary")}</h3>
        <dl>
          <dt>{t("server.address")}</dt>
          <dd>{p.host}</dd>
          <dt>{t("connect.port")}</dt>
          <dd>{p.port}</dd>
          <dt>{t("server.login")}</dt>
          <dd>{p.user}</dd>
          <dt>{t("server.method")}</dt>
          <dd>
            {t(
              p.method === "key"
                ? "home.key"
                : p.method === "new-key"
                  ? "server.keysPending"
                  : "home.password",
            )}
          </dd>
          {savedLogin === p && <>
            <dt>{t("server.savedLogin")}</dt>
            <dd>
              <button className="link" disabled={busy} onClick={() => void run(async () => {
                await invoke("forget_session_secret", { shown: p });
                setSavedLogin(undefined);
                setNotice(t("server.forgotLogin"));
              })}>{t(p.identity_path ? "server.forgetPassphrase" : "server.forgetPassword")}</button>
            </dd>
          </>}
          {p.identity_path && (
            <>
              <dt>{t("server.device")}</dt>
              <dd>
                <code>{p.identity_path}</code>
              </dd>
            </>
          )}
          {p.host_key_fingerprint && (
            <>
              <dt>{t("connect.hostKey")}</dt>
              <dd>
                <code className="fingerprint">{p.host_key_fingerprint}</code>
              </dd>
            </>
          )}
        </dl>
      </div>
      <section className="check-box">
        <div>
          <h3>
            {when ? <History size={17} /> : <Activity size={17} />}
            {when ? t("server.savedCheck") : t("server.noLogin")}
          </h3>
          <p>{when ?? t(status.mac ? "server.checkHint" : "server.checkWindows")}</p>
        </div>
        {!demo && (status.mac || p.identity_path) && (
          <button className="btn" disabled={!trusted || busy} onClick={() => void verify()}>
            <CheckCircle2 size={16} />
            {when ? t("server.recheck") : t("server.requestCheck")}
          </button>
        )}
      </section>
      {demo ? (
        <section className="facts">
          <h3>{t("demo.warnings")}</h3>
          {warnings?.map((w) => (
            <p className="warning" key={w}>
              <ShieldAlert size={15} />
              {w}
            </p>
          ))}
        </section>
      ) : (
        <>
          <AccessAuditPanel
            profile={p}
            allowed={canPreview}
            busy={busy}
            run={(task) => run(task, "audit")}
            onTrustLost={onTrustLost}
          />
          {canPreview && (
            <button type="button" disabled={busy} className="install-link" onClick={() => setAccessPreview({ profile: p, revision: status.revision })}>
              <FileSearch size={20} aria-hidden="true" />
              <span>
                <b>{t("accessPreview.open")}</b>
                <small>{t("accessPreview.cardHint")}</small>
              </span>
              <ArrowRight size={17} aria-hidden="true" />
            </button>
          )}
          {trusted && (
            <button disabled={busy} className="install-link" onClick={() => setInstall({profile: p, revision: status.revision})}>
              <KeyRound size={20} />
              <span>
                <b>{t("install.open")}</b>
                <small>{t("server.installHint")}</small>
              </span>
              <ArrowRight size={17} />
            </button>
          )}
          {!status.locked && (
            <AccessReceipts key={receiptNavigationKey} profile={p} revision={status.revision} enabled={status.enabled}
              disabled={busy || !trustSnapshot} trust={trustSnapshot && (trust ?? "failed")}
              trustFailure={trustFailure} onTrustLost={onTrustLost} />
          )}
          <details className="fold">
            <summary>
              <Globe size={16} />
              {t("server.profileDetails")}
              <ChevronDown size={16} />
            </summary>
            <div className="stack">
              {trusted && (
                <>
                  <button
                    className="link"
                    disabled={busy}
                    onClick={() => void run(async () => setCommand(await sshCommandFor(p.alias)))}
                  >
                    {t("server.commandReady")}
                  </button>
                  {command && <pre>{command}</pre>}
                </>
              )}
              <h3>
                {t("server.short")} · <code>{p.alias}</code>
              </h3>
              {p.config_source ? (
                <>
                  <p>{t("server.source")} · <code>{p.config_source}</code></p>
                  <p>{t("server.importedHint")}</p>
                </>
              ) : include?.plan.already_included ? (
                <p>{t("server.shortOk")}</p>
              ) : (
                <>
                  <p>{t("server.includeHint")}</p>
                  {include ? (
                    <>
                      {include.plan.reasons.map((v, i) => (
                        <p key={i}>{describeIpcMessage(v)}</p>
                      ))}
                      {!include.plan.standalone_recommended && (
                        <>
                          <pre>{include.plan.diff}</pre>
                          <button
                            className="btn"
                            disabled={busy}
                            onClick={() =>
                              void run(async () => {
                                const id = include.plan_id;
                                setInclude(null);
                                setInclude(await includeApply(id));
                                setNotice(t("server.includeDone"));
                              })
                            }
                          >
                            {t("server.includeApply")}
                          </button>
                        </>
                      )}
                    </>
                  ) : (
                    <button
                      className="link"
                      disabled={!trusted || busy}
                      onClick={() => void run(async () => setInclude(await includePlan()))}
                    >
                      {t("server.showInclude")}
                    </button>
                  )}
                </>
              )}
            </div>
          </details>
          <details className="fold">
            <summary>
              <ShieldCheck size={16} />
              {t("server.activity")}
              <ChevronDown size={16} />
            </summary>
            <div className="stack">
              <p>{t("server.diagNote")}</p>
              <button
                className="link"
                disabled={busy}
                onClick={() => void run(async () => setSteps(await firstContactSteps(p)))}
              >
                {t("server.checkRoute")}
              </button>
              {steps?.map((step) => (
                <div key={step.name}>
                  <b>
                    {describeIpcMessage(step.name)} ·{" "}
                    {t(
                      step.status === "checked"
                        ? "server.checked"
                        : step.status === "warning"
                          ? "server.attention"
                          : "server.idle",
                    )}
                  </b>
                  <p>{step.name === "Пользователь" && p.user ? step.detail : describeIpcMessage(step.detail)}</p>
                </div>
              ))}
            </div>
          </details>
          <button className="link danger" disabled={busy} onClick={() => void change(true)}>
            <Trash2 size={15} />
            {t("server.remove")}
          </button>
        </>
      )}
      {preview && (
        <Modal titleId="confirm-title">
          <div className="stack">
            <h2 id="confirm-title">
              {preview.remove ? t("server.confirmDelete") : t("server.pinConfirm")}
            </h2>
            <p>
              {p.name} · {endpoint(p)}
            </p>
            {preview.remove && (
              <p>{t(p.config_source ? "server.removeImport" : "server.deleteHint")}</p>
            )}
            <pre>{preview.plan.diff}</pre>
            <div className="actions end">
              <button data-close className="btn" disabled={busy} onClick={() => setPreview(null)}>
                {t("common.cancel")}
              </button>
              <button
                className={preview.remove ? "btn destructive" : "btn primary"}
                disabled={busy}
                onClick={confirm}
              >
                {busy
                  ? t("common.wait")
                  : preview.remove
                    ? t("server.deleteAction")
                    : t("server.pinConfirm")}
              </button>
            </div>
          </div>
        </Modal>
      )}
      {trusted && !status.locked && install?.profile === p && install.revision === status.revision && (
        <Modal titleId="install-title">
          <InstallKeyPanel
            profile={p}
            revision={install.revision}
            onClose={() => setInstall(null)}
            onTrustLost={onTrustLost}
            onChanged={(result) => {
              onChanged(result);
              setNotice(t("server.accessChanged"));
            }}
          />
        </Modal>
      )}
      {canPreview && !status.locked && accessPreview?.profile === p && accessPreview.revision === status.revision && (
        <Modal titleId="access-preview-title">
          <AccessPreviewPanel profile={p} onClose={() => setAccessPreview(null)} onTrustLost={onTrustLost} />
        </Modal>
      )}
    </article>
  );
}
