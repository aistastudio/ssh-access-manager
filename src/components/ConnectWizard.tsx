import { useContext, useEffect, useRef, useState } from "react";
import { AccessContext } from "../lib/appLock";
import { hostFingerprintInput } from "../lib/watchedFingerprints";
import {
  ArrowRight,
  Check,
  Copy,
  FileInput,
  KeyRound,
  Plus,
  ShieldCheck,
  UserPlus,
  X,
} from "lucide-react";
import { copyFromCommand } from "../lib/clipboard";
import { describeIpcMessage } from "../lib/ipcErrors";
import { t } from "../i18n";
import { Modal, endpoint, describeError } from "./Ui";
import { KeyCreatePanel } from "./KeyCreatePanel";
import {
  accessRequest,
  connectionPlan,
  observeHostKey,
  parseTarget,
  planChange,
  applyChange,
  importConfig,
  importHost,
  isHostKeyChanged,
  type LoginKey,
  type ImportedHost,
  type ParsedConfig,
  type Preview,
  type ConnectDraft,
  type HostKeyObservation,
  type LoginMethod,
  type ServerProfile,
  type Target,
} from "../lib/connect";
import { inventoryKeys, keySettings, readPublicKey, chooseKeyDirectory } from "../lib/keys";

function describeImportWarning(message: string): string {
  const translated = describeIpcMessage(message);
  if (translated !== message) return translated;
  // The importer prefixes key-specific warnings with the configured file path.
  const separator = " — ";
  for (let index = message.indexOf(separator); index !== -1; index = message.indexOf(separator, index + separator.length)) {
    const detail = message.slice(index + separator.length);
    const translatedDetail = describeIpcMessage(detail);
    if (translatedDetail !== detail) return message.slice(0, index + separator.length) + translatedDetail;
  }
  return message;
}

function describeAccessRequest(request: string): string {
  // The native request contains five paragraphs, with the public key in the third.
  // Keep the entire public key, including any comment, byte-for-byte unchanged.
  const paragraphs = request.split("\n\n");
  if (paragraphs.length !== 5) return request;
  return paragraphs.map((paragraph, index) => index === 2 ? paragraph :
    paragraph.split("\n").map(line => describeIpcMessage(line)).join("\n")).join("\n\n");
}

interface Props {
  initialIdentity: string;
  onClose: () => void;
  onSaved: (p: ServerProfile) => void;
}
const steps = [
  "connect.stepAddress",
  "connect.stepMethod",
  "connect.stepCheck",
  "connect.confirmStep",
] as const;
export function ConnectWizard({ initialIdentity, onClose, onSaved }: Props) {
  const { status } = useContext(AccessContext);
  const [step, setStep] = useState(0);
  const [address, setAddress] = useState("");
  const [name, setName] = useState("");
  const [port, setPort] = useState("22");
  const [user, setUser] = useState("");
  const [target, setTarget] = useState<Target | null>(null);
  const [method, setMethod] = useState<LoginMethod>(
    initialIdentity
      ? { kind: "existing_key", identity_path: initialIdentity }
      : { kind: "password" },
  );
  const [localKeys, setLocalKeys] = useState<LoginKey[]>([]);
  const [imported, setImported] = useState<ImportedHost | null>(null);
  const [alias, setAlias] = useState("");
  const [verifyKey, setVerifyKey] = useState(true);
  const [refresh, setRefresh] = useState(0);
  const configured = imported?.keys ?? [];
  const keys = [
    ...configured,
    ...localKeys.filter((k) => !configured.some((c) => c.path === k.path)),
  ];
  const [keyError, setKeyError] = useState("");
  const [created, setCreated] = useState("");
  const [creating, setCreating] = useState(false);
  const [config, setConfig] = useState<ParsedConfig | null>(null);
  const [obs, setObs] = useState<HostKeyObservation | null>(null);
  const [scanning, setScanning] = useState(false);
  const [expected, setExpected] = useState("");
  const [preview, setPreview] = useState<Preview | null>(null);
  const [request, setRequest] = useState("");
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");
  const [busy, setBusy] = useState(false);
  const heading = useRef<HTMLHeadingElement>(null);
  const login = target?.user;
  const selected = method.kind === "existing_key" ? method.identity_path : "";
  const identity = keys.find((k) => k.path === selected);
  const manualLogin = !status.mac && identity?.encrypted === true;
  const verify = verifyKey && !!identity && !manualLogin;
  const observedKey = obs?.observed_fingerprints
    .map((entry) => entry.split(" "))
    .find(([, fingerprint]) => fingerprint === expected.trim());
  const matches = obs?.observed && !obs.changed && !!observedKey;
  const knownMatch = matches && obs.trusted_fingerprint === expected.trim();
  const aliases = [...new Set(config?.entries.flatMap((e) => e.patterns))].filter(
    (a) => !/[!*?]/.test(a),
  );
  useEffect(() => {
    heading.current?.closest("dialog")?.scrollTo(0, 0);
    if (step > 0) heading.current?.focus();
  }, [step]);
  useEffect(() => {
    if (step !== 1 || creating) return;
    let current = true;
    setKeyError("");
    keySettings()
      .then((s) => inventoryKeys(s.key_directories))
      .then((data) => {
        if (!current) return;
        setLocalKeys(
          data.flatMap((k) =>
            k.is_private_file && k.fingerprint
              ? [{ path: k.path, fingerprint: k.fingerprint, public_part: k.public_part, encrypted: k.encrypted }]
              : [],
          ),
        );
      })
      .catch((e) => {
        if (current) setKeyError(describeError(e));
      });
    return () => {
      current = false;
    };
  }, [step, creating, refresh]);
  function clear() {
    setError("");
    setNotice("");
    setRequest("");
  }
  function go(index: number) {
    clear();
    setStep(index);
    setPreview(null);
    if (index < 2) {
      setObs(null);
      setExpected("");
    }
  }
  async function run(fn: () => Promise<void>) {
    if (busy) return;
    setBusy(true);
    setError("");
    setNotice("");
    try {
      await fn();
    } catch (e) {
      if (isHostKeyChanged(e)) {
        setObs(null);
        setExpected("");
      }
      setError(describeError(e));
    } finally {
      setBusy(false);
    }
  }
  function draft(): ConnectDraft {
    if (!target) throw new Error(t("connect.data"));
    return { name: name.trim() || target.host, target, method };
  }
  function advance() {
    void run(async () => {
      if (step === 0) {
        if (!Number.isInteger(Number(port)) || Number(port) < 1 || Number(port) > 65535)
          throw new Error(t("connect.invalidPort"));
        const parsed = await parseTarget(address.trim(), Number(port));
        if (parsed.user && user.trim() && user.trim() !== parsed.user)
          throw new Error(t("connect.userErr"));
        const chosen = user.trim() || parsed.user;
        setAddress(parsed.host);
        setUser(chosen ?? "");
        setPort(String(parsed.port));
        setTarget({ ...parsed, user: chosen });
        if (!chosen && method.kind === "password")
          setMethod({ kind: "existing_key", identity_path: "" });
        go(1);
        return;
      }
      if (step === 1) {
        await connectionPlan(draft());
        go(2);
        if (identity) await readHostKey();
        return;
      }
      if (step === 2 && matches) {
        if (selected && !identity) throw new Error(t("connect.pickKey"));
        setPreview(
          await planChange(
            draft(),
            null,
            expected.trim(),
            verify ? identity?.fingerprint : undefined,
            imported?.source,
            observedKey?.[0],
          ),
        );
        setStep(3);
        return;
      }
      if (step === 3 && preview) {
        try {
          onSaved(await applyChange(preview.plan_id));
        } catch (e) {
          go(2);
          throw e;
        }
      }
    });
  }
  function choose(kind: LoginMethod["kind"]) {
    clear();
    setMethod(
      kind === "existing_key"
        ? {
            kind,
            identity_path:
              configured[0]?.path ||
              created ||
              initialIdentity ||
              (keys.length === 1 ? keys[0].path : ""),
          }
        : { kind },
    );
  }
  function detachAlias() {
    if (!alias) return;
    setAlias("");
    setImported(null);
    setMethod({ kind: "password" });
    clear();
  }
  async function loadAlias(value: string) {
    const profile = await importHost(value);
    setAlias(value);
    setImported(profile);
    setName(value);
    setAddress(profile.host);
    setPort(profile.port);
    setUser(profile.user);
    setCreated("");
    setVerifyKey(true);
    setMethod(
      profile.keys.length || profile.explicit
        ? { kind: "existing_key", identity_path: profile.keys[0]?.path ?? "" }
        : { kind: "password" },
    );
  }
  function pickAlias(value: string) {
    detachAlias();
    setAddress("");
    setName("");
    setPort("22");
    setUser("");
    if (value) void run(() => loadAlias(value));
  }
  async function readHostKey() {
    if (!target) return;
    setExpected("");
    setRequest("");
    setObs(null);
    setScanning(true);
    try {
      const result = await observeHostKey(target.host, target.port);
      setObs(result);
      if (!result.changed && result.observed && result.trusted_fingerprint) {
        setExpected(result.trusted_fingerprint);
      }
    } finally {
      setScanning(false);
    }
  }
  return (
    <div className="wizard stack">
      <div className="row-between">
        <h2 tabIndex={-1} ref={heading} id="connect-title">
          {t("connect.title")}
        </h2>
        <button
          className="icon-btn"
          data-close
          disabled={busy}
          aria-label={t("common.close")}
          onClick={onClose}
        >
          <X size={19} />
        </button>
      </div>
      <ol className="stepbar">
        {steps.map((label, i) => (
          <li key={label} aria-current={step === i ? "step" : undefined} data-past={step > i}>
            <span>{step > i ? <Check size={14} /> : i + 1}</span>
            {t(label)}
          </li>
        ))}
      </ol>
      {step > 0 && target && (
        <div className="target">
          <code>{endpoint(target)}</code>
          <span>{name || target.host}</span>
        </div>
      )}
      <fieldset className="stack" disabled={busy}>
        {step === 0 && (
          <form
            className="stack"
            id="address-form"
            onSubmit={(e) => {
              e.preventDefault();
              advance();
            }}
          >
            <div className="address-row">
              <label className="field">
                {t("connect.address")}
                <input
                  data-first
                  required
                  value={address}
                  placeholder="alex@home.example"
                  onChange={(e) => {
                    detachAlias();
                    setAddress(e.target.value);
                  }}
                  autoCapitalize="none"
                  spellCheck={false}
                />
              </label>
              <label className="field">
                {t("connect.port")}
                <input
                  type="number"
                  min={1}
                  max={65535}
                  required
                  value={port}
                  onChange={(e) => {
                    detachAlias();
                    setPort(e.target.value);
                  }}
                />
              </label>
            </div>
            <label className="field">
              {t("connect.user")}
              <input
                value={user}
                placeholder={t("connect.userHelp")}
                autoCapitalize="none"
                spellCheck={false}
                onChange={(e) => {
                  if (imported?.user) detachAlias();
                  setUser(e.target.value);
                }}
              />
            </label>
            <label className="field">
              {t("connect.name")}
              <input
                value={name}
                placeholder={t("connect.nameHint")}
                onChange={(e) => setName(e.target.value)}
              />
            </label>
            <button
              type="button"
              className="link"
              onClick={() =>
                void run(async () => {
                  const loaded = await importConfig();
                  setConfig(loaded.config);
                  if (alias) pickAlias("");
                })
              }
            >
              <FileInput size={16} />
              {t("connect.import")}
            </button>
            {config && (
              <>
                <p>{t(aliases.length ? "connect.importHint" : "connect.importEmpty")}</p>
                {config.risks.map((v, i) => (
                  <p key={i} className="warning">
                    {describeIpcMessage(v.detail)}
                  </p>
                ))}
                {aliases.length > 0 && (
                  <select
                    aria-label={t("connect.aliasLabel")}
                    className="control"
                    value={alias}
                    onChange={(e) => pickAlias(e.target.value)}
                  >
                    <option value="">{t("connect.aliasPick")}</option>
                    {aliases.map((a) => (
                      <option key={a}>{a}</option>
                    ))}
                  </select>
                )}
              </>
            )}
          </form>
        )}
        {imported && step < 2 && (
          <>
            {step === 0 && configured.length > 0 && (
              <p className="feedback" role="status">
                {t("connect.configKey")} <code>{configured[0].path}</code>
              </p>
            )}
            {imported.warnings.map((message, index) => (
              <p key={index} className="warning">
                {describeImportWarning(message)}
              </p>
            ))}
            {!!imported.warnings.length && step === 0 && (
              <button
                type="button"
                className="link"
                onClick={() =>
                  void run(async () => {
                    await chooseKeyDirectory();
                    await loadAlias(alias);
                  })
                }
              >
                {t("keys.addFolder")}
              </button>
            )}
          </>
        )}
        {step === 1 && (
          <>
            {!login && <p className="feedback warning">{t("connect.loginNeeded")}</p>}
            {(["password", "existing_key", "new_key"] as const).map((kind) => (
              <div key={kind} className="choice" data-active={method.kind === kind}>
                <label>
                  <input
                    type="radio"
                    name="login"
                    checked={method.kind === kind}
                    disabled={!login && kind === "password"}
                    onChange={() => choose(kind)}
                  />
                  <span>
                    <b>
                      {t(
                        kind === "password"
                          ? "connect.methodPassword"
                          : kind === "existing_key"
                            ? "connect.methodExisting"
                            : "connect.methodNew",
                      )}
                    </b>
                    <small>
                      {t(
                        kind === "password"
                          ? "connect.methodPasswordHint"
                          : kind === "existing_key"
                            ? "connect.methodExistingHint"
                            : "connect.methodNewHint",
                      )}
                    </small>
                  </span>
                </label>
                {method.kind === kind && kind === "existing_key" && (
                  <div className="stack">
                    {keyError && (
                      <p role="alert" className="error">
                        {keyError}
                      </p>
                    )}
                    {configured.length > 1 && <p>{t("connect.order")}</p>}
                    {keys.length ? (
                      <select
                        className="control"
                        aria-label={t("connect.pickKey")}
                        value={selected}
                        onChange={(e) => {
                          clear();
                          setMethod({ kind: "existing_key", identity_path: e.target.value });
                        }}
                      >
                        <option value="">{t("connect.pickKey")}</option>
                        {keys.map((e) => (
                          <option key={e.path} value={e.path}>
                            {configured.includes(e) ? "config · " : ""}
                            {e.path} · {e.fingerprint}
                          </option>
                        ))}
                      </select>
                    ) : (
                      <p>{t("connect.needPair")}</p>
                    )}
                    <button
                      className="link"
                      onClick={() =>
                        void run(async () => {
                          await chooseKeyDirectory();
                          setRefresh((n) => n + 1);
                        })
                      }
                    >
                      {t("keys.addFolder")}
                    </button>
                    {identity && !identity.public_part && <p>{t("connect.withoutPub")}</p>}
                    {identity?.public_part && (
                      <>
                        <p>
                          {t(created === selected ? "connect.newDone" : "connect.existingHelp")}
                        </p>
                        <div className="actions">
                          <button
                            className="link"
                            onClick={() =>
                              void run(async () => {
                                await copyFromCommand(readPublicKey(identity.public_part!));
                                setNotice(t("keys.copied"));
                              })
                            }
                          >
                            <Copy size={14} />
                            {t("keys.copyPub")}
                          </button>
                          <button
                            className="link"
                            onClick={() =>
                              void run(async () => setRequest(await accessRequest(draft(), null)))
                            }
                          >
                            <UserPlus size={14} />
                            {t("connect.askAccess")}
                          </button>
                        </div>
                      </>
                    )}
                  </div>
                )}
                {method.kind === kind && kind === "new_key" && (
                  <div className="stack">
                    <button className="btn" onClick={() => setCreating(true)}>
                      <Plus size={15} />
                      {t("keygen.create")}
                    </button>
                    <p>{t("connect.createThenPassword")}</p>
                  </div>
                )}
              </div>
            ))}
          </>
        )}
        {step === 2 && (
          <>
            <h3>
              <ShieldCheck size={18} />
              {t("connect.hostKey")}
            </h3>
            {!knownMatch && <p>{t("connect.checkHelp")}</p>}
            <button className="btn" aria-busy={scanning} onClick={() => void run(readHostKey)}>
              {t(scanning ? "connect.scanning" : obs ? "connect.restart" : "connect.checkHostKey")}
            </button>
            {error && <p role="alert" className="feedback error">{error}</p>}
            {obs && (
              <>
                {obs.observed_fingerprints.map((fp) => (
                  <code className="fingerprint" key={fp}>
                    {fp}
                  </code>
                ))}
                {obs.changed ? (
                  <p className="feedback error" role="alert">
                    {t("connect.hostKeyChanged")}
                  </p>
                ) : obs.observed ? (
                  <>
                    {obs.scan_complete === false && (
                      <p className="feedback warning" role="status">{t("connect.partialHostScan")}</p>
                    )}
                    {knownMatch && <p className="feedback success">{t("connect.knownMatch")}</p>}
                    <label className="field">
                      {t(knownMatch ? "connect.knownPin" : "server.pin")}
                      <input
                        value={expected}
                        placeholder="SHA256:…"
                        autoComplete="off"
                        autoCapitalize="none"
                        spellCheck={false}
                        onChange={(e) => {
                          clear();
                          setExpected(hostFingerprintInput(e.target.value));
                        }}
                      />
                    </label>
                    {!knownMatch && expected.trim() && (
                      <p className={matches ? "success" : "warning"} role="status">
                        {t(matches ? "connect.match" : "connect.mismatch")}
                      </p>
                    )}
                  </>
                ) : (
                  <p role="alert">{describeIpcMessage(obs.note)}</p>
                )}
              </>
            )}
            {manualLogin && <p className="feedback" role="status">{t("connect.manualWindows")}</p>}
            {identity && !manualLogin && (
              <div className="stack">
                <label className="check-line">
                  <input
                    type="checkbox"
                    checked={verifyKey}
                    onChange={(e) => {
                      clear();
                      setVerifyKey(e.target.checked);
                    }}
                  />{" "}
                  {t("connect.testLogin")}
                </label>
                <code className="fingerprint">
                  {identity.path} · {identity.fingerprint}
                </code>
                <p>{t(verify ? status.mac ? "connect.testHint" : "connect.testWindows" : "connect.unchecked")}</p>
              </div>
            )}
            {identity?.public_part && (
              <button
                className="link"
                disabled={obs?.changed}
                onClick={() =>
                  void run(async () =>
                    setRequest(await accessRequest(draft(), matches ? expected.trim() : null)),
                  )
                }
              >
                <UserPlus size={15} />
                {t("connect.askAccess")}
              </button>
            )}
          </>
        )}
        {step === 3 && preview && (
          <>
            <h3>
              <KeyRound size={17} />
              {t(preview.config_source ? "connect.importPlan" : "connect.confirm")} · {preview.alias}
            </h3>
            {verify ? (
              <p className="feedback success" role="status">
                {t("connect.testPassed")} <code>{identity?.fingerprint}</code>
              </p>
            ) : (
              <p>{t(selected || preview.config_source ? "connect.unchecked" : "connect.confirmHelp")}</p>
            )}
            {preview.config_source ? (
              <>
                <p>{t(preview.updating ? "connect.updateLocal" : "connect.importLocal")}</p>
                <dl className="import-summary">
                  <dt>{t("server.source")}</dt>
                  <dd><code>{preview.config_source}</code></dd>
                  <dt>{t(identity ? "server.device" : "server.method")}</dt>
                  <dd>{identity ? <code>{identity.path}</code> : t("home.password")}</dd>
                  <dt>{t("connect.knownPin")}</dt>
                  <dd><code>{expected.trim()}</code></dd>
                </dl>
              </>
            ) : (
              <pre>{preview.diff}</pre>
            )}
          </>
        )}
        {request && (
          <div className="stack">
            <h3>{t("connect.requestTitle")}</h3>
            <pre>{describeAccessRequest(request)}</pre>
            <button
              className="link"
              onClick={() =>
                void run(async () => {
                  await navigator.clipboard.writeText(describeAccessRequest(request));
                  setNotice(t("connect.copiedRequest"));
                })
              }
            >
              <Copy size={15} />
              {t("connect.copyRequest")}
            </button>
            <p>{t("connect.requestHint")}</p>
          </div>
        )}
      </fieldset>
      {busy && !scanning && ((step === 2 && matches) || step === 3) && (
        <p role="status">
          {t(step === 2 && verify
            ? status.mac ? "connect.testWait" : "connect.waitWindows"
            : "connect.confirmingPin")}
        </p>
      )}
      {notice && (
        <p className="success" role="status">
          {notice}
        </p>
      )}
      {step !== 2 && error && (
        <p role="alert" className="feedback error">
          {error}
        </p>
      )}
      <footer className="actions end">
        {step > 0 && (
          <button className="btn" disabled={busy} onClick={() => go(step - 1)}>
            {t(!login ? "connect.enterUser" : "common.back")}
          </button>
        )}
        {step === 0 ? (
          <button
            form="address-form"
            type="submit"
            className="btn primary"
            disabled={busy || !address.trim()}
          >
            {t("connect.next")}
            <ArrowRight size={16} />
          </button>
        ) : (
          <button
            className="btn primary"
            disabled={
              busy ||
              (step === 1 && (!login || (method.kind !== "password" && !identity))) ||
              (step === 2 && !matches)
            }
            onClick={advance}
          >
            {t(
              busy
                ? "connect.working"
                : step === 3
                  ? preview?.updating
                    ? "connect.updateProfile"
                    : "connect.save"
                  : step === 2
                    ? verify
                      ? "connect.testReview"
                      : "connect.review"
                    : identity
                      ? "connect.checkHostKey"
                      : "connect.next",
            )}
            <ArrowRight size={16} />
          </button>
        )}
      </footer>
      {creating && (
        <Modal titleId="keygen-title">
          <KeyCreatePanel
            onClose={() => setCreating(false)}
            onCreated={(path) => {
              setCreated(path);
              setMethod({ kind: "existing_key", identity_path: path });
              setCreating(false);
            }}
          />
        </Modal>
      )}
    </div>
  );
}
