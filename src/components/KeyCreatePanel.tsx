import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { AlertTriangle, CheckCircle2, TerminalSquare } from "lucide-react";
import { keySettings, chooseKeyDirectory } from "../lib/keys";
import { t } from "../i18n";
import { describeError, describeIpcMessage } from "../lib/ipcErrors";
import {
  cancelTask,
  checkTask,
  generateWithoutPassphrase,
  planKeygen,
  publishTask,
  startInTerminal,
  type GeneratedPair,
  type KeyAlgorithm,
  type KeygenPlan,
  type KeygenRequest,
  type PassphraseMode,
  type TerminalTask,
} from "../lib/keygen";

const algorithms: { value: KeyAlgorithm; label: string }[] = [
  { value: "Ed25519", get label() { return t("keygen.ed25519"); } },
  { value: "Rsa3072", label: "RSA 3072" },
  { value: "Rsa4096", label: "RSA 4096" },
  { value: "EcdsaP256", label: "ECDSA P-256" },
  { value: "Fido2", get label() { return t("keygen.fido2"); } },
];

type Phase =
  | { kind: "idle" }
  | { kind: "planning" }
  | { kind: "creating" }
  | { kind: "waiting-terminal"; task: TerminalTask }
  | { kind: "staged"; task: TerminalTask }
  | { kind: "done"; pair: GeneratedPair }
  | { kind: "error"; message: string };

interface KeyCreatePanelProps {
  onClose: () => void;
  onCreated?: (path: string) => void;
}

export function KeyCreatePanel({ onClose, onCreated }: KeyCreatePanelProps) {
  const [fileName, setFileName] = useState("id_ed25519");
  const [folders, setFolders] = useState<string[]>(["~/.ssh"]);
  const [choosing, setChoosing] = useState(false);
  useEffect(() => {
    let current = true;
    keySettings()
      .then((s) => {
        if (current && s.key_directories.length) {
          setFolders(s.key_directories);
          setDirectory(s.key_directories[0]);
        }
      })
      .catch((e) => {
        if (current) setPhase({ kind: "error", message: describeError(e) });
      });
    return () => {
      current = false;
    };
  }, []);
  const [algorithm, setAlgorithm] = useState<KeyAlgorithm>("Ed25519");
  const [comment, setComment] = useState("");
  const [directory, setDirectory] = useState("~/.ssh");
  const [passphraseMode, setPassphraseMode] = useState<PassphraseMode>("Prompt");
  const [riskConfirmed, setRiskConfirmed] = useState(false);
  const [plan, setPlan] = useState<KeygenPlan | null>(null);
  const [phase, setPhase] = useState<Phase>({ kind: "idle" });
  const pollRef = useRef<number | null>(null);

  const request: KeygenRequest = useMemo(
    () => ({
      algorithm,
      comment,
      target_base: `${directory.replace(/\/$/, "")}/${fileName}`,
      passphrase_mode: passphraseMode,
      acknowledged_no_passphrase_risk: passphraseMode === "WithoutPassphrase" && riskConfirmed,
    }),
    [algorithm, comment, directory, fileName, passphraseMode, riskConfirmed],
  );

  const blocking = plan?.preflight.issues.filter((issue) => issue.level === "Blocking") ?? [];
  const warnings = plan?.preflight.issues.filter((issue) => issue.level === "Warning") ?? [];

  useEffect(() => {
    let current = true;
    setPlan(null);
    if (!fileName.trim() || fileName.includes("/") || fileName.endsWith(".pub")) {
      setPhase({ kind: "error", message: t("keygen.fileError") });
      return;
    }
    if (passphraseMode === "WithoutPassphrase" && !riskConfirmed) {
      setPhase({ kind: "idle" });
      return;
    }
    const timer = window.setTimeout(async () => {
      try {
        const result = await planKeygen(request);
        if (current) {
          setPlan(result);
          setPhase({ kind: "idle" });
        }
      } catch (error) {
        if (current) setPhase({ kind: "error", message: describeError(error) });
      }
    }, 250);
    return () => {
      current = false;
      window.clearTimeout(timer);
    };
  }, [request]);

  // Ожидание завершения ssh-keygen в системном терминале.
  useEffect(() => {
    if (phase.kind !== "waiting-terminal") {
      return;
    }
    let active = true;
    const taskId = phase.task.id;
    pollRef.current = window.setInterval(() => {
      void checkTask(taskId)
        .then((task) => {
          if (!active) return;
          if (task.state === "Staged") {
            setPhase({ kind: "staged", task });
          } else if (task.state === "Failed") {
            setPhase({
              kind: "error",
              message: task.error ?? t("keygen.failed"),
            });
          }
        })
        .catch((error) => {
          if (active) setPhase({ kind: "error", message: describeError(error) });
        });
    }, 2000);
    return () => {
      active = false;
      if (pollRef.current !== null) {
        window.clearInterval(pollRef.current);
        pollRef.current = null;
      }
    };
  }, [phase]);

  const create = useCallback(async () => {
    setPhase({ kind: "creating" });
    try {
      if (passphraseMode === "WithoutPassphrase") {
        const pair = await generateWithoutPassphrase(request);
        setPhase({ kind: "done", pair });
        onCreated?.(pair.private_path);
        return;
      }
      const task = await startInTerminal(request);
      setPhase({ kind: "waiting-terminal", task });
    } catch (error) {
      setPhase({ kind: "error", message: describeError(error) });
    }
  }, [passphraseMode, request, onCreated]);

  const publish = useCallback(async () => {
    if (phase.kind !== "staged") {
      return;
    }
    setPhase({ kind: "creating" });
    try {
      const pair = await publishTask(phase.task.id);
      setPhase({ kind: "done", pair });
      onCreated?.(pair.private_path);
    } catch (error) {
      await cancelTask(phase.task.id).catch(() => undefined);
      setPhase({ kind: "error", message: describeError(error) });
    }
  }, [phase, onCreated]);

  const cancel = useCallback(async () => {
    if (phase.kind === "waiting-terminal" || phase.kind === "staged") {
      setPhase({ kind: "creating" });
      await cancelTask(phase.task.id).catch(() => undefined);
    }
    setPhase({ kind: "idle" });
  }, [phase]);

  const busy =
    choosing || ["creating", "planning", "waiting-terminal", "staged"].includes(phase.kind);

  return (
    <section
      aria-labelledby="keygen-title"
      className="rounded-card border border-border bg-surface p-4 shadow-xs"
    >
      <div className="flex items-start justify-between gap-3">
        <div>
          <h2 id="keygen-title" className="text-lg font-semibold">
            {t("keygen.title")}
          </h2>
          <p className="mt-1 text-sm text-muted-foreground">{t("keygen.hint")}</p>
        </div>
        <button
          type="button"
          data-close
          onClick={() => void cancel().then(onClose)}
          disabled={choosing || phase.kind === "creating"}
          className="transition-motion h-10 rounded-control border border-border px-3 text-sm hover:bg-surface-muted"
        >
          {t("common.close")}
        </button>
      </div>

      <fieldset disabled={busy} className="mt-4 grid gap-4 md:grid-cols-2">
        <div className="space-y-3">
          <label className="block text-sm">
            <span className="text-muted-foreground">{t("keygen.fileName")}</span>
            <input
              type="text"
              value={fileName}
              onChange={(event) => setFileName(event.target.value)}
              className="transition-motion mt-1 h-10 w-full rounded-control border border-border bg-background px-3 focus-visible:border-accent"
            />
          </label>

          <label className="block text-sm">
            <span className="text-muted-foreground">{t("keygen.directory")}</span>
            <select
              className="mt-1 h-10 w-full rounded-control border border-border px-3"
              value={directory}
              onChange={async (e) => {
                if (e.target.value) {
                  setDirectory(e.target.value);
                  return;
                }
                setChoosing(true);
                try {
                  const settings = await chooseKeyDirectory();
                  const next = settings.key_directories;
                  setFolders(next);
                  setDirectory(next.find((d) => !folders.includes(d)) ?? directory);
                } catch (e) {
                  setPhase({ kind: "error", message: describeError(e) });
                } finally {
                  setChoosing(false);
                }
              }}
            >
              {folders.map((path) => (
                <option key={path}>{path}</option>
              ))}
              <option value="">{t("keygen.folder")}</option>
            </select>
          </label>

          <label className="block text-sm">
            <span className="text-muted-foreground">{t("keygen.algorithm")}</span>
            <select
              value={algorithm}
              onChange={(event) => setAlgorithm(event.target.value as KeyAlgorithm)}
              className="transition-motion mt-1 h-10 w-full rounded-control border border-border bg-background px-3 focus-visible:border-accent"
            >
              {algorithms.map((item) => (
                <option key={item.value} value={item.value}>
                  {item.label}
                </option>
              ))}
            </select>
          </label>

          <label className="block text-sm">
            <span className="text-muted-foreground">{t("keygen.comment")}</span>
            <input
              type="text"
              value={comment}
              onChange={(event) => setComment(event.target.value)}
              placeholder={t("keygen.commentHint")}
              className="transition-motion mt-1 h-10 w-full rounded-control border border-border bg-background px-3 placeholder:text-muted-foreground focus-visible:border-accent"
            />
          </label>
        </div>

        <fieldset className="space-y-3">
          <legend className="text-sm text-muted-foreground">{t("keygen.passphrase")}</legend>

          <label className="flex cursor-pointer items-start gap-2 rounded-control border border-border p-3 text-sm">
            <input
              type="radio"
              name="passphrase-mode"
              className="mt-1"
              checked={passphraseMode === "Prompt"}
              onChange={() => setPassphraseMode("Prompt")}
            />
            <span>
              <span className="font-medium">{t("keygen.withPassphrase")}</span>
              <span className="mt-1 block text-muted-foreground">
                {t("keygen.withPassphraseHint")}
              </span>
            </span>
          </label>

          <label className="flex cursor-pointer items-start gap-2 rounded-control border border-border p-3 text-sm">
            <input
              type="radio"
              name="passphrase-mode"
              className="mt-1"
              checked={passphraseMode === "WithoutPassphrase"}
              onChange={() => setPassphraseMode("WithoutPassphrase")}
            />
            <span>
              <span className="font-medium">{t("keygen.withoutPassphrase")}</span>
              <span className="mt-1 block text-muted-foreground">
                {t("keygen.withoutPassphraseHint")}
              </span>
            </span>
          </label>

          {passphraseMode === "WithoutPassphrase" && (
            <label className="flex cursor-pointer items-start gap-2 rounded-control border border-warning p-3 text-sm">
              <input
                type="checkbox"
                className="mt-1"
                checked={riskConfirmed}
                onChange={(event) => setRiskConfirmed(event.target.checked)}
              />
              <span>{t("keygen.riskAcknowledge")}</span>
            </label>
          )}
        </fieldset>
      </fieldset>

      {(blocking.length > 0 || warnings.length > 0) && (
        <ul className="mt-4 space-y-2">
          {blocking.map((issue) => (
            <li
              key={`${issue.code}-${issue.message}`}
              className="flex items-start gap-2 rounded-control border border-danger px-3 py-2 text-sm"
            >
              <AlertTriangle size={16} className="mt-0.5 shrink-0 text-danger" aria-hidden="true" />
              {describeIpcMessage(issue.message)}
            </li>
          ))}
          {warnings.map((issue) => (
            <li
              key={`${issue.code}-${issue.message}`}
              className="flex items-start gap-2 rounded-control border border-warning px-3 py-2 text-sm"
            >
              <AlertTriangle
                size={16}
                className="mt-0.5 shrink-0 text-warning"
                aria-hidden="true"
              />
              {describeIpcMessage(issue.message)}
            </li>
          ))}
        </ul>
      )}

      {phase.kind === "waiting-terminal" && (
        <p className="mt-4 flex items-start gap-2 rounded-control border border-border bg-surface-muted px-3 py-2 text-sm">
          <TerminalSquare size={16} className="mt-0.5 shrink-0" aria-hidden="true" />
          {t("keygen.terminalHint")}
        </p>
      )}

      {phase.kind === "staged" && (
        <p className="feedback" role="status">
          {t("keygen.staged")}
        </p>
      )}
      {phase.kind === "error" && (
        <p
          role="alert"
          className="mt-4 rounded-control border border-danger px-3 py-2 text-sm text-danger"
        >
          {phase.message}
        </p>
      )}

      {phase.kind === "done" && (
        <div className="mt-4 rounded-control border border-border bg-surface-muted p-3">
          <p className="flex items-center gap-2 text-sm font-medium">
            <CheckCircle2 size={16} className="text-accent" aria-hidden="true" />
            {t("keygen.done")}
          </p>
          <p className="fingerprint mt-2 text-muted-foreground">{phase.pair.fingerprint}</p>
          <p className="mt-1 text-xs text-muted-foreground">
            {phase.pair.private_path} · {phase.pair.private_mode.toString(8).padStart(4, "0")} /{" "}
            {phase.pair.public_mode.toString(8).padStart(4, "0")}
          </p>
        </div>
      )}

      <div className="mt-4 flex flex-wrap gap-2">
        <button
          type="button"
          hidden={phase.kind === "staged" || phase.kind === "waiting-terminal"}
          onClick={() => void create()}
          disabled={
            !plan ||
            busy ||
            blocking.length > 0 ||
            (passphraseMode === "WithoutPassphrase" && !riskConfirmed)
          }
          className="transition-motion h-10 rounded-control bg-accent px-4 text-sm font-medium text-accent-foreground disabled:cursor-not-allowed disabled:opacity-50"
        >
          {t("keygen.create")}
        </button>

        {phase.kind === "staged" && (
          <button type="button" onClick={() => void publish()} className="btn primary">
            {t("keygen.publish")}
          </button>
        )}

        {(phase.kind === "waiting-terminal" || phase.kind === "staged") && (
          <button
            type="button"
            onClick={() => void cancel()}
            className="transition-motion h-10 rounded-control border border-border px-4 text-sm hover:bg-surface-muted"
          >
            {t("common.cancel")}
          </button>
        )}
      </div>
    </section>
  );
}
