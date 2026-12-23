import { AccessContext } from "../lib/appLock";
import { useContext, useEffect, useRef, type ReactNode } from "react";
import { Search, X } from "lucide-react";
import { t } from "../i18n";
import type { Target } from "../lib/connect";

export function endpoint(p: Target) {
  return (
    (p.user ? p.user + "@" : "") +
    (p.host.includes(":") ? "[" + p.host + "]" : p.host) +
    ":" +
    p.port
  );
}
export { describeError } from "../lib/ipcErrors";
export function Modal({ titleId, children }: { titleId: string; children: ReactNode }) {
  const ref = useRef<HTMLDialogElement>(null);
  const {status: {locked}} = useContext(AccessContext);
  useEffect(() => {
    if (locked) return;
    const el = ref.current!;
    el.showModal();
    el.querySelector<HTMLInputElement>("[data-first]")?.focus();
    return () => el.close();
  }, [locked]);
  return (
    <dialog
      className="modal"
      aria-labelledby={titleId}
      ref={ref}
      onCancel={(e) => {
        e.stopPropagation();
        e.preventDefault();
        // Escape follows the same cancellation and cleanup path as Close.
        e.currentTarget.querySelector<HTMLButtonElement>("[data-close]")?.click();
      }}
    >
      {children}
    </dialog>
  );
}
export function SearchField({
  value,
  onChange,
  label,
  placeholder,
}: {
  value: string;
  onChange: (text: string) => void;
  label: string;
  placeholder?: string;
}) {
  const field = useRef<HTMLInputElement>(null);
  useEffect(() => {
    function focus(e: KeyboardEvent) {
      if (
        (e.metaKey || e.ctrlKey) &&
        e.key.toLowerCase() === "k" &&
        !document.querySelector("dialog[open]")
      ) {
        e.preventDefault();
        field.current?.select();
      }
    }
    window.addEventListener("keydown", focus);
    return () => window.removeEventListener("keydown", focus);
  }, []);
  return (
    <div className="search-field">
      <Search size={16} />
      <input
        ref={field}
        type="search"
        aria-label={label}
        placeholder={placeholder ?? label}
        value={value}
        onChange={(e) => onChange(e.target.value)}
      />
      {value ? (
        <button
          aria-label={t("common.reset")}
          onClick={() => {
            onChange("");
            field.current?.focus();
          }}
        >
          <X size={15} />
        </button>
      ) : (
        <kbd>⌘ K</kbd>
      )}
    </div>
  );
}
