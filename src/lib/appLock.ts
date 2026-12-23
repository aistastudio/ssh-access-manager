import { createContext } from "react";

export interface LockStatus {
  enabled: boolean;
  locked: boolean;
  manual: boolean;
  minutes: number;
  blur: boolean;
  touch: boolean;
  mac: boolean;
  revision: number;
}

export const unlocked: LockStatus = {
  enabled: false, locked: false, manual: false, minutes: 5, blur: false, touch: false, mac: false, revision: 0,
};

export const AccessContext = createContext<{
  status: LockStatus;
  apply: (next: LockStatus) => void;
  lock: () => void;
}>({ status: unlocked, apply() {}, lock() {} });

export const lockError = (error: unknown) =>
  (error as {code?: string})?.code === "AppLocked";

// Suspend PTY reads without restarting the SSH process or replaying input.
let resume: (() => void) | undefined;
let paused: Promise<void> | undefined;
export const sessionPaused = () => paused;
export function pauseSessions(lock: boolean) {
  if (lock) {
    paused ??= new Promise<void>(resolve => { resume = resolve; });
  } else {
    paused = undefined;
    resume?.();
    resume = undefined;
  }
}
