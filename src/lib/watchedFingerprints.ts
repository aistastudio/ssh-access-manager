export const watchedFingerprintLimit = 100;

/** Accept a single OpenSSH host fingerprint, optionally with its key type or ssh-keygen -lf metadata. */
export function hostFingerprintInput(input: string): string {
  const text = input.trim();
  const parts = text.split(/\s+/);
  if (/[\r\n]/.test(text) || !isWatchedFingerprint(parts[1] ?? "")) return input;
  const typed = parts.length === 2 && /^(ssh-ed25519|ssh-rsa|ecdsa-sha2-nistp(256|384|521))$/.test(parts[0]);
  const keygen = /^\d+$/.test(parts[0]) && /\((ED25519|ECDSA|RSA)\)$/.test(text) &&
    !parts.slice(2).some(part => part.includes("SHA256:"));
  return typed || keygen ? parts[1] : input;
}

/** Канонический публичный отпечаток OpenSSH (32 байта SHA256, Base64 без padding). */
export function isWatchedFingerprint(value: string): boolean {
  if (value.length !== 50 || !/^SHA256:[A-Za-z0-9+/]{43}$/.test(value)) return false;
  const encoded = value.slice(7);
  const bytes = atob(`${encoded}=`);
  return bytes.length === 32 && btoa(bytes) === `${encoded}=`;
}

export function watchedFingerprintError(value: string, existing: readonly string[]): "invalid" | "duplicate" | "limit" | null {
  if (!isWatchedFingerprint(value)) return "invalid";
  if (existing.includes(value)) return "duplicate";
  if (existing.length >= watchedFingerprintLimit) return "limit";
  return null;
}
