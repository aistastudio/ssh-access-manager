export const watchedFingerprintLimit = 100;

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
