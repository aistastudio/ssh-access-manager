// tmux defaults to an empty selection. Only the default and the system
// clipboard ("c") are supported. Queries, clearing and X11 selections are ignored.
const maxBytes = 100 * 1024;
const decoder = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });

export function decodeClipboardWrite(data: string) {
  const offset = data.startsWith(";") ? 1 : data.startsWith("c;") ? 2 : 0;
  if (!offset) return;
  const length = data.length - offset;
  if (!length || length > Math.ceil(maxBytes / 3) * 4) return;
  const encoded = data.slice(offset);
  if (!/^[A-Za-z0-9+/]+={0,2}$/.test(encoded)) return;
  try {
    const binary = atob(encoded);
    if (!binary.length || binary.length > maxBytes) return;
    const text = decoder.decode(Uint8Array.from(binary, char => char.charCodeAt(0)));
    if (/[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f]/.test(text)) return;
    return { text, bytes: binary.length };
  } catch {
    // Invalid base64 or UTF-8. Never reflect terminal data back to the server.
    return;
  }
}
