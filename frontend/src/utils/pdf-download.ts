import { isValidUuid } from './validation';

const SAFE_FILENAME = /^[A-Za-z0-9][A-Za-z0-9._-]*\.pdf$/i;

export function safePdfFilename(uuid: string): string {
  const safeUuid = isValidUuid(uuid) ? uuid : 'unknown';
  return `PHISHGUARD-Investigation-${safeUuid}.pdf`;
}

/** Accept a strict safe PDF filename only; reject paths, controls and unsafe names. */
export function parseContentDispositionFilename(header: string | null, uuid: string): string {
  const fallback = safePdfFilename(uuid);
  if (!header) return fallback;

  const extended = header.match(/filename\*\s*=\s*UTF-8''([^;]+)/i);
  const basic = header.match(/filename\s*=\s*(?:"([^"]+)"|([^";]+))/i);
  const raw = extended?.[1] ?? basic?.[1] ?? basic?.[2];
  if (!raw) return fallback;

  let name: string;
  try {
    name = decodeURIComponent(raw.trim());
  } catch {
    return fallback;
  }

  // Reject any path separators or traversal; do not sanitize them into a name.
  if (raw.includes('/') || raw.includes('\\') || raw.includes('..')) return fallback;
  name = name.trim();
  // Reject control characters explicitly.
  // eslint-disable-next-line no-control-regex
  if (!name || /[\x00-\x1f\x7f]/.test(name)) return fallback;
  if (name.includes('..') || name === '.' || name === '..') return fallback;
  if (!SAFE_FILENAME.test(name)) return fallback;
  return name;
}

export function triggerPdfDownload(blob: Blob, filename: string): void {
  const objectUrl = URL.createObjectURL(blob);
  const link = document.createElement('a');
  link.href = objectUrl;
  link.download = filename;
  link.rel = 'noopener';
  link.style.display = 'none';
  document.body.appendChild(link);
  link.click();
  link.remove();
  // Give the browser an opportunity to start reading before revoking.
  window.setTimeout(() => URL.revokeObjectURL(objectUrl), 0);
}
