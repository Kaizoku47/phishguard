// Canonical 8-4-4-4-12 hexadecimal structure only. Version and variant nibbles
// are deliberately unrestricted; the backend decides whether a UUID exists.
export const UUID_PATTERN = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

export function normalizeUuid(value: string): string {
  return value.trim();
}

export function isValidUuid(value: string): boolean {
  return UUID_PATTERN.test(normalizeUuid(value));
}
