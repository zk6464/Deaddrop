// Shared between client and server. A drop ID is 128 random bits, base64url.
// R2 object keys are derived deterministically so the server never trusts a
// client-supplied path.

export const DROP_PREFIX = 'drops/';
export const LOCK_PREFIX = 'locks/';

const ID_RE = /^[A-Za-z0-9_-]{22}$/;

export function isValidDropId(id: string): boolean {
  return ID_RE.test(id);
}

/** Single-object legacy path (still used for small drops stored as one blob). */
export function dropPathname(id: string): string {
  return `${DROP_PREFIX}${id}.bin`;
}

/** Indexed chunk object under a drop prefix (multi-chunk wire format). */
export function chunkPathname(id: string, index: number): string {
  return `${DROP_PREFIX}${id}/${index}.bin`;
}

/** Public header object (metaLen, totalChunks, deleteTokenHash, state). */
export function headerPathname(id: string): string {
  return `${DROP_PREFIX}${id}/header.json`;
}

export function lockPathname(id: string): string {
  return `${LOCK_PREFIX}${id}`;
}

export function dropIdFromPathOrUrl(value: string): string | null {
  if (isValidDropId(value)) return value;
  const m = /^drops\/([A-Za-z0-9_-]{22})(?:\.bin|\/)/.exec(value);
  return m ? m[1]! : null;
}
