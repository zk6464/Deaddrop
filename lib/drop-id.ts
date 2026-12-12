// Shared between client and server. A drop ID is 128 random bits, base64url.
// R2 object keys are derived from it deterministically, so the server never
// trusts a client-supplied key or URL (no path tricks, no cross-object access).

export const DROP_PREFIX = 'drops/';
export const LOCK_PREFIX = 'locks/';

const ID_RE = /^[A-Za-z0-9_-]{22}$/;

export function isValidDropId(id: string): boolean {
  return ID_RE.test(id);
}

export function dropPathname(id: string): string {
  return `${DROP_PREFIX}${id}.bin`;
}

export function lockPathname(id: string): string {
  return `${LOCK_PREFIX}${id}`;
}

/** Password verifier record. Lives next to the drop so the same R2 lifecycle
 *  rule expires it. */
export function authPathname(id: string): string {
  return `${DROP_PREFIX}${id}.auth`;
}

/** One marker per password attempt (n = 1..MAX_ATTEMPTS). */
export function attemptPathname(id: string, n: number): string {
  return `${LOCK_PREFIX}${id}.a${n}`;
}

/** Accepts a drop key (`drops/<id>.bin`) or a bare drop ID and returns the ID. */
export function dropIdFromPathOrUrl(value: string): string | null {
  if (isValidDropId(value)) return value;
  const m = /^drops\/([A-Za-z0-9_-]{22})\.bin$/.exec(value);
  return m ? m[1] : null;
}
