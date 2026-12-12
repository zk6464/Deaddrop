import { b64urlDecode, b64urlEncode } from '@/lib/encoding';
import { CHALLENGE_TTL_SECONDS, claimMessage, MAX_ATTEMPTS } from '@/lib/auth';
import { attemptPathname, authPathname, dropPathname, lockPathname } from '@/lib/drop-id';
import { createOnly } from '@/lib/r2';

// Server-only: the verifier side of the password proof. Everything here is
// native Web Crypto, and nothing here ever sees a password or a key that could
// decrypt a drop.

const enc = new TextEncoder();

export type AuthRecord = {
  v: 1;
  publicKey: string; // Ed25519, base64url
  tokenHash: string; // SHA-256 of the link token, base64url
  challengeKey: string; // random server-side HMAC key for this drop's challenges
};

export async function loadAuthRecord(bucket: R2Bucket, id: string): Promise<AuthRecord | null> {
  const obj = await bucket.get(authPathname(id));
  return obj ? obj.json<AuthRecord>() : null;
}

/** True if `value` is base64url for exactly `length` bytes. */
export function isB64urlOfLength(value: unknown, length: number): value is string {
  return (
    typeof value === 'string' &&
    value.length === Math.ceil((length * 4) / 3) &&
    /^[A-Za-z0-9_-]+$/.test(value)
  );
}

export async function tokenMatches(record: AuthRecord, token: unknown): Promise<boolean> {
  if (!isB64urlOfLength(token, 32)) return false;
  // Comparing hashes: timing reveals nothing useful about the token itself.
  const digest = await crypto.subtle.digest('SHA-256', b64urlDecode(token));
  return b64urlEncode(new Uint8Array(digest)) === record.tokenHash;
}

function hmacKey(record: AuthRecord) {
  return crypto.subtle.importKey(
    'raw',
    b64urlDecode(record.challengeKey),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign', 'verify'],
  );
}

/** Stateless, expiring challenge: `<expiry>.<HMAC(id, expiry)>`. */
export async function issueChallenge(record: AuthRecord, id: string): Promise<string> {
  const exp = Math.floor(Date.now() / 1000) + CHALLENGE_TTL_SECONDS;
  const mac = await crypto.subtle.sign('HMAC', await hmacKey(record), enc.encode(`${id}.${exp}`));
  return `${exp}.${b64urlEncode(new Uint8Array(mac))}`;
}

export async function challengeIsValid(record: AuthRecord, id: string, challenge: unknown): Promise<boolean> {
  if (typeof challenge !== 'string') return false;
  const m = /^(\d{1,12})\.([A-Za-z0-9_-]{43})$/.exec(challenge);
  if (!m || Number(m[1]) < Date.now() / 1000) return false;
  return crypto.subtle.verify('HMAC', await hmacKey(record), b64urlDecode(m[2]), enc.encode(`${id}.${m[1]}`));
}

export async function proofIsValid(
  record: AuthRecord,
  id: string,
  challenge: string,
  signature: unknown,
): Promise<boolean> {
  if (!isB64urlOfLength(signature, 64)) return false;
  try {
    const key = await crypto.subtle.importKey('raw', b64urlDecode(record.publicKey), { name: 'Ed25519' }, false, [
      'verify',
    ]);
    return await crypto.subtle.verify('Ed25519', key, b64urlDecode(signature), claimMessage(id, challenge));
  } catch {
    return false; // malformed public key or signature
  }
}

/**
 * Takes one of the MAX_ATTEMPTS slots and returns its number, or null if none
 * are left. Each slot is a create-only object, so R2 guarantees that parallel
 * requests can never get more than MAX_ATTEMPTS guesses between them. The slot
 * is taken BEFORE the proof is checked.
 */
export async function reserveAttempt(bucket: R2Bucket, id: string): Promise<number | null> {
  for (let n = 1; n <= MAX_ATTEMPTS; n++) {
    if (await bucket.put(attemptPathname(id, n), '1', { onlyIf: createOnly() })) return n;
  }
  return null;
}

/** Too many wrong passwords: purge the drop. The claim lock keeps it dead. */
export async function destroyDrop(bucket: R2Bucket, id: string): Promise<void> {
  await bucket.put(lockPathname(id), '1');
  await bucket.delete([dropPathname(id), authPathname(id)]);
}
