// Browser-only. Optional password protection with a zero-knowledge proof of
// knowledge. The password never leaves this module, let alone the browser.
//
//   linkKey  = 32 random bytes, lives only in the URL #fragment (as before)
//   stretched = Argon2id(password, salt = HKDF(linkKey, "salt"))
//   encKey   = HKDF(linkKey || stretched, "enc")    AES-256-GCM key for the payload
//   authSeed = HKDF(linkKey || stretched, "auth")   Ed25519 private key
//   token    = HKDF(linkKey, "link")                shows the caller holds the link
//
// The server stores only the Ed25519 PUBLIC key and SHA-256(token). To claim the
// drop, the recipient signs a fresh server challenge. An Ed25519 signature is a
// Schnorr proof of knowledge of the private key, so the server is convinced the
// caller knows the password without learning anything about it.
//
// Because linkKey is mixed into everything and never reaches the server, the
// stored public key can't be used to test password guesses offline: a guesser
// would also need the 256-bit linkKey. And because encKey depends on the
// password, the link alone can't decrypt, even if the server skipped the check.
//
// @noble is used (not crypto.subtle) for Argon2id, which Web Crypto lacks, and
// for Ed25519, so older browsers work too. Both are small pure-JS libraries, so
// the CSP needs no 'wasm-unsafe-eval'.

import { ed25519 } from '@noble/curves/ed25519.js';
import { argon2idAsync } from '@noble/hashes/argon2.js';
import { claimMessage } from './auth';
import { b64urlEncode } from './encoding';

// Version 1 parameters, selected by `p=1` in the link fragment. Changing any of
// these breaks existing links, so add a `p=2` instead.
// 64 MiB / 3 passes is the memory-hard setting from RFC 9106 (with p=1, since
// JavaScript runs the lanes one after another anyway).
const ARGON2_V1 = { m: 64 * 1024, t: 3, p: 1, dkLen: 32 } as const;

const enc = new TextEncoder();

async function hkdf(ikm: Uint8Array<ArrayBuffer>, label: string): Promise<Uint8Array<ArrayBuffer>> {
  const base = await crypto.subtle.importKey('raw', ikm, 'HKDF', false, ['deriveBits']);
  const bits = await crypto.subtle.deriveBits(
    { name: 'HKDF', hash: 'SHA-256', salt: new Uint8Array(0), info: enc.encode(`deaddrop/v1/${label}`) },
    base,
    256,
  );
  return new Uint8Array(bits);
}

export type PasswordKeys = {
  /** AES-256-GCM key for the payload. Non-extractable. */
  encryptionKey: CryptoKey;
  /** What the server stores when the drop is created. Contains no secrets. */
  registration: { publicKey: string; tokenHash: string };
  /** Sent with claim requests so only link holders can spend password attempts. */
  token: string;
  /** Proves knowledge of the password by signing the server's challenge. */
  prove: (dropId: string, challenge: string) => string;
  /** Best-effort scrub of the private key once it's no longer needed. */
  destroy: () => void;
};

export async function derivePasswordKeys(
  password: string,
  linkKey: Uint8Array<ArrayBuffer>,
  onProgress?: (pct: number) => void,
): Promise<PasswordKeys> {
  // NFKC: the same password typed on different keyboards yields the same bytes.
  const pw = enc.encode(password.normalize('NFKC'));
  const salt = await hkdf(linkKey, 'salt');
  const stretched = await argon2idAsync(pw, salt, {
    ...ARGON2_V1,
    asyncTick: 30, // yield to the UI so the progress readout keeps painting
    onProgress: onProgress && ((f: number) => onProgress(Math.round(f * 100))),
  });

  const ikm = new Uint8Array(64);
  ikm.set(linkKey, 0);
  ikm.set(stretched, 32);

  const rawEncKey = await hkdf(ikm, 'enc');
  const authSeed = await hkdf(ikm, 'auth');
  const token = await hkdf(linkKey, 'link');
  const encryptionKey = await crypto.subtle.importKey('raw', rawEncKey, { name: 'AES-GCM' }, false, [
    'encrypt',
    'decrypt',
  ]);
  const tokenHash = new Uint8Array(await crypto.subtle.digest('SHA-256', token));
  const publicKey = ed25519.getPublicKey(authSeed);

  pw.fill(0);
  stretched.fill(0);
  ikm.fill(0);
  rawEncKey.fill(0);

  return {
    encryptionKey,
    registration: { publicKey: b64urlEncode(publicKey), tokenHash: b64urlEncode(tokenHash) },
    token: b64urlEncode(token),
    prove: (dropId, challenge) => b64urlEncode(ed25519.sign(claimMessage(dropId, challenge), authSeed)),
    destroy: () => authSeed.fill(0),
  };
}
