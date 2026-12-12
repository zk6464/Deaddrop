// Browser-only. All cryptography uses the native Web Crypto API (crypto.subtle).
//
// Plaintext envelope (everything below is encrypted, so the server learns
// nothing but the ciphertext length):
//   [u32 big-endian header length][header JSON (UTF-8)][payload bytes]
//
// The drop ID is bound in as AES-GCM additional authenticated data, so a
// ciphertext can't be silently moved under a different link.
//
// Without a password, the key in the link IS the AES key. With one, the AES key
// is derived from that link key AND the password (see lib/password.ts).

import { b64urlDecode, b64urlEncode } from './encoding';
import { derivePasswordKeys, type PasswordKeys } from './password';

export type DropMeta =
  | { kind: 'text' }
  | { kind: 'file'; name: string; type: string; size: number };

export function randomDropId(): string {
  return b64urlEncode(crypto.getRandomValues(new Uint8Array(16))); // 128 bits → 22 chars
}

const enc = new TextEncoder();
const dec = new TextDecoder();

export async function encryptPayload(
  dropId: string,
  meta: DropMeta,
  payload: Uint8Array,
  password?: string,
  onKdfProgress?: (pct: number) => void,
): Promise<{
  ciphertext: Uint8Array<ArrayBuffer>;
  key: string;
  iv: string;
  /** Present only for password drops: what to register with the server. */
  registration?: PasswordKeys['registration'];
}> {
  const linkKey = await crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, true, [
    'encrypt',
    'decrypt',
  ]);
  const rawKey = new Uint8Array(await crypto.subtle.exportKey('raw', linkKey));

  let key = linkKey;
  let registration: PasswordKeys['registration'] | undefined;
  if (password) {
    const derived = await derivePasswordKeys(password, rawKey, onKdfProgress);
    key = derived.encryptionKey;
    registration = derived.registration;
    derived.destroy();
  }
  const iv = crypto.getRandomValues(new Uint8Array(12)); // 96-bit IV, the GCM standard

  const header = enc.encode(JSON.stringify(meta));
  const plain = new Uint8Array(4 + header.length + payload.length);
  new DataView(plain.buffer).setUint32(0, header.length);
  plain.set(header, 4);
  plain.set(payload, 4 + header.length);

  const ct = await crypto.subtle.encrypt(
    { name: 'AES-GCM', iv, additionalData: enc.encode(dropId), tagLength: 128 },
    key,
    plain,
  );
  plain.fill(0); // best-effort scrub of the plaintext copy

  return { ciphertext: new Uint8Array(ct), key: b64urlEncode(rawKey), iv: b64urlEncode(iv), registration };
}

export async function decryptPayload(
  dropId: string,
  ciphertext: ArrayBuffer,
  keyB64: string,
  ivB64: string,
  /** For password drops: the derived key, used instead of the link key. */
  passwordKey?: CryptoKey,
): Promise<{ meta: DropMeta; payload: Uint8Array }> {
  const rawKey = b64urlDecode(keyB64);
  const iv = b64urlDecode(ivB64);
  if (rawKey.length !== 32 || iv.length !== 12) throw new Error('Malformed key or IV in link.');

  const key =
    passwordKey ?? (await crypto.subtle.importKey('raw', rawKey, { name: 'AES-GCM' }, false, ['decrypt']));
  const plain = new Uint8Array(
    await crypto.subtle.decrypt(
      { name: 'AES-GCM', iv, additionalData: enc.encode(dropId), tagLength: 128 },
      key,
      ciphertext,
    ),
  );

  const headerLen = new DataView(plain.buffer).getUint32(0);
  const meta = JSON.parse(dec.decode(plain.subarray(4, 4 + headerLen))) as DropMeta;
  return { meta, payload: plain.subarray(4 + headerLen) };
}

/** Parses `#k=...&iv=...[&p=1]` from a location hash. `p=1` marks a password drop. */
export function parseFragment(hash: string): { key: string; iv: string; protected: boolean } | null {
  const params = new URLSearchParams(hash.replace(/^#/, ''));
  const key = params.get('k');
  const iv = params.get('iv');
  return key && iv ? { key, iv, protected: params.get('p') === '1' } : null;
}
