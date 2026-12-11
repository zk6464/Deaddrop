// Browser-only. All cryptography uses the native Web Crypto API (crypto.subtle).
//
// Plaintext envelope (everything below is encrypted, so the server learns
// nothing but the ciphertext length):
//   [u32 big-endian header length][header JSON (UTF-8)][payload bytes]
//
// The drop ID is bound in as AES-GCM additional authenticated data, so a
// ciphertext can't be silently moved under a different link.

export type DropMeta =
  | { kind: 'text' }
  | { kind: 'file'; name: string; type: string; size: number };

export function b64urlEncode(bytes: Uint8Array): string {
  let s = '';
  for (let i = 0; i < bytes.length; i++) s += String.fromCharCode(bytes[i]);
  return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

export function b64urlDecode(str: string): Uint8Array<ArrayBuffer> {
  const b64 = str.replace(/-/g, '+').replace(/_/g, '/');
  const bin = atob(b64 + '='.repeat((4 - (b64.length % 4)) % 4));
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

export function randomDropId(): string {
  return b64urlEncode(crypto.getRandomValues(new Uint8Array(16))); // 128 bits → 22 chars
}

const enc = new TextEncoder();
const dec = new TextDecoder();

export async function encryptPayload(
  dropId: string,
  meta: DropMeta,
  payload: Uint8Array,
): Promise<{ ciphertext: Uint8Array<ArrayBuffer>; key: string; iv: string }> {
  const key = await crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, true, [
    'encrypt',
    'decrypt',
  ]);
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

  const rawKey = new Uint8Array(await crypto.subtle.exportKey('raw', key));
  return { ciphertext: new Uint8Array(ct), key: b64urlEncode(rawKey), iv: b64urlEncode(iv) };
}

export async function decryptPayload(
  dropId: string,
  ciphertext: ArrayBuffer,
  keyB64: string,
  ivB64: string,
): Promise<{ meta: DropMeta; payload: Uint8Array }> {
  const rawKey = b64urlDecode(keyB64);
  const iv = b64urlDecode(ivB64);
  if (rawKey.length !== 32 || iv.length !== 12) throw new Error('Malformed key or IV in link.');

  const key = await crypto.subtle.importKey('raw', rawKey, { name: 'AES-GCM' }, false, ['decrypt']);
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

/** Parses `#k=...&iv=...` from a location hash. */
export function parseFragment(hash: string): { key: string; iv: string } | null {
  const params = new URLSearchParams(hash.replace(/^#/, ''));
  const key = params.get('k');
  const iv = params.get('iv');
  return key && iv ? { key, iv } : null;
}
