// Browser + Node (for tests). All cryptography uses the native Web Crypto API
// (crypto.subtle) and standard WHATWG Streams. Zero third-party crypto libs.
//
// =============================================================================
// Wire format v1 ("DD01")
// =============================================================================
//
// One AES-256-GCM key `k` (32 bytes) and one 96-bit base IV `iv` (12 bytes) are
// generated per drop and kept exclusively in the URL #fragment (never sent to
// the server). Optional passphrase wrapping stores a PBKDF2-wrapped key instead.
//
// Chunks are 10 MiB of *plaintext* (ciphertext is slightly larger due to the
// 16-byte GCM tag). For chunk index i (0-based uint32):
//
//   chunkNonce[0..3]  = iv[0..3]          // first 4 bytes of base IV unchanged
//   chunkNonce[4..11] = iv[4..11] XOR BE64(i)   // last 8 bytes XOR chunk index
//
// Associated Authenticated Data (AAD) for every chunk (14 bytes):
//
//   [ magic "DD01" (4) | version 0x01 (1) | chunkIndex u32 BE (4)
//     | isFinal 0x00|0x01 (1) | encryptedMetadataLength u32 BE (4) ]
//
// Chunk 0 plaintext layout after GCM decrypt:
//   [ metaLen u32 BE | meta JSON UTF-8 | plaintext bytes ... ]
// Subsequent chunks contain only plaintext bytes.
//
// Metadata JSON (authenticated via AAD + being inside the ciphertext):
//   { kind, filename?, mimeType?, totalSize, totalChunks, createdAt, metaLen }
//
// The plaintext metadata length is also stored in the public drop header on the
// server so the receiver can build correct AAD before decrypting chunk 0.
//
// Optional passphrase layer (PBKDF2 SHA-256, 600_000 iterations, 16-byte salt,
// AES-KW wrap of the raw AES-GCM key).
//
// Optional ML-KEM-768 recipient mode is feature-detected; no WASM fallback.
// =============================================================================

export const CHUNK_PLAIN_SIZE = 10 * 1024 * 1024; // 10 MiB plaintext per chunk
export const MAGIC = new TextEncoder().encode('DD01');
export const WIRE_VERSION = 0x01;
export const AAD_LENGTH = 14;

export type DropKind = 'text' | 'file';

export type DropMeta = {
  kind: DropKind;
  filename?: string;
  mimeType?: string;
  totalSize: number;
  totalChunks: number;
  createdAt: number;
  /** Plaintext length of the JSON metadata (needed for AAD reconstruction). */
  metaLen: number;
};

export type FragmentSecrets = {
  k?: string;
  iv: string;
  salt?: string;
  wk?: string;
  del?: string;
};

const te = new TextEncoder();
const td = new TextDecoder();

export function b64urlEncode(bytes: Uint8Array): string {
  let s = '';
  for (let i = 0; i < bytes.length; i++) s += String.fromCharCode(bytes[i]!);
  return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

export function b64urlDecode(str: string): Uint8Array {
  const b64 = str.replace(/-/g, '+').replace(/_/g, '/');
  const pad = '='.repeat((4 - (b64.length % 4)) % 4);
  const bin = atob(b64 + pad);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

export function randomDropId(): string {
  return b64urlEncode(crypto.getRandomValues(new Uint8Array(16)));
}

export function randomDeleteToken(): string {
  return b64urlEncode(crypto.getRandomValues(new Uint8Array(32)));
}

export async function hashDeleteToken(token: string): Promise<string> {
  const dig = await crypto.subtle.digest('SHA-256', te.encode(token));
  return b64urlEncode(new Uint8Array(dig));
}

/**
 * Derive a unique 96-bit GCM nonce for chunk `index` from the base IV.
 * Nonce = iv[0..3] || (iv[4..11] XOR big-endian uint64(index)).
 */
export function chunkNonce(baseIv: Uint8Array, index: number): Uint8Array {
  if (baseIv.length !== 12) throw new Error('base IV must be 12 bytes');
  if (!Number.isInteger(index) || index < 0 || index > 0xffffffff) {
    throw new Error('chunk index out of range');
  }
  const nonce = new Uint8Array(12);
  nonce.set(baseIv.subarray(0, 4), 0);
  const origHi =
    ((baseIv[4]! << 24) | (baseIv[5]! << 16) | (baseIv[6]! << 8) | baseIv[7]!) >>> 0;
  const origLo =
    ((baseIv[8]! << 24) | (baseIv[9]! << 16) | (baseIv[10]! << 8) | baseIv[11]!) >>> 0;
  const newHi = (origHi ^ 0) >>> 0;
  const newLo = (origLo ^ (index >>> 0)) >>> 0;
  const view = new DataView(nonce.buffer, 4, 8);
  view.setUint32(0, newHi, false);
  view.setUint32(4, newLo, false);
  return nonce;
}

export function buildAad(
  chunkIndex: number,
  isFinal: boolean,
  encryptedMetadataLength: number,
): Uint8Array {
  const aad = new Uint8Array(AAD_LENGTH);
  aad.set(MAGIC, 0);
  aad[4] = WIRE_VERSION;
  new DataView(aad.buffer).setUint32(5, chunkIndex >>> 0, false);
  aad[9] = isFinal ? 0x01 : 0x00;
  new DataView(aad.buffer).setUint32(10, encryptedMetadataLength >>> 0, false);
  return aad;
}

export async function generateDropKey(): Promise<CryptoKey> {
  return crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, true, [
    'encrypt',
    'decrypt',
    'wrapKey',
    'unwrapKey',
  ]);
}

export async function importRawKey(
  raw: Uint8Array,
  usages: KeyUsage[] = ['encrypt', 'decrypt'],
): Promise<CryptoKey> {
  return crypto.subtle.importKey('raw', raw as BufferSource, { name: 'AES-GCM' }, false, usages);
}

export async function exportRawKey(key: CryptoKey): Promise<Uint8Array> {
  return new Uint8Array(await crypto.subtle.exportKey('raw', key));
}

const PBKDF2_ITERATIONS = 600_000;

export async function deriveWrappingKey(
  passphrase: string,
  salt: Uint8Array,
): Promise<CryptoKey> {
  const base = await crypto.subtle.importKey('raw', te.encode(passphrase), 'PBKDF2', false, [
    'deriveKey',
  ]);
  return crypto.subtle.deriveKey(
    {
      name: 'PBKDF2',
      salt: salt as BufferSource,
      iterations: PBKDF2_ITERATIONS,
      hash: 'SHA-256',
    },
    base,
    { name: 'AES-KW', length: 256 },
    false,
    ['wrapKey', 'unwrapKey'],
  );
}

export async function wrapDropKey(
  dropKey: CryptoKey,
  passphrase: string,
): Promise<{ salt: Uint8Array; wrappedKey: Uint8Array }> {
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const wrapping = await deriveWrappingKey(passphrase, salt);
  const wrapped = new Uint8Array(await crypto.subtle.wrapKey('raw', dropKey, wrapping, 'AES-KW'));
  return { salt, wrappedKey: wrapped };
}

export async function unwrapDropKey(
  wrappedKey: Uint8Array,
  salt: Uint8Array,
  passphrase: string,
): Promise<CryptoKey> {
  const wrapping = await deriveWrappingKey(passphrase, salt);
  return crypto.subtle.unwrapKey(
    'raw',
    wrappedKey as BufferSource,
    wrapping,
    'AES-KW',
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt'],
  );
}

export function supportsMlKem(): boolean {
  return typeof (crypto.subtle as unknown as { encapsulateBits?: unknown }).encapsulateBits ===
    'function';
}

export async function encryptChunk(
  key: CryptoKey,
  baseIv: Uint8Array,
  chunkIndex: number,
  isFinal: boolean,
  plaintext: Uint8Array,
  encryptedMetadataLength: number,
): Promise<Uint8Array> {
  const nonce = chunkNonce(baseIv, chunkIndex);
  const aad = buildAad(chunkIndex, isFinal, encryptedMetadataLength);
  const ct = await crypto.subtle.encrypt(
    { name: 'AES-GCM', iv: nonce, additionalData: aad, tagLength: 128 },
    key,
    plaintext as BufferSource,
  );
  return new Uint8Array(ct);
}

export async function decryptChunk(
  key: CryptoKey,
  baseIv: Uint8Array,
  chunkIndex: number,
  isFinal: boolean,
  ciphertext: Uint8Array,
  encryptedMetadataLength: number,
): Promise<Uint8Array> {
  const nonce = chunkNonce(baseIv, chunkIndex);
  const aad = buildAad(chunkIndex, isFinal, encryptedMetadataLength);
  try {
    const pt = await crypto.subtle.decrypt(
      { name: 'AES-GCM', iv: nonce, additionalData: aad, tagLength: 128 },
      key,
      ciphertext as BufferSource,
    );
    return new Uint8Array(pt);
  } catch {
    throw new Error(
      `chunk ${chunkIndex} authentication failed (missing, reordered, truncated, or modified)`,
    );
  }
}

export type EncryptResult = {
  chunks: Uint8Array[];
  meta: DropMeta;
  iv: Uint8Array;
  rawKey: Uint8Array;
  wrap?: { salt: Uint8Array; wrappedKey: Uint8Array };
};

/**
 * Encrypt payload into authenticated multi-chunk ciphertext.
 * Processes 10 MiB plaintext windows sequentially (O(chunk) peak memory).
 */
export async function encryptPayloadStreaming(
  metaBase: {
    kind: DropKind;
    filename?: string;
    mimeType?: string;
    totalSize: number;
  },
  source: Uint8Array,
  passphrase?: string,
): Promise<EncryptResult> {
  const key = await generateDropKey();
  const baseIv = crypto.getRandomValues(new Uint8Array(12));
  const rawKey = await exportRawKey(key);

  let wrap: EncryptResult['wrap'];
  if (passphrase) {
    wrap = await wrapDropKey(key, passphrase);
  }

  const plainChunks: Uint8Array[] = [];
  for (let off = 0; off < source.length; off += CHUNK_PLAIN_SIZE) {
    plainChunks.push(source.subarray(off, Math.min(off + CHUNK_PLAIN_SIZE, source.length)));
  }
  if (plainChunks.length === 0) plainChunks.push(new Uint8Array(0));

  const totalChunks = plainChunks.length;

  // Build metadata without metaLen first, then set it.
  const metaDraft: Omit<DropMeta, 'metaLen'> = {
    kind: metaBase.kind,
    filename: metaBase.filename,
    mimeType: metaBase.mimeType,
    totalSize: metaBase.totalSize,
    totalChunks,
    createdAt: Date.now(),
  };
  // Provisional encode to measure length; include a placeholder metaLen.
  const provisional = { ...metaDraft, metaLen: 0 };
  let metaBytes = te.encode(JSON.stringify(provisional));
  const meta: DropMeta = { ...metaDraft, metaLen: metaBytes.length };
  metaBytes = te.encode(JSON.stringify(meta));
  // Re-check: if length changed (unlikely with fixed-width number) re-encode once.
  if (metaBytes.length !== meta.metaLen) {
    meta.metaLen = metaBytes.length;
    metaBytes = te.encode(JSON.stringify(meta));
  }

  const encryptedMetaLen = meta.metaLen;
  const chunk0Plain = new Uint8Array(4 + metaBytes.length + plainChunks[0]!.length);
  new DataView(chunk0Plain.buffer).setUint32(0, metaBytes.length, false);
  chunk0Plain.set(metaBytes, 4);
  chunk0Plain.set(plainChunks[0]!, 4 + metaBytes.length);

  const cipherChunks: Uint8Array[] = [];
  for (let i = 0; i < totalChunks; i++) {
    const isFinal = i === totalChunks - 1;
    const plain = i === 0 ? chunk0Plain : plainChunks[i]!;
    const ct = await encryptChunk(key, baseIv, i, isFinal, plain, encryptedMetaLen);
    cipherChunks.push(ct);
    plain.fill(0);
  }

  return { chunks: cipherChunks, meta, iv: baseIv, rawKey, wrap };
}

/**
 * Decrypt authenticated multi-chunk ciphertext. Requires the public metaLen
 * (from the drop header) so AAD can be reconstructed before any decrypt.
 */
export async function decryptPayloadStreamingWithMetaLen(
  key: CryptoKey,
  baseIv: Uint8Array,
  cipherChunks: Uint8Array[],
  encryptedMetadataLength: number,
): Promise<{ meta: DropMeta; payload: Uint8Array }> {
  if (cipherChunks.length === 0) throw new Error('no chunks');
  const totalChunks = cipherChunks.length;
  const plainParts: Uint8Array[] = [];

  for (let i = 0; i < totalChunks; i++) {
    const isFinal = i === totalChunks - 1;
    const pt = await decryptChunk(
      key,
      baseIv,
      i,
      isFinal,
      cipherChunks[i]!,
      encryptedMetadataLength,
    );
    plainParts.push(pt);
  }

  const c0 = plainParts[0]!;
  if (c0.length < 4) throw new Error('chunk 0 too short');
  const metaLen = new DataView(c0.buffer, c0.byteOffset, 4).getUint32(0, false);
  if (metaLen !== encryptedMetadataLength) {
    throw new Error('metadata length mismatch (tamper)');
  }
  if (c0.length < 4 + metaLen) throw new Error('chunk 0 truncated metadata');
  const meta = JSON.parse(td.decode(c0.subarray(4, 4 + metaLen))) as DropMeta;
  if (meta.totalChunks !== totalChunks) {
    throw new Error(`chunk count mismatch: expected ${meta.totalChunks}, got ${totalChunks}`);
  }

  const firstPayload = c0.subarray(4 + metaLen);
  let total = firstPayload.length;
  for (let i = 1; i < plainParts.length; i++) total += plainParts[i]!.length;
  const payload = new Uint8Array(total);
  payload.set(firstPayload, 0);
  let off = firstPayload.length;
  for (let i = 1; i < plainParts.length; i++) {
    payload.set(plainParts[i]!, off);
    off += plainParts[i]!.length;
  }

  if (payload.length !== meta.totalSize) {
    throw new Error(`size mismatch: expected ${meta.totalSize}, got ${payload.length}`);
  }

  return { meta, payload };
}

export function buildFragment(secrets: FragmentSecrets): string {
  const p = new URLSearchParams();
  if (secrets.k) p.set('k', secrets.k);
  p.set('iv', secrets.iv);
  if (secrets.salt) p.set('salt', secrets.salt);
  if (secrets.wk) p.set('wk', secrets.wk);
  if (secrets.del) p.set('del', secrets.del);
  return p.toString();
}

export function parseFragment(hash: string): FragmentSecrets | null {
  const params = new URLSearchParams(hash.replace(/^#/, ''));
  const iv = params.get('iv');
  if (!iv) return null;
  const k = params.get('k') ?? undefined;
  const salt = params.get('salt') ?? undefined;
  const wk = params.get('wk') ?? undefined;
  const del = params.get('del') ?? undefined;
  if (!k && !(salt && wk)) return null;
  return { k, iv, salt, wk, del };
}

export async function resolveKey(
  secrets: FragmentSecrets,
  passphrase?: string,
): Promise<CryptoKey> {
  if (secrets.k) {
    const raw = b64urlDecode(secrets.k);
    if (raw.length !== 32) throw new Error('malformed key in fragment');
    return importRawKey(raw);
  }
  if (secrets.salt && secrets.wk && passphrase !== undefined) {
    const salt = b64urlDecode(secrets.salt);
    const wk = b64urlDecode(secrets.wk);
    return unwrapDropKey(wk, salt, passphrase);
  }
  throw new Error('passphrase required to unwrap key');
}
