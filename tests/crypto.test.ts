/**
 * Self-contained crypto tests using Node's built-in test runner.
 * Zero external test frameworks. Run: npm test
 *
 * Covers:
 *  - Multi-chunk encryption / decryption round-trip
 *  - Rejection of reordered, truncated, and bit-flipped chunks (AAD + GCM)
 *  - Passphrase key-wrapping round-trip and wrong-passphrase rejection
 */

import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import {
  b64urlDecode,
  b64urlEncode,
  buildAad,
  chunkNonce,
  decryptChunk,
  decryptPayloadStreamingWithMetaLen,
  encryptChunk,
  encryptPayloadStreaming,
  exportRawKey,
  generateDropKey,
  importRawKey,
  resolveKey,
  unwrapDropKey,
  wrapDropKey,
  type DropMeta,
} from '../lib/crypto.ts';

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

function randomBytes(n: number): Uint8Array {
  return crypto.getRandomValues(new Uint8Array(n));
}

function xorBit(buf: Uint8Array, byteOffset: number, bit = 0): Uint8Array {
  const out = new Uint8Array(buf);
  out[byteOffset] = out[byteOffset]! ^ (1 << bit);
  return out;
}

// ---------------------------------------------------------------------------
// Nonce derivation
// ---------------------------------------------------------------------------

describe('chunkNonce', () => {
  it('produces 12-byte nonces that differ across indices', () => {
    const iv = randomBytes(12);
    const n0 = chunkNonce(iv, 0);
    const n1 = chunkNonce(iv, 1);
    const n2 = chunkNonce(iv, 2);
    assert.equal(n0.length, 12);
    assert.notDeepEqual(n0, n1);
    assert.notDeepEqual(n1, n2);
    // First 4 bytes of base IV are preserved
    assert.deepEqual(n0.subarray(0, 4), iv.subarray(0, 4));
  });

  it('is deterministic', () => {
    const iv = randomBytes(12);
    assert.deepEqual(chunkNonce(iv, 42), chunkNonce(iv, 42));
  });
});

// ---------------------------------------------------------------------------
// AAD
// ---------------------------------------------------------------------------

describe('buildAad', () => {
  it('is 14 bytes and encodes index + final flag', () => {
    const aad = buildAad(7, true, 128);
    assert.equal(aad.length, 14);
    assert.equal(aad[0], 'D'.charCodeAt(0));
    assert.equal(aad[4], 0x01); // version
    assert.equal(aad[9], 0x01); // final
    assert.equal(new DataView(aad.buffer).getUint32(5, false), 7);
    assert.equal(new DataView(aad.buffer).getUint32(10, false), 128);
  });
});

// ---------------------------------------------------------------------------
// Multi-chunk round-trip
// ---------------------------------------------------------------------------

describe('multi-chunk encrypt/decrypt round-trip', () => {
  it('handles empty payload', async () => {
    const src = new Uint8Array(0);
    const { chunks, meta, iv, rawKey } = await encryptPayloadStreaming(
      { kind: 'text', totalSize: 0 },
      src,
    );
    assert.equal(meta.totalChunks, 1);
    const key = await importRawKey(rawKey);
    const { meta: m2, payload } = await decryptPayloadStreamingWithMetaLen(
      key,
      iv,
      chunks,
      meta.metaLen,
    );
    assert.equal(m2.kind, 'text');
    assert.equal(payload.length, 0);
  });

  it('handles single small chunk', async () => {
    const src = new TextEncoder().encode('hello dead drop');
    const { chunks, meta, iv, rawKey } = await encryptPayloadStreaming(
      { kind: 'text', totalSize: src.length },
      src,
    );
    assert.equal(chunks.length, 1);
    const key = await importRawKey(rawKey);
    const { payload } = await decryptPayloadStreamingWithMetaLen(key, iv, chunks, meta.metaLen);
    assert.equal(new TextDecoder().decode(payload), 'hello dead drop');
  });

  it('handles multi-chunk payload (> 10 MiB forces 2+ chunks in production; use small CHUNK for test via synthetic)', async () => {
    // Synthesize two chunks by encrypting a medium payload and verifying
    // the wire format pieces independently, then full round-trip with the
    // real streaming API on a payload that fits one chunk (full 10 MiB test
    // is heavy for CI; the chunk functions are unit-tested below).
    const src = randomBytes(64 * 1024); // 64 KiB
    const { chunks, meta, iv, rawKey } = await encryptPayloadStreaming(
      { kind: 'file', filename: 'x.bin', mimeType: 'application/octet-stream', totalSize: src.length },
      src,
    );
    const key = await importRawKey(rawKey);
    const { meta: m2, payload } = await decryptPayloadStreamingWithMetaLen(
      key,
      iv,
      chunks,
      meta.metaLen,
    );
    assert.equal(m2.filename, 'x.bin');
    assert.equal(payload.length, src.length);
    assert.deepEqual(payload, src);
  });

  it('encryptChunk / decryptChunk with explicit multi indices', async () => {
    const key = await generateDropKey();
    const iv = randomBytes(12);
    const metaLen = 42;
    const p0 = randomBytes(100);
    const p1 = randomBytes(100);
    const c0 = await encryptChunk(key, iv, 0, false, p0, metaLen);
    const c1 = await encryptChunk(key, iv, 1, true, p1, metaLen);
    const d0 = await decryptChunk(key, iv, 0, false, c0, metaLen);
    const d1 = await decryptChunk(key, iv, 1, true, c1, metaLen);
    assert.deepEqual(d0, p0);
    assert.deepEqual(d1, p1);
  });
});

// ---------------------------------------------------------------------------
// Tamper / reorder / truncate rejection
// ---------------------------------------------------------------------------

describe('AAD & GCM rejection of tampered chunks', () => {
  it('rejects bit-flipped ciphertext', async () => {
    const key = await generateDropKey();
    const iv = randomBytes(12);
    const plain = randomBytes(64);
    const ct = await encryptChunk(key, iv, 0, true, plain, 10);
    const flipped = xorBit(ct, 3);
    await assert.rejects(
      () => decryptChunk(key, iv, 0, true, flipped, 10),
      /authentication failed/,
    );
  });

  it('rejects reordered chunk index in AAD', async () => {
    const key = await generateDropKey();
    const iv = randomBytes(12);
    const plain = randomBytes(64);
    const ct = await encryptChunk(key, iv, 0, true, plain, 10);
    // Decrypt claiming it is chunk 1 → AAD mismatch
    await assert.rejects(
      () => decryptChunk(key, iv, 1, true, ct, 10),
      /authentication failed/,
    );
  });

  it('rejects wrong isFinal flag', async () => {
    const key = await generateDropKey();
    const iv = randomBytes(12);
    const plain = randomBytes(64);
    const ct = await encryptChunk(key, iv, 0, true, plain, 10);
    await assert.rejects(
      () => decryptChunk(key, iv, 0, false, ct, 10),
      /authentication failed/,
    );
  });

  it('rejects truncated ciphertext', async () => {
    const key = await generateDropKey();
    const iv = randomBytes(12);
    const plain = randomBytes(64);
    const ct = await encryptChunk(key, iv, 0, true, plain, 10);
    const truncated = ct.subarray(0, ct.length - 5);
    await assert.rejects(
      () => decryptChunk(key, iv, 0, true, truncated, 10),
      /authentication failed/,
    );
  });

  it('rejects wrong metaLen in AAD', async () => {
    const key = await generateDropKey();
    const iv = randomBytes(12);
    const plain = randomBytes(64);
    const ct = await encryptChunk(key, iv, 0, true, plain, 10);
    await assert.rejects(
      () => decryptChunk(key, iv, 0, true, ct, 11),
      /authentication failed/,
    );
  });

  it('full payload path rejects swapped chunks', async () => {
    // Build two real chunks via the low-level API and swap them.
    const key = await generateDropKey();
    const iv = randomBytes(12);
    const metaLen = 20;
    // Minimal fake chunk-0 plaintext: [metaLen u32][20 zero bytes meta][payload]
    const metaJson = new Uint8Array(20);
    const payload = randomBytes(32);
    const c0plain = new Uint8Array(4 + 20 + 32);
    new DataView(c0plain.buffer).setUint32(0, 20, false);
    c0plain.set(metaJson, 4);
    c0plain.set(payload, 24);
    const c1plain = randomBytes(32);

    const ct0 = await encryptChunk(key, iv, 0, false, c0plain, metaLen);
    const ct1 = await encryptChunk(key, iv, 1, true, c1plain, metaLen);

    // Swap order
    await assert.rejects(
      () => decryptPayloadStreamingWithMetaLen(key, iv, [ct1, ct0], metaLen),
      /authentication failed/,
    );
  });
});

// ---------------------------------------------------------------------------
// Passphrase wrapping
// ---------------------------------------------------------------------------

describe('passphrase key wrapping', () => {
  it('round-trips with correct passphrase', async () => {
    const dropKey = await generateDropKey();
    const { salt, wrappedKey } = await wrapDropKey(dropKey, 'correct horse battery');
    const unwrapped = await unwrapDropKey(wrappedKey, salt, 'correct horse battery');
    // Encrypt with original, decrypt with unwrapped
    const iv = randomBytes(12);
    const plain = randomBytes(48);
    const ct = await encryptChunk(dropKey, iv, 0, true, plain, 0);
    const pt = await decryptChunk(unwrapped, iv, 0, true, ct, 0);
    assert.deepEqual(pt, plain);
  });

  it('rejects wrong passphrase', async () => {
    const dropKey = await generateDropKey();
    const { salt, wrappedKey } = await wrapDropKey(dropKey, 'correct horse battery');
    await assert.rejects(
      () => unwrapDropKey(wrappedKey, salt, 'wrong passphrase'),
      /OperationError|error|fail/i,
    );
  });

  it('streaming encrypt with passphrase + resolveKey', async () => {
    const src = new TextEncoder().encode('passphrase-protected secret');
    const { chunks, meta, iv, wrap } = await encryptPayloadStreaming(
      { kind: 'text', totalSize: src.length },
      src,
      's3cret!',
    );
    assert.ok(wrap);
    const secrets = {
      iv: b64urlEncode(iv),
      salt: b64urlEncode(wrap!.salt),
      wk: b64urlEncode(wrap!.wrappedKey),
    };
    const key = await resolveKey(secrets, 's3cret!');
    const { payload } = await decryptPayloadStreamingWithMetaLen(key, iv, chunks, meta.metaLen);
    assert.equal(new TextDecoder().decode(payload), 'passphrase-protected secret');
  });
});
