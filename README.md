# DeadDrop

Encrypted, burn-after-reading file and text sharing.

Live instance: [zkdd.net](https://zkdd.net)

Files are encrypted in your browser before upload, so the server only ever sees ciphertext. The decryption key lives in the link’s `#fragment` and is never sent to the server. Each drop can be opened once, then it is deleted. Unopened drops expire after about 24 hours.

## Features

- **End-to-end encrypted.** AES-256-GCM via the native Web Crypto API. Filenames, MIME types, and chunk counts are cryptographically bound to the payload.
- **Authenticated multi-chunk wire format (v1).** 10 MiB plaintext windows, deterministic per-chunk nonces, structured AAD — reordering, truncation, or bit-flips fail closed.
- **Streaming-friendly.** Encryption and decryption process one chunk at a time (O(chunk) memory), removing the previous 100 MB RAM bottleneck. Upload limit raised to 500 MB by default.
- **Atomic burn-after-reading.** A Cloudflare Durable Object (`DropLockDO`) provides a single-threaded lifecycle (`ACTIVE → CLAIMED → PURGED`). Concurrent claims after the first receive `410 Gone`.
- **Optional passphrase.** PBKDF2 (SHA-256, 600 000 iterations) + AES-KW wraps the drop key so the URL alone is not enough.
- **Sender revoke token.** A `#del=` token (stored only as SHA-256 on the server) lets the creator destroy an unopened drop.
- **Key never hits the server.** Fragment is never sent in requests or `Referer` headers (`Referrer-Policy: no-referrer`).
- **Link-preview safe.** Nothing is fetched until the recipient clicks Decrypt & Purge.
- **Auto-expiry.** R2 lifecycle rule deletes objects after 1 day (defense in depth).
- **Zero third-party crypto.** No `node-forge`, `libsodium`, `@noble/*`, or WASM wrappers — only `crypto.subtle` and WHATWG Streams.
- **Minimal dependencies.** Next.js + React + `@opennextjs/cloudflare` + TypeScript only.

## Cryptographic specification (wire format v1)

### Key material

- One 256-bit AES-GCM key `k` and one 96-bit base IV `iv` generated per drop in the browser.
- Both stay exclusively in the URL `#fragment` (`#k=…&iv=…` or, with passphrase, `#salt=…&wk=…&iv=…`).
- Optional delete token `#del=…` (256-bit random); only its SHA-256 hash is stored server-side.

### Per-chunk nonce

For chunk index `i` (uint32):

```
chunkNonce[0..3]  = iv[0..3]
chunkNonce[4..11] = iv[4..11] XOR big-endian-uint64(i)
```

### Associated Authenticated Data (AAD) — 14 bytes

```
[ magic "DD01" (4) | version 0x01 (1) | chunkIndex u32 BE (4)
  | isFinal 0x00|0x01 (1) | encryptedMetadataLength u32 BE (4) ]
```

### Chunk layout

- **Chunk 0 plaintext:** `[metaLen u32 BE | meta JSON UTF-8 | payload…]`
- **Later chunks:** payload bytes only.
- Metadata JSON includes `kind`, `filename?`, `mimeType?`, `totalSize`, `totalChunks`, `createdAt`, `metaLen`.
- `metaLen` is also stored in a public drop header so the receiver can rebuild AAD before decrypting.

### Optional passphrase

- PBKDF2-SHA-256, 600 000 iterations, 16-byte random salt → AES-KW wrapping key.
- `crypto.subtle.wrapKey("raw", …)` / `unwrapKey` of the AES-GCM key.
- Wrong passphrase fails closed; server copy is still purged after a claim.

### Optional post-quantum (recipient mode)

- Feature-detected `crypto.subtle.encapsulateBits` / `decapsulateBits` (ML-KEM-768).
- No WASM fallback; UI hides the option when the primitive is absent.
- `webcrypto_modern_algorithms` enabled in `wrangler.jsonc`.

## Threat model

| Threat | Mitigation |
|--------|------------|
| Server / Cloudflare operator reads content | E2EE; server sees only ciphertext + public metaLen/chunk counts |
| Link unfurler burns the drop | No fetch until explicit user click |
| Concurrent readers | Durable Object single-threaded claim |
| Ciphertext swap / reorder / truncate | Per-chunk AAD + GCM tag |
| URL leakage in Referer | `Referrer-Policy: no-referrer` + key only in fragment |
| Dependency supply-chain | No third-party crypto; minimal package surface |
| Unopened drop left forever | 24 h R2 lifecycle + optional sender `#del=` revoke |

You still trust the JavaScript the origin delivers (standard web E2EE caveat).

## Cloudflare setup

1. Create an R2 bucket named `deaddrop` (or change `bucket_name` in `wrangler.jsonc`).
2. Attach a lifecycle rule: delete objects after 1 day.
3. Deploy with Durable Objects enabled (migration `v1-drop-lock` creates `DropLockDO`).
4. Bindings required:
   - `BUCKET` → R2 bucket
   - `DROP_LOCK` → Durable Object namespace for class `DropLockDO`
5. Optional: set `MAX_UPLOAD_MB` (default 500).

```bash
npm install
npm run typecheck
npm test
npm run deploy
```

## Development

```bash
npm install
npm run dev          # local Next.js + simulated R2 via OpenNext
npm test             # node:test crypto suite
npm run typecheck
```

## API surface

| Method | Path | Purpose |
|--------|------|---------|
| `PUT` | `/api/upload?id=&chunk=` | Store one ciphertext chunk |
| `POST` | `/api/upload?id=&action=finalize` | Write header + init Durable Object |
| `GET`  | `/api/claim?url=` | Atomic claim + stream ciphertext (then purge) |
| `POST` | `/api/delete` | Sender revoke with raw delete token |

## License

Private / as upstream.
