# DeadDrop

Encrypted, burn-after-reading file and text sharing.

**Live instance: [zkdd.net](https://zkdd.net)**

Files are encrypted in your browser before upload, so the server only ever sees ciphertext. The decryption key lives in the link's `#fragment` and is never sent to the server. Each drop can be opened once, then it's deleted. Unopened drops expire after 24 hours.

## Features

- **End-to-end encrypted.** AES-256-GCM via the native Web Crypto API. Filenames and file types are encrypted too.
- **Burn after reading.** An atomic lock guarantees only one successful read, then the file is deleted.
- **Key never hits the server.** The key is in the URL fragment, which browsers don't send over the network.
- **Link-preview safe.** Nothing is fetched until the recipient clicks, so chat apps can't burn a drop by unfurling the link.
- **Auto-expiry.** An R2 object lifecycle rule deletes anything older than 1 day. No cron job.
- **No database.** Just Next.js on Cloudflare Workers and a private R2 bucket. No egress fees.

## How it works

1. The browser generates a random key and IV, encrypts the payload, and uploads only the ciphertext to a private R2 bucket. Drops over 10 MiB go up in 10 MiB chunks (R2 multipart upload).
2. You share a link: `/d/<id>#k=<key>&iv=<iv>`.
3. The recipient clicks **Decrypt & Purge**. The server takes an atomic lock (an R2 write with `If-None-Match: *`), streams the ciphertext once, and deletes it.
4. Decryption happens locally in the recipient's browser.

## Notes

- Anyone with the full link can open the drop once, so share it over a channel you trust.
- As with any web-based E2EE tool, you trust the JavaScript the server delivers. A strict CSP is set to limit third-party script access.
- Files are held in browser memory while being encrypted and decrypted, which is why uploads are capped at 100 MB by default.
- There's no rate limiting yet, so anyone can upload within the size cap. If you self-host a public instance, consider adding limits or a bot check in `app/api/upload/route.ts`.

## Self-hosting (Cloudflare Workers + R2)

1. Create an R2 bucket named `deaddrop`. The name must match `bucket_name` in `wrangler.jsonc`.
2. On that bucket, add an object lifecycle rule: delete uploaded objects after **1 day**, with no prefix so it covers the whole bucket.
3. Workers & Pages → Create → Import a repository → pick this repo.
   - Build command: `npx opennextjs-cloudflare build`
   - Deploy command: `npx opennextjs-cloudflare deploy`
   - The Worker name must match `name` in `wrangler.jsonc` (`deaddrop`).
4. Attach your domain under the Worker's Settings → Domains & Routes → Add → Custom domain.

The R2 binding (`BUCKET`) and `MAX_UPLOAD_MB` (default `100`) are configured in `wrangler.jsonc`.

Local development:

```bash
npm install
npm run dev       # next dev with a local simulated R2 bucket
npm run preview   # builds and runs the real Worker locally
```

After changing `wrangler.jsonc`, run `npm run cf-typegen` to refresh `cloudflare-env.d.ts`.
