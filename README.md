# DeadDrop

Encrypted, burn-after-reading file and text sharing.

**Live instance: [zkdd.net](https://zkdd.net)**

Files are encrypted in your browser before upload, so the server only ever sees ciphertext. The decryption key lives in the link's `#fragment` and is never sent to the server. Each drop can be opened once, then it's deleted. Unopened drops expire after about 24 hours.

## Features

- **End-to-end encrypted.** AES-256-GCM via the native Web Crypto API. Filenames and file types are encrypted too.
- **Burn after reading.** An atomic lock guarantees only one successful read, then the file is deleted.
- **Key never hits the server.** The key is in the URL fragment, which browsers don't send over the network.
- **Link-preview safe.** Nothing is fetched until the recipient clicks, so chat apps can't burn a drop by unfurling the link.
- **Auto-expiry.** An R2 lifecycle rule deletes drops after 1 day.
- **No database.** Just Next.js on Cloudflare Workers and a private R2 bucket.

## How it works

1. The browser generates a random key and IV, encrypts the payload, and uploads only the ciphertext to a private R2 bucket. Drops over 10 MiB go up in 10 MiB chunks.
2. You share a link: `/d/<id>#k=<key>&iv=<iv>`.
3. The recipient clicks **Decrypt & Purge**. The server takes an atomic lock, streams the ciphertext once, and deletes it.
4. Decryption happens locally in the recipient's browser.

## Notes

- Anyone with the full link can open the drop once, so share it over a channel you trust.
- A wrong key or altered link fails decryption, and the server copy is already gone by then.
- The server can see approximate payload size, timestamps and client IPs, but never contents, filenames or keys.
- As with any web-based E2EE tool, you trust the JavaScript the server delivers.
- Uploads are capped at 100 MB because files are held in browser memory during encryption and decryption.
- zkdd.net is rate limited to 50 requests per 10 seconds per client at the Cloudflare edge.
