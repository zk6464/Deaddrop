DeadDrop

Encrypted, burn-after-reading file and text sharing.

Live instance: zkdd.net

Files are encrypted in your browser before upload, so the server only ever sees ciphertext. The decryption key lives in the link's #fragment and is never sent to the server. Each drop can be opened once, then it's deleted. Unopened drops expire after about 24 hours.

Features
End-to-end encrypted. AES-256-GCM via the native Web Crypto API. Filenames and file types are encrypted too.
Burn after reading. An atomic lock guarantees only one successful read, then the file is deleted.
Key never hits the server. The key is in the URL fragment, which browsers don't send over the network.
Link-preview safe. Nothing is fetched until the recipient clicks, so chat apps can't burn a drop by unfurling the link.
Optional password (zero-knowledge). The recipient proves knowledge of it before any ciphertext is released. See below.
Auto-expiry. An R2 lifecycle rule deletes drops after 1 day.
No database. Just Next.js on Cloudflare Workers and a private R2 bucket.
How it works
The browser generates a random key and IV, encrypts the payload, and uploads only the ciphertext to a private R2 bucket. Drops over 10 MiB go up in 10 MiB chunks.
You share a link: /d/<id>#k=<key>&iv=<iv>.
The recipient clicks Decrypt & Purge. The server takes an atomic lock, streams the ciphertext once, and deletes it.
Decryption happens locally in the recipient's browser.
Password protection
Optional. Without a password, drops work exactly as described above.

With one, the link gains &p=1 and:

The browser stretches the password with Argon2id (64 MiB, 3 passes), salted from the link secret, and combines the result with that secret (HKDF) to get the AES-256-GCM key and an Ed25519 signing key.
Only the Ed25519 public key and a hash of a link token are registered with the server, before the upload.
To open the drop, the recipient's browser derives the same keys and signs a short-lived server challenge (a Schnorr proof of knowledge).
The server releases and burns the ciphertext only if the signature verifies. A wrong password leaves the drop in place. After 10 attempts without success it is destroyed.

What this gives you: the password is never sent. The server's records can't be used to guess it, because testing a guess needs the link secret from the #fragment. Someone who gets the link can only guess online, at most 10 times. Someone who gets the link AND server-side data (the ciphertext or the stored public key), or a captured claim request, can guess offline at Argon2id cost, so use a strong password.

What it doesn't do: protect against a server that delivers malicious JavaScript, or recover a forgotten password.

Code: lib/password.ts (client), lib/auth-server.ts (verifier), app/api/auth, app/api/claim.

Notes
Anyone with the full link (and the password, if set) can open the drop once, so share it over a channel you trust.
A wrong key or altered link fails decryption, and the server copy is already gone by then.
The server never sees contents, filenames or keys. No application logs are kept. Cloudflare may process IP addresses and request metadata at the network edge.
As with any web-based E2EE tool, you trust the JavaScript the server delivers.
Uploads are capped at 100 MB because files are held in browser memory during encryption and decryption.
zkdd.net is rate limited to 50 requests per 10 seconds per client at the Cloudflare edge.
