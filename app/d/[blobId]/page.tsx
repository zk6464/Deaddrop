'use client';

import { use, useEffect, useRef, useState } from 'react';
import { decryptPayload, parseFragment, type DropMeta } from '@/lib/crypto';
import { dropPathname, isValidDropId } from '@/lib/drop-id';
import { b64urlDecode } from '@/lib/encoding';
import { derivePasswordKeys, type PasswordKeys } from '@/lib/password';
import { MAX_ATTEMPTS } from '@/lib/auth';
import { PasswordField } from '@/components/PasswordField';

type State =
  | { s: 'checking' }
  | { s: 'ready'; notice?: string }
  | { s: 'proving'; msg: string; pct: number | null }
  | { s: 'locked' }
  | { s: 'invalid'; why: string }
  | { s: 'loading'; pct: number | null }
  | { s: 'gone' }
  | { s: 'error'; msg: string }
  | { s: 'text'; text: string }
  | { s: 'file'; meta: Extract<DropMeta, { kind: 'file' }>; url: string };

function hasLength(b64url: string, bytes: number) {
  try {
    return b64urlDecode(b64url).length === bytes;
  } catch {
    return false;
  }
}

export default function DropPage({ params }: { params: Promise<{ blobId: string }> }) {
  const { blobId } = use(params);
  const [state, setState] = useState<State>({ s: 'checking' });
  const [copied, setCopied] = useState(false);
  const [password, setPassword] = useState('');
  const [isProtected, setProtected] = useState(false);
  const secret = useRef<ReturnType<typeof parseFragment>>(null);

  // Read the key from the fragment only. Nothing is fetched until the user
  // clicks, so iMessage/Discord/Slack link crawlers can't burn the drop.
  useEffect(() => {
    if (!isValidDropId(blobId)) {
      setState({ s: 'invalid', why: 'malformed drop id.' });
      return;
    }
    const frag = secret.current ?? parseFragment(window.location.hash);
    if (!frag) {
      setState({ s: 'invalid', why: 'missing decryption key (#k=...&iv=...). the URI was truncated.' });
      return;
    }
    // Check the whole link now: a damaged key or IV must never reach the server,
    // or the drop would be burned and then fail to decrypt.
    if (!hasLength(frag.key, 32) || !hasLength(frag.iv, 12)) {
      setState({ s: 'invalid', why: 'damaged key or IV in link. the URI was truncated or altered. copy all of it again.' });
      return;
    }
    secret.current = frag;
    setProtected(frag.protected);
    setState({ s: 'ready' });
  }, [blobId]);

  useEffect(() => () => {
    if (state.s === 'file') URL.revokeObjectURL(state.url);
  }, [state]);

  /** Unprotected drop: claim straight away. */
  async function purge() {
    if (!secret.current) return;
    setState({ s: 'loading', pct: null });
    // Single-use from here: scrub the key from the address bar / tab history entry.
    scrubAddressBar();
    try {
      const res = await fetch(claimUrl(), { cache: 'no-store' });
      // The link lost its `p=1` marker, but the server says it needs a password.
      if (res.status === 401) {
        // Nothing was burned, so put the key back: a reload must still work.
        const { key, iv } = secret.current;
        history.replaceState(null, '', `${window.location.pathname}#k=${key}&iv=${iv}&p=1`);
        setProtected(true);
        return setState({ s: 'ready', notice: 'this drop is password-protected. enter the password.' });
      }
      await receive(res);
    } catch (e) {
      showError(e);
    }
  }

  /** Password drop: derive keys locally, prove knowledge, then claim. Until the
   *  server accepts the proof, nothing is burned and the user can retry. */
  async function unlock(e: React.FormEvent) {
    e.preventDefault();
    if (!secret.current || !password) return;
    const retry = (notice: string) => setState({ s: 'ready', notice });
    let keys: PasswordKeys | undefined;
    let res: Response;
    try {
      const linkKey = b64urlDecode(secret.current.key);

      setState({ s: 'proving', msg: 'deriving key (argon2id, local)', pct: 0 });
      keys = await derivePasswordKeys(password, linkKey, (pct) =>
        setState({ s: 'proving', msg: 'deriving key (argon2id, local)', pct }),
      );

      setState({ s: 'proving', msg: 'proving knowledge of password', pct: null });
      const challengeRes = await fetch(`/api/auth?id=${blobId}`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ token: keys.token }),
        cache: 'no-store',
      });
      if (challengeRes.status === 410) return setState({ s: 'gone' });
      if (challengeRes.status === 403) return retry('this link does not match the drop. it may have been altered.');
      if (!challengeRes.ok) return retry(`server returned ${challengeRes.status}. try again.`);
      const { challenge } = (await challengeRes.json()) as { challenge: string };

      res = await fetch(claimUrl(), {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ token: keys.token, challenge, signature: keys.prove(blobId, challenge) }),
        cache: 'no-store',
      });
      if (res.status === 401) {
        const { attemptsLeft } = (await res.json()) as { attemptsLeft: number };
        return retry(
          `wrong password. ${attemptsLeft} attempt${attemptsLeft === 1 ? '' : 's'} left before the drop is destroyed.`,
        );
      }
      if (res.status === 400) return retry('challenge expired. try again.');
      if (res.status === 410) {
        const body = await res.text();
        return setState(body.includes('"locked"') ? { s: 'locked' } : { s: 'gone' });
      }
      if (!res.ok) return retry(`server returned ${res.status}. try again.`);
    } catch (err) {
      return retry(`could not verify: ${(err as Error).message}. try again.`);
    } finally {
      keys?.destroy();
    }

    // Proof accepted: the server copy is being burned now.
    scrubAddressBar();
    setPassword('');
    setState({ s: 'loading', pct: null });
    try {
      await receive(res, keys.encryptionKey);
    } catch (err) {
      showError(err);
    }
  }

  const claimUrl = () => `/api/claim?url=${encodeURIComponent(dropPathname(blobId))}`;
  const scrubAddressBar = () => history.replaceState(null, '', window.location.pathname);

  /** Downloads the ciphertext from a claim response and decrypts it here. */
  async function receive(res: Response, passwordKey?: CryptoKey) {
    if (res.status === 410 || res.status === 404) return setState({ s: 'gone' });
    if (!res.ok || !res.body) throw new Error(`server returned ${res.status}`);

    const total = Number(res.headers.get('Content-Length')) || 0;
    const reader = res.body.getReader();
    const chunks: Uint8Array[] = [];
    let got = 0;
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      chunks.push(value);
      got += value.length;
      if (total) setState({ s: 'loading', pct: Math.round((got / total) * 100) });
    }
    const buf = new Uint8Array(got);
    let off = 0;
    for (const c of chunks) {
      buf.set(c, off);
      off += c.length;
    }

    const { key, iv } = secret.current!;
    const { meta, payload } = await decryptPayload(blobId, buf.buffer, key, iv, passwordKey);
    secret.current = null;

    if (meta.kind === 'text') {
      setState({ s: 'text', text: new TextDecoder().decode(payload) });
    } else {
      const url = URL.createObjectURL(new Blob([payload as Uint8Array<ArrayBuffer>], { type: meta.type }));
      setState({ s: 'file', meta, url });
    }
  }

  function showError(e: unknown) {
    setState({
      s: 'error',
      msg:
        (e as Error).name === 'OperationError'
          ? 'auth tag mismatch: key/iv wrong or URI altered. the server copy has still been purged.'
          : (e as Error).message,
    });
  }

  // Prominent confirmation (UI only; the claim/purge flow is untouched).
  const purged = (
    <div className="purged" role="status">
      <div>[ OK ] SERVER COPY PURGED</div>
      <div className="muted">decrypted locally. the encrypted drop is deleted and cannot be opened again.</div>
    </div>
  );

  switch (state.s) {
    case 'checking':
      return <p className="muted cursor">verifying uri</p>;

    case 'invalid':
      return (
        <>
          <p className="red">[FAIL] cannot open drop</p>
          <p className="muted">{state.why}</p>
        </>
      );

    case 'ready':
      return (
        <>
          <p><span className="prompt">&gt;</span>incoming encrypted drop: <span className="muted">{blobId}</span></p>
          {isProtected && <p className="amber">[ LOCKED ] password-protected drop</p>}
          <p className="muted">key present in #fragment · not yet fetched · not yet decrypted</p>
          <div className="warn">
            ! BURN-AFTER-READ: decrypting purges this drop from the server permanently. It cannot be
            opened again, by you or anyone. Be ready to save it.
          </div>
          {state.notice && (
            <p className="red" role="alert" style={{ marginTop: 12, marginBottom: 0 }}>
              [FAIL] {state.notice}
            </p>
          )}
          {isProtected ? (
            <form onSubmit={unlock}>
              <PasswordField
                id="claim-password"
                label="Password required (zero-knowledge)"
                placeholder="ask the sender"
                autoComplete="off"
                value={password}
                onChange={setPassword}
              />
              <p className="muted" style={{ marginTop: 6, marginBottom: 0, fontSize: 11 }}>
                checked by proof: your password never leaves this browser. {MAX_ATTEMPTS} attempts max.
              </p>
              <div className="actions">
                <button type="submit" className="btn burn wide" disabled={!password}>
                  [ DECRYPT &amp; PURGE ]
                </button>
              </div>
            </form>
          ) : (
            <div className="actions">
              <button className="btn burn wide" onClick={purge}>
                [ DECRYPT &amp; PURGE ]
              </button>
            </div>
          )}
        </>
      );

    case 'proving':
      return (
        <>
          <p className="amber cursor">
            [ .. ] {state.msg}
            {state.pct === null ? '' : ` ${state.pct}%`}
          </p>
          <div className="bar"><div style={{ width: `${state.pct ?? 100}%` }} /></div>
        </>
      );

    case 'locked':
      return (
        <>
          <p className="red">[FAIL] drop destroyed</p>
          <p className="muted">all password attempts were used. the server copy has been purged. ask the sender for a new uri.</p>
        </>
      );

    case 'loading':
      return (
        <>
          <p className="amber cursor">
            {state.pct === null ? '[ .. ] claiming drop' : `[ .. ] receiving ciphertext ${state.pct}%`}
          </p>
          <div className="bar"><div style={{ width: `${state.pct ?? 2}%` }} /></div>
        </>
      );

    case 'gone':
      return (
        <>
          <p className="amber">[ !! ] drop not found</p>
          <p className="muted">already read, or expired after 24h. ask the sender for a new uri.</p>
        </>
      );

    case 'error':
      return (
        <>
          <p className="red">[FAIL] {state.msg}</p>
        </>
      );

    case 'text':
      return (
        <>
          {purged}
          <p className="label">&gt; PAYLOAD</p>
          <div className="secret">{state.text}</div>
          <div className="actions">
            <button
              className="btn primary"
              onClick={async () => {
                await navigator.clipboard.writeText(state.text);
                setCopied(true);
              }}
            >
              {copied ? '[ COPIED ]' : '[ COPY_PAYLOAD ]'}
            </button>
          </div>
          <div className="warn">! exists only in this tab now. closing it destroys the last copy.</div>
        </>
      );

    case 'file':
      return (
        <>
          {purged}
          <p className="label">&gt; FILE</p>
          <p>
            <span className="green">{state.meta.name}</span>{' '}
            <span className="muted">
              size={(state.meta.size / 1024 / 1024).toFixed(2)}MiB type={state.meta.type}
            </span>
          </p>
          <div className="actions">
            <a className="btn primary wide" style={{ textAlign: 'center', textDecoration: 'none' }} href={state.url} download={state.meta.name}>
              [ SAVE_FILE ]
            </a>
          </div>
          <div className="warn">! exists only in this tab now. closing it destroys the last copy.</div>
        </>
      );
  }
}
