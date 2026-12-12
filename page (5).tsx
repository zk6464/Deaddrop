'use client';

import { use, useEffect, useRef, useState } from 'react';
import { decryptPayload, parseFragment, type DropMeta } from '@/lib/crypto';
import { dropPathname, isValidDropId } from '@/lib/drop-id';

type State =
  | { s: 'checking' }
  | { s: 'ready' }
  | { s: 'invalid'; why: string }
  | { s: 'loading'; pct: number | null }
  | { s: 'gone' }
  | { s: 'error'; msg: string }
  | { s: 'text'; text: string }
  | { s: 'file'; meta: Extract<DropMeta, { kind: 'file' }>; url: string };

export default function DropPage({ params }: { params: Promise<{ blobId: string }> }) {
  const { blobId } = use(params);
  const [state, setState] = useState<State>({ s: 'checking' });
  const [copied, setCopied] = useState(false);
  const secret = useRef<{ key: string; iv: string } | null>(null);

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
    secret.current = frag;
    setState({ s: 'ready' });
  }, [blobId]);

  useEffect(() => () => {
    if (state.s === 'file') URL.revokeObjectURL(state.url);
  }, [state]);

  async function purge() {
    if (!secret.current) return;
    setState({ s: 'loading', pct: null });
    // Single-use from here: scrub the key from the address bar / tab history entry.
    history.replaceState(null, '', window.location.pathname);
    try {
      const res = await fetch(`/api/claim?url=${encodeURIComponent(dropPathname(blobId))}`, { cache: 'no-store' });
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

      const { meta, payload } = await decryptPayload(blobId, buf.buffer, secret.current.key, secret.current.iv);
      secret.current = null;

      if (meta.kind === 'text') {
        setState({ s: 'text', text: new TextDecoder().decode(payload) });
      } else {
        const url = URL.createObjectURL(new Blob([payload as Uint8Array<ArrayBuffer>], { type: meta.type }));
        setState({ s: 'file', meta, url });
      }
    } catch (e) {
      setState({
        s: 'error',
        msg:
          (e as Error).name === 'OperationError'
            ? 'auth tag mismatch: key/iv wrong or URI altered. the server copy has still been purged.'
            : (e as Error).message,
      });
    }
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
          <p className="muted">key present in #fragment · not yet fetched · not yet decrypted</p>
          <div className="warn">
            ! BURN-AFTER-READ: decrypting purges this drop from the server permanently. It cannot be
            opened again, by you or anyone. Be ready to save it.
          </div>
          <div className="actions">
            <button className="btn burn wide" onClick={purge}>
              [ DECRYPT &amp; PURGE ]
            </button>
          </div>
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
