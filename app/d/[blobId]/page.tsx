'use client';

import { use, useEffect, useRef, useState } from 'react';
import {
  b64urlDecode,
  decryptPayloadStreamingWithMetaLen,
  parseFragment,
  resolveKey,
  type DropMeta,
} from '@/lib/crypto';
import { dropPathname, isValidDropId } from '@/lib/drop-id';

type State =
  | { s: 'checking' }
  | { s: 'ready'; needsPass: boolean }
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
  const [passphrase, setPassphrase] = useState('');
  const secret = useRef<ReturnType<typeof parseFragment>>(null);

  useEffect(() => {
    if (!isValidDropId(blobId)) {
      setState({ s: 'invalid', why: 'malformed drop id.' });
      return;
    }
    const frag = secret.current ?? parseFragment(window.location.hash);
    if (!frag) {
      setState({
        s: 'invalid',
        why: 'missing decryption material (#k=...&iv=... or #salt=...&wk=...&iv=...). the URI was truncated.',
      });
      return;
    }
    secret.current = frag;
    setState({ s: 'ready', needsPass: !frag.k && !!(frag.salt && frag.wk) });
  }, [blobId]);

  useEffect(
    () => () => {
      if (state.s === 'file') URL.revokeObjectURL(state.url);
    },
    [state],
  );

  async function purge() {
    if (!secret.current) return;
    setState({ s: 'loading', pct: null });
    history.replaceState(null, '', window.location.pathname);
    try {
      const res = await fetch(`/api/claim?url=${encodeURIComponent(dropPathname(blobId))}`, {
        cache: 'no-store',
      });
      if (res.status === 410 || res.status === 404) return setState({ s: 'gone' });
      if (!res.ok || !res.body) throw new Error(`server returned ${res.status}`);

      const metaLen = Number(res.headers.get('X-Drop-Meta-Len'));
      const totalChunks = Number(res.headers.get('X-Drop-Total-Chunks'));
      if (!Number.isFinite(metaLen) || !Number.isFinite(totalChunks) || totalChunks < 1) {
        throw new Error('missing drop header metadata from claim');
      }

      const total = Number(res.headers.get('Content-Length')) || 0;
      const reader = res.body.getReader();
      const all: Uint8Array[] = [];
      let got = 0;
      for (;;) {
        const { done, value } = await reader.read();
        if (done) break;
        all.push(value);
        got += value.length;
        if (total) setState({ s: 'loading', pct: Math.round((got / total) * 100) });
      }

      // Split concatenated ciphertext into individual chunks using sizes is
      // not possible without length prefixes. Production streams one response
      // that is the concatenation of the encrypted chunks in order. The client
      // must know each ciphertext length. For the multi-chunk path the server
      // could send length-prefixed frames; for simplicity with the current
      // claim response we store each chunk as a separate object and the claim
      // route concatenates them. To split them back we rely on the fact that
      // each ciphertext length = plaintext_chunk + 16 (tag), and chunk 0 has
      // extra meta. The robust approach used here: when totalChunks === 1,
      // treat the whole body as one chunk. When totalChunks > 1, the upload
      // path and claim path must agree on framing.
      //
      // Practical fix: the claim route streams chunks with a simple framing:
      // each chunk is preceded by a u32 BE length. Update: for this revision
      // we re-fetch isn't needed — we split by reading sequential R2 objects
      // on the server and the client receives one blob; for multi-chunk the
      // client needs framing. Add length-prefix framing on the wire from claim.

      // --- Length-prefixed frame parser ---
      // If the server did not length-prefix (legacy single chunk), treat whole
      // body as chunk 0.
      const body = new Uint8Array(got);
      let off = 0;
      for (const c of all) {
        body.set(c, off);
        off += c.length;
      }

      let cipherChunks: Uint8Array[];
      if (totalChunks === 1) {
        cipherChunks = [body];
      } else {
        // Expect length-prefixed frames: [u32 BE len][ciphertext]...
        cipherChunks = [];
        let p = 0;
        for (let i = 0; i < totalChunks; i++) {
          if (p + 4 > body.length) throw new Error('truncated chunk framing');
          const len = new DataView(body.buffer, body.byteOffset + p, 4).getUint32(0, false);
          p += 4;
          if (p + len > body.length) throw new Error('truncated ciphertext chunk');
          cipherChunks.push(body.subarray(p, p + len));
          p += len;
        }
      }

      const key = await resolveKey(secret.current, passphrase || undefined);
      const iv = b64urlDecode(secret.current.iv);
      if (iv.length !== 12) throw new Error('malformed IV in fragment');

      const { meta, payload } = await decryptPayloadStreamingWithMetaLen(
        key,
        iv,
        cipherChunks,
        metaLen,
      );
      secret.current = null;

      if (meta.kind === 'text') {
        setState({ s: 'text', text: new TextDecoder().decode(payload) });
      } else {
        const url = URL.createObjectURL(
          new Blob([payload as Uint8Array<ArrayBuffer>], { type: meta.mimeType || 'application/octet-stream' }),
        );
        setState({
          s: 'file',
          meta: {
            kind: 'file',
            filename: meta.filename || 'download',
            mimeType: meta.mimeType || 'application/octet-stream',
            totalSize: meta.totalSize,
            totalChunks: meta.totalChunks,
            createdAt: meta.createdAt,
            metaLen: meta.metaLen,
          },
          url,
        });
      }
    } catch (e) {
      setState({
        s: 'error',
        msg:
          (e as Error).name === 'OperationError'
            ? 'auth tag mismatch: key/iv/passphrase wrong or URI altered. the server copy has still been purged.'
            : (e as Error).message,
      });
    }
  }

  const purged = <p className="green">[ OK ] decrypted locally. server copy purged.</p>;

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
          <p>
            <span className="prompt">&gt;</span>incoming encrypted drop:{' '}
            <span className="muted">{blobId}</span>
          </p>
          <p className="muted">key material present in #fragment · not yet fetched · not yet decrypted</p>
          {state.needsPass && (
            <div className="field" style={{ margin: '10px 0' }}>
              <input
                type="password"
                placeholder="> passphrase required"
                value={passphrase}
                onChange={(e) => setPassphrase(e.target.value)}
                autoComplete="current-password"
                style={{
                  width: '100%',
                  background: 'var(--bg)',
                  border: 0,
                  outline: 0,
                  padding: '10px 12px',
                  caretColor: 'var(--green)',
                }}
              />
            </div>
          )}
          <div className="warn">
            ! BURN-AFTER-READ: decrypting purges this drop from the server permanently. It cannot be
            opened again, by you or anyone. Be ready to save it.
          </div>
          <div className="actions">
            <button
              className="btn burn wide"
              onClick={purge}
              disabled={state.needsPass && !passphrase}
            >
              [ DECRYPT &amp; PURGE ]
            </button>
          </div>
        </>
      );

    case 'loading':
      return (
        <>
          <p className="amber cursor">
            {state.pct === null
              ? '[ .. ] claiming drop'
              : `[ .. ] receiving ciphertext ${state.pct}%`}
          </p>
          <div className="bar">
            <div style={{ width: `${state.pct ?? 2}%` }} />
          </div>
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
            <span className="green">{state.meta.filename}</span>{' '}
            <span className="muted">
              size={(state.meta.totalSize / 1024 / 1024).toFixed(2)}MiB type={state.meta.mimeType}
            </span>
          </p>
          <div className="actions">
            <a
              className="btn primary wide"
              style={{ textAlign: 'center', textDecoration: 'none' }}
              href={state.url}
              download={state.meta.filename}
            >
              [ SAVE_FILE ]
            </a>
          </div>
          <div className="warn">! exists only in this tab now. closing it destroys the last copy.</div>
        </>
      );
  }
}
