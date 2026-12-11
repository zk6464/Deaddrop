'use client';

import { useState } from 'react';
import {
  b64urlEncode,
  buildFragment,
  encryptPayloadStreaming,
  hashDeleteToken,
  randomDeleteToken,
  randomDropId,
} from '@/lib/crypto';
import { uploadDropChunks } from '@/lib/upload-client';

type Mode = 'file' | 'text';
type Phase = 'idle' | 'working' | 'done';
type Tone = 'ok' | 'run' | 'err';
type LogLine = { tone: Tone; msg: string };

function fmtBytes(n: number) {
  if (n < 1024) return `${n} B`;
  if (n < 1024 ** 2) return `${(n / 1024).toFixed(1)} KiB`;
  return `${(n / 1024 ** 2).toFixed(2)} MiB`;
}

const TAG: Record<Tone, React.ReactNode> = {
  ok: <span className="green">[ OK ]</span>,
  run: <span className="amber">[ .. ]</span>,
  err: <span className="red">[FAIL]</span>,
};

export default function Home() {
  const [mode, setMode] = useState<Mode>('file');
  const [text, setText] = useState('');
  const [file, setFile] = useState<File | null>(null);
  const [passphrase, setPassphrase] = useState('');
  const [hot, setHot] = useState(false);
  const [phase, setPhase] = useState<Phase>('idle');
  const [log, setLog] = useState<LogLine[]>([]);
  const [link, setLink] = useState('');
  const [deleteLink, setDeleteLink] = useState('');
  const [copied, setCopied] = useState(false);

  const ready = mode === 'text' ? text.length > 0 : file !== null;
  const busy = phase === 'working';

  const setLine = (i: number, tone: Tone, msg: string) =>
    setLog((prev) => {
      const next = prev.slice();
      next[i] = { tone, msg };
      return next;
    });

  async function execute() {
    setLog([]);
    setPhase('working');
    setCopied(false);
    let step = 0;
    try {
      const id = randomDropId();
      const delToken = randomDeleteToken();
      const delHash = await hashDeleteToken(delToken);

      let kind: 'text' | 'file' = 'text';
      let filename: string | undefined;
      let mimeType: string | undefined;
      let bytes: Uint8Array;

      if (mode === 'text') {
        bytes = new TextEncoder().encode(text);
      } else {
        const f = file!;
        kind = 'file';
        filename = f.name;
        mimeType = f.type || 'application/octet-stream';
        bytes = new Uint8Array(await f.arrayBuffer());
      }

      setLine(0, 'run', 'keygen: AES-256-GCM + 96-bit base IV (local Web Crypto)');
      step = 0;
      const t0 = performance.now();
      const result = await encryptPayloadStreaming(
        { kind, filename, mimeType, totalSize: bytes.length },
        bytes,
        passphrase || undefined,
      );
      const ms = Math.max(1, Math.round(performance.now() - t0));
      setLine(
        0,
        'ok',
        `keygen+encrypt: ${fmtBytes(bytes.length)} → ${result.chunks.length} chunk(s) in ${ms}ms (AAD-bound)`,
      );
      bytes.fill(0);

      step = 1;
      setLine(1, 'run', `upload: ${result.chunks.length} encrypted chunk(s) → r2 0%`);
      await uploadDropChunks(
        id,
        result.chunks,
        {
          totalChunks: result.meta.totalChunks,
          metaLen: result.meta.metaLen,
          totalSize: result.meta.totalSize,
          deleteTokenHash: delHash,
        },
        (pct) => setLine(1, 'run', `upload: ${result.chunks.length} encrypted chunk(s) → r2 ${Math.round(pct)}%`),
      );
      setLine(1, 'ok', `upload: ${result.chunks.length} chunk(s) stored; durable lock initialized`);

      step = 2;
      const secrets = {
        iv: b64urlEncode(result.iv),
        del: delToken,
        ...(result.wrap
          ? {
              salt: b64urlEncode(result.wrap.salt),
              wk: b64urlEncode(result.wrap.wrappedKey),
            }
          : { k: b64urlEncode(result.rawKey) }),
      };
      const frag = buildFragment(secrets);
      const uri = `${window.location.origin}/d/${id}#${frag}`;
      setLine(2, 'ok', 'uri: ready. self-destructs on first read or in 24h.');
      setLink(uri);
      setDeleteLink(`${window.location.origin}/d/${id}#del=${delToken}`);
      setText('');
      setFile(null);
      setPassphrase('');
      setPhase('done');
    } catch (e) {
      setLine(step, 'err', `error: ${(e as Error).message || 'unknown failure'}`);
      setPhase('idle');
    }
  }

  async function copy() {
    await navigator.clipboard.writeText(link);
    setCopied(true);
    setTimeout(() => setCopied(false), 1500);
  }

  function onDrop(e: React.DragEvent) {
    e.preventDefault();
    setHot(false);
    const f = e.dataTransfer.files?.[0];
    if (f) {
      setFile(f);
      setMode('file');
    }
  }

  const logView = log.length > 0 && (
    <div className="log" aria-live="polite">
      {log.map((l, i) =>
        l ? (
          <div key={i} className={`log-line${busy && i === log.length - 1 ? ' cursor' : ''}`}>
            {TAG[l.tone]} {l.msg}
          </div>
        ) : null,
      )}
    </div>
  );

  if (phase === 'done') {
    return (
      <>
        <p className="label">&gt; SHARE_URI</p>
        <div className="uri">{link}</div>
        <div className="actions">
          <button className="btn primary" onClick={copy}>
            {copied ? '[ COPIED ]' : '[ COPY_URI ]'}
          </button>
          <button
            className="btn"
            onClick={() => {
              setPhase('idle');
              setLog([]);
              setLink('');
              setDeleteLink('');
            }}
          >
            [ NEW_DROP ]
          </button>
        </div>
        <div className="warn">
          ! BURN-AFTER-READ: this URI works exactly once. Opening it purges the data. Unopened drops
          are wiped after 24h. Everything after # is key material; anyone holding the full URI can
          read it{passphrase ? ' (plus the passphrase)' : ''}.
        </div>
        <p className="label muted" style={{ marginTop: 12 }}>
          &gt; REVOKE_TOKEN (sender only — keep private)
        </p>
        <div className="uri muted" style={{ fontSize: 11 }}>
          {deleteLink}
        </div>
        {logView}
      </>
    );
  }

  return (
    <>
      <div className="tabs" role="tablist">
        <button
          className="tab"
          role="tab"
          aria-selected={mode === 'file'}
          onClick={() => setMode('file')}
          disabled={busy}
        >
          [ FILE ]
        </button>
        <button
          className="tab"
          role="tab"
          aria-selected={mode === 'text'}
          onClick={() => setMode('text')}
          disabled={busy}
        >
          [ TEXT ]
        </button>
      </div>

      {mode === 'text' ? (
        <div className="field">
          <textarea
            placeholder="> paste secret payload_"
            value={text}
            onChange={(e) => setText(e.target.value)}
            disabled={busy}
            spellCheck={false}
            autoComplete="off"
          />
        </div>
      ) : (
        <label
          className={`drop${hot ? ' hot' : ''}`}
          onDragOver={(e) => {
            e.preventDefault();
            setHot(true);
          }}
          onDragLeave={() => setHot(false)}
          onDrop={onDrop}
        >
          <input
            type="file"
            disabled={busy}
            onChange={(e) => setFile(e.target.files?.[0] ?? null)}
          />
          {file ? (
            <>
              <div>
                <span className="prompt">&gt;</span>
                <span className="fname">{file.name}</span>
              </div>
              <div className="muted">
                size={fmtBytes(file.size)} type={file.type || 'unknown'} · click to change
              </div>
            </>
          ) : (
            <>
              <div>
                <span className="prompt">&gt;</span>drop file here<span className="cursor" />
              </div>
              <div className="muted">or click to select · encrypted before it leaves this device</div>
            </>
          )}
        </label>
      )}

      <div className="field" style={{ marginTop: 10 }}>
        <input
          type="password"
          placeholder="> optional passphrase (PBKDF2 wrap)"
          value={passphrase}
          onChange={(e) => setPassphrase(e.target.value)}
          disabled={busy}
          autoComplete="new-password"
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

      <div className="actions">
        <button className="btn primary wide" disabled={!ready || busy} onClick={execute}>
          {busy ? '[ EXECUTING... ]' : '[ ENCRYPT & UPLOAD ]'}
        </button>
      </div>
      {logView}
    </>
  );
}
