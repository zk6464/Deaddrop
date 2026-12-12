'use client';

import { useState } from 'react';
import { encryptPayload, randomDropId, type DropMeta } from '@/lib/crypto';
import { registerPassword, uploadDrop } from '@/lib/upload-client';
import { PasswordField } from '@/components/PasswordField';
import { MAX_ATTEMPTS } from '@/lib/auth';

// INFO tab: a third, read-only view next to FILE and TEXT (no upload state involved).
type Mode = 'file' | 'text' | 'info';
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
  const [hot, setHot] = useState(false);
  const [phase, setPhase] = useState<Phase>('idle');
  const [log, setLog] = useState<LogLine[]>([]);
  const [link, setLink] = useState('');
  // QR removed: no `qr` / `showQr` state. The share URI + [ COPY_URI ] is the only output.
  const [copied, setCopied] = useState(false);
  const [password, setPassword] = useState(''); // optional; shared by FILE and TEXT
  const [locked, setLocked] = useState(false); // was the finished drop password-protected?

  const ready = mode === 'text' ? text.length > 0 : mode === 'file' && file !== null;
  const busy = phase === 'working';

  // Each step owns one of the four log lines, updating it in place.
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
      // 1. Read input
      const id = randomDropId();
      let meta: DropMeta;
      let bytes: Uint8Array;
      if (mode === 'text') {
        meta = { kind: 'text' };
        bytes = new TextEncoder().encode(text);
      } else {
        const f = file!;
        meta = { kind: 'file', name: f.name, type: f.type || 'application/octet-stream', size: f.size };
        bytes = new Uint8Array(await f.arrayBuffer());
      }

      // 2. Keygen + encrypt (encryptPayload does both; we log them as two steps)
      setLine(0, 'run', 'keygen: AES-256-GCM key + 96-bit IV via crypto.subtle (local)');
      step = 0;
      const t0 = performance.now();
      const { ciphertext, key, iv, registration } = await encryptPayload(id, meta, bytes, password, (pct) =>
        setLine(0, 'run', `kdf: argon2id over password (local) ${pct}%`),
      );
      const ms = Math.max(1, Math.round(performance.now() - t0));
      setLine(
        0,
        'ok',
        registration
          ? 'keygen: key derived from link secret + password (argon2id). neither is transmitted.'
          : 'keygen: 256-bit key + 96-bit IV generated locally. never transmitted.',
      );
      setLine(1, 'ok', `encrypt: ${fmtBytes(bytes.length)} → ${fmtBytes(ciphertext.length)} ciphertext in ${ms}ms${registration ? ' incl. kdf' : ''} (name+mime sealed)`);

      // 3. Upload ciphertext to R2
      step = 2;
      if (registration) {
        setLine(2, 'run', 'upload: registering zk verifier (public key only)');
        await registerPassword(id, registration);
      }
      setLine(2, 'run', `upload: drops/${id}.bin → r2 [private] 0%`);
      await uploadDrop(id, ciphertext, (pct) =>
        setLine(2, 'run', `upload: drops/${id}.bin → r2 [private] ${Math.round(pct)}%`),
      );
      setLine(2, 'ok', `upload: ${fmtBytes(ciphertext.length)} stored as drops/${id}.bin`);

      // 4. Build link
      step = 3;
      // QR removed: the old QRCode.toString(...) SVG step lived here. Only the URI is built now.
      // p=1 tells the claim page to ask for a password without contacting the server.
      const uri = `${window.location.origin}/d/${id}#k=${key}&iv=${iv}${registration ? '&p=1' : ''}`;
      setLine(3, 'ok', 'uri: ready. self-destructs on first read or in 24h.');
      setLink(uri);
      setLocked(Boolean(registration));
      setPassword('');
      setText('');
      setFile(null);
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
        <p className="label">&gt; SHARE_URI{locked && <span className="amber"> [ PASSWORD PROTECTED ]</span>}</p>
        <div className="uri">{link}</div>
        <div className="actions">
          <button className="btn primary wide" onClick={copy}>
            {copied ? '[ COPIED ]' : '[ COPY_URI ]'}
          </button>
          <button className="btn" onClick={() => { setPhase('idle'); setLog([]); }}>
            [ NEW_DROP ]
          </button>
        </div>
        <div className="warn">
          {locked ? (
            <>
              ! works once, then the server copy is purged. unopened drops expire in 24h. opening it needs the
              full URI AND your password: send the password over a different channel. it cannot be recovered,
              and {MAX_ATTEMPTS} attempts without success destroy the drop.
            </>
          ) : (
            <>
              ! works once, then the server copy is purged. unopened drops expire in 24h. anyone with the full
              URI (including #key) can read it.
            </>
          )}
        </div>
        {logView}
      </>
    );
  }

  return (
    <>
      <div className="tabs" role="tablist">
        <button className="tab" role="tab" aria-selected={mode === 'file'} onClick={() => setMode('file')} disabled={busy}>
          [ FILE ]
        </button>
        <button className="tab" role="tab" aria-selected={mode === 'text'} onClick={() => setMode('text')} disabled={busy}>
          [ TEXT ]
        </button>
        {/* INFO tab: always selectable (never disabled) so it can be read while an upload runs. */}
        <button className="tab" role="tab" aria-selected={mode === 'info'} onClick={() => setMode('info')}>
          [ INFO ]
        </button>
      </div>

      {mode === 'info' ? (
        <div className="info">
          <p><span className="prompt">&gt;</span>encrypted burn-after-reading drops for files and text.</p>
          <p><span className="prompt">&gt;</span>AES-256-GCM, run in your browser before upload.</p>
          <p><span className="prompt">&gt;</span>key lives in the URL #fragment. it never reaches the server.</p>
          <p><span className="prompt">&gt;</span>server stores ciphertext only. it cannot read your data.</p>
          <p><span className="prompt">&gt;</span>link opens once, then the drop is deleted. unopened: gone in ~24h.</p>
          <p className="green">&gt; optional zero-knowledge password</p>
          <p><span className="prompt">&gt;</span>opening the drop then needs the link AND the password.</p>
          <p><span className="prompt">&gt;</span>your browser stretches it (argon2id) into a signing key. the recipient proves knowledge by signing a server challenge. the password is never sent.</p>
          <p><span className="prompt">&gt;</span>server holds only a public key, useless for guessing without the #fragment secret it never sees.</p>
          <p><span className="prompt">&gt;</span>no proof, no ciphertext. {MAX_ATTEMPTS} attempts max, then the drop is destroyed.</p>
        </div>
      ) : mode === 'text' ? (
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
          onDragOver={(e) => { e.preventDefault(); setHot(true); }}
          onDragLeave={() => setHot(false)}
          onDrop={onDrop}
        >
          <input type="file" disabled={busy} onChange={(e) => setFile(e.target.files?.[0] ?? null)} />
          {file ? (
            <>
              <div><span className="prompt">&gt;</span><span className="fname">{file.name}</span></div>
              <div className="muted">size={fmtBytes(file.size)} type={file.type || 'unknown'} · click to change</div>
            </>
          ) : (
            <>
              <div><span className="prompt">&gt;</span>drop file here<span className="cursor" /></div>
              <div className="muted">or click to select · encrypted before it leaves this device</div>
            </>
          )}
        </label>
      )}

      {mode !== 'info' && (
        <PasswordField
          id="drop-password"
          label="Optional password (zero-knowledge)"
          placeholder="leave empty for link-only access"
          autoComplete="new-password"
          value={password}
          onChange={setPassword}
          disabled={busy}
        />
      )}

      {mode !== 'info' && (
        <div className="actions">
          <button className="btn primary wide" disabled={!ready || busy} onClick={execute}>
            {busy ? '[ EXECUTING... ]' : '[ ENCRYPT & UPLOAD ]'}
          </button>
        </div>
      )}
      {logView}
    </>
  );
}
