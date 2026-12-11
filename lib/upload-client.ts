// Browser-only. Uploads ciphertext chunks sequentially.
// Never sends keys, passphrases, or plaintext.

const PART_SIZE = 10 * 1024 * 1024; // keep in sync with lib/r2.ts / lib/crypto.ts

type Progress = (pct: number) => void;

function send(
  method: string,
  url: string,
  body: Blob | string | null,
  onProgress?: (loaded: number) => void,
): Promise<any> {
  return new Promise((resolve, reject) => {
    const xhr = new XMLHttpRequest();
    xhr.open(method, url);
    xhr.responseType = 'json';
    if (typeof body === 'string') xhr.setRequestHeader('Content-Type', 'application/json');
    else if (body) xhr.setRequestHeader('Content-Type', 'application/octet-stream');
    if (onProgress) xhr.upload.onprogress = (e) => onProgress(e.loaded);
    xhr.onload = () => {
      if (xhr.status >= 200 && xhr.status < 300) resolve(xhr.response);
      else reject(new Error(xhr.response?.error ?? `upload failed (${xhr.status})`));
    };
    xhr.onerror = () => reject(new Error('network error during upload'));
    xhr.send(body);
  });
}

/**
 * Upload encrypted chunks under drops/<id>/<n>.bin then finalize the drop
 * (header + Durable Object init).
 */
export async function uploadDropChunks(
  id: string,
  chunks: Uint8Array[],
  finalize: {
    totalChunks: number;
    metaLen: number;
    totalSize: number;
    deleteTokenHash: string | null;
  },
  onProgress?: Progress,
): Promise<void> {
  const totalBytes = chunks.reduce((s, c) => s + c.length, 0);
  let sent = 0;
  const report = () => onProgress?.(Math.min(100, (sent / Math.max(1, totalBytes)) * 100));

  for (let i = 0; i < chunks.length; i++) {
    const blob = new Blob([chunks[i] as Uint8Array<ArrayBuffer>], {
      type: 'application/octet-stream',
    });
    const base = `/api/upload?id=${encodeURIComponent(id)}&chunk=${i}`;
    await send('PUT', base, blob, (loaded) => {
      onProgress?.(Math.min(100, ((sent + loaded) / Math.max(1, totalBytes)) * 100));
    });
    sent += chunks[i]!.length;
    report();
  }

  await send(
    'POST',
    `/api/upload?id=${encodeURIComponent(id)}&action=finalize`,
    JSON.stringify(finalize),
  );
  onProgress?.(100);
}
