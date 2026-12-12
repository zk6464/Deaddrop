// Browser-side uploader for /api/upload. Replaces upload() from @vercel/blob/client.
// It only ever sends ciphertext. Small drops go in one request; larger ones are
// split into 10 MiB chunks (R2 multipart), so no request comes near Cloudflare's
// 100 MB request-body limit.

const PART_SIZE = 10 * 1024 * 1024; // keep in sync with lib/r2.ts

type Progress = (pct: number) => void;

/** Stores a password drop's verifier. Must finish BEFORE uploadDrop(), which is
 *  how the server knows to mark the ciphertext as protected. */
export async function registerPassword(id: string, registration: { publicKey: string; tokenHash: string }) {
  await send('PUT', `/api/auth?id=${encodeURIComponent(id)}`, JSON.stringify(registration));
}

function send(
  method: string,
  url: string,
  body: Blob | string | null,
  onProgress?: (loaded: number) => void,
): Promise<any> {
  // XHR rather than fetch: fetch can't report upload progress.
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

export async function uploadDrop(id: string, data: Uint8Array, onProgress?: Progress): Promise<void> {
  const blob = new Blob([data as Uint8Array<ArrayBuffer>], { type: 'application/octet-stream' });
  const total = blob.size;
  const base = `/api/upload?id=${encodeURIComponent(id)}`;
  const report = (sent: number) => onProgress?.(Math.min(100, (sent / total) * 100));

  if (total <= PART_SIZE) {
    await send('PUT', base, blob, report);
    onProgress?.(100);
    return;
  }

  const { uploadId } = await send('POST', `${base}&action=create&size=${total}`, null);
  const enc = encodeURIComponent(uploadId);
  const parts: { partNumber: number; etag: string }[] = [];
  try {
    for (let i = 0, n = 1; i < total; i += PART_SIZE, n++) {
      const chunk = blob.slice(i, i + PART_SIZE);
      const done = i;
      parts.push(
        await send('PUT', `${base}&action=part&uploadId=${enc}&part=${n}`, chunk, (l) => report(done + l)),
      );
    }
    await send('POST', `${base}&action=complete&uploadId=${enc}`, JSON.stringify({ parts }));
    onProgress?.(100);
  } catch (e) {
    send('DELETE', `${base}&uploadId=${enc}`, null).catch(() => {});
    throw e;
  }
}
