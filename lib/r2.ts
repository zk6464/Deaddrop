import { getCloudflareContext } from '@opennextjs/cloudflare';

// Server-only helpers for the R2 bucket bound as BUCKET in wrangler.jsonc.

/** Upload chunk size. Each request to the Worker carries at most one chunk,
 *  which keeps every request far below Cloudflare's 100 MB request-body cap. */
export const PART_SIZE = 10 * 1024 * 1024; // 10 MiB (R2 minimum part size is 5 MiB)

export async function cf() {
  return getCloudflareContext({ async: true });
}

export function maxUploadBytes(env: CloudflareEnv): number {
  const mb = Number(env.MAX_UPLOAD_MB ?? process.env.MAX_UPLOAD_MB ?? 100);
  return (Number.isFinite(mb) && mb > 0 ? mb : 100) * 1024 * 1024;
}

/** `If-None-Match: *` makes a put succeed only if the key doesn't exist yet.
 *  R2 evaluates this atomically, so two concurrent writers can't both win. */
export function createOnly(): Headers {
  return new Headers({ 'If-None-Match': '*' });
}
