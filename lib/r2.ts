import { getCloudflareContext } from '@opennextjs/cloudflare';

/** Upload / plaintext chunk size. Keep in sync with lib/crypto.ts CHUNK_PLAIN_SIZE. */
export const PART_SIZE = 10 * 1024 * 1024;

export async function cf() {
  return getCloudflareContext({ async: true });
}

export function maxUploadBytes(env: CloudflareEnv): number {
  const mb = Number(env.MAX_UPLOAD_MB ?? process.env.MAX_UPLOAD_MB ?? 500);
  return (Number.isFinite(mb) && mb > 0 ? mb : 500) * 1024 * 1024;
}

/** `If-None-Match: *` — put succeeds only if the key does not exist yet. */
export function createOnly(): Headers {
  return new Headers({ 'If-None-Match': '*' });
}
