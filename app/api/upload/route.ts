import { createOnly, cf, maxUploadBytes, PART_SIZE } from '@/lib/r2';
import {
  chunkPathname,
  dropPathname,
  headerPathname,
  isValidDropId,
} from '@/lib/drop-id';

// Receives ciphertext only. Encryption happens in the browser.
//
// Multi-chunk wire format (v1):
//   PUT  /api/upload?id=<id>&chunk=<n>          → store drops/<id>/<n>.bin
//   POST /api/upload?id=<id>&action=finalize      body: { totalChunks, metaLen, totalSize, deleteTokenHash }
//        → writes header + initializes DropLockDO
//
// Legacy single-blob path retained for very small drops:
//   PUT  /api/upload?id=<id>                    → drops/<id>.bin
//
// Drops can never be overwritten (If-None-Match: *).

export const dynamic = 'force-dynamic';

const json = (body: unknown, status = 200) =>
  Response.json(body, { status, headers: { 'Cache-Control': 'no-store' } });
const fail = (msg: string, status = 400) => json({ error: msg }, status);

function params(request: Request) {
  const q = new URL(request.url).searchParams;
  const id = q.get('id') ?? '';
  return {
    id: isValidDropId(id) ? id : null,
    action: q.get('action'),
    chunk: q.get('chunk') != null ? Number(q.get('chunk')) : null,
  };
}

async function readBody(request: Request, limit: number): Promise<ArrayBuffer | null> {
  const declared = Number(request.headers.get('content-length'));
  if (Number.isFinite(declared) && declared > limit) return null;
  const buf = await request.arrayBuffer();
  return buf.byteLength > limit || buf.byteLength === 0 ? null : buf;
}

export async function PUT(request: Request) {
  const { env } = await cf();
  const bucket = env.BUCKET;
  const max = maxUploadBytes(env);
  const { id, chunk } = params(request);
  if (!id) return fail('invalid drop id');

  // Indexed chunk upload
  if (chunk != null) {
    if (!Number.isInteger(chunk) || chunk < 0 || chunk > 10_000) return fail('invalid chunk index');
    const body = await readBody(request, PART_SIZE + 64); // ciphertext ≈ plain + 16-byte tag
    if (!body) return fail('chunk empty or too large', 413);
    const key = chunkPathname(id, chunk);
    const obj = await bucket.put(key, body, {
      onlyIf: createOnly(),
      httpMetadata: { contentType: 'application/octet-stream' },
    });
    if (!obj) return fail('chunk already exists', 409);
    return json({ ok: true, chunk, size: obj.size });
  }

  // Legacy single-blob
  const body = await readBody(request, Math.min(PART_SIZE + 64, max));
  if (!body) return fail('payload empty or too large; use chunked upload', 413);
  const key = dropPathname(id);
  const obj = await bucket.put(key, body, {
    onlyIf: createOnly(),
    httpMetadata: { contentType: 'application/octet-stream' },
  });
  if (!obj) return fail('drop already exists', 409);
  return json({ ok: true, size: obj.size });
}

export async function POST(request: Request) {
  const { env } = await cf();
  const bucket = env.BUCKET;
  const max = maxUploadBytes(env);
  const { id, action } = params(request);
  if (!id) return fail('invalid drop id');

  if (action === 'finalize') {
    const body = (await request.json().catch(() => null)) as {
      totalChunks?: number;
      metaLen?: number;
      totalSize?: number;
      deleteTokenHash?: string | null;
    } | null;

    if (
      !body ||
      !Number.isInteger(body.totalChunks) ||
      body.totalChunks! < 1 ||
      !Number.isInteger(body.metaLen) ||
      body.metaLen! < 0 ||
      !Number.isFinite(body.totalSize) ||
      body.totalSize! < 0 ||
      body.totalSize! > max
    ) {
      return fail('invalid finalize payload');
    }

    // Persist a small public header in R2 (metaLen is not secret).
    const headerKey = headerPathname(id);
    const headerObj = {
      totalChunks: body.totalChunks,
      metaLen: body.metaLen,
      totalSize: body.totalSize,
      createdAt: Date.now(),
    };
    const put = await bucket.put(headerKey, JSON.stringify(headerObj), {
      onlyIf: createOnly(),
      httpMetadata: { contentType: 'application/json' },
    });
    if (!put) return fail('drop already finalized', 409);

    // Initialize Durable Object state.
    const doId = env.DROP_LOCK.idFromName(id);
    const stub = env.DROP_LOCK.get(doId);
    const initRes = await stub.fetch('https://do/init', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        totalChunks: body.totalChunks,
        metaLen: body.metaLen,
        totalSize: body.totalSize,
        deleteTokenHash: body.deleteTokenHash ?? null,
      }),
    });
    if (!initRes.ok) {
      const err = await initRes.json().catch(() => ({}));
      return fail((err as { error?: string }).error || 'do init failed', initRes.status);
    }

    return json({ ok: true });
  }

  return fail('unknown action');
}
