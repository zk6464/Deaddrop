import { createOnly, cf, maxUploadBytes, PART_SIZE } from '@/lib/r2';
import { authPathname, dropPathname, isValidDropId } from '@/lib/drop-id';

// Receives ciphertext only. Encryption happens in the browser; this route
// never sees keys, filenames or plaintext.
//
// Small drops (≤ PART_SIZE) go up in one request:
//   PUT  /api/upload?id=<id>
// Larger drops use an R2 multipart upload, one chunk per request:
//   POST   /api/upload?id=<id>&action=create                       → { uploadId }
//   PUT    /api/upload?id=<id>&action=part&uploadId=..&part=<n>    → { partNumber, etag }
//   POST   /api/upload?id=<id>&action=complete&uploadId=..   body: { parts: [...] }
//   DELETE /api/upload?id=<id>&uploadId=..                         (abort)
//
// Password drops register their verifier (PUT /api/auth) BEFORE uploading. The
// ciphertext is then tagged `protected` in R2 metadata, which is what makes
// /api/claim demand a proof. The tag is fixed at write time and never changes.
//
// Drops can never be overwritten: single puts are conditional on the key not
// existing, and multipart uploads check before starting and before completing.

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
    uploadId: q.get('uploadId'),
    part: Number(q.get('part')),
  };
}

/** R2 custom metadata for a new drop: tagged if a password verifier exists. */
async function protectionTag(bucket: R2Bucket, id: string) {
  return (await bucket.head(authPathname(id))) ? { protected: '1' } : undefined;
}

/** Reads the body, refusing anything over `limit` bytes. */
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
  const { id, action, uploadId, part } = params(request);
  if (!id) return fail('invalid drop id');
  const key = dropPathname(id);

  // ---- single-request upload ----
  if (!action) {
    const body = await readBody(request, Math.min(PART_SIZE, max));
    if (!body) return fail('payload empty or too large; use multipart', 413);
    const obj = await bucket.put(key, body, {
      onlyIf: createOnly(),
      httpMetadata: { contentType: 'application/octet-stream' },
      customMetadata: await protectionTag(bucket, id),
    });
    if (!obj) return fail('drop already exists', 409);
    return json({ ok: true, size: obj.size });
  }

  // ---- one multipart chunk ----
  if (action === 'part') {
    const maxParts = Math.ceil(max / PART_SIZE);
    if (!uploadId || !Number.isInteger(part) || part < 1 || part > maxParts) {
      return fail('invalid part');
    }
    const body = await readBody(request, PART_SIZE);
    if (!body) return fail('part empty or too large', 413);
    const mpu = bucket.resumeMultipartUpload(key, uploadId);
    try {
      const uploaded = await mpu.uploadPart(part, body);
      return json(uploaded);
    } catch {
      return fail('unknown upload', 404);
    }
  }

  return fail('unknown action');
}

export async function POST(request: Request) {
  const { env } = await cf();
  const bucket = env.BUCKET;
  const max = maxUploadBytes(env);
  const { id, action, uploadId } = params(request);
  if (!id) return fail('invalid drop id');
  const key = dropPathname(id);

  if (action === 'create') {
    const size = Number(new URL(request.url).searchParams.get('size'));
    if (!Number.isFinite(size) || size <= 0) return fail('size required');
    if (size > max) return fail(`max upload is ${Math.floor(max / 1024 / 1024)} MB`, 413);
    if (await bucket.head(key)) return fail('drop already exists', 409);
    const mpu = await bucket.createMultipartUpload(key, {
      httpMetadata: { contentType: 'application/octet-stream' },
      customMetadata: await protectionTag(bucket, id),
    });
    return json({ uploadId: mpu.uploadId, partSize: PART_SIZE });
  }

  if (action === 'complete') {
    if (!uploadId) return fail('uploadId required');
    const body = (await request.json().catch(() => null)) as {
      parts?: { partNumber: number; etag: string }[];
    } | null;
    const parts = body?.parts;
    const maxParts = Math.ceil(max / PART_SIZE);
    if (
      !Array.isArray(parts) ||
      parts.length === 0 ||
      parts.length > maxParts ||
      !parts.every((p) => Number.isInteger(p?.partNumber) && typeof p?.etag === 'string')
    ) {
      return fail('invalid parts list');
    }

    const mpu = bucket.resumeMultipartUpload(key, uploadId);
    // Never let a completed multipart upload replace an existing drop.
    if (await bucket.head(key)) {
      await mpu.abort().catch(() => {});
      return fail('drop already exists', 409);
    }
    try {
      const obj = await mpu.complete(parts.map(({ partNumber, etag }) => ({ partNumber, etag })));
      if (obj.size > max) {
        await bucket.delete(key);
        return fail('upload exceeds size limit', 413);
      }
      return json({ ok: true, size: obj.size });
    } catch {
      return fail('could not complete upload', 400);
    }
  }

  return fail('unknown action');
}

export async function DELETE(request: Request) {
  const { env } = await cf();
  const { id, uploadId } = params(request);
  if (!id || !uploadId) return fail('invalid request');
  await env.BUCKET.resumeMultipartUpload(dropPathname(id), uploadId)
    .abort()
    .catch(() => {});
  return json({ ok: true });
}
