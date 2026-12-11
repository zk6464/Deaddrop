import { cf } from '@/lib/r2';
import { chunkPathname, dropIdFromPathOrUrl, dropPathname } from '@/lib/drop-id';

// Burn-after-reading via Durable Object atomic claim.
//
// 1. POST to DropLockDO /claim → ACTIVE→CLAIMED (or 410).
// 2. Stream ciphertext from R2. When totalChunks > 1, each chunk is framed as
//    [u32 BE length][ciphertext bytes] so the client can re-split for AAD.
// 3. On stream end / error / cancel → DO /complete (PURGED + R2 delete).

export const dynamic = 'force-dynamic';

function gone(msg = 'This drop has already been opened or has expired.') {
  return new Response(msg, {
    status: 410,
    headers: { 'Cache-Control': 'no-store' },
  });
}

export async function GET(request: Request) {
  const param = new URL(request.url).searchParams.get('url') ?? '';
  const id = dropIdFromPathOrUrl(param);
  if (!id) return new Response('Bad request', { status: 400 });

  const { env, ctx } = await cf();
  const bucket = env.BUCKET;

  const doId = env.DROP_LOCK.idFromName(id);
  const stub = env.DROP_LOCK.get(doId);
  const claimRes = await stub.fetch('https://do/claim', { method: 'POST' });
  if (claimRes.status === 410) return gone();
  if (!claimRes.ok) {
    return new Response('claim failed', { status: 500, headers: { 'Cache-Control': 'no-store' } });
  }
  const claim = (await claimRes.json()) as {
    totalChunks: number;
    metaLen: number;
    totalSize: number;
  };

  // Load all chunk ArrayBuffers (ciphertext only; sizes are modest per chunk).
  const buffers: ArrayBuffer[] = [];
  for (let i = 0; i < claim.totalChunks; i++) {
    let obj = await bucket.get(chunkPathname(id, i));
    if (!obj) {
      if (i === 0 && claim.totalChunks === 1) {
        obj = await bucket.get(dropPathname(id));
      }
    }
    if (!obj) {
      ctx.waitUntil(
        stub.fetch('https://do/complete', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ dropId: id }),
        }),
      );
      return gone('drop incomplete or expired');
    }
    buffers.push(await obj.arrayBuffer());
  }

  // Build framed body: for multi-chunk, prefix each with u32 BE length.
  let totalBytes = 0;
  if (claim.totalChunks === 1) {
    totalBytes = buffers[0]!.byteLength;
  } else {
    for (const b of buffers) totalBytes += 4 + b.byteLength;
  }

  let burned = false;
  const burn = () => {
    if (burned) return;
    burned = true;
    ctx.waitUntil(
      stub
        .fetch('https://do/complete', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ dropId: id }),
        })
        .catch((e) => console.error('purge failed', id, e)),
    );
  };

  const body = new ReadableStream<Uint8Array>({
    start(controller) {
      try {
        if (claim.totalChunks === 1) {
          controller.enqueue(new Uint8Array(buffers[0]!));
        } else {
          for (const buf of buffers) {
            const len = new Uint8Array(4);
            new DataView(len.buffer).setUint32(0, buf.byteLength, false);
            controller.enqueue(len);
            controller.enqueue(new Uint8Array(buf));
          }
        }
        controller.close();
        burn();
      } catch (e) {
        controller.error(e);
        burn();
      }
    },
    cancel() {
      burn();
    },
  });

  return new Response(body, {
    headers: {
      'Content-Type': 'application/octet-stream',
      'Content-Length': String(totalBytes),
      'Cache-Control': 'no-store, private',
      'X-Content-Type-Options': 'nosniff',
      'X-Drop-Meta-Len': String(claim.metaLen),
      'X-Drop-Total-Chunks': String(claim.totalChunks),
      'X-Drop-Total-Size': String(claim.totalSize),
    },
  });
}
