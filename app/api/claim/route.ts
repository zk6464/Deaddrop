import { createOnly, cf } from '@/lib/r2';
import { dropIdFromPathOrUrl, dropPathname, lockPathname } from '@/lib/drop-id';

// Burn-after-reading: stream the encrypted drop to exactly one caller, then delete it.
//
// 1. Atomic claim: create locks/<id> with `If-None-Match: *`. R2 evaluates that
//    condition atomically, so if two people open the link at the same instant,
//    exactly one gets the drop and the other gets 410.
// 2. Stream the ciphertext from R2 to the client (no size limit on responses).
// 3. Delete the drop when the stream finishes, errors, or the client hangs up.
//
// The lock stays until the bucket's 1-day lifecycle rule removes it, so repeat
// requests keep answering 410 cheaply. Nothing here ever sees a key.

export const dynamic = 'force-dynamic';

function gone() {
  return new Response('This drop has already been opened or has expired.', {
    status: 410,
    headers: { 'Cache-Control': 'no-store' },
  });
}

export async function GET(request: Request) {
  // `url` is the drop key (drops/<id>.bin) or the bare ID. We only extract the
  // ID and rebuild every key ourselves.
  const param = new URL(request.url).searchParams.get('url') ?? '';
  const id = dropIdFromPathOrUrl(param);
  if (!id) return new Response('Bad request', { status: 400 });

  const { env, ctx } = await cf();
  const bucket = env.BUCKET;
  const key = dropPathname(id);
  const lockKey = lockPathname(id);

  // 1. Atomic claim. put() returns null when the precondition fails, i.e. the
  //    lock already exists because someone else claimed this drop first.
  const lock = await bucket.put(lockKey, '1', { onlyIf: createOnly() });
  if (!lock) return gone();

  // 2. Fetch the ciphertext.
  const obj = await bucket.get(key);
  if (!obj) {
    // Unknown or expired ID: release the lock so we don't litter the bucket.
    ctx.waitUntil(bucket.delete(lockKey));
    return gone();
  }

  // 3. Stream, then burn exactly once however the download ends.
  let burned = false;
  const burn = () => {
    if (burned) return;
    burned = true;
    ctx.waitUntil(bucket.delete(key).catch((e) => console.error('burn failed', id, e)));
  };

  const reader = obj.body.getReader();
  const body = new ReadableStream<Uint8Array>({
    async pull(controller) {
      try {
        const { done, value } = await reader.read();
        if (done) {
          controller.close();
          burn();
        } else {
          controller.enqueue(value);
        }
      } catch (e) {
        controller.error(e);
        burn();
      }
    },
    async cancel(reason) {
      await reader.cancel(reason).catch(() => {});
      burn();
    },
  });

  return new Response(body, {
    headers: {
      'Content-Type': 'application/octet-stream',
      'Content-Length': String(obj.size),
      'Cache-Control': 'no-store, private',
      'X-Content-Type-Options': 'nosniff',
    },
  });
}
