import { createOnly, cf } from '@/lib/r2';
import { authPathname, dropIdFromPathOrUrl, dropPathname, lockPathname } from '@/lib/drop-id';
import { MAX_ATTEMPTS } from '@/lib/auth';
import {
  challengeIsValid,
  destroyDrop,
  loadAuthRecord,
  proofIsValid,
  reserveAttempt,
  tokenMatches,
} from '@/lib/auth-server';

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
//
// Unprotected drops:  GET  /api/claim?url=drops/<id>.bin
// Password drops:     POST /api/claim?url=drops/<id>.bin
//                     body: { token, challenge, signature }
// A password drop is only locked, streamed and burned after its proof verifies.
// GET can't touch it, and a wrong password leaves it in place (until
// MAX_ATTEMPTS is used up, which destroys it).

export const dynamic = 'force-dynamic';

const fail = (error: string, status: number, extra?: object) =>
  Response.json({ error, ...extra }, { status, headers: { 'Cache-Control': 'no-store' } });

/** Drop ID from `url`: the drop key (drops/<id>.bin) or the bare ID. We only
 *  extract the ID and rebuild every key ourselves. */
function requestedId(request: Request): string | null {
  return dropIdFromPathOrUrl(new URL(request.url).searchParams.get('url') ?? '');
}

function gone() {
  return new Response('This drop has already been opened or has expired.', {
    status: 410,
    headers: { 'Cache-Control': 'no-store' },
  });
}

export async function GET(request: Request) {
  const id = requestedId(request);
  if (!id) return new Response('Bad request', { status: 400 });

  const { env, ctx } = await cf();
  // Checked before the lock, so an unauthenticated request has no side effects.
  const head = await env.BUCKET.head(dropPathname(id));
  if (head?.customMetadata?.protected) return fail('password_required', 401);

  return claimAndBurn(env.BUCKET, ctx, id, false);
}

export async function POST(request: Request) {
  const id = requestedId(request);
  if (!id) return new Response('Bad request', { status: 400 });
  const body = (await request.json().catch(() => null)) as {
    token?: unknown;
    challenge?: unknown;
    signature?: unknown;
  } | null;

  const { env, ctx } = await cf();
  const bucket = env.BUCKET;
  const head = await bucket.head(dropPathname(id));
  // POST is only for password drops. Fail closed if the verifier is missing.
  if (!head?.customMetadata?.protected || (await bucket.head(lockPathname(id)))) return gone();
  const record = await loadAuthRecord(bucket, id);
  if (!record) return gone();

  // Cheap checks first: neither of these spends a password attempt.
  if (!(await tokenMatches(record, body?.token))) return fail('bad_link', 403);
  if (!(await challengeIsValid(record, id, body?.challenge))) return fail('stale_challenge', 400);

  const attempt = await reserveAttempt(bucket, id);
  // No slot left. Don't destroy from here: the request holding the last slot
  // may be the right password. A wrong guess in that slot destroys the drop below.
  if (attempt === null) return fail('locked', 410);
  if (!(await proofIsValid(record, id, body!.challenge as string, body!.signature))) {
    const attemptsLeft = MAX_ATTEMPTS - attempt;
    if (attemptsLeft === 0) {
      await destroyDrop(bucket, id);
      return fail('locked', 410);
    }
    return fail('wrong_password', 401, { attemptsLeft });
  }

  return claimAndBurn(bucket, ctx, id, true);
}

/** Burn-after-reading. `proven` is true only after a password proof verified. */
async function claimAndBurn(
  bucket: R2Bucket,
  ctx: ExecutionContext,
  id: string,
  proven: boolean,
): Promise<Response> {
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

  // A protected upload can finish between GET's check and this read, so check
  // the object we actually got before releasing a byte of it.
  if (!proven && obj.customMetadata?.protected) {
    await obj.body.cancel();
    await bucket.delete(lockKey);
    return fail('password_required', 401);
  }

  // 3. Stream, then burn exactly once however the download ends.
  let burned = false;
  const burn = () => {
    if (burned) return;
    burned = true;
    ctx.waitUntil(bucket.delete([key, authPathname(id)]).catch((e) => console.error('burn failed', id, e)));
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
