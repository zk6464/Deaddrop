import { b64urlEncode } from '@/lib/encoding';
import { authPathname, dropPathname, isValidDropId, lockPathname } from '@/lib/drop-id';
import { createOnly, cf } from '@/lib/r2';
import { isB64urlOfLength, issueChallenge, loadAuthRecord, tokenMatches, type AuthRecord } from '@/lib/auth-server';

// Password-protected drops only. Passwords never come near this route.
//
//   PUT  /api/auth?id=<id>  body: { publicKey, tokenHash }  → register (before upload)
//   POST /api/auth?id=<id>  body: { token }                 → { challenge }
//
// The proof itself is submitted to POST /api/claim.

export const dynamic = 'force-dynamic';

const json = (body: unknown, status = 200) =>
  Response.json(body, { status, headers: { 'Cache-Control': 'no-store' } });
const fail = (error: string, status = 400) => json({ error }, status);

function dropId(request: Request): string | null {
  const id = new URL(request.url).searchParams.get('id') ?? '';
  return isValidDropId(id) ? id : null;
}

export async function PUT(request: Request) {
  const id = dropId(request);
  if (!id) return fail('invalid drop id');
  const body = (await request.json().catch(() => null)) as { publicKey?: unknown; tokenHash?: unknown } | null;
  if (!body || !isB64urlOfLength(body.publicKey, 32) || !isB64urlOfLength(body.tokenHash, 32)) {
    return fail('invalid registration');
  }

  const { env } = await cf();
  const bucket = env.BUCKET;
  // A password can't be added to a drop that already exists.
  if ((await bucket.head(dropPathname(id))) || (await bucket.head(lockPathname(id)))) {
    return fail('drop already exists', 409);
  }

  const record: AuthRecord = {
    v: 1,
    publicKey: body.publicKey,
    tokenHash: body.tokenHash,
    challengeKey: b64urlEncode(crypto.getRandomValues(new Uint8Array(32))),
  };
  const stored = await bucket.put(authPathname(id), JSON.stringify(record), { onlyIf: createOnly() });
  return stored ? json({ ok: true }) : fail('drop already exists', 409);
}

export async function POST(request: Request) {
  const id = dropId(request);
  if (!id) return fail('invalid drop id');
  const body = (await request.json().catch(() => null)) as { token?: unknown } | null;

  const { env } = await cf();
  const bucket = env.BUCKET;
  const record = await loadAuthRecord(bucket, id);
  if (!record || !(await bucket.head(dropPathname(id))) || (await bucket.head(lockPathname(id)))) {
    return fail('gone', 410);
  }
  if (!(await tokenMatches(record, body?.token))) return fail('bad_link', 403);

  return json({ challenge: await issueChallenge(record, id) });
}
