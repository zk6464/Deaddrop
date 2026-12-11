import { cf } from '@/lib/r2';
import { isValidDropId } from '@/lib/drop-id';
import { hashDeleteToken } from '@/lib/crypto';

export const dynamic = 'force-dynamic';

export async function POST(request: Request) {
  const body = (await request.json().catch(() => null)) as {
    id?: string;
    deleteToken?: string;
  } | null;
  if (!body?.id || !isValidDropId(body.id) || !body.deleteToken) {
    return Response.json({ error: 'invalid request' }, { status: 400 });
  }

  const { env } = await cf();
  const tokenHash = await hashDeleteToken(body.deleteToken);
  const doId = env.DROP_LOCK.idFromName(body.id);
  const stub = env.DROP_LOCK.get(doId);
  const res = await stub.fetch('https://do/delete', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ deleteTokenHash: tokenHash, dropId: body.id }),
  });
  const data = await res.json().catch(() => ({}));
  return Response.json(data, { status: res.status, headers: { 'Cache-Control': 'no-store' } });
}
