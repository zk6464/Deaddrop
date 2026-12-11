// Cloudflare Durable Object: DropLockDO
//
// Single-threaded lifecycle for each drop:
//   ACTIVE  → first valid claim → CLAIMED  → stream finishes / abort → PURGED
//
// Concurrent claims after the first receive 410 Gone immediately.
// A hashed deleteToken lets the sender revoke an unopened drop.
//
// State is kept in DO storage; R2 objects are deleted on PURGED.

export type DropState = 'ACTIVE' | 'CLAIMED' | 'PURGED';

export interface DropHeader {
  state: DropState;
  totalChunks: number;
  metaLen: number;
  totalSize: number;
  /** SHA-256 (base64url) of the raw delete token. Never store the raw token. */
  deleteTokenHash: string | null;
  claimedAt?: number;
  createdAt: number;
}

export class DropLockDO implements DurableObject {
  private state: DurableObjectState;
  private env: Env;

  constructor(state: DurableObjectState, env: Env) {
    this.state = state;
    this.env = env;
  }

  async fetch(request: Request): Promise<Response> {
    const url = new URL(request.url);
    const action = url.pathname.replace(/^\//, '') || 'status';

    try {
      switch (action) {
        case 'init':
          return this.handleInit(request);
        case 'claim':
          return this.handleClaim(request);
        case 'complete':
          return this.handleComplete(request);
        case 'delete':
          return this.handleDelete(request);
        case 'status':
          return this.handleStatus();
        default:
          return json({ error: 'unknown action' }, 400);
      }
    } catch (e) {
      return json({ error: (e as Error).message || 'do error' }, 500);
    }
  }

  private async load(): Promise<DropHeader | null> {
    return (await this.state.storage.get<DropHeader>('header')) ?? null;
  }

  private async save(h: DropHeader): Promise<void> {
    await this.state.storage.put('header', h);
  }

  /** Sender registers the drop after all R2 chunks are uploaded. */
  private async handleInit(request: Request): Promise<Response> {
    if (request.method !== 'POST') return json({ error: 'POST required' }, 405);
    const body = (await request.json()) as {
      totalChunks?: number;
      metaLen?: number;
      totalSize?: number;
      deleteTokenHash?: string | null;
    };
    if (
      !Number.isInteger(body.totalChunks) ||
      body.totalChunks! < 1 ||
      !Number.isInteger(body.metaLen) ||
      body.metaLen! < 0 ||
      !Number.isFinite(body.totalSize) ||
      body.totalSize! < 0
    ) {
      return json({ error: 'invalid init payload' }, 400);
    }

    const existing = await this.load();
    if (existing && existing.state !== 'PURGED') {
      return json({ error: 'drop already exists' }, 409);
    }

    const header: DropHeader = {
      state: 'ACTIVE',
      totalChunks: body.totalChunks!,
      metaLen: body.metaLen!,
      totalSize: body.totalSize!,
      deleteTokenHash: body.deleteTokenHash ?? null,
      createdAt: Date.now(),
    };
    await this.save(header);
    return json({ ok: true, state: 'ACTIVE' });
  }

  /**
   * Atomic claim. First caller transitions ACTIVE → CLAIMED and receives
   * authorization to stream. Everyone else gets 410.
   */
  private async handleClaim(request: Request): Promise<Response> {
    if (request.method !== 'POST') return json({ error: 'POST required' }, 405);
    const header = await this.load();
    if (!header || header.state === 'PURGED') {
      return json({ error: 'gone' }, 410);
    }
    if (header.state === 'CLAIMED') {
      return json({ error: 'already claimed' }, 410);
    }

    header.state = 'CLAIMED';
    header.claimedAt = Date.now();
    await this.save(header);

    // Short-lived authorization: the claim route may now stream R2 objects.
    // Token is just the DO id + timestamp; the DO itself is the source of truth.
    return json({
      ok: true,
      state: 'CLAIMED',
      totalChunks: header.totalChunks,
      metaLen: header.metaLen,
      totalSize: header.totalSize,
      claimedAt: header.claimedAt,
    });
  }

  /** Called after stream completes or aborts — purge R2 and mark PURGED. */
  private async handleComplete(request: Request): Promise<Response> {
    if (request.method !== 'POST') return json({ error: 'POST required' }, 405);
    const header = await this.load();
    if (!header) return json({ ok: true, state: 'PURGED' });

    const body = (await request.json().catch(() => ({}))) as { dropId?: string };
    const dropId = body.dropId;
    if (dropId && this.env.BUCKET) {
      await purgeR2(this.env.BUCKET, dropId, header.totalChunks);
    }

    header.state = 'PURGED';
    await this.save(header);
    // Optional: alarm to self-destruct storage later
    await this.state.storage.deleteAll().catch(() => {});
    return json({ ok: true, state: 'PURGED' });
  }

  /** Sender revoke via deleteToken (hash comparison). Only while ACTIVE. */
  private async handleDelete(request: Request): Promise<Response> {
    if (request.method !== 'POST') return json({ error: 'POST required' }, 405);
    const header = await this.load();
    if (!header || header.state === 'PURGED') {
      return json({ error: 'gone' }, 410);
    }
    if (header.state === 'CLAIMED') {
      return json({ error: 'already claimed; cannot revoke' }, 409);
    }

    const body = (await request.json()) as { deleteTokenHash?: string; dropId?: string };
    if (!header.deleteTokenHash || body.deleteTokenHash !== header.deleteTokenHash) {
      return json({ error: 'invalid delete token' }, 403);
    }

    if (body.dropId && this.env.BUCKET) {
      await purgeR2(this.env.BUCKET, body.dropId, header.totalChunks);
    }
    header.state = 'PURGED';
    await this.save(header);
    await this.state.storage.deleteAll().catch(() => {});
    return json({ ok: true, state: 'PURGED' });
  }

  private async handleStatus(): Promise<Response> {
    const header = await this.load();
    if (!header) return json({ state: 'PURGED' });
    return json({
      state: header.state,
      totalChunks: header.totalChunks,
      metaLen: header.metaLen,
      totalSize: header.totalSize,
      createdAt: header.createdAt,
      claimedAt: header.claimedAt,
    });
  }
}

async function purgeR2(bucket: R2Bucket, dropId: string, totalChunks: number): Promise<void> {
  const keys: string[] = [];
  for (let i = 0; i < totalChunks; i++) {
    keys.push(`drops/${dropId}/${i}.bin`);
  }
  keys.push(`drops/${dropId}/header.json`);
  keys.push(`drops/${dropId}.bin`); // legacy single-blob key
  // R2 delete accepts up to 1000 keys
  while (keys.length) {
    const batch = keys.splice(0, 1000);
    await bucket.delete(batch);
  }
}

function json(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' },
  });
}

// Minimal Env shape for the DO (BUCKET binding + anything else OpenNext injects).
interface Env {
  BUCKET: R2Bucket;
}
