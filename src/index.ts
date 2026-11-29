// PACE-style Moderator on Workers: EC-ACT (act-ts) over the MOLE HTTP transport
// (draft-jms-mole-http-transport-01), with nullifiers in sharded SQLite Durable Objects.
//
// Prototype choices that are mine, not the drafts':
// - challenge-0001 payload is the credential context bytes (PROTOCOLS defines the real one).
// - request binding (ctxSpend) is SHA-256("METHOD https://host/path").
// - redeem-0001="" (type 0001, no endorsement): no Anchor, so issuance is unbounded here.
import { DurableObject } from 'cloudflare:workers';
import * as act from 'act-ts';

const params = act.createParams(8);
const EPOCH = new TextEncoder().encode('pace-demo.example/credits/2026-11');
const INITIAL_CREDITS = 10n;
const COST = 1n;

const b64u = (b: Uint8Array): string =>
  btoa(String.fromCharCode(...b)).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
const unb64u = (s: string): Uint8Array =>
  Uint8Array.from(atob(s.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat((4 - (s.length % 4)) % 4)), (c) =>
    c.charCodeAt(0)
  );
const hex = (b: Uint8Array): string => Array.from(b, (x) => x.toString(16).padStart(2, '0')).join('');

let keys: Promise<act.KeyPair> | undefined;
// EC-ACT key derivation takes a 48-byte seed; SHA-384 of the configured secret gives exactly that.
const getKeys = (env: Env) => {
  if (!env.MOLE_SEED) throw new Error('MOLE_SEED is not set');
  return (keys ??= crypto.subtle
    .digest('SHA-384', new TextEncoder().encode(env.MOLE_SEED))
    .then((seed) => act.deriveKeys(params, new Uint8Array(seed), 'pace-demo')));
};

async function spendContext(req: Request): Promise<Uint8Array> {
  const u = new URL(req.url);
  const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(`${req.method} ${u.origin}${u.pathname}`));
  return new Uint8Array(digest);
}

// Parses `Mole a="x", b="y"` into a map; rejects duplicates, as the draft requires.
function moleParams(header: string | null): Map<string, string> | null {
  if (!header?.startsWith('Mole ')) return null;
  const out = new Map<string, string>();
  for (const m of header.slice(5).matchAll(/([A-Za-z0-9-]+)="([^"]*)"/g)) {
    const name = m[1]!.toLowerCase();
    if (out.has(name)) throw new Error('duplicate parameter');
    out.set(name, m[2]!);
  }
  return out;
}

const json = (body: unknown, init: ResponseInit = {}) =>
  new Response(JSON.stringify(body, (_, v) => (typeof v === 'bigint' ? v.toString() : v)), {
    ...init,
    headers: { 'content-type': 'application/json', 'cache-control': 'no-store', ...init.headers },
  });

export class Nullifiers extends DurableObject {
  constructor(ctx: DurableObjectState, env: Env) {
    super(ctx, env);
    ctx.storage.sql.exec('CREATE TABLE IF NOT EXISTS spent (k TEXT PRIMARY KEY, update_b64 TEXT NOT NULL)');
  }
  // Atomic first-writer-wins: returns whether this call recorded it, and the recorded update.
  record(k: string, update: string): { fresh: boolean; update: string } {
    const prior = this.ctx.storage.sql.exec<{ update_b64: string }>('SELECT update_b64 FROM spent WHERE k = ?', k).toArray()[0];
    if (prior) return { fresh: false, update: prior.update_b64 };
    this.ctx.storage.sql.exec('INSERT INTO spent (k, update_b64) VALUES (?, ?)', k, update);
    return { fresh: true, update };
  }
  lookup(k: string): string | null {
    return this.ctx.storage.sql.exec<{ update_b64: string }>('SELECT update_b64 FROM spent WHERE k = ?', k).toArray()[0]?.update_b64 ?? null;
  }
}

// Shard by nullifier prefix: atomicity is per nullifier, so shards never need to coordinate.
// SHARD_HEX_CHARS: 0 = one Durable Object, 1 = 16 shards, 2 = 256 shards.
const shard = (env: Env, k: string) =>
  env.NULLIFIERS.get(env.NULLIFIERS.idFromName(`n-${k.slice(0, Number(env.SHARD_HEX_CHARS ?? '2'))}`));

export default {
  async fetch(req: Request, env: Env): Promise<Response> {
    const url = new URL(req.url);
    const { skM, pkM } = await getKeys(env);

    if (url.pathname === '/config') {
      return json({ pk: b64u(act.encodePublicKey(pkM)), epoch: new TextDecoder().decode(EPOCH), L: 8, cost: COST });
    }

    if (url.pathname === '/issue' && req.method === 'POST') {
      const p = moleParams(req.headers.get('authorization'));
      const ir = p?.get('credential-request-0001');
      if (!p || p.get('redeem-0001') !== '' || !ir) return new Response('malformed', { status: 400 });
      const t0 = performance.now();
      const resp = await act.issueResponse(params, skM, EPOCH, INITIAL_CREDITS, act.decodeIssueRequest(unb64u(ir)));
      const ms = performance.now() - t0;
      return new Response(null, {
        headers: { 'mole-credential': `response-0001="${b64u(act.encodeIssueResponse(resp))}"`, 'cache-control': 'no-store', 'x-moderator-ms': ms.toFixed(1) },
      });
    }

    if (url.pathname === '/recover' && req.method === 'POST') {
      const k = moleParams(req.headers.get('authorization'))?.get('recovery-0001');
      const update = k ? await shard(env, k).lookup(k) : null;
      if (update === null) return new Response(null, { status: 404 });
      return new Response(null, { headers: { 'mole-credential': `update-0001="${update}"`, 'cache-control': 'no-store' } });
    }

    if (url.pathname === '/resource') {
      const p = moleParams(req.headers.get('authorization'));
      const pres = p?.get('presentation-0001');
      if (!pres) {
        // Public baseline, with an optional presentation challenge on the 200 (transport draft 6.3).
        return new Response('baseline\n', { headers: { 'www-authenticate': `Mole challenge-0001="${b64u(EPOCH)}"` } });
      }
      const t0 = performance.now();
      let verified: act.VerifiedSpend;
      try {
        verified = await act.verifySpend(params, skM, EPOCH, await spendContext(req), act.decodeSpend(params, unb64u(pres)));
      } catch (e) {
        return new Response(`invalid presentation: ${(e as Error).message}\n`, {
          status: 401,
          headers: { 'www-authenticate': `Mole challenge-0001="${b64u(EPOCH)}"` },
        });
      }
      if (verified.s < COST) return new Response('insufficient spend\n', { status: 403 });
      const verifyMs = performance.now() - t0;
      // Abuse decision is made before the operation; NoUpdate ends the chain (empty update-0001).
      const abusive = url.searchParams.get('abuse') === '1';
      const update = abusive ? '' : b64u(act.encodeRefund(await act.issueRefund(verified, 0n)));
      const k = hex(verified.nullifier);
      const rec = await shard(env, k).record(k, update);
      const totalMs = performance.now() - t0;
      const headers = {
        'mole-credential': `update-0001="${rec.update}"`,
        'cache-control': 'no-store',
        'x-moderator-verify-ms': verifyMs.toFixed(1),
        'x-moderator-total-ms': totalMs.toFixed(1),
      };
      if (!rec.fresh) return new Response('duplicate presentation\n', { status: 409, headers });
      return new Response(abusive ? 'operation refused, chain ended\n' : 'budgeted\n', { status: abusive ? 403 : 200, headers });
    }

    return new Response('not found\n', { status: 404 });
  },
} satisfies ExportedHandler<Env>;
