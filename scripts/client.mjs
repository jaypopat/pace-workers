// Client for the PACE Moderator demo. Usage: bun scripts/client.mjs <base-url> [timing-spends]
import * as act from 'act-ts';

const BASE = process.argv[2] ?? 'http://127.0.0.1:8787';
const params = act.createParams(8);
const b64u = (b) => Buffer.from(b).toString('base64url');
const unb64u = (s) => new Uint8Array(Buffer.from(s, 'base64url'));
const hex = (b) => Buffer.from(b).toString('hex');
const param = (h, name) => h?.match(new RegExp(`${name}="([^"]*)"`))?.[1];
const ms = (t0) => performance.now() - t0;
const median = (xs) => [...xs].sort((a, b) => a - b)[Math.floor(xs.length / 2)];
let failures = 0;
const check = (label, ok, detail = '') => {
  if (!ok) failures++;
  console.log(`${ok ? 'PASS' : 'FAIL'}  ${label}${detail ? `  (${detail})` : ''}`);
};

const cfg = await (await fetch(`${BASE}/config`)).json();
const pkM = act.decodePublicKey(unb64u(cfg.pk));
const EPOCH = new TextEncoder().encode(cfg.epoch);
const ctxFor = async (method, path) =>
  new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(`${method} ${new URL(BASE).origin}${path}`)));

async function issue() {
  const { state, request } = await act.issueRequest(params);
  const r = await fetch(`${BASE}/issue`, {
    method: 'POST',
    headers: { authorization: `Mole redeem-0001="", credential-request-0001="${b64u(act.encodeIssueRequest(request))}"` },
  });
  const resp = act.decodeIssueResponse(params, unb64u(param(r.headers.get('mole-credential'), 'response-0001')));
  return act.finalizeIssue(params, pkM, EPOCH, state, resp);
}

// One spend of `cost` against /resource. Returns the new credential (or null if the chain ended).
async function spend(credential, { query = '', bindPath = '/resource', stats } = {}) {
  let t0 = performance.now();
  const { state, proof } = await act.proveSpend(params, credential, EPOCH, BigInt(cfg.cost), 0n, await ctxFor('GET', bindPath));
  const proveMs = ms(t0);
  const pres = b64u(act.encodeSpend(proof));
  t0 = performance.now();
  const r = await fetch(`${BASE}/resource${query}`, { headers: { authorization: `Mole presentation-0001="${pres}"` } });
  const rttMs = ms(t0);
  const update = param(r.headers.get('mole-credential'), 'update-0001');
  stats?.push({ proveMs, rttMs, verifyMs: Number(r.headers.get('x-moderator-verify-ms')), totalMs: Number(r.headers.get('x-moderator-total-ms')), bytes: pres.length });
  let next = null;
  if (update) {
    t0 = performance.now();
    next = await act.finalizeRefund(params, pkM, EPOCH, state, act.decodeRefund(params, unb64u(update)));
    stats && (stats.at(-1).finalizeMs = ms(t0));
  }
  return { status: r.status, update, next, pres, nullifier: hex(unb64u(pres).subarray(0, 32)) };
}

// 1. Baseline without evidence, with an optional challenge on the 200.
const base = await fetch(`${BASE}/resource`);
check('public baseline served without a credential', base.status === 200 && /^Mole challenge-0001=/.test(base.headers.get('www-authenticate') ?? ''));

// 2. Issue two independent budgets (think: two installs of the same agent).
let A = await issue();
let B = await issue();
check('issued two credentials', A.c === 10n && B.c === 10n, `A=${A.c} B=${B.c}`);

// 3. A spends; balance drops by one per accepted operation.
const s1 = await spend(A);
check('A spend accepted, balance 10 -> 9', s1.status === 200 && s1.next?.c === 9n, `status ${s1.status}, c=${s1.next?.c}`);
A = s1.next;

// 4. Replay of the same presentation: 409 with the recorded update, no second operation.
const replay = await fetch(`${BASE}/resource`, { headers: { authorization: `Mole presentation-0001="${s1.pres}"` } });
check('replayed presentation rejected with 409 + same update', replay.status === 409 && param(replay.headers.get('mole-credential'), 'update-0001') === s1.update);

// 5. Recovery by nullifier returns the recorded update.
const rec = await fetch(`${BASE}/recover`, { method: 'POST', headers: { authorization: `Mole recovery-0001="${s1.nullifier}"` } });
check('recovery returns the recorded update', rec.status === 200 && param(rec.headers.get('mole-credential'), 'update-0001') === s1.update);

// 6. Request binding: a proof bound to another path fails at /resource.
const wrong = await spend(A, { bindPath: '/elsewhere' });
check('proof bound to another request is rejected (401)', wrong.status === 401 && !wrong.update, `status ${wrong.status}`);
// A's credential was consumed by that attempt client-side; act-ts refuses reuse, so re-issue for A's chain demo.
A = await issue();

// 7. Abuse on A: Moderator records NoUpdate. A's chain ends; B is untouched.
const abused = await spend(A, { query: '?abuse=1' });
check('abusive spend ends A chain (empty update-0001)', abused.status === 403 && abused.update === '' && abused.next === null, `status ${abused.status}`);
const sb = await spend(B);
check('B independent budget still works after A ban', sb.status === 200 && sb.next?.c === 9n, `status ${sb.status}, c=${sb.next?.c}`);
B = sb.next;

// 8. Bounded: B exhausts its 9 remaining credits, then cannot prove a spend.
const stats = [];
for (let i = 0; i < 9; i++) {
  const r = await spend(B, { stats });
  if (r.status !== 200) throw new Error(`unexpected ${r.status}`);
  B = r.next;
}
let exhausted = false;
try {
  await act.proveSpend(params, B, EPOCH, 1n, 0n, await ctxFor('GET', '/resource'));
} catch {
  exhausted = true;
}
check('budget exhausted at 0, no further spend provable', B.c === 0n && exhausted, `c=${B.c}`);

// 9. Timing over more spends with fresh credentials (10 credits each).
const N = Number(process.argv[3] ?? 10);
let C = await issue();
for (let i = 0; i < N; i++) {
  if (C.c === 0n) C = await issue();
  const r = await spend(C, { stats });
  if (r.status !== 200) throw new Error(`unexpected ${r.status} during timing run`);
  C = r.next;
}
const col = (k) => stats.map((s) => s[k]);
console.log(
  `\nTiming over ${stats.length} spends (median ms): client prove ${median(col('proveMs')).toFixed(1)}, ` +
    `moderator verify ${median(col('verifyMs')).toFixed(1)}, moderator verify+refund+DO ${median(col('totalMs')).toFixed(1)}, ` +
    `round trip ${median(col('rttMs')).toFixed(1)}, client finalize ${median(col('finalizeMs')).toFixed(1)}; presentation ${stats[0].bytes} b64u chars`
);
process.exit(failures ? 1 : 0);
