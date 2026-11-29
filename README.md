# pace-workers

A PACE / MOLE Moderator on Cloudflare Workers: anonymous credit budgets ([EC-ACT](https://datatracker.ietf.org/doc/draft-schlesinger-mole-ec-act/)) carried over the [MOLE HTTP transport](https://datatracker.ietf.org/doc/draft-jms-mole-http-transport/), with spent nullifiers stored in SQLite-backed Durable Objects.

It exists to answer practical questions about [PACE](https://datatracker.ietf.org/doc/draft-meunier-webbotauth-capacity-management/) on Workers: what a spend costs in CPU, where the latency comes from, and how the nullifier store should be laid out. It is a prototype, not an implementation of the full drafts. Its wire formats follow EC-ACT in draft-jms-mole-protocols-01 (Section 5.2) and draft-jms-mole-http-transport-01 (Sections 3 to 6).

Live: `https://pace-moderator.incident-agent.workers.dev`

## What it does

| Endpoint | Behavior |
| --- | --- |
| `GET /config` | Moderator public key `pk`, its `keyId` (SHA-256 of the encoded key), `credentialContext`, credit size (`L` = 8), `cost` per request and `maxTopUp` (0) |
| `POST /issue` (issuance) | `Authorization: Mole redeem-0001="", credential-request-0001=…` carrying an IssuanceRequest (truncated key id, credential context, EC-ACT IssueRequest). Returns `Mole-Credential: response-0001=…` with 10 credits, or 400 if the key id or context does not match |
| `POST /issue` (recovery) | `Authorization: Mole recovery-0001=…` carrying the 96-byte recovery handle `key_id \|\| nullifier \|\| SHA-256(presentation)`. Returns 200 with the recorded `update-0001`, or 404 without `Mole-Credential` when no result with that digest is recorded (HTTP transport Section 6.4) |
| `GET /resource` | With no credential: the public baseline, plus `WWW-Authenticate: Mole challenge-0001=…` on the 200. The challenge is the EC-ACT Challenge: spend amount 1, top-up 0, the credential context, and a request context of `METHOD origin+path` |
| `GET /resource` + `Authorization: Mole presentation-0001=…` | Takes a PresentationAndUpdate (`key_id` plus SpendMessage). A byte-identical replay gets 409 with the recorded update, without verifying again. Other octets under a recorded nullifier get 401. Amounts that differ from the challenge get 403. Otherwise it verifies the spend against `ctx_spend = SHA-256(challenge)`, records the result atomically, and returns `Mole-Credential: update-0001=…`. `?abuse=1` records an empty update, which ends that credential chain |

Nullifiers live in a Durable Object namespace sharded by nullifier prefix (`SHARD_HEX_CHARS`: 0 = one object, 1 = 16, 2 = 256). Each row is keyed by `key_id:nullifier` and holds the presentation digest and the recorded update. Atomicity is only needed per nullifier, so shards never coordinate.

## Results on deployed Workers (2026-11-29)

Deployed numbers below come from the Workers Paid deployment before the `-01` wire alignment (which adds a pre-verify Durable Object lookup and a 32-byte `key_id`, taking presentation size from 1914 to 1956 base64url characters).

| Measure | Value | Source |
| --- | --- | --- |
| CPU per budgeted `/resource` (1 shard, n = 102) | p50 18 ms, p95 33 ms, max 46 ms | Workers Observability `$workers.cpuTimeMs` |
| Wall time per budgeted `/resource` (1 shard, n = 102) | p50 41 ms, p95 70 ms | Workers Observability `$workers.wallTimeMs` |
| CPU per budgeted `/resource` (256 shards, n = 153) | p50 25 ms, p95 48 ms, max 59 ms | Workers Observability `$workers.cpuTimeMs` |
| Wall time per budgeted `/resource` (256 shards, n = 153) | p50 258 ms, p95 381 ms | Workers Observability `$workers.wallTimeMs` |
| CPU for `/issue` (n = 35) | p50 5 ms, p95 82 ms, max 86 ms | Workers Observability `$workers.cpuTimeMs` |
| CPU for rejected `/resource` 401 (n = 5) | p50 31 ms, p95 53 ms | Workers Observability `$workers.cpuTimeMs` |
| Durable Object SQLite CPU (n = 11) | p50 1 ms, p95 2 ms | Workers Observability (`durableObject`) |
| Round trip from the client, 1 shard | 75 to 84 ms | client-side median |
| Presentation size (`L = 8`, with `key_id`) | 1956 base64url chars (1467 bytes) | `scripts/client.ts` |

### Where the CPU goes

Local profiling in `workerd`, Bun 1.4.4, and Node 24.11.1 (same 16-core Linux host, 3 to 5 warmup spends) corrects an earlier assumption in this repo:

- **`workerd` does not fall back to pure-JS `@noble/curves`.** `sigma-proofs` (`webcrypto.ts`) runs its WebCrypto ECDH scalar multiplication path in `workerd` with zero errors. Disabling WebCrypto makes `workerd` about 2x slower (17 ms vs 8 ms verify at `L = 8`).
- **One budgeted spend makes 242 WebCrypto calls at `L = 8`.** `verifySpend` makes 226 calls (63 `importKey`, 35 `exportKey`, 128 `deriveBits`) and takes about 90% of server crypto CPU. `issueRefund` makes 16 calls (8 `importKey`, 4 `exportKey`, 4 `deriveBits`) and takes about 10%. Decoding and encoding are under 4%.
- **CPU time matches across runtimes, while wall time hides threadpool parallelism.** At `L = 8` (`n = 40`):
  - Bun WebCrypto: `verify + refund` is 4.09 ms wall, 16.50 ms CPU (`proveSpend` is 5.14 ms wall, 16.67 ms CPU).
  - Node WebCrypto: `verify + refund` is 9.56 ms wall, 19.55 ms CPU (`proveSpend` is 10.40 ms wall, 19.44 ms CPU).
  - Local `workerd` WebCrypto (`n = 15`): `verify` is 8 ms (range 7 to 12 ms), `refund` is 1 ms. Pure-JS noble in `workerd`: `verify` is 17 ms (range 16 to 18 ms), `refund` is 2 ms.
  - Deployed Workers run single-threaded per isolate, so the 18 ms deployed `cpuTimeMs` matches Node's 19.55 ms and Bun's 16.50 ms CPU time.
- **Cost scales linearly with `L` in local `workerd` (`n = 15`):**

| `L` | SpendMessage bytes | `verifySpend` WebCrypto calls (`import`/`export`/`derive`) | `workerd` WebCrypto verify | `workerd` noble verify |
| --- | --- | --- | --- | --- |
| 8 | 1435 | 226 (63 / 35 / 128) | 8 ms (7 to 12) | 17 ms (16 to 18) |
| 16 | 2467 | 386 (103 / 59 / 224) | 14 ms (14 to 16) | 28 ms (27 to 30) |
| 32 | 4531 | 706 (183 / 107 / 416) | 26 ms (26 to 28) | 51 ms (49 to 54) |

What the numbers say:

- **Budgeted spends exceed the Workers Free plan's 10 ms CPU limit even on WebCrypto.** At `L = 8`, deployed `cpuTimeMs` is 18 ms p50 and 33 ms p95 on Workers Paid. Cutting below 10 ms on Workers requires fewer JS-to-BoringSSL crossings or a native/WASM P-256 multi-scalar multiplication primitive rather than 242 individual WebCrypto calls.
- **Sharding hurts at low volume.** With 256 shards, nearly every spend hits a cold Durable Object, taking wall time from 41 ms p50 to 258 ms p50 (and 70 ms p95 to 381 ms p95). Shard only when one object's write throughput is the bottleneck.
- **In-Worker timers hide both JS and WebCrypto CPU.** In deployed Workers, `performance.now()` did not advance across `verifySpend` or `issueRefund` (verify timer read 0 ms), so the earlier 23 ms in-Worker server timer measured only the Durable Object RPC. True Worker wall time (`$workers.wallTimeMs`) is 41 ms p50 (18 ms crypto CPU plus about 23 ms DO RPC).

## What is not real yet

- No Anchor. Issuance is unlimited (`redeem-0001=""`), so there is no per-person or per-account cap.
- The request context binds only the method, origin and path. The query and the body are not covered, so a presentation for `GET /resource` authorizes any query on that path.
- There is no result retention period. Results are never deleted, and `/config` does not publish a retention period or the ciphersuite.
- One key and one credential context. Rotation and context rollover (Section 6 of the MOLE protocols draft) are not implemented, and records do not store `ctx_cred`.
- A malformed presentation gets 401 with a fresh challenge, not the 400 that HTTP transport Section 6.5 lists. Canonical base64url is not enforced.
- Redemptions use one global context, so they would be linkable across Moderators ([MOLE #182](https://github.com/Moderation-of-unLinkable-Endorsements/internet-drafts/issues/182)).
- The crypto library is experimental and unaudited.

## Run it

```sh
git submodule update --init
bun install
cp .dev.vars.example .dev.vars   # set MOLE_SEED to a long random string
bun test                         # wire codec unit tests (src/*.test.ts)
bun run dev                      # cf dev, on http://localhost:5173
bun run client http://localhost:5173 40
```

Deploy with `bun run deploy`. To set or rotate the seed, pass it with the deploy: `printf 'MOLE_SEED=%s\n' "$(openssl rand -hex 32)" > .secrets.env && bun run deploy --secrets-file .secrets.env`. Rotating the seed invalidates every issued credential.

Tooling: Bun installs packages and runs the client. `cf` (configured by `cloudflare.config.ts`, bundled by Vite) runs dev, build and deploy under Node, because `cf` can't load its config on Bun. `bun run typecheck` regenerates `.cloudflare/types` and checks the Worker and the client separately, since they target different runtimes. The unit tests are checked with the client, because they run on Bun. The Worker reaches its Durable Object through `ctx.exports.Nullifiers`, so the class needs no binding.

`act-ts` and `sigma-proofs` come from the [thibmeu/act-ts](https://github.com/thibmeu/act-ts) submodule at `deps/act-ts` (neither package is published to npm). `bun install` builds the submodule into its gitignored `dist/` directory via `postinstall` and symlinks `act-ts` with `link:`. EC-ACT key derivation needs a 48-byte seed, so the Worker uses SHA-384 of `MOLE_SEED`.

## Related

- [PACE #9](https://github.com/thibmeu/draft-capacity-management/issues/9): composing capacity and permission evidence
- [MOLE #186](https://github.com/Moderation-of-unLinkable-Endorsements/internet-drafts/issues/186): a distinct header instead of `Authorization`
- [MOLE #188](https://github.com/Moderation-of-unLinkable-Endorsements/internet-drafts/issues/188): splitting moderation from redemption
