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

The same Worker serves a demo page at `/` (`index.html` and `web/`). It runs the `act-ts` client in the browser and spends real credits against this Moderator: issue, spend, replay, misbehave and recover. The Poppy step shows the header sizes measured by `scripts/poppy-probe.ts`; it does not run Poppy in the browser.

Nullifiers live in a Durable Object namespace sharded by nullifier prefix (`SHARD_HEX_CHARS`: 0 = one object, 1 = 16, 2 = 256). Each row is keyed by `key_id:nullifier` and holds the presentation digest and the recorded update. Atomicity is only needed per nullifier, so shards never coordinate.

## Results on deployed Workers (2026-11-30)

Measured on Workers Paid against `https://pace-moderator.incident-agent.workers.dev` (version `df59d0b4`, MOLE `-01` wire format with 1 shard). All 10 checks in `scripts/client.ts` and all 24 checks in `scripts/poppy-probe.ts` pass against the live Worker. The pre-`-01` 1-DO-RPC and 256-shard rows below come from the prior deploy on the same account for comparison.

| Measure | Value | Source |
| --- | --- | --- |
| CPU per budgeted `/resource` (1 shard, `-01`, n = 112) | p50 18 ms, p95 26 ms, max 30 ms | Workers Observability `$workers.cpuTimeMs` |
| Wall time per budgeted `/resource` (1 shard, `-01`, 2 DO RPCs, n = 112) | p50 62 ms, p95 85 ms | Workers Observability `$workers.wallTimeMs` |
| Replay `/resource` 409 (lookup before verify, n = 1) | 1 ms CPU, 28 ms wall | Workers Observability |
| CPU for `/issue` (`-01`, n = 12) | p50 3 ms, p95 41 ms | Workers Observability `$workers.cpuTimeMs` |
| Round trip from the client (1 shard, `-01`, n = 109) | median 101 ms | `scripts/client.ts` |
| Presentation size (`L = 8`, with `key_id`) | 1956 base64url chars (1467 bytes) | `scripts/client.ts` |
| Prior deploy: 1 shard, 1 DO RPC (pre-`-01`, n = 102) | CPU p50 18 ms (p95 33 ms), wall p50 41 ms (p95 70 ms) | Workers Observability |
| Prior deploy: 256 shards, 1 DO RPC (pre-`-01`, n = 153) | CPU p50 25 ms (p95 48 ms), wall p50 258 ms (p95 381 ms) | Workers Observability |
| Prior deploy: Durable Object SQLite CPU (n = 11) | p50 1 ms, p95 2 ms | Workers Observability (`durableObject`) |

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

- **Budgeted spends exceed the Workers Free plan's 10 ms CPU limit even on WebCrypto.** At `L = 8`, deployed `cpuTimeMs` is 18 ms p50 and 26 ms p95 on Workers Paid. Cutting below 10 ms on Workers requires fewer JS-to-BoringSSL crossings or a native/WASM P-256 multi-scalar multiplication primitive rather than 242 individual WebCrypto calls.
- **Lookup-before-verify trades fresh-spend latency for replay CPU.** Following Section 5.2.3.2 literally (DO `lookup` before `verifySpend`, DO `record` after `issueRefund`) drops replay 409 CPU from 25 ms to 1 ms, but adds a second Durable Object RPC on every fresh spend, taking Worker wall time from 41 ms p50 to 62 ms p50 (`+21 ms`) and client RTT from ~80 ms to 101 ms. When replays are rare and the DO sits in another colo, optimistic verify plus a single atomic `record` saves one DO hop per spend.
- **Sharding hurts at low volume.** With 256 shards, nearly every spend hits a cold Durable Object, taking wall time from 41 ms p50 to 258 ms p50 (and 70 ms p95 to 381 ms p95). Shard only when one object's write throughput is the bottleneck.
- **In-Worker timers hide both JS and WebCrypto CPU.** In deployed Workers, `performance.now()` did not advance across `verifySpend` (`x-moderator-verify-ms` reads `0.0`), so single-RPC server timers measured only the Durable Object RPC. Use `$workers.cpuTimeMs` and `$workers.wallTimeMs` from Workers Observability instead.

## What is not real yet

- No Anchor. Issuance is unlimited (`redeem-0001=""`), so there is no per-person or per-account cap.
- The request context binds only the method, origin and path. The query and the body are not covered, so a presentation for `GET /resource` authorizes any query on that path.
- There is no result retention period. Results are never deleted, and `/config` does not publish a retention period or the ciphersuite.
- One key and one credential context. Rotation and context rollover (Section 6 of the MOLE protocols draft) are not implemented, and records do not store `ctx_cred`.
- A malformed presentation gets 401 with a fresh challenge, not the 400 that HTTP transport Section 6.5 lists. Canonical base64url is not enforced.
- Redemptions use one global context, so they would be linkable across Moderators ([MOLE #182](https://github.com/Moderation-of-unLinkable-Endorsements/internet-drafts/issues/182)).
- The crypto library is experimental and unaudited.

## Poppy + MOLE friction log

`scripts/poppy-probe.ts` runs the real `@descope/poppy-agent` SDK (Poppy 1.0, submodule `deps/poppy-agent` at `a261110`) against a local `cf dev` Moderator. An in-process gateway serves `https://site.example` and its issuer `https://auth.site.example`. It serves Poppy 1.0 discovery, an OpenAPI description that lists `https://site.example/resource`, OAuth metadata and a token endpoint. It proxies `/config`, `/issue` and `/resource` to the Moderator. It records each request as the agent sent it, and the probe verifies Web Bot Auth signatures by rebuilding the RFC 9421 signature base. All 24 checks pass (2026-11-30).

Behind the gateway, the Moderator binds `request_context` to the URL it receives, `GET http://localhost:5173/resource`, not the URL the agent requested. The spend verifies because the wrapper proves against the Challenge it was served.

Three claims about the SDK, checked at `a261110`:

| Claim | Evidence |
| --- | --- |
| `@descope/poppy-agent` is not on npm | `registry.npmjs.org/@descope%2Fpoppy-agent` returns 404, so this repo links the submodule |
| `Session` deletes a caller's `Authorization` header | `session.ts:259` in `fetchPage()` on every request, `session.ts:395` in `fetch()` when it has no token. Probe scenario 1 |
| A 401 without `error="invalid_token"` keeps the access token | `session.ts:470` invalidates and refreshes only on `invalid_token`. Probe scenario 5 |

What the probe observed:

1. **`Authorization` collides when the User is signed in.** Chris Wood raised this in [MOLE #186](https://github.com/Moderation-of-unLinkable-Endorsements/internet-drafts/issues/186). A signed-in request carries `Authorization: Bearer`, and the MOLE presentation needs the same header, so the fetch wrapper overwrites the token. Two Poppy bindings then break. The `ath` claim in `Poppy-Session` no longer matches `Authorization`. The Web Bot Auth signature covers `"authorization"` whenever a token is present (`operator.ts:48`), so it fails verification. The Moderator still answers 200, since it reads only the Mole parameters.
2. **Signed-out stripping pushes MOLE below `PoppyAgent`.** `fetch()` and `fetchPage()` drop an `Authorization` header the caller passes, and the SDK's model-facing tools refuse one outright (`tools.ts:96`). The only place left for the presentation is the `fetch` option, which runs after `signOperator()`. `Signature-Input` then covers `@authority`, `poppy-session` and `signature-agent`, and `Authorization: Mole` goes unsigned. The wrapper's retry also resends the first request's Session JWT, with the same `jti`, and the same signature nonce. The SDK sends a fresh Session JWT on each request (`session.ts:121`), so a site that rejects a reused `jti` or nonce would refuse the retry.
3. **`scopesNeeded()` ignores the challenge scheme.** `challenge.ts:81-86` returns `challenge.scope ?? ""` for any 401 whose chosen challenge has no `error`. A Moderator 401 carries only `Mole challenge-0001=...`, so `scopesNeeded()` returns `""`. The SDK's tools read any defined result as a sign-in request (`tools.ts:381`), so an agent would start an OAuth sign-in to answer a credit challenge. With `Mole challenge-0001="...", Bearer scope="orders:read"`, `authChallenge()` picks the Mole challenge because it comes first, and `scopesNeeded()` returns `""` instead of `orders:read`.
4. **`Poppy-Session` links unlinkable spends.** Its `sub` is the pairwise User ID the agent stores for each site, so it stays the same across Sessions. Two spends in two Sessions carried the same `sub` with different `sid` values. Sending `/issue` through `session.fetch()` would add that `sub` to issuance too (`session.ts:367`), which links a credential to its spends. The probe sends `/issue` with plain `fetch`, and the wire shows no `Poppy-Session` or `Signature` on it.
5. **Poppy, Web Bot Auth and MOLE together send 3679 header bytes per signed-out spend.** Measured on the scenario 2 retry at `L = 8`:

| Header | Value bytes |
| --- | --- |
| `poppy-session` | 1222 |
| `poppy-version` | 3 |
| `signature-input` | 207 |
| `signature` | 95 |
| `signature-agent` | 69 |
| `authorization` (`L = 8` presentation) | 1981 |
| All six as HTTP/1.1 field lines | 3679 |

Poppy and Web Bot Auth take 1681 of those bytes and MOLE takes 1998. At `L = 32` the presentation grows from 1956 to 6084 base64url characters (measured locally with `act-ts`), 4128 more, so the request carries 7807 header bytes.

## Run it

```sh
git submodule update --init
bun install
cp .dev.vars.example .dev.vars   # set MOLE_SEED to a long random string
bun test                         # wire codec unit tests (test/*.test.ts)
bun run dev                      # cf dev, on http://localhost:5173 (the demo page is at /)
bun run client http://localhost:5173 40
bun run poppy http://localhost:5173    # Poppy + MOLE probe (scripts/poppy-probe.ts)
```

Deploy with `bun run deploy`. To set or rotate the seed, pass it with the deploy: `printf 'MOLE_SEED=%s\n' "$(openssl rand -hex 32)" > .secrets.env && bun run deploy --secrets-file .secrets.env`. Rotating the seed invalidates every issued credential.

Tooling: Bun installs packages and runs the scripts. `cf` (configured by `cloudflare.config.ts`, bundled by Vite) runs dev, build and deploy under Node, because `cf` can't load its config on Bun. `bun run typecheck` regenerates `.cloudflare/types` and runs `tsc -p . && tsc -p test && tsc -p scripts`, checking the Worker apart from `test/` and `scripts/`, which run on Bun. Each directory's `tsconfig.json` owns its files, so editor language servers pick the right runtime types. The Worker reaches its Durable Object through `ctx.exports.Nullifiers`, so the class needs no binding.

`act-ts` and `sigma-proofs` come from the [thibmeu/act-ts](https://github.com/thibmeu/act-ts) submodule at `deps/act-ts` (neither package is published to npm). `@descope/poppy-agent` comes from the [descope/poppy-agent](https://github.com/descope/poppy-agent) submodule at `deps/poppy-agent`, since npm returns 404 for it. `bun install` builds both submodules into their gitignored `dist/` directories via `postinstall` and symlinks them with `link:`. EC-ACT key derivation needs a 48-byte seed, so the Worker uses SHA-384 of `MOLE_SEED`.

## Related

- [PACE #9](https://github.com/thibmeu/draft-capacity-management/issues/9): composing capacity and permission evidence
- [MOLE #186](https://github.com/Moderation-of-unLinkable-Endorsements/internet-drafts/issues/186): a distinct header instead of `Authorization`
- [MOLE #188](https://github.com/Moderation-of-unLinkable-Endorsements/internet-drafts/issues/188): splitting moderation from redemption
