# Findings

This page has the measurements behind the [README](../README.md), how they were taken, and the endpoint reference.

All deployed numbers come from Workers Paid, measured on 2026-11-30 against `pace-moderator` (`https://pace.jaypopat.me`). The wire formats follow EC-ACT in draft-jms-mole-protocols-01 (Section 5.2) and draft-jms-mole-http-transport-01 (Sections 3 to 6). Credits use `L = 8`, so a credential holds up to 255 credits.

p50 is the median. p95 is the value that 95% of requests stay under.

## Key results

- A spend costs 18 ms of CPU at p50 and 26 ms at p95 (n = 112). The Workers Free plan allows 10 ms.
- About 90% of that CPU goes into `verifySpend`, which makes 226 WebCrypto calls at `L = 8` (706 calls at `L = 32`).
- Looking up the nullifier before verifying (§5.2.3.2) cuts replay 409 CPU from 25 ms to 1 ms (p50/p95 1 ms, n = 36), but adds a second Durable Object RPC (+21 ms p50 wall time on every fresh spend).
- Over-sharding at low traffic incurs Durable Object cold starts on almost every spend (258 ms p50 wall time with 256 shards vs 41 ms with one object).
- A real Poppy 1.0 agent and MOLE collide on `Authorization` and `WWW-Authenticate` (`scopesNeeded()`), and a spend carrying both sends 3679 header bytes at `L = 8` (7807 bytes at `L = 32`).

## Cost of a spend on Workers

The deployed Moderator (`df59d0b4`, redeployed with custom domain `pace.jaypopat.me` as `b8445b49`) uses one Durable Object and makes two calls to it per spend: one lookup and one write. All 10 checks in `scripts/client.ts` and all 24 checks in `scripts/poppy-probe.ts` pass against `https://pace.jaypopat.me`.

| Request | Sample size | CPU | Wall time | Source |
| --- | --- | --- | --- | --- |
| Spend on `/resource` | 112 | p50 18 ms, p95 26 ms, max 30 ms | p50 62 ms, p95 85 ms | Workers Observability (`df59d0b4`) |
| Replay of a spend, answered 409 | 36 | p50 1 ms, p95 1 ms, max 1 ms (17 at 0 ms) | p50 29 ms, p95 31 ms | Workers Observability (`b8445b49`) |
| Credential issue on `/issue` | 12 | p50 3 ms, p95 41 ms | | Workers Observability (`df59d0b4`) |
| Spend, measured from the client | 109 | | median 101 ms round trip | `scripts/client.ts` |

A spend's presentation is 1956 base64url characters, or 1467 bytes.

An earlier deploy on the same account made one Durable Object call per spend. It is the baseline for the storage results below.

| Earlier deploy | Sample size | CPU | Wall time |
| --- | --- | --- | --- |
| 1 Durable Object | 102 | p50 18 ms, p95 33 ms | p50 41 ms, p95 70 ms |
| 256 Durable Objects | 153 | p50 25 ms, p95 48 ms | p50 258 ms, p95 381 ms |
| SQLite work inside the Durable Object (rough spot check) | 11 | p50 1 ms, p95 2 ms | |

## Where the CPU goes

These numbers come from local runs on one 16-core Linux machine, after 3 to 5 warmup spends. The runtimes are `workerd`, Bun 1.4.4, and Node 24.11.1.

A spend at `L = 8` makes 242 WebCrypto calls on the server:

| Step | WebCrypto calls | `importKey` | `exportKey` | `deriveBits` | Share of server crypto CPU |
| --- | --- | --- | --- | --- | --- |
| `verifySpend` | 226 | 63 | 35 | 128 | about 90% |
| `issueRefund` | 16 | 8 | 4 | 4 | about 10% |

Decoding and encoding take under 4%.

`workerd` runs the WebCrypto path in `sigma-proofs`, not the slower pure-JavaScript fallback in `@noble/curves`. With WebCrypto turned off, `verifySpend` in `workerd` takes 17 ms instead of 8 ms.

CPU time is similar across runtimes. Wall time is not, because Bun and Node run WebCrypto work on a thread pool:

| Runtime | Sample size | Verify and refund, wall | Verify and refund, CPU | Client proof, wall | Client proof, CPU |
| --- | --- | --- | --- | --- | --- |
| Bun | 40 | 4.09 ms | 16.50 ms | 5.14 ms | 16.67 ms |
| Node | 40 | 9.56 ms | 19.55 ms | 10.40 ms | 19.44 ms |

A deployed Worker runs on one thread, so its 18 ms of CPU lines up with the CPU columns, not the wall columns.

Cost grows in line with `L`. These are local `workerd` runs with 15 samples each:

| `L` | Spend size | `verifySpend` WebCrypto calls | Verify with WebCrypto | Verify with `@noble/curves` only |
| --- | --- | --- | --- | --- |
| 8 | 1435 bytes | 226 | 8 ms (7 to 12) | 17 ms (16 to 18) |
| 16 | 2467 bytes | 386 | 14 ms (14 to 16) | 28 ms (27 to 30) |
| 32 | 4531 bytes | 706 | 26 ms (26 to 28) | 51 ms (49 to 54) |

To fit under the Free plan's 10 ms, a spend needs far fewer calls from JavaScript into WebCrypto. One way is a native or WebAssembly P-256 multi-scalar multiplication.

## Storing nullifiers

Each spend writes one row, keyed by `key_id:nullifier`. The row holds a SHA-256 digest of the presentation and the refund that was sent back. Only writes to the same nullifier need to be atomic, so the store can split across many Durable Objects that never talk to each other. `SHARD_HEX_CHARS` sets the split: `0` is one object, `1` is 16, and `2` is 256.

**Over-sharding pays cold-start cost at low traffic.** That is expected behavior for Durable Objects: with 256 shards and ~150 low-volume requests, nearly every spend hits a cold object, moving p50 Worker wall time from 41 ms to 258 ms (and p95 from 70 ms to 381 ms). Start with one object and grow the shard count only when single-object write throughput becomes the bottleneck.

**Checking for replays first has a price.** Section 5.2.3.2 of the protocols draft looks up the nullifier before verifying the proof, and records the result after the refund. Following it exactly has two effects:

- A replay costs 1 ms of CPU instead of 25 ms, because the Worker answers from the store without verifying.
- Every fresh spend makes a second Durable Object call. The p50 Worker time goes from 41 ms to 62 ms, and the client round trip goes from about 80 ms to 101 ms.

When replays are rare and the Durable Object runs in another data center, verifying first and then writing once saves a call on every spend.

## Measurement note

Cloudflare Workers intentionally [freezes timers during synchronous execution](https://developers.cloudflare.com/workers/runtime-apis/performance/) as a Spectre mitigation, so in-Worker `performance.now()` reads `0.0` across `verifySpend` and measures only Durable Object RPC wait time. All deployed CPU and wall-time figures above come from Workers Observability (`$workers.cpuTimeMs` and `$workers.wallTimeMs`).

## Poppy and MOLE together

[Poppy](https://github.com/descope/poppy-agent) lets a person's agent sign in to a site and sign its requests with Web Bot Auth. `scripts/poppy-probe.ts` runs the real Poppy 1.0 SDK, `@descope/poppy-agent` at commit `a261110`, against a local Moderator.

The probe starts a small gateway in the same process. The gateway plays the site, `https://site.example`, and its sign-in server, `https://auth.site.example`. It serves everything the SDK expects: Poppy discovery, an OpenAPI description, OAuth metadata, and a token endpoint. It forwards `/config`, `/issue`, and `/resource` to the Moderator, and it records every request exactly as the agent sent it. The probe checks each Web Bot Auth signature by rebuilding the signed text from RFC 9421. All 24 checks pass.

Behind the gateway, the Moderator binds each challenge to the URL it receives, `GET http://localhost:5173/resource`, not the URL the agent asked for. Spends still verify, because the client proves against the challenge it was given.

Three facts about the SDK, checked at `a261110`:

| Fact | Evidence |
| --- | --- |
| The SDK isn't published on npm | `registry.npmjs.org/@descope%2Fpoppy-agent` returns 404, so this repo uses a git submodule |
| `Session` deletes an `Authorization` header that the caller sets | `session.ts:259` in `fetchPage()` on every request, and `session.ts:395` in `fetch()` when there is no token. Probe scenario 1 |
| A 401 keeps the access token unless it says `error="invalid_token"` | `session.ts:470` refreshes the token only on `invalid_token`. Probe scenario 5 |

What the probe showed:

1. **A signed-in agent loses its token.** Chris Wood raised this in [MOLE #186](https://github.com/Moderation-of-unLinkable-Endorsements/internet-drafts/issues/186). A signed-in request carries `Authorization: Bearer`, and the MOLE presentation needs the same header, so the credit overwrites the token. Two Poppy checks then fail. The `ath` claim in `Poppy-Session` no longer matches `Authorization`. The Web Bot Auth signature covers `authorization` whenever a token is present (`operator.ts:48`), so it no longer verifies. The Moderator still answers 200, because it reads only the MOLE parameters.
2. **A signed-out agent can't sign the credit.** `fetch()` and `fetchPage()` drop an `Authorization` header from the caller, and the SDK's tools for the model refuse one outright (`tools.ts:96`). The only way in is the custom `fetch` option, which runs after the request is signed. The signature then covers `@authority`, `poppy-session`, and `signature-agent`, but not `Authorization: Mole`. The retry also reuses the first request's session token, with the same `jti`, and the same signature nonce. The SDK normally sends a fresh session token on each request (`session.ts:121`), so a site that rejects a reused `jti` or nonce would refuse the retry.
3. **A credit challenge looks like a sign-in request.** For any 401 whose chosen challenge has no `error`, `scopesNeeded()` returns `challenge.scope ?? ""` (`challenge.ts:81-86`). A Moderator 401 carries only `Mole challenge-0001=...`, so `scopesNeeded()` returns `""`. The SDK's tools treat any defined result as a request to sign in (`tools.ts:381`), so an agent would start an OAuth sign-in to answer a credit challenge. With `Mole challenge-0001="...", Bearer scope="orders:read"`, `authChallenge()` picks the Mole challenge because it comes first, and `scopesNeeded()` returns `""` instead of `orders:read`.
4. **Poppy links spends that MOLE keeps apart.** The `sub` in `Poppy-Session` is the user ID the agent keeps for each site, so it stays the same across sessions. Two spends in two sessions carried the same `sub` with different `sid` values. Sending `/issue` through `session.fetch()` would add that `sub` to issuance too (`session.ts:367`), which ties a credential to its spends. The probe sends `/issue` with plain `fetch`, and the recorded request has no `Poppy-Session` or `Signature` header.
5. **A spend with Poppy, Web Bot Auth, and MOLE carries 3679 header bytes.** This was measured on the signed-out retry from scenario 2:

| Header | Value size |
| --- | --- |
| `poppy-session` | 1222 bytes |
| `poppy-version` | 3 bytes |
| `signature-input` | 207 bytes |
| `signature` | 95 bytes |
| `signature-agent` | 69 bytes |
| `authorization` (MOLE presentation) | 1981 bytes |
| All six, as HTTP/1.1 header lines | 3679 bytes |

Poppy and Web Bot Auth take 1681 of those bytes, and MOLE takes 1998. At `L = 32` the presentation grows from 1956 to 6084 characters, so the same request would carry 7807 header bytes. The `L = 32` size was measured locally with `act-ts`.

## Endpoints

| Request | What it does |
| --- | --- |
| `GET /config` | Returns the Moderator's public key `pk`, its `keyId` (a SHA-256 of the key), the `credentialContext`, `L`, the `cost` per request, and `maxTopUp`, which is 0 |
| `POST /issue` with `redeem-0001=""` and `credential-request-0001` | Issues a credential with 10 credits in `Mole-Credential: response-0001`. Returns 400 if the key ID or the credential context doesn't match |
| `POST /issue` with `recovery-0001` | Takes the 96-byte recovery handle: key ID, nullifier, and a SHA-256 of the presentation. Returns 200 with the recorded `update-0001`, or 404 with no `Mole-Credential` header if nothing matches (HTTP transport, Section 6.4) |
| `GET /resource` with no credential | Returns the public response with `WWW-Authenticate: Mole challenge-0001`. The challenge asks for 1 credit with no top-up, and binds `METHOD origin+path` (no nonce or time window, so an intercepted presentation stays valid until spent or the context rotates; Section 5.2.3.1 permits adding a time window or nonce) |
| `GET /resource` with `presentation-0001` | Verifies the spend against a SHA-256 of the challenge, records it, and returns the refund in `Mole-Credential: update-0001` |

How `/resource` answers a presentation:

| Case | Status |
| --- | --- |
| A malformed Mole credential: noncanonical base64url, mixed or duplicate operations, or a payload name without a four-digit type | 400 |
| A valid spend | 200, with the refund |
| The exact same presentation again | 409, with the recorded refund and no new verification |
| Different bytes for a nullifier already recorded | 401 |
| An amount that doesn't match the challenge | 403 |
| A valid spend with `?abuse=1` | 403, with an empty refund that retires the credential (demo trigger only: query strings are not covered by `request_context`) |
