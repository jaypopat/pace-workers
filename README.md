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

These results were measured at commit `00b997a`, before the wire formats followed the -01 drafts. Every check that `scripts/client.ts` ran then passed against the deployed Worker:
- the public baseline is served without a credential
- issuance works
- a spend takes the balance from 10 to 9
- a replay gets 409 with the same update
- recovery by nullifier works
- a proof bound to another request gets 401
- one chain is ended while another keeps spending
- spending stops at 0 credits

| Measure | Value | Source |
| --- | --- | --- |
| CPU per budgeted request (verify + refund) | median 19 ms (18 to 28 ms, n = 12) | `wrangler tail` `cpuTime` on 200 responses |
| CPU for a rejected proof (verify only) | 28 ms (n = 1) | same |
| Server time per spend, 256 shards | 192 to 246 ms (medians of three 49-spend runs) | in-Worker timer around verify, refund and DO write |
| Server time per spend, 1 shard | 23 to 24 ms (medians of two 49-spend runs) | same |
| Round trip from the client, 1 shard | 75 to 84 ms | client-side median |
| Client proof time | about 5.6 ms | client-side median, Bun |
| Presentation size | 1914 base64url characters | |

What the numbers say:

- **A spend costs about 19 ms of CPU**, almost all of it EC-ACT verification and refund signing in pure-JS `@noble/curves`. That is above the Workers Free plan's 10 ms CPU limit per request, so budgeted requests need the Paid plan or a cheaper implementation. Baseline requests without a credential cost about nothing.
- **Sharding hurts at low volume.** With 256 shards, nearly every spend is the first write to a new Durable Object, and the server time is about 10x higher than with one object. Shard only when one object's write throughput is the bottleneck, and grow the shard count with load.
- **In-Worker timers can't measure the crypto.** Timers in deployed Workers do not advance during pure computation, so the verify timer reads 0 ms. Use `cpuTime` from Tail events or Workers observability instead.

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
