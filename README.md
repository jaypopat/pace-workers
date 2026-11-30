# pace-workers

**MOLE / EC-ACT on Cloudflare Workers: CPU cost, Durable Object storage trade-offs, and Poppy 1.0 interop findings.**

An implementation report and prototype of the Moderator side of the IETF [PACE](https://datatracker.ietf.org/doc/draft-meunier-webbotauth-capacity-management/) and [MOLE](https://datatracker.ietf.org/doc/draft-jms-mole-http-transport/) drafts (`act-ts` EC-ACT over HTTP, SQLite Durable Object nullifiers), plus an interop probe against a real [Poppy 1.0](https://github.com/descope/poppy-agent) agent SDK.

**Live demo: [pace.jaypopat.me](https://pace.jaypopat.me)**. Your browser runs real zero-knowledge spend proofs against the deployed Moderator Worker.

![The demo page comparing an API key with anonymous credits](docs/demo.png)

## Where this fits

PACE splits a request from an agent into three questions, each answered by its own protocol:

```mermaid
flowchart LR
  A[Agent] -->|"Signature: who is this? (Web Bot Auth)"| S[Site]
  A -->|"Bearer: is it allowed? (OAuth)"| S
  A -->|"Mole: how much can it spend? (MOLE / EC-ACT)"| S
  An["Anchor: decides who gets credits<br/>(not in this repo)"] -.-> M
  M["Moderator: issues and checks credits<br/>(this Worker)"] --- S
```

This repo answers only the capacity question, and only the Moderator half of it. Permission and capacity both want the `Authorization` header, which is the collision raised in [PACE #9](https://github.com/thibmeu/draft-capacity-management/issues/9) and [MOLE #186](https://github.com/Moderation-of-unLinkable-Endorsements/internet-drafts/issues/186), and measured with Poppy below.

## What this tests

In the MOLE architecture, an **Anchor** gates who gets credentials, and a **Moderator** enforces per-credential spend limits without learning which credential is presented. This repo implements only the Moderator so we can measure real Workers CPU, Durable Object layout trade-offs, and composition with Poppy 1.0. Because there is no Anchor here, issuance is open and this prototype is not a standalone rate limiter.

| Protocol property (with an Anchor in front) | API key | Anonymous credits (EC-ACT) |
| --- | --- | --- |
| Each request carries | The same ID | A fresh zero-knowledge proof |
| The site can link requests via the credential | Yes | No |
| The site can cap spends per credential | Yes | Yes, one credit per request |
| The site can retire an abusive credential | Yes | Yes, by withholding the refund |

## How it works

The Worker plays the **Moderator**, the service that hands out credits and checks them.

1. **Get credits.** The agent asks for 10 credits. The Moderator signs them without seeing them, so it can't recognize them later.
2. **Spend one per request.** The agent proves it still has credit. The proof doesn't show which credential it is or how much is left.
3. **Block reuse.** The Moderator stores a one-time value, called a nullifier, for each spend. The same proof sent twice gets refused.
4. **Cut off abuse.** For an abusive request, the Moderator refuses the refund, and that credential can't spend again.

Nullifiers live in a Durable Object backed by SQLite.

## Findings

| What | Result |
| --- | --- |
| CPU per spend on Workers | 18 ms p50, 26 ms p95 (n = 112). Exceeds the Workers Free plan's 10 ms limit. |
| Where that CPU goes | 242 WebCrypto calls per spend at `L = 8` (226 in `verifySpend`), scaling linearly to 706 calls at `L = 32` |
| Checking for replays first (§5.2.3.2) | Drops replay 409 CPU from 25 ms to 1 ms (p50/p95 1 ms, n = 36), but adds a second Durable Object RPC (+21 ms p50 wall time on every fresh spend) |
| Over-sharding at low traffic | 256 Durable Object shards incur cold starts on almost every spend (258 ms vs 41 ms p50 wall time for 1 object) |
| With a [Poppy 1.0](https://github.com/descope/poppy-agent) agent | Signed-in `Authorization` collides with Bearer tokens (breaking `ath` and RFC 9421 signatures), `scopesNeeded()` misreads MOLE 401s as OAuth sign-in, and headers reach 3.7 KB (`L = 8`) to 7.8 KB (`L = 32`) |

Poppy also sends the same per-site `sub` on every request, which links spends that MOLE keeps apart. Chris Wood raised the `Authorization` collision in [MOLE #186](https://github.com/Moderation-of-unLinkable-Endorsements/internet-drafts/issues/186). `scripts/poppy-probe.ts` reproduces these behaviors with the real Poppy SDK.

Full numbers, methodology, and endpoint reference: [docs/findings.md](docs/findings.md).

## How closely it follows the drafts

The wire structs, the `Mole` header syntax, the spend order (look up the nullifier, verify, then record it atomically) and the status codes follow `mole-http-transport-01` and `mole-protocols-01` §5.2. Malformed credentials (noncanonical base64url, mixed or duplicate operations, bad type codes) get a 400. Where it still differs:

- `/config` is a demo JSON shape, not the §6 configuration format, and publishes no ciphersuite or result-retention period.
- A key or context mismatch on `/issue` returns 400 rather than 401 or 403.
- The limitations below: no Anchor, no expiry or key rotation, and `?abuse=1` outside the proof.

## Limitations

- **No Anchor.** Anyone can call `POST /issue` as often as they like (`redeem-0001=""`), so this prototype does not limit total volume per caller or stop an abuser from issuing a fresh credential.
- **No nonce or time window in `request_context`.** Section 5.2.3.1 of the protocols draft allows a stateless time window or nonce; this prototype binds only `METHOD origin+path`, so a captured presentation remains valid until spent or the credential context rotates.
- **`?abuse=1` sits outside the proof.** Because the query string is not bound in `request_context`, an intermediary able to rewrite the URL could append `?abuse=1` and end a holder's chain. Fine for a demo; a real site decides abuse internally.
- **Nothing expires.** Spend records stay forever, and there is one signing key with no rotation.
- **Issuance redemptions are linkable across Moderators** until late binding exists ([MOLE #182](https://github.com/Moderation-of-unLinkable-Endorsements/internet-drafts/issues/182)).
- **IP addresses and cookies** can still link requests outside the protocol.
- **The crypto library is experimental** and unaudited.

## Run it

You need [Bun](https://bun.sh) and Node.js 22.18 or later.

```sh
git submodule update --init
bun install
cp .dev.vars.example .dev.vars   # set MOLE_SEED to a long random string
bun run dev                      # http://localhost:5173
```

With the dev server running:

```sh
bun test                                  # wire format tests
bun run client http://localhost:5173 40   # end-to-end checks and timings
bun run poppy http://localhost:5173       # Poppy and MOLE together
```

Deploy with a new seed:

```sh
printf 'MOLE_SEED=%s\n' "$(openssl rand -hex 32)" > .secrets.env
bun run deploy --secrets-file .secrets.env
```

Changing the seed invalidates every credential issued with the old one.

## What's in the repo

| Path | What it is |
| --- | --- |
| `src/` | The Worker: routes, credit logic, wire format, nullifier store |
| `index.html`, `web/` | The demo page, served by the same Worker |
| `scripts/` | A command-line client and the Poppy probe |
| `docs/findings.md` | Measurements and the endpoint reference |
| `deps/act-ts` | [act-ts](https://github.com/thibmeu/act-ts), the credit cryptography (git submodule) |
| `deps/poppy-agent` | The [Poppy SDK](https://github.com/descope/poppy-agent) (git submodule, not on npm) |

Bun installs packages and runs the scripts. The `cf` CLI runs dev, build, and deploy under Node, using `cloudflare.config.ts`.

## Read more

- [PACE](https://datatracker.ietf.org/doc/draft-meunier-webbotauth-capacity-management/): capacity management for agents
- [MOLE HTTP transport](https://datatracker.ietf.org/doc/draft-jms-mole-http-transport/) and [EC-ACT](https://datatracker.ietf.org/doc/draft-schlesinger-mole-ec-act/): the credit tokens
- [PACE #9](https://github.com/thibmeu/draft-capacity-management/issues/9): combining capacity and permission
- [MOLE #186](https://github.com/Moderation-of-unLinkable-Endorsements/internet-drafts/issues/186): a separate header instead of `Authorization`
- [MOLE #188](https://github.com/Moderation-of-unLinkable-Endorsements/internet-drafts/issues/188): splitting moderation from redemption
