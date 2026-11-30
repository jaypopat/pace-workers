# pace-workers

Websites are starting to let people's AI agents in. The hard part is limiting an agent's traffic without tracking the person behind it.

Two IETF drafts propose an answer. [PACE](https://datatracker.ietf.org/doc/draft-meunier-webbotauth-capacity-management/), from Cloudflare Research, and [MOLE](https://datatracker.ietf.org/doc/draft-jms-mole-http-transport/) give each agent a budget of anonymous credits. A site can stop an agent that misbehaves, but it can't tell who the agent belongs to, or link two of its requests together.

This repo runs that protocol on Cloudflare Workers, so you can try it and see what it costs.

**Try it at [pace-moderator.incident-agent.workers.dev](https://pace-moderator.incident-agent.workers.dev).** Your browser gets 10 credits and spends them against the live Worker. Each spend sends a real zero-knowledge proof.

## How it works

The Worker plays the **Moderator**, the service that hands out credits and checks spends.

1. Your client asks the Moderator for 10 credits. The Moderator signs them blind, so it can't recognize them later.
2. Each request spends 1 credit. The client proves it still has credit, without showing how much or which credential it holds.
3. For every spend, the Moderator stores a random-looking value called a nullifier. A repeated spend shows up as a duplicate, but two different spends look unrelated.
4. If a request is abusive, the Moderator refuses the refund. That credential can't spend again, and nobody learns whose it was.

The nullifiers live in a Durable Object backed by SQLite.

## Findings

- **A spend costs about 18 ms of CPU** (median, 26 ms at p95). That is over the Workers Free plan's 10 ms limit. Most of the time goes into checking the proof, which takes about 240 WebCrypto calls.
- **One Durable Object beats many at low traffic.** With 256 shards, most spends hit a cold object, and the median Worker time went from 41 ms to 258 ms.
- **Checking for replays first costs a round trip.** Looking up the nullifier before checking the proof makes a replayed request cost 1 ms of CPU instead of 25 ms. It also adds 21 ms to every normal spend.
- **Timers inside a Worker don't measure crypto.** `performance.now()` reads 0 ms across the proof check. Workers Observability gives the real CPU time.
- **Agent identity and credits collide.** A signed-in [Poppy](https://github.com/descope/poppy-agent) agent and MOLE both need the `Authorization` header. The credit overwrites the agent's login token, which breaks its signature. Poppy also sends the same per-site user ID on every request, which links spends that MOLE keeps apart. Chris Wood raised the header clash in [MOLE #186](https://github.com/Moderation-of-unLinkable-Endorsements/internet-drafts/issues/186). `scripts/poppy-probe.ts` shows it with the real Poppy SDK.

[docs/findings.md](docs/findings.md) has the full numbers, how they were measured, and the endpoint reference.

## What isn't real yet

- **Anyone can get new credits.** The drafts give that job to an Anchor, a party that decides who gets credits and how many. There is no Anchor here, so the limit only holds within one credential.
- **The demo decides when you misbehave.** The **Misbehave** button adds `?abuse=1` itself. A real site would make that call.
- **A proof covers the method and path only.** It doesn't cover the query string or the body.
- **Nothing expires.** Spend records are kept forever, and there is one signing key with no rotation.
- **Getting credits from two Moderators could be linked,** because every Moderator uses the same context to hand them out ([MOLE #182](https://github.com/Moderation-of-unLinkable-Endorsements/internet-drafts/issues/182)).
- **The crypto library is experimental** and unaudited.

## Run it

You need [Bun](https://bun.sh) and Node.js 22.18 or later.

```sh
git submodule update --init
bun install
cp .dev.vars.example .dev.vars   # then set MOLE_SEED to a long random string
bun run dev                      # http://localhost:5173, demo page at /
```

With the dev server running:

```sh
bun test                                  # wire format tests
bun run client http://localhost:5173 40   # end-to-end checks and timings
bun run poppy http://localhost:5173       # Poppy and MOLE together
```

To deploy and set the seed:

```sh
printf 'MOLE_SEED=%s\n' "$(openssl rand -hex 32)" > .secrets.env
bun run deploy --secrets-file .secrets.env
```

A new seed invalidates every credential issued with the old one.

## What's in the repo

| Path | What it is |
| --- | --- |
| `src/` | The Worker: routes, credit logic, wire format, and the nullifier store |
| `index.html`, `web/` | The demo page, served by the same Worker |
| `scripts/` | A command-line client and the Poppy probe |
| `deps/act-ts` | [act-ts](https://github.com/thibmeu/act-ts), the credit crypto, as a git submodule |
| `deps/poppy-agent` | The [Poppy SDK](https://github.com/descope/poppy-agent), as a git submodule because it isn't on npm |

Bun installs packages and runs the scripts. The `cf` CLI runs dev, build, and deploy under Node, using `cloudflare.config.ts`.

## Read more

- [PACE](https://datatracker.ietf.org/doc/draft-meunier-webbotauth-capacity-management/), capacity management for agents
- [MOLE HTTP transport](https://datatracker.ietf.org/doc/draft-jms-mole-http-transport/) and [EC-ACT](https://datatracker.ietf.org/doc/draft-schlesinger-mole-ec-act/), the credit tokens
- [PACE #9](https://github.com/thibmeu/draft-capacity-management/issues/9), combining capacity and permission
- [MOLE #186](https://github.com/Moderation-of-unLinkable-Endorsements/internet-drafts/issues/186), a separate header instead of `Authorization`
- [MOLE #188](https://github.com/Moderation-of-unLinkable-Endorsements/internet-drafts/issues/188), splitting moderation from redemption
