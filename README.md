# pace-workers

**Rate-limit AI agents without knowing who is behind them.**

A working implementation of anonymous credits for AI agents, from the IETF [PACE](https://datatracker.ietf.org/doc/draft-meunier-webbotauth-capacity-management/) and [MOLE](https://datatracker.ietf.org/doc/draft-jms-mole-http-transport/) drafts, running on Cloudflare Workers.

**Live demo: [pace-moderator.incident-agent.workers.dev](https://pace-moderator.incident-agent.workers.dev)**. Your browser makes real zero-knowledge proofs against the live Worker.

![The demo page comparing an API key with anonymous credits](docs/demo.png)

## The idea

Websites are starting to let people's AI agents in, and they need to limit how much each agent does. The usual tool is an API key, but a key identifies the agent on every request.

|  | API key | Anonymous credits |
| --- | --- | --- |
| Each request carries | The same ID | A fresh proof |
| The site can link requests | Yes, into a profile | No |
| The site can limit usage | Yes | Yes, one credit per request |
| The site can cut off abuse | Yes | Yes, without learning who it was |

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
| CPU per spend on Workers | 18 ms median, 26 ms at p95. The Free plan allows 10 ms. |
| Where that CPU goes | About 240 WebCrypto calls per spend, mostly checking the proof |
| One Durable Object vs 256 | 41 ms vs 258 ms median Worker time at low traffic |
| Checking for replays first | A replay costs 1 ms instead of 25 ms, but every normal spend gets 21 ms slower |
| `performance.now()` during crypto | Reads 0 ms inside a Worker. Use Workers Observability instead. |
| With a [Poppy](https://github.com/descope/poppy-agent) agent | Both need the `Authorization` header, and the credit overwrites the login token. Headers reach 3.7 KB per request. |

Poppy also sends the same per-site user ID on every request, which links spends that MOLE keeps apart. Chris Wood raised the header clash in [MOLE #186](https://github.com/Moderation-of-unLinkable-Endorsements/internet-drafts/issues/186). `scripts/poppy-probe.ts` reproduces it with the real Poppy SDK.

Full numbers, method, and the endpoint reference: [docs/findings.md](docs/findings.md).

## Not real yet

- **Anyone can get credits.** The drafts give that job to an Anchor, which decides who gets credits and how many. There's no Anchor here.
- **The demo flags its own abuse** with `?abuse=1`. A real site would make that call.
- **A proof covers the method and path,** not the query string or the body.
- **Nothing expires.** Spend records stay forever, and there's one signing key with no rotation.
- **Getting credits could be linked across Moderators** ([MOLE #182](https://github.com/Moderation-of-unLinkable-Endorsements/internet-drafts/issues/182)).
- **IP addresses and cookies** can still link requests. MOLE only removes the link inside the protocol.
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
