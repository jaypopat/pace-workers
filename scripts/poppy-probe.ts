import {
  authChallenge,
  MemoryStore,
  operatorKeyId,
  parseChallenges,
  PoppyAgent,
  scopesNeeded,
  type Fetch,
} from "@descope/poppy-agent";
import * as act from "act-ts";
import {
  b64u,
  credentialContextWithWidth,
  decodeChallenge,
  encodeIssuanceRequest,
  encodePresentation,
  formatMole,
  parseMole,
  sha256,
  spendContextFromChallenge,
  type ModeratorConfig,
} from "../src/mole.ts";

const SITE = "https://site.example";
const RESOURCE = `${SITE}/resource`;
const ISSUER = "https://auth.site.example";
const CLIENT_ID = "https://agent.example/agent.json";
const REDIRECT_URI = "https://agent.example/callback";
const SIGNATURE_AGENT = "https://agent.example/.well-known/http-message-signatures-directory";
const SCOPE = "resource:read";
const PROXIED_PATHS = new Set(["/config", "/issue", "/resource"]);

const encoder = new TextEncoder();

type FetchFn = (input: string | URL | Request, init?: RequestInit) => Promise<Response>;
type Middleware = (next: FetchFn) => FetchFn;

interface WireRequest {
  method: string;
  url: URL;
  headers: Headers;
}

interface SpendRecord {
  before: bigint;
  after: bigint | undefined;
  status: number;
}

const urlOf = (input: string | URL | Request): URL => new URL(input instanceof Request ? input.url : String(input));
const json = (body: unknown, status = 200): Response => Response.json(body, { status });
const asFetch = (fn: FetchFn): Fetch => Object.assign(fn, { preconnect: fetch.preconnect });
const passThrough: Middleware = (next) => next;

/**
 * The site and its OAuth issuer, in process. Serves Poppy 1.0 discovery and OAuth metadata, mints Bearer
 * tokens, and proxies the MOLE endpoints to the Moderator. Records every request exactly as the agent sent it.
 */
class Gateway {
  readonly wire: WireRequest[] = [];
  tokenCalls = 0;
  /** Answer the next Bearer request to /resource with `invalid_token`, as a control for token retention. */
  rejectNextBearer = false;

  constructor(private readonly moderatorBaseUrl: string) {}

  readonly #routes: Record<string, (req: WireRequest, body: RequestInit["body"]) => Response | Promise<Response>> = {
    [`${SITE}/.well-known/poppy.json`]: () =>
      json({
        protocol_version: "1.0",
        organization: { name: "PACE demo site", domain: "site.example" },
        apis: [{ type: "openapi", url: `${SITE}/openapi.json`, description: "Budgeted resource behind a PACE Moderator" }],
      }),
    [`${SITE}/openapi.json`]: () => json({ openapi: "3.1.0", servers: [{ url: RESOURCE }], paths: {} }),
    [`${SITE}/.well-known/oauth-protected-resource`]: () => json({ resource: SITE, authorization_servers: [ISSUER] }),
    [`${SITE}/.well-known/oauth-protected-resource/resource`]: () =>
      json({ resource: RESOURCE, authorization_servers: [ISSUER], scopes_supported: [SCOPE] }),
    [`${ISSUER}/.well-known/oauth-authorization-server`]: () =>
      json({
        issuer: ISSUER,
        authorization_endpoint: `${ISSUER}/authorize`,
        token_endpoint: `${ISSUER}/token`,
        revocation_endpoint: `${ISSUER}/revoke`,
        grant_types_supported: ["authorization_code", "refresh_token"],
        scopes_supported: [SCOPE],
        protected_resources: [SITE],
      }),
    [`${ISSUER}/token`]: async (_req, body) => {
      const n = ++this.tokenCalls;
      const form = new URLSearchParams(await new Response(body).text());
      return json({
        access_token: `at_${n}`,
        token_type: "Bearer",
        expires_in: 3600,
        scope: SCOPE,
        ...(form.get("grant_type") === "authorization_code" ? { refresh_token: "rt_1" } : {}),
      });
    },
    [`${ISSUER}/revoke`]: () => new Response(null, { status: 200 }),
  };

  readonly fetch: FetchFn = async (input, init) => {
    const req: WireRequest = { method: (init?.method ?? "GET").toUpperCase(), url: urlOf(input), headers: new Headers(init?.headers) };
    this.wire.push(req);
    const route = this.#routes[`${req.url.origin}${req.url.pathname}`];
    if (route) return route(req, init?.body);
    if (req.url.origin !== SITE || !PROXIED_PATHS.has(req.url.pathname)) return json({ error: "not_found" }, 404);
    if (req.url.pathname === "/resource" && this.rejectNextBearer && req.headers.get("authorization")?.startsWith("Bearer ")) {
      this.rejectNextBearer = false;
      return new Response(null, { status: 401, headers: { "www-authenticate": 'Bearer error="invalid_token"' } });
    }
    return fetch(`${this.moderatorBaseUrl}${req.url.pathname}${req.url.search}`, {
      method: req.method,
      headers: req.headers,
      body: init?.body,
    });
  };

  /** Requests to `path` on the site sent after `mark`, a length of {@link wire}. */
  sent(mark: number, path: string): WireRequest[] {
    return this.wire.slice(mark).filter((req) => req.url.origin === SITE && req.url.pathname === path);
  }
}

/** The MOLE client: issuance and spend straight against the Moderator, never through a Poppy Session. */
async function createWallet(send: FetchFn) {
  const config = (await (await send(`${SITE}/config`)).json()) as ModeratorConfig;
  const params = act.createParams(config.L);
  const pkM = act.decodePublicKey(b64u.decode(config.pk));
  const keyId = b64u.decode(config.keyId);
  const credentialContext = encoder.encode(config.credentialContext);
  const ctxCred = credentialContextWithWidth(credentialContext, config.L);

  return {
    async issue(): Promise<act.Credential> {
      const { state, request } = await act.issueRequest(params);
      const issuance = encodeIssuanceRequest({
        truncatedKeyId: keyId.at(-1)!,
        credentialContext,
        request: act.encodeIssueRequest(request),
      });
      const res = await send(`${SITE}/issue`, {
        method: "POST",
        headers: { authorization: formatMole({ "redeem-0001": "", "credential-request-0001": b64u.encode(issuance) }) },
      });
      const encoded = parseMole(res.headers.get("mole-credential"))?.get("response-0001");
      if (!encoded) throw new Error(`issuance failed with ${res.status}: ${await res.text()}`);
      return act.finalizeIssue(params, pkM, ctxCred, state, act.decodeIssueResponse(params, b64u.decode(encoded)));
    },

    async spend(credential: act.Credential, challengeBytes: Uint8Array) {
      const { spendAmount, maxTopUp } = decodeChallenge(challengeBytes);
      const ctxSpend = await spendContextFromChallenge(challengeBytes);
      const { state, proof } = await act.proveSpend(params, credential, ctxCred, spendAmount, maxTopUp, ctxSpend);
      return {
        presentation: b64u.encode(encodePresentation({ keyId, spend: act.encodeSpend(proof) })),
        finalize: (update: string) =>
          act.finalizeRefund(params, pkM, ctxCred, state, act.decodeRefund(params, b64u.decode(update))),
      };
    },
  };
}

type MoleWallet = Awaited<ReturnType<typeof createWallet>>;

/** Answers a `Mole challenge-0001` by issuing, proving the spend, and retrying with the presentation. */
const withMoleSpend =
  (wallet: MoleWallet, spends: SpendRecord[]): Middleware =>
  (next) =>
  async (input, init) => {
    const first = await next(input, init);
    const challenge = parseMole(first.headers.get("www-authenticate"))?.get("challenge-0001");
    if (challenge === undefined) return first;
    await first.body?.cancel();
    const credential = await wallet.issue();
    const { presentation, finalize } = await wallet.spend(credential, b64u.decode(challenge));
    const headers = new Headers(init?.headers);
    headers.set("authorization", formatMole({ "presentation-0001": presentation }));
    const retry = await next(input, { ...init, headers });
    const update = parseMole(retry.headers.get("mole-credential"))?.get("update-0001");
    spends.push({ before: credential.c, after: update ? (await finalize(update)).c : undefined, status: retry.status });
    return retry;
  };

/** Sends a fixed MOLE presentation, such as a malformed one. */
const withPresentation =
  (presentation: string): Middleware =>
  (next) =>
  (input, init) => {
    const headers = new Headers(init?.headers);
    headers.set("authorization", formatMole({ "presentation-0001": presentation }));
    return next(input, { ...init, headers });
  };

function sessionClaims(req: WireRequest): Record<string, unknown> {
  const payload = req.headers.get("poppy-session")?.split(".")[1];
  return payload === undefined ? {} : JSON.parse(new TextDecoder().decode(b64u.decode(payload)));
}

/** Whether the Session JWT's `ath` is the hash of the Bearer token the request carries (RFC 9449 section 4.2). */
async function athMatchesAuthorization(req: WireRequest): Promise<boolean> {
  const token = /^Bearer (\S+)$/.exec(req.headers.get("authorization") ?? "")?.[1];
  const ath = sessionClaims(req)["ath"];
  return token !== undefined && ath === b64u.encode(await sha256(encoder.encode(token)));
}

/**
 * Verifies the `sig1` Web Bot Auth signature on a request, rebuilding the RFC 9421 signature base the way
 * `signOperator` in deps/poppy-agent/src/operator.ts builds it.
 */
async function verifyOperatorSignature(req: WireRequest, publicKey: CryptoKey): Promise<{ covered: string[]; valid: boolean }> {
  const params = /^sig1=(\(.*)$/.exec(req.headers.get("signature-input") ?? "")?.[1];
  const signature = /^sig1=:([A-Za-z0-9+/=]+):$/.exec(req.headers.get("signature") ?? "")?.[1];
  if (params === undefined || signature === undefined) return { covered: [], valid: false };
  const covered = [...(/^\(([^)]*)\)/.exec(params)?.[1] ?? "").matchAll(/"([^"]+)"/g)].map((m) => m[1]!);
  const values = covered.map((name) => (name === "@authority" ? req.url.host : req.headers.get(name)?.trim()));
  if (values.some((value) => value === undefined)) return { covered, valid: false };
  const base = [...covered.map((name, i) => `"${name}": ${values[i]}`), `"@signature-params": ${params}`].join("\n");
  const valid = await crypto.subtle.verify("Ed25519", publicKey, Uint8Array.fromBase64(signature), encoder.encode(base));
  return { covered, valid };
}

/** Base64url characters of an L-bit presentation, measured with a local key and credential. */
async function presentationChars(L: number): Promise<number> {
  const params = act.createParams(L);
  const keys = await act.deriveKeys(params, new Uint8Array(48), "poppy-probe");
  const ctxCred = credentialContextWithWidth(encoder.encode("poppy-probe"), L);
  const { state, request } = await act.issueRequest(params);
  const response = await act.issueResponse(params, keys.skM, ctxCred, 10n, request);
  const credential = await act.finalizeIssue(params, keys.pkM, ctxCred, state, response);
  const { proof } = await act.proveSpend(params, credential, ctxCred, 1n, 0n, new Uint8Array(32));
  return b64u.encode(encodePresentation({ keyId: new Uint8Array(32), spend: act.encodeSpend(proof) })).length;
}

let failures = 0;
function check(label: string, ok: boolean, detail = ""): void {
  if (!ok) failures++;
  console.log(`${ok ? "PASS" : "FAIL"}  ${label}${detail ? `  (${detail})` : ""}`);
}
const section = (title: string) => console.log(`\n${title}`);
const nth = (requests: WireRequest[], index: number, what: string): WireRequest => {
  const req = requests[index];
  if (req === undefined) throw new Error(`expected ${what}, saw ${requests.length} requests`);
  return req;
};

async function main() {
  const moderatorBaseUrl = process.argv[2] ?? "http://localhost:5173";
  const gateway = new Gateway(moderatorBaseUrl);
  const wallet = await createWallet(gateway.fetch);
  const spends: SpendRecord[] = [];

  const operatorKeys = (await crypto.subtle.generateKey("Ed25519", true, ["sign", "verify"])) as CryptoKeyPair;
  const signingKeys = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, false, ["sign", "verify"]);

  // Only requests to the resource pass through the middleware: discovery, metadata and tokens go straight out.
  let middleware = passThrough;
  const agent = new PoppyAgent({
    clientId: CLIENT_ID,
    signingKey: { privateKey: signingKeys.privateKey, kid: "probe-key" },
    store: new MemoryStore(),
    fetch: asFetch((input, init) => (urlOf(input).href === RESOURCE ? middleware(gateway.fetch) : gateway.fetch)(input, init)),
    redirectUri: REDIRECT_URI,
    operatorSignature: {
      privateKey: operatorKeys.privateKey,
      keyId: await operatorKeyId(operatorKeys.publicKey),
      signatureAgent: SIGNATURE_AGENT,
    },
  });
  const company = await agent.discover("site.example");
  const visitor = await agent.user(company, "visitor");
  console.log(`Discovered ${company.domain}: Poppy ${company.protocolVersion}, issuer ${company.oauth?.issuer}, Moderator ${moderatorBaseUrl}`);

  section("[1] Signed-out Authorization stripping");
  {
    middleware = passThrough;
    const session = visitor.session();
    const dummy = { authorization: 'Mole presentation-0001="dummy"' };
    for (const [name, send] of [
      ["session.fetch", () => session.fetch(RESOURCE, { headers: dummy })],
      ["session.fetchPage", () => session.fetchPage(RESOURCE, { headers: dummy })],
    ] as const) {
      const mark = gateway.wire.length;
      const res = await send();
      const body = await res.text();
      const req = nth(gateway.sent(mark, "/resource"), 0, `${name} request`);
      const challenge = parseMole(res.headers.get("www-authenticate"))?.get("challenge-0001");
      const requestContext = challenge && new TextDecoder().decode(decodeChallenge(b64u.decode(challenge)).requestContext);
      check(`${name} sends Poppy-Session and drops the caller's Authorization`, !req.headers.has("authorization") && req.headers.has("poppy-session"));
      check(
        `${name} gets the public baseline with a Mole challenge`,
        res.status === 200 && body === "baseline\n" && challenge !== undefined,
        `status ${res.status}, request_context "${requestContext}"`,
      );
    }
  }

  section("[2] Signed-out MOLE spend through an injected fetch wrapper");
  middleware = withMoleSpend(wallet, spends);
  const mark2 = gateway.wire.length;
  const spendRes = await visitor.session().fetch(RESOURCE);
  const spendBody = await spendRes.text();
  const spendReqs = gateway.sent(mark2, "/resource");
  const [firstReq, retryReq] = [nth(spendReqs, 0, "first request"), nth(spendReqs, 1, "retry")];
  const issueReq = nth(gateway.sent(mark2, "/issue"), 0, "issuance");
  const spent = spends.at(-1);
  check(
    "Moderator answers 200 budgeted with Mole-Credential update-0001",
    spendRes.status === 200 && spendBody === "budgeted\n" && parseMole(spendRes.headers.get("mole-credential"))?.has("update-0001") === true,
    `status ${spendRes.status}`,
  );
  check("credential balance drops 10 -> 9", spent?.before === 10n && spent.after === 9n, `${spent?.before} -> ${spent?.after}`);
  check(
    "retry carries Poppy-Session, Poppy-Version, Signature and Authorization: Mole together",
    ["poppy-session", "poppy-version", "signature-input", "signature"].every((name) => retryReq.headers.has(name)) &&
      retryReq.headers.get("authorization")?.startsWith('Mole presentation-0001="') === true,
  );
  check(
    "issuance goes out of band, with no Poppy-Session or Signature",
    !issueReq.headers.has("poppy-session") && !issueReq.headers.has("signature"),
  );
  {
    const mark = gateway.wire.length;
    await (await visitor.session().fetch(RESOURCE)).text();
    const other = nth(gateway.sent(mark, "/resource"), 1, "second Session retry");
    const [a, b] = [sessionClaims(retryReq), sessionClaims(other)];
    check(
      "two unlinkable spends in two Sessions carry the same Poppy-Session sub",
      a["sub"] === b["sub"] && a["sid"] !== b["sid"] && spends.at(-1)?.after === 9n,
      `sub ${String(a["sub"])}`,
    );
  }

  section("[3] Signed-out Web Bot Auth coverage gap");
  {
    const { covered, valid } = await verifyOperatorSignature(retryReq, operatorKeys.publicKey);
    check("RFC 9421 Ed25519 signature on the retry verifies", valid, `covers ${covered.join(" ")}`);
    check(
      "Signature-Input leaves out authorization, so Authorization: Mole is unsigned",
      !covered.includes("authorization") && retryReq.headers.has("authorization"),
    );
    check(
      "retry resends the first request's Session JWT and signature nonce",
      sessionClaims(retryReq)["jti"] === sessionClaims(firstReq)["jti"] &&
        retryReq.headers.get("signature-input") === firstReq.headers.get("signature-input"),
      `jti ${String(sessionClaims(retryReq)["jti"])}`,
    );
  }

  section("[4] 401 WWW-Authenticate: Mole vs scopesNeeded() and authChallenge()");
  {
    const res = await gateway.fetch(RESOURCE, { headers: { authorization: formatMole({ "presentation-0001": "AAAA" }) } });
    const moleChallenge = res.headers.get("www-authenticate") ?? "";
    await res.text();
    check("malformed presentation gets a real 401 with a Mole challenge", res.status === 401 && moleChallenge.startsWith("Mole challenge-0001="));
    check(
      "authChallenge() reads it as scheme mole, and scopesNeeded() returns \"\" (sign in)",
      authChallenge(res)?.scheme === "mole" && scopesNeeded(res) === "",
      `scopesNeeded ${JSON.stringify(scopesNeeded(res))}`,
    );
    const combined = new Response(null, { status: 401, headers: { "www-authenticate": `${moleChallenge}, Bearer scope="orders:read"` } });
    const bearer = parseChallenges(combined.headers.get("www-authenticate")).find((c) => c.scheme === "bearer");
    check(
      "with a trailing Bearer challenge, Mole still wins and masks Bearer's scope",
      authChallenge(combined)?.scheme === "mole" && scopesNeeded(combined) === "" && bearer?.scope === "orders:read",
      `scopesNeeded ${JSON.stringify(scopesNeeded(combined))}, Bearer scope ${JSON.stringify(bearer?.scope)}`,
    );
  }

  section("[5] Signed-in Authorization collision (MOLE #186) and 401 token retention");
  {
    const alice = await agent.user(company, "alice");
    const { state } = await alice.startDirectSignIn({ scope: SCOPE });
    await alice.completeDirectSignIn(`${REDIRECT_URI}?code=probe-code&state=${state}&iss=${encodeURIComponent(ISSUER)}`);
    const session = alice.session();

    middleware = withMoleSpend(wallet, spends);
    let mark = gateway.wire.length;
    const collided = await session.fetch(RESOURCE);
    await collided.text();
    const collidedReqs = gateway.sent(mark, "/resource");
    const [bearerReq, moleReq] = [nth(collidedReqs, 0, "Bearer request"), nth(collidedReqs, 1, "Mole retry")];
    const bearer = bearerReq.headers.get("authorization") ?? "";
    const signedBearer = await verifyOperatorSignature(bearerReq, operatorKeys.publicKey);
    const signedMole = await verifyOperatorSignature(moleReq, operatorKeys.publicKey);
    check("signed-in request sends Authorization: Bearer from /token", bearer.startsWith("Bearer at_") && alice.signedIn, `${bearer}, /token calls ${gateway.tokenCalls}`);
    check(
      "Bearer request: signature covers authorization and verifies, Poppy-Session ath matches",
      signedBearer.covered.includes("authorization") && signedBearer.valid && (await athMatchesAuthorization(bearerReq)),
    );
    check(
      "after the wrapper swaps in Authorization: Mole, the Bearer token is gone",
      moleReq.headers.get("authorization")?.startsWith('Mole presentation-0001="') === true && !moleReq.headers.get("authorization")?.includes("at_"),
      `Moderator still answered ${collided.status}`,
    );
    check(
      "Mole retry: signature over authorization fails and ath no longer matches",
      signedMole.covered.includes("authorization") && !signedMole.valid && !(await athMatchesAuthorization(moleReq)),
    );

    middleware = withPresentation("AAAA");
    const tokenCalls = gateway.tokenCalls;
    mark = gateway.wire.length;
    const rejected = await session.fetch(RESOURCE);
    await rejected.text();
    check(
      "401 with WWW-Authenticate: Mole (no invalid_token) returns without retry or /token call",
      rejected.status === 401 &&
        authChallenge(rejected)?.scheme === "mole" &&
        gateway.sent(mark, "/resource").length === 1 &&
        gateway.tokenCalls === tokenCalls,
      `status ${rejected.status}, /token calls ${tokenCalls} -> ${gateway.tokenCalls}`,
    );

    middleware = passThrough;
    mark = gateway.wire.length;
    await (await session.fetch(RESOURCE)).text();
    const next = nth(gateway.sent(mark, "/resource"), 0, "next request");
    check(
      "next request reuses the same access token",
      next.headers.get("authorization") === bearer && gateway.tokenCalls === tokenCalls,
      `${next.headers.get("authorization")}`,
    );

    gateway.rejectNextBearer = true;
    mark = gateway.wire.length;
    await (await session.fetch(RESOURCE)).text();
    const refreshed = gateway.sent(mark, "/resource");
    check(
      "control: Bearer error=\"invalid_token\" does refresh and retry",
      refreshed.length === 2 && gateway.tokenCalls === tokenCalls + 1 && refreshed[1]?.headers.get("authorization") !== bearer,
      `/token calls ${tokenCalls} -> ${gateway.tokenCalls}, retry ${refreshed[1]?.headers.get("authorization")}`,
    );
  }

  section("[6] Wire header sizes on the signed-out spend (scenario 2 retry)");
  {
    const names = ["poppy-session", "poppy-version", "signature-input", "signature", "signature-agent", "authorization"];
    const bytes = (value: string) => encoder.encode(value).length;
    for (const name of names) console.log(`      ${name.padEnd(16)} ${String(bytes(retryReq.headers.get(name) ?? "")).padStart(5)} bytes`);
    const fieldLines = [...retryReq.headers].reduce((sum, [name, value]) => sum + bytes(`${name}: ${value}\r\n`), 0);
    const presentation = parseMole(retryReq.headers.get("authorization"))?.get("presentation-0001") ?? "";
    const [local8, local32] = [await presentationChars(8), await presentationChars(32)];
    console.log(`      all ${[...retryReq.headers].length} headers as HTTP/1.1 field lines: ${fieldLines} bytes`);
    check("local L = 8 presentation matches the wire", local8 === presentation.length, `${presentation.length} base64url chars`);
    check(
      "L = 32 adds 4128 base64url chars",
      local32 - local8 === 4128,
      `L = 32 presentation ${local32} chars, total header bytes ${fieldLines} -> ${fieldLines + local32 - local8}`,
    );
  }

  console.log(`\n${failures === 0 ? "All checks passed" : `${failures} check(s) failed`}`);
  process.exit(failures ? 1 : 0);
}

await main();
