import {
  authChallenge,
  MemoryStore,
  operatorKeyId,
  parseChallenges,
  PoppyAgent,
  scopesNeeded,
} from "@descope/poppy-agent";
import { b64u, formatMole, parseMole } from "../src/mole-http.ts";
import { decodeChallenge } from "../src/mole-wire.ts";
import { createMoleClient, type MoleClient } from "./lib/mole-client.ts";
import {
  asFetch,
  athMatchesAuthorization,
  InProcessSite,
  ISSUER,
  presentationChars,
  RESOURCE,
  SCOPE,
  sessionClaims,
  SITE,
  urlOf,
  verifyOperatorSignature,
  type Middleware,
  type WireRequest,
} from "./lib/poppy-gateway.ts";

const CLIENT_ID = "https://agent.example/agent.json";
const REDIRECT_URI = "https://agent.example/callback";
const SIGNATURE_AGENT = "https://agent.example/.well-known/http-message-signatures-directory";

const encoder = new TextEncoder();

interface SpendRecord {
  before: bigint;
  after: bigint | undefined;
  status: number;
}

const passThrough: Middleware = (next) => next;

const withMoleSpend =
  (wallet: MoleClient, spends: SpendRecord[]): Middleware =>
  (next) =>
  async (input, init) => {
    const first = await next(input, init);
    const challenge = parseMole(first.headers.get("www-authenticate"))?.get("challenge-0001");
    if (challenge === undefined) return first;
    await first.body?.cancel();
    const credential = await wallet.issue();
    const { state, presentation } = await wallet.prove(credential, b64u.decode(challenge));
    const headers = new Headers(init?.headers);
    headers.set("authorization", formatMole({ "presentation-0001": presentation }));
    const retry = await next(input, { ...init, headers });
    const update = parseMole(retry.headers.get("mole-credential"))?.get("update-0001");
    const after = update ? (await wallet.finalizeRefund(state, update)).c : undefined;
    spends.push({ before: credential.c, after, status: retry.status });
    return retry;
  };

const withPresentation =
  (presentation: string): Middleware =>
  (next) =>
  (input, init) => {
    const headers = new Headers(init?.headers);
    headers.set("authorization", formatMole({ "presentation-0001": presentation }));
    return next(input, { ...init, headers });
  };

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
  const gateway = new InProcessSite(moderatorBaseUrl);
  const wallet = await createMoleClient(SITE, gateway.fetch);
  const spends: SpendRecord[] = [];

  const operatorKeys = (await crypto.subtle.generateKey("Ed25519", true, ["sign", "verify"])) as CryptoKeyPair;
  const signingKeys = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, false, ["sign", "verify"]);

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
