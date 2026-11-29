import type * as act from "act-ts";
import {
  CHALLENGE_HEADER,
  SPEND_COST,
  getModeratorKeys,
  issueCredential,
  issueRefundUpdate,
  publicConfig,
  verifyPresentation,
} from "./moderator.ts";
import { formatMole, hex, parseMole, spendContext } from "./mole.ts";
import { nullifierShard } from "./nullifiers.ts";

export { Nullifiers } from "./nullifiers.ts";

const NO_STORE = { "cache-control": "no-store" };

function credentialResponse(
  body: string | null,
  credential: Record<string, string>,
  init?: { status?: number; headers?: Record<string, string> },
): Response {
  return new Response(body, {
    status: init?.status,
    headers: {
      "mole-credential": formatMole(credential),
      ...init?.headers,
      ...NO_STORE,
    },
  });
}

async function handleIssue(req: Request, keyPair: act.KeyPair): Promise<Response> {
  const params = parseMole(req.headers.get("authorization"));
  const request = params?.get("credential-request-0001");
  if (params?.get("redeem-0001") !== "" || !request) {
    return new Response("malformed\n", { status: 400 });
  }
  const encodedResponse = await issueCredential(keyPair, request);
  return credentialResponse(null, { "response-0001": encodedResponse });
}

async function handleRecover(req: Request, env: Env, ctx: ExecutionContext): Promise<Response> {
  const key = parseMole(req.headers.get("authorization"))?.get("recovery-0001");
  if (!key) return new Response(null, { status: 404 });

  const update = await nullifierShard(env, ctx, key).lookup(key);
  if (update === null) return new Response(null, { status: 404 });
  return credentialResponse(null, { "update-0001": update });
}

async function handleResource(
  req: Request,
  env: Env,
  ctx: ExecutionContext,
  keyPair: act.KeyPair,
): Promise<Response> {
  const presentation = parseMole(req.headers.get("authorization"))?.get("presentation-0001");
  if (!presentation) {
    return new Response("baseline\n", { headers: { "www-authenticate": CHALLENGE_HEADER } });
  }

  const t0 = performance.now();
  let verified: act.VerifiedSpend;
  try {
    const context = await spendContext(req.method, req.url);
    verified = await verifyPresentation(keyPair, presentation, context);
  } catch (err) {
    const message = err instanceof Error ? err.message : String(err);
    return new Response(`invalid presentation: ${message}\n`, {
      status: 401,
      headers: { "www-authenticate": CHALLENGE_HEADER },
    });
  }

  if (verified.s < SPEND_COST) {
    return new Response("insufficient spend\n", { status: 403 });
  }
  const verifyMs = performance.now() - t0;

  const abusive = new URL(req.url).searchParams.get("abuse") === "1";
  const update = abusive ? "" : await issueRefundUpdate(verified);
  const key = hex(verified.nullifier);
  const recorded = await nullifierShard(env, ctx, key).record(key, update);

  const timingHeaders = {
    "x-moderator-verify-ms": verifyMs.toFixed(1),
    "x-moderator-total-ms": (performance.now() - t0).toFixed(1),
  };

  if (!recorded.fresh) {
    return credentialResponse("duplicate presentation\n", { "update-0001": recorded.update }, {
      status: 409,
      headers: timingHeaders,
    });
  }
  if (abusive) {
    return credentialResponse("operation refused, chain ended\n", { "update-0001": recorded.update }, {
      status: 403,
      headers: timingHeaders,
    });
  }
  return credentialResponse("budgeted\n", { "update-0001": recorded.update }, { headers: timingHeaders });
}

export default {
  async fetch(req, env, ctx): Promise<Response> {
    const { pathname } = new URL(req.url);
    if (pathname === "/recover" && req.method === "POST") {
      return handleRecover(req, env, ctx);
    }

    if (pathname === "/config") {
      const keyPair = await getModeratorKeys(env.MOLE_SEED);
      return Response.json(publicConfig(keyPair), { headers: NO_STORE });
    }
    if (pathname === "/issue" && req.method === "POST") {
      const keyPair = await getModeratorKeys(env.MOLE_SEED);
      return handleIssue(req, keyPair);
    }
    if (pathname === "/resource") {
      const keyPair = await getModeratorKeys(env.MOLE_SEED);
      return handleResource(req, env, ctx, keyPair);
    }
    return new Response("not found\n", { status: 404 });
  },
} satisfies ExportedHandler<Env>;
