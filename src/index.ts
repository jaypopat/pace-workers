import {
  buildChallenge,
  challengeHeader,
  getModeratorIdentity,
  issueCredential,
  issueRefundUpdate,
  parsePresentation,
  publicConfig,
  verifyPresentation,
  type ModeratorIdentity,
  type ParsedPresentation,
} from "./moderator.ts";
import { formatMole, hex, parseMoleAuthorization, type MoleOperation } from "./mole-http.ts";
import { bytesEqual, decodeRecoveryHandle, type RecoveryHandle } from "./mole-wire.ts";
import { nullifierSlot } from "./nullifiers.ts";

export { Nullifiers } from "./nullifiers.ts";

// entrypoint
export default {
  async fetch(req, env, ctx): Promise<Response> {
    const { pathname } = new URL(req.url);
    if (pathname === "/config") {
      const identity = await getModeratorIdentity(env.MOLE_SEED);
      return Response.json(publicConfig(identity), { headers: { "cache-control": "no-store" } });
    }
    if (pathname === "/issue" && req.method === "POST") {
      return handleIssue(req, env, ctx, await getModeratorIdentity(env.MOLE_SEED));
    }
    if (pathname === "/resource") {
      return handleResource(req, env, ctx, await getModeratorIdentity(env.MOLE_SEED));
    }
    return new Response("not found\n", { status: 404 });
  },
} satisfies ExportedHandler<Env>;

/////////////////////////////

async function handleIssue(
  req: Request,
  env: Env,
  ctx: ExecutionContext,
  identity: ModeratorIdentity,
): Promise<Response> {
  const operation = readOperation(req);
  if (operation instanceof Response) return operation;
  if (operation.kind === "recover") return handleRecovery(env, ctx, identity, operation.handle);
  if (operation.kind === "issue") return handleIssuance(identity, operation.request);
  return malformed("malformed\n");
}

async function handleIssuance(identity: ModeratorIdentity, request: Uint8Array): Promise<Response> {
  let response: string;
  try {
    response = await issueCredential(identity, request);
  } catch (err) {
    return malformed(`invalid issuance request: ${errorMessage(err)}\n`);
  }
  return credentialResponse(null, { "response-0001": response });
}

async function handleRecovery(
  env: Env,
  ctx: ExecutionContext,
  identity: ModeratorIdentity,
  encodedHandle: Uint8Array,
): Promise<Response> {
  let handle: RecoveryHandle;
  try {
    handle = decodeRecoveryHandle(encodedHandle);
  } catch (err) {
    return malformed(`invalid recovery handle: ${errorMessage(err)}\n`);
  }
  if (!bytesEqual(handle.keyId, identity.keyId)) return new Response(null, { status: 404 });

  const slot = nullifierSlot(env, ctx, handle.keyId, handle.nullifier);
  const prior = await slot.shard.lookup(slot.key, hex(handle.presentationDigest));
  if (prior.status !== "match") return new Response(null, { status: 404 });
  return credentialResponse(null, { "update-0001": prior.update });
}

async function handleResource(
  req: Request,
  env: Env,
  ctx: ExecutionContext,
  identity: ModeratorIdentity,
): Promise<Response> {
  const operation = readOperation(req);
  if (operation instanceof Response) return operation;
  if (operation.kind === "none") {
    return new Response("baseline\n", { headers: { "www-authenticate": challengeHeader(req.method, req.url) } });
  }
  if (operation.kind !== "present") return malformed(`${operation.kind} belongs at /issue\n`);

  const t0 = performance.now();
  let parsed: ParsedPresentation;
  try {
    parsed = await parsePresentation(identity, operation.presentation);
  } catch (err) {
    return unauthorized(req, `invalid presentation: ${errorMessage(err)}\n`);
  }

  const slot = nullifierSlot(env, ctx, identity.keyId, parsed.nullifier);
  const digest = hex(parsed.presentationDigest);
  const prior = await slot.shard.lookup(slot.key, digest);
  if (prior.status === "match") {
    return credentialResponse("duplicate presentation\n", { "update-0001": prior.update }, {
      status: 409,
      headers: timingHeaders(t0, 0),
    });
  }
  if (prior.status === "conflict") return unauthorized(req, "conflicting presentation\n");

  const tVerify = performance.now();
  const verdict = await verifyPresentation(identity, parsed.spend, buildChallenge(req.method, req.url));
  if (verdict.status === "amount-mismatch") {
    return new Response("spend does not match the challenged amounts\n", { status: 403 });
  }
  if (verdict.status === "invalid") return unauthorized(req, `invalid presentation: ${verdict.reason}\n`);
  const verifyMs = performance.now() - tVerify;

  const abusive = new URL(req.url).searchParams.get("abuse") === "1";
  const update = abusive ? "" : await issueRefundUpdate(verdict.verified);
  const recorded = await slot.shard.record(slot.key, digest, update);
  const headers = timingHeaders(t0, verifyMs);

  switch (recorded.status) {
    case "replay":
      return credentialResponse("duplicate presentation\n", { "update-0001": recorded.update }, { status: 409, headers });
    case "conflict":
      return unauthorized(req, "conflicting presentation\n");
    case "fresh":
      if (abusive) {
        return credentialResponse("operation refused, chain ended\n", { "update-0001": recorded.update }, {
          status: 403,
          headers,
        });
      }
      return credentialResponse("budgeted\n", { "update-0001": recorded.update }, { headers });
  }
}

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
      ...{ "cache-control": "no-store" },
    },
  });
}

function unauthorized(req: Request, body: string): Response {
  return new Response(body, { status: 401, headers: { "www-authenticate": challengeHeader(req.method, req.url) } });
}

function readOperation(req: Request): MoleOperation | Response {
  try {
    return parseMoleAuthorization(req.headers.get("authorization"));
  } catch (err) {
    return malformed(`malformed: ${errorMessage(err)}\n`);
  }
}

function malformed(body: string): Response {
  return new Response(body, { status: 400 });
}

function timingHeaders(t0: number, verifyMs: number) {
  return {
    "x-moderator-verify-ms": verifyMs.toFixed(1),
    "x-moderator-total-ms": (performance.now() - t0).toFixed(1),
  };
}

function errorMessage(err: unknown): string {
  return err instanceof Error ? err.message : String(err);
}
