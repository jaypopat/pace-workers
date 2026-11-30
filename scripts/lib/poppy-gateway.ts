import type { Fetch } from "@descope/poppy-agent";
import * as act from "act-ts";
import { b64u } from "../../src/mole-http.ts";
import { credentialContextWithWidth, encodePresentation, sha256 } from "../../src/mole-wire.ts";
import type { FetchFn } from "./mole-client.ts";

export const SITE = "https://site.example";
export const RESOURCE = `${SITE}/resource`;
export const ISSUER = "https://auth.site.example";
export const SCOPE = "resource:read";
const PROXIED_PATHS = new Set(["/config", "/issue", "/resource"]);

const encoder = new TextEncoder();

export type Middleware = (next: FetchFn) => FetchFn;

export interface WireRequest {
  method: string;
  url: URL;
  headers: Headers;
}

export const urlOf = (input: string | URL | Request): URL => new URL(input instanceof Request ? input.url : String(input));
const json = (body: unknown, status = 200): Response => Response.json(body, { status });
export const asFetch = (fn: FetchFn): Fetch => Object.assign(fn, { preconnect: fetch.preconnect });

export class InProcessSite {
  readonly wire: WireRequest[] = [];
  tokenCalls = 0;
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

  sent(fromIndex: number, path: string): WireRequest[] {
    return this.wire.slice(fromIndex).filter((req) => req.url.origin === SITE && req.url.pathname === path);
  }
}

export function sessionClaims(req: WireRequest): Record<string, unknown> {
  const payload = req.headers.get("poppy-session")?.split(".")[1];
  return payload === undefined ? {} : JSON.parse(new TextDecoder().decode(b64u.decode(payload)));
}

/** Whether the Session JWT's `ath` is the hash of the Bearer token the request carries (RFC 9449 section 4.2). */
export async function athMatchesAuthorization(req: WireRequest): Promise<boolean> {
  const token = /^Bearer (\S+)$/.exec(req.headers.get("authorization") ?? "")?.[1];
  const ath = sessionClaims(req)["ath"];
  return token !== undefined && ath === b64u.encode(await sha256(encoder.encode(token)));
}

/**
 * Verifies the `sig1` Web Bot Auth signature on a request, rebuilding the RFC 9421 signature base the way
 * `signOperator` in deps/poppy-agent/src/operator.ts builds it.
 */
export async function verifyOperatorSignature(req: WireRequest, publicKey: CryptoKey): Promise<{ covered: string[]; valid: boolean }> {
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

export async function presentationChars(L: number): Promise<number> {
  const params = act.createParams(L);
  const keys = await act.deriveKeys(params, new Uint8Array(48), "poppy-probe");
  const ctxCred = credentialContextWithWidth(encoder.encode("poppy-probe"), L);
  const { state, request } = await act.issueRequest(params);
  const response = await act.issueResponse(params, keys.skM, ctxCred, 10n, request);
  const credential = await act.finalizeIssue(params, keys.pkM, ctxCred, state, response);
  const { proof } = await act.proveSpend(params, credential, ctxCred, 1n, 0n, new Uint8Array(32));
  return b64u.encode(encodePresentation({ keyId: new Uint8Array(32), spend: act.encodeSpend(proof) })).length;
}
