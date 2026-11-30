import * as act from "act-ts";
import { b64u, formatMole, parseMole, type ModeratorConfig } from "../../src/mole-http.ts";
import {
  bytesEqual,
  credentialContextWithWidth,
  decodeChallenge,
  encodeChallenge,
  encodeIssuanceRequest,
  encodePresentation,
  encodeRecoveryHandle,
  requestContextFor,
  sha256,
  spendContextFromChallenge,
} from "../../src/mole-wire.ts";

export type FetchFn = (input: string | URL | Request, init?: RequestInit) => Promise<Response>;
export type MoleClient = Awaited<ReturnType<typeof createMoleClient>>;

const NULLIFIER_BYTES = 32;

export async function createMoleClient(baseUrl: string, send: FetchFn = fetch) {
  const res = await send(`${baseUrl}/config`);
  if (!res.ok) throw new Error(`GET /config failed with ${res.status}`);
  const config = (await res.json()) as ModeratorConfig;

  const params = act.createParams(config.L);
  const pkM = act.decodePublicKey(b64u.decode(config.pk));
  const keyId = b64u.decode(config.keyId);
  const credentialContext = new TextEncoder().encode(config.credentialContext);
  const ctxCred = credentialContextWithWidth(credentialContext, config.L);

  async function proveSpend(credential: act.Credential, challengeBytes: Uint8Array<ArrayBuffer>) {
    const { spendAmount, maxTopUp } = decodeChallenge(challengeBytes);
    const ctxSpend = await spendContextFromChallenge(challengeBytes);
    return act.proveSpend(params, credential, ctxCred, spendAmount, maxTopUp, ctxSpend);
  }

  return {
    config,
    keyId,
    credentialContext,

    async issue(): Promise<act.Credential> {
      const { state, request } = await act.issueRequest(params);
      const issuanceRequest = encodeIssuanceRequest({
        truncatedKeyId: keyId.at(-1)!,
        credentialContext,
        request: act.encodeIssueRequest(request),
      });
      const r = await send(`${baseUrl}/issue`, {
        method: "POST",
        headers: {
          authorization: formatMole({ "redeem-0001": "", "credential-request-0001": b64u.encode(issuanceRequest) }),
        },
      });
      const encoded = parseMole(r.headers.get("mole-credential"))?.get("response-0001");
      if (!encoded) throw new Error(`issuance failed with ${r.status}: ${await r.text()}`);
      return act.finalizeIssue(params, pkM, ctxCred, state, act.decodeIssueResponse(params, b64u.decode(encoded)));
    },

    async prove(credential: act.Credential, challengeBytes: Uint8Array<ArrayBuffer>) {
      const t0 = performance.now();
      const { state, proof } = await proveSpend(credential, challengeBytes);
      const proveMs = performance.now() - t0;
      const spendBytes = act.encodeSpend(proof);
      const presentationBytes = encodePresentation({ keyId, spend: spendBytes });
      const recoveryHandle = encodeRecoveryHandle({
        keyId,
        nullifier: spendBytes.subarray(0, NULLIFIER_BYTES),
        presentationDigest: await sha256(presentationBytes),
      });
      return { state, presentation: b64u.encode(presentationBytes), recoveryHandle, proveMs };
    },

    finalizeRefund: (state: act.ClientSpendState, encodedUpdate: string): Promise<act.Credential> =>
      act.finalizeRefund(params, pkM, ctxCred, state, act.decodeRefund(params, b64u.decode(encodedUpdate))),

    canProveSpend: (credential: act.Credential, challengeBytes: Uint8Array<ArrayBuffer>): Promise<boolean> =>
      proveSpend(credential, challengeBytes).then(
        () => true,
        () => false,
      ),

    challengeMatchesConfig(challengeBytes: Uint8Array, method: string, url: string): boolean {
      try {
        const challenge = decodeChallenge(challengeBytes);
        return (
          challenge.spendAmount === BigInt(config.cost) &&
          challenge.maxTopUp === BigInt(config.maxTopUp) &&
          bytesEqual(challenge.credentialContext, credentialContext) &&
          bytesEqual(challenge.requestContext, requestContextFor(method, url))
        );
      } catch {
        return false;
      }
    },

    rebindChallenge: (challengeBytes: Uint8Array, method: string, url: string): Uint8Array<ArrayBuffer> =>
      encodeChallenge({ ...decodeChallenge(challengeBytes), requestContext: requestContextFor(method, url) }),
  };
}
