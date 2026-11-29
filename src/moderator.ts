import * as act from "act-ts";
import { b64u, formatMole, type ModeratorConfig } from "./mole.ts";

const CREDIT_BITS = 8;
const EPOCH_LABEL = "pace-demo.example/credits/2026-11";
const EPOCH = new TextEncoder().encode(EPOCH_LABEL);
const INITIAL_CREDITS = 10n;

export const SPEND_COST = 1n;
export const CHALLENGE_HEADER = formatMole({ "challenge-0001": b64u.encode(EPOCH) });

const params = act.createParams(CREDIT_BITS);
const encoder = new TextEncoder();

let cachedKeys: { seed: string; promise: Promise<act.KeyPair> } | undefined;

export function getModeratorKeys(seed: string): Promise<act.KeyPair> {
  if (cachedKeys?.seed !== seed) {
    // EC-ACT key derivation requires a 48-byte seed; SHA-384 produces 48 bytes.
    const promise = crypto.subtle
      .digest("SHA-384", encoder.encode(seed))
      .then((digest) => act.deriveKeys(params, new Uint8Array(digest), "pace-demo"));
    cachedKeys = { seed, promise };
  }
  return cachedKeys.promise;
}

export function publicConfig(keyPair: act.KeyPair): ModeratorConfig {
  return {
    pk: b64u.encode(act.encodePublicKey(keyPair.pkM)),
    epoch: EPOCH_LABEL,
    L: CREDIT_BITS,
    cost: Number(SPEND_COST),
  };
}

export async function issueCredential(keyPair: act.KeyPair, encodedRequest: string): Promise<string> {
  const request = act.decodeIssueRequest(b64u.decode(encodedRequest));
  const response = await act.issueResponse(params, keyPair.skM, EPOCH, INITIAL_CREDITS, request);
  return b64u.encode(act.encodeIssueResponse(response));
}

export async function verifyPresentation(
  keyPair: act.KeyPair,
  encodedPresentation: string,
  context: Uint8Array,
): Promise<act.VerifiedSpend> {
  const spend = act.decodeSpend(params, b64u.decode(encodedPresentation));
  return act.verifySpend(params, keyPair.skM, EPOCH, context, spend);
}

export async function issueRefundUpdate(verified: act.VerifiedSpend): Promise<string> {
  const refund = await act.issueRefund(verified, 0n);
  return b64u.encode(act.encodeRefund(refund));
}
