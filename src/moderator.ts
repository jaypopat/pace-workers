import * as act from "act-ts";
import { b64u, formatMole, type ModeratorConfig } from "./mole-http.ts";
import {
  bytesEqual,
  credentialContextWithWidth,
  decodeIssuanceRequest,
  decodePresentation,
  encodeChallenge,
  requestContextFor,
  sha256,
  spendContextFromChallenge,
} from "./mole-wire.ts";

const encoder = new TextEncoder();

const CREDIT_BITS = 8;
const CREDENTIAL_CONTEXT_LABEL = "pace-demo.example/credits/2026-11";
const CREDENTIAL_CONTEXT = encoder.encode(CREDENTIAL_CONTEXT_LABEL);
const CTX_CRED = credentialContextWithWidth(CREDENTIAL_CONTEXT, CREDIT_BITS);
const INITIAL_CREDITS = 10n;
const SPEND_COST = 1n;
const MAX_TOP_UP = 0n;
const NULLIFIER_BYTES = 32;

const params = act.createParams(CREDIT_BITS);

export interface ModeratorIdentity {
  keyPair: act.KeyPair;
  keyId: Uint8Array;
  truncatedKeyId: number;
}

export interface ParsedPresentation {
  spend: act.SpendMessage;
  nullifier: Uint8Array;
  presentationDigest: Uint8Array;
}

export type SpendVerdict =
  | { status: "verified"; verified: act.VerifiedSpend }
  | { status: "amount-mismatch" }
  | { status: "invalid"; reason: string };

let cachedIdentity: { seed: string; promise: Promise<ModeratorIdentity> } | undefined;

export function getModeratorIdentity(seed: string): Promise<ModeratorIdentity> {
  if (cachedIdentity?.seed !== seed) {
    cachedIdentity = { seed, promise: deriveIdentity(seed) };
  }
  return cachedIdentity.promise;
}

async function deriveIdentity(seed: string): Promise<ModeratorIdentity> {
  // EC-ACT key derivation requires a 48-byte seed; SHA-384 produces 48 bytes.
  const digest = await crypto.subtle.digest("SHA-384", encoder.encode(seed));
  const keyPair = await act.deriveKeys(params, new Uint8Array(digest), "pace-demo");
  const keyId = await sha256(new Uint8Array(act.encodePublicKey(keyPair.pkM)));
  return { keyPair, keyId, truncatedKeyId: keyId.at(-1)! };
}

export function publicConfig(identity: ModeratorIdentity): ModeratorConfig {
  return {
    pk: b64u.encode(act.encodePublicKey(identity.keyPair.pkM)),
    keyId: b64u.encode(identity.keyId),
    credentialContext: CREDENTIAL_CONTEXT_LABEL,
    L: CREDIT_BITS,
    cost: Number(SPEND_COST),
    maxTopUp: Number(MAX_TOP_UP),
  };
}

export function buildChallenge(method: string, url: string): Uint8Array<ArrayBuffer> {
  return encodeChallenge({
    spendAmount: SPEND_COST,
    maxTopUp: MAX_TOP_UP,
    credentialContext: CREDENTIAL_CONTEXT,
    requestContext: requestContextFor(method, url),
  });
}

export const challengeHeader = (method: string, url: string): string =>
  formatMole({ "challenge-0001": b64u.encode(buildChallenge(method, url)) });

export async function issueCredential(identity: ModeratorIdentity, encodedIssuanceRequest: string): Promise<string> {
  const issuance = decodeIssuanceRequest(b64u.decode(encodedIssuanceRequest));
  if (issuance.truncatedKeyId !== identity.truncatedKeyId) {
    throw new Error(`no active key with truncated_key_id ${issuance.truncatedKeyId}`);
  }
  if (!bytesEqual(issuance.credentialContext, CREDENTIAL_CONTEXT)) {
    throw new Error("credential_context is not the one this key issues under");
  }
  const request = act.decodeIssueRequest(issuance.request);
  const response = await act.issueResponse(params, identity.keyPair.skM, CTX_CRED, INITIAL_CREDITS, request);
  return b64u.encode(act.encodeIssueResponse(response));
}

export async function parsePresentation(
  identity: ModeratorIdentity,
  encodedPresentation: string,
): Promise<ParsedPresentation> {
  const rawBytes = b64u.decode(encodedPresentation);
  const { keyId, spend: spendBytes } = decodePresentation(rawBytes);
  if (!bytesEqual(keyId, identity.keyId)) throw new Error("key_id names no active key");
  return {
    spend: act.decodeSpend(params, spendBytes),
    nullifier: spendBytes.subarray(0, NULLIFIER_BYTES),
    presentationDigest: await sha256(rawBytes),
  };
}

export async function verifyPresentation(
  identity: ModeratorIdentity,
  spend: act.SpendMessage,
  challengeBytes: Uint8Array<ArrayBuffer>,
): Promise<SpendVerdict> {
  if (spend.s !== SPEND_COST || spend.a !== MAX_TOP_UP) return { status: "amount-mismatch" };
  const ctxSpend = await spendContextFromChallenge(challengeBytes);
  try {
    const verified = await act.verifySpend(params, identity.keyPair.skM, CTX_CRED, ctxSpend, spend);
    return { status: "verified", verified };
  } catch (err) {
    return { status: "invalid", reason: err instanceof Error ? err.message : String(err) };
  }
}

export async function issueRefundUpdate(verified: act.VerifiedSpend): Promise<string> {
  const refund = await act.issueRefund(verified, 0n);
  return b64u.encode(act.encodeRefund(refund));
}
