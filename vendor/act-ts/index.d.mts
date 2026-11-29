/**
 * EC-ACT: Anonymous Credit Tokens (draft-schlesinger-mole-ec-act-00) over
 * P-256, with compact Sigma proofs (draft-irtf-cfrg-sigma-protocols-03).
 * Protocol operations are asynchronous: their scalar multiplications run in
 * batches on WebCrypto where available, on noble otherwise.
 *
 * @module
 */
import { WeierstrassPointCons } from "@noble/curves/abstract/weierstrass.js";
import { Point as Point$1 } from "sigma-proofs";
type Point = Point$1;
declare const Point: WeierstrassPointCons<bigint>;
/** Source of randomness: random(n) of EC-IHAT Section 2. */
type Random = (n: number) => Uint8Array;
/** Ciphersuite identifier of EC-ACT(P-256, SHA-256) (Section 5.1). */
export declare const IDENTIFIER = "P256-SHA256";
/** MAX_BIT_LENGTH for P-256 (Section 5.1). */
export declare const MAX_BIT_LENGTH = 64;
/** The EC-ACT configuration (Section 4.1). */
interface Params {
  /** Balance width: amounts are in [0, 2^L). */
  readonly L: number;
  /** ctx_proto. */
  readonly ctxProto: Uint8Array;
  readonly H1: Point;
  readonly H2: Point;
  readonly H3: Point;
  readonly H4: Point;
}
/** CreateCredentialProtocolContext (Section 4.1). */
export declare const createProtocolContext: (identifier: string) => Uint8Array;
/**
 * Instantiates the configuration at balance width L (Section 4.1).
 *
 * `protocolContext` overrides ctx_proto. Its only use is interoperating with
 * implementations of pre-publication drafts, such as act-rs, which uses
 * `ACTv1-P256-SHA256`; everything else is unchanged.
 */
export declare function createParams(L: number, options?: {
  protocolContext?: Uint8Array;
}): Params;
interface KeyPair {
  readonly skM: bigint;
  readonly pkM: Point;
}
interface ClientIssuanceState {
  readonly k: bigint;
  readonly r: bigint;
  readonly K: Point;
}
interface IssueRequestMessage {
  readonly K: Point;
  readonly pok: Uint8Array;
}
interface IssueResponseMessage {
  readonly A: Point;
  readonly e: bigint;
  readonly c: bigint;
  readonly pok: Uint8Array;
}
interface Credential {
  readonly k: bigint;
  readonly c: bigint;
  readonly r: bigint;
  readonly A: Point;
  readonly e: bigint;
}
interface ClientSpendState {
  readonly kstar: bigint;
  readonly rStar: bigint;
  readonly v1: bigint;
  readonly s: bigint;
  readonly a: bigint;
  readonly Kprime: Point;
}
interface SpendMessage {
  readonly k: bigint;
  readonly s: bigint;
  readonly a: bigint;
  readonly Aprime: Point;
  readonly Bbar: Point;
  readonly Kn: Point;
  /** Bit commitments; empty for a refresh. */
  readonly com1: readonly Point[];
  /** Present exactly for a refresh (s = a = 0). */
  readonly comC: Point | undefined;
  readonly pok: Uint8Array;
}
interface RefundMessage {
  readonly A: Point;
  readonly e: bigint;
  readonly t: bigint;
  readonly pok: Uint8Array;
}
/** CreateContextScalar (Section 4.2). */
export declare function contextScalar(params: Params, ctxCred: Uint8Array): bigint;
/** A credential context: its scalar ctx and the public point B + ctx * H4. */
interface Context {
  readonly ctx: bigint;
  readonly base: Point;
}
/** RangeWeights(m) (Section 4.3). */
export declare function rangeWeights(params: Params, m: bigint): bigint[];
/** G.DeriveKeyPair(seed, info). */
export declare function deriveKeys(params: Params, seed: Uint8Array, info: string): Promise<KeyPair>;
/** G.GenerateKeyPair(). */
export declare function generateKeys(params: Params, random?: Random): Promise<KeyPair>;
/** IssueRequest (Section 4.5.2). Run by the Client. */
export declare function issueRequest(params: Params, random?: Random): Promise<{
  state: ClientIssuanceState;
  request: IssueRequestMessage;
}>;
/** IssueResponse (Section 4.5.3). Run by the Moderator; verifies the request. */
export declare function issueResponse(params: Params, skM: bigint, ctxCred: Uint8Array, c: bigint, request: IssueRequestMessage, random?: Random): Promise<IssueResponseMessage>;
/**
 * FinalizeIssue (Section 4.5.4). Run by the Client; consumes `state` on
 * success.
 */
export declare function finalizeIssue(params: Params, pkM: Point, ctxCred: Uint8Array, state: ClientIssuanceState, response: IssueResponseMessage): Promise<Credential>;
/**
 * ProveSpend (Section 4.6.2). Run by the Client; consumes `credential`.
 *
 * The returned state MUST be stored durably before `proof` leaves the Client.
 */
export declare function proveSpend(params: Params, credential: Credential, ctxCred: Uint8Array, s: bigint, a: bigint, ctxSpend: Uint8Array, random?: Random): Promise<{
  state: ClientSpendState;
  proof: SpendMessage;
}>;
declare const token: unique symbol;
/**
 * Evidence that a spend passed {@link verifySpend} under a given key and
 * contexts. Only {@link issueRefund} consumes it, so a raw, unverified spend
 * can never be signed.
 *
 * Before calling issueRefund, the Moderator MUST check it grants the top-up
 * `a`, and record `nullifier` atomically, failing if already present
 * (Section 4.6.3).
 */
export declare class VerifiedSpend {
  #private;
  /** Serialized nullifier k, the key of the Moderator's nullifier store. */
  readonly nullifier: Uint8Array;
  readonly s: bigint;
  readonly a: bigint;
  /** @internal */
  constructor(t: typeof token, params: Params, skM: bigint, cx: Context, Kprime: Point, proof: SpendMessage);
  /** @internal */
  static refund(v: VerifiedSpend, t: bigint, random: Random): Promise<RefundMessage>;
}
/** VerifySpend (Section 4.6.3). Run by the Moderator. */
export declare function verifySpend(params: Params, skM: bigint, ctxCred: Uint8Array, ctxSpend: Uint8Array, proof: SpendMessage): Promise<VerifiedSpend>;
/**
 * IssueRefund (Section 4.6.4). Run by the Moderator, only on the result of
 * a successful {@link verifySpend}, and only once per verified spend.
 */
export declare function issueRefund(verified: VerifiedSpend, t: bigint, random?: Random): Promise<RefundMessage>;
/**
 * FinalizeRefund (Section 4.6.5). Run by the Client; consumes `state` on
 * success. The new Credential has balance c - s + t.
 */
export declare function finalizeRefund(params: Params, pkM: Point, ctxCred: Uint8Array, state: ClientSpendState, refund: RefundMessage): Promise<Credential>;
/**
 * Errors of draft-schlesinger-mole-ec-act-00, Section 3.2.
 */
type ACTErrorCode = "Deserialize" | "Verify" | "Derive" | "Value" | "Amount";
export declare class ACTError extends Error {
  override name: string;
  readonly code: ACTErrorCode;
  constructor(code: ACTErrorCode, message: string);
}
export declare const encodePublicKey: (pkM: Point) => Uint8Array;
export declare const decodePublicKey: (bytes: Uint8Array) => Point;
/** The signing key skM, a secret. */
export declare const encodeSecretKey: (key: KeyPair) => Uint8Array;
export declare function decodeSecretKey(bytes: Uint8Array): KeyPair;
export declare const encodeIssueRequest: (m: IssueRequestMessage) => Uint8Array;
export declare const decodeIssueRequest: (bytes: Uint8Array) => IssueRequestMessage;
export declare const encodeIssueResponse: (m: IssueResponseMessage) => Uint8Array;
export declare const decodeIssueResponse: (params: Params, bytes: Uint8Array) => IssueResponseMessage;
export declare function encodeSpend(m: SpendMessage): Uint8Array;
/** Rejects amounts >= 2^L, s + a >= 2^L, and any shape other than s and a fix. */
export declare function decodeSpend(params: Params, bytes: Uint8Array): SpendMessage;
export declare const encodeRefund: (m: RefundMessage) => Uint8Array;
export declare const decodeRefund: (params: Params, bytes: Uint8Array) => RefundMessage;
export declare const encodeCredential: (c: Credential) => Uint8Array;
export declare const decodeCredential: (params: Params, bytes: Uint8Array) => Credential;
export declare const encodeIssuanceState: (s: ClientIssuanceState) => Uint8Array;
export declare const decodeIssuanceState: (bytes: Uint8Array) => ClientIssuanceState;
export declare const encodeSpendState: (s: ClientSpendState) => Uint8Array;
export declare const decodeSpendState: (params: Params, bytes: Uint8Array) => ClientSpendState;
export type { ACTErrorCode, ClientIssuanceState, ClientSpendState, Credential, IssueRequestMessage, IssueResponseMessage, KeyPair, Params, Point, Random, RefundMessage, SpendMessage };
//# sourceMappingURL=index.d.mts.map