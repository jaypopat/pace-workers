/**
 * Sigma protocols for linear relations (draft-irtf-cfrg-sigma-protocols-03)
 * under the Fiat-Shamir transform (draft-irtf-cfrg-fiat-shamir-03). Provers
 * and verifiers are asynchronous: their scalar multiplications run in batches
 * on WebCrypto where the ciphersuite allows it.
 *
 * @module
 */
import { WeierstrassPoint, WeierstrassPointCons } from "@noble/curves/abstract/weierstrass.js";
import { shake128 } from "@noble/hashes/sha3.js";
/**
 * k * Q; `secret` selects a constant-time multiplication. Jobs sharing a
 * `group` are summed by their consumer, so a backend may merge those on the
 * same point into one multiplication.
 */
type Job = readonly [point: Point, scalar: bigint, secret: boolean, group?: number];
/** Runs a batch on the ciphersuite's native backend, or on noble. */
export declare function mulMany(suite: Ciphersuite, jobs: readonly Job[]): Promise<Point[]>;
type Point = WeierstrassPoint<bigint>;
export declare class SigmaError extends Error {
  override name: string;
}
/** A prime-order group with its codecs (Section 8). */
interface Ciphersuite {
  /** Ciphersuite identifier, carried verbatim in every tag (Section 5.1). */
  readonly id: string;
  readonly Point: WeierstrassPointCons<bigint>;
  /** Group order p. */
  readonly order: bigint;
  /** Element encoding length. */
  readonly Ne: number;
  /** Scalar encoding length. */
  readonly Ns: number;
  /** Native batch multiplication; resolves to undefined where unavailable. */
  readonly mulMany?: (jobs: readonly Job[]) => Promise<Point[] | undefined>;
}
/**
 * Marks a long-lived point, such as a generator of an application, for
 * noble's fixed-base table (window 8), built on its first noble
 * multiplication; returns it. The synchronous API then multiplies it several
 * times faster. The asynchronous API never needs the table.
 */
export declare function registerFixedBase(point: Point): Point;
/** sigma-proofs_Shake128_P256 (Section 8.1). */
export declare const P256: Ciphersuite;
/** sigma-proofs_Shake128_BLS12381 (Section 8.2). */
export declare const BLS12381: Ciphersuite;
/** Scalar.serialize: I2OSP(s, Ns). */
export declare function serializeScalar(suite: Ciphersuite, s: bigint): Uint8Array;
/** Scalar.deserialize: OS2IP, rejecting values outside [0, p). */
export declare function deserializeScalar(suite: Ciphersuite, bytes: Uint8Array): bigint;
/** Group.serialize of one element; the identity has no encoding. */
export declare function serializeElement(_suite: Ciphersuite, point: Point): Uint8Array;
/**
 * Group.deserialize of one element: compressed form only, validated
 * (on curve, in subgroup), identity rejected.
 */
export declare function deserializeElement(suite: Ciphersuite, bytes: Uint8Array): Point;
/** (element_index, coeff) */
type ImageTerm = readonly [element: number, coeff: bigint];
/** (scalar_index, element_index, coeff) */
type Term = readonly [scalar: number, element: number, coeff: bigint];
/** One row of the linear map (Section 3.2). */
interface Equation {
  readonly image: readonly ImageTerm[];
  readonly terms: readonly Term[];
}
/**
 * A LinearRelation (Section 3.2): elements[0] is the generator, and every
 * further element is registered with {@link addElements}.
 */
export declare class LinearRelation {
  readonly suite: Ciphersuite;
  readonly elements: Point[];
  readonly equations: Equation[];
  constructor(suite: Ciphersuite);
  /** Registers group elements; returns the index of the first one. */
  addElements(...points: Point[]): number;
  /** Appends `sum(image) = sum(terms)`. Coefficients are reduced mod p. */
  addEquation(image: readonly ImageTerm[], terms: readonly Term[]): void;
  /** num_scalars(instance): one past the largest scalar index. */
  get numScalars(): number;
  /** SerializeLinearRelation (Section 3.6), reflecting the current mutable instance. */
  serialize(): Uint8Array;
  /** Parses SerializeLinearRelation output. Does not validate the instance. */
  static deserialize(suite: Ciphersuite, bytes: Uint8Array): LinearRelation;
  /**
   * ValidateInstance (Section 3.5). Throws on an invalid instance and
   * returns image(instance), which both prover and verifier need.
   */
  validate(): Point[];
  /**
   * The prover commitment map(instance, nonces) (Section 4.2.1). Terms on
   * the same element are merged, so each distinct element costs one
   * constant-time multiplication, all batched.
   *
   * `openings` optionally gives, for an element index, a representation
   * sum(coeff * elements[e]) known to the prover. Terms on that element are
   * then committed through the representation, which lets the prover use
   * fixed-base multiplications instead of a variable-base one. A wrong
   * opening only produces a proof that fails to verify.
   */
  commit(nonces: readonly bigint[], openings?: ReadonlyMap<number, readonly ImageTerm[]>): Promise<Point[]>;
  /**
   * SimulateCommitment (Section 4.4): map(instance, response) -
   * challenge * image. Only public values are involved.
   */
  simulate(challenge: bigint, response: readonly bigint[], image: readonly Point[]): Promise<Point[]>;
  /**
   * sum_e k_e * elements[e] for every equation, all terms in one batch; the
   * driver picks the backend for each. `extra[i] = [P, k]` adds k * P.
   */
  private evaluate;
}
/**
 * DS.Init(session_id) (fiat-shamir Section 3.2.1). With the XOF duplex
 * sponge, absorbing then squeezing is the XOF of the concatenation.
 */
export declare function spongeInit(sessionId: Uint8Array): ReturnType<typeof shake128.create>;
/** DeriveSessionID(tag) (fiat-shamir Section 5.1). */
export declare function deriveSessionId(tag: string | Uint8Array): Uint8Array;
/** DecodeField(buf, p, 1): little-endian, reduced mod p (fiat-shamir Section 4.2.3). */
export declare function decodeField(suite: Ciphersuite, buf: Uint8Array): bigint;
/** Uniform nonces from the system CSPRNG. */
export declare function randomNonces(suite: Ciphersuite, count: number): bigint[];
type Openings = ReadonlyMap<number, readonly ImageTerm[]>;
/**
 * ProveCompact (Section 5.5): challenge || response.
 *
 * `nonces` are the prover's commitment randomness, one per witness scalar;
 * they default to fresh CSPRNG output and MUST never be reused. `openings` is
 * an optional prover speed-up; see {@link LinearRelation.commit}.
 */
export declare function proveCompact(sessionId: Uint8Array, relation: LinearRelation, witness: readonly bigint[], nonces?: readonly bigint[], openings?: Openings): Promise<Uint8Array>;
/** VerifyCompact (Section 5.5). */
export declare function verifyCompact(sessionId: Uint8Array, relation: LinearRelation, proof: Uint8Array): Promise<boolean>;
/** ProveBatchable (Section 5.4): commitment || response. */
export declare function proveBatchable(sessionId: Uint8Array, relation: LinearRelation, witness: readonly bigint[], nonces?: readonly bigint[], openings?: Openings): Promise<Uint8Array>;
/** VerifyBatchable (Section 5.4). */
export declare function verifyBatchable(sessionId: Uint8Array, relation: LinearRelation, proof: Uint8Array): Promise<boolean>;
export type { Ciphersuite, Equation, ImageTerm, Job, Point, Term };
//# sourceMappingURL=index.d.mts.map