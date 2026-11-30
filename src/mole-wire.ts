/** EC-ACT Challenge (draft-jms-mole-protocols-01, Section 5.2.3). */
export interface Challenge {
  spendAmount: bigint;
  maxTopUp: bigint;
  credentialContext: Uint8Array;
  requestContext: Uint8Array;
}

/** EC-ACT IssuanceRequest (Section 5.2.2); `request` holds IssueRequestMessage octets. */
export interface IssuanceRequest {
  truncatedKeyId: number;
  credentialContext: Uint8Array;
  request: Uint8Array;
}

/** EC-ACT PresentationAndUpdate (Section 5.2.3.2); `spend` holds SpendMessage octets. */
export interface PresentationAndUpdate {
  keyId: Uint8Array;
  spend: Uint8Array;
}

/** EC-ACT recovery handle (Section 5.2.5): key_id || SerializeScalar(spend.k) || SHA-256(PresentationAndUpdate). */
export interface RecoveryHandle {
  keyId: Uint8Array;
  nullifier: Uint8Array;
  presentationDigest: Uint8Array;
}

export class MoleDecodeError extends Error {
  override name = "MoleDecodeError";
}

const KEY_ID_BYTES = 32;
const NULLIFIER_BYTES = 32;
const DIGEST_BYTES = 32;
const RECOVERY_HANDLE_BYTES = KEY_ID_BYTES + NULLIFIER_BYTES + DIGEST_BYTES;

const encoder = new TextEncoder();

// QUIC variable-length integers (RFC 9000, Section 16), the length prefix of opaque x<V>.

const VARINT_PREFIX = { 1: 0x00, 2: 0x40, 4: 0x80, 8: 0xc0 } as const;

function varIntLength(value: number): keyof typeof VARINT_PREFIX {
  if (value < 2 ** 6) return 1;
  if (value < 2 ** 14) return 2;
  if (value < 2 ** 30) return 4;
  return 8;
}

export function encodeVarInt(value: number): Uint8Array {
  if (!Number.isSafeInteger(value) || value < 0) throw new RangeError(`varint out of range: ${value}`);
  const length = varIntLength(value);
  const out = new Uint8Array(length);
  let rest = value;
  for (let i = length - 1; i >= 0; i--) {
    out[i] = rest % 256;
    rest = Math.floor(rest / 256);
  }
  out[0] = out[0]! | VARINT_PREFIX[length];
  return out;
}

export function decodeVarInt(bytes: Uint8Array, offset: number): { value: number; next: number } {
  const first = bytes[offset];
  if (first === undefined) throw new MoleDecodeError("truncated varint");
  const length = 1 << (first >> 6);
  const next = offset + length;
  if (next > bytes.length) throw new MoleDecodeError("truncated varint");
  let value = first & 0x3f;
  for (let i = offset + 1; i < next; i++) value = value * 256 + bytes[i]!;
  if (!Number.isSafeInteger(value)) throw new MoleDecodeError("varint exceeds 2^53 - 1");
  if (varIntLength(value) !== length) throw new MoleDecodeError("non-shortest varint");
  return { value, next };
}

class Reader {
  #offset = 0;

  constructor(private readonly bytes: Uint8Array) {}

  take(length: number): Uint8Array {
    const end = this.#offset + length;
    if (end > this.bytes.length) throw new MoleDecodeError("truncated message");
    const out = this.bytes.subarray(this.#offset, end);
    this.#offset = end;
    return out;
  }

  u8(): number {
    return this.take(1)[0]!;
  }

  u64(): bigint {
    const bytes = this.take(8);
    return new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength).getBigUint64(0);
  }

  vector(): Uint8Array {
    const { value, next } = decodeVarInt(this.bytes, this.#offset);
    this.#offset = next;
    return this.take(value);
  }

  rest(): Uint8Array {
    return this.take(this.bytes.length - this.#offset);
  }

  end(): void {
    if (this.#offset !== this.bytes.length) throw new MoleDecodeError("trailing bytes");
  }
}

function concat(...parts: Uint8Array[]): Uint8Array<ArrayBuffer> {
  const out = new Uint8Array(parts.reduce((total, part) => total + part.length, 0));
  let offset = 0;
  for (const part of parts) {
    out.set(part, offset);
    offset += part.length;
  }
  return out;
}

function u64(value: bigint): Uint8Array<ArrayBuffer> {
  const out = new Uint8Array(8);
  new DataView(out.buffer).setBigUint64(0, value);
  return out;
}

const vector = (bytes: Uint8Array): Uint8Array<ArrayBuffer> => concat(encodeVarInt(bytes.length), bytes);

export const encodeChallenge = (c: Challenge): Uint8Array<ArrayBuffer> =>
  concat(u64(c.spendAmount), u64(c.maxTopUp), vector(c.credentialContext), vector(c.requestContext));

export function decodeChallenge(bytes: Uint8Array): Challenge {
  const r = new Reader(bytes);
  const challenge = {
    spendAmount: r.u64(),
    maxTopUp: r.u64(),
    credentialContext: r.vector(),
    requestContext: r.vector(),
  };
  r.end();
  return challenge;
}

export const encodeIssuanceRequest = (m: IssuanceRequest): Uint8Array<ArrayBuffer> =>
  concat(Uint8Array.of(m.truncatedKeyId), vector(m.credentialContext), m.request);

export function decodeIssuanceRequest(bytes: Uint8Array): IssuanceRequest {
  const r = new Reader(bytes);
  return { truncatedKeyId: r.u8(), credentialContext: r.vector(), request: r.rest() };
}

export const encodePresentation = (m: PresentationAndUpdate): Uint8Array<ArrayBuffer> => concat(m.keyId, m.spend);

export function decodePresentation(bytes: Uint8Array): PresentationAndUpdate {
  const r = new Reader(bytes);
  const keyId = r.take(KEY_ID_BYTES);
  const spend = r.rest();
  if (spend.length === 0) throw new MoleDecodeError("missing SpendMessage");
  return { keyId, spend };
}

export const encodeRecoveryHandle = (h: RecoveryHandle): Uint8Array<ArrayBuffer> =>
  concat(h.keyId, h.nullifier, h.presentationDigest);

export function decodeRecoveryHandle(bytes: Uint8Array): RecoveryHandle {
  if (bytes.length !== RECOVERY_HANDLE_BYTES) {
    throw new MoleDecodeError(`recovery handle must be ${RECOVERY_HANDLE_BYTES} bytes`);
  }
  const r = new Reader(bytes);
  return { keyId: r.take(KEY_ID_BYTES), nullifier: r.take(NULLIFIER_BYTES), presentationDigest: r.take(DIGEST_BYTES) };
}

export async function sha256(bytes: Uint8Array<ArrayBuffer>): Promise<Uint8Array<ArrayBuffer>> {
  return new Uint8Array(await crypto.subtle.digest("SHA-256", bytes));
}

export function bytesEqual(a: Uint8Array, b: Uint8Array): boolean {
  return a.length === b.length && a.every((byte, i) => byte === b[i]);
}

/** ctx_cred = credential_context || I2OSP(L, 1) (Section 5.2.1). */
export const credentialContextWithWidth = (credentialContext: Uint8Array, L: number): Uint8Array<ArrayBuffer> =>
  concat(credentialContext, Uint8Array.of(L));

/** request_context for the stateless request-bound profile (Section 5.2.3.1): `METHOD origin+path`. */
export function requestContextFor(method: string, url: string): Uint8Array {
  const { origin, pathname } = new URL(url);
  return encoder.encode(`${method} ${origin}${pathname}`);
}

/** ctx_spend = SHA-256(credential_challenge), over the raw Challenge octets (Section 5.2.3.1). */
export const spendContextFromChallenge = (challengeBytes: Uint8Array<ArrayBuffer>): Promise<Uint8Array<ArrayBuffer>> =>
  sha256(challengeBytes);
