export interface ModeratorConfig {
  pk: string;
  keyId: string;
  credentialContext: string;
  L: number;
  cost: number;
  maxTopUp: number;
}

const BASE64URL = /^[A-Za-z0-9_-]*$/;

export const b64u = {
  encode: (bytes: Uint8Array): string => bytes.toBase64({ alphabet: "base64url", omitPadding: true }),
  /** Accepts only canonical unpadded base64url (HTTP transport, Section 2). */
  decode(text: string): Uint8Array<ArrayBuffer> {
    if (!BASE64URL.test(text)) throw new MoleSyntaxError("base64url has padding or characters outside the alphabet");
    let bytes: Uint8Array<ArrayBuffer>;
    try {
      bytes = Uint8Array.fromBase64(text, { alphabet: "base64url" });
    } catch {
      throw new MoleSyntaxError("base64url has an impossible length");
    }
    if (b64u.encode(bytes) !== text) throw new MoleSyntaxError("base64url has nonzero padding bits");
    return bytes;
  },
};

export const hex = (bytes: Uint8Array): string => bytes.toHex();

export class MoleSyntaxError extends Error {
  override name = "MoleSyntaxError";
}

// auth-param syntax (RFC 9110, Section 11.2): token BWS "=" BWS ( token / quoted-string ).
const TOKEN = "[!#$%&'*+.^_`|~0-9A-Za-z-]+";
const SCHEME = /^Mole(?:[ \t]+|$)/iy;
const PARAM = new RegExp(`(${TOKEN})[ \\t]*=[ \\t]*(?:"((?:[^"\\\\]|\\\\.)*)"|(${TOKEN}))[ \\t]*`, "y");
const COMMA = /,[ \t]*/y;
const NEXT_CHALLENGE = new RegExp(`${TOKEN}(?:[ \\t]+(?![ \\t]*=)|$)`, "y");

/**
 * Parameters of the first Mole challenge or credential in a header, or null when the header
 * is not Mole or its syntax is malformed (including a duplicate parameter name).
 */
export function parseMole(header: string | null): Map<string, string> | null {
  if (header === null) return null;
  SCHEME.lastIndex = 0;
  if (!SCHEME.test(header)) return null;
  const params = new Map<string, string>();
  let at = SCHEME.lastIndex;
  while (at < header.length) {
    PARAM.lastIndex = at;
    const match = PARAM.exec(header);
    if (match === null) return null;
    const name = match[1]!.toLowerCase();
    if (params.has(name)) return null;
    params.set(name, match[2] !== undefined ? match[2].replace(/\\(.)/g, "$1") : match[3]!);
    at = PARAM.lastIndex;
    if (at === header.length) break;
    COMMA.lastIndex = at;
    if (!COMMA.test(header)) return null;
    at = COMMA.lastIndex;
    NEXT_CHALLENGE.lastIndex = at;
    if (NEXT_CHALLENGE.test(header)) break;
  }
  return params;
}

export const formatMole = (params: Record<string, string>): string =>
  `Mole ${Object.entries(params)
    .map(([name, value]) => `${name}="${value}"`)
    .join(", ")}`;

/** The one operation a Mole Authorization credential selects (HTTP transport, Table 2). */
export type MoleOperation =
  | { kind: "none" }
  | { kind: "issue"; request: Uint8Array<ArrayBuffer> }
  | { kind: "present"; presentation: Uint8Array<ArrayBuffer> }
  | { kind: "recover"; handle: Uint8Array<ArrayBuffer> };

const OPERATION_PARAM = /^(redeem|credential-request|presentation|recovery)-(.*)$/;
const TYPE = /^[0-9a-f]{4}$/;
const EC_ACT = "0001";
const NO_ENDORSEMENT = "0001";

/**
 * Parses an Authorization header into one Mole operation. Throws MoleSyntaxError for anything
 * the HTTP transport says to reject: malformed syntax, duplicate or mixed operations, a payload
 * name without exactly four hex digits, an unknown type outside a presentation, or noncanonical
 * base64url. An unknown presentation type is treated as absent, since presenting is optional here.
 */
export function parseMoleAuthorization(header: string | null): MoleOperation {
  if (header === null) return { kind: "none" };
  SCHEME.lastIndex = 0;
  if (!SCHEME.test(header)) return { kind: "none" };
  const params = parseMole(header);
  if (params === null) throw new MoleSyntaxError("malformed Mole credential");

  const payloads = new Map<string, { type: string; value: string }>();
  for (const [name, value] of params) {
    const match = OPERATION_PARAM.exec(name);
    if (match === null) continue;
    const [, operation, type] = match as unknown as [string, string, string];
    if (!TYPE.test(type) || type === "0000") throw new MoleSyntaxError(`${name} needs a four-digit nonzero hex type`);
    if (payloads.has(operation)) throw new MoleSyntaxError(`more than one ${operation} payload`);
    payloads.set(operation, { type, value });
  }

  const redeem = payloads.get("redeem");
  const request = payloads.get("credential-request");
  const presentation = payloads.get("presentation");
  const recovery = payloads.get("recovery");
  switch ([...payloads.keys()].sort().join(" ")) {
    case "":
      return { kind: "none" };
    case "presentation":
      if (presentation!.type !== EC_ACT) return { kind: "none" };
      return { kind: "present", presentation: b64u.decode(presentation!.value) };
    case "recovery":
      if (recovery!.type !== EC_ACT) throw new MoleSyntaxError(`unknown credential type ${recovery!.type}`);
      return { kind: "recover", handle: b64u.decode(recovery!.value) };
    case "credential-request redeem":
      if (redeem!.type !== NO_ENDORSEMENT) throw new MoleSyntaxError(`unsupported endorsement type ${redeem!.type}`);
      if (redeem!.value !== "") throw new MoleSyntaxError("endorsement type 0001 carries an empty redemption");
      if (request!.type !== EC_ACT) throw new MoleSyntaxError(`unknown credential type ${request!.type}`);
      return { kind: "issue", request: b64u.decode(request!.value) };
    default:
      throw new MoleSyntaxError("missing payload or mixed operations");
  }
}
