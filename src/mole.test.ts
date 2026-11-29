import { describe, expect, test } from "bun:test";
import {
  MoleDecodeError,
  credentialContextWithWidth,
  decodeChallenge,
  decodeIssuanceRequest,
  decodePresentation,
  decodeRecoveryHandle,
  decodeVarInt,
  encodeChallenge,
  encodeIssuanceRequest,
  encodePresentation,
  encodeRecoveryHandle,
  encodeVarInt,
  requestContextFor,
  type Challenge,
} from "./mole.ts";

const bytes = (hexText: string): Uint8Array => Uint8Array.fromHex(hexText.replaceAll(" ", ""));
const text = (value: string): Uint8Array => new TextEncoder().encode(value);
const filled = (length: number, byte: number): Uint8Array => new Uint8Array(length).fill(byte);

describe("QUIC variable-length integers", () => {
  // RFC 9000, Appendix A.1, plus the boundaries of each length class.
  const cases: [number, string][] = [
    [0, "00"],
    [37, "25"],
    [63, "3f"],
    [64, "4040"],
    [15293, "7bbd"],
    [16383, "7fff"],
    [16384, "80004000"],
    [494878333, "9d7f3e7d"],
    [2 ** 30 - 1, "bfffffff"],
    [2 ** 30, "c000000040000000"],
    [Number.MAX_SAFE_INTEGER, "c01fffffffffffff"],
  ];

  test.each(cases)("%d encodes as %s and decodes back", (value, encoded) => {
    expect(encodeVarInt(value)).toEqual(bytes(encoded));
    expect(decodeVarInt(bytes(encoded), 0)).toEqual({ value, next: encoded.length / 2 });
  });

  test("decodes at an offset and reports the next offset", () => {
    expect(decodeVarInt(bytes("ff 7bbd 25"), 1)).toEqual({ value: 15293, next: 3 });
  });

  test.each(["4025", "800000 25", "c000000000000025", "c0000000 3fffffff"])(
    "rejects non-shortest encoding %s",
    (encoded) => {
      expect(() => decodeVarInt(bytes(encoded), 0)).toThrow(MoleDecodeError);
    },
  );

  test.each(["", "7b", "9d7f3e", "c2197c5eff14e8"])("rejects truncated input %p", (encoded) => {
    expect(() => decodeVarInt(bytes(encoded), 0)).toThrow(MoleDecodeError);
  });

  test("rejects values above 2^53 - 1", () => {
    expect(() => decodeVarInt(bytes("c2197c5eff14e88c"), 0)).toThrow(MoleDecodeError);
  });

  test.each([-1, 0.5, 2 ** 53])("refuses to encode %p", (value) => {
    expect(() => encodeVarInt(value)).toThrow(RangeError);
  });
});

describe("Challenge", () => {
  const challenge: Challenge = {
    spendAmount: 1n,
    maxTopUp: 0n,
    credentialContext: text("ab"),
    requestContext: new Uint8Array(),
  };
  const encoded = bytes("0000000000000001 0000000000000000 02 6162 00");

  test("encodes uint64 amounts and varint-prefixed contexts", () => {
    expect(encodeChallenge(challenge)).toEqual(encoded);
    expect(decodeChallenge(encoded)).toEqual(challenge);
  });

  test("round-trips large amounts and a context with a two-byte length prefix", () => {
    const wide: Challenge = {
      spendAmount: 2n ** 64n - 1n,
      maxTopUp: 255n,
      credentialContext: filled(64, 0x61),
      requestContext: text("GET https://example.com/resource"),
    };
    const wideBytes = encodeChallenge(wide);
    expect(wideBytes.subarray(16, 18)).toEqual(bytes("4040"));
    expect(decodeChallenge(wideBytes)).toEqual(wide);
  });

  test("rejects trailing bytes", () => {
    expect(() => decodeChallenge(bytes("0000000000000001 0000000000000000 02 6162 00 00"))).toThrow(MoleDecodeError);
  });

  test("rejects a truncated context", () => {
    expect(() => decodeChallenge(bytes("0000000000000001 0000000000000000 03 6162"))).toThrow(MoleDecodeError);
  });

  test("rejects a non-shortest length prefix", () => {
    expect(() => decodeChallenge(bytes("0000000000000001 0000000000000000 4002 6162 00"))).toThrow(MoleDecodeError);
  });

  test("rejects a missing request_context", () => {
    expect(() => decodeChallenge(bytes("0000000000000001 0000000000000000 02 6162"))).toThrow(MoleDecodeError);
  });
});

describe("IssuanceRequest", () => {
  test("encodes truncated_key_id, credential_context, then the request octets", () => {
    const request = { truncatedKeyId: 0xab, credentialContext: text("ab"), request: bytes("010203") };
    const encoded = bytes("ab 02 6162 010203");
    expect(encodeIssuanceRequest(request)).toEqual(encoded);
    expect(decodeIssuanceRequest(encoded)).toEqual(request);
  });

  test("rejects a credential_context longer than the message", () => {
    expect(() => decodeIssuanceRequest(bytes("ab 05 6162"))).toThrow(MoleDecodeError);
  });

  test("rejects an empty message", () => {
    expect(() => decodeIssuanceRequest(new Uint8Array())).toThrow(MoleDecodeError);
  });
});

describe("PresentationAndUpdate", () => {
  test("is the 32-byte key_id followed by the SpendMessage", () => {
    const presentation = { keyId: filled(32, 0x07), spend: bytes("0909") };
    const encoded = encodePresentation(presentation);
    expect(encoded).toEqual(bytes(`${"07".repeat(32)}0909`));
    expect(decodePresentation(encoded)).toEqual(presentation);
  });

  test("accepts the shortest valid input of 33 bytes", () => {
    expect(decodePresentation(filled(33, 0x01)).spend).toEqual(bytes("01"));
  });

  test.each([0, 31, 32])("rejects %d bytes", (length) => {
    expect(() => decodePresentation(filled(length, 0x01))).toThrow(MoleDecodeError);
  });
});

describe("RecoveryHandle", () => {
  test("is key_id || nullifier || presentation digest", () => {
    const handle = { keyId: filled(32, 0x01), nullifier: filled(32, 0x02), presentationDigest: filled(32, 0x03) };
    const encoded = encodeRecoveryHandle(handle);
    expect(encoded).toEqual(bytes(`${"01".repeat(32)}${"02".repeat(32)}${"03".repeat(32)}`));
    expect(decodeRecoveryHandle(encoded)).toEqual(handle);
  });

  test.each([0, 95, 97])("rejects %d bytes", (length) => {
    expect(() => decodeRecoveryHandle(filled(length, 0x01))).toThrow(MoleDecodeError);
  });
});

describe("contexts", () => {
  test("ctx_cred appends L as one byte", () => {
    expect(credentialContextWithWidth(text("ab"), 8)).toEqual(bytes("6162 08"));
  });

  test("request_context covers method, origin and path, not query or fragment", () => {
    expect(requestContextFor("POST", "https://example.com:8443/resource?abuse=1#top")).toEqual(
      text("POST https://example.com:8443/resource"),
    );
  });
});
