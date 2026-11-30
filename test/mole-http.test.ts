import { describe, expect, test } from "bun:test";
import { b64u, MoleSyntaxError, parseMole, parseMoleAuthorization } from "../src/mole-http.ts";

const fail = (header: string) => expect(() => parseMoleAuthorization(header)).toThrow(MoleSyntaxError);

describe("base64url", () => {
  test("decodes canonical unpadded input", () => {
    expect(b64u.decode("AAEC")).toEqual(Uint8Array.of(0, 1, 2));
    expect(b64u.decode("AA")).toEqual(Uint8Array.of(0));
    expect(b64u.decode("")).toEqual(new Uint8Array());
  });

  test.each([
    ["nonzero padding bits", "AB"],
    ["padding", "AA=="],
    ["whitespace", "A A"],
    ["the standard alphabet", "+/8"],
    ["an impossible length", "AAAAA"],
  ])("rejects %s", (_, text) => {
    expect(() => b64u.decode(text)).toThrow(MoleSyntaxError);
  });
});

describe("parseMole", () => {
  test("reads quoted and token values and unescapes quoted-strings", () => {
    const params = parseMole('Mole a="x\\"y", b=tok , C = "z"');
    expect(params && Object.fromEntries(params)).toEqual({ a: 'x"y', b: "tok", c: "z" });
  });

  test("stops at the next challenge", () => {
    const params = parseMole('Mole challenge-0001="AA", Bearer scope="orders:read"');
    expect(params && [...params.keys()]).toEqual(["challenge-0001"]);
  });

  test("matches the scheme case-insensitively and ignores other schemes", () => {
    expect(parseMole('mole a="b"')?.get("a")).toBe("b");
    expect(parseMole('Bearer a="b"')).toBeNull();
    expect(parseMole('Molecule a="b"')).toBeNull();
  });

  test("returns null for duplicate names or broken syntax", () => {
    expect(parseMole('Mole a="1", A="2"')).toBeNull();
    expect(parseMole('Mole a="unterminated')).toBeNull();
    expect(parseMole('Mole a="1" b="2"')).toBeNull();
  });
});

describe("parseMoleAuthorization", () => {
  test("selects each operation and decodes its payload", () => {
    expect(parseMoleAuthorization('Mole presentation-0001="AAEC"')).toEqual({
      kind: "present",
      presentation: Uint8Array.of(0, 1, 2),
    });
    expect(parseMoleAuthorization('Mole credential-request-0001="AA", redeem-0001=""')).toEqual({
      kind: "issue",
      request: Uint8Array.of(0),
    });
    expect(parseMoleAuthorization('Mole recovery-0001="AA"')).toEqual({ kind: "recover", handle: Uint8Array.of(0) });
  });

  test("accepts a token value and uppercase type digits", () => {
    expect(parseMoleAuthorization("Mole PRESENTATION-0001=AAEC").kind).toBe("present");
  });

  test("treats no header, another scheme, or an unknown presentation type as absent", () => {
    expect(parseMoleAuthorization(null).kind).toBe("none");
    expect(parseMoleAuthorization("Bearer abc").kind).toBe("none");
    expect(parseMoleAuthorization('Mole realm="x"').kind).toBe("none");
    expect(parseMoleAuthorization('Mole presentation-00ff="AA"').kind).toBe("none");
  });

  test.each([
    ["mixed operations", 'Mole presentation-0001="AA", redeem-0001=""'],
    ["issuance without a request", 'Mole redeem-0001=""'],
    ["two presentations", 'Mole presentation-0001="AA", presentation-0002="AA"'],
    ["a short type", 'Mole presentation-01="AA"'],
    ["type 0000", 'Mole presentation-0000="AA"'],
    ["an unknown recovery type", 'Mole recovery-0002="AA"'],
    ["a nonempty type-0001 redemption", 'Mole redeem-0001="AA", credential-request-0001="AA"'],
    ["noncanonical base64url", 'Mole presentation-0001="AB"'],
    ["duplicate names", 'Mole presentation-0001="AA", presentation-0001="AA"'],
    ["broken syntax", 'Mole presentation-0001="AA'],
  ])("rejects %s", (_, header) => fail(header));
});
