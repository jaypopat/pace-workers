export interface ModeratorConfig {
  pk: string;
  keyId: string;
  credentialContext: string;
  L: number;
  cost: number;
  maxTopUp: number;
}

export const b64u = {
  encode: (bytes: Uint8Array): string => bytes.toBase64({ alphabet: "base64url", omitPadding: true }),
  decode: (text: string): Uint8Array<ArrayBuffer> => Uint8Array.fromBase64(text, { alphabet: "base64url" }),
};

export const hex = (bytes: Uint8Array): string => bytes.toHex();

export function parseMole(header: string | null): Map<string, string> | null {
  if (!header?.startsWith("Mole ")) return null;
  const params = new Map<string, string>();
  for (const [, name, value] of header.slice(5).matchAll(/([A-Za-z0-9-]+)="([^"]*)"/g)) {
    const key = name!.toLowerCase();
    if (params.has(key)) return null;
    params.set(key, value!);
  }
  return params;
}

export const formatMole = (params: Record<string, string>): string =>
  `Mole ${Object.entries(params)
    .map(([name, value]) => `${name}="${value}"`)
    .join(", ")}`;
