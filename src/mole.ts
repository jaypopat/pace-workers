export interface ModeratorConfig {
  pk: string;
  epoch: string;
  L: number;
  cost: number;
}

const encoder = new TextEncoder();

export const b64u = {
  encode: (bytes: Uint8Array): string => bytes.toBase64({ alphabet: "base64url", omitPadding: true }),
  decode: (text: string): Uint8Array => Uint8Array.fromBase64(text, { alphabet: "base64url" }),
};

export const hex = (bytes: Uint8Array): string => bytes.toHex();

export function parseMole(header: string | null): Map<string, string> | null {
  if (!header?.startsWith("Mole ")) return null;
  const params = new Map<string, string>();
  for (const [, name, value] of header.slice(5).matchAll(/([A-Za-z0-9-]+)="([^"]*)"/g)) {
    if (name === undefined || value === undefined) continue;
    const key = name.toLowerCase();
    if (params.has(key)) return null;
    params.set(key, value);
  }
  return params;
}

export const formatMole = (params: Record<string, string>): string =>
  `Mole ${Object.entries(params)
    .map(([name, value]) => `${name}="${value}"`)
    .join(", ")}`;

export async function spendContext(method: string, url: string): Promise<Uint8Array> {
  const { origin, pathname } = new URL(url);
  const digest = await crypto.subtle.digest("SHA-256", encoder.encode(`${method} ${origin}${pathname}`));
  return new Uint8Array(digest);
}
