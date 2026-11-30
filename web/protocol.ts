import type * as act from "act-ts";
import { createMoleClient } from "../scripts/lib/mole-client.ts";
import { b64u, formatMole, parseMole } from "../src/mole-http.ts";

export type Kind = "issue" | "spend" | "replay" | "abuse";

export interface Exchange {
  status: number;
  balance: number;
  nullifier?: Uint8Array;
}

interface Spent {
  presentation: string;
  nullifier: Uint8Array;
}

// The recovery handle is key_id || nullifier || SHA-256(presentation).
const KEY_ID_BYTES = 32;
const NULLIFIER_BYTES = 32;

export type Session = Awaited<ReturnType<typeof connect>>;

export async function connect(origin: string) {
  const mole = await createMoleClient(origin);
  const resourceUrl = `${origin}/resource`;
  const baseline = await fetch(resourceUrl);
  const encodedChallenge = parseMole(baseline.headers.get("www-authenticate"))?.get("challenge-0001");
  if (encodedChallenge === undefined) throw new Error("GET /resource returned no challenge-0001");
  const challenge = b64u.decode(encodedChallenge);

  let credential: act.Credential | null = null;
  let last: Spent | null = null;
  const balance = () => Number(credential?.c ?? 0n);

  async function spend(query: string): Promise<Exchange> {
    if (!credential) throw new Error("no credential to spend");
    const proof = await mole.prove(credential, challenge);
    const r = await fetch(`${resourceUrl}${query}`, {
      headers: { authorization: formatMole({ "presentation-0001": proof.presentation }) },
    });
    const update = parseMole(r.headers.get("mole-credential"))?.get("update-0001");
    credential = update ? await mole.finalizeRefund(proof.state, update) : null;
    last = {
      presentation: proof.presentation,
      nullifier: proof.recoveryHandle.slice(KEY_ID_BYTES, KEY_ID_BYTES + NULLIFIER_BYTES),
    };
    return { status: r.status, balance: balance(), nullifier: last.nullifier };
  }

  return {
    can(kind: Kind): boolean {
      switch (kind) {
        case "issue":
          return !credential || credential.c === 0n;
        case "spend":
        case "abuse":
          return !!credential && credential.c > 0n;
        case "replay":
          return !!last;
      }
    },

    async issue(): Promise<Exchange> {
      credential = await mole.issue();
      return { status: 200, balance: balance() };
    },

    spend: () => spend(""),

    abuse: () => spend("?abuse=1"),

    async replay(): Promise<Exchange> {
      if (!last) throw new Error("nothing to replay");
      const r = await fetch(resourceUrl, {
        headers: { authorization: formatMole({ "presentation-0001": last.presentation }) },
      });
      return { status: r.status, balance: balance(), nullifier: last.nullifier };
    },
  };
}
