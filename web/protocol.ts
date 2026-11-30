import type * as act from "act-ts";
import { createMoleClient, type FetchFn, type MoleClient } from "../scripts/lib/mole-client.ts";
import { b64u, formatMole, parseMole } from "../src/mole-http.ts";

/** One HTTP exchange exactly as the browser sent and received it. */
export interface Wire {
  method: string;
  url: string;
  authorization: string | null;
  status: number;
  responseHeaders: [string, string][];
  body: string;
  rttMs: number;
}

/** What one user action did on the wire. */
export interface Outcome {
  wires: Wire[];
  proveMs?: number;
  nullifier?: Uint8Array;
  note?: string;
}

type Proof = Awaited<ReturnType<MoleClient["prove"]>>;

// The recovery handle is key_id || nullifier || SHA-256(presentation).
const KEY_ID_BYTES = 32;
const NULLIFIER_BYTES = 32;

const nullifierOf = (proof: Proof) => proof.recoveryHandle.slice(KEY_ID_BYTES, KEY_ID_BYTES + NULLIFIER_BYTES);
const presentationAuth = (presentation: string) => formatMole({ "presentation-0001": presentation });

export type Session = Awaited<ReturnType<typeof connect>>;

export async function connect(origin: string) {
  let recorded: Wire[] = [];
  const capture: FetchFn = async (input, init) => {
    const t0 = performance.now();
    const res = await fetch(input, init);
    const body = await res.clone().text();
    recorded.push({
      method: init?.method ?? "GET",
      url: String(input),
      authorization: new Headers(init?.headers).get("authorization"),
      status: res.status,
      responseHeaders: [...res.headers],
      body,
      rttMs: performance.now() - t0,
    });
    return res;
  };
  const take = () => {
    const wires = recorded;
    recorded = [];
    return wires;
  };

  const mole = await createMoleClient(origin, capture);
  const resourceUrl = `${origin}/resource`;
  const baseline = await capture(resourceUrl);
  const encodedChallenge = parseMole(baseline.headers.get("www-authenticate"))?.get("challenge-0001");
  if (encodedChallenge === undefined) throw new Error("GET /resource returned no challenge-0001");
  const challenge = b64u.decode(encodedChallenge);
  const handshake = take();

  let credential: act.Credential | null = null;
  let accepted: Proof | null = null;
  let exported: Proof | null = null;
  const balance = () => Number(credential?.c ?? 0n);

  async function prove() {
    if (!credential || credential.c === 0n) throw new Error("no credit left to spend");
    return mole.prove(credential, challenge);
  }

  const present = (presentation: string, query = "") =>
    capture(`${resourceUrl}${query}`, { headers: { authorization: presentationAuth(presentation) } });

  /** Applies the refund a response carries. An empty update ends the chain. No update leaves the credential as is. */
  async function settle(proof: Proof, res: Response) {
    const update = parseMole(res.headers.get("mole-credential"))?.get("update-0001");
    if (update === undefined) return;
    credential = update ? await mole.finalizeRefund(proof.state, update) : null;
    accepted = proof;
  }

  async function spend(query = ""): Promise<Outcome> {
    const proof = await prove();
    await settle(proof, await present(proof.presentation, query));
    return { wires: take(), proveMs: proof.proveMs, nullifier: nullifierOf(proof) };
  }

  return {
    handshake,
    origin,
    resourceUrl,

    get balance() {
      return balance();
    },
    get canReplay() {
      return accepted !== null;
    },
    get exported() {
      return exported;
    },

    async issue(): Promise<Outcome> {
      credential = await mole.issue();
      return { wires: take() };
    },

    spend,

    abuse: () => spend("?abuse=1"),

    async replay(): Promise<Outcome> {
      if (!accepted) throw new Error("nothing to replay");
      await present(accepted.presentation);
      return { wires: take(), nullifier: nullifierOf(accepted) };
    },

    /**
     * Sends a proof with one byte flipped, then the untouched original. act-ts marks a credential
     * used once it proves, so the original is the only way this credential can still spend.
     */
    async tamper(): Promise<Outcome> {
      const proof = await prove();
      const bytes = b64u.decode(proof.presentation);
      const at = bytes.length >> 1;
      bytes[at]! ^= 0xff;
      await present(b64u.encode(bytes));
      await settle(proof, await present(proof.presentation));
      return {
        wires: take(),
        proveMs: proof.proveMs,
        nullifier: nullifierOf(proof),
        note: `Byte ${at.toLocaleString()} of ${bytes.length.toLocaleString()} flipped in request #1`,
      };
    },

    async race(): Promise<Outcome> {
      const proof = await prove();
      const responses = await Promise.all([present(proof.presentation), present(proof.presentation)]);
      const winner = responses.find((r) => r.status === 200) ?? responses[0]!;
      await settle(proof, winner);
      return { wires: take(), proveMs: proof.proveMs, nullifier: nullifierOf(proof) };
    },

    /** Proves a spend without sending it, so the visitor can send it from a terminal. */
    async export(): Promise<Proof> {
      exported = await prove();
      return exported;
    },

    /** Asks the Moderator for the refund of a spend the terminal made, by recovery handle. */
    async recover(): Promise<Outcome> {
      if (!exported) throw new Error("no exported proof");
      const proof = exported;
      const res = await capture(`${origin}/issue`, {
        method: "POST",
        headers: { authorization: formatMole({ "recovery-0001": b64u.encode(proof.recoveryHandle) }) },
      });
      if (res.ok) {
        await settle(proof, res);
        exported = null;
      }
      return { wires: take(), nullifier: nullifierOf(proof) };
    },

    /** Sends the exported proof from the browser instead. */
    async sendExported(): Promise<Outcome> {
      if (!exported) throw new Error("no exported proof");
      const proof = exported;
      await settle(proof, await present(proof.presentation));
      exported = null;
      return { wires: take(), proveMs: proof.proveMs, nullifier: nullifierOf(proof) };
    },
  };
}
