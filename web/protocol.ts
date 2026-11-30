import type * as act from "act-ts";
import { createMoleClient, type MoleClient } from "../scripts/lib/mole-client.ts";
import { b64u, formatMole, parseMole } from "../src/mole-http.ts";

export type Kind = "issue" | "spend" | "replay" | "abuse" | "recover" | "poppy";
export type Tone = "ok" | "info" | "bad";
export type Header = readonly [name: string, value: string];

export interface Exchange {
  kind: Kind;
  method: "GET" | "POST";
  path: string;
  status: number;
  tone: Tone;
  sent: Header[];
  received: Header[];
  balance: number;
  summary: string;
  note: string;
  nullifier?: Uint8Array;
  proveMs?: number;
}

interface Spent {
  presentation: string;
  recoveryHandle: Uint8Array;
  nullifier: Uint8Array;
}

const KEY_ID_BYTES = 32;
const NULLIFIER_BYTES = 32;

// Measured by scripts/poppy-probe.ts against @descope/poppy-agent at L = 8 (README, "Poppy + MOLE friction log").
export const POPPY_HEADERS: readonly { name: string; bytes: number; mole: boolean }[] = [
  { name: "poppy-session", bytes: 1222, mole: false },
  { name: "poppy-version", bytes: 3, mole: false },
  { name: "signature-input", bytes: 207, mole: false },
  { name: "signature", bytes: 95, mole: false },
  { name: "signature-agent", bytes: 69, mole: false },
  { name: "authorization (MOLE)", bytes: 1981, mole: true },
];
export const POPPY_TOTAL_BYTES = 3679;
// The same request split by whole header lines, names included.
export const POPPY_SPLIT = { identity: 1681, mole: 1998 } as const;

const toneOf = (status: number): Tone => (status === 200 ? "ok" : status === 409 ? "info" : "bad");
const moleParam = (r: Response, name: string) => parseMole(r.headers.get("mole-credential"))?.get(name);

export type Session = Awaited<ReturnType<typeof connect>>;

export async function connect(origin: string) {
  const mole: MoleClient = await createMoleClient(origin);
  const resourceUrl = `${origin}/resource`;
  const baseline = await fetch(resourceUrl);
  const encodedChallenge = parseMole(baseline.headers.get("www-authenticate"))?.get("challenge-0001");
  if (encodedChallenge === undefined) throw new Error("GET /resource returned no challenge-0001");
  const challenge = b64u.decode(encodedChallenge);

  let credential: act.Credential | null = null;
  let last: Spent | null = null;
  const balance = () => Number(credential?.c ?? 0n);

  async function spend(query: string): Promise<{ r: Response; spent: Spent; proveMs: number; update: string | undefined }> {
    if (!credential) throw new Error("no credential to spend");
    const proof = await mole.prove(credential, challenge);
    const r = await fetch(`${resourceUrl}${query}`, {
      headers: { authorization: formatMole({ "presentation-0001": proof.presentation }) },
    });
    const update = moleParam(r, "update-0001");
    credential = update ? await mole.finalizeRefund(proof.state, update) : null;
    const spent: Spent = {
      presentation: proof.presentation,
      recoveryHandle: proof.recoveryHandle,
      nullifier: proof.recoveryHandle.slice(KEY_ID_BYTES, KEY_ID_BYTES + NULLIFIER_BYTES),
    };
    last = spent;
    return { r, spent, proveMs: proof.proveMs, update };
  }

  return {
    config: mole.config,
    host: new URL(origin).host,

    can(kind: Kind): boolean {
      switch (kind) {
        case "issue":
          return !credential;
        case "spend":
        case "abuse":
          return !!credential && credential.c > 0n;
        case "replay":
        case "recover":
          return !!last;
        case "poppy":
          return true;
      }
    },

    async issue(): Promise<Exchange> {
      credential = await mole.issue();
      return {
        kind: "issue",
        method: "POST",
        path: "/issue",
        status: 200,
        tone: "ok",
        sent: [["authorization", 'Mole redeem-0001="", credential-request-0001="…"']],
        received: [["mole-credential", "response-0001=\"…\""]],
        balance: balance(),
        summary: `${balance()} credits, blind-signed`,
        note: "The Moderator signed your credits without seeing them, so it can't tell them apart from anyone else's.",
      };
    },

    async spend(): Promise<Exchange> {
      const before = balance();
      const { r, spent, proveMs, update } = await spend("");
      const ms = proveMs.toFixed(1);
      return {
        kind: "spend",
        method: "GET",
        path: "/resource",
        status: r.status,
        tone: toneOf(r.status),
        sent: [["authorization", `Mole presentation-0001="${spent.presentation}"`]],
        received: [["mole-credential", `update-0001="${update ?? ""}"`]],
        balance: balance(),
        nullifier: spent.nullifier,
        proveMs,
        summary: r.ok ? `proof ${ms} ms, ${before}→${balance()}` : `refused: ${(await r.text()).trim()}`,
        note: `Your browser proved it holds at least 1 credit in ${ms} ms, without revealing the balance. The Moderator keeps only a nullifier.`,
      };
    },

    async replay(): Promise<Exchange> {
      if (!last) throw new Error("nothing to replay");
      const r = await fetch(resourceUrl, {
        headers: { authorization: formatMole({ "presentation-0001": last.presentation }) },
      });
      return {
        kind: "replay",
        method: "GET",
        path: "/resource",
        status: r.status,
        tone: toneOf(r.status),
        sent: [["authorization", `Mole presentation-0001="${last.presentation}"`]],
        received: [["mole-credential", `update-0001="${moleParam(r, "update-0001") ?? ""}"`]],
        balance: balance(),
        nullifier: last.nullifier,
        summary: r.status === 409 ? "already spent, answered from the store" : `unexpected ${r.status}`,
        note: "The store already has this nullifier, so the Moderator returns the recorded answer without checking the proof again.",
      };
    },

    async abuse(): Promise<Exchange> {
      const { r, spent } = await spend("?abuse=1");
      return {
        kind: "abuse",
        method: "GET",
        path: "/resource?abuse=1",
        status: r.status,
        tone: toneOf(r.status),
        sent: [["authorization", `Mole presentation-0001="${spent.presentation}"`]],
        received: [["mole-credential", `update-0001="${moleParam(r, "update-0001") ?? ""}"`]],
        balance: balance(),
        nullifier: spent.nullifier,
        summary: "empty refund, credential retired",
        note: "The site flagged this request. The Moderator records an empty refund, so this credential can never spend again. Nobody learns whose it was.",
      };
    },

    async recover(): Promise<Exchange> {
      if (!last) throw new Error("nothing to recover");
      const handle = b64u.encode(last.recoveryHandle);
      const r = await fetch(`${origin}/issue`, {
        method: "POST",
        headers: { authorization: formatMole({ "recovery-0001": handle }) },
      });
      const update = moleParam(r, "update-0001");
      return {
        kind: "recover",
        method: "POST",
        path: "/issue",
        status: r.status,
        tone: toneOf(r.status),
        sent: [["authorization", `Mole recovery-0001="${handle}"`]],
        received: update === undefined ? [] : [["mole-credential", `update-0001="${update}"`]],
        balance: balance(),
        nullifier: last.nullifier,
        summary: r.ok ? `${last.recoveryHandle.length}-byte handle, recorded refund returned` : `not found (${r.status})`,
        note: "If a response gets lost, the 96-byte recovery handle fetches the recorded refund, so you keep your credits.",
      };
    },

    async poppy(): Promise<Exchange> {
      return {
        kind: "poppy",
        method: "GET",
        path: "/resource",
        status: 200,
        tone: "bad",
        sent: POPPY_HEADERS.map(({ name, bytes }) => [name, `${bytes} bytes`] as const),
        received: [],
        balance: balance(),
        summary: `${POPPY_TOTAL_BYTES} header bytes, Authorization collides`,
        note: "A signed-in Poppy agent sends its login token in the Authorization header, and MOLE needs that header too. The credit overwrites the token, which breaks the agent's Web Bot Auth signature. These sizes were measured with the real Poppy SDK. MOLE #186 discusses a fix.",
      };
    },
  };
}
