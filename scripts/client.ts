import * as act from "act-ts";
import { b64u, formatMole, hex, parseMole, spendContext, type ModeratorConfig } from "../src/mole.ts";

interface SpendStats {
  proveMs: number;
  rttMs: number;
  verifyMs: number;
  totalMs: number;
  finalizeMs?: number;
  chars: number;
}

interface SpendResult {
  status: number;
  update: string | undefined;
  next: act.Credential | null;
  presentation: string;
  nullifier: string;
}

const NULLIFIER_BYTES = 32;

const elapsed = (start: number): number => performance.now() - start;
const moleHeader = (params: Record<string, string>) => ({ authorization: formatMole(params) });
const credentialParam = (res: Response, name: string): string | undefined =>
  parseMole(res.headers.get("mole-credential"))?.get(name);

function median(values: number[]): number {
  const sorted = [...values].sort((a, b) => a - b);
  return sorted[Math.floor(sorted.length / 2)] ?? NaN;
}

async function createModeratorClient(baseUrl: string) {
  const res = await fetch(`${baseUrl}/config`);
  if (!res.ok) throw new Error(`GET /config failed with ${res.status}`);
  const config = (await res.json()) as ModeratorConfig;

  const params = act.createParams(config.L);
  const pkM = act.decodePublicKey(b64u.decode(config.pk));
  const epoch = new TextEncoder().encode(config.epoch);
  const cost = BigInt(config.cost);

  async function issue(): Promise<act.Credential> {
    const { state, request } = await act.issueRequest(params);
    const r = await fetch(`${baseUrl}/issue`, {
      method: "POST",
      headers: moleHeader({
        "redeem-0001": "",
        "credential-request-0001": b64u.encode(act.encodeIssueRequest(request)),
      }),
    });
    const encoded = credentialParam(r, "response-0001");
    if (!encoded) throw new Error(`issuance failed with ${r.status}`);
    return act.finalizeIssue(params, pkM, epoch, state, act.decodeIssueResponse(params, b64u.decode(encoded)));
  }

  async function spend(
    credential: act.Credential,
    opts: { query?: string; bindPath?: string; stats?: SpendStats[] } = {},
  ): Promise<SpendResult> {
    const { query = "", bindPath = "/resource", stats } = opts;
    const context = await spendContext("GET", `${baseUrl}${bindPath}`);

    let t0 = performance.now();
    const { state, proof } = await act.proveSpend(params, credential, epoch, cost, 0n, context);
    const proveMs = elapsed(t0);
    const encodedBytes = act.encodeSpend(proof);
    const presentation = b64u.encode(encodedBytes);

    t0 = performance.now();
    const r = await fetch(`${baseUrl}/resource${query}`, {
      headers: moleHeader({ "presentation-0001": presentation }),
    });
    const rttMs = elapsed(t0);

    const update = credentialParam(r, "update-0001");
    const sample: SpendStats = {
      proveMs,
      rttMs,
      verifyMs: Number(r.headers.get("x-moderator-verify-ms")),
      totalMs: Number(r.headers.get("x-moderator-total-ms")),
      chars: presentation.length,
    };
    stats?.push(sample);

    let next: act.Credential | null = null;
    if (update) {
      t0 = performance.now();
      next = await act.finalizeRefund(params, pkM, epoch, state, act.decodeRefund(params, b64u.decode(update)));
      sample.finalizeMs = elapsed(t0);
    }

    return {
      status: r.status,
      update,
      next,
      presentation,
      nullifier: hex(encodedBytes.subarray(0, NULLIFIER_BYTES)),
    };
  }

  return {
    baseline: () => fetch(`${baseUrl}/resource`),
    replay: (presentation: string) =>
      fetch(`${baseUrl}/resource`, { headers: moleHeader({ "presentation-0001": presentation }) }),
    recover: (nullifier: string) =>
      fetch(`${baseUrl}/recover`, { method: "POST", headers: moleHeader({ "recovery-0001": nullifier }) }),
    canProveSpend: async (credential: act.Credential): Promise<boolean> => {
      const context = await spendContext("GET", `${baseUrl}/resource`);
      return act.proveSpend(params, credential, epoch, cost, 0n, context).then(
        () => true,
        () => false,
      );
    },
    issue,
    spend,
  };
}

function formatTimingSummary(stats: SpendStats[]): string {
  const col = (key: keyof SpendStats) => stats.map((sample) => sample[key] ?? NaN);
  const presentationChars = stats[0]?.chars ?? 0;
  return (
    `\nTiming over ${stats.length} spends (median ms): client prove ${median(col("proveMs")).toFixed(1)}, ` +
    `moderator verify ${median(col("verifyMs")).toFixed(1)}, moderator verify+refund+DO ${median(col("totalMs")).toFixed(1)}, ` +
    `round trip ${median(col("rttMs")).toFixed(1)}, client finalize ${median(col("finalizeMs")).toFixed(1)}; ` +
    `presentation ${presentationChars} base64url chars`
  );
}

async function main() {
  const baseUrl = process.argv[2] ?? "http://localhost:5173";
  const timingSpends = Number(process.argv[3] ?? 10);
  const client = await createModeratorClient(baseUrl);

  let failures = 0;
  const check = (label: string, ok: boolean, detail = "") => {
    if (!ok) failures++;
    console.log(`${ok ? "PASS" : "FAIL"}  ${label}${detail ? `  (${detail})` : ""}`);
  };

  const baseline = await client.baseline();
  check(
    "public baseline served without a credential",
    baseline.status === 200 && parseMole(baseline.headers.get("www-authenticate"))?.has("challenge-0001") === true,
  );

  let credA = await client.issue();
  let credB = await client.issue();
  check("issued two credentials", credA.c === 10n && credB.c === 10n, `A=${credA.c} B=${credB.c}`);

  const first = await client.spend(credA);
  check("A spend accepted, balance 10 -> 9", first.status === 200 && first.next?.c === 9n, `status ${first.status}, c=${first.next?.c}`);
  if (!first.next) throw new Error("expected refreshed credential for A");
  credA = first.next;

  const replay = await client.replay(first.presentation);
  check(
    "replayed presentation rejected with 409 + same update",
    replay.status === 409 && credentialParam(replay, "update-0001") === first.update,
  );

  const recovered = await client.recover(first.nullifier);
  check(
    "recovery returns the recorded update",
    recovered.status === 200 && credentialParam(recovered, "update-0001") === first.update,
  );

  const wrongBinding = await client.spend(credA, { bindPath: "/elsewhere" });
  check("proof bound to another request is rejected (401)", wrongBinding.status === 401 && !wrongBinding.update, `status ${wrongBinding.status}`);
  credA = await client.issue();

  const abused = await client.spend(credA, { query: "?abuse=1" });
  check(
    "abusive spend ends A chain (empty update-0001)",
    abused.status === 403 && abused.update === "" && abused.next === null,
    `status ${abused.status}`,
  );

  const afterBan = await client.spend(credB);
  check("B independent budget still works after A ban", afterBan.status === 200 && afterBan.next?.c === 9n, `status ${afterBan.status}, c=${afterBan.next?.c}`);
  if (!afterBan.next) throw new Error("expected refreshed credential for B");
  credB = afterBan.next;

  const stats: SpendStats[] = [];
  for (let i = 0; i < 9; i++) {
    const res = await client.spend(credB, { stats });
    if (res.status !== 200 || !res.next) throw new Error(`unexpected ${res.status} while draining B`);
    credB = res.next;
  }
  const exhausted = !(await client.canProveSpend(credB));
  check("budget exhausted at 0, no further spend provable", credB.c === 0n && exhausted, `c=${credB.c}`);

  let credC = await client.issue();
  for (let i = 0; i < timingSpends; i++) {
    if (credC.c === 0n) credC = await client.issue();
    const res = await client.spend(credC, { stats });
    if (res.status !== 200 || !res.next) throw new Error(`unexpected ${res.status} during timing run`);
    credC = res.next;
  }

  console.log(formatTimingSummary(stats));
  process.exit(failures ? 1 : 0);
}

await main();
