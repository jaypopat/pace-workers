import * as act from "act-ts";
import {
  b64u,
  bytesEqual,
  credentialContextWithWidth,
  decodeChallenge,
  encodeChallenge,
  encodeIssuanceRequest,
  encodePresentation,
  encodeRecoveryHandle,
  formatMole,
  parseMole,
  requestContextFor,
  sha256,
  spendContextFromChallenge,
  type ModeratorConfig,
} from "../src/mole.ts";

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
  recoveryHandle: Uint8Array;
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
  const keyId = b64u.decode(config.keyId);
  const credentialContext = new TextEncoder().encode(config.credentialContext);
  const ctxCred = credentialContextWithWidth(credentialContext, config.L);
  const resourceUrl = `${baseUrl}/resource`;

  /** Whether a served Challenge asks for the configured amounts and context, bound to GET `url`. */
  function challengeMatchesConfig(challengeBytes: Uint8Array, url: string): boolean {
    try {
      const challenge = decodeChallenge(challengeBytes);
      return (
        challenge.spendAmount === BigInt(config.cost) &&
        challenge.maxTopUp === BigInt(config.maxTopUp) &&
        bytesEqual(challenge.credentialContext, credentialContext) &&
        bytesEqual(challenge.requestContext, requestContextFor("GET", url))
      );
    } catch {
      return false;
    }
  }

  async function baseline(): Promise<{ status: number; challenge: Uint8Array | undefined }> {
    const r = await fetch(resourceUrl);
    const encoded = parseMole(r.headers.get("www-authenticate"))?.get("challenge-0001");
    return { status: r.status, challenge: encoded === undefined ? undefined : b64u.decode(encoded) };
  }

  /** The same Challenge with its request_context bound to GET `url` instead. */
  const rebindChallenge = (challengeBytes: Uint8Array, url: string): Uint8Array =>
    encodeChallenge({ ...decodeChallenge(challengeBytes), requestContext: requestContextFor("GET", url) });

  async function issue(): Promise<act.Credential> {
    const { state, request } = await act.issueRequest(params);
    const issuanceRequest = encodeIssuanceRequest({
      truncatedKeyId: keyId.at(-1)!,
      credentialContext,
      request: act.encodeIssueRequest(request),
    });
    const r = await fetch(`${baseUrl}/issue`, {
      method: "POST",
      headers: moleHeader({ "redeem-0001": "", "credential-request-0001": b64u.encode(issuanceRequest) }),
    });
    const encoded = credentialParam(r, "response-0001");
    if (!encoded) throw new Error(`issuance failed with ${r.status}: ${await r.text()}`);
    return act.finalizeIssue(params, pkM, ctxCred, state, act.decodeIssueResponse(params, b64u.decode(encoded)));
  }

  const proveSpend = async (credential: act.Credential, challengeBytes: Uint8Array) => {
    const { spendAmount, maxTopUp } = decodeChallenge(challengeBytes);
    const ctxSpend = await spendContextFromChallenge(challengeBytes);
    return act.proveSpend(params, credential, ctxCred, spendAmount, maxTopUp, ctxSpend);
  };

  async function spend(
    credential: act.Credential,
    challengeBytes: Uint8Array,
    opts: { query?: string; stats?: SpendStats[] } = {},
  ): Promise<SpendResult> {
    const { query = "", stats } = opts;

    let t0 = performance.now();
    const { state, proof } = await proveSpend(credential, challengeBytes);
    const proveMs = elapsed(t0);
    const spendBytes = act.encodeSpend(proof);
    const presentationBytes = encodePresentation({ keyId, spend: spendBytes });
    const presentation = b64u.encode(presentationBytes);
    const recoveryHandle = encodeRecoveryHandle({
      keyId,
      nullifier: spendBytes.subarray(0, NULLIFIER_BYTES),
      presentationDigest: await sha256(presentationBytes),
    });

    t0 = performance.now();
    const r = await fetch(`${resourceUrl}${query}`, {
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
      next = await act.finalizeRefund(params, pkM, ctxCred, state, act.decodeRefund(params, b64u.decode(update)));
      sample.finalizeMs = elapsed(t0);
    }

    return { status: r.status, update, next, presentation, recoveryHandle };
  }

  return {
    resourceUrl,
    baseline,
    challengeMatchesConfig,
    rebindChallenge,
    replay: (presentation: string) =>
      fetch(resourceUrl, { headers: moleHeader({ "presentation-0001": presentation }) }),
    recover: (recoveryHandle: Uint8Array) =>
      fetch(`${baseUrl}/issue`, {
        method: "POST",
        headers: moleHeader({ "recovery-0001": b64u.encode(recoveryHandle) }),
      }),
    canProveSpend: (credential: act.Credential, challengeBytes: Uint8Array): Promise<boolean> =>
      proveSpend(credential, challengeBytes).then(
        () => true,
        () => false,
      ),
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
    "public baseline served with a challenge matching /config",
    baseline.status === 200 &&
      baseline.challenge !== undefined &&
      client.challengeMatchesConfig(baseline.challenge, client.resourceUrl),
    `status ${baseline.status}`,
  );
  if (!baseline.challenge) throw new Error("expected challenge-0001 on the baseline");
  const challenge = baseline.challenge;

  let credA = await client.issue();
  let credB = await client.issue();
  check("issued two credentials", credA.c === 10n && credB.c === 10n, `A=${credA.c} B=${credB.c}`);

  const first = await client.spend(credA, challenge);
  check("A spend accepted, balance 10 -> 9", first.status === 200 && first.next?.c === 9n, `status ${first.status}, c=${first.next?.c}`);
  if (!first.next) throw new Error("expected refreshed credential for A");
  credA = first.next;

  const replay = await client.replay(first.presentation);
  check(
    "replayed presentation rejected with 409 + same update",
    replay.status === 409 && credentialParam(replay, "update-0001") === first.update,
    `status ${replay.status}`,
  );

  const recovered = await client.recover(first.recoveryHandle);
  check(
    "recovery returns the recorded update",
    recovered.status === 200 && credentialParam(recovered, "update-0001") === first.update,
    `status ${recovered.status}`,
  );

  const tamperedHandle = first.recoveryHandle.slice();
  tamperedHandle[tamperedHandle.length - 1] = tamperedHandle.at(-1)! ^ 0x01;
  const tampered = await client.recover(tamperedHandle);
  check(
    "recovery with a wrong presentation digest gets 404 without Mole-Credential",
    tampered.status === 404 && !tampered.headers.has("mole-credential"),
    `status ${tampered.status}`,
  );

  const elsewhere = client.rebindChallenge(challenge, `${baseUrl}/elsewhere`);
  const wrongBinding = await client.spend(credA, elsewhere);
  check("proof bound to another request is rejected (401)", wrongBinding.status === 401 && !wrongBinding.update, `status ${wrongBinding.status}`);
  credA = await client.issue();

  const abused = await client.spend(credA, challenge, { query: "?abuse=1" });
  check(
    "abusive spend ends A chain (empty update-0001)",
    abused.status === 403 && abused.update === "" && abused.next === null,
    `status ${abused.status}`,
  );

  const afterBan = await client.spend(credB, challenge);
  check("B independent budget still works after A ban", afterBan.status === 200 && afterBan.next?.c === 9n, `status ${afterBan.status}, c=${afterBan.next?.c}`);
  if (!afterBan.next) throw new Error("expected refreshed credential for B");
  credB = afterBan.next;

  const stats: SpendStats[] = [];
  for (let i = 0; i < 9; i++) {
    const res = await client.spend(credB, challenge, { stats });
    if (res.status !== 200 || !res.next) throw new Error(`unexpected ${res.status} while draining B`);
    credB = res.next;
  }
  const exhausted = !(await client.canProveSpend(credB, challenge));
  check("budget exhausted at 0, no further spend provable", credB.c === 0n && exhausted, `c=${credB.c}`);

  let credC = await client.issue();
  for (let i = 0; i < timingSpends; i++) {
    if (credC.c === 0n) credC = await client.issue();
    const res = await client.spend(credC, challenge, { stats });
    if (res.status !== 200 || !res.next) throw new Error(`unexpected ${res.status} during timing run`);
    credC = res.next;
  }

  console.log(formatTimingSummary(stats));
  process.exit(failures ? 1 : 0);
}

await main();
