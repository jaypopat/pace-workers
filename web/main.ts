import { formatMole } from "../src/mole-http.ts";
import { bitTile, createCoin, createIcon, type IconKind } from "./dither.ts";
import { connect, type Outcome, type Session, type Wire } from "./protocol.ts";

/////////////////////////////
// Errands and enforcement tests

type Gate = (session: Session) => string | null;

const OUT_OF_CREDITS = "Out of credits. Refill to keep going.";
const curlPending: Gate = (s) => (s.exported ? "Finish the terminal spend first." : null);
const needsCoin: Gate = (s) => curlPending(s) ?? (s.balance === 0 ? OUT_OF_CREDITS : null);

interface Errand {
  id: string;
  icon: IconKind;
  name: string;
  detail: string;
  query: string;
  apiPath: string;
  factKey: string;
  factValue: string;
}

const ERRANDS: readonly Errand[] = [
  {
    id: "flights",
    icon: "flights",
    name: "Flights to Lisbon",
    detail: "2 adults, 1 child",
    query: "?to=LIS&guests=2&kids=1",
    apiPath: "/resource?to=LIS&guests=2&kids=1",
    factKey: "Party",
    factValue: "Lisbon with a child (2 adults, 1 kid)",
  },
  {
    id: "hotel",
    icon: "hotel",
    name: "Step-free hotel",
    detail: "Alfama, 4 nights",
    query: "?hotel=alfama&access=step-free",
    apiPath: "/resource?hotel=alfama&access=step-free",
    factKey: "Access",
    factValue: "Needs step-free room in Alfama",
  },
  {
    id: "food",
    icon: "food",
    name: "Halal dinner",
    detail: "Near hotel, 8 pm",
    query: "?food=alfama&diet=halal",
    apiPath: "/resource?food=alfama&diet=halal",
    factKey: "Diet",
    factValue: "Looks for halal meals",
  },
  {
    id: "pharmacy",
    icon: "pharmacy",
    name: "Late pharmacy",
    detail: "Insulin refill",
    query: "?pharmacy=late&rx=insulin",
    apiPath: "/resource?pharmacy=late&rx=insulin",
    factKey: "Health",
    factValue: "May need insulin",
  },
  {
    id: "return",
    icon: "return",
    name: "Return flight",
    detail: "LIS to LHR, Dec 16",
    query: "?from=LIS&to=LHR&date=12-16",
    apiPath: "/resource?from=LIS&to=LHR&date=12-16",
    factKey: "Dates",
    factValue: "Lisbon Dec 12 to 16",
  },
  {
    id: "checkout",
    icon: "checkout",
    name: "Checkout",
    detail: "EUR 2,340 total",
    query: "?checkout=1&total=2340",
    apiPath: "/resource?checkout=1&total=2340",
    factKey: "Spend",
    factValue: "EUR 2,340 at checkout",
  },
];

interface Cheat {
  id: string;
  title: string;
  tag: string;
  does: string;
  gate: Gate;
  run(session: Session): Promise<Outcome>;
  verdict(statuses: number[]): string | null;
}

const CHEATS: readonly Cheat[] = [
  {
    id: "replay",
    title: "Reuse a credit",
    tag: "409",
    does: "Send a credit the site already accepted.",
    gate: (s) => curlPending(s) ?? (s.canReplay ? null : "Run an errand first."),
    run: (s) => s.replay(),
    verdict: ([status]) =>
      status === 409 ? "Refused (409). That credit was already spent." : null,
  },
  {
    id: "tamper",
    title: "Forge a proof",
    tag: "401",
    does: "Flip one byte of a proof, then send the real one.",
    gate: needsCoin,
    run: (s) => s.tamper(),
    verdict: (statuses) =>
      statuses.join() === "401,200" ? "Forgery rejected (401). The real proof went through (200)." : null,
  },
  {
    id: "race",
    title: "Double-spend",
    tag: "200 + 409",
    does: "Send one credit twice at the same instant.",
    gate: needsCoin,
    run: (s) => s.race(),
    verdict: (statuses) =>
      statuses.toSorted().join() === "200,409"
        ? "Only one went through (200, 409). The Durable Object blocked the other."
        : null,
  },
  {
    id: "abuse",
    title: "Get banned",
    tag: "403",
    does: "The site flags abuse and keeps your remaining credits.",
    gate: needsCoin,
    run: (s) => s.abuse(),
    verdict: ([status]) =>
      status === 403
        ? "Banned (403). Your credits are gone, and the site still can't link your requests."
        : null,
  },
];

const CREDIT_SLOTS = 10;
const TRIP_STEP_MS = 280;
const API_KEY_ID = "agt_7f3a9c";

/////////////////////////////
// DOM helpers

function element<T extends HTMLElement = HTMLElement>(id: string): T {
  const node = document.getElementById(id);
  if (!node) throw new Error(`Missing element #${id}`);
  return node as T;
}

function make<K extends keyof HTMLElementTagNameMap>(tag: K, className?: string, text?: string) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined) node.textContent = text;
  return node;
}

const wait = (ms: number) => new Promise<void>((resolve) => setTimeout(resolve, ms));
const isPresentation = (wire: Wire) => wire.authorization?.includes("presentation-") ?? false;

function shortHex(bytes: Uint8Array): string {
  const hex = Array.from(bytes.slice(0, 4), (b) => b.toString(16).padStart(2, "0")).join("");
  return `${hex.slice(0, 4)}..${hex.slice(4, 8)}`;
}

function colo(wire: Wire): string | null {
  return wire.responseHeaders.find(([name]) => name === "cf-ray")?.[1]?.split("-").at(-1) ?? null;
}

function curl(wire: Pick<Wire, "method" | "url" | "authorization">): string {
  const parts = ["curl -i"];
  if (wire.method !== "GET") parts.push(`-X ${wire.method}`);
  if (wire.authorization) parts.push(`-H 'Authorization: ${wire.authorization}'`);
  parts.push(`'${wire.url}'`);
  return parts.join(" \\\n  ");
}

async function copy(target: HTMLButtonElement, text: string) {
  const label = target.textContent;
  try {
    await navigator.clipboard.writeText(text);
    target.textContent = "Copied";
  } catch {
    target.textContent = "Copy failed";
  }
  setTimeout(() => (target.textContent = label), 1400);
}

function ledgerLabel(wire: Wire): string {
  const path = new URL(wire.url).pathname;
  const auth = wire.authorization ?? "";
  if (path === "/config") return "fetched public key";
  if (path === "/issue") {
    if (auth.includes("recovery-")) return wire.status === 200 ? "recovered remaining credits" : "no spent proof found";
    return wire.status === 200 ? "issued 10 blind credits" : "issuance refused";
  }
  if (!auth.includes("presentation-")) return "quoted 1 credit";
  const LABELS: Record<number, string> = {
    200: "paid, unlinked",
    401: "invalid proof",
    403: "banned, refund withheld",
    409: "nullifier already spent",
  };
  return LABELS[wire.status] ?? "unexpected status";
}

function rawText(wire: Wire): string {
  const url = new URL(wire.url);
  const request = [`${wire.method} ${url.pathname}${url.search}`, `host: ${url.host}`];
  if (wire.authorization) request.push(`authorization: ${wire.authorization}`);
  const response = [String(wire.status), ...wire.responseHeaders.map(([k, v]) => `${k}: ${v}`), "", wire.body.trim()];
  return `${request.join("\n")}\n\n${response.join("\n")}`;
}

/////////////////////////////
// State

type ViewMode = "pace" | "apikey";

interface PaidErrandRecord {
  errand: Errand;
  nullifier: Uint8Array;
}

let session: Session | null = null;
let busy = false;
let viewMode: ViewMode = "pace";
let wasBanned = false;

const stats = { paid: 0, refused: 0 };
const paidNullifiers: Uint8Array[] = [];
const completedErrands: PaidErrandRecord[] = [];
const completedIds = new Set<string>();
const gated: { control: HTMLButtonElement; gate: Gate; hint?: HTMLElement }[] = [];

const ledger = element("ledger");
const apikeyFeed = element("apikey-feed");
const coins = Array.from({ length: CREDIT_SLOTS }, createCoin);
element("coins").append(...coins.map(({ el }) => el));

/////////////////////////////
// Server view rendering (PACE vs API key)

function updateStatsLine() {
  const statsEl = element("stats");
  if (viewMode === "pace") {
    statsEl.innerHTML = `<span class="ink-count">${stats.paid}</span> paid · <span class="ink-count">${stats.refused}</span> refused · <span class="ok-count">0 linked</span>`;
  } else {
    const n = completedErrands.length;
    statsEl.innerHTML = `<span class="bad-count">${n} of ${n} linked to ${API_KEY_ID}</span>`;
  }
}

function renderDossier() {
  const dossier = element("dossier");
  const title = element("dossier-title");
  const copyEl = element("dossier-copy");
  const body = element("dossier-body");
  const banBanner = element("ban-banner");
  const leakCount = element("leak-count");
  const feedLabel = element("feed-label");
  const feedHint = element("feed-hint");

  const uniqueFactCount = completedIds.size;
  leakCount.textContent = uniqueFactCount > 0 ? `${uniqueFactCount} leaked` : "";

  dossier.dataset.mode = viewMode;
  element("mode-pace").setAttribute("aria-pressed", String(viewMode === "pace"));
  element("mode-apikey").setAttribute("aria-pressed", String(viewMode === "apikey"));

  updateStatsLine();
  body.replaceChildren();

  if (viewMode === "pace") {
    title.textContent = "No linked profile";
    copyEl.textContent =
      paidNullifiers.length === 0
        ? "Every request carries a fresh zero-knowledge proof, so no two requests share an ID."
        : `${paidNullifiers.length} paid ${paidNullifiers.length === 1 ? "request" : "requests"}, ${paidNullifiers.length} unrelated ${paidNullifiers.length === 1 ? "stranger" : "strangers"}. Each one shows a fresh one-time ID, never yours.`;
    body.className = "tile-strip";
    if (paidNullifiers.length === 0) {
      body.append(make("span", "zone-hint", "Run an errand to watch proofs arrive."));
    } else {
      for (const nullifier of paidNullifiers.slice(-12)) {
        const chip = make("span", "proof-chip");
        chip.append(bitTile(nullifier, 16, "serial-tile"), shortHex(nullifier));
        body.append(chip);
      }
    }
    banBanner.textContent = wasBanned ? "Agent banned. Still 0 requests linked to it." : "";
    feedLabel.textContent = "Worker log";
    feedHint.textContent = "Click a row for the raw request";
    ledger.hidden = false;
    apikeyFeed.hidden = true;
  } else {
    title.textContent = `Stitched profile for ${API_KEY_ID}`;
    copyEl.textContent =
      uniqueFactCount === 0
        ? "Run an errand to see one API key link every request."
        : `Every request carries the same key, so the site joins all ${completedErrands.length} into one profile.`;
    body.className = "dossier-facts";
    if (uniqueFactCount === 0) {
      body.className = "tile-strip";
      body.append(make("span", "zone-hint", "No requests yet."));
    } else {
      const seen = new Set<string>();
      for (const { errand } of completedErrands) {
        if (seen.has(errand.id)) continue;
        seen.add(errand.id);
        const row = make("div", "fact-row");
        row.append(make("span", "fact-key", errand.factKey), make("span", "fact-val", errand.factValue));
        body.append(row);
      }
    }
    banBanner.textContent = "";
    feedLabel.textContent = "Same errands, one API key";
    feedHint.textContent = `Bearer ${API_KEY_ID} on every request`;
    ledger.hidden = true;
    apikeyFeed.hidden = false;
    renderApiKeyFeed();
  }
}

function renderApiKeyFeed() {
  apikeyFeed.replaceChildren();
  if (completedErrands.length === 0) {
    apikeyFeed.append(make("li", "ledger-empty", "Run an errand to see the linked trail."));
    return;
  }
  for (const { errand } of completedErrands) {
    const li = make("li", "apikey-row");
    const node = make("span", "apikey-node");
    node.append(make("span", "apikey-dot"));
    const main = make("div", "entry-main");
    main.append(make("span", "entry-path", `GET ${errand.apiPath}`), make("span", "entry-what", errand.factValue));
    const badge = make("span", "apikey-badge", API_KEY_ID);
    li.append(node, main, badge);
    apikeyFeed.append(li);
  }
}

function record(outcome: Outcome, errand?: Errand) {
  const rows = outcome.wires.map((wire) => {
    const row = make("li", "entry");
    const details = make("details");
    const summary = make("summary");
    const tile = make("span", "serial");
    if (outcome.nullifier && isPresentation(wire)) {
      tile.append(bitTile(outcome.nullifier, 16, "serial-tile"));
    } else {
      tile.append(make("span", "serial-dot"));
    }

    const url = new URL(wire.url);
    const displayPath = `${wire.method} ${url.pathname}${url.search}`;
    const main = make("div", "entry-main");
    const label =
      isPresentation(wire) && outcome.nullifier && wire.status === 200
        ? `paid · proof ${shortHex(outcome.nullifier)}`
        : ledgerLabel(wire);
    main.append(make("span", "entry-path", displayPath), make("span", "entry-what", label));

    const status = make("span", "code", String(wire.status));
    status.dataset.tone = wire.status < 300 ? "ok" : "no";
    summary.append(tile, main, status);

    const raw = make("div", "raw");
    const curlButton = make("button", "text-btn", "Copy as curl");
    curlButton.type = "button";
    curlButton.addEventListener("click", () => void copy(curlButton, curl(wire)));
    raw.append(make("pre", undefined, rawText(wire)));
    if (wire.responseHeaders.some(([name]) => name.startsWith("x-moderator-"))) {
      raw.append(
        make(
          "p",
          "does",
          "For Workers folks: performance.now() is frozen during CPU work, so x-moderator-*-ms only counts Durable Object wait.",
        ),
      );
    }
    raw.append(curlButton);
    details.append(summary, raw);
    row.append(details);

    if (isPresentation(wire)) {
      if (wire.status === 200) {
        stats.paid += 1;
        if (outcome.nullifier) paidNullifiers.push(outcome.nullifier);
        if (errand && outcome.nullifier) {
          completedErrands.push({ errand, nullifier: outcome.nullifier });
          completedIds.add(errand.id);
        }
      } else {
        stats.refused += 1;
        if (wire.status === 403) wasBanned = true;
      }
    }
    return row;
  });

  ledger.prepend(...rows.toReversed());
  renderDossier();
}

/////////////////////////////
// Wallet & action control

function showWallet(s: Session) {
  coins.forEach((coin, index) => void coin.set(index < s.balance ? "full" : "empty", true));
  element("balance").textContent = `${s.balance} of ${CREDIT_SLOTS} credits`;
}

function refresh() {
  document.body.toggleAttribute("data-busy", busy);
  for (const { control, gate, hint } of gated) {
    const reason = session ? gate(session) : "Connecting…";
    control.disabled = busy || reason !== null;
    if (hint) {
      const showInline = !busy && reason !== null && reason !== OUT_OF_CREDITS;
      hint.textContent = showInline ? reason : "";
    }
  }
  element("refill").dataset.urgent = String(!busy && session !== null && session.balance === 0 && !session.exported);
  element("curl-panel").hidden = !session?.exported;
}

function guard(control: HTMLButtonElement, gate: Gate, hint?: HTMLElement) {
  gated.push({ control, gate, hint });
}

async function perform(task: (s: Session) => Promise<void>) {
  if (busy || !session) return;
  const s = session;
  busy = true;
  refresh();
  try {
    await task(s);
  } catch (error) {
    element("status").textContent = `Error: ${error instanceof Error ? error.message : String(error)}`;
    element("status").dataset.state = "error";
  } finally {
    showWallet(s);
    busy = false;
    refresh();
  }
}

async function refill(s: Session) {
  record(await s.issue());
  showWallet(s);
}

/////////////////////////////
// Errands

const errandButtons = new Map<string, { btn: HTMLButtonElement; state: HTMLElement }>();

async function runErrand(s: Session, errand: Errand) {
  const { btn, state } = errandButtons.get(errand.id)!;
  btn.dataset.state = "paying";
  state.textContent = "Proving…";
  const outcome = await s.spend(errand.query);
  record(outcome, errand);
  showWallet(s);
  const status = outcome.wires[0]?.status;
  const paid = status === 200;
  btn.dataset.state = paid ? "paid" : "refused";
  state.replaceChildren();
  if (paid && outcome.nullifier) {
    state.append(bitTile(outcome.nullifier, 14, "serial-tile"), "Paid");
    if (outcome.proveMs !== undefined) {
      state.append(make("span", "prove-ms", `· proved in ${Math.round(outcome.proveMs)} ms`));
    }
  } else {
    state.textContent = `Refused (${status ?? "?"})`;
  }
}

function buildErrands() {
  const list = element("errands");
  for (const errand of ERRANDS) {
    const item = make("li");
    const btn = make("button", "errand-btn");
    btn.type = "button";
    btn.dataset.errand = errand.id;
    const icon = createIcon(errand.icon);
    const info = make("div", "errand-info");
    const top = make("div", "errand-top");
    top.append(make("strong", undefined, errand.name));
    const detail = make("span", "errand-detail", errand.detail);
    const state = make("span", "errand-state");
    info.append(top, detail, state);
    btn.append(icon, info);
    item.append(btn);
    list.append(item);
    errandButtons.set(errand.id, { btn, state });
    guard(btn, needsCoin);
    btn.addEventListener("click", () => void perform((s) => runErrand(s, errand)));
  }

  const runTrip = element<HTMLButtonElement>("run-trip");
  guard(runTrip, curlPending);
  runTrip.addEventListener("click", () =>
    void perform(async (s) => {
      if (s.balance < ERRANDS.length) await refill(s);
      await runAllErrands(s);
    }),
  );
}

async function runAllErrands(s: Session) {
  for (const errand of ERRANDS) {
    const started = performance.now();
    await runErrand(s, errand);
    await wait(Math.max(0, TRIP_STEP_MS - (performance.now() - started)));
  }
  if (viewMode === "pace") {
    const apiBtn = element("mode-apikey");
    apiBtn.classList.remove("pulse");
    void apiBtn.offsetWidth;
    apiBtn.classList.add("pulse");
  }
}

/////////////////////////////
// Enforcement tests

function buildCheats() {
  const list = element("cheats");
  const verdictBox = element("verdict");
  for (const cheat of CHEATS) {
    const item = make("li");
    const btn = make("button", "cheat-btn");
    btn.type = "button";
    btn.dataset.cheat = cheat.id;
    const top = make("div", "cheat-top");
    top.append(make("strong", undefined, cheat.title), make("span", "cheat-tag", cheat.tag));
    const desc = make("span", "cheat-desc", cheat.does);
    const hint = make("span", "cheat-hint");
    btn.append(top, desc, hint);
    item.append(btn);
    list.append(item);
    guard(btn, cheat.gate, hint);
    btn.addEventListener("click", () =>
      void perform(async (s) => {
        verdictBox.dataset.tone = "";
        verdictBox.textContent = `${cheat.title}…`;
        const outcome = await cheat.run(s);
        record(outcome);
        const message = cheat.verdict(outcome.wires.map((w) => w.status));
        verdictBox.textContent = message ? `✓ ${message}` : "✗ Unexpected response from the server.";
        verdictBox.dataset.tone = message ? "held" : "broken";
      }),
    );
  }

  const refillButton = element<HTMLButtonElement>("refill");
  guard(refillButton, curlPending);
  refillButton.addEventListener("click", () => void perform(refill));
}

/////////////////////////////
// Mode switch & terminal curl

function buildModeSwitch() {
  const setMode = (next: ViewMode) => {
    if (viewMode === next) return;
    viewMode = next;
    element("mode-apikey").classList.remove("pulse");
    renderDossier();
  };
  element("mode-pace").addEventListener("click", () => setMode("pace"));
  element("mode-apikey").addEventListener("click", () => setMode("apikey"));
}

function buildTerminal() {
  const curlBox = element("curl");
  const note = element("curl-note");
  const waiting: Gate = (s) => (s.exported ? null : "No proof waiting.");

  const start = element<HTMLButtonElement>("export");
  guard(start, needsCoin);
  start.addEventListener("click", () =>
    void perform(async (s) => {
      const proof = await s.export();
      curlBox.textContent = curl({
        method: "GET",
        url: s.resourceUrl,
        authorization: formatMole({ "presentation-0001": proof.presentation }),
      });
      note.dataset.tone = "";
      note.textContent = "Run it twice. First 200, then 409.";
    }),
  );

  const back = element<HTMLButtonElement>("recover");
  guard(back, waiting);
  back.addEventListener("click", () =>
    void perform(async (s) => {
      const outcome = await s.recover();
      record(outcome);
      const ok = outcome.wires[0]?.status === 200;
      note.dataset.tone = ok ? "held" : "";
      note.textContent = ok
        ? "Your remaining credits are back in the wallet."
        : "The Worker hasn't seen that proof yet. Run the command first.";
    }),
  );

  const here = element<HTMLButtonElement>("send-here");
  guard(here, waiting);
  here.addEventListener("click", () =>
    void perform(async (s) => {
      record(await s.sendExported());
      note.dataset.tone = "";
      note.textContent = "";
    }),
  );

  const copyButton = element<HTMLButtonElement>("copy-curl");
  copyButton.addEventListener("click", () => void copy(copyButton, curlBox.textContent ?? ""));
}

/////////////////////////////
// Boot

async function main() {
  buildErrands();
  buildCheats();
  buildModeSwitch();
  buildTerminal();
  renderDossier();
  refresh();

  const status = element("status");
  let s: Session;
  try {
    s = await connect(location.origin);
  } catch (error) {
    status.textContent = `Offline: ${error instanceof Error ? error.message : String(error)}`;
    status.dataset.state = "error";
    return;
  }
  record({ wires: s.handshake });
  const where = colo(s.handshake[0]!);
  status.textContent = where ? `Live · Cloudflare ${where}` : "Live · local Worker";
  status.dataset.state = "live";
  session = s;
  // Cold visitors see the payoff without clicking: run the errands once, then refill the wallet to play with.
  await perform(async (s) => {
    await refill(s);
    await runAllErrands(s);
    await refill(s);
  });
}

void main();
