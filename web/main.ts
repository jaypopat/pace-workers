import { bitTile, popcount, xorBytes } from "./dither.ts";
import { startStreams } from "./hero.ts";
import { connect, POPPY_HEADERS, POPPY_SPLIT, POPPY_TOTAL_BYTES, type Exchange, type Kind, type Session } from "./protocol.ts";
import { createLedger, createStage, createWallet, type Beat } from "./stage.ts";

interface Step {
  kind: Kind;
  title: string;
  action: string;
  intro: string;
  outcome(e: Exchange): string;
}

const STEPS: readonly Step[] = [
  {
    kind: "issue",
    title: "Get credits",
    action: "Get 10 credits",
    intro: "Your browser asks the Moderator for credits. The Moderator signs them blind, so it can't recognize them when you spend them.",
    outcome: (e) => `You hold ${e.balance} credits. The Moderator signed them without ever seeing them.`,
  },
  {
    kind: "spend",
    title: "Spend one",
    action: "Spend 1 credit",
    intro: "Your browser builds a zero-knowledge proof that it has credit left. The proof doesn't reveal which credential it is or how many credits remain.",
    outcome: (e) =>
      e.status === 200
        ? `Your browser built the proof in ${e.proveMs?.toFixed(0)} ms, and the Moderator accepted it. The Moderator wrote one nullifier to its ledger and sent back a refund worth ${e.balance} credits.`
        : `The Moderator refused the spend with ${e.status}.`,
  },
  {
    kind: "spend",
    title: "Compare",
    action: "Spend another",
    intro: "Spend once more, then compare the two nullifiers in the ledger. If they shared a pattern, the site could tell both spends came from you.",
    outcome: () => "",
  },
  {
    kind: "replay",
    title: "Replay",
    action: "Send the same proof again",
    intro: "Someone who copies a request might try to spend the same proof twice.",
    outcome: (e) =>
      e.status === 409
        ? "Rejected with 409. The ledger already had this nullifier, so the Moderator answered without checking the proof again. Your balance didn't change."
        : `Unexpected status ${e.status}.`,
  },
  {
    kind: "abuse",
    title: "Misbehave",
    action: "Misbehave",
    intro: "Now pretend the site decides this request is abuse. In this demo your browser flags itself, so you can see what happens.",
    outcome: () =>
      "Rejected with 403 and an empty refund. This credential can never spend again, and the Moderator still doesn't know whose it was.",
  },
  {
    kind: "poppy",
    title: "Add identity",
    action: "Add a signed-in agent",
    intro: "Agents that sign in with Poppy already send a login token in the Authorization header. MOLE needs that same header.",
    outcome: () =>
      `The credit overwrites the login token, which breaks the agent's Web Bot Auth signature. Together the headers add ${POPPY_TOTAL_BYTES} bytes to every request. These sizes come from the real Poppy SDK.`,
  },
];

const FREE_PLAY: readonly { kind: Kind; label: string }[] = [
  { kind: "issue", label: "Get credits" },
  { kind: "spend", label: "Spend 1 credit" },
  { kind: "replay", label: "Replay" },
  { kind: "abuse", label: "Misbehave" },
  { kind: "recover", label: "Recover a lost response" },
];

function $<T extends HTMLElement = HTMLElement>(id: string): T {
  const el = document.getElementById(id);
  if (!el) throw new Error(`#${id} is missing`);
  return el as T;
}
const esc = (s: string) => s.replace(/[&<>"]/g, (c) => `&${{ "&": "amp", "<": "lt", ">": "gt", '"': "quot" }[c]};`);
const trunc = (s: string, n: number) => (s.length > n ? `${s.slice(0, n)}… (${s.length} chars)` : s);

const stage = createStage($("stage"));
const wallet = createWallet($("wallet"), 10);
const ledger = createLedger($("ledger"));
let session: Session | null = null;
let busy = false;
let step = 0;
const spends: Uint8Array[] = [];

function beats(e: Exchange): Beat[] {
  const n = e.nullifier;
  switch (e.kind) {
    case "issue":
      return [
        { do: "send", from: "you", to: "mod", label: "credit request" },
        { do: "work", text: "signing blind", ms: 300 },
        { do: "say", text: `signed ${e.balance} credits`, tone: "ok" },
        { do: "send", from: "mod", to: "you", label: `${e.balance} credits` },
        { do: "then", fn: () => wallet.fill(e.balance) },
      ];
    case "spend":
      if (e.status !== 200 || !n) {
        return [
          { do: "send", from: "you", to: "mod", label: "proof" },
          { do: "say", text: `refused, ${e.status}`, tone: "bad" },
          { do: "then", fn: () => wallet.set(e.balance) },
        ];
      }
      return [
        { do: "send", from: "you", to: "mod", label: `proof, ${e.proveMs?.toFixed(0)} ms` },
        { do: "work", text: "checking proof", ms: 300 },
        { do: "send", from: "mod", to: "ledger", label: "nullifier" },
        { do: "then", fn: () => void ledger.add(n) },
        { do: "say", text: "valid, 1 credit spent", tone: "ok" },
        { do: "send", from: "mod", to: "you", label: "refund" },
        { do: "then", fn: () => wallet.set(e.balance) },
      ];
    case "replay":
      return [
        { do: "send", from: "you", to: "mod", label: "same proof", tone: "info" },
        { do: "send", from: "mod", to: "ledger", label: "seen this?", tone: "info" },
        { do: "then", fn: () => n && ledger.hit(n) },
        { do: "send", from: "ledger", to: "mod", label: "yes", tone: "info" },
        { do: "say", text: "409, already spent", tone: "info" },
        { do: "send", from: "mod", to: "you", label: "409", tone: "info" },
      ];
    case "abuse":
      return [
        { do: "send", from: "you", to: "mod", label: "proof" },
        { do: "work", text: "checking proof", ms: 300 },
        { do: "say", text: "flagged as abuse", tone: "bad" },
        { do: "send", from: "mod", to: "ledger", label: "nullifier" },
        { do: "then", fn: () => void (n && ledger.add(n, true)) },
        { do: "send", from: "mod", to: "you", label: "empty refund", tone: "bad" },
        { do: "then", fn: () => wallet.retire() },
      ];
    case "recover":
      return [
        { do: "send", from: "you", to: "mod", label: "recovery handle" },
        { do: "send", from: "mod", to: "ledger", label: "look up" },
        { do: "then", fn: () => n && ledger.hit(n) },
        { do: "send", from: "ledger", to: "mod", label: "recorded refund" },
        { do: "say", text: e.status === 200 ? "refund found" : `${e.status}, not found`, tone: e.tone },
        { do: "send", from: "mod", to: "you", label: "refund", tone: e.tone },
      ];
    case "poppy":
      return [
        { do: "send", from: "you", to: "mod", label: "Authorization: Bearer" },
        { do: "send", from: "you", to: "mod", label: "Authorization: Mole", tone: "bad" },
        { do: "say", text: "one header, two owners", tone: "bad" },
      ];
  }
}

// ---------- step panel ----------

function renderRail() {
  $("rail").innerHTML = STEPS.map(
    (s, i) =>
      `<li class="${i < step ? "done" : i === step ? "now" : ""}"><span class="n">${String(i + 1).padStart(2, "0")}</span>${s.title}</li>`,
  ).join("");
  $("rail").querySelector(".now")?.scrollIntoView({ inline: "center", block: "nearest" });
}

function renderStep() {
  renderRail();
  const s = STEPS[step];
  const action = $<HTMLButtonElement>("action");
  $("next").hidden = true;
  $("outcome").textContent = "";
  $("extra").replaceChildren();
  if (!s) {
    $("step-title").textContent = "You've seen the whole protocol";
    $("step-intro").textContent = "Keep going with the buttons below. Recovery shows how a client gets back a refund whose response was lost.";
    action.hidden = true;
    $("free").hidden = false;
    renderFree();
    return;
  }
  $("step-title").textContent = s.title;
  $("step-intro").textContent = s.intro;
  action.hidden = false;
  action.textContent = s.action;
  action.disabled = busy || !session?.can(s.kind);
}

function renderFree() {
  $("free-actions").innerHTML = FREE_PLAY.map(
    ({ kind, label }) => `<button class="btn" data-kind="${kind}" ${busy || !session?.can(kind) ? "disabled" : ""}>${label}</button>`,
  ).join("");
}

function compareSpends(): HTMLElement | null {
  const [a, b] = spends.slice(-2);
  if (!a || !b) return null;
  const diff = xorBytes(a, b);
  const figure = document.createElement("div");
  figure.className = "compare-tiles";
  const cell = (canvas: HTMLCanvasElement, caption: string) => {
    const f = document.createElement("figure");
    const c = document.createElement("figcaption");
    c.textContent = caption;
    f.append(canvas, c);
    return f;
  };
  figure.append(
    cell(bitTile(a, 16, "big"), "First spend"),
    cell(bitTile(b, 16, "big"), "Second spend"),
    cell(bitTile(diff, 16, "big diff"), "Bits that differ"),
  );
  const text = document.createElement("p");
  text.className = "outcome";
  text.textContent = `${popcount(diff)} of 256 bits differ. Two random values differ in about 128, so nothing ties these spends together.`;
  const wrap = document.createElement("div");
  wrap.append(figure, text);
  return wrap;
}

function poppyBars(): HTMLElement {
  const wrap = document.createElement("div");
  wrap.className = "headers";
  const bar = POPPY_HEADERS.map(
    (h) => `<span class="seg ${h.mole ? "mole" : ""}" style="flex:${h.bytes}" title="${h.name}: ${h.bytes} bytes"></span>`,
  ).join("");
  wrap.innerHTML =
    `<div class="bar">${bar}</div>` +
    `<div class="legend"><span><i class="key"></i>Poppy and Web Bot Auth, ${POPPY_SPLIT.identity} bytes</span><span><i class="key mole"></i>MOLE credit, ${POPPY_SPLIT.mole} bytes</span></div>`;
  return wrap;
}

function renderWire(e: Exchange) {
  const line = (dir: string, [k, v]: readonly [string, string]) =>
    `<div><span class="k">${dir} ${esc(k)}:</span> ${esc(trunc(v, 120))}</div>`;
  $("wire-body").innerHTML =
    `<div><span class="k">${e.method}</span> ${esc(e.path)} <span class="st ${e.tone}">${e.status}</span></div>` +
    e.sent.map((h) => line("sent", h)).join("") +
    e.received.map((h) => line("received", h)).join("");
}

async function run(kind: Kind, guided: Step | undefined) {
  if (!session || busy || !session.can(kind)) return;
  busy = true;
  $<HTMLButtonElement>("action").disabled = true;
  $("outcome").textContent = "";
  $("extra").replaceChildren();
  renderFree();
  try {
    const e = await session[kind]();
    if (e.kind === "spend" && e.status === 200 && e.nullifier) spends.push(e.nullifier);
    await stage.play(beats(e));
    renderWire(e);
    const outcome = $("outcome");
    outcome.className = `outcome ${e.tone}`;
    outcome.textContent = guided ? guided.outcome(e) : e.note;
    const extra = $("extra");
    extra.replaceChildren();
    if (guided?.title === "Compare") {
      const c = compareSpends();
      if (c) extra.append(c);
    }
    if (kind === "poppy") extra.append(poppyBars());
    if (guided) {
      $("action").hidden = true;
      $("next").hidden = false;
    }
  } catch (err) {
    const outcome = $("outcome");
    outcome.className = "outcome bad";
    outcome.textContent = `Something failed: ${err instanceof Error ? err.message : String(err)}`;
    $<HTMLButtonElement>("action").disabled = false;
  } finally {
    busy = false;
    if (!guided) renderFree();
  }
}

$("action").addEventListener("click", () => {
  const s = STEPS[step];
  if (s) void run(s.kind, s);
});
$("next").addEventListener("click", () => {
  if (busy) return;
  step++;
  renderStep();
});
$("free-actions").addEventListener("click", (ev) => {
  const kind = (ev.target as HTMLElement).closest<HTMLElement>("[data-kind]")?.dataset.kind as Kind | undefined;
  if (kind) void run(kind, undefined);
});
$("restart").addEventListener("click", () => location.reload());

// ---------- start ----------

startStreams($("log-key"), $("log-mole"));
renderStep();
stage.say("waiting", "ok");
try {
  session = await connect(location.origin);
  stage.say(`online at ${session.host}`, "ok");
} catch (err) {
  stage.say("offline", "bad");
  $("outcome").className = "outcome bad";
  $("outcome").textContent = `Could not reach the Moderator: ${err instanceof Error ? err.message : String(err)}`;
}
renderStep();
