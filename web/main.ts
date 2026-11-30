import { bitTile, createCoin, revealTile } from "./dither.ts";
import { connect, type Exchange, type Session } from "./protocol.ts";

type Fact = "Itinerary" | "Party" | "Access" | "Food" | "Health" | "Spending";

const TRIP: readonly { path: string; fact: Fact; value: string }[] = [
  { path: "/search?q=flights+to+lisbon", fact: "Itinerary", value: "Lisbon" },
  { path: "/flights?from=LHR&to=LIS&out=12-12", fact: "Itinerary", value: "Lisbon, departs 12 December" },
  { path: "/hotels?city=LIS&guests=2&kids=1", fact: "Party", value: "Traveling with a child" },
  { path: "/search?q=step+free+access+alfama", fact: "Access", value: "May need step-free access" },
  { path: "/restaurants?near=hotel&diet=halal", fact: "Food", value: "Looks for halal meals" },
  { path: "/pharmacy?open=late&q=insulin", fact: "Health", value: "May need insulin" },
  { path: "/flights?from=LIS&to=LHR&out=16-12", fact: "Itinerary", value: "Lisbon, 12–16 December" },
  { path: "/checkout?total=2340", fact: "Spending", value: "€2,340 at checkout" },
];
const STEP_MS = 480;
const CREDIT_SLOTS = 10;

function element(id: string) {
  const node = document.getElementById(id);
  if (!node) throw new Error(`Missing showcase element #${id}`);
  return node;
}

const liveStatus = element("live-status");
const liveText = element("live-text");
const profile = element("profile");
const profileValues = new Map<Fact, HTMLElement>();
const coins = Array.from({ length: CREDIT_SLOTS }, createCoin);
element("coins").append(...coins.map(({ el }) => el));
const wait = (milliseconds: number) => new Promise<void>((resolve) => setTimeout(resolve, milliseconds));

function setStatus(state: "running" | "done" | "error", text: string) {
  liveStatus.dataset.state = state;
  liveText.textContent = text;
}

function showBalance(balance: number) {
  coins.forEach((coin, index) => void coin.set(index < balance ? "full" : "empty", true));
}

function appendRequest(log: HTMLElement, path: string, marker: HTMLElement) {
  marker.setAttribute("aria-hidden", "true");
  const item = document.createElement("li");
  const request = document.createElement("span");
  request.className = "request";
  request.textContent = path;
  item.append(marker, request);
  log.append(item);
}

function disclose(fact: Fact, value: string) {
  let detail = profileValues.get(fact);
  if (!detail) {
    const row = document.createElement("div");
    const term = document.createElement("dt");
    detail = document.createElement("dd");
    term.textContent = fact;
    row.append(term, detail);
    profile.append(row);
    profileValues.set(fact, detail);
  }
  detail.textContent = value;
}

function showSpend(exchange: Exchange, proof: HTMLCanvasElement) {
  if (exchange.status !== 200 || !exchange.nullifier) {
    throw new Error(`Credit spend returned HTTP ${exchange.status} or an incomplete proof`);
  }

  element("check").textContent = "Valid\nPaid";
  void revealTile(proof, exchange.nullifier, 16);
  showBalance(exchange.balance);
  return exchange.nullifier;
}

async function showTrip(session: Session, proof: HTMLCanvasElement) {
  const keyLog = element("log-key");
  const proofLog = element("log-mole");
  const requestCount = element("request-count");
  const proofStrip = element("proof-strip");

  setStatus("running", "Live — issuing a 10-credit credential from the Worker…");
  showBalance((await session.issue()).balance);
  let verified = 0;
  for (const [index, { path, fact, value }] of TRIP.entries()) {
    const started = performance.now();
    setStatus("running", `Live — proving request ${index + 1} of ${TRIP.length} against the Worker…`);
    const dot = document.createElement("span");
    dot.className = "dot";
    appendRequest(keyLog, path, dot);
    disclose(fact, value);

    const spend = await session.spend();
    const nullifier = showSpend(spend, proof);
    verified += 1;
    appendRequest(proofLog, path, bitTile(nullifier, 16, "marker"));
    proofStrip.append(bitTile(nullifier, 16, "strip-tile"));
    requestCount.textContent = String(index + 1);
    await wait(Math.max(0, STEP_MS - (performance.now() - started)));
  }
  return verified;
}

function showResult(id: "limit" | "replay" | "abuse", text: string, status?: number) {
  const result = element(id);
  result.removeAttribute("data-pending");
  result.textContent = text;
  if (status !== undefined) {
    const code = document.createElement("code");
    code.textContent = String(status);
    result.prepend(code, " ");
  }
}

async function showEnforcement(session: Session, proof: HTMLCanvasElement) {
  let verified = 0;
  element("limit").textContent = "Spending…";
  while (session.can("spend")) {
    showSpend(await session.spend(), proof);
    verified += 1;
  }
  showResult("limit", "No proof possible");

  const replay = await session.replay();
  showResult("replay", replay.status === 409 ? "Refused" : "Unexpected", replay.status);

  showBalance((await session.issue()).balance);
  const abuse = await session.abuse();
  if (abuse.status === 403 && abuse.balance === 0) verified += 1;
  showBalance(abuse.balance);
  showResult("abuse", abuse.status === 403 && abuse.balance === 0 ? "Cut off" : "Unexpected", abuse.status);

  return { verified, replayStatus: replay.status, abuseStatus: abuse.status };
}

async function main() {
  const proof = element("proof");
  if (!(proof instanceof HTMLCanvasElement)) throw new Error("Missing proof canvas");

  const session = await connect(location.origin);
  const tripProofs = await showTrip(session, proof);
  setStatus("running", `Live — ${tripProofs} zero-knowledge proofs verified, running enforcement checks…`);
  await wait(700);
  const { verified, replayStatus, abuseStatus } = await showEnforcement(session, proof);
  const totalProofs = tripProofs + verified;
  setStatus(
    "done",
    `Live — your browser just made ${totalProofs} zero-knowledge proofs and the Worker verified each one (replay ${replayStatus}, abuse ${abuseStatus})`,
  );
}

void main().catch((error: unknown) => {
  setStatus("error", `Live demo stopped — ${error instanceof Error ? error.message : String(error)}`);
  document.querySelectorAll("[data-pending]").forEach((result) => {
    result.textContent = "Unavailable";
  });
});
