import { ditherNumber, nullifierTile, type DitherNumber } from "./dither.ts";
import { connect, POPPY_HEADERS, POPPY_TOTAL_BYTES, type Exchange, type Kind, type Session } from "./protocol.ts";

const STEPS: readonly { kind: Kind; title: string; blurb: string }[] = [
  { kind: "issue", title: "Get credits", blurb: "Your browser asks the Moderator for 10 credits. It signs them blind." },
  { kind: "spend", title: "Spend one", blurb: "Prove you hold a credit without saying which, or how many. Spend twice and compare what the Moderator stored." },
  { kind: "replay", title: "Replay a spend", blurb: "Send the exact same bytes again." },
  { kind: "abuse", title: "Misbehave", blurb: "The site flags a request. That credential is retired, and only that one." },
  { kind: "recover", title: "Recover a lost response", blurb: "Lose a response, then get the recorded refund back." },
  { kind: "poppy", title: "Add a Poppy agent", blurb: "What happens when an identity protocol and MOLE share one request." },
];
const KINDS = STEPS.map((s) => s.kind);
const isKind = (s: string | undefined): s is Kind => KINDS.includes(s as Kind);

function $<T extends HTMLElement = HTMLElement>(id: string): T {
  const el = document.getElementById(id);
  if (!el) throw new Error(`#${id} is missing`);
  return el as T;
}
const esc = (s: string) => s.replace(/[&<>"]/g, (c) => `&${{ "&": "amp", "<": "lt", ">": "gt", '"': "quot" }[c]};`);
const trunc = (s: string, n: number) => (s.length > n ? `${s.slice(0, n)}… (${s.length} chars)` : s);
const hexPrefix = (b: Uint8Array, n: number) => Array.from(b.subarray(0, n), (x) => x.toString(16).padStart(2, "0")).join("");
const actionOf = (target: EventTarget | null) => (target as HTMLElement | null)?.closest<HTMLElement>("[data-a]")?.dataset.a;

// ---------- shared state ----------

let session: Session | null = null;
let busy = false;
const log: Exchange[] = [];

const can = (k: Kind) => !busy && !!session && session.can(k);

async function run(kind: Kind) {
  if (!session || !can(kind)) return;
  busy = true;
  syncAll();
  try {
    const e = await session[kind]();
    log.push(e);
    for (const v of variants) v.on(e);
  } catch (err) {
    for (const v of variants) v.fail(err instanceof Error ? err.message : String(err));
  } finally {
    busy = false;
    syncAll();
  }
}

function renderWall(el: HTMLElement) {
  el.replaceChildren();
  const spends = log.filter((e) => e.nullifier && e.kind !== "replay");
  if (!spends.length) {
    el.innerHTML = '<span class="empty">Nothing yet.</span>';
    return;
  }
  const latest = log.at(-1);
  for (const e of spends) {
    el.append(nullifierTile(e.nullifier!, { hit: latest?.kind === "replay" && latest.nullifier === e.nullifier, retired: e.kind === "abuse" }));
  }
}

function wireHTML(e: Exchange): string {
  const line = (dir: string, [k, v]: readonly [string, string]) =>
    `<div><span class="k">${dir} ${esc(k)}:</span> <span class="v">${esc(trunc(v, 90))}</span></div>`;
  return (
    `<div><span class="k">${e.method}</span> <span class="v">${esc(e.path)}</span> <span class="st ${e.tone}">${e.status}</span></div>` +
    e.sent.map((h) => line("→", h)).join("") +
    e.received.map((h) => line("←", h)).join("")
  );
}

function poppyBars(): string {
  const max = Math.max(...POPPY_HEADERS.map((h) => h.bytes));
  return (
    POPPY_HEADERS.map(
      ({ name, bytes, mole }) =>
        `<span class="${mole ? "m" : ""}">${name.padEnd(22)}${String(bytes).padStart(5)}  ${"█".repeat(Math.max(1, Math.round((bytes / max) * 24)))}</span>`,
    ).join("\n") + `\n${"total".padEnd(22)}${String(POPPY_TOTAL_BYTES).padStart(5)}`
  );
}

interface Variant {
  balance: DitherNumber;
  init(): void;
  on(e: Exchange): void;
  fail(message: string): void;
  sync(): void;
}

// ---------- 1: story ----------

const story: Variant = {
  balance: ditherNumber($<HTMLCanvasElement>("A-bal")),
  init() {
    const ol = $("A-steps");
    ol.innerHTML = STEPS.map(
      ({ kind, title, blurb }, i) =>
        `<li data-k="${kind}"><span class="n">${String(i + 1).padStart(2, "0")}</span><h3>${title}</h3><p>${blurb}</p>` +
        `<div class="row"><button class="btn" data-a="${kind}">${title}</button><span class="res"></span></div><div class="extra"></div></li>`,
    ).join("");
    ol.addEventListener("click", (ev) => {
      const a = actionOf(ev.target);
      if (isKind(a)) void run(a);
    });
    this.balance.set("0", true);
    renderWall($("A-wall"));
    $("A-kv").textContent = "—";
  },
  on(e) {
    const li = document.querySelector<HTMLElement>(`#A-steps li[data-k="${e.kind}"]`);
    if (li) {
      li.classList.add("done");
      li.querySelector(".res")!.innerHTML = `<span class="st ${e.tone}">${e.status}</span> ${esc(e.summary)}`;
      if (e.kind === "poppy") li.querySelector(".extra")!.innerHTML = `<div class="bars">${poppyBars()}</div>`;
    }
    $("A-kv").innerHTML = wireHTML(e);
    this.balance.set(String(e.balance));
    renderWall($("A-wall"));
  },
  fail(message) {
    $("A-kv").innerHTML = `<span class="st bad">error</span> ${esc(message)}`;
  },
  sync() {
    for (const b of document.querySelectorAll<HTMLButtonElement>("#A-steps [data-a]")) b.disabled = !can(b.dataset.a as Kind);
  },
};

// ---------- 2: lanes ----------

type Lane = 0 | 1 | 2;
const arrow = (from: Lane, to: Lane, label: string, tone: "" | "info" | "bad" = "") => {
  const a = Math.min(from, to) * 2 + 2;
  const b = Math.max(from, to) * 2 + 2;
  const dir = to > from ? "r" : "l";
  return `<div class="B-arrow ${dir} ${tone}" style="grid-column:${a}/${b}"><span class="ln"></span><span class="lbl">${esc(label)}</span><span>${dir === "r" ? "▶" : "◀"}</span></div>`;
};
const self = (lane: Lane, label: string) => `<div class="B-self" style="grid-column:${lane * 2 + 1}/${lane * 2 + 3}">${esc(label)}</div>`;

function laneRows(e: Exchange): string[] {
  const bad = e.tone === "bad" ? "bad" : "";
  switch (e.kind) {
    case "issue":
      return [arrow(0, 1, "credential-request-0001"), arrow(1, 0, `${e.status} response-0001: ${e.balance} credits`)];
    case "spend":
      return [
        self(0, `proof in ${e.proveMs?.toFixed(1)} ms`),
        arrow(0, 1, "presentation-0001"),
        arrow(1, 2, "lookup nullifier"),
        self(1, "verify proof"),
        arrow(1, 2, "record nullifier + refund"),
        arrow(1, 0, `${e.status} update-0001: ${e.balance} left`, bad),
      ];
    case "replay":
      return [
        arrow(0, 1, "same presentation again", "info"),
        arrow(2, 1, "already recorded", "info"),
        arrow(1, 0, `${e.status} recorded update, no verify`, "info"),
      ];
    case "abuse":
      return [
        arrow(0, 1, "presentation-0001 ?abuse=1"),
        arrow(1, 2, "record empty update", "bad"),
        arrow(1, 0, `${e.status} update-0001="": credential retired`, "bad"),
      ];
    case "recover":
      return [arrow(0, 1, "recovery-0001 (96 bytes)"), arrow(2, 1, "recorded update"), arrow(1, 0, `${e.status} update-0001`, bad)];
    case "poppy":
      return [arrow(0, 1, "Authorization: Bearer … overwritten by Mole", "bad"), arrow(0, 1, `${POPPY_TOTAL_BYTES} header bytes per spend`, "bad")];
  }
}

const lanes: Variant & { select(i: number): void } = {
  balance: ditherNumber($<HTMLCanvasElement>("B-bal"), 48, 28),
  init() {
    const bar = $("B-bar");
    bar.innerHTML = STEPS.map(({ kind, title }) => `<button class="btn" data-a="${kind}">${title}</button>`).join("");
    bar.addEventListener("click", (ev) => {
      const a = actionOf(ev.target);
      if (isKind(a)) void run(a);
    });
    $("B-seq").addEventListener("click", (ev) => {
      const row = (ev.target as HTMLElement).closest<HTMLElement>(".B-row");
      if (row) this.select(Number(row.dataset.i));
    });
    this.balance.set("0", true);
    renderWall($("B-wall"));
    $("B-kv").textContent = "Click a row in the diagram to see its headers.";
  },
  on(e) {
    const seq = $("B-seq");
    const i = log.length - 1;
    const title = STEPS.find((s) => s.kind === e.kind)!.title;
    seq.insertAdjacentHTML("beforeend", `<div class="B-step">${String(i + 1).padStart(2, "0")} ${title}</div>`);
    for (const row of laneRows(e)) seq.insertAdjacentHTML("beforeend", `<div class="B-row" data-i="${i}">${row}</div>`);
    this.select(i);
    this.balance.set(String(e.balance));
    $("B-note").textContent = e.note;
    renderWall($("B-wall"));
  },
  select(i) {
    for (const r of document.querySelectorAll<HTMLElement>(".B-row")) r.classList.toggle("sel", Number(r.dataset.i) === i);
    const e = log[i];
    if (e) $("B-kv").innerHTML = wireHTML(e) + (e.kind === "poppy" ? `<div class="bars">${poppyBars()}</div>` : "");
  },
  fail(message) {
    $("B-note").textContent = `Error: ${message}`;
  },
  sync() {
    for (const b of document.querySelectorAll<HTMLButtonElement>("#B-bar [data-a]")) b.disabled = !can(b.dataset.a as Kind);
  },
};

// ---------- 3: console ----------

const REFUSALS: Record<Kind, string> = {
  issue: "you already hold credits",
  spend: "no credits: run issue first",
  abuse: "no credits: run issue first",
  replay: "spend something first",
  recover: "spend something first",
  poppy: "",
};

const terminal: Variant & { print(html: string): void; command(input: string): void } = {
  balance: ditherNumber($<HTMLCanvasElement>("C-bal")),
  init() {
    $("C-chips").innerHTML = KINDS.map((k) => `<button class="chip" data-a="${k}">${k}</button>`).join("");
    $("C-chips").addEventListener("click", (ev) => {
      const a = actionOf(ev.target);
      if (a) this.command(a);
    });
    $<HTMLFormElement>("C-form").addEventListener("submit", (ev) => {
      ev.preventDefault();
      const input = $<HTMLInputElement>("C-input");
      this.command(input.value.trim());
      input.value = "";
    });
    this.balance.set("0", true);
    renderWall($("C-wall"));
  },
  print(html) {
    const out = $("C-out");
    out.insertAdjacentHTML("beforeend", `<div class="line">${html}</div>`);
    out.scrollTop = out.scrollHeight;
  },
  command(input) {
    if (!input) return;
    this.print(`<span class="cmd">&gt; <b>${esc(input)}</b></span>`);
    if (!isKind(input)) return this.print(`<span class="bad">unknown command. try: ${KINDS.join(", ")}</span>`);
    if (busy) return this.print('<span class="bad">busy, wait for the last request</span>');
    if (!can(input)) return this.print(`<span class="bad">${REFUSALS[input]}</span>`);
    void run(input);
  },
  on(e) {
    const head = `<span class="${e.tone}">${e.method.padEnd(5)}${esc(e.path).padEnd(19)}${e.status}  ${esc(e.summary)}</span>`;
    const tail =
      e.kind === "spend" && e.nullifier
        ? `\n<span class="dim">      nullifier ${hexPrefix(e.nullifier, 8)}…</span>`
        : e.kind === "poppy"
          ? `\n<span class="dim">${poppyBars()}</span>`
          : "";
    this.print(head + tail);
    this.balance.set(String(e.balance));
    $("C-note").textContent = e.note;
    renderWall($("C-wall"));
  },
  fail(message) {
    this.print(`<span class="bad">error: ${esc(message)}</span>`);
  },
  sync() {
    for (const b of document.querySelectorAll<HTMLButtonElement>("#C-chips [data-a]")) b.disabled = !can(b.dataset.a as Kind);
  },
};

// ---------- wiring ----------

const variants = [story, lanes, terminal] as const;
const byKey = { A: story, B: lanes, C: terminal } as const;
type VariantKey = keyof typeof byKey;
const isVariantKey = (s: string | null | undefined): s is VariantKey => s === "A" || s === "B" || s === "C";

function syncAll() {
  for (const v of variants) v.sync();
}

function show(key: VariantKey) {
  for (const s of document.querySelectorAll<HTMLElement>(".variant")) s.classList.toggle("on", s.id === key);
  for (const b of document.querySelectorAll<HTMLElement>(".switch button")) b.setAttribute("aria-pressed", String(b.dataset.v === key));
  byKey[key].balance.redraw();
}

document.querySelector(".switch")!.addEventListener("click", (ev) => {
  const v = (ev.target as HTMLElement).closest<HTMLElement>("[data-v]")?.dataset.v;
  if (isVariantKey(v)) show(v);
});
addEventListener("keydown", (ev) => {
  if ((ev.target as HTMLElement).tagName === "INPUT") return;
  const v = ({ "1": "A", "2": "B", "3": "C" } as Record<string, VariantKey>)[ev.key];
  if (v) show(v);
});
addEventListener("resize", () => {
  for (const v of variants) v.balance.redraw();
});

await document.fonts.ready;
for (const v of variants) v.init();
const requested = new URLSearchParams(location.search).get("v");
show(isVariantKey(requested) ? requested : "A");
syncAll();

try {
  session = await connect(location.origin);
  terminal.print(
    `<span class="dim">Connected to ${esc(session.host)}\nGET /config  L = ${session.config.L}, cost ${session.config.cost} per request\nType a command or click one below.</span>`,
  );
} catch (err) {
  for (const v of variants) v.fail(`could not reach the Moderator: ${err instanceof Error ? err.message : String(err)}`);
}
syncAll();
