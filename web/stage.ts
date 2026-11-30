import { bitTile, createCoin, reducedMotion, revealTile, type Coin } from "./dither.ts";
import type { Tone } from "./protocol.ts";

export type Actor = "you" | "mod" | "ledger";

export type Beat =
  | { do: "send"; from: Actor; to: Actor; label: string; tone?: Tone }
  | { do: "work"; text: string; ms: number }
  | { do: "say"; text: string; tone: Tone }
  | { do: "then"; fn: () => Promise<void> | void };

const WORK_BAR = 10;
const sleep = (ms: number) => new Promise<void>((r) => setTimeout(r, ms));
const wait = (ms: number) => sleep(reducedMotion() ? 0 : ms);

function find<T extends Element>(root: ParentNode, selector: string): T {
  const el = root.querySelector<T>(selector);
  if (!el) throw new Error(`${selector} is missing`);
  return el;
}

export function createStage(root: HTMLElement) {
  const node = (a: Actor) => find<HTMLElement>(root, `[data-actor="${a}"] .node`);
  const status = find<HTMLElement>(root, ".mod-status");

  function centerX(a: Actor): number {
    const r = node(a).getBoundingClientRect();
    return r.left + r.width / 2 - root.getBoundingClientRect().left;
  }

  async function send(from: Actor, to: Actor, label: string, tone: Tone = "ok") {
    const packet = document.createElement("div");
    packet.className = `packet ${tone}`;
    packet.textContent = label;
    const y = node(from).getBoundingClientRect().top + node(from).offsetHeight / 2 - root.getBoundingClientRect().top;
    packet.style.top = `${y}px`;
    root.append(packet);
    const at = (x: number) => `translate(calc(${x}px - 50%), -50%)`;
    if (!reducedMotion()) {
      const duration = 180 + Math.abs(centerX(to) - centerX(from)) * 0.55;
      const flight = packet.animate([{ transform: at(centerX(from)) }, { transform: at(centerX(to)) }], {
        duration,
        easing: "cubic-bezier(.55,0,.25,1)",
        fill: "forwards",
      });
      // Browsers pause animations in tabs that aren't painting; the timer keeps the sequence moving.
      await Promise.race([flight.finished, sleep(duration + 80)]);
    }
    node(to).animate([{ transform: "scale(1.6)" }, { transform: "scale(1)" }], { duration: 220 });
    packet.remove();
  }

  async function work(text: string, ms: number) {
    status.className = "mod-status work";
    const frames = reducedMotion() ? 1 : Math.max(1, Math.round(ms / 40));
    for (let f = 1; f <= frames; f++) {
      const filled = Math.round((f / frames) * WORK_BAR);
      status.textContent = `${text}\n${"▓".repeat(filled)}${"░".repeat(WORK_BAR - filled)}`;
      await wait(ms / frames);
    }
  }

  function say(text: string, tone: Tone) {
    status.className = `mod-status ${tone}`;
    status.textContent = text;
  }

  return {
    say,
    async play(beats: readonly Beat[]) {
      for (const b of beats) {
        if (b.do === "send") await send(b.from, b.to, b.label, b.tone);
        else if (b.do === "work") await work(b.text, b.ms);
        else if (b.do === "say") say(b.text, b.tone);
        else await b.fn();
      }
    },
  };
}

export function createWallet(root: HTMLElement, size: number) {
  const coins: Coin[] = Array.from({ length: size }, createCoin);
  const grid = find<HTMLElement>(root, ".coins");
  const label = find<HTMLElement>(root, ".wallet-label");
  grid.replaceChildren(...coins.map((c) => c.el));

  async function show(balance: number, stagger: number) {
    root.classList.remove("retired");
    label.textContent = `${balance} of ${size} credits left`;
    const changes = coins.map((c, i) => wait(i * stagger).then(() => c.set(i < balance ? "full" : "empty", true)));
    await Promise.all(changes);
  }

  label.textContent = "No credits yet";
  return {
    fill: (balance: number) => show(balance, 45),
    set: (balance: number) => show(balance, 0),
    async retire() {
      await Promise.all(coins.map((c) => c.set("empty", true)));
      root.classList.add("retired");
      label.textContent = "Credential retired";
    },
  };
}

export function createLedger(root: HTMLElement) {
  const grid = find<HTMLElement>(root, ".tiles");
  const label = find<HTMLElement>(root, ".ledger-label");
  const tiles = new Map<Uint8Array, HTMLElement>();
  label.textContent = "Empty";

  return {
    async add(nullifier: Uint8Array, retired = false) {
      const cell = document.createElement("div");
      cell.className = retired ? "tile retired" : "tile";
      const canvas = bitTile(new Uint8Array(32), 16, "bits");
      cell.append(canvas);
      grid.prepend(cell);
      tiles.set(nullifier, cell);
      label.textContent = `${tiles.size} nullifier${tiles.size === 1 ? "" : "s"} stored`;
      await revealTile(canvas, nullifier, 16);
    },
    hit(nullifier: Uint8Array) {
      const cell = tiles.get(nullifier);
      if (!cell) return;
      cell.classList.remove("hit");
      void cell.offsetWidth;
      cell.classList.add("hit");
    },
  };
}
