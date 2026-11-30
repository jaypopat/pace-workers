type Mask = Uint8Array<ArrayBuffer>;

const BAYER_8 = [
  0, 32, 8, 40, 2, 34, 10, 42, 48, 16, 56, 24, 50, 18, 58, 26, 12, 44, 4, 36, 14, 46, 6, 38, 60, 28, 52, 20, 62, 30, 54,
  22, 3, 35, 11, 43, 1, 33, 9, 41, 51, 19, 59, 27, 49, 17, 57, 25, 15, 47, 7, 39, 13, 45, 5, 37, 63, 31, 55, 23, 61, 29,
  53, 21,
];

const bayer = (x: number, y: number) => (BAYER_8[(y & 7) * 8 + (x & 7)]! + 0.5) / 64;
const ink = () => getComputedStyle(document.documentElement).getPropertyValue("--ink").trim() || "#e6e8ea";
const reducedMotion = () => matchMedia("(prefers-reduced-motion: reduce)").matches;
const clamp = (v: number) => Math.min(1, Math.max(0, v));

function paint(canvas: HTMLCanvasElement, n: number, mask: Mask) {
  canvas.width = canvas.height = n;
  const c = canvas.getContext("2d");
  if (!c) throw new Error("2d canvas unavailable");
  c.clearRect(0, 0, n, n);
  c.fillStyle = ink();
  for (let i = 0; i < mask.length; i++) if (mask[i]) c.fillRect(i % n, (i / n) | 0, 1, 1);
}

// Swaps one mask for another pixel by pixel, in Bayer threshold order.
function dissolve(canvas: HTMLCanvasElement, n: number, from: Mask, to: Mask, ms: number): Promise<void> {
  if (reducedMotion()) {
    paint(canvas, n, to);
    return Promise.resolve();
  }
  const blend: Mask = new Uint8Array(to.length);
  const t0 = performance.now();
  return new Promise((done) => {
    let finished = false;
    const finish = () => {
      if (finished) return;
      finished = true;
      paint(canvas, n, to);
      done();
    };
    const frame = (now: number) => {
      if (finished) return;
      const p = Math.min(1, (now - t0) / ms);
      for (let i = 0; i < blend.length; i++) blend[i] = bayer(i % n, (i / n) | 0) < p ? to[i]! : from[i]!;
      paint(canvas, n, blend);
      if (p < 1) requestAnimationFrame(frame);
      else finish();
    };
    requestAnimationFrame(frame);
    // requestAnimationFrame stops in tabs that aren't painting; finish on time regardless.
    setTimeout(finish, ms + 60);
  });
}

function bitsMask(bytes: Uint8Array, n: number): Mask {
  const m: Mask = new Uint8Array(n * n);
  for (let i = 0; i < m.length; i++) m[i] = (bytes[i >> 3]! >> (7 - (i & 7))) & 1;
  return m;
}

export function bitTile(bytes: Uint8Array, n: number, className: string): HTMLCanvasElement {
  const canvas = document.createElement("canvas");
  canvas.className = className;
  paint(canvas, n, bitsMask(bytes, n));
  return canvas;
}

export type IconKind = "flights" | "hotel" | "food" | "pharmacy" | "return" | "checkout";

function distSeg(px: number, py: number, ax: number, ay: number, bx: number, by: number): number {
  const vx = bx - ax;
  const vy = by - ay;
  const wx = px - ax;
  const wy = py - ay;
  const len2 = vx * vx + vy * vy || 1;
  const t = clamp((wx * vx + wy * vy) / len2);
  return Math.hypot(px - (ax + vx * t), py - (ay + vy * t));
}

function iconShade(kind: IconKind, x: number, y: number): number {
  const halo = clamp(0.24 - Math.hypot(x - 0.5, y - 0.5) * 0.42);
  const grad = 0.72 + (0.5 - y) * 0.35;
  switch (kind) {
    case "flights": {
      const body = distSeg(x, y, 0.24, 0.76, 0.78, 0.22) < 0.07;
      const wings = distSeg(x, y, 0.32, 0.34, 0.68, 0.7) < 0.062;
      const tail = distSeg(x, y, 0.18, 0.62, 0.36, 0.8) < 0.048;
      return body || wings || tail ? grad : halo;
    }
    case "hotel": {
      const inBox = x > 0.22 && x < 0.78 && y > 0.22 && y < 0.84;
      const door = x > 0.42 && x < 0.58 && y > 0.6;
      const winL = x > 0.3 && x < 0.42 && ((y > 0.31 && y < 0.42) || (y > 0.47 && y < 0.56));
      const winR = x > 0.58 && x < 0.7 && ((y > 0.31 && y < 0.42) || (y > 0.47 && y < 0.56));
      const roof = x > 0.16 && x < 0.84 && y > 0.15 && y <= 0.22;
      if (roof) return 0.92;
      if (inBox && !door && !winL && !winR) return clamp(0.45 + (0.84 - y) * 0.65);
      return halo;
    }
    case "food": {
      const dx = (x - 0.5) * 1.15;
      const dy = (y - 0.54) * 1.5;
      const bowl = y >= 0.52 && dx * dx + dy * dy < 0.18;
      const rim = Math.abs(y - 0.51) < 0.035 && Math.abs(x - 0.5) < 0.36;
      const steam1 = Math.abs(x - (0.38 + Math.sin(y * 22) * 0.035)) < 0.032 && y > 0.18 && y < 0.44;
      const steam2 = Math.abs(x - (0.56 + Math.sin(y * 22 + 1.5) * 0.035)) < 0.032 && y > 0.16 && y < 0.42;
      if (rim) return 0.95;
      if (bowl) return clamp(0.55 + (0.8 - y) * 0.7);
      if (steam1 || steam2) return 0.52;
      return halo;
    }
    case "pharmacy": {
      const vBar = Math.abs(x - 0.5) < 0.1 && Math.abs(y - 0.5) < 0.3;
      const hBar = Math.abs(y - 0.5) < 0.1 && Math.abs(x - 0.5) < 0.3;
      const ring = Math.abs(Math.hypot(x - 0.5, y - 0.5) - 0.39) < 0.035;
      if (vBar || hBar) return grad;
      if (ring) return 0.46;
      return halo;
    }
    case "return": {
      const r = Math.hypot(x - 0.5, y - 0.5);
      const angle = Math.atan2(y - 0.5, x - 0.5);
      const arc = Math.abs(r - 0.29) < 0.055 && !(angle > -0.35 && angle < 0.65);
      const headA = distSeg(x, y, 0.74, 0.36, 0.76, 0.18) < 0.045;
      const headB = distSeg(x, y, 0.74, 0.36, 0.57, 0.34) < 0.045;
      if (arc || headA || headB) return grad;
      return halo;
    }
    case "checkout": {
      const card = x > 0.16 && x < 0.84 && y > 0.28 && y < 0.74;
      const stripe = card && y > 0.38 && y < 0.48;
      const chip = x > 0.24 && x < 0.38 && y > 0.54 && y < 0.64;
      if (chip) return 0.96;
      if (stripe) return 0.16;
      if (card) return clamp(0.42 + (x + (1 - y)) * 0.28);
      return halo;
    }
  }
}

export function createIcon(kind: IconKind): HTMLCanvasElement {
  const n = 28;
  const canvas = document.createElement("canvas");
  canvas.className = "errand-icon";
  const mask: Mask = new Uint8Array(n * n);
  for (let y = 0; y < n; y++) {
    for (let x = 0; x < n; x++) {
      mask[y * n + x] = Number(iconShade(kind, (x + 0.5) / n, (y + 0.5) / n) > bayer(x, y));
    }
  }
  paint(canvas, n, mask);
  return canvas;
}

// A coin is a dithered disc. A spent coin keeps only a dotted outline.
const COIN = 15;
type CoinState = "full" | "empty";
const COIN_MASKS: Record<CoinState, Mask> = { full: coinMask("full"), empty: coinMask("empty") };

function coinMask(state: CoinState): Mask {
  const m: Mask = new Uint8Array(COIN * COIN);
  const c = (COIN - 1) / 2;
  for (let y = 0; y < COIN; y++) {
    for (let x = 0; x < COIN; x++) {
      const d = Math.hypot(x - c, y - c) / (COIN / 2 - 0.15);
      if (d > 1) continue;
      const rim = d > 0.82;
      const shade = 0.22 + 0.72 * (1 - d) + ((c - y) / COIN) * 0.55;
      m[y * COIN + x] = state === "full" ? Number(rim || shade > bayer(x, y)) : Number(rim && (x + y) % 2 === 0);
    }
  }
  return m;
}

export interface Coin {
  el: HTMLCanvasElement;
  set(state: CoinState, animate: boolean): Promise<void>;
}

export function createCoin(): Coin {
  const el = document.createElement("canvas");
  el.className = "coin";
  let state: CoinState = "empty";
  paint(el, COIN, COIN_MASKS.empty);
  return {
    el,
    set(next, animate) {
      if (next === state) return Promise.resolve();
      const from = COIN_MASKS[state];
      state = next;
      if (!animate) {
        paint(el, COIN, COIN_MASKS[next]);
        return Promise.resolve();
      }
      return dissolve(el, COIN, from, COIN_MASKS[next], 320);
    },
  };
}
