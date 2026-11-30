type Mask = Uint8Array<ArrayBuffer>;

const BAYER_8 = [
  0, 32, 8, 40, 2, 34, 10, 42, 48, 16, 56, 24, 50, 18, 58, 26, 12, 44, 4, 36, 14, 46, 6, 38, 60, 28, 52, 20, 62, 30, 54,
  22, 3, 35, 11, 43, 1, 33, 9, 41, 51, 19, 59, 27, 49, 17, 57, 25, 15, 47, 7, 39, 13, 45, 5, 37, 63, 31, 55, 23, 61, 29,
  53, 21,
];
const bayer = (x: number, y: number) => (BAYER_8[(y & 7) * 8 + (x & 7)]! + 0.5) / 64;
const ink = () => getComputedStyle(document.documentElement).getPropertyValue("--ink").trim();
export const reducedMotion = () => matchMedia("(prefers-reduced-motion: reduce)").matches;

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

export function revealTile(canvas: HTMLCanvasElement, bytes: Uint8Array, n: number): Promise<void> {
  return dissolve(canvas, n, new Uint8Array(n * n), bitsMask(bytes, n), 420);
}

export const xorBytes = (a: Uint8Array, b: Uint8Array) => a.map((x, i) => x ^ b[i]!);
export const popcount = (bytes: Uint8Array) => bytes.reduce((sum, x) => sum + x.toString(2).replaceAll("0", "").length, 0);

// A coin is a dithered disc. A spent coin keeps only a dotted outline.
const COIN = 13;
type CoinState = "full" | "empty";
const COIN_MASKS: Record<CoinState, Mask> = { full: coinMask("full"), empty: coinMask("empty") };

function coinMask(state: CoinState): Mask {
  const m: Mask = new Uint8Array(COIN * COIN);
  const c = (COIN - 1) / 2;
  for (let y = 0; y < COIN; y++) {
    for (let x = 0; x < COIN; x++) {
      const d = Math.hypot(x - c, y - c) / (COIN / 2 - 0.2);
      if (d > 1) continue;
      const rim = d > 0.8;
      const shade = 0.25 + 0.75 * (1 - d) + ((c - y) / COIN) * 0.6;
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
      return dissolve(el, COIN, from, COIN_MASKS[next], 360);
    },
  };
}
