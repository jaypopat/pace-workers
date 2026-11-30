const BAYER_8 = [
  0, 32, 8, 40, 2, 34, 10, 42, 48, 16, 56, 24, 50, 18, 58, 26, 12, 44, 4, 36, 14, 46, 6, 38, 60, 28, 52, 20, 62, 30, 54,
  22, 3, 35, 11, 43, 1, 33, 9, 41, 51, 19, 59, 27, 49, 17, 57, 25, 15, 47, 7, 39, 13, 45, 5, 37, 63, 31, 55, 23, 61, 29,
  53, 21,
];
const bayer = (x: number, y: number) => (BAYER_8[(y & 7) * 8 + (x & 7)]! + 0.5) / 64;
const ink = () => getComputedStyle(document.documentElement).getPropertyValue("--ink").trim();
const reducedMotion = () => matchMedia("(prefers-reduced-motion: reduce)").matches;

function context2d(canvas: HTMLCanvasElement, opts?: CanvasRenderingContext2DSettings): CanvasRenderingContext2D {
  const ctx = canvas.getContext("2d", opts);
  if (!ctx) throw new Error("2d canvas unavailable");
  return ctx;
}

export interface DitherNumber {
  set(text: string, instant?: boolean): void;
  redraw(): void;
}

// A numeral rendered through an 8x8 Bayer threshold; changes dissolve pixel by pixel in threshold order.
export function ditherNumber(canvas: HTMLCanvasElement, cols = 88, rows = 44): DitherNumber {
  const off = document.createElement("canvas");
  off.width = cols;
  off.height = rows;
  const o = context2d(off, { willReadFrequently: true });
  let current = new Uint8Array(cols * rows);
  let frame = 0;

  function mask(text: string): Uint8Array<ArrayBuffer> {
    o.clearRect(0, 0, cols, rows);
    const fade = o.createLinearGradient(0, 0, 0, rows);
    fade.addColorStop(0, "rgba(0,0,0,1)");
    fade.addColorStop(1, "rgba(0,0,0,.3)");
    o.fillStyle = fade;
    o.font = `800 ${Math.round(rows * 0.92)}px "Martian Mono", monospace`;
    o.textAlign = "center";
    o.textBaseline = "middle";
    o.fillText(text, cols / 2, rows / 2 + 1);
    const alpha = o.getImageData(0, 0, cols, rows).data;
    const m = new Uint8Array(cols * rows);
    for (let i = 0; i < m.length; i++) m[i] = alpha[i * 4 + 3]! / 255 > bayer(i % cols, (i / cols) | 0) ? 1 : 0;
    return m;
  }

  function draw(m: Uint8Array) {
    const maxWidth = Number(canvas.dataset.max ?? Infinity);
    const width = Math.min(canvas.parentElement?.clientWidth || 300, maxWidth);
    const dpr = devicePixelRatio || 1;
    const s = Math.max(1, Math.floor((width * dpr) / cols));
    canvas.width = cols * s;
    canvas.height = rows * s;
    canvas.style.width = `${(cols * s) / dpr}px`;
    canvas.style.height = `${(rows * s) / dpr}px`;
    const c = context2d(canvas);
    c.fillStyle = ink();
    const gap = s >= 4 ? 1 : 0;
    for (let i = 0; i < m.length; i++) if (m[i]) c.fillRect((i % cols) * s, ((i / cols) | 0) * s, s - gap, s - gap);
  }

  return {
    set(text, instant = false) {
      const next = mask(text);
      const prev = current;
      current = next;
      cancelAnimationFrame(frame);
      if (instant || reducedMotion()) return draw(next);
      const t0 = performance.now();
      const blend = new Uint8Array(next.length);
      const step = (now: number) => {
        const p = Math.min(1, (now - t0) / 300);
        for (let i = 0; i < blend.length; i++) blend[i] = bayer(i % cols, (i / cols) | 0) < p ? next[i]! : prev[i]!;
        draw(blend);
        if (p < 1) frame = requestAnimationFrame(step);
      };
      frame = requestAnimationFrame(step);
    },
    redraw: () => draw(current),
  };
}

// 32 nullifier bytes as a 16x16 bitmap.
export function nullifierTile(bytes: Uint8Array, opts: { hit?: boolean; retired?: boolean } = {}): HTMLElement {
  const tile = document.createElement("div");
  tile.className = "tile";
  tile.classList.toggle("hit", !!opts.hit);
  tile.classList.toggle("dead", !!opts.retired);
  tile.title = `nullifier ${Array.from(bytes.subarray(0, 6), (b) => b.toString(16).padStart(2, "0")).join("")}…`;
  const canvas = document.createElement("canvas");
  canvas.width = canvas.height = 16;
  const c = context2d(canvas);
  c.fillStyle = ink();
  for (let i = 0; i < 256; i++) if ((bytes[i >> 3]! >> (7 - (i & 7))) & 1) c.fillRect(i % 16, (i / 16) | 0, 1, 1);
  tile.append(canvas);
  return tile;
}
