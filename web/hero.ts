import { bitTile, reducedMotion } from "./dither.ts";

const PATHS = ["/flights?to=LIS", "/hotels?city=LIS", "/search?q=ferry", "/flights?to=OPO", "/cart", "/checkout"];
const VISIBLE = 5;
const hex = (b: Uint8Array) => Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");

function line(path: string, ...id: Node[]): HTMLLIElement {
  const li = document.createElement("li");
  const p = document.createElement("span");
  p.className = "path";
  p.textContent = `GET ${path}`;
  li.append(p, ...id);
  return li;
}

function span(className: string, text: string): HTMLSpanElement {
  const s = document.createElement("span");
  s.className = className;
  s.textContent = text;
  return s;
}

// Two request logs side by side: one where every request carries the same key, one where each carries fresh noise.
export function startStreams(keyLog: HTMLElement, moleLog: HTMLElement) {
  let n = 0;
  const push = (animate: boolean) => {
    const path = PATHS[n++ % PATHS.length]!;
    const noise = crypto.getRandomValues(new Uint8Array(8));
    const pairs: [HTMLElement, HTMLLIElement][] = [
      [keyLog, line(path, span("id same", "key agt_7f3a9c"))],
      [moleLog, line(path, bitTile(noise, 8, "mini"), span("id", `${hex(noise.subarray(0, 3))}…`))],
    ];
    for (const [log, li] of pairs) {
      if (animate) li.classList.add("enter");
      log.prepend(li);
      while (log.children.length > VISIBLE) log.lastElementChild!.remove();
    }
  };
  for (let i = 0; i < VISIBLE; i++) push(false);
  if (reducedMotion()) return;
  setInterval(() => {
    if (!document.hidden) push(true);
  }, 1600);
}
