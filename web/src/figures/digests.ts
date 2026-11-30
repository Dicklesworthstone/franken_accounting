/**
 * Cross-platform determinism, all at once: the 56 fa-gen scenario books (7 scenarios, seeds 7 and 8,
 * scales 1 to 4) generated in this tab by one `proof.digests` call, each digest set beside the one a
 * native release build printed. Two stripes per book, one per digest, one band per byte.
 */
import { call } from "../client/engine";
import { $, embedded, esc, reduced, sleep } from "./lib";

interface Book {
  scenario: string;
  seed: number;
  scale: number;
  entries: number;
  legs: number;
  digest: string;
}
interface Data {
  native: Record<string, string>;
  scenarios: [string, string][];
}

const SEEDS = [7, 8];
const SCALES = [1, 2, 3, 4];

/** A digest as 32 bands, each byte's value as a hue. */
const stripe = (hex: string, cls: string) =>
  `<span class="dg-st ${cls}">${(hex.match(/../g) ?? [])
    .map((b) => {
      const v = parseInt(b, 16);
      return `<i style="background:hsl(${Math.round((v / 256) * 360)} 70% ${46 + (v % 4) * 6}%)"></i>`;
    })
    .join("")}</span>`;

export default async function (root: HTMLElement) {
  const data = embedded<Data>(root, "digests");
  const grid = $(root, "[data-grid]");
  const sum = $(root, "[data-sum]");
  const runBtn = $<HTMLButtonElement>(root, "[data-run]");
  const cols = SEEDS.flatMap((seed) => SCALES.map((scale) => [seed, scale] as const));

  const cell = (name: string, seed: number, scale: number, book?: Book) => {
    const k = `${name}/${seed}/${scale}`;
    const nat = data.native[k] ?? "";
    const same = book ? book.digest === nat : undefined;
    return `<div class="dg-c${same === true ? " ok" : same === false ? " bad" : ""}" title="${esc(`${k}\nnative ${nat}${book ? `\nthis tab ${book.digest}\n${book.entries} entries, ${book.legs} legs` : ""}`)}">${stripe(nat, "nat")}${book ? stripe(book.digest, "wasm") : `<span class="dg-st wasm empty"></span>`}<b>${same === true ? "=" : same === false ? "≠" : ""}</b></div>`;
  };
  const draw = (books?: Map<string, Book>) => {
    grid.innerHTML =
      `<div class="dg-h"></div>${cols.map(([seed, scale]) => `<div class="dg-h"><span class="l">seed </span>${seed} · ×${scale}</div>`).join("")}` +
      data.scenarios
        .map(([name, label]) => `<div class="dg-r">${esc(label)}</div>${cols.map(([seed, scale]) => cell(name, seed, scale, books?.get(`${name}/${seed}/${scale}`))).join("")}`)
        .join("");
  };
  draw();

  runBtn.addEventListener("click", async () => {
    runBtn.disabled = true;
    sum.textContent = "Generating…";
    try {
      const runs = data.scenarios.flatMap(([name]) => cols.map(([seed, scale]) => [name, seed, scale]));
      const reply = await call("proof.digests", { runs });
      if (!reply.ok) throw Error(reply.error);
      const list = reply.books as Book[];
      // Results come back in request order; key them by the request's own scenario name.
      const books = new Map<string, Book>();
      list.forEach((b, i) => {
        const [name, seed, scale] = runs[i] as [string, number, number];
        books.set(`${name}/${seed}/${scale}`, b);
      });
      // Reveal row by row, so the eye can follow the comparison.
      const partial = new Map<string, Book>();
      for (const [name] of data.scenarios) {
        for (const [seed, scale] of cols) partial.set(`${name}/${seed}/${scale}`, books.get(`${name}/${seed}/${scale}`)!);
        draw(partial);
        if (!reduced) await sleep(90);
      }
      const equal = [...books.entries()].filter(([k, b]) => data.native[k] === b.digest).length;
      const entries = list.reduce((t, b) => t + b.entries, 0);
      const legs = list.reduce((t, b) => t + b.legs, 0);
      sum.innerHTML = `<b class="${equal === list.length ? "ok-text" : "no-text"}">${equal} of ${list.length}</b> digests equal the native build’s · ${entries.toLocaleString("en-US")} entries and ${legs.toLocaleString("en-US")} legs generated in ${reply.ms.toFixed(0)} ms in this tab`;
    } catch (error) {
      sum.innerHTML = `<span class="no-text">${esc(String(error))}</span>`;
    } finally {
      runBtn.disabled = false;
    }
  });
}
