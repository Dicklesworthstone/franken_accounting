import { escape } from "./layout";

/** The small tag on a figure. `live` runs FrankenAccounting's own code in the page; `example` is a worked example. */
export type Kind = "live" | "example" | "registry";
const KIND: Record<Kind, string> = { live: "Interactive", example: "Worked example", registry: "From the registries" };

/**
 * Where the numbers in a figure come from. Every live figure says which of the project's
 * crates computed what it shows, so that nothing on the page is a mock-up of the engine.
 */
export type Source =
  | "oracle"
  | "money"
  | "canon"
  | "gen"
  | "verify"
  | "tree"
  | "time"
  | "statements"
  | "policy"
  | "palimpsest"
  | "query"
  | "registry"
  | "cli"
  | "transcript";
const SOURCE: Record<Source, [string, string]> = {
  oracle: ["fa-reference", "the independent oracle every kernel is tested against, compiled to WebAssembly"],
  money: ["fa-money", "the production arithmetic, compiled to WebAssembly"],
  canon: ["fa-canon", "the production rule compiler and evaluator, compiled to WebAssembly"],
  gen: ["fa-gen", "the production planted-truth generator, compiled to WebAssembly"],
  verify: ["fa-verify", "the shipping offline verifier binary, unchanged, compiled to WebAssembly"],
  tree: ["fa-verify::tree", "the verifier's own BLAKE3 and Merkle code, compiled to WebAssembly"],
  time: ["fa-time", "the production calendar, business-day and instant-resolution code, compiled to WebAssembly"],
  statements: ["fa-statements", "the production statement, consolidation and regulatory-report crate, compiled to WebAssembly"],
  policy: ["fa-policy", "the production capability, approval and segregation-of-duties laws, compiled to WebAssembly"],
  palimpsest: ["fa-palimpsest", "the production supersession and restatement laws, compiled to WebAssembly"],
  query: ["fa-query", "the production query rewriter, compiled to WebAssembly"],
  registry: ["registries/", "read from the project's checked-in registries when this page was built"],
  cli: ["fa CLI", "recorded from a run of the real fa binary when this page was built, not live in the page"],
  transcript: ["README", "a transcript of the CLI's documented behaviour, not a live run"],
};

export const icon = (name: keyof typeof ICONS) =>
  `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">${ICONS[name]}</svg>`;
export const ICONS = {
  search: '<circle cx="11" cy="11" r="7"/><path d="m20 20-3.6-3.6"/>',
  down: '<path d="M12 5v14M6 13l6 6 6-6"/>',
  right: '<path d="M5 12h14M13 6l6 6-6 6"/>',
  left: '<path d="M19 12H5M11 6l-6 6 6 6"/>',
  out: '<path d="M8 6h10v10M18 6 6 18"/>',
  pause: '<path d="M9 5v14M15 5v14"/>',
  play: '<path d="M8 5.5v13l10.5-6.5z"/>',
  redo: '<path d="M4 12a8 8 0 1 0 2.6-5.9M4 4v5h5"/>',
  menu: '<path d="M4 8h16M4 16h16"/>',
  check: '<path d="m5 12.5 4.5 4.5L19 7.5"/>',
  cross: '<path d="M6 6l12 12M18 6 6 18"/>',
  star: '<path d="m12 3.6 2.6 5.3 5.8.8-4.2 4.1 1 5.8-5.2-2.7-5.2 2.7 1-5.8-4.2-4.1 5.8-.8z"/>',
  journal: '<path d="M4 4h16v16H4zM12 4v16M4 9h16"/>',
  clock: '<circle cx="12" cy="12" r="8"/><path d="M12 7v5l3 2"/>',
  exact: '<path d="M5 7h14M5 12h14M5 17h14M9 4v16M15 4v16"/>',
  proof: '<path d="M12 3 4 6v6c0 4.5 3.4 8 8 9 4.6-1 8-4.5 8-9V6z"/><path d="m8.8 12.2 2.2 2.2 4.4-4.6"/>',
  lantern: '<circle cx="11" cy="11" r="6.5"/><path d="m20 20-4.2-4.2M8 11h6M11 8v6"/>',
  world: '<circle cx="12" cy="12" r="8.5"/><path d="M3.5 12h17M12 3.5c2.6 2.6 2.6 14.4 0 17M12 3.5c-2.6 2.6-2.6 14.4 0 17"/>',
  agent: '<rect x="5" y="7" width="14" height="11" rx="3"/><path d="M12 3v4M9.5 12h.01M14.5 12h.01M9 15h6"/>',
  engine: '<circle cx="12" cy="12" r="3.2"/><path d="M12 3v3M12 18v3M3 12h3M18 12h3M5.6 5.6l2.1 2.1M16.3 16.3l2.1 2.1M18.4 5.6l-2.1 2.1M7.7 16.3l-2.1 2.1"/>',
  lock: '<rect x="5" y="11" width="14" height="9" rx="2"/><path d="M8 11V8a4 4 0 0 1 8 0v3"/>',
  bolt: '<path d="m13 2-7 11h5l-1 9 8-12h-5.5z"/>',
  file: '<path d="M6 3h9l4 4v14H6zM15 3v4h4M9 12h7M9 16h7"/>',
  branch: '<circle cx="6" cy="6" r="2.2"/><circle cx="6" cy="18" r="2.2"/><circle cx="18" cy="9" r="2.2"/><path d="M6 8.2v7.6M18 11.2c0 3-3 4-6.5 4.5"/>',
  flip: '<path d="M4 7h16M4 17h16M8 3 4 7l4 4M16 13l4 4-4 4"/>',
  bank: '<path d="M3 9.5 12 4l9 5.5M5 10.5v7M9.7 10.5v7M14.3 10.5v7M19 10.5v7M3 20h18"/>',
  crane: '<path d="M7 21V4M3 21h8M7 5h13l-3.5 3H7M17 8v5M15.5 13h3L17 16z"/>',
} as const;

/** A heading with one phrase picked out: `There are *no balance rows*.` */
export const title = (s: string) => escape(s).replace(/\*(.+?)\*/g, '<em class="g">$1</em>');

/** Inline copy: `code`, **bold** and [links](url). The text is ours, and is escaped all the same. */
export const copy = (s: string) =>
  escape(s)
    .replace(/`(.+?)`/g, "<code>$1</code>")
    .replace(/\*\*(.+?)\*\*/g, "<strong>$1</strong>")
    .replace(/\[(.+?)\]\((.+?)\)/g, (_, text, to) => `<a class="txt" href="${to}">${text}</a>`);

export interface Chapter {
  id: string;
  number: string;
  label: string;
  short: string;
  icon: keyof typeof ICONS;
  colour: string;
  title: string;
  thesis: string;
  sections: [id: string, label: string][];
  /** One plain sentence for search results and link previews of the chapter's own page, `/<id>/`. */
  blurb?: string;
  /** The chapter's share image, rendered by `bun src/share.ts`. */
  card?: Card;
}

/**
 * A share image (1200x630, and 1200x600 for X): the chapter's headline beside a photograph of one
 * of its live figures, taken in a real browser after `steps` have run against the built page.
 */
export interface Card {
  /** The `data-fig` name of the figure to photograph. */
  figure: string;
  /** A selector inside the figure to crop to; the whole figure body when absent. */
  crop?: string;
  /** Run in order inside the figure before the photograph. Selectors are scoped to the figure. */
  steps?: CardStep[];
  /** The card's headline, `*emphasis*` as in titles; the chapter title when absent. */
  headline?: string;
  /** One short, factual line under the headline. */
  line: string;
  /** Up to three short chips along the bottom, such as the crates the figure runs. */
  facts?: string[];
}
export type CardStep =
  | { click: string }
  | { fill: [selector: string, text: string] }
  | { select: [selector: string, value: string] }
  | { wait: number }
  | { eval: string };

export const chapterOpen = (c: Chapter) => `
<div class="chapter" data-chapter="${c.id}" style="--chapter:${c.colour}">
<section class="opener" aria-labelledby="${c.id}-title"><div class="wrap" id="${c.id}" data-num="${c.number}"><div class="reveal">
<p class="kick"><span class="joint on" aria-hidden="true"></span><span class="num">${c.number}</span>${escape(c.label)}</p>
<h2 class="d2" id="${c.id}-title">${title(c.title)}</h2><p class="lede">${copy(c.thesis)}</p>
<ul class="opener-index">${c.sections.map(([id, label]) => `<li><a href="#${id}">${escape(label)}</a></li>`).join("")}</ul>
<p class="opener-link"><a href="/${c.id}/" title="A link to this chapter, with its own preview card">frankenaccounting.com/${c.id}/</a></p></div></div></section>`;
export const chapterClose = "</div>";

export function section(o: {
  id: string;
  eyebrow: string;
  title: string;
  kicker?: string;
  /** A link into the plan or README: what the link says, and where it goes. */
  more?: [text: string, href: string];
  body: string;
  layout?: "wide" | "split";
}) {
  const head = `<p class="kick small"><span class="joint on" aria-hidden="true"></span>${escape(o.eyebrow)}</p><h3 class="d3" id="${o.id}-title">${title(o.title)}</h3>`;
  const more = o.more ? `<a class="more" href="${o.more[1]}">${escape(o.more[0])}${icon("right")}</a>` : "";
  const kicker = o.kicker ? `<p class="kicker">${copy(o.kicker)}</p>` : "";
  return o.layout === "split"
    ? `<section class="sec split" id="${o.id}" aria-labelledby="${o.id}-title"><div class="wrap split-grid"><div class="sec-head reveal">${head}${kicker}${more}</div><div class="sec-body">${o.body}</div></div></section>`
    : `<section class="sec" id="${o.id}" aria-labelledby="${o.id}-title"><div class="wrap"><div class="sec-head wide reveal"><div>${head}${kicker}</div>${more}</div><div class="sec-body">${o.body}</div></div></section>`;
}

/** A figure: one line that says what to do with it, the thing itself, where its numbers come from, and a footnote where one helps. */
export function figure(o: {
  name: string;
  todo: string;
  kind?: Kind;
  /** Which crates compute what the figure shows. */
  source?: Source[];
  note?: string;
  body: string;
  className?: string;
  /** Height kept free until the script has drawn it: phone, tablet, desktop. */
  room?: [number, number, number];
}) {
  const room = o.room ? ` style="--hp:${o.room[0]}px;--ht:${o.room[1]}px;--hd:${o.room[2]}px"` : "";
  const sources = (o.source ?? [])
    .map((s) => `<span class="src" title="${escape(SOURCE[s][1])}"><i></i>${escape(SOURCE[s][0])}</span>`)
    .join("");
  return `<figure class="fig reveal ${o.className ?? ""}" id="fig-${o.name}" data-fig="${o.name}">
<header class="fig-head"><p class="todo">${escape(o.todo)}</p><div class="fig-tags">${sources}${o.kind ? `<span class="tagged ${o.kind}">${KIND[o.kind]}</span>` : ""}</div></header>
<div class="fig-body"${room}>${o.body}</div>${o.note ? `
<figcaption class="fig-foot">${copy(o.note)}</figcaption>` : ""}</figure>`;
}

export const seg = (name: string, label: string, options: [value: string, text: string][], on: string) =>
  `<div class="seg" role="group" aria-label="${escape(label)}" data-seg="${name}">${options
    .map(([v, text]) => `<button type="button" data-v="${v}" aria-pressed="${v === on}">${escape(text)}</button>`)
    .join("")}</div>`;

export const range = (name: string, label: string, min: number, max: number, step: number, value: number, shown: string) =>
  `<label class="range" data-range="${name}"><span><b>${escape(label)}</b><output aria-live="off">${escape(shown)}</output></span><input type="range" aria-label="${escape(label)}" min="${min}" max="${max}" step="${step}" value="${value}" style="--p:${((value - min) / (max - min)) * 100}%"></label>`;

export const toggle = (name: string, label: string, on = false) =>
  `<button type="button" class="toggle" data-toggle="${name}" aria-pressed="${on}"><i></i>${escape(label)}</button>`;

export const read = (name: string, label: string, value: string, note = "") =>
  `<div class="read" data-read="${name}"><small>${escape(label)}</small><b>${escape(value)}</b><span>${escape(note)}</span></div>`;

/** Embeds data for a figure's script in its markup, so the figure needs no second request. */
export const embed = (name: string, data: unknown) =>
  `<script type="application/json" data-embed="${name}">${JSON.stringify(data).replaceAll("<", "\\u003c")}</script>`;

/** A status chip: what runs today, and what the plan still has to land. */
export const status = (kind: "today" | "target" | "design", text?: string) =>
  `<span class="status ${kind}">${escape(text ?? { today: "Runs today", target: "Target", design: "In design" }[kind])}</span>`;

const ONES = "zero one two three four five six seven eight nine ten eleven twelve thirteen fourteen fifteen sixteen seventeen eighteen nineteen".split(" ");
const TENS = "twenty thirty forty fifty sixty seventy eighty ninety".split(" ");
export function spell(n: number, capital = false) {
  const s = n < 20 ? ONES[n]! : n < 100 ? `${TENS[Math.floor(n / 10) - 2]}${n % 10 ? `-${ONES[n % 10]}` : ""}` : String(n);
  return capital ? s[0]!.toUpperCase() + s.slice(1) : s;
}
export const grouped = (n: number) => n.toLocaleString("en-US");
