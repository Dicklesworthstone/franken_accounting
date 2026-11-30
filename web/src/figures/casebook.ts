/**
 * The planted-truth casebook: fa-gen writes a synthetic book with labelled schemes from a seed, and
 * fa-reference's Lantern oracle runs thirteen procedures over it, all in this tab. The matrix puts
 * the procedures down the side and the entries across in date order; a lit cell is a citation.
 */
import { call, money, type Reply } from "../client/engine";
import { $, embedded, esc, onWidth, seg } from "./lib";

interface Entry {
  key: string;
  date: string;
  doc_date?: string;
  period: string;
  class: string;
  desc: string;
  party?: string;
  self_approved: boolean;
  after_close: boolean;
  legs: { a: string; s: "D" | "C"; m: string }[];
  ids: string[];
}
interface Fact {
  id: string;
  kind: string;
  rationale: string;
  flagged: boolean;
  procedures: string[];
  entries: number[];
}
interface Book extends Reply {
  slug: string;
  title: string;
  summary: string;
  fiscal_year: number;
  corpus_digest: string;
  accounts: { code: string; name: string; type: number }[];
  parties: { code: string; name: string; role: string }[];
  entries: Entry[];
  findings: { procedure: string; entries: number[] }[];
  sequence_gaps: { series: string; missing: number }[];
  benford: { counts: number[]; mad_1e9: string };
  planted: Fact[];
}
interface Proc {
  summary: string;
  evidence: string;
  calibrated: boolean;
}

const MONTHS = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
const BENFORD = Array.from({ length: 9 }, (_, i) => Math.log10(1 + 1 / (i + 1)));
const human = (s: string) => {
  const t = s.replaceAll("_", " ").replaceAll("-", " ");
  return t[0]!.toUpperCase() + t.slice(1);
};
const big = (e: Entry) => e.legs.reduce((n, l) => (BigInt(l.m) > n ? BigInt(l.m) : n), 0n);

export default async function (root: HTMLElement) {
  const { procs, benfordMin } = embedded<{ procs: Record<string, Proc>; benfordMin: number }>(root, "casebook");
  const rows = Object.keys(procs).filter((id) => id !== "benford.first_digit");
  const head = $(root, "[data-head]");
  const matrix = $(root, "[data-matrix]");
  const entryEl = $(root, "[data-entry]");
  const benfordEl = $(root, "[data-benford]");
  const factsEl = $(root, "[data-facts]");
  const keyBtn = $<HTMLButtonElement>(root, "[data-answer]");
  const seedIn = $<HTMLInputElement>(root, "[data-seed]");
  let scheme = "ponzi";
  let scale = 1;
  let book: Book | undefined;
  let order: number[] = [];
  let hits = new Map<number, string[]>();
  let planted = new Map<number, string[]>();
  let showKey = false;
  let pinned = -1;
  let hoverRow = -1;
  let request = 0;
  // Wide: procedure names in a column at the left. Compact (a phone): each name above its own strip.
  let compact = false;
  let VW = 1100;
  let LABEL = 214;
  let RIGHT = 40;
  let BAND = 74;
  let ROW = 19;

  const accountName = (code: string) => book?.accounts.find((a) => a.code === code)?.name ?? code;
  const partyName = (code?: string) => (code ? (book?.parties.find((p) => p.code === code)?.name ?? code) : "");

  const drawMatrix = () => {
    if (!book) return;
    compact = matrix.clientWidth < 760;
    [VW, LABEL, RIGHT, BAND, ROW] = compact ? [Math.max(300, matrix.clientWidth - 12), 0, 26, 56, 31] : [1100, 214, 40, 74, 19];
    const n = order.length;
    const colW = (VW - LABEL - RIGHT) / n;
    const top = BAND + 10;
    const H = top + rows.length * ROW + 30;
    const amounts = book.entries.map((e) => Number(big(e)) / 100);
    const maxLog = Math.log10(Math.max(...amounts, 10));
    let s = `<svg viewBox="0 0 ${VW} ${H}" class="case-svg" role="img" aria-label="${rows.length} procedures down the side, ${n} entries across in date order; lit cells are entries a procedure flagged.">`;
    // Row guides and labels.
    rows.forEach((id, r) => {
      const y = top + r * ROW;
      const count = book!.findings.find((f) => f.procedure === id)?.entries.length ?? 0;
      s += `<rect class="rowbg${r === hoverRow ? " on" : ""}" x="0" y="${y}" width="${VW}" height="${ROW}" data-row="${r}"/>`;
      const ty = compact ? y + 11 : y + ROW / 2 + 4;
      s += compact
        ? `<text class="plabel${count ? " hit" : ""}" x="2" y="${ty}">${esc(id)}</text>`
        : `<text class="plabel${count ? " hit" : ""}" x="${LABEL - 12}" y="${ty}" text-anchor="end">${esc(id)}</text>`;
      s += `<text class="pcount${count ? " hit" : ""}" x="${VW - 4}" y="${compact ? y + 25 : ty}" text-anchor="end">${count}</text>`;
    });
    // Planted columns, when the key is open.
    if (showKey)
      order.forEach((i, c) => {
        if (!planted.has(i)) return;
        const x = LABEL + c * colW;
        s += `<rect class="plant" x="${x - 1}" y="2" width="${colW + 2}" height="${top + rows.length * ROW - 2}" rx="3"/>`;
      });
    // Amount band: one bar per entry, log scale.
    order.forEach((i, c) => {
      const x = LABEL + c * colW;
      const h = Math.max(2, (Math.log10(Math.max(amounts[i]!, 1)) / maxLog) * (BAND - 8));
      const flagged = hits.has(i);
      s += `<rect class="amt${flagged ? " hit" : ""}" x="${x + colW * 0.15}" y="${BAND - h}" width="${Math.max(colW * 0.7, 1)}" height="${h}" rx="1"/>`;
    });
    s += compact
      ? `<text class="axis" x="2" y="10">largest leg, log scale</text>`
      : `<text class="axis" x="${LABEL - 12}" y="14" text-anchor="end">largest leg, log scale</text>`;
    // Cells.
    rows.forEach((id, r) => {
      const y = top + r * ROW;
      for (const i of book!.findings.find((f) => f.procedure === id)?.entries ?? []) {
        const c = order.indexOf(i);
        const x = LABEL + c * colW;
        s += `<rect class="cell" x="${x + Math.min(1, colW * 0.12)}" y="${compact ? y + 16 : y + 3}" width="${Math.max(colW - Math.min(2, colW * 0.24), 1.5)}" height="${compact ? 12 : ROW - 6}" rx="2"/>`;
      }
    });
    // Month ticks at the first entry of each month.
    let last = "";
    order.forEach((i, c) => {
      const month = book!.entries[i]!.date.slice(5, 7);
      if (month === last) return;
      last = month;
      const x = LABEL + c * colW;
      s += `<line class="tick" x1="${x}" x2="${x}" y1="${top + rows.length * ROW}" y2="${top + rows.length * ROW + 6}"/><text class="axis" x="${x + 2}" y="${top + rows.length * ROW + 20}">${MONTHS[Number(month) - 1]}</text>`;
    });
    // Pinned column.
    if (pinned >= 0) {
      const c = order.indexOf(pinned);
      s += `<rect class="pin" x="${LABEL + c * colW - 1.5}" y="1" width="${colW + 3}" height="${top + rows.length * ROW}" rx="3"/>`;
    }
    s += `<rect class="hover" data-hover x="0" y="1" width="0" height="${top + rows.length * ROW}" rx="3"/>`;
    s += "</svg>";
    matrix.innerHTML = s;
  };

  const drawEntry = (i: number) => {
    if (!book) return;
    if (i < 0) {
      entryEl.innerHTML = `<p class="micro">Entry</p><p class="case-hint">Hover a column to read its entry. Click to keep it here.</p>`;
      return;
    }
    const e = book.entries[i]!;
    const by = hits.get(i) ?? [];
    const facts = showKey ? (planted.get(i) ?? []) : [];
    const flags = [e.self_approved ? "self-approved" : "", e.after_close ? "recorded after SoftClose" : "", e.doc_date && e.doc_date !== e.date ? `document dated ${e.doc_date}` : ""].filter(Boolean);
    entryEl.innerHTML = `<p class="micro">Entry ${i + 1} · ${esc(e.key)}</p>
<p class="case-desc">${esc(e.desc) || "<i>no description</i>"}</p>
<p class="case-meta">${esc(e.date)} · ${esc(e.period)} · ${esc(e.class)}${e.party ? ` · ${esc(partyName(e.party))}` : ""}${e.ids.length ? ` · ${e.ids.map(esc).join(", ")}` : ""}</p>
<table class="data case-legs"><tbody>${e.legs
      .map(
        (l) =>
          `<tr><td class="${l.s === "D" ? "dr-text" : "cr-text"}">${l.s === "D" ? "Dr" : "Cr"}</td><td>${esc(l.a)} ${esc(accountName(l.a))}</td><td class="r">${money(l.m)}</td></tr>`,
      )
      .join("")}</tbody></table>
${flags.length ? `<p class="case-flags">${flags.map((f) => `<span>${esc(f)}</span>`).join("")}</p>` : ""}
<p class="case-by">${by.length ? `Cited by ${by.map((p) => `<code class="k">${esc(p)}</code>`).join(" ")}` : `<span class="quiet">No procedure cites this entry.</span>`}</p>
${facts.length ? `<p class="case-fact">Planted: ${facts.map(esc).join(", ")}</p>` : ""}`;
  };

  const drawRow = (r: number) => {
    const id = rows[r]!;
    const p = procs[id]!;
    const count = book?.findings.find((f) => f.procedure === id)?.entries.length ?? 0;
    entryEl.innerHTML = `<p class="micro">Procedure · ${esc(p.evidence)}${p.calibrated ? " · calibrated" : " · uncalibrated"}</p>
<p class="case-desc"><code class="k">${esc(id)}</code></p><p class="case-proc">${esc(p.summary)}</p>
<p class="case-by">${count ? `Cites ${count} ${count === 1 ? "entry" : "entries"} in this book.` : `<span class="quiet">Cites nothing in this book.</span>`} At its registered defaults.</p>`;
  };

  const drawBenford = () => {
    if (!book) return;
    const counts = book.benford.counts;
    const n = counts.reduce((a, b) => a + b, 0);
    const mad = Number(book.benford.mad_1e9) / 1e9;
    const W = 420;
    const H = 170;
    const bw = (W - 30) / 9;
    const max = Math.max(...counts.map((c) => c / (n || 1)), BENFORD[0]!) * 1.1;
    const y = (v: number) => H - 22 - (v / max) * (H - 36);
    let s = `<svg viewBox="0 0 ${W} ${H}" class="case-benford-svg" role="img" aria-label="First-digit shares against Benford's law.">`;
    counts.forEach((c, d) => {
      const x = 26 + d * bw;
      const v = c / (n || 1);
      s += `<rect class="obs" x="${x + bw * 0.18}" y="${y(v)}" width="${bw * 0.64}" height="${H - 22 - y(v)}" rx="2"/><text class="axis" x="${x + bw / 2}" y="${H - 6}" text-anchor="middle">${d + 1}</text>`;
    });
    const pts = BENFORD.map((v, d) => `${26 + d * bw + bw / 2},${y(v)}`);
    s += `<polyline class="exp" points="${pts.join(" ")}"/>${BENFORD.map((v, d) => `<circle class="expd" cx="${26 + d * bw + bw / 2}" cy="${y(v)}" r="3"/>`).join("")}`;
    s += "</svg>";
    const claimed = n >= benfordMin;
    const band = mad <= 0.006 ? "close conformity" : mad <= 0.012 ? "acceptable" : mad <= 0.015 ? "marginal" : "nonconformity";
    benfordEl.innerHTML = `<p class="micro">benford.first_digit · debit legs</p>${s}
<p class="case-legend"><span><i class="case-lg-obs"></i>this book</span><span><i class="case-lg-exp"></i>Benford</span></p>
<p class="case-mad">MAD <b>${mad.toFixed(4)}</b> over <b>${n}</b> legs. ${claimed ? `Nigrini range: ${band}.` : `<span class="nc">No conformity claimed: under ${benfordMin} legs, the registered minimum.</span>`}</p>`;
  };

  const drawFacts = () => {
    if (!book) return;
    const flaggedEntries = new Set(hits.keys());
    const outside = [...flaggedEntries].filter((i) => !planted.has(i)).length;
    const caught = book.planted.filter((f) => f.flagged).length;
    const gaps = book.sequence_gaps.length
      ? `<p class="case-gaps">Sequence gaps: ${book.sequence_gaps.map((g) => `${esc(g.series)} is missing ${g.missing} number${g.missing === 1 ? "" : "s"}`).join("; ")}. The gap names missing numbers; the cited entries are the two either side.</p>`
      : "";
    factsEl.innerHTML = book.planted.length
      ? `<p class="case-score"><b>${caught} of ${book.planted.length}</b> planted facts flagged by a procedure the label names · <b>${outside}</b> flagged ${outside === 1 ? "entry" : "entries"} outside the key</p>
<ol>${book.planted
          .map(
            (f) =>
              `<li class="${f.flagged ? "ok" : "no"}"><p class="case-fhead"><b>${esc(f.id)}</b><span>${esc(human(f.kind))}</span><em>${f.flagged ? "flagged" : "missed"}</em></p><p class="case-frat">${esc(f.rationale)}</p><p class="case-fby">${f.procedures
                .map((p) => `<code class="k${(book!.findings.find((x) => x.procedure === p)?.entries.length ?? 0) ? " lit" : ""}">${esc(p)}</code>`)
                .join(" ")} <span class="case-fent">${f.entries.map((i) => `<button type="button" data-pin="${i}">entry ${i + 1}</button>`).join(" ")}</span></p></li>`,
          )
          .join("")}</ol>${gaps}`
      : `<p class="case-score">The control book: <b>nothing is planted</b>, and <b>${flaggedEntries.size}</b> entries are flagged.</p>${gaps}`;
  };

  const drawHead = () => {
    if (!book) return;
    const flagged = hits.size;
    const fired = book.findings.filter((f) => f.entries.length).length;
    head.innerHTML = `<p class="case-title">${esc(book.title)} <span class="fx-synthetic">Synthetic</span></p><p class="case-summary">${esc(book.summary)}</p>
<p class="case-stats"><span><b>${book.entries.length}</b> entries</span><span><b>${book.accounts.length}</b> accounts</span><span><b>${flagged}</b> flagged by <b>${fired}</b> procedures</span><span>FY${book.fiscal_year}</span><span title="BLAKE3 digest of the generated corpus: the same scheme, seed and scale always give the same book">digest <code>${book.corpus_digest.slice(0, 16)}</code></span><span>written and examined in <b>${book.ms.toFixed(1)} ms</b> in this tab</span></p>`;
  };

  const drawAll = () => {
    drawHead();
    drawMatrix();
    drawEntry(pinned);
    drawBenford();
    drawFacts();
  };

  const generate = async () => {
    const mine = ++request;
    const seed = Math.max(0, Math.min(4294967295, Math.floor(Number(seedIn.value) || 0)));
    seedIn.value = String(seed);
    root.classList.add("busy");
    const t0 = performance.now();
    const reply = (await call("scenario", { name: scheme, seed, scale })) as Book;
    reply.ms = performance.now() - t0;
    if (mine !== request) return;
    root.classList.remove("busy");
    if (!reply.ok) {
      head.innerHTML = `<p class="case-title no-text">${esc(reply.error ?? "The generator refused.")}</p>`;
      return;
    }
    book = reply;
    order = book.entries.map((_, i) => i).sort((a, b) => book!.entries[a]!.date.localeCompare(book!.entries[b]!.date) || a - b);
    hits = new Map();
    for (const f of book.findings) for (const i of f.entries) hits.set(i, [...(hits.get(i) ?? []), f.procedure]);
    planted = new Map();
    for (const f of book.planted) for (const i of f.entries) planted.set(i, [...(planted.get(i) ?? []), f.id]);
    pinned = order.find((i) => hits.has(i)) ?? order[0] ?? -1;
    drawAll();
  };

  // Pointer: a column reads its entry, a row label reads its procedure.
  const locate = (event: PointerEvent | MouseEvent) => {
    const svg = matrix.querySelector("svg");
    if (!svg || !book) return { c: -1, r: -1 };
    const box = svg.getBoundingClientRect();
    const scaleX = VW / box.width;
    const x = (event.clientX - box.left) * scaleX;
    const y = (event.clientY - box.top) * scaleX;
    const colW = (VW - LABEL - RIGHT) / order.length;
    const top = BAND + 10;
    const c = x >= LABEL && x < VW - RIGHT ? Math.floor((x - LABEL) / colW) : -1;
    const r = y >= top && y < top + rows.length * ROW ? Math.floor((y - top) / ROW) : -1;
    return { c, r, x, colW };
  };
  matrix.addEventListener("pointermove", (event) => {
    const { c, r, colW } = locate(event);
    const hover = matrix.querySelector<SVGRectElement>("[data-hover]");
    if (c >= 0 && hover && colW) {
      hover.setAttribute("x", String(LABEL + c * colW - 1));
      hover.setAttribute("width", String(colW + 2));
      drawEntry(order[c]!);
    } else if (r >= 0) {
      hover?.setAttribute("width", "0");
      drawRow(r);
    }
  });
  matrix.addEventListener("pointerleave", () => {
    matrix.querySelector("[data-hover]")?.setAttribute("width", "0");
    drawEntry(pinned);
  });
  matrix.addEventListener("click", (event) => {
    const { c } = locate(event);
    if (c < 0) return;
    pinned = order[c]!;
    drawMatrix();
    drawEntry(pinned);
  });
  factsEl.addEventListener("click", (event) => {
    const b = (event.target as Element).closest<HTMLButtonElement>("[data-pin]");
    if (!b) return;
    pinned = Number(b.dataset.pin);
    drawMatrix();
    drawEntry(pinned);
    matrix.scrollIntoView({ block: "nearest", behavior: "smooth" });
  });
  keyBtn.addEventListener("click", () => {
    showKey = !showKey;
    keyBtn.setAttribute("aria-expanded", String(showKey));
    keyBtn.lastChild!.textContent = showKey ? "Close the answer key" : "Open the answer key";
    factsEl.hidden = !showKey;
    drawMatrix();
    drawEntry(pinned);
  });
  onWidth(matrix, () => drawMatrix());
  seg(root, "scheme", (v) => {
    scheme = v;
    void generate();
  });
  seg(root, "scale", (v) => {
    scale = Number(v);
    void generate();
  });
  seedIn.addEventListener("change", () => void generate());
  seedIn.addEventListener("keydown", (event) => {
    if (event.key === "Enter") void generate();
  });
  $(root, "[data-reseed]").addEventListener("click", () => {
    seedIn.value = String(Math.floor(Math.random() * 100000));
    void generate();
  });
  await generate();
}
