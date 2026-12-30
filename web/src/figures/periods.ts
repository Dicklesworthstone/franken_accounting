/**
 * The period state machine and the admissibility matrix, from the oracle's `matrix` op, with the
 * registry's op and approvals on each edge. Every click walks a fresh book to the chosen state and
 * asks the oracle: a transition, or a plain post of one class holding the cell's op and approvals.
 */
import { call } from "../client/engine";
import { C as Cr, D, catalog, fill, post, replay, type Step } from "./book";
import { $, $$, embedded, esc } from "./lib";

interface Rule {
  action: string;
  from: string;
  to: string;
  op: string;
  approvals: number;
  caseBound: boolean;
}
interface Cell {
  d: "admit" | "refuse" | "with";
  op?: string;
  approvals?: number;
  /** The registry note's qualifier: `case`, `run`, `posts_only_with` or `voids_expires`. */
  q?: string | null;
}
const X =[100, 300, 500, 700, 900];
const Y = 140;
/** A book with one period in each state: P01 Locked, P02 Closed, P03 SoftClosed, P04 Open, P05 Future. */
const AT: Record<string, [period: string, date: string]> = {
  Locked: ["FY2026-P01", "2026-01-20"],
  Closed: ["FY2026-P02", "2026-02-20"],
  SoftClosed: ["FY2026-P03", "2026-03-20"],
  Open: ["FY2026-P04", "2026-04-20"],
  Future: ["FY2026-P05", "2026-05-20"],
};
const base: Step[] = [
  { t: "period", period: "FY2026-P01", to: "open" },
  { t: "period", period: "FY2026-P02", to: "open" },
  { t: "period", period: "FY2026-P03", to: "open" },
  { t: "period", period: "FY2026-P04", to: "open" },
  post("2026-01-10", "jan-invoice", "", [D("1200", "100000"), Cr("4000", "100000")]),
  { t: "period", period: "FY2026-P01", to: "close" },
  { t: "period", period: "FY2026-P01", to: "lock" },
  { t: "period", period: "FY2026-P02", to: "close" },
  { t: "period", period: "FY2026-P03", to: "soft_close" },
];
const VIA: Record<string, string> = {
  Open: "open",
  SoftClose: "soft_close",
  Close: "close",
  Lock: "lock",
  "Reopen→Open": "reopen",
  "Reopen→SoftClosed": "reopen_soft",
};
const SHORT: Record<string, string> = { SoftClosed: "Soft-closed" };
const ABBR: Record<string, string> = {
  Replacement: "Replace",
  Reclassification: "Reclass",
  Allocation: "Alloc",
  Revaluation: "Reval",
  Elimination: "Elim",
  Restatement: "Restate",
  PriorPeriodAdjustment: "PPA",
  Migration: "Migrate",
  Resolution: "Resolve",
};
const opText = (c: Cell) => `${c.op}${c.approvals ? ` · ${c.approvals} approval${c.approvals > 1 ? "s" : ""}` : ""}`;

export default async function (root: HTMLElement) {
  const svg = $<SVGSVGElement>(root, ".pm-svg");
  const matrixEl = $(root, "[data-matrix]");
  const out = $(root, "[data-out]");
  const { rules, notes } = embedded<{ rules: Rule[]; notes: Record<string, string> }>(root, "period-rules");
  const refusals = catalog();
  // The production registry's matrix, each cell compared with the oracle's own transcription.
  const m = await call("time.matrix");
  const states = m.states as string[];
  const transitions = m.transitions as { from: number; via: string; to: string; oracle_agrees: boolean }[];
  const cells = (m.cells as { class: string; by_state: { posts: Cell; qualifier: string | null }[] }[]).map((c) => ({
    class: c.class,
    by_state: c.by_state.map((s): Cell => ({ ...s.posts, q: s.qualifier })),
  }));
  const all = m.agreed === m.compared && m.edges_agreed === m.edges_compared;
  $(root, "[data-agree]").innerHTML =
    `<span class="pm-agree-badge ${all ? "ok" : "no"}">${all ? "✓" : "≠"}</span><span><b>${m.agreed} of ${m.compared}</b> cells (${cells.length} posting classes × ${states.length} states × posts and releases) and <b>${m.edges_agreed} of ${m.edges_compared}</b> state transitions agree between the production registry and the oracle’s separate transcription. <span class="ms">${m.ms.toFixed(1)} ms</span></span>`;
  let state = "SoftClosed";

  // ---- The machine: forward edges above, reopens below.
  const ruleFor = (from: string, via: string, to: string) =>
    rules.find((r) => r.from === from && r.to === to && (via.startsWith("Reopen") ? r.action === "Reopen" : r.action === via))!;
  let markup = `<defs><marker id="pm-arrow" viewBox="0 0 8 8" refX="7" refY="4" markerWidth="7" markerHeight="7" orient="auto-start-reverse"><path d="M0 0L8 4L0 8z" fill="context-stroke"/></marker></defs>`;
  const edges = transitions.map((t) => {
    const from = states[t.from]!;
    const fi = t.from;
    const ti = states.indexOf(t.to);
    const rule = ruleFor(from, t.via, t.to);
    const back = ti < fi;
    const span = Math.abs(ti - fi);
    const a = X[fi]!;
    const b = X[ti]!;
    const mid = (a + b) / 2;
    let d = "";
    let lx = 0;
    let ly = 0;
    if (!back && span === 1) {
      // Adjacent forward edges: a low arc across the gap, from the top of one node to the next.
      const y0 = Y - 30;
      const peak = 62;
      d = `M${a + 34} ${y0} Q ${mid} ${2 * peak - y0} ${b - 34} ${y0}`;
      lx = mid;
      ly = peak + 2;
    } else if (!back) {
      // Open → Closed skips SoftClosed: straight up, across the top, straight down.
      const y0 = Y - 30;
      const top = 16;
      const c = y0 + (top - y0) / 0.75;
      d = `M${a - 34} ${y0} C ${a - 34} ${c}, ${b + 34} ${c}, ${b + 34} ${y0}`;
      lx = mid;
      ly = top;
    } else {
      // Reopens run underneath, each at its own depth and its own foot on each node.
      const route: Record<string, [from: number, to: number, depth: number]> = {
        "SoftClosed>Open": [-22, 22, 212],
        "Closed>SoftClosed": [-22, 22, 212],
        "Closed>Open": [0, 0, 248],
        "Locked>SoftClosed": [-22, 44, 276],
        "Locked>Open": [8, -26, 304],
      };
      const [fo, to, depth] = route[`${from}>${t.to}`] ?? [0, 0, 240];
      const y0 = Y + 30;
      const c = y0 + (depth - y0) / 0.75;
      d = `M${a + fo} ${y0} C ${a + fo} ${c}, ${b + to} ${c}, ${b + to} ${y0}`;
      lx = from === "Locked" && t.to === "SoftClosed" ? mid + 70 : from === "Locked" ? mid - 40 : mid;
      ly = depth;
    }
    const label = `${back ? "reopen" : t.via.toLowerCase()}${rule.approvals ? ` · ${rule.approvals}✓` : ""}${rule.caseBound ? " · case" : ""}`;
    return { t, from, rule, back, d, lx, ly, label };
  });
  edges.forEach((e, i) => {
    markup += `<g class="edge ${e.back ? "back" : "fwd"} ${e.rule.caseBound ? "case" : ""}" data-edge="${i}" tabindex="0" role="button" aria-label="${esc(`${e.from} to ${e.t.to}: ${e.label}`)}"><path class="hit" d="${e.d}"/><path class="line" d="${e.d}" marker-end="url(#pm-arrow)"/><g class="lab"><rect x="${e.lx - (e.label.length * 3.4 + 9)}" y="${e.ly - 10}" width="${e.label.length * 6.8 + 18}" height="20" rx="10"/><text x="${e.lx}" y="${e.ly + 0.5}">${esc(e.label)}</text></g></g>`;
  });
  states.forEach((s, i) => {
    const admits = cells.filter((c) => c.by_state[i]!.d === "admit").length;
    const withOp = cells.filter((c) => c.by_state[i]!.d === "with").length;
    markup += `<g class="node" data-state="${s}" tabindex="0" role="button" aria-label="${s}: ${admits} classes admitted, ${withOp} with an op"><rect x="${X[i]! - 76}" y="${Y - 30}" width="152" height="60" rx="16"/><text class="nm" x="${X[i]}" y="${Y - 6}">${SHORT[s] ?? s}</text><text class="sub" x="${X[i]}" y="${Y + 14}">${admits} admit · ${withOp} with op</text></g>`;
  });
  svg.innerHTML = markup;

  // ---- The matrix: every posting class by 5 states.
  matrixEl.innerHTML = `<table class="pm-table"><thead><tr><th scope="col">Class</th>${states
    .map((s) => `<th scope="col"><button type="button" data-col="${s}"><span class="full">${SHORT[s] ?? s}</span><span class="short">${s === "SoftClosed" ? "Soft" : s}</span></button></th>`)
    .join("")}</tr></thead><tbody>${cells
    .map(
      (c, ci) =>
        `<tr><th scope="row"><span class="full">${c.class.replace("PriorPeriodAdjustment", "Prior-period adj.")}</span><span class="short">${ABBR[c.class] ?? c.class}</span></th>${c.by_state
          .map(
            (cell, si) =>
              `<td class="${cell.d}" data-s="${states[si]}"><button type="button" data-cell="${ci}:${si}" aria-label="${esc(`${c.class} in ${states[si]}: ${cell.d === "with" ? `with ${opText(cell)}` : cell.d}${cell.q === "case" ? ", inside a restatement case" : cell.q === "run" ? ", inside a migration run" : ""}`)}">${
                cell.d === "admit" ? "✓" : cell.d === "refuse" ? "×" : `<span>${esc(cell.op!)}</span>${cell.approvals ? `<i>${cell.approvals}✓</i>` : ""}`
              }${cell.q === "case" || cell.q === "run" ? `<em class="pm-tag">${cell.q}</em>` : ""}</button></td>`,
          )
          .join("")}</tr>`,
    )
    .join("")}</tbody></table>`;

  const select = (s: string) => {
    state = s;
    for (const n of $$(svg, ".node")) n.classList.toggle("on", n.dataset.state === s);
    for (const td of $$(matrixEl, "td, thead button")) td.classList.toggle("col", (td.dataset.s ?? td.dataset.col) === s);
  };
  const busy = () => (out.innerHTML = `<p class="pm-hint">Asking the oracle…</p>`);
  const refusal = (code: string, values: Record<string, string> = {}) => {
    const r = refusals[code];
    return `<p class="pm-verdict no"><b>Refused ${esc(code)}</b> ${esc(r?.name ?? "")}</p><p class="pm-cite">${esc(r ? fill(r.cite, values) : "")}</p>`;
  };

  const showState = (s: string) => {
    select(s);
    const i = states.indexOf(s);
    const admit = cells.filter((c) => c.by_state[i]!.d === "admit").map((c) => c.class);
    const withOp = cells.filter((c) => c.by_state[i]!.d === "with").map((c) => `${c.class} (${opText(c.by_state[i]!)})`);
    out.innerHTML = `<p class="pm-verdict"><b>${esc(s)}</b></p><p class="pm-note">${esc(notes[s] ?? "")}</p>
<dl class="pm-list"><dt class="ok-text">Admitted</dt><dd>${admit.length ? esc(admit.join(", ")) : "nothing"}</dd><dt class="cr-text">With an op</dt><dd>${withOp.length ? esc(withOp.join(", ")) : "nothing"}</dd><dt class="no-text">Refused</dt><dd>${cells.length - admit.length - withOp.length} classes</dd></dl>`;
  };

  const tryEdge = async (i: number) => {
    const e = edges[i]!;
    select(e.from);
    for (const g of $$(svg, ".edge")) g.classList.toggle("on", g.dataset.edge === String(i));
    busy();
    const [period] = AT[e.from]!;
    const run = await replay([...base, { t: "period", period, to: VIA[e.t.via]! }]);
    const v = run.steps.at(-1)!;
    const need = `Needs \`${e.rule.op}\`${e.rule.approvals ? ` and ${e.rule.approvals} approval${e.rule.approvals > 1 ? "s" : ""}` : ""}${e.rule.caseBound ? ", inside a case" : ""} (period_states.toml).`;
    out.innerHTML =
      (v.verdict === "transitioned"
        ? `<p class="pm-verdict ok"><b>${esc(v.from ?? "")} → ${esc(v.to ?? "")}</b> ${esc(period)}</p><p class="pm-note">${esc(need)} The oracle holds the op and supplies the approvals the rule asks for, so the transition is journaled.</p>`
        : `${refusal(v.code ?? "", { rule: `period-reopen-${e.from.toLowerCase()}` })}<p class="pm-note">${esc(need)} ${e.rule.caseBound ? "The oracle has no case object, so it refuses a case-bound reopen. In the CLI, fa period reopen --case <case> plans it under an approved restatement case, and two people who prepared none of the case’s entries approve it." : ""}</p>`) +
      `<p class="pm-meta">${run.ms.toFixed(1)} ms · ${run.steps.length} steps replayed in WebAssembly</p>`;
  };

  const tryCell = async (ci: number, si: number) => {
    const c = cells[ci]!;
    const s = states[si]!;
    const cell = c.by_state[si]!;
    select(s);
    for (const b of $$(matrixEl, "[data-cell]")) b.classList.toggle("on", b.dataset.cell === `${ci}:${si}`);
    busy();
    const [period, date] = AT[s]!;
    const reversal = c.class === "Reversal";
    const step = post(date, `try-${ci}-${si}`, "", reversal ? [Cr("1200", "100000"), D("4000", "100000")] : [D("1200", "5000"), Cr("4000", "5000")], {
      class: c.class,
      ops: ["post", ...(cell.d === "with" ? [cell.op!] : [])],
      ...(cell.d === "with" && cell.approvals ? { approvals: cell.approvals } : {}),
      ...(reversal ? { reverses: 0 } : {}),
    } as Partial<Step>);
    const run = await replay([...base, step]);
    const v = run.steps.at(-1)!;
    const law = cell.d === "admit" ? "admits it" : cell.d === "refuse" ? "refuses it" : `admits it with ${opText(cell)}`;
    let why = "";
    if (v.verdict === "posted") why = `Posted as entry #${v.index} in ${v.period}${reversal ? ", the exact side-swap of a January entry" : ""}.`;
    else if (v.code === "FA-REF-010") why = "Refused by the period law itself.";
    else if (cell.d === "refuse") why = "Another law refused it first; the period law would refuse it too.";
    else why = "The period law admits it here, and another law still refuses this plain post.";
    out.innerHTML =
      `<p class="pm-q">${esc(c.class)} into ${esc(period)}, which is <b>${esc(s)}</b></p><p class="pm-law">Appendix C ${esc(law)}.</p>` +
      (v.verdict === "posted" ? `<p class="pm-verdict ok"><b>Posted</b> ${esc(v.period ?? "")}</p>` : refusal(v.code ?? "", { class: c.class, state: s })) +
      `<p class="pm-note">${esc(why)}</p><p class="pm-meta">${run.ms.toFixed(1)} ms · the oracle in WebAssembly</p>`;
  };

  svg.addEventListener("click", (event) => {
    const t = event.target as Element;
    const edge = t.closest<SVGGElement>("[data-edge]");
    if (edge) return void tryEdge(Number(edge.dataset.edge));
    const node = t.closest<SVGGElement>("[data-state]");
    if (node) showState(node.dataset.state!);
  });
  svg.addEventListener("keydown", (event) => {
    if (event.key !== "Enter" && event.key !== " ") return;
    event.preventDefault();
    (event.target as Element).dispatchEvent(new MouseEvent("click", { bubbles: true }));
  });
  matrixEl.addEventListener("click", (event) => {
    const t = event.target as Element;
    const col = t.closest<HTMLButtonElement>("[data-col]");
    if (col) return showState(col.dataset.col!);
    const cell = t.closest<HTMLButtonElement>("[data-cell]");
    if (cell) {
      const [ci, si] = cell.dataset.cell!.split(":").map(Number);
      void tryCell(ci!, si!);
    }
  });
  showState(state);
}
