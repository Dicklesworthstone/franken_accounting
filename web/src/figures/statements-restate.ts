/**
 * FY2025 as the board and the lender received it, and as the books state it now. Both columns are
 * fa-statements runs over folds at two known-at sequences; the restatement diff is the crate's own
 * Markdown IR over the registered definition.
 */
import { type Reply } from "../client/engine";
import { $, esc, seg, toggle } from "./lib";
import { big, day, dollars, latest, refusal, seq, usd } from "./_statements-util";

interface Restate extends Reply {
  orig_seq: number;
  orig_day: string;
  now_seq: number;
  now_day: string;
  book: { marks: { seq: number; day: string; key: string; label: string }[]; head: number; head_day: string; weeks: [string, number, number][] };
  case: { seq: number; eff: string; rec: string; class: string; memo: string; period: string; legs: [string, string, string][] }[];
  registered: { markdown: string; digest: string; rows: { code: string; footing: string; cells: string[] }[] };
  lines: { code: string; label: string; footing: string; orig: string; now: string; delta: string; effect: number }[];
  equity_orig: Equity;
  equity_now: Equity;
}
interface Equity {
  label: string;
  movements: number;
  unit?: Record<string, string>;
  refused?: { message: string; line?: string; residual?: string };
}

const EQ: [string, string][] = [
  ["opening", "Total equity, 1 Jan 2025"],
  ["net_income", "Net income"],
  ["distributions", "Dividends"],
  ["other", "Stock-based compensation"],
  ["closing_transfers", "Closing transfers, net"],
  ["closing", "Total equity, 31 Dec 2025"],
  ["tie_out", "Opening plus change less closing"],
];

export default async function (root: HTMLElement) {
  const lane = $(root, "[data-lane]");
  const table = $(root, "[data-table]");
  const entries = $(root, "[data-case]");
  const ir = $(root, "[data-ir]");
  const equity = $(root, "[data-equity]");
  let stmt = "is";
  let broken = false;

  const run = latest(
    "statements.restate",
    (r) => draw(r as Restate),
    (m) => (table.innerHTML = refusal("The engine refused", m)),
  );
  const ask = () => run({ stmt, break: broken });
  seg(root, "rstmt", (v) => {
    stmt = v;
    ask();
  });
  toggle(root, "rbreak", (on) => {
    broken = on;
    ask();
  });

  function draw(d: Restate) {
    /* ---------- When each column was read ---------- */
    const t0 = Date.parse("2026-01-01");
    const t1 = Date.parse("2027-03-01");
    const at = (iso: string) => ((Date.parse(iso) - t0) / (t1 - t0)) * 100;
    const events: [string, string, string][] = [
      ...d.book.marks.map((m) => [m.day, m.label, m.key] as [string, string, string]),
      [d.book.head_day, "HEAD", "head"],
    ];
    lane.innerHTML = `<div class="st-lane-track">${["2026-01-01", "2026-04-01", "2026-07-01", "2026-10-01", "2027-01-01"]
      .map((m) => `<span class="st-lane-tick" style="left:${at(m)}%">${day(m).replace(/^1 /, "")}</span>`)
      .join("")}${events
      .map(([iso, label, key]) => `<span class="st-lane-ev st-ev-${key}" style="left:${at(iso)}%" title="${esc(label)}, ${day(iso)}"></span>`)
      .join("")}<span class="st-lane-read orig" style="left:${at(d.orig_day)}%"><b>As originally reported</b>seq ${seq(d.orig_seq)} · ${day(d.orig_day)}</span><span class="st-lane-read now" style="right:${(100 - at(d.now_day)).toFixed(2)}%"><b>As currently stated</b>seq ${seq(d.now_seq)} · ${day(d.now_day)}</span><span class="st-lane-found" style="left:${at("2026-09-14")}%"><b>Error found</b>14 Sep 2026</span></div>`;

    /* ---------- Larkspur's definition at both sequences ---------- */
    const maxDelta = Math.max(1, ...d.lines.map((l) => Math.abs(dollars(l.delta))));
    table.innerHTML = `<table class="st-table st-restate"><thead><tr><th>FY2025</th><th class="st-amt">As originally reported<small>seq ${seq(d.orig_seq)}</small></th><th class="st-amt">As currently stated<small>seq ${seq(d.now_seq)}</small></th><th class="st-amt">Restatement delta</th></tr></thead><tbody>${d.lines
      .map((l) => {
        const changed = l.delta !== "0";
        // Green where the change raises net income (or equity), red where it lowers it.
        const tone = (l.delta.startsWith("-") ? -1 : 1) * (l.effect || 1) > 0 ? "good" : "bad";
        const bar = changed
          ? `<i class="st-dbar ${tone}" style="width:${((Math.abs(dollars(l.delta)) / maxDelta) * 100).toFixed(1)}%"></i>`
          : "";
        return `<tr class="st-row st-f-${l.footing}${l.footing === "none" ? " st-acct" : " st-total"}${changed ? " st-changed" : ""}"><th scope="row">${esc(l.label)}</th><td class="st-amt${l.orig.startsWith("-") ? " st-neg" : ""}">${esc(usd(l.orig))}</td><td class="st-amt${l.now.startsWith("-") ? " st-neg" : ""}">${esc(usd(l.now))}</td><td class="st-amt st-delta"><span class="st-dtrack">${bar}</span><span${changed ? ` class="${tone}"` : ""}>${changed ? esc(usd(l.delta, true)) : "·"}</span></td></tr>`;
      })
      .join("")}</tbody></table>`;

    /* ---------- The entries that changed it ---------- */
    entries.innerHTML = d.case
      .map(
        (e) => `<div class="st-entry st-cls-${e.class.toLowerCase()}"><p class="st-entry-head"><span class="st-chip">${esc(e.class)}</span><b>${esc(e.memo)}</b><small>seq ${seq(e.seq)} · effective ${day(e.eff)} · recorded ${day(e.rec)} · ${esc(e.period)}</small></p><ul>${e.legs
          .map(([code, name, v]) => {
            const dr = !v.startsWith("-");
            return `<li class="${dr ? "dr" : "cr"}"><span>${dr ? "Dr" : "Cr"}</span><code>${code}</code><em>${esc(name)}</em><b>${esc(usd(v.replace("-", "")))}</b></li>`;
          })
          .join("")}</ul></div>`,
      )
      .join("");

    /* ---------- The crate's own restatement diff ---------- */
    const rows = d.registered.rows;
    const mark = (cell: string, footing: string) => {
      const plain = cell.replace(/^==|==$/g, "").replace(/^_|_$/g, "");
      const n = /^-?\d+\.\d+$/.test(plain) ? usd(plain.replace(".", "")) : plain;
      return `<span class="st-ir-${footing}">${esc(n)}</span>`;
    };
    ir.innerHTML = `<table class="data st-ir"><thead><tr><th>Code</th><th>Line</th><th class="st-amt">Originally reported</th><th class="st-amt">Currently stated</th><th class="st-amt">Delta</th></tr></thead><tbody>${rows
      .map(
        (r) =>
          `<tr><td>${esc(r.code)}</td><td>${esc(r.cells[1] ?? "")}</td>${r.cells
            .slice(2)
            .map((c) => `<td class="st-amt">${mark(c, r.footing)}</td>`)
            .join("")}</tr>`,
      )
      .join("")}</tbody></table>
<details class="st-md"><summary>The Markdown fa-statements wrote, IR digest <code>${d.registered.digest.slice(0, 16)}</code></summary><pre class="well">${esc(d.registered.markdown)}</pre></details>`;

    /* ---------- FY2025's equity roll-forward, both ways ---------- */
    const col = (e: Equity, key: string) => {
      if (!e.unit) return `<td class="st-amt st-neg">refused</td>`;
      const v = e.unit[key] ?? "0";
      return `<td class="st-amt${v.startsWith("-") ? " st-neg" : ""}">${esc(usd(v))}</td>`;
    };
    const refusals = [d.equity_orig, d.equity_now]
      .filter((e) => e.refused)
      .map((e) =>
        refusal(
          "fa-statements refuses the roll-forward",
          e.refused!.message,
          `<p>Without the nominal legs of the two Closing entries, ${esc(usd(e.refused!.residual ?? "0"))} of FY2025’s earnings arrive in retained earnings from nowhere.</p>`,
        ),
      )
      .join("");
    equity.innerHTML = `<table class="st-table"><thead><tr><th></th><th class="st-amt">As reported<small>seq ${seq(d.orig_seq)}</small></th><th class="st-amt">As stated now<small>seq ${seq(d.now_seq)}</small></th></tr></thead><tbody>${EQ.map(
      ([key, label]) =>
        `<tr class="st-row ${key === "closing" ? "st-total st-f-double" : key === "tie_out" ? "st-check st-f-double" : "st-acct"}"><th scope="row">${esc(label)}</th>${col(d.equity_orig, key)}${col(d.equity_now, key)}</tr>`,
    ).join("")}</tbody></table>${refusals}`;
    void big;
  }

  ask();
}
