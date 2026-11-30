/**
 * Larkspur's statements at any point in the book's history. The engine generates the synthetic
 * journal, folds it at the chosen known-at sequence and hands the folds to fa-statements; the
 * explain panel shows which accounts the crate mapped to a line and the legs behind them.
 */
import { type Reply } from "../client/engine";
import { $, $$, clamp, esc, onWidth, range, seg } from "./lib";
import {
  day,
  debounce,
  dollars,
  latest,
  refusal,
  seq,
  statementRows,
  usd,
  valueMap,
  type Evaluated,
} from "./_statements-util";

interface Book {
  entries: number;
  legs: number;
  accounts: number;
  summaries: number;
  head: number;
  head_day: string;
  known_at: number;
  known_day: string;
  marks: { seq: number; day: string; key: string; label: string }[];
  weeks: [string, number, number][];
}
interface Section {
  in: string;
  out: string;
  net: string;
}
interface CashUnit {
  opening: string;
  operating: Section;
  investing: Section;
  financing: Section;
  net_income: string;
  non_cash: string;
  working_capital: string;
  non_operating: string;
  indirect: string;
  residual: string;
  net_change: string;
  closing: string;
  tie_out: string;
}
interface EquityUnit {
  opening: string;
  opening_unclosed: string;
  prior_period: string;
  opening_adjusted: string;
  net_income: string;
  issuances: string;
  distributions: string;
  other: string;
  closing_transfers: string;
  net_change: string;
  closing: string;
  closing_unclosed: string;
  tie_out: string;
}
interface Year extends Reply {
  book: Book;
  bs: Evaluated;
  is: Evaluated;
  cash: { label: string; state: string; unit?: CashUnit; refused?: { message: string } }[];
  equity: { label: string; state: string; unit?: EquityUnit; refused?: { message: string } }[];
  /** Per column (FY2026, FY2025): "closed", "open" (the year is still running) or "future". */
  states: { bs: string[]; is: string[] };
}

/** Table classes that dim a column whose year is still running or has not begun. */
const dimmed = (states: string[]) => states.map((s, k) => (s === "closed" ? "" : ` st-c${k}-${s}`)).join("");
/** A note under a column heading for a year still running, or not begun. */
const yearNote = (state: string, k: number, stock: boolean) =>
  state === "open" ? "<small>year to date</small>" : state === "future" && stock ? `<small>FY${2026 - k} not begun</small>` : "";

const MARK_TEXT: Record<string, string> = {
  close25: "FY2025 closed",
  issued25: "FY2025 issued",
  restated: "FY2025 restated",
  close26: "FY2026 closed",
  audit26: "Audit adjustment",
  issued26: "FY2026 issued",
};

export default async function (root: HTMLElement) {
  const tl = $(root, "[data-tl]");
  const marksEl = $(root, "[data-marks]");
  const reads = $(root, "[data-reads]");
  const table = $(root, "[data-table]");
  const why = $(root, "[data-why]");
  const say = $(root, "[data-say]");

  let data: Year | null = null;
  let stmt = "bs";
  let selected: [string, number] | null = ["total_assets", 0];
  let known = 0;
  let width = 800;

  const weekOf = (s: number) => {
    const w = data!.book.weeks;
    const i = w.findIndex((x) => x[1] >= s);
    return i < 0 ? w.length - 1 : i;
  };

  const slider = range(
    root,
    "known",
    () => (data ? `seq ${seq(known)} · ${day(data.book.known_day)}` : "HEAD"),
    (v) => {
      if (!data) return;
      known = Math.max(1, data.book.weeks[v]![1]);
      drawTimeline();
      ask();
    },
  );

  const fold = latest(
    "statements.year",
    (r) => {
      data = r as Year;
      known = data.book.known_at;
      root.querySelector<HTMLInputElement>('[data-range="known"] input')!.max = String(data.book.weeks.length - 1);
      slider.set(weekOf(known));
      drawMarks();
      drawTimeline();
      drawReads(r.ms);
      drawTable();
      if (selected && (stmt === "bs" || stmt === "is")) explainLine();
    },
    (m) => (say.textContent = m),
  );
  const ask = debounce(() => fold({ known_at: known }), 60);

  /* ---------- Timeline ---------- */
  function drawTimeline() {
    if (!data) return;
    const weeks = data.book.weeks;
    const w = width;
    const h = w < 560 ? 112 : 128;
    const L = 8;
    const R = w - 8;
    const base = h - 30;
    const top = 26;
    const max = Math.max(...weeks.map((x) => x[2]));
    const bw = (R - L) / weeks.length;
    const at = weekOf(known);
    const bars = weeks
      .map(([, , n], i) => {
        const bh = (n / max) * (base - top);
        return `<rect x="${(L + i * bw + 0.5).toFixed(1)}" y="${(base - bh).toFixed(1)}" width="${Math.max(1, bw - 1).toFixed(1)}" height="${bh.toFixed(1)}" class="${i <= at ? "st-tl-on" : "st-tl-off"}"/>`;
      })
      .join("");
    const years = weeks
      .map(([start], i) => [start, i] as const)
      .filter(([start], i) => i === 0 || start.slice(0, 4) !== weeks[i - 1]![0].slice(0, 4))
      .map(([start, i]) => {
        const x = L + i * bw;
        return `<line x1="${x.toFixed(1)}" x2="${x.toFixed(1)}" y1="${top - 6}" y2="${base + 6}" class="st-tl-year"/><text x="${(x + 46 > w ? w - 1 : x + 5).toFixed(1)}" y="${base + 20}"${x + 46 > w ? ' text-anchor="end"' : ""}>FY${start.slice(0, 4)}</text>`;
      })
      .join("");
    // Pins sit over their week; pins closer than a pin's width move apart, with a leader to the week.
    const xs = data.book.marks.map((m) => L + (weekOf(m.seq) + 0.5) * bw);
    const cx = xs.slice();
    for (let k = 1; k < cx.length; k++) cx[k] = Math.max(cx[k]!, cx[k - 1]! + 17);
    const over = (cx.at(-1) ?? 0) - (R - 8);
    if (over > 0) {
      cx[cx.length - 1]! -= over;
      for (let k = cx.length - 2; k >= 0; k--) cx[k] = Math.min(cx[k]!, cx[k + 1]! - 17);
    }
    const pins = data.book.marks
      .map((m, k) => {
        const x = xs[k]!;
        const c = cx[k]!;
        return `<g class="st-tl-pin${m.seq <= known ? " on" : ""}"><path d="M${x.toFixed(1)} ${base}V${top}L${c.toFixed(1)} ${top - 3}"/><circle cx="${c.toFixed(1)}" cy="${top - 10}" r="7.5"/><text x="${c.toFixed(1)}" y="${top - 6.5}">${k + 1}</text></g>`;
      })
      .join("");
    const fx = L + (at + 1) * bw;
    const label = `seq ${seq(known)}`;
    const anchor = fx > w - 90 ? "end" : "start";
    tl.innerHTML = `<svg class="chart st-tl-svg" viewBox="0 0 ${w} ${h}" width="${w}" height="${h}" role="img" aria-label="Entries recorded each week, January 2024 to February 2027. The frontier is at sequence ${known}.">
<rect x="${fx.toFixed(1)}" y="${top - 18}" width="${Math.max(0, R - fx).toFixed(1)}" height="${base - top + 18}" class="st-tl-future"/>${years}${bars}${pins}
<line x1="${fx.toFixed(1)}" x2="${fx.toFixed(1)}" y1="${top - 18}" y2="${base + 4}" class="st-tl-now"/>
<text x="${(fx + (anchor === "end" ? -6 : 6)).toFixed(1)}" y="${base - 4}" text-anchor="${anchor}" class="st-tl-label">${label}</text></svg>`;
  }

  function drawMarks() {
    if (!data || marksEl.childElementCount) return;
    marksEl.innerHTML =
      data.book.marks
        .map(
          (m, k) =>
            `<button type="button" class="st-mark" data-seq="${m.seq}"><i>${k + 1}</i>${esc(MARK_TEXT[m.key] ?? m.label)}<small>${day(m.day)} · seq ${seq(m.seq)}</small></button>`,
        )
        .join("") + `<button type="button" class="st-mark" data-seq="${data.book.head}"><i>H</i>HEAD<small>${day(data.book.head_day)} · seq ${seq(data.book.head)}</small></button>`;
  }
  marksEl.addEventListener("click", (e) => {
    const b = (e.target as Element).closest<HTMLButtonElement>("[data-seq]");
    if (!b || !data) return;
    known = Number(b.dataset.seq);
    slider.set(weekOf(known));
    drawTimeline();
    fold({ known_at: known });
  });

  // Point or drag on the timeline to move the frontier.
  const pick = (e: PointerEvent) => {
    if (!data) return;
    const box = tl.getBoundingClientRect();
    const i = clamp(Math.floor(((e.clientX - box.left - 8) / (box.width - 16)) * data.book.weeks.length), 0, data.book.weeks.length - 1);
    known = Math.max(1, data.book.weeks[i]![1]);
    slider.set(i);
    drawTimeline();
    ask();
  };
  tl.addEventListener("pointerdown", (e) => {
    tl.setPointerCapture(e.pointerId);
    pick(e);
  });
  tl.addEventListener("pointermove", (e) => {
    if (tl.hasPointerCapture(e.pointerId)) pick(e);
  });

  /* ---------- Readouts ---------- */
  function drawReads(ms: number) {
    const d = data!;
    const check = d.bs.values.find((v) => v.code === "balance_check")!.amounts;
    const cash = d.cash.map((c) => (c.unit ? usd(c.unit.tie_out) : "refused"));
    const direct = d.cash.map((c) => (c.unit ? usd(c.unit.residual) : "refused"));
    const eq = d.equity.map((e) => (e.unit ? usd(e.unit.tie_out) : "refused"));
    const cell = (label: string, value: string, note: string) =>
      `<div class="read"><small>${label}</small><b>${esc(value)}</b><span>${esc(note)}</span></div>`;
    reads.innerHTML =
      cell("Known at", `seq ${seq(d.book.known_at)}`, `recorded ${day(d.book.known_day)}`) +
      cell("Folded", `${seq(d.book.known_at)} entries`, `of ${seq(d.book.entries)}; ${d.book.accounts} leaf and ${d.book.summaries} summary accounts`) +
      cell("Balance check", check.map((a) => usd(a)).join(" · "), "assets less liabilities and equity") +
      cell("Cash ties out", cash.join(" · "), `direct less indirect: ${direct.join(" · ")}`) +
      cell("Equity ties out", eq.join(" · "), `${ms.toFixed(0)} ms in this browser for all four statements, both years`);
  }

  /* ---------- Tables ---------- */
  const CF: [label: string, get: (u: CashUnit) => string, cls: string][] = [
    ["Net income", (u) => u.net_income, "st-acct"],
    ["Non-cash charges added back", (u) => u.non_cash, "st-acct"],
    ["Working-capital changes", (u) => u.working_capital, "st-acct"],
    ["Investing gains taken out", (u) => u.non_operating, "st-acct"],
    ["Net cash from operations", (u) => u.indirect, "st-total st-f-single"],
    ["Investing inflows", (u) => u.investing.in, "st-acct"],
    ["Investing outflows", (u) => `-${u.investing.out}`, "st-acct"],
    ["Net cash from investing", (u) => u.investing.net, "st-total st-f-single"],
    ["Financing inflows", (u) => u.financing.in, "st-acct"],
    ["Financing outflows", (u) => `-${u.financing.out}`, "st-acct"],
    ["Net cash from financing", (u) => u.financing.net, "st-total st-f-single"],
    ["Net change in cash", (u) => u.net_change, "st-total st-f-single"],
    ["Cash at the start of the year", (u) => u.opening, "st-acct"],
    ["Cash at the end of the year", (u) => u.closing, "st-total st-f-double"],
    ["Operating cash, direct less indirect", (u) => u.residual, "st-check st-f-double"],
    ["Opening plus change less closing", (u) => u.tie_out, "st-check st-f-double"],
  ];
  const EQ: [label: string, get: (u: EquityUnit) => string, cls: string][] = [
    ["Total equity at the start of the year", (u) => u.opening, "st-acct"],
    ["of which earnings not yet closed", (u) => u.opening_unclosed, "st-acct st-sub"],
    ["Prior-period adjustments", (u) => u.prior_period, "st-acct"],
    ["Opening equity as adjusted", (u) => u.opening_adjusted, "st-total st-f-single"],
    ["Net income", (u) => u.net_income, "st-acct"],
    ["Shares issued", (u) => u.issuances, "st-acct"],
    ["Dividends", (u) => u.distributions, "st-acct"],
    ["Stock-based compensation", (u) => u.other, "st-acct"],
    ["Closing transfers, net", (u) => u.closing_transfers, "st-acct"],
    ["Net change in equity", (u) => u.net_change, "st-total st-f-single"],
    ["Total equity at the end of the year", (u) => u.closing, "st-total st-f-double"],
    ["of which earnings not yet closed", (u) => u.closing_unclosed, "st-acct st-sub"],
    ["Opening plus change less closing", (u) => u.tie_out, "st-check st-f-double"],
  ];
  function report<U>(list: { label: string; state: string; unit?: U; refused?: { message: string } }[], rows: [string, (u: U) => string, string][]) {
    const head = `<thead><tr><th></th>${list.map((c, k) => `<th class="st-amt">${esc(c.label)}${yearNote(c.state, k, false)}</th>`).join("")}</tr></thead>`;
    const body = rows
      .map(
        ([label, get, cls]) =>
          `<tr class="st-row ${cls}"><th scope="row">${esc(label)}</th>${list
            .map((c) => {
              if (!c.unit) return `<td class="st-amt st-neg">refused</td>`;
              const a = get(c.unit);
              return `<td class="st-amt${a.startsWith("-") ? " st-neg" : ""}">${esc(usd(a))}</td>`;
            })
            .join("")}</tr>`,
      )
      .join("");
    const refused = list.filter((c) => c.refused).map((c) => refusal(`${c.label} refused`, c.refused!.message)).join("");
    return `<table class="st-table${dimmed(list.map((c) => c.state))}">${head}<tbody>${body}</tbody></table>${refused}`;
  }

  function drawTable() {
    const d = data!;
    if (stmt === "bs" || stmt === "is") {
      const s = d[stmt];
      const states = d.states[stmt];
      const head = `<thead><tr><th><span class="st-defname">${esc(s.title)}</span></th>${s.columns.map((c, k) => `<th class="st-amt">${esc(c.label)}${yearNote(states[k] ?? "closed", k, stmt === "bs")}</th>`).join("")}</tr></thead>`;
      table.innerHTML = `<table class="st-table st-pickable${dimmed(states)}">${head}<tbody>${statementRows(s, valueMap(s.values), s.columns.length, { pick: true, selected })}</tbody></table>
<p class="st-tablefoot">Definition <code>${esc(s.name)}</code> v${s.version}, digest <code>${s.digest.slice(0, 12)}</code>; page hash (BLAKE3 of the crate’s canonical output) <code>${s.page_hash.slice(0, 12)}</code>. ${s.mapped} leaf accounts mapped, each to exactly one line.</p>`;
    } else if (stmt === "cf") {
      table.innerHTML = report(d.cash, CF) + `<p class="st-tablefoot">fa-statements’ <code>evaluate_cash_flow</code>, run once per year. The bridge below takes the operating section apart leg by leg.</p>`;
    } else {
      table.innerHTML = report(d.equity, EQ) + `<p class="st-tablefoot">fa-statements’ <code>evaluate_equity_roll_forward</code>. Closing transfers move earnings inside equity, so they must net to zero; the restatement figure shows the refusal when they do not.</p>`;
    }
  }

  const pickStmt = seg(root, "ystmt", (v) => {
    stmt = v;
    if (stmt === "bs") selected = ["total_assets", 0];
    else if (stmt === "is") selected = ["net_income", 0];
    else selected = null;
    if (!data) return;
    drawTable();
    if (selected) explainLine();
    else
      why.innerHTML = `<p class="st-why-empty">${
        stmt === "cf"
          ? "The cash-flow statement takes three inputs a caller must supply: which accounts are cash, how each cash leg is classified, and which non-cash legs the indirect method adjusts. The bridge below shows each of them."
          : "The roll-forward reads every leg on an equity account and the nominal legs of each Closing entry. Move the frontier to before a close and earnings not yet closed appear on both ends of the year."
      }</p>`;
  });
  void pickStmt;

  table.addEventListener("click", (e) => {
    const b = (e.target as Element).closest<HTMLButtonElement>("button[data-line]");
    if (!b) return;
    selected = [b.dataset.line!, Number(b.dataset.col)];
    for (const td of $$(table, ".st-on")) td.classList.remove("st-on");
    b.parentElement!.classList.add("st-on");
    explainLine();
  });

  /* ---------- Explain ---------- */
  interface Explain extends Reply {
    stmt: string;
    col: number;
    column: string;
    window: { from: string | null; through: string; known_at: number; known_day: string; excludes_closing: boolean };
    line: { code: string; label: string; amount: string; src: string; expr?: string; sign?: string; footing: string };
    operands?: { code: string; label: string; sign: string; amount: string }[];
    accounts?: { code: string; name: string; type: string; debits: string; credits: string; amount: string; opening: string; legs: number; months: string[] }[];
    legs?: {
      account: string;
      name: string;
      total: number;
      late: number;
      rows: { seq: number; eff: string; rec: string; class: string; memo: string; period: string; leg: number; legs: number; amount: string; id: string }[];
    };
  }
  let account: string | undefined;
  const explain = latest(
    "statements.explain",
    (r) => drawWhy(r as Explain),
    (m) => (why.innerHTML = refusal("The engine refused", m)),
  );
  function explainLine(acct?: string) {
    if (!selected) return;
    account = acct;
    explain({ stmt, line: selected[0], col: selected[1], known_at: known, account: acct });
  }

  function spark(months: string[], opening: string, stock: boolean) {
    const vals = stock
      ? months.reduce<number[]>((acc, m) => [...acc, (acc.at(-1) ?? dollars(opening)) + dollars(m)], [])
      : months.map(dollars);
    const max = Math.max(1, ...vals.map(Math.abs));
    const W = 132;
    const H = 30;
    const mid = vals.some((v) => v < 0) ? H / 2 : H - 2;
    const bw = W / 12;
    return `<svg class="st-spark" viewBox="0 0 ${W} ${H}" width="${W}" height="${H}" aria-hidden="true"><line x1="0" x2="${W}" y1="${mid}" y2="${mid}"/>${vals
      .map((v, i) => {
        const hgt = (Math.abs(v) / max) * (mid - 2);
        const y = v >= 0 ? mid - hgt : mid;
        return `<rect x="${(i * bw + 1).toFixed(1)}" y="${y.toFixed(1)}" width="${(bw - 2).toFixed(1)}" height="${Math.max(0.8, hgt).toFixed(1)}" class="${v < 0 ? "neg" : ""}"/>`;
      })
      .join("")}</svg>`;
  }

  function drawWhy(x: Explain) {
    const stock = x.stmt === "bs";
    const win = x.window;
    const windowText = stock
      ? `Every entry effective on or before ${day(win.through)}, Closing entries included, as known at seq ${seq(win.known_at)} (${day(win.known_day)}).`
      : `Entries effective ${day(win.from!)} to ${day(win.through)}, Closing entries left out, as known at seq ${seq(win.known_at)} (${day(win.known_day)}).`;
    let body = "";
    if (x.line.src === "formula") {
      body = `<p class="st-why-src">A formula line. fa-statements adds and subtracts lines above it:</p><ul class="st-ops">${x
        .operands!.map(
          (o) =>
            `<li><span class="st-op">${o.sign}</span><button type="button" data-go="${o.code}">${esc(o.label)}</button><b class="${o.amount.startsWith("-") ? "st-neg" : ""}">${esc(usd(o.amount))}</b></li>`,
        )
        .join("")}<li class="st-eq"><span class="st-op">=</span><span>${esc(x.line.label)}</span><b>${esc(usd(x.line.amount))}</b></li></ul>`;
    } else {
      const accts = x.accounts!;
      body = `<p class="st-why-src">Accounts matching <code>${esc(x.line.expr!)}</code>, ${x.line.sign}-positive. fa-statements mapped ${accts.length === 1 ? "one leaf account" : `${accts.length} leaf accounts`} to this line.</p>
<ul class="st-accts">${accts
        .map(
          (a) =>
            `<li><button type="button" data-acct="${a.code}" aria-pressed="${x.legs?.account === a.code}"><span class="st-acode">${a.code}</span><span class="st-aname">${esc(a.name)}</span><b class="${a.amount.startsWith("-") ? "st-neg" : ""}">${esc(usd(a.amount))}</b>${spark(a.months, a.opening, stock)}<small>${seq(a.legs)} legs · Dr ${esc(usd(a.debits))} · Cr ${esc(usd(a.credits))}</small></button></li>`,
        )
        .join("")}</ul>`;
      if (x.legs) {
        const l = x.legs;
        const lead =
          l.total === 0
            ? `No legs on ${l.account} ${esc(l.name)} in this window yet`
            : l.total === 1
              ? `The one leg on ${l.account} ${esc(l.name)}`
              : l.total <= l.rows.length
                ? `The ${seq(l.total)} legs on ${l.account} ${esc(l.name)}`
                : `The largest of ${seq(l.total)} legs on ${l.account} ${esc(l.name)}`;
        body += `<p class="st-why-sub">${lead}${l.late ? `. <span class="st-late">${l.late === 1 ? "One more leg" : `${seq(l.late)} more legs`} for this window ${l.late === 1 ? "was" : "were"} recorded after the frontier and ${l.late === 1 ? "is" : "are"} not counted.</span>` : "."}</p>
${l.rows.length ? `<div class="st-legs-wrap"><table class="data st-legs"><thead><tr><th>Seq</th><th class="st-hide-sm">Effective</th><th class="st-hide-sm">Recorded</th><th class="st-hide-sm">Class</th><th>Entry</th><th class="st-amt">Dr / Cr</th></tr></thead><tbody>${l.rows
          .map(
            (r) =>
              `<tr${r.class !== "Original" ? ` class="st-cls-${r.class.toLowerCase()}"` : ""}><td>${seq(r.seq)}</td><td class="st-hide-sm">${r.eff}</td><td class="st-hide-sm">${r.rec}</td><td class="st-hide-sm">${r.class}</td><td class="st-memo" title="${esc(r.period)} · leg ${r.leg + 1} of ${r.legs} · ${r.id}">${esc(r.memo)}</td><td class="st-amt ${r.amount.startsWith("-") ? "cr-text" : "dr-text"}">${r.amount.startsWith("-") ? "Cr " : "Dr "}${esc(usd(r.amount.replace("-", "")))}</td></tr>`,
          )
          .join("")}</tbody></table></div>` : ""}`;
      }
    }
    why.innerHTML = `<div class="st-why-head"><small>${esc(x.column)} · ${x.stmt === "bs" ? "balance sheet" : "income statement"}</small><b>${esc(x.line.label)}</b><span class="${x.line.amount.startsWith("-") ? "st-neg" : ""}">${esc(usd(x.line.amount))}</span></div>
<p class="st-window">${esc(windowText)}</p>${body}`;
  }
  why.addEventListener("click", (e) => {
    const t = e.target as Element;
    const go = t.closest<HTMLButtonElement>("[data-go]");
    if (go && selected) {
      selected = [go.dataset.go!, selected[1]];
      drawTable();
      explainLine();
      return;
    }
    const acct = t.closest<HTMLButtonElement>("[data-acct]");
    if (acct) explainLine(acct.dataset.acct);
  });
  void account;

  onWidth(tl, (w) => {
    width = w;
    drawTimeline();
  });
  fold({});
}
