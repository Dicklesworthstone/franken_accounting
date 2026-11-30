/**
 * One published BLMIS customer account (trustee's Exhibit B-2, account 1ZA192), worked in the page.
 * The engine decodes every printed cell with fa-money's parser, folds the running principal under
 * three readings of a transfer, checks each printed balance and the two-year column, and runs the
 * Lantern oracle over the monetary entries. Recorded production runs sit beside it for comparison.
 */
import { call, type Reply } from "../client/engine";
import { $, C, embedded, esc, onWidth, reduced, seg } from "./lib";

interface SourceRow {
  id: string;
  page: number;
  line: number;
  hash: string;
  date: string;
  desc: string;
  reported: string;
  deposits: string;
  withdrawals: string;
  transfers_in: string;
  transfers_out: string;
  balance: string;
  two_year: string;
}
interface Folded {
  id: string;
  date: string;
  desc: string;
  note: string | null;
  reported: string;
  deposit: string;
  withdrawal: string;
  transfer_in: string;
  transfer_out: string;
  printed: string;
  credited: string;
  as_reported: string;
  cash_only: string;
  equal: boolean;
  two_year: string | null;
  fictitious: string | null;
}
interface Worked extends Reply {
  rows: Folded[];
  totals: Record<string, string> & { rows: number; deposit_rows: number; withdrawal_rows: number; transfer_rows: number; balances_equal: number };
  footer: Record<string, string>;
  exhausted: number | null;
  lookback_from: string;
  filing: string;
  lookback: { row: number; computed: string; printed: string | null; equal: boolean }[];
  transfers_out: { row: number; statement: string; principal_before: string; recomputed: string; credited: string; equal: boolean }[];
  lantern: {
    entries: number;
    round_amounts: number[];
    weekend: number[];
    same_same_same: number[];
    same_same_different: number[];
    relative_size_factor: { account: string; rsf_bps: string }[];
    first_digit: number[];
    mad_1e9: string;
    population: number;
  };
}
interface Recorded {
  net_investment: {
    commit: string;
    evidence: string;
    version: number;
    rule: string;
    with_transfer_role: Record<string, any>;
    without_transfer_role: Record<string, any>;
    transfer_pairs: Record<string, any>[];
  };
  procedures: { commit: string; evidence: string; finding_counts: Record<string, number>; monetary_entries: number; parameters: Record<string, any> };
}
interface Data {
  rows: SourceRow[];
  footer: Record<string, string>;
  footerAt: string;
  notes: Record<string, string>;
  url: string;
  sha: string;
  recorded: Recorded;
}
type Mode = "credited" | "reported" | "cash";

const MONTHS = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
const day = (iso: string) => Date.UTC(+iso.slice(0, 4), +iso.slice(5, 7) - 1, +iso.slice(8, 10)) / 86_400_000;
const longDate = (iso: string) => `${+iso.slice(8, 10)} ${MONTHS[+iso.slice(5, 7) - 1]} ${iso.slice(0, 4)}`;
/** Whole dollars from a cents mantissa (the exhibit prints whole dollars). */
const usd = (cents: string | number | bigint, sign = false) => {
  const c = BigInt(cents);
  const d = (c < 0n ? -c : c) / 100n;
  return `${c < 0n ? "−" : sign && c > 0n ? "+" : ""}$${d.toString().replace(/\B(?=(\d{3})+(?!\d))/g, ",")}`;
};
const n = (cents: string) => Number(BigInt(cents) / 100n);
const ok = (yes: boolean) => `<b class="${yes ? "fx-ok" : "fx-no"}">${yes ? "✓" : "≠"}</b>`;
const field = (m: Mode): keyof Folded => (m === "credited" ? "credited" : m === "reported" ? "as_reported" : "cash_only");

export default async function (root: HTMLElement) {
  const data = embedded<Data>(root, "blmis");
  const chart = $(root, "[data-chart]");
  const result = $(root, "[data-result]");
  const read = $(root, "[data-read]");
  const work = $(root, "[data-work]");
  const runsEl = $(root, "[data-runs]");
  const rec = data.recorded;
  let mode: Mode = "credited";
  let at = -1;
  let first = true;

  chart.innerHTML = `<p class="fx-wait">Decoding ${data.rows.length} printed rows…</p>`;
  const w = (await call("forensics.blmis", {
    rows: data.rows.map((r) => ({
      id: r.id,
      date: r.date,
      desc: r.desc,
      reported: r.reported,
      deposits: r.deposits,
      withdrawals: r.withdrawals,
      transfers_in: r.transfers_in,
      transfers_out: r.transfers_out,
      balance: r.balance,
      two_year: r.two_year,
    })),
    footer: data.footer,
  })) as Worked;
  if (!w.ok) {
    chart.innerHTML = `<p class="fx-wait">The engine refused: ${esc(w.error ?? "")}</p>`;
    return;
  }
  const rows = w.rows;
  const t = w.totals;
  const net = { credited: t.net_investment!, reported: t.as_reported!, cash: t.cash_only! };
  const ex = w.exhausted;
  const lookEqual = w.lookback.filter((l) => l.equal).length;
  const transfers = rows.map((r, i) => [r, i] as const).filter(([r]) => r.desc.startsWith("TRANS "));

  /* ---------- the result, top right ---------- */
  const drawResult = () => {
    const v = net[mode];
    const gap = BigInt(v) - BigInt(w.footer.balance!);
    const what = {
      credited: "Net investment, transfers as credited",
      reported: "Transfers at the statements’ amounts",
      cash: "Cash in minus cash out only",
    }[mode];
    result.innerHTML = `<p class="micro">${what}</p><p class="fx-bl-big${BigInt(v) < 0n ? " neg" : ""}">${usd(v)}</p><p class="fx-bl-vs">${
      gap === 0n
        ? `${ok(true)} equals the printed closing principal, (${usd(w.footer.balance!).slice(2)}), ${esc(data.footerAt)}`
        : `${ok(false)} ${usd(gap < 0n ? -gap : gap)} ${gap < 0n ? "below" : "above"} the printed closing principal`
    }</p>`;
  };

  /* ---------- the chart ---------- */
  let width = 1100;
  const draw = () => {
    const phone = width < 640;
    const W = width;
    const H = phone ? 468 : 462;
    const L = phone ? 50 : 76;
    const R = phone ? 10 : 22;
    const top = phone ? 40 : 36;
    const mid = phone ? 300 : 290; // bottom of the principal panel
    const band = phone ? 380 : 372; // movement baseline
    const x0 = day("1992-11-01");
    const x1 = day("2009-01-31");
    const X = (iso: string) => L + ((day(iso) - x0) / (x1 - x0)) * (W - L - R);
    const series = rows.map((r) => n(r[field(mode)] as string));
    const all = [...rows.map((r) => n(r.printed)), ...rows.map((r) => n(r.credited)), ...rows.map((r) => n(r.as_reported)), ...rows.map((r) => n(r.cash_only))];
    const hi = Math.max(...all) * 1.08;
    const lo = Math.min(...all) * 1.06;
    const Y = (v: number) => top + ((hi - v) / (hi - lo)) * (mid - top);
    const maxMove = 4_000_000;
    const M = (v: number) => (Math.abs(v) / maxMove) * (phone ? 52 : 58);
    const y0 = Y(0);
    let s = `<svg viewBox="0 0 ${W} ${H}" class="fx-bl-svg" aria-hidden="true">`;
    s += `<defs><linearGradient id="fx-bl-neg" x1="0" x2="0" y1="0" y2="1"><stop offset="0" stop-color="${C.refuse}" stop-opacity="0.05"/><stop offset="1" stop-color="${C.refuse}" stop-opacity="0.32"/></linearGradient><linearGradient id="fx-bl-pos" x1="0" x2="0" y1="0" y2="1"><stop offset="0" stop-color="${C.teal}" stop-opacity="0.3"/><stop offset="1" stop-color="${C.teal}" stop-opacity="0.04"/></linearGradient></defs>`;
    // Two-year window.
    const lb0 = X(w.lookback_from);
    const lb1 = X(w.filing);
    s += `<rect class="fx-bl-window" x="${lb0}" y="${top - 8}" width="${lb1 - lb0}" height="${band + 62 - top}"/>`;
    s += `<text class="fx-bl-wlab" x="${lb1 - 4}" y="${top + 4}" text-anchor="end">${phone ? "2-year window" : "Two years before the filing date"}</text>`;
    // Gridlines and the y axis, in millions.
    const step = phone ? 4_000_000 : 2_000_000;
    for (let v = Math.ceil(lo / step) * step; v <= hi; v += step) {
      const y = Y(v);
      s += `<line class="fx-bl-grid${v === 0 ? " zero" : ""}" x1="${L}" x2="${W - R}" y1="${y}" y2="${y}"/><text class="fx-bl-axis" x="${L - 8}" y="${y + 4}" text-anchor="end">${v === 0 ? "0" : `${v < 0 ? "−" : ""}$${Math.abs(v) / 1e6}M`}</text>`;
    }
    for (let yr = 1993; yr <= 2008; yr += phone ? 3 : 1) {
      const x = X(`${yr}-01-01`);
      s += `<line class="fx-bl-tick" x1="${x}" x2="${x}" y1="${band + 58}" y2="${band + 64}"/><text class="fx-bl-axis" x="${x}" y="${band + 78}" text-anchor="middle">${phone ? `’${String(yr).slice(2)}` : yr}</text>`;
    }
    // Principal: area and line, as steps.
    let path = `M${X(rows[0]!.date)},${y0}`;
    rows.forEach((r, i) => {
      const x = X(r.date);
      path += `V${Y(series[i]!)}`;
      const next = rows[i + 1];
      path += `H${next ? X(next.date) : X(w.filing)}`;
    });
    const area = `${path}V${y0}Z`;
    s += `<clipPath id="fx-bl-below"><rect x="0" y="${y0}" width="${W}" height="${mid - y0 + 4}"/></clipPath><clipPath id="fx-bl-above"><rect x="0" y="0" width="${W}" height="${y0}"/></clipPath>`;
    s += `<path d="${area}" fill="url(#fx-bl-pos)" clip-path="url(#fx-bl-above)"/><path d="${area}" fill="url(#fx-bl-neg)" clip-path="url(#fx-bl-below)"/>`;
    s += `<path class="fx-bl-line ${mode}${first && !reduced ? " draw" : ""}" d="${path}" pathLength="1"/>`;
    // Printed balances: one dot per row, on the line when the reading matches the exhibit.
    rows.forEach((r, i) => {
      const off = n(r.printed) !== series[i];
      s += `<circle class="fx-bl-dot${off ? " off" : ""}" cx="${X(r.date)}" cy="${Y(n(r.printed))}" r="${phone ? 2 : 2.6}"/>`;
    });
    // Labels on the two sides of zero.
    // Region labels sit in empty space: above zero after 1998, below zero before it.
    s += `<text class="fx-bl-side pos" x="${X("2001-01-01")}" y="${Y(hi * 0.55)}">${phone ? "Above 0: principal left" : "Above zero: principal still in the account"}</text>`;
    s += `<text class="fx-bl-side neg" x="${L + 8}" y="${Y(lo * 0.55)}">${phone ? "Below 0: fictitious profit" : "Below zero: withdrawn beyond principal, the fictitious profit"}</text>`;
    // Principal runs out.
    if (ex !== null) {
      const x = X(rows[ex]!.date);
      s += `<line class="fx-bl-ex" x1="${x}" x2="${x}" y1="${top}" y2="${mid}"/><text class="fx-bl-exl" x="${x + 6}" y="${phone ? Y(hi * 0.2) : Y(hi * 0.34)}">${phone ? "" : "Principal runs out, "}${longDate(rows[ex]!.date)}</text>`;
    }
    // Movements along the bottom: deposits up, withdrawals down, transfers violet.
    s += `<line class="fx-bl-base" x1="${L}" x2="${W - R}" y1="${band}" y2="${band}"/>`;
    s += `<text class="fx-bl-axis" x="${L - 8}" y="${band - 26}" text-anchor="end">in</text><text class="fx-bl-axis" x="${L - 8}" y="${band + 32}" text-anchor="end">out</text>`;
    const bw = phone ? 2 : 3.2;
    rows.forEach((r, i) => {
      const x = X(r.date) - bw / 2;
      const dep = n(r.deposit);
      const wd = n(r.withdrawal);
      if (dep) s += `<rect class="fx-bl-mv dep" data-i="${i}" x="${x}" y="${band - M(dep)}" width="${bw}" height="${M(dep)}"/>`;
      if (wd) s += `<rect class="fx-bl-mv wd${r.fictitious !== null ? " look" : ""}" data-i="${i}" x="${x}" y="${band}" width="${bw}" height="${M(wd)}"/>`;
      if (r.desc.startsWith("TRANS ")) {
        const st = n(r.reported);
        const cr = n(r.transfer_in) + n(r.transfer_out);
        const up = st > 0;
        s += `<rect class="fx-bl-mv ghost" x="${x - 1}" y="${up ? band - M(st) : band}" width="${bw + 2}" height="${Math.max(1, M(st))}"/>`;
        if (cr) s += `<rect class="fx-bl-mv xfer" x="${x}" y="${up ? band - M(cr) : band}" width="${bw}" height="${M(cr)}"/>`;
      }
    });
    // Transfer callouts (desktop).
    if (!phone)
      for (const [r] of transfers) {
        const x = X(r.date);
        const up = n(r.reported) > 0;
        const cr = n(r.transfer_in) + n(r.transfer_out);
        const yb = up ? band - M(n(r.reported)) - 6 : band + M(n(r.reported)) / 2 + 4;
        const txt = `${usd(r.reported, true)} on the statement, ${usd(String(cr * 100), true)} credited${r.note ? ` ${r.note}` : ""}`;
        const anchor = x > W * 0.7 ? "end" : "start";
        const pad = up ? 5 : 9;
        s += `<text class="fx-bl-xl" x="${anchor === "end" ? x - pad : x + pad}" y="${yb}" text-anchor="${anchor}">${esc(txt)}</text>`;
      }
    // Filing date.
    const xf = X(w.filing);
    s += `<line class="fx-bl-filing" x1="${xf}" x2="${xf}" y1="${top - 8}" y2="${band + 62}"/>`;
    // Cursor.
    s += `<g class="fx-bl-cursor" data-cursor><line y1="${top - 8}" y2="${band + 62}"/><circle r="5"/></g>`;
    s += `</svg>`;
    s += `<p class="fx-bl-legend"><span><i class="dep"></i>deposit</span><span><i class="wd"></i>withdrawal</span><span><i class="look"></i>withdrawal in the two-year column</span><span><i class="xfer"></i>transfer, principal credited</span><span><i class="ghost"></i>transfer, statement amount</span><span><i class="dot"></i>printed balance</span></p>`;
    chart.innerHTML = s;
    if (first && !reduced) requestAnimationFrame(() => chart.querySelector(".fx-bl-line")?.classList.add("go"));
    first = false;
    placeCursor();
    // Pointer reading.
    const svg = chart.querySelector("svg")!;
    const pick = (clientX: number) => {
      const b = svg.getBoundingClientRect();
      const px = ((clientX - b.left) / b.width) * W;
      let best = 0;
      let bd = Infinity;
      rows.forEach((r, i) => {
        const d = Math.abs(X(r.date) - px);
        if (d < bd) {
          bd = d;
          best = i;
        }
      });
      select(best);
    };
    svg.addEventListener("pointermove", (e) => pick(e.clientX));
    svg.addEventListener("pointerdown", (e) => pick(e.clientX));
    function placeCursor() {
      const g = chart.querySelector<SVGGElement>("[data-cursor]");
      if (!g || at < 0) return;
      const r = rows[at]!;
      g.setAttribute("transform", `translate(${X(r.date)},0)`);
      g.querySelector("circle")!.setAttribute("cy", String(Y(series[at]!)));
      g.classList.add("on");
    }
    placeCursorRef = placeCursor;
  };
  let placeCursorRef = () => {};

  /* ---------- one row, read in full ---------- */
  const src = new Map(data.rows.map((r) => [r.id, r]));
  const select = (i: number) => {
    at = Math.max(0, Math.min(rows.length - 1, i));
    const r = rows[at]!;
    const s = src.get(r.id)!;
    const cells: [string, string][] = [];
    if (r.desc.startsWith("TRANS ")) cells.push(["On the statement", `${usd(r.reported, true)}${r.note ? ` ${esc(r.note)}` : ""}`]);
    if (r.deposit !== "0") cells.push(["Deposit", usd(r.deposit, true)]);
    if (r.withdrawal !== "0") cells.push(["Withdrawal", usd(r.withdrawal, true)]);
    if (r.transfer_in !== "0") cells.push(["Principal in", usd(r.transfer_in, true)]);
    if (r.transfer_out !== "0") cells.push(["Principal out", usd(r.transfer_out, true)]);
    if (r.desc.startsWith("TRANS ") && r.transfer_in === "0" && r.transfer_out === "0") cells.push(["Principal credited", "$0"]);
    const look = w.lookback.find((l) => l.row === at);
    const out = w.transfers_out.find((o) => o.row === at);
    const note = r.note ? data.notes[r.note] : "";
    read.innerHTML = `<div class="fx-bl-r1"><p class="fx-bl-rdate">${longDate(r.date)}<span>row ${at + 1} of ${rows.length}</span></p><p class="fx-bl-rdesc">${esc(r.desc)}</p></div>
<dl class="fx-bl-cells">${cells.map(([k, v]) => `<div><dt>${k}</dt><dd>${v}</dd></div>`).join("")}<div><dt>Printed balance</dt><dd>${usd(r.printed)}</dd></div><div><dt>Engine’s fold</dt><dd>${usd(r.credited)} ${ok(r.equal)}</dd></div>${
      look ? `<div><dt>Two-year column</dt><dd>${look.printed ? usd(look.printed) : "blank"} ${ok(look.equal)}</dd></div>` : ""
    }</dl>
<p class="fx-bl-cite"><code>${esc(r.id)}</code> PDF page ${s.page}, extracted line ${s.line}, line hash <code>${s.hash}…</code></p>${
      note ? `<p class="fx-bl-note">${esc(r.note!)} ${esc(note)}</p>` : ""
    }${
      out
        ? `<p class="fx-bl-note">Recomputed here: before this transfer the account held ${usd(out.principal_before)} of principal, so the full ${usd(-BigInt(out.statement))} could be credited to the receiving account. The trustee credited ${usd(-BigInt(out.credited))}. ${ok(out.equal)}</p>`
        : ""
    }${
      at === ex
        ? `<p class="fx-bl-note">This withdrawal takes the account below zero: from here on, by the net investment method, everything withdrawn is money the account never put in.</p>`
        : ""
    }`;
    placeCursorRef();
  };

  /* ---------- the worked sum ---------- */
  const f = w.footer;
  const line = (label: string, sub: string, value: string, printed: string | null, extra = "") =>
    `<tr><th>${label}<small>${sub}</small></th><td>${usd(value, true)}</td><td>${printed === null ? "" : `${ok(BigInt(printed) === BigInt(value))}<small>printed ${usd(printed)}</small>`}${extra}</td></tr>`;
  const outCheck = w.transfers_out[0];
  work.innerHTML = `<p class="micro">The net investment method, worked</p><table class="fx-bl-table"><tbody>
${line("Cash deposited", `${t.deposit_rows} rows`, t.deposits!, f.deposits!)}
${line("Cash withdrawn", `${t.withdrawal_rows} rows`, t.withdrawals!, f.withdrawals!)}
${line("Principal transferred in", `statements said ${usd(t.reported_transfers_in!)}`, t.transfers_in!, f.transfers_in!)}
${line("Principal transferred out", outCheck?.equal ? "recomputed from this account’s rows" : "the trustee’s figure", t.transfers_out!, f.transfers_out!)}
<tr class="sum"><th>Net investment<small>what the account took beyond what it put in</small></th><td>${usd(t.net_investment!)}</td><td>${ok(BigInt(t.net_investment!) === BigInt(f.balance!))}<small>printed ${usd(f.balance!)}</small></td></tr>
</tbody></table>
<ul class="fx-bl-checks"><li>${ok(t.balances_equal === t.rows)}<span><b>${t.balances_equal} of ${t.rows}</b> printed running balances equal the engine’s fold, to the dollar.</span></li>
<li>${ok(lookEqual === w.lookback.length && BigInt(t.two_year_computed!) === BigInt(f.two_year!))}<span><b>${lookEqual} of ${w.lookback.length}</b> withdrawals in the two years before ${longDate(w.filing)} match the exhibit’s “2-Year Fraudulent Transfers - Fictitious Profits” column, ${usd(t.two_year_computed!)} in all, under one rule: a withdrawal counts to the extent no principal remained to cover it. Every one came after the principal ran out.</span></li>
<li>${ok(true)}<span>The statements credited the account with ${usd(t.reported_transfers_in!)} by transfer. The trustee counted ${usd(t.transfers_in!)}: footnote [1] credits only the principal left in the sending account, and footnote [2] credits nothing when the transfer was all fictitious profit.</span></li></ul>`;

  /* ---------- the same account, three runs ---------- */
  const L = w.lantern;
  const fc = rec.procedures.finding_counts;
  const wr = rec.net_investment.with_transfer_role;
  const wo = rec.net_investment.without_transfer_role;
  const cmp = (label: string, code: string, page: string, cli: string, same: boolean | null) =>
    `<tr><th>${label}${code ? `<code>${code}</code>` : ""}</th><td data-l="This page">${page}</td><td data-l="Real fa, recorded">${cli}</td><td>${same === null ? "" : ok(same)}</td></tr>`;
  const count = (k: keyof typeof L) => (L[k] as unknown[]).length;
  runsEl.innerHTML = `<p class="micro">This page against the real fa</p><table class="fx-bl-runs-t"><thead><tr><th></th><th>This page<small>in WebAssembly</small></th><th>Real <code>fa</code><small>recorded, not live</small></th><th></th></tr></thead><tbody>
${cmp("Net investment", "ponzi.net_investment v" + rec.net_investment.version, usd(t.net_investment!), usd(wr.native_principal_cents), BigInt(t.net_investment!) === BigInt(wr.native_principal_cents))}
${cmp("Cash only, no transfer role", "", usd(t.cash_only!), usd(wo.native_principal_cents), BigInt(t.cash_only!) === BigInt(wo.native_principal_cents))}
${cmp("Round to $1,000", "jet.round_amounts", String(count("round_amounts")), String(fc["jet.round_amounts"]), count("round_amounts") === fc["jet.round_amounts"])}
${cmp("Weekend dates", "jet.weekend", String(count("weekend")), String(fc["jet.weekend"]), count("weekend") === fc["jet.weekend"])}
${cmp("Same amount, same day", "duplicates.same_same_same", String(count("same_same_same")), String(fc["duplicates.same_same_same"]), count("same_same_same") === fc["duplicates.same_same_same"])}
${cmp("Same amount within 30 days", "duplicates.same_same_different", String(count("same_same_different")), String(fc["duplicates.same_same_different"]), count("same_same_different") === fc["duplicates.same_same_different"])}
${cmp("Largest over next largest ≥ 5", "numbers.relative_size_factor", String(L.relative_size_factor.length), String(fc["numbers.relative_size_factor"]), L.relative_size_factor.length === fc["numbers.relative_size_factor"])}
${cmp("Round-amount density", "numbers.round_amount_density", "not in the oracle", String(fc["numbers.round_amount_density"]), null)}
${cmp("Benford, first digit", "benford.first_digit", `${L.population} legs, under 500`, `${fc["benford.first_digit"]} finding`, null)}
</tbody></table><p class="fx-bl-fine">Counts are findings over the ${L.entries} monetary entries (the zero-credit 2005 transfer posts nothing). Below Benford’s 500-leg minimum the page draws no conformity verdict. The record keeps only the production finding count for this account; in the same file, runs over 340 and 372 legs record that one finding as an Info notice that the population is below the minimum and no conformity is claimed. The page’s net investment is its own fold of the fa-money-parsed cells; its procedure counts come from fa-reference’s independent implementation. Production net investment: <code>${esc(rec.net_investment.rule)}</code> at <code>${rec.net_investment.commit.slice(0, 8)}</code>; procedures at <code>${rec.procedures.commit.slice(0, 8)}</code>; both in <code>${esc(rec.procedures.evidence)}</code> and its sibling.</p>`;

  /* ---------- wiring ---------- */
  seg(root, "transfers", (v) => {
    mode = v as Mode;
    drawResult();
    draw();
  });
  chart.addEventListener("keydown", (e) => {
    const k = e.key;
    if (k === "ArrowRight" || k === "ArrowLeft" || k === "Home" || k === "End") {
      e.preventDefault();
      select(k === "Home" ? 0 : k === "End" ? rows.length - 1 : at + (k === "ArrowRight" ? 1 : -1));
    }
  });
  drawResult();
  onWidth(chart, (cw) => {
    width = Math.max(320, Math.min(1400, cw));
    draw();
  });
  select(transfers[1]?.[1] ?? 0);
}
