/**
 * Currency in the close. Left: every declared pair's translation residual, as production Concordat's
 * matcher reported it, against the bound it enforces; moving the bound reruns the whole close.
 * Right: one company's trial balance translated by the oracle's current-rate method, line by line at
 * the slider's closing rate, and its cumulative translation adjustment across closing rates
 * (`group.translate`, which returns every line at all 17 rates).
 */
import { call } from "../client/engine";
import { $, $$, esc, line } from "./lib";
import { group, local, rate, usd, type Group } from "./_world-run";

const BOUNDS = [0, 1, 10, 100, 1_000, 2_500, 5_000, 10_000, 20_000, 50_000];
/** The strip's axis: $0.01 to $100,000, on a log scale. */
const LO = -2;
const HI = 5;

export default async function (root: HTMLElement) {
  const strip = $<SVGSVGElement>(root, "svg[data-strip]");
  const boundInput = $<HTMLInputElement>(root, '[data-range="gxbound"] input');
  const boundOut = $<HTMLOutputElement>(root, '[data-range="gxbound"] output');
  const said = $(root, "[data-said]");
  const counts = $(root, "[data-counts]");

  const g = await group({ fix_transit: true, fix_rate: true });
  drawStrip(strip, g);
  // On a narrow screen the strip scrolls sideways: start where the pairs are.
  const scroller = strip.parentElement!;
  scroller.scrollLeft = scroller.scrollWidth - scroller.clientWidth;
  const nonzero = g.pairs.filter((p) => p.residual !== 0n);
  const zero = g.pairs.length - nonzero.length;
  counts.innerHTML = `<div><b>${g.pairs.length.toLocaleString("en-US")}</b><span>declared pairs</span></div><div><b>${zero.toLocaleString("en-US")}</b><span>match to the cent</span></div><div class="bs"><b>${nonzero.filter((p) => !p.pl).length}</b><span>balances a cent apart</span></div><div class="pl"><b>${nonzero.filter((p) => p.pl).length}</b><span>flows further apart</span></div>`;

  let ticket = 0;
  let wait = 0;
  const setBound = (k: number) => {
    const dollars = BOUNDS[k]!;
    const cents = BigInt(dollars * 100);
    const text = dollars === 0 ? "$0, exact" : `$${dollars.toLocaleString("en-US")}`;
    boundOut.textContent = text;
    boundInput.setAttribute("aria-valuetext", text);
    boundInput.style.setProperty("--p", `${(k / (BOUNDS.length - 1)) * 100}%`);
    const over = g.pairs.filter((p) => (p.residual < 0n ? -p.residual : p.residual) > cents);
    $(strip, ".gx-bound").setAttribute("transform", `translate(${xOf(dollars).toFixed(1)} 0)`);
    for (const dot of $$<SVGCircleElement>(strip, "circle[data-r]")) dot.classList.toggle("over", Number(dot.dataset.r) * 100 > Number(cents));
    said.innerHTML = `<p><b class="${over.length ? "no-text" : "ok-text"}">${over.length} refused</b> at ${esc(text)}: ${over.length ? `${over.filter((p) => !p.pl).length} balances and ${over.filter((p) => p.pl).length} flows.` : "every pair is inside the bound."}</p><p class="gx-wait">Running the close at this bound…</p>`;
    clearTimeout(wait);
    const mine = ++ticket;
    wait = window.setTimeout(async () => {
      const run = await group({ fix_transit: true, fix_rate: true, bound: dollars * 100 });
      if (mine !== ticket) return;
      const r = run.run;
      $(said, ".gx-wait").outerHTML = r.ok
        ? `<p class="ok-text">consolidate() closes the group: ${r.entries!.toLocaleString("en-US")} entries, every difference inside the bound posted to its difference account.</p>`
        : `<p class="no-text">consolidate() refuses at <code>${esc(r.pair ?? "")}</code>: residual ${usd(r.residual ?? "0", "exact")}.</p>`;
    }, 120);
  };
  boundInput.addEventListener("input", () => setBound(Number(boundInput.value)));
  setBound(Number(boundInput.value));

  await translation(root, g);
}

const xOf = (dollars: number) => {
  const v = Math.log10(Math.max(dollars, 10 ** LO));
  return 60 + ((v - LO) / (HI - LO)) * 885;
};

function drawStrip(svg: SVGSVGElement, g: Group) {
  // Each pair a dot at its residual; dots in the same column stack outward from the middle,
  // closer together in a crowded column so every one stays inside the plot.
  const nonzero = g.pairs
    .filter((p) => p.residual !== 0n)
    .map((p) => ({ p, dollars: Math.abs(Number(p.residual)) / 100 }))
    .sort((a, b) => a.dollars - b.dollars);
  const colOf = (dollars: number) => Math.round(xOf(dollars) / 7);
  const sizes = new Map<number, number>();
  for (const { dollars } of nonzero) sizes.set(colOf(dollars), (sizes.get(colOf(dollars)) ?? 0) + 1);
  const seen = new Map<number, number>();
  const dots = nonzero
    .map(({ p, dollars }) => {
      const col = colOf(dollars);
      const k = seen.get(col) ?? 0;
      seen.set(col, k + 1);
      const step = Math.min(7, 200 / sizes.get(col)!);
      const y = 150 + (k % 2 ? 1 : -1) * Math.ceil(k / 2) * step;
      return `<circle data-r="${dollars}" class="${p.pl ? "pl" : "bs"}" cx="${(col * 7).toFixed(1)}" cy="${y.toFixed(1)}" r="3"><title>${esc(`${p.pl ? "Flow" : "Balance"} pair ${g.members[p.a]!.code} and ${g.members[p.b]!.code}: ${usd(p.residual, "exact")}`)}</title></circle>`;
    })
    .join("");
  const ticks = [-2, -1, 0, 1, 2, 3, 4, 5]
    .map((e) => {
      const x = xOf(10 ** e);
      const label = e < 0 ? `${Math.round(10 ** e * 100)}¢` : `$${(10 ** e).toLocaleString("en-US")}`;
      return `<g class="gx-tick" transform="translate(${x.toFixed(1)} 0)"><line y1="40" y2="262"/><text y="286" text-anchor="middle">${label}</text></g>`;
    })
    .join("");
  const zero = g.pairs.filter((p) => p.residual === 0n).length;
  svg.innerHTML = `${ticks}<g class="gx-zero"><rect x="0" y="60" width="34" height="180" rx="6"/><text x="17" y="150" text-anchor="middle" dominant-baseline="middle">${zero}</text><text x="17" y="286" text-anchor="middle">exact</text></g>${dots}<g class="gx-bound"><line y1="24" y2="262"/><text y="16" text-anchor="middle">bound</text></g>`;
}

/* ---------- One company, translated ---------- */

const KIND: Record<number, string> = { 1: "closing", 2: "closing", 3: "historical", 4: "average", 5: "average" };

async function translation(root: HTMLElement, g: Group) {
  const pick = $(root, '[data-seg="gxco"]');
  const table = $<HTMLTableElement>(root, "table[data-tr]");
  const figs = $(root, "[data-ctafig]");
  const curve = $<SVGSVGElement>(root, "svg[data-curve]");
  const closeInput = $<HTMLInputElement>(root, '[data-range="gxclose"] input');
  const closeOut = $<HTMLOutputElement>(root, '[data-range="gxclose"] output');
  let data: any = null;
  /** The translated lines in table order: [account, name, side, local, USD at each of the 17 closing rates]. */
  let lines: [number, string, string, string, string[]][] = [];
  let ticket = 0;

  const show = (step: number) => {
    if (!data) return;
    const ppm = step * 25_000;
    const point = (data.curve as [number, string][]).find(([p]) => p === ppm)!;
    const at = step + 8;
    const cells = $$<HTMLTableCellElement>(table, "td[data-u]");
    lines.forEach(([, , side, , u], k) => {
      const cell = cells[k]!;
      const text = `${side === "D" ? "" : "−"}${usd(u[at]!, "exact").replace("$", "")}`;
      cell.classList.toggle("moved", u[at] !== u[8]);
      cell.textContent = text;
    });
    $(table, "td[data-cta]").textContent = usd(-BigInt(point[1]), "exact").replace("$", "");
    const close = (BigInt(data.close) * BigInt(1_000_000 + ppm)) / 1_000_000n;
    const text = `${rate(close)} USD per ${data.ccy}${step ? ` (${step > 0 ? "+" : "−"}${Math.abs(step * 2.5)}%)` : ""}`;
    closeOut.textContent = text;
    closeInput.setAttribute("aria-valuetext", text);
    closeInput.style.setProperty("--p", `${((step + 8) / 16) * 100}%`);
    const cta = BigInt(point[1]);
    figs.innerHTML = `<div class="gx-big ${cta < 0n ? "neg" : ""}"><small>Cumulative translation adjustment</small><b>${usd(cta, "exact", true)}</b><span>${cta < 0n ? "A debit in equity: at this rate the currency is weaker than when the company’s equity went in." : "A credit in equity: at this rate the currency is stronger than when the company’s equity went in."}</span></div>`;
    const pts = (data.curve as [number, string][]).map(([p, v]) => [p, Number(v)] as const);
    const lo = Math.min(...pts.map(([, v]) => v), 0);
    const hi = Math.max(...pts.map(([, v]) => v), 0);
    const X = (p: number) => 20 + ((p + 200_000) / 400_000) * 460;
    const Y = (v: number) => 150 - ((v - lo) / (hi - lo || 1)) * 130;
    curve.innerHTML = `<line class="zero" x1="20" x2="480" y1="${Y(0).toFixed(1)}" y2="${Y(0).toFixed(1)}"/><path d="${line(pts.map(([p, v]) => [X(p), Y(v)]))}"/><circle cx="${X(ppm).toFixed(1)}" cy="${Y(Number(cta)).toFixed(1)}" r="5"/><text x="20" y="170">−20%</text><text x="250" y="170" text-anchor="middle">closing rate</text><text x="480" y="170" text-anchor="end">+20%</text>`;
  };

  const load = async (code: string) => {
    const mine = ++ticket;
    const r = await call("group.translate", { member: code, close_ppm: 0 });
    if (mine !== ticket) return;
    if (!r.ok) throw Error(r.error);
    data = r;
    const scale = r.scale as number;
    // A stable sort keeps two lines on one account in the engine's order.
    lines = (r.lines as typeof lines).slice().sort((a, b) => a[0] - b[0]);
    const body = lines
      .map(([code, name, side, loc]) => {
        const k = code === 1600 ? 3 : Math.floor(code / 1000);
        const rk = code === 1600 ? "historical" : KIND[k];
        const badge = (extra = "") => `<span class="gx-rk ${rk}${extra}">${rk}</span>`;
        return `<tr><td><code>${code}</code> ${esc(name)}${badge(" gx-rk-m")}</td><td class="num">${side === "D" ? "" : "−"}${local(loc, scale)}</td><td>${badge()}</td><td class="num" data-u></td></tr>`;
      })
      .join("");
    table.innerHTML = `<thead><tr><th>Account</th><th class="r">${esc(r.ccy)}</th><th>Rate</th><th class="r">USD</th></tr></thead><tbody>${body}
<tr class="gx-sum"><td>Retained earnings brought forward</td><td class="num">${local(-BigInt(r.re_local), scale)}</td><td><span class="gx-rk historical">as carried</span></td><td class="num">${usd(-BigInt(r.re_usd), "exact").replace("$", "")}</td></tr>
<tr class="gx-sum cta"><td>Cumulative translation adjustment</td><td class="num"></td><td><span class="gx-rk plug">balances</span></td><td class="num" data-cta></td></tr></tbody>`;
    const m = g.members.find((x) => x.code === code)!;
    $(root, "[data-trname]").innerHTML = `<b>${esc(r.name)}</b> keeps its books in ${esc(r.ccy)}${scale !== 2 ? `, ${scale} decimals` : ""}. Closing rate ${rate(r.close)}, average ${rate(r.avg)}, historical ${rate(r.hist)} (capital paid in ${esc(r.founded)}). ${m.bps < 10000 ? `The group holds ${m.bps / 100}%.` : ""}`;
    show(Number(closeInput.value));
  };
  pick.addEventListener("click", (e) => {
    const b = (e.target as Element).closest<HTMLButtonElement>("button");
    if (!b) return;
    for (const x of $$<HTMLButtonElement>(pick, "button")) x.setAttribute("aria-pressed", String(x === b));
    closeInput.value = "0";
    void load(b.dataset.v!);
  });
  closeInput.addEventListener("input", () => show(Number(closeInput.value)));
  const first = $$<HTMLButtonElement>(pick, "button").find((b) => b.getAttribute("aria-pressed") === "true")!;
  await load(first.dataset.v!);
}
