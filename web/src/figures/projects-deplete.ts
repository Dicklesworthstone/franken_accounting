/**
 * Units-of-production depletion of Brenmarra's mine development by fa-money's cumulative law (tonnes
 * in place of periods), against the rounded-rate shortcut; and the SAG and ball mills' straight-line
 * schedule month by month, the way the book posted it.
 */
import { call, money, type Reply } from "../client/engine";
import { $, esc, onWidth, range } from "./lib";
import { book, short } from "./_projects-book";

interface Year {
  year: number;
  tonnes: number;
  charge: string;
  cumulative: string;
  naive: string;
  naive_cumulative: string;
  naive_rate: string;
}
interface Depletion extends Reply {
  reserve: number;
  plan_total: number;
  years: Year[];
  total: string;
  naive_total: string;
  naive_gap: string;
  gap: string;
  straight_line?: { cost: string; life: number; final: string; monthly: string[]; distinct: [string, number][]; naive_each: string; naive_gap: string };
}

const grouped = (n: number) => n.toLocaleString("en-US");
const rate = (r: string) => `${(Number(r) / 10000).toFixed(4)}`;

export default async function (root: HTMLElement) {
  const b = await book();
  const chart = $(root, "[data-chart]");
  const reads = $(root, "[data-reads]");
  const strip = $(root, "[data-strip]");
  const slSay = $(root, "[data-sl-say]");
  const slTitle = $(root, "[data-sl-title]");
  const mine = b.register.find((r) => r.account === "1660")!;
  const mills = b.register.find((r) => r.account === "1812")!;
  let width = 0;
  let last: Depletion | null = null;
  let seq = 0;
  let timer = 0;

  const revise = range(root, "revise", (v) => (v === 0 ? "never" : String(2027 + v)), () => schedule());
  const by = range(root, "by", (v) => `${v > 0 ? "+" : v < 0 ? "−" : ""}${Math.abs(v)}%`, () => schedule());

  function schedule() {
    clearTimeout(timer);
    timer = window.setTimeout(run, 60);
  }

  async function run() {
    const mineSeq = ++seq;
    const r = (await call("projects.deplete", {
      cost: mine.cost,
      revise_year: revise.value === 0 ? -1 : revise.value,
      revision_bp: by.value * 100,
      sl_cost: mills.cost,
      sl_life: mills.life,
    })) as Depletion;
    if (mineSeq !== seq) return;
    if (!r.ok) {
      reads.innerHTML = `<p class="no-text">${esc(r.error ?? "")}</p>`;
      return;
    }
    last = r;
    draw(r);
  }

  function drawChart(r: Depletion) {
    const w = width;
    const phone = w < 620;
    const h = phone ? 300 : 340;
    const L = phone ? 46 : 60;
    const R = phone ? 46 : 64;
    const T = 14;
    const mid = Math.round(h * 0.62);
    const B = 24;
    const n = r.years.length;
    const step = (w - L - R) / n;
    const x = (i: number) => L + i * step;
    const cost = Number(mine.cost) / 100;
    const maxCharge = Math.max(...r.years.map((y) => Number(y.charge) / 100));
    const yc = (v: number) => T + (mid - T - 8) * (1 - v / maxCharge);
    const yb = (v: number) => T + (mid - T - 8) * (1 - v / cost);
    const gaps = r.years.map((y) => (Number(y.cumulative) - Number(y.naive_cumulative)) / 100);
    const gmax = Math.max(1, ...gaps.map(Math.abs));
    const yg = (v: number) => mid + 18 + (h - B - mid - 18) * (0.5 - v / (2 * gmax));
    const revisedAt = revise.value > 0 && by.value !== 0 ? revise.value : -1;
    let s = "";
    for (const t of [0, 0.5, 1]) s += `<line class="pj-grid" x1="${L}" x2="${w - R}" y1="${yc(t * maxCharge)}" y2="${yc(t * maxCharge)}"/><text class="pj-axis" x="${L - 6}" y="${yc(t * maxCharge) + 4}" text-anchor="end">${t ? `${(t * maxCharge / 1e6).toFixed(1)}M` : "0"}</text><text class="pj-axis pj-book-t" x="${w - R + 6}" y="${yb(t * cost) + 4}">${t ? `${(t * cost / 1e6).toFixed(0)}M` : "0"}</text>`;
    r.years.forEach((y, i) => {
      const v = Number(y.charge) / 100;
      s += `<rect class="pj-charge${i === revisedAt ? " rev" : ""}" x="${(x(i) + step * 0.15).toFixed(1)}" y="${yc(v).toFixed(1)}" width="${(step * 0.7).toFixed(1)}" height="${(yc(0) - yc(v)).toFixed(1)}"><title>${y.year}: ${grouped(y.tonnes)} t, charge ${money(y.charge)}; shortcut ${money(y.naive)} at ${rate(y.naive_rate)} per tonne</title></rect>`;
      if (i % (phone ? 6 : 4) === 0 || i === n - 1) s += `<text class="pj-axis" x="${x(i) + step / 2}" y="${h - 6}" text-anchor="middle">${y.year}</text>`;
    });
    const carry = [`${x(0)},${yb(cost)}`, ...r.years.map((y, i) => `${x(i + 1)},${yb(cost - Number(y.cumulative) / 100)}`)].join(" L");
    s += `<path class="pj-book" d="M${carry}"/>`;
    if (revisedAt > 0) s += `<line class="pj-rev" x1="${x(revisedAt)}" x2="${x(revisedAt)}" y1="${T}" y2="${h - B}"/><text class="pj-rev-t" x="${x(revisedAt) + 5}" y="${mid + 2}">reserve ${by.value > 0 ? "+" : "−"}${Math.abs(by.value)}%</text>`;
    // The shortcut's running difference from the exact law, in dollars.
    s += `<line class="pj-grid" x1="${L}" x2="${w - R}" y1="${yg(0)}" y2="${yg(0)}"/><text class="pj-axis" x="${L - 6}" y="${yg(0) + 4}" text-anchor="end">0</text><text class="pj-axis" x="${L - 6}" y="${yg(gmax) + 4}" text-anchor="end">+${short(String(Math.round(gmax * 100)), 1)}</text><text class="pj-axis" x="${L - 6}" y="${yg(-gmax) + 4}" text-anchor="end">−${short(String(Math.round(gmax * 100)), 1)}</text>`;
    const gl = [`${x(0)},${yg(0)}`, ...gaps.map((g, i) => `${x(i + 1)},${yg(g)}`)].join(" L");
    s += `<path class="pj-naive" d="M${gl}"/><circle class="pj-naive-dot" cx="${x(n)}" cy="${yg(gaps[n - 1]!)}" r="3.5"/><text class="pj-naive-t" x="${x(n) + 6}" y="${yg(gaps[n - 1]!) + 4}">${esc(short(r.naive_gap))}</text>`;
    s += `<text class="pj-sub" x="${L}" y="${mid + 12}">Exact law less shortcut, cumulative</text>`;
    chart.innerHTML = `<svg viewBox="0 0 ${w} ${h}" width="${w}" height="${h}" role="img" aria-label="Depletion charge by year from 2027, carrying amount falling to zero, and the shortcut's running difference">${s}</svg>`;
  }

  function drawReads(r: Depletion) {
    const first = r.years[0]!;
    const lastYear = r.years[r.years.length - 1]!;
    const cell = (label: string, value: string, note: string, cls = "") => `<div class="read ${cls}"><small>${esc(label)}</small><b>${esc(value)}</b><span>${esc(note)}</span></div>`;
    const bookCharge = b.balance_sheet.assets.find((a) => a.account === "1659")?.amounts[2] ?? "0";
    const agrees = BigInt(bookCharge) === -BigInt(first.charge);
    reads.innerHTML =
      cell("Cost to deplete", money(mine.cost), `${grouped(r.reserve)} t of reserve; the plan mines ${grouped(r.plan_total)} t`) +
      cell("2027 charge, Apr–Dec", money(first.charge), agrees ? "equals the book’s 1659 balance at 31 Dec 2027" : "differs from the book’s 1659 balance", agrees ? "" : "pj-read-bad") +
      cell(`Left after ${lastYear.year}, exact law`, money(r.gap), "cumulative target, rounded, less what is recognized", "pj-read-ok") +
      cell(`Left after ${lastYear.year}, shortcut`, money(r.naive_gap, 2, { sign: true }), `rate ${rate(first.naive_rate)} per tonne, rounded to four decimals${r.years.some((y) => y.naive_rate !== first.naive_rate) ? `, then ${rate(lastYear.naive_rate)}` : ""}`, BigInt(r.naive_gap) === 0n ? "" : "pj-read-bad");
  }

  function drawStrip(r: Depletion) {
    const sl = r.straight_line;
    if (!sl) return;
    const [base, plus] = [sl.distinct[0]!, sl.distinct[1]];
    const cells = sl.monthly
      .map((m, i) => {
        const up = plus && m === plus[0];
        const year = 2027 + Math.floor((i + 3) / 12);
        const month = ((i + 3) % 12) + 1;
        return `<i class="${up ? "up" : ""}${i < 9 ? " booked" : ""}" title="${year}-${String(month).padStart(2, "0")}: ${money(m)}"></i>`;
      })
      .join("");
    slTitle.textContent = `1812 SAG and ball mills, ${money(sl.cost)} straight line over ${sl.life} months from April 2027`;
    strip.innerHTML = `<div class="pj-strip-grid" role="img" aria-label="${sl.life} monthly charges; ${plus ? plus[1] : 0} of them one cent larger">${cells}</div>`;
    slSay.innerHTML = `${grouped(base[1])} months charge ${esc(money(base[0]))}${plus ? ` and <b class="pj-up">${grouped(plus[1])} charge ${esc(money(plus[0]))}</b>` : ""}, wherever the rounded cumulative target steps up a cent; the total is ${esc(money(sl.final))}, exactly the cost. Dividing once and posting ${esc(money(sl.naive_each))} every month leaves ${esc(money(sl.naive_gap))} on the books at the end of life. The outlined cells are the nine months the book posted in 2027.`;
  }

  function draw(r: Depletion) {
    if (!width) return;
    drawChart(r);
    drawReads(r);
    drawStrip(r);
  }

  onWidth(chart, (w) => {
    width = w;
    if (last) draw(last);
  });
  await run();
}
