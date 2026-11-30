/**
 * The cost waterfall: contracts and accruals into the CIP accounts, and on 1 April 2027 the CIP
 * accounts into the asset register, all from the oracle's book. Below, fa-statements' roll-forward
 * for each year (with an entry left out, to see it refused) and its balance sheets.
 */
import { money } from "../client/engine";
import { $, esc, onWidth, seg } from "./lib";
import { book, short, WBS_COLOURS, type Book, type RollForward } from "./_projects-book";

interface Node {
  id: string;
  label: string;
  sub: string;
  value: number;
  colour: string;
  col: number;
  y?: number;
  h?: number;
  outY?: number;
  inY?: number;
}
interface Flow {
  from: string;
  to: string;
  value: number;
  colour: string;
}

const BUCKET_CLASS: Record<number, string> = { 1: "Original", 3: "Resolution", 7: "Adjusting" };
const COMPONENT_ORDER = ["1816", "1811", "1812", "1813", "1814", "1815", "1660"];
const WBS_OF: Record<string, string[]> = { "1816": ["100"], "1811": ["200"], "1812": ["300", "300S"], "1813": ["400"], "1814": ["500"], "1815": ["600"], "1660": ["800"] };

export default async function (root: HTMLElement) {
  const sankeyEl = $(root, "[data-sankey]");
  const entryEl = $(root, "[data-entry]");
  const rfEl = $(root, "[data-rf]");
  const bsEl = $(root, "[data-bs]");
  const omitEl = $<HTMLSelectElement>(root, "[data-omit]");
  const base = await book();
  let width = 0;
  let current: Book = base;
  const fy = seg(root, "fy", () => drawRf());

  /* ---------- The waterfall ---------- */
  function graph(b: Book, phone: boolean) {
    const nodes: Node[] = [];
    const flows: Flow[] = [];
    const end = b.months[26]!;
    const cip = b.wbs.map((l, k) => ({ ...l, value: Number(end.actual[k] ?? "0") / 100 }));
    const idc = Number(end.idc) / 100;
    if (!phone) {
      for (const l of cip) {
        for (const p of b.packages.filter((x) => x.account === l.account && Number(x.posted) > 0))
          nodes.push({ id: p.id, label: p.id, sub: p.name, value: Number(p.posted) / 100, colour: WBS_COLOURS[l.code] ?? "#a3e635", col: 0 });
      }
      nodes.push({ id: "interest", label: "Interest", sub: "Facility interest to 31 March 2027, capitalized", value: idc, colour: WBS_COLOURS["900"]!, col: 0 });
      for (const n of nodes.filter((x) => x.col === 0)) {
        const account = n.id === "interest" ? "1710-900" : b.packages.find((p) => p.id === n.id)!.account;
        flows.push({ from: n.id, to: account, value: n.value, colour: n.colour });
      }
    }
    for (const l of cip) nodes.push({ id: l.account, label: l.account, sub: l.name.replace(/^CIP: /, ""), value: l.value, colour: WBS_COLOURS[l.code] ?? "#a3e635", col: 1 });
    nodes.push({ id: "1710-900", label: "1710-900", sub: "Capitalized borrowing costs", value: idc, colour: WBS_COLOURS["900"]!, col: 1 });
    for (const id of COMPONENT_ORDER) {
      const r = b.register.find((x) => x.account === id)!;
      nodes.push({ id, label: id, sub: `${r.name}${r.life ? ` · ${r.life / 12} years` : " · units of production"}`, value: Number(r.cost) / 100, colour: WBS_COLOURS[WBS_OF[id]![0]!]!, col: 2 });
      for (const w of WBS_OF[id]!) {
        const l = cip.find((x) => x.code === w);
        if (l && l.value) flows.push({ from: l.account, to: id, value: l.value, colour: WBS_COLOURS[w]! });
      }
      if (Number(r.owners)) flows.push({ from: "1710-700", to: id, value: Number(r.owners) / 100, colour: WBS_COLOURS["700"]! });
      if (Number(r.idc)) flows.push({ from: "1710-900", to: id, value: Number(r.idc) / 100, colour: WBS_COLOURS["900"]! });
    }
    return { nodes: nodes.filter((n) => n.value > 0), flows };
  }

  function drawSankey(b: Book) {
    const phone = width < 700;
    const { nodes, flows } = graph(b, phone);
    const cols = phone ? [1, 2] : [0, 1, 2];
    const w = width;
    const h = phone ? 560 : 640;
    const labelW = phone ? 0 : 250;
    const nodeW = 12;
    const xs: Record<number, number> = phone ? { 1: 4, 2: w - nodeW - 4 } : { 0: 64, 1: Math.round(w * 0.4), 2: w - labelW - nodeW };
    const total = Math.max(...cols.map((c) => nodes.filter((n) => n.col === c).reduce((s, n) => s + n.value, 0)));
    for (const c of cols) {
      const list = nodes.filter((n) => n.col === c);
      const gap = c === 0 ? 2 : phone ? 10 : 8;
      const scale = (h - gap * (list.length - 1)) / total;
      let y = 0;
      for (const n of list) {
        n.y = y;
        n.h = Math.max(1, n.value * scale);
        n.outY = y;
        n.inY = y;
        y += n.h + gap;
      }
    }
    const scaleOf = (n: Node) => n.h! / n.value;
    const byId = new Map(nodes.map((n) => [n.id, n]));
    let bands = "";
    for (const f of flows) {
      const a = byId.get(f.from);
      const z = byId.get(f.to);
      if (!a || !z) continue;
      const t1 = f.value * scaleOf(a);
      const t2 = f.value * scaleOf(z);
      const x1 = xs[a.col]! + nodeW;
      const x2 = xs[z.col]!;
      const y1 = a.outY!;
      const y2 = z.inY!;
      a.outY! += t1;
      z.inY! += t2;
      const mx = (x1 + x2) / 2;
      bands += `<path class="pj-band" data-a="${esc(f.from)}" data-b="${esc(f.to)}" fill="${f.colour}" d="M${x1},${y1.toFixed(2)} C${mx},${y1.toFixed(2)} ${mx},${y2.toFixed(2)} ${x2},${y2.toFixed(2)} L${x2},${(y2 + t2).toFixed(2)} C${mx},${(y2 + t2).toFixed(2)} ${mx},${(y1 + t1).toFixed(2)} ${x1},${(y1 + t1).toFixed(2)} Z"><title>${esc(`${f.from} → ${f.to}: ${f.value.toLocaleString("en-US", { minimumFractionDigits: 2, maximumFractionDigits: 2 })}`)}</title></path>`;
    }
    let marks = "";
    for (const n of nodes) {
      if (!cols.includes(n.col)) continue;
      const x = xs[n.col]!;
      const big = n.h! >= 9;
      let label = "";
      if (n.col === 0 && big) label = `<text class="pj-sk-l" x="${x - 6}" y="${n.y! + n.h! / 2 + 4}" text-anchor="end">${esc(n.label)}</text>`;
      if (n.col === 1 && (big || phone))
        label = `<text class="pj-sk-l" x="${x + nodeW + 6}" y="${n.y! + Math.min(n.h! / 2, 12) + 4}">${esc(n.label)} <tspan class="pj-sk-v">${esc(short(String(Math.round(n.value * 100))))}</tspan></text>`;
      if (n.col === 2)
        label = phone
          ? `<text class="pj-sk-l" x="${x - 6}" y="${n.y! + Math.min(n.h! / 2, 12) + 4}" text-anchor="end">${esc(n.label)} <tspan class="pj-sk-v">${esc(short(String(Math.round(n.value * 100))))}</tspan></text>`
          : `<text class="pj-sk-l" x="${x + nodeW + 8}" y="${n.y! + 13}">${esc(n.label)} <tspan class="pj-sk-v">${esc(short(String(Math.round(n.value * 100))))}</tspan></text><text class="pj-sk-s" x="${x + nodeW + 8}" y="${n.y! + 27}">${esc(n.sub)}</text>`;
      marks += `<g class="pj-node" tabindex="0" role="button" data-id="${esc(n.id)}" aria-label="${esc(`${n.label} ${n.sub}`)}"><rect x="${x}" y="${n.y!.toFixed(2)}" width="${nodeW}" height="${n.h!.toFixed(2)}" fill="${n.colour}" rx="2"/>${label}</g>`;
    }
    const heads = phone
      ? `<text class="pj-sk-h" x="4" y="-10">CIP, 31 Mar 2027</text><text class="pj-sk-h" x="${w - 4}" y="-10" text-anchor="end">Register, 1 Apr 2027</text>`
      : `<text class="pj-sk-h" x="0" y="-10">Contracts and accruals</text><text class="pj-sk-h" x="${xs[1]}" y="-10">CIP accounts, 31 Mar 2027</text><text class="pj-sk-h" x="${xs[2]}" y="-10">Asset register, 1 Apr 2027</text>`;
    sankeyEl.innerHTML = `<svg viewBox="0 -28 ${w} ${h + 32}" width="${w}" height="${h + 32}" role="img" aria-label="Cost flowing from contracts into construction-in-progress accounts and then into the asset register">${heads}${bands}${marks}</svg>`;
    const svg = sankeyEl.querySelector("svg")!;
    const focus = (id: string | null) => {
      svg.classList.toggle("pj-focus", !!id);
      for (const p of svg.querySelectorAll<SVGPathElement>(".pj-band")) p.classList.toggle("on", !!id && (p.dataset.a === id || p.dataset.b === id || trace(id, p)));
      for (const g of svg.querySelectorAll<SVGGElement>(".pj-node")) g.classList.toggle("on", g.dataset.id === id);
      describe(id);
    };
    // A contract lights its path all the way into the register.
    const trace = (id: string, p: SVGPathElement) => {
      const pk = current.packages.find((x) => x.id === id);
      const account = id === "interest" ? "1710-900" : pk?.account;
      return !!account && p.dataset.a === account;
    };
    for (const g of svg.querySelectorAll<SVGGElement>(".pj-node")) {
      g.addEventListener("pointerenter", () => focus(g.dataset.id!));
      g.addEventListener("focus", () => focus(g.dataset.id!));
      g.addEventListener("pointerleave", () => focus(null));
      g.addEventListener("blur", () => focus(null));
    }
  }

  function describe(id: string | null) {
    const b = current;
    const legs = b.register.length + b.wbs.length + 1;
    const total = b.register.reduce((n, r) => n + BigInt(r.cost), 0n);
    if (!id) {
      entryEl.innerHTML = `Entry <code>placed-in-service</code>, an Original dated 1 April 2027: ${legs} legs, ${b.wbs.length + 1} credits that empty every CIP account and ${b.register.length} debits to the register, each side <b>${esc(money(total))}</b>. Point at a contract, an account or a component to trace it.`;
      return;
    }
    const pk = b.packages.find((p) => p.id === id);
    const reg = b.register.find((r) => r.account === id);
    const line = b.wbs.find((l) => l.account === id);
    if (pk)
      entryEl.innerHTML = `<b>${esc(pk.id)}</b> ${esc(pk.name)}: ${pk.accrued ? "accrued monthly" : `awarded ${esc(money(pk.value))}`}, ${esc(money(pk.posted))} posted to <code>${esc(pk.account)}</code>${Number(pk.released) ? `, ${esc(money(pk.released))} released after partial certification` : ""}.`;
    else if (id === "interest" || id === "1710-900")
      entryEl.innerHTML = `Interest at 6.85% (actual/360) on the facility’s opening balance each month, capitalized to <code>1710-900</code> until 31 March 2027: <b>${esc(money(b.months[26]!.idc))}</b>, spread over the six plant components by direct cost. From April it goes to interest expense.`;
    else if (line) {
      const k = b.wbs.indexOf(line);
      entryEl.innerHTML = `<code>${esc(line.account)}</code> ${esc(line.name.replace(/^CIP: /, ""))}: budget ${esc(money(line.afe))}, transferred <b>${esc(money(b.months[26]!.actual[k] ?? "0"))}</b> on 1 April 2027.`;
    } else if (reg)
      entryEl.innerHTML = `<code>${esc(reg.account)}</code> ${esc(reg.name)}: direct ${esc(money(reg.direct))}${Number(reg.owners) ? ` + EPCM and owner’s ${esc(money(reg.owners))} + borrowing costs ${esc(money(reg.idc))}` : ""} = <b>${esc(money(reg.cost))}</b>, ${reg.life ? `straight line over ${reg.life} months` : "depleted by units of production"}.`;
  }

  /* ---------- Roll-forward ---------- */
  function drawRf() {
    const rf: RollForward | undefined = current.rollforward.find((r) => String(r.fy) === fy.value);
    if (!rf) return;
    if (!rf.ok) {
      rfEl.innerHTML = `<p class="pj-rf-refused"><span class="no-text">Refused</span> FY${rf.fy}: ${esc(rf.error ?? "")}</p><p class="pj-rf-why">The schedule’s opening and closing balances come from the ledger’s own fold; its movements are the entries in the year. With <code>${esc(omitEl.value)}</code> left out, one account’s opening plus movements no longer reaches its closing balance, and fa-statements will not print the schedule.</p>`;
      return;
    }
    const rows = (rf.rows ?? []).filter((r) => r.opening !== "0" || r.closing !== "0" || r.activity.some((a) => a !== "0"));
    const buckets = rf.buckets ?? [];
    const used = buckets.map((_, k) => rows.some((r) => r.activity[k] !== "0"));
    const cell = (v: string) => (v === "0" ? '<td class="num pj-zero">·</td>' : `<td class="num${v.startsWith("-") ? " pj-neg" : ""}">${esc(money(v))}</td>`);
    const head = buckets.map((bk, k) => (used[k] ? `<th class="num"><small>${BUCKET_CLASS[bk.class] ?? bk.class}</small>${esc(bk.reason)}</th>` : "")).join("");
    const body = rows
      .map((r) => `<tr><td title="${esc(r.name)}"><code>${esc(r.account)}</code> <span>${esc(r.name.replace(/^CIP: /, "").replace(/^\d{3} /, ""))}</span></td>${cell(r.opening)}${r.activity.map((a, k) => (used[k] ? cell(a) : "")).join("")}${cell(r.closing)}</tr>`)
      .join("");
    rfEl.innerHTML = `<div class="pj-rf-scroll"><table class="data pj-rf-table"><thead><tr><th>Account</th><th class="num">Opening</th>${head}<th class="num">Closing</th></tr></thead><tbody>${body}</tbody></table></div>
<p class="pj-rf-foot"><span class="ok-text">Reconciles</span> ${rf.movements} movements in ${rows.length} accounts; canonical schedule ${rf.bytes?.toLocaleString("en-US")} bytes, digest <code title="${esc(rf.digest ?? "")}">${esc((rf.digest ?? "").slice(0, 16))}…</code></p>`;
  }

  /* ---------- Balance sheets ---------- */
  function drawBs() {
    const bs = current.balance_sheet;
    const get = (code: string) => bs.lines.find((l) => l.code === code)?.amounts ?? ["0", "0", "0"];
    const assets = get("assets");
    const liabilities = get("liabilities");
    const equity = get("total_equity");
    const check = get("balance_check");
    const sumOf = (pred: (a: string) => boolean, k: number) => bs.assets.filter((a) => pred(a.account)).reduce((n, a) => n + Number(a.amounts[k]) / 100, 0);
    const max = Math.max(...assets.map((v) => Number(v) / 100));
    const cols = [0, 1, 2]
      .map((k) => {
        const total = Number(assets[k]) / 100;
        const cipV = sumOf((a) => a.startsWith("1710"), k);
        const plant = sumOf((a) => a.startsWith("18"), k);
        const mine = sumOf((a) => a.startsWith("16"), k);
        const other = total - cipV - plant - mine;
        const seg2 = (v: number, cls: string, title: string) => (v > 0 ? `<i class="${cls}" style="height:${((100 * v) / max).toFixed(3)}%" title="${esc(`${title}: ${v.toLocaleString("en-US", { minimumFractionDigits: 2, maximumFractionDigits: 2 })}`)}"></i>` : "");
        const liab = Number(liabilities[k]) / 100;
        const eq = Number(equity[k]) / 100;
        return `<div class="pj-bs-col"><div class="pj-bs-bars"><div class="pj-bs-bar a">${seg2(other, "o", "Cash and other assets")}${seg2(mine, "m", "Mine development, net")}${seg2(plant, "p", "Plant, net of depreciation")}${seg2(cipV, "c", "Construction in progress")}</div><div class="pj-bs-bar le">${seg2(eq, "e", "Equity, with unclosed earnings")}${seg2(liab, "l", "Liabilities")}</div></div>
<p class="pj-bs-label"><b>31 Dec ${2025 + k}</b><span>assets ${esc(short(assets[k]!))}</span><span>${check[k] === "0" ? '<span class="ok-text">balances</span>' : '<span class="no-text">off</span>'} to the cent</span></p></div>`;
      })
      .join("");
    const rows = ["assets", "liabilities", "equity", "unclosed_earnings", "liabilities_and_equity", "balance_check"]
      .map((code) => {
        const l = bs.lines.find((x) => x.code === code);
        return l ? `<tr${code === "balance_check" ? ' class="pj-check"' : ""}><td>${esc(l.label)}</td>${l.amounts.map((a) => `<td class="num${a.startsWith("-") ? " pj-neg" : ""}">${esc(money(a))}</td>`).join("")}</tr>` : "";
      })
      .join("");
    bsEl.innerHTML = `<div class="pj-bs-grid"><div><div class="pj-bs-cols">${cols}</div><ul class="legend pj-legend pj-bs-legend"><li class="pj-k-c">CIP</li><li class="pj-k-p">Plant, net</li><li class="pj-k-m">Mine development, net</li><li class="pj-k-o">Cash and other</li><li class="pj-k-l">Liabilities</li><li class="pj-k-e">Equity</li></ul></div>
<div class="pj-rf-scroll"><table class="data pj-bs-table"><thead><tr><th></th><th class="num">31 Dec 2025</th><th class="num">31 Dec 2026</th><th class="num">31 Dec 2027</th></tr></thead><tbody>${rows}</tbody></table><p class="pj-rf-foot">Definition digest <code title="${esc(bs.digest)}">${esc(bs.digest.slice(0, 16))}…</code></p></div></div>`;
  }

  omitEl.addEventListener("change", async () => {
    const omit = omitEl.value;
    current = omit ? await book({ omit }) : base;
    const bad = current.rollforward.find((r) => !r.ok);
    if (bad) fy.set(String(bad.fy));
    drawRf();
  });

  onWidth(sankeyEl, (w) => {
    width = w;
    drawSankey(current);
    describe(null);
  });
  drawRf();
  drawBs();
}
