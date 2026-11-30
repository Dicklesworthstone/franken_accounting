/**
 * The book's indirect pools spread over the six plant components by direct cost, and then over
 * synthetic tagged items, by fa-money's largest-remainder law. Beside it, every rounding law applied
 * line by line, with the residual each leaves; below, the allocation receipt and its replay.
 */
import { call, money, type Reply } from "../client/engine";
import { $, $$, esc, onWidth, seg } from "./lib";
import { book, type Book } from "./_projects-book";

interface Law {
  law: string;
  residual: string;
  differs: number;
}
interface Allocation extends Reply {
  weights: string[];
  weight_sum: string;
  shares: string[];
  remainders: number[];
  residual_units: string;
  laws: Law[];
  receipt: {
    request_bytes: number;
    bytes: number;
    digest: string;
    replays: boolean;
    tamper_from?: number;
    tamper_to?: number;
    tamper_replays?: boolean;
    tamper_error?: string;
  };
}

const grouped = (n: number) => n.toLocaleString("en-US");

const POOLS: Record<string, [label: string, pick: (b: Book) => string, column: "owners" | "idc" | null]> = {
  cip700: ["WBS 700, EPCM and owner’s costs", (b) => b.months[26]!.actual[6]!, "owners"],
  idc: ["capitalized borrowing costs", (b) => b.months[26]!.idc, "idc"],
  mills: ["1812 SAG and ball mills", (b) => b.register.find((r) => r.account === "1812")!.cost, null],
};

export default async function (root: HTMLElement) {
  const b = await book();
  const sayEl = $(root, "[data-say]");
  const remEl = $(root, "[data-rem]");
  const remTitle = $(root, "[data-rem-title]");
  const lawsEl = $(root, "[data-laws]");
  const tableEl = $(root, "[data-table]");
  const receiptEl = $(root, "[data-receipt]");
  const plant = b.register.filter((r) => r.life !== null);
  const sixButton = $$<HTMLButtonElement>(root, '[data-seg="n"] button').find((x) => x.dataset.v === "6")!;
  let width = 0;
  let last: Allocation | null = null;
  let seq = 0;

  const nSeg = seg(root, "n", () => void run());
  const poolSeg = seg(root, "pool", (v) => {
    sixButton.disabled = v === "mills";
    if (v === "mills" && nSeg.value === "6") nSeg.set("512");
    void run();
  });

  function request(tamper = false) {
    const pool = POOLS[poolSeg.value]![1](b);
    const n = Number(nSeg.value);
    const body: Record<string, unknown> = { pool, n, seed: 2027 };
    if (n === 6) body.weights = plant.map((r) => r.direct);
    if (tamper) Object.assign(body, { tamper_from: 0, tamper_to: n - 1 });
    return body;
  }

  async function run(tamper = false) {
    const mine = ++seq;
    const r = (await call("projects.allocate", request(tamper))) as Allocation;
    if (mine !== seq) return;
    if (!r.ok) {
      sayEl.innerHTML = `<span class="no-text">Engine error</span> ${esc(r.error ?? "")}`;
      return;
    }
    last = r;
    draw(r);
  }

  function drawRemainders(r: Allocation) {
    const n = r.shares.length;
    const extra = Number(r.residual_units);
    const order = r.remainders.map((v, i) => [v, i] as const).sort((a, c) => c[0] - a[0] || a[1] - c[1]);
    const w = width;
    const h = n <= 6 ? 250 : 230;
    const L = 34;
    const B = n <= 6 ? 40 : 20;
    const y = (v: number) => 8 + (h - 8 - B) * (1 - v / 1e6);
    let marks = "";
    if (n <= 64) {
      const step = (w - L) / n;
      order.forEach(([v, i], k) => {
        const won = k < extra;
        marks += `<rect class="${won ? "pj-won" : "pj-lost"}" x="${(L + k * step + step * 0.12).toFixed(1)}" y="${y(v).toFixed(1)}" width="${(step * 0.76).toFixed(1)}" height="${(y(0) - y(v)).toFixed(1)}"><title>${esc(n === 6 ? plant[i]!.name : `Tag ${i + 1}`)}: ${(v / 1e4).toFixed(2)}% of a cent left over${won ? ", takes one more cent" : ""}</title></rect>`;
        if (n === 6) marks += `<text class="pj-axis" x="${(L + k * step + step / 2).toFixed(1)}" y="${h - 22}" text-anchor="middle">${esc(plant[i]!.account)}</text><text class="pj-axis" x="${(L + k * step + step / 2).toFixed(1)}" y="${h - 8}" text-anchor="middle">${won ? "+1 cent" : "floor"}</text>`;
      });
    } else {
      // Too many for bars: the sorted remainders as one curve, split where the leftover cents run out.
      const x = (k: number) => L + ((w - L) * k) / (n - 1);
      const pts = order.map(([v], k) => `${x(k).toFixed(1)},${y(v).toFixed(1)}`);
      const won = pts.slice(0, Math.max(1, extra));
      const lost = pts.slice(Math.max(0, extra - 1));
      marks += `<path class="pj-won-area" d="M${x(0)},${y(0)} L${won.join(" L")} L${x(Math.max(0, extra - 1))},${y(0)} Z"/>`;
      marks += `<path class="pj-lost-area" d="M${x(Math.max(0, extra - 1))},${y(0)} L${lost.join(" L")} L${x(n - 1)},${y(0)} Z"/>`;
      marks += `<line class="pj-cut" x1="${x(extra - 0.5)}" x2="${x(extra - 0.5)}" y1="6" y2="${y(0)}"/><text class="pj-cut-t" x="${x(extra - 0.5) + 6}" y="18">${grouped(extra)} take one more cent</text>`;
    }
    const axis = [0, 0.5, 1].map((t) => `<line class="pj-grid" x1="${L}" x2="${w}" y1="${y(t * 1e6)}" y2="${y(t * 1e6)}"/><text class="pj-axis" x="${L - 6}" y="${y(t * 1e6) + 4}" text-anchor="end">${t === 0 ? "0" : t === 1 ? "1¢" : "½¢"}</text>`).join("");
    remEl.innerHTML = `<svg viewBox="0 0 ${w} ${h}" width="${w}" height="${h}" role="img" aria-label="Each target's remainder after flooring, sorted largest first; ${extra} of ${n} receive one more cent">${axis}${marks}</svg>`;
    remTitle.textContent = n === 6 ? "Each component’s leftover fraction of a cent after flooring, largest first" : `${grouped(n)} tagged items’ leftover fractions of a cent, sorted largest first`;
  }

  function drawLaws(r: Allocation) {
    const max = Math.max(1, ...r.laws.map((l) => Math.abs(Number(l.residual))));
    const row = (name: string, residual: number, note: string, lr = false) => {
      const pct = (50 * Math.abs(residual)) / max;
      const cls = residual === 0 ? "zero" : residual > 0 ? "lost" : "made";
      return `<li class="pj-law ${cls}${lr ? " lr" : ""}"><span class="pj-law-name">${esc(name)}</span><span class="pj-law-bar"><i style="${residual >= 0 ? `left:50%;width:${pct}%` : `right:50%;width:${pct}%`}"></i></span><span class="pj-law-num">${residual === 0 ? "0¢" : `${grouped(Math.abs(residual))}¢ ${residual > 0 ? "short" : "over"}`}</span><small>${esc(note)}</small></li>`;
    };
    lawsEl.innerHTML = `<ol class="pj-law-list">${row("LargestRemainder", 0, "the law the book uses", true)}${r.laws
      .map((l) => row(l.law, Number(l.residual), l.differs ? `${grouped(l.differs)} line${l.differs === 1 ? "" : "s"} differ` : "same lines"))
      .join("")}</ol>`;
  }

  function drawTable(r: Allocation) {
    const n = r.shares.length;
    const pool = BigInt(POOLS[poolSeg.value]![1](b));
    const total = r.shares.reduce((s, v) => s + BigInt(v), 0n);
    const column = POOLS[poolSeg.value]![2];
    if (n === 6 && column) {
      const sum = BigInt(r.weight_sum);
      const rows = plant
        .map((c, i) => {
          const exact = (pool * BigInt(c.direct)) / sum;
          const matches = r.shares[i] === c[column];
          return `<tr><td><code>${esc(c.account)}</code> ${esc(c.name)}</td><td class="num">${esc(money(c.direct))}</td><td class="num">${esc(money(exact))} + ${(r.remainders[i]! / 1e6).toFixed(3)}¢</td><td class="num"><b>${esc(money(r.shares[i]!))}</b></td><td>${matches ? '<span class="ok-text">= posted</span>' : '<span class="no-text">≠ posted</span>'}</td></tr>`;
        })
        .join("");
      tableEl.innerHTML = `<table class="data pj-alloc-tab"><thead><tr><th>Component</th><th class="num">Direct cost (weight)</th><th class="num">Exact share</th><th class="num">Share</th><th>In the book</th></tr></thead><tbody>${rows}</tbody><tfoot><tr><td>Total</td><td class="num">${esc(money(r.weight_sum))}</td><td></td><td class="num"><b>${esc(money(total))}</b></td><td>${total === pool ? '<span class="ok-text">= pool</span>' : '<span class="no-text">≠ pool</span>'}</td></tr></tfoot></table>`;
    } else {
      const shares = r.shares.map((v) => BigInt(v));
      const lo = shares.reduce((a, v) => (v < a ? v : a), shares[0]!);
      const hi = shares.reduce((a, v) => (v > a ? v : a), shares[0]!);
      tableEl.innerHTML = `<p class="pj-alloc-sum">${grouped(n)} shares from ${esc(money(lo))} to ${esc(money(hi))} add up to <b>${esc(money(total))}</b>, ${total === pool ? '<span class="ok-text">exactly the pool</span>' : '<span class="no-text">not the pool</span>'}. Weights are synthetic: a seeded generator stands in for each tag’s direct cost.</p>`;
    }
  }

  function drawReceipt(r: Allocation) {
    const t = r.receipt;
    const tampered = t.tamper_replays !== undefined;
    const n = r.shares.length;
    receiptEl.innerHTML = `<div class="pj-receipt-grid"><div><p class="micro">Allocation receipt</p><p class="pj-receipt-line">${grouped(t.request_bytes)}-byte canonical request, ${grouped(t.bytes)}-byte receipt, digest <code title="${esc(t.digest)}">${esc(t.digest.slice(0, 24))}…</code></p>
<p class="pj-receipt-line">${t.replays ? '<span class="ok-text">Replays</span> the receipt matches a fresh run of the same request, share for share.' : '<span class="no-text">Does not replay</span>'}</p>
${tampered ? `<p class="pj-receipt-line pj-tamper">${t.tamper_replays ? '<span class="no-text">The edited receipt replayed</span>' : `<span class="no-text">Edited receipt refused</span> one cent moved from ${n === 6 ? esc(plant[0]!.name) : "tag 1"} to ${n === 6 ? esc(plant[n - 1]!.name) : `tag ${grouped(n)}`}; the total still adds up, and replay says: ${esc(t.tamper_error ?? "")}.`}</p>` : ""}</div>
<div class="btnrow"><button type="button" class="btn sm" data-tamper>Move one cent inside the receipt</button>${tampered ? '<button type="button" class="btn sm ghost" data-clean>Put it back</button>' : ""}</div></div>`;
    receiptEl.querySelector("[data-tamper]")?.addEventListener("click", () => void run(true));
    receiptEl.querySelector("[data-clean]")?.addEventListener("click", () => void run(false));
  }

  function draw(r: Allocation) {
    if (!width) return;
    const pool = POOLS[poolSeg.value]!;
    const n = r.shares.length;
    const extra = Number(r.residual_units);
    sayEl.innerHTML = `${esc(money(pool[1](b)))} of ${esc(pool[0])} over ${n === 6 ? "the six plant components by direct cost" : `${grouped(n)} tagged items`}. Flooring every exact share leaves <b>${grouped(extra)} cent${extra === 1 ? "" : "s"}</b> over; the ${extra === 1 ? "target" : `${grouped(extra)} targets`} with the largest remainders take one each, so the shares add back to the pool exactly. fa-money ran it in ${Math.max(1, Math.round(r.ms))} ms.`;
    drawRemainders(r);
    drawLaws(r);
    drawTable(r);
    drawReceipt(r);
  }

  onWidth(remEl, (w) => {
    width = w;
    if (last) draw(last);
  });
  await run();
}
