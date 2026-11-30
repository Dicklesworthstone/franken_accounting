/**
 * A shared-services charge spread over hundreds of cost centers by headcount, by fa-money's
 * LargestRemainder through AllocationRequest::execute. Each cell is a cost center; the lit ones
 * received one more minor unit than the floor of their exact share. Beside it, independent
 * per-line rounding under each law and what it leaves over, and the allocation receipt: replayed,
 * then refused twice when someone moves one cent or one head and keeps the total.
 */
import { call, money, type Reply } from "../client/engine";
import { $, C, clamp, esc, fit, rng } from "./lib";

const SIZES = [60, 340, 1200, 4096, 4097];
const SCALE: Record<string, number> = { USD: 2, EUR: 2, JPY: 0, KWD: 3, BTC: 8 };

/** Synthetic headcounts: a seeded, skewed draw between 2 and 180 people. */
function headcounts(n: number) {
  const r = rng(20261124);
  return Array.from({ length: n }, () => String(2 + Math.floor(178 * r() ** 2.2)));
}
const ccName = (i: number) => `CC-${String(1001 + i)}`;

export default async function (root: HTMLElement) {
  const canvas = $<HTMLCanvasElement>(root, "canvas");
  const ctx = canvas.getContext("2d")!;
  const totalIn = $<HTMLInputElement>(root, "[data-total]");
  const unitIn = $<HTMLSelectElement>(root, "[data-unit]");
  const lawIn = $<HTMLSelectElement>(root, "[data-law]");
  const sizeEl = $(root, "[data-sizes]");
  const big = $(root, "[data-big]");
  const lawsEl = $(root, "[data-laws]");
  const receipt = $(root, "[data-receipt]");
  const hover = $(root, "[data-hover]");
  const say = $(root, "[data-say]");
  let n = 340;
  let reply: Reply | undefined;
  let heads: string[] = headcounts(n);
  let w = 0;
  let ratio = 1;
  let s = 8;
  let cols = 1;
  let picked = -1;
  let ticket = 0;

  sizeEl.innerHTML = SIZES.map((k) => `<button type="button" class="preset${k === n ? " on" : ""}" data-n="${k}">${k.toLocaleString("en-US")}${k === 4097 ? " (one too many)" : ""}</button>`).join("");

  const layout = () => {
    const target = w < 600 ? 240 : 430;
    s = clamp(Math.floor(Math.sqrt((w * target) / n)), 3, 40);
    cols = Math.max(1, Math.floor(w / s));
    const rows = Math.ceil(n / cols);
    const want = rows * s + 2;
    if (Math.abs(canvas.clientHeight - want) > 1) canvas.style.height = `${want}px`;
  };

  const draw = () => {
    if (!w || !reply?.ok) return;
    ctx.setTransform(ratio, 0, 0, ratio, 0, 0);
    ctx.clearRect(0, 0, w, canvas.clientHeight);
    const shares = reply.shares as string[];
    const floor = reply.floor as string[];
    const max = heads.reduce((m, h) => Math.max(m, Number(h)), 1);
    const gap = s > 6 ? 1 : 0;
    for (let i = 0; i < n; i++) {
      const x = (i % cols) * s;
      const y = Math.floor(i / cols) * s;
      const t = Number(heads[i]) / max;
      ctx.fillStyle = `rgba(245,192,74,${0.12 + 0.5 * t})`;
      ctx.fillRect(x + gap, y + gap, s - 2 * gap, s - 2 * gap);
      if (shares[i] !== floor[i]) {
        ctx.fillStyle = "#fff";
        const r = Math.max(1.2, s * 0.2);
        ctx.beginPath();
        ctx.arc(x + s / 2, y + s / 2, r, 0, Math.PI * 2);
        ctx.fill();
      }
      if (i === picked) {
        ctx.strokeStyle = C.known;
        ctx.lineWidth = 2;
        ctx.strokeRect(x + 1, y + 1, s - 2, s - 2);
      }
    }
  };

  const describe = (i: number) => {
    if (!reply?.ok || i < 0 || i >= n) {
      hover.innerHTML = `Each cell is a cost center, brighter for more people. <span class="cb-dot"></span> marks the ones that received one more ${esc(unitIn.value)} minor unit than their floor. Point at one.`;
      return;
    }
    const scale = SCALE[unitIn.value] ?? 2;
    const share = BigInt(reply.shares[i]);
    const floor = BigInt(reply.floor[i]);
    const naive = BigInt(reply.naive[i]);
    hover.innerHTML = `<b>${ccName(i)}</b> · ${heads[i]} people · charged <b>${money(share, scale)}</b> ${share > floor ? `<span class="cb-plus">floor ${money(floor, scale)} + 1 unit</span>` : `<span class="cb-flat">its floor</span>`} · ${esc(lawIn.value)} alone would charge ${money(naive, scale)}`;
  };

  const update = async () => {
    const mine = ++ticket;
    const unit = unitIn.value;
    const scale = SCALE[unit] ?? 2;
    heads = headcounts(n);
    const r = await call("exact.chargeback", { total: totalIn.value.trim().replaceAll(",", ""), unit, weights: heads, rounding: lawIn.value, from: 0, to: 1 });
    if (mine !== ticket) return;
    totalIn.classList.toggle("bad", !r.ok && /ExceedsScale|`/.test(r.error ?? ""));
    if (!r.ok) {
      reply = undefined;
      ctx.clearRect(0, 0, w * ratio, canvas.height);
      big.innerHTML = `<b class="no-text">Refused by fa-money.</b> <code>${esc(r.error ?? "")}</code>${/catalog bound/.test(r.error ?? "") ? ` The allocation catalog allows at most 4,096 targets in one request, so a 4,097th cost center is refused whole rather than truncated.` : /ExceedsScale/.test(r.error ?? "") ? ` ${esc(unit)} has ${scale} decimal places, and fa-money will not round a typed amount.` : ""}`;
      lawsEl.innerHTML = "";
      receipt.innerHTML = "";
      say.textContent = "";
      return;
    }
    reply = r;
    layout();
    draw();
    describe(picked);
    const m = (x: string | bigint) => money(x, scale);
    const lit = (r.shares as string[]).filter((x, i) => x !== r.floor[i]).length;
    const residual = BigInt(r.naive_residual);
    const naiveSum = (r.naive as string[]).reduce((a, b) => a + BigInt(b), 0n);
    big.innerHTML = `<div class="cb-num"><small>Largest remainder</small><b>${m(r.total)}</b><span>${lit.toLocaleString("en-US")} of ${n.toLocaleString("en-US")} cost centers get one more minor unit than their floor. The charges add to the pool exactly.</span></div><div class="cb-num ${residual === 0n ? "" : "bad"}"><small>${esc(lawIn.value)}, line by line</small><b>${m(naiveSum)}</b><span>${residual === 0n ? "Conserves this pool, by luck of the remainders." : residual > 0n ? `${m(residual)} ${esc(unit)} of the pool charged to nobody.` : `${m(-residual)} ${esc(unit)} charged that the pool never had.`}</span></div>`;
    const rows = r.residuals as { law: string; residual: string }[];
    const top = rows.reduce((mx, x) => Math.max(mx, Math.abs(Number(x.residual))), 1);
    lawsEl.innerHTML = rows
      .map((x) => {
        const v = BigInt(x.residual);
        const pct = (Math.abs(Number(v)) / top) * 50;
        return `<div class="cb-law${x.law === lawIn.value ? " on" : ""}"><span class="cb-ln">${esc(x.law)}</span><span class="cb-track"><i class="${v > 0n ? "lost" : v < 0n ? "made" : "even"}" style="${v < 0n ? `right:50%;width:${pct}%` : `left:50%;width:${pct}%`}"></i></span><span class="cb-lv">${v === 0n ? "0" : v > 0n ? `${m(v)} short` : `${m(-v)} over`}</span></div>`;
      })
      .join("");
    const ok = (t: string) => t === "replayed";
    receipt.innerHTML = `<p class="micro">The allocation receipt</p><dl class="cb-dl"><dt>Canonical request</dt><dd>${r.request_bytes.toLocaleString("en-US")} bytes: law, version, unit, total, ${n.toLocaleString("en-US")} target IDs and headcounts</dd><dt>Receipt</dt><dd>${r.receipt_bytes.toLocaleString("en-US")} bytes: the request, every final share and the rounding transcript</dd><dt>BLAKE3</dt><dd><code>${esc(r.receipt_blake3.slice(0, 32))}…</code></dd></dl>
<ul class="cb-checks"><li class="${ok(r.replay) ? "ok" : "no"}"><b>${ok(r.replay) ? "Replayed" : "Refused"}</b>The recipient recomputes from its own copy of the request and compares every byte.</li><li class="${ok(r.forged_shares) ? "ok" : "no"}"><b>${ok(r.forged_shares) ? "Replayed" : "Refused"}</b>One ${esc(unit)} minor unit moved from ${ccName(0)} to ${ccName(1)} inside the receipt. The total still foots. <code>${esc(r.forged_shares)}</code></li><li class="${ok(r.substituted_basis) ? "ok" : "no"}"><b>${ok(r.substituted_basis) ? "Replayed" : "Refused"}</b>An honest receipt for a request with one person moved from ${ccName(0)} to ${ccName(1)}, checked against the recipient’s own headcounts. <code>${esc(r.substituted_basis)}</code></li></ul>`;
    say.innerHTML = `<span class="ms">fa-money: ${n.toLocaleString("en-US")} targets allocated, ${rows.length} rounding laws applied, a ${r.receipt_bytes.toLocaleString("en-US")}-byte receipt built and checked three times, in ${r.ms.toFixed(1)} ms.</span>`;
  };

  const point = (event: PointerEvent) => {
    const box = canvas.getBoundingClientRect();
    const col = Math.floor((event.clientX - box.left) / s);
    const row = Math.floor((event.clientY - box.top) / s);
    const i = col >= 0 && col < cols ? row * cols + col : -1;
    picked = i >= 0 && i < n ? i : -1;
    describe(picked);
    draw();
  };
  canvas.addEventListener("pointermove", point);
  canvas.addEventListener("pointerdown", point);
  canvas.addEventListener("pointerleave", () => {
    picked = -1;
    describe(-1);
    draw();
  });
  canvas.addEventListener("keydown", (event) => {
    const step = { ArrowRight: 1, ArrowLeft: -1, ArrowDown: cols, ArrowUp: -cols }[event.key];
    if (!step) return;
    event.preventDefault();
    picked = clamp((picked < 0 ? 0 : picked) + step, 0, n - 1);
    describe(picked);
    draw();
  });
  sizeEl.addEventListener("click", (event) => {
    const b = (event.target as Element).closest<HTMLButtonElement>("[data-n]");
    if (!b) return;
    n = Number(b.dataset.n);
    picked = -1;
    for (const x of sizeEl.querySelectorAll("button")) x.classList.toggle("on", x === b);
    void update();
  });
  let timer = 0;
  totalIn.addEventListener("input", () => {
    clearTimeout(timer);
    timer = window.setTimeout(() => void update(), 180);
  });
  unitIn.addEventListener("change", () => {
    const scale = SCALE[unitIn.value] ?? 2;
    const [int] = totalIn.value.replaceAll(",", "").split(".");
    totalIn.value = scale ? `${int}.${"17".padEnd(scale, "3").slice(0, scale)}` : int!;
    void update();
  });
  lawIn.addEventListener("change", () => void update());
  fit(canvas, (cw, _h, r) => {
    w = cw;
    ratio = r;
    layout();
    draw();
  });
  await update();
}
