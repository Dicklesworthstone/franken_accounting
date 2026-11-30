/**
 * Straight-line depreciation or amortization by fa-money's `straight_line::cumulative`: the
 * cumulative charge through each period is rounded once, and each period books the difference,
 * so the last period lands exactly on cost less salvage and a catch-up post equals the regular
 * ones. Beside it, the installment rounded once and repeated, the way a spreadsheet does it. The
 * chart plots both as their distance from the exact schedule, in minor units.
 */
import { call, money, type Reply } from "../client/engine";
import { $, $$, C, esc, fit, range } from "./lib";

const PRESETS: Record<string, { cost: string; salvage: string; unit: string; life: number; law: string; say: string }> = {
  licence: {
    cost: "10000.00",
    salvage: "0.00",
    unit: "USD",
    life: 7,
    law: "HalfEven",
    say: "A 10,000.00 prepaid license over seven months. One seventh is 1,428.571428…, so a rounded installment of 1,428.57 repeated seven times books 9,999.99. fa-money rounds the running total instead, and one month carries the extra cent.",
  },
  truck: {
    cost: "184750.00",
    salvage: "22500.00",
    unit: "USD",
    life: 60,
    law: "HalfEven",
    say: "A truck: cost 184,750.00, salvage 22,500.00, sixty months. The depreciable basis is 162,250.00 and one month is 2,704.1666…: repeating 2,704.17 overshoots by 0.20 by month 60.",
  },
  yen: {
    cost: "1000000",
    salvage: "0",
    unit: "JPY",
    life: 36,
    law: "HalfEven",
    say: "A million yen over 36 months. The yen has no decimal places, so a month is 27,777.7… yen: 27,778 repeated books 1,000,008.",
  },
};

export default async function (root: HTMLElement) {
  const canvas = $<HTMLCanvasElement>(root, "canvas");
  const ctx = canvas.getContext("2d")!;
  const costIn = $<HTMLInputElement>(root, "[data-cost]");
  const salvageIn = $<HTMLInputElement>(root, "[data-salvage]");
  const unitIn = $<HTMLSelectElement>(root, "[data-unit]");
  const lawIn = $<HTMLSelectElement>(root, "[data-law]");
  const lawsEl = $(root, "[data-laws]");
  const say = $(root, "[data-say]");
  const reads = $(root, "[data-reads]");
  const presets = $$<HTMLButtonElement>(root, "[data-preset]");
  let story = "";
  let reply: Reply | undefined;
  let life = 7;
  let catchUp = 4;
  let w = 0;
  let h = 0;
  let ratio = 1;
  let ticket = 0;

  const lifeSlider = range(root, "life", (v) => `${v} periods`, (v) => {
    life = v;
    catchUp = Math.min(catchUp, life);
    story = "";
    for (const b of presets) b.classList.remove("on");
    void update();
  });
  const catchSlider = range(root, "catch", (v) => `first post after ${v} period${v > 1 ? "s" : ""}`, (v) => {
    catchUp = Math.min(v, life);
    draw();
    describe();
  });
  const catchInput = $<HTMLInputElement>(root, '[data-range="catch"] input');

  const draw = () => {
    if (!w || !reply?.ok) return;
    ctx.setTransform(ratio, 0, 0, ratio, 0, 0);
    ctx.clearRect(0, 0, w, h);
    const scale = reply.scale as number;
    const cum = (reply.cumulative as string[]).map(BigInt);
    const basis = BigInt(reply.basis);
    const inst = BigInt(reply.installment);
    const L = 58;
    const R = w - 12;
    const top = 22;
    const bottom = h - 30;
    const n = BigInt(life);
    // Distance from the exact schedule, basis × k / life, in minor units: exact integers over
    // `life`, turned into a number only to place a pixel.
    const off = (v: bigint, k: number) => Number(v * n - basis * BigInt(k)) / life;
    const drift = off(inst * n, life);
    let lo = Math.min(-0.5, drift);
    let hi = Math.max(0.5, drift);
    const pad = (hi - lo) * 0.12;
    lo -= pad;
    hi += pad;
    const x = (k: number) => L + (k / life) * (R - L);
    const y = (v: number) => bottom - ((v - lo) / (hi - lo)) * (bottom - top);
    ctx.font = `500 10.5px "JetBrains Mono", ui-monospace, monospace`;
    ctx.textBaseline = "middle";
    // Within half a minor unit of exact: where rounding once has to land.
    ctx.fillStyle = "rgba(74,222,128,0.09)";
    ctx.fillRect(L, y(0.5), R - L, y(-0.5) - y(0.5));
    ctx.strokeStyle = "rgba(74,222,128,0.55)";
    ctx.setLineDash([4, 4]);
    ctx.beginPath();
    ctx.moveTo(L, y(0) + 0.5);
    ctx.lineTo(R, y(0) + 0.5);
    ctx.stroke();
    ctx.setLineDash([]);
    ctx.textAlign = "right";
    ctx.fillStyle = C.ok;
    ctx.fillText("exact", L - 8, y(0));
    ctx.fillStyle = C.faint;
    if (y(-0.5) - y(0.5) > 26) {
      ctx.fillText("+½", L - 8, y(0.5));
      ctx.fillText("−½", L - 8, y(-0.5));
    }
    // The repeated installment walks away from exact by the same fraction every period.
    ctx.strokeStyle = C.coral;
    ctx.lineWidth = 1.8;
    ctx.beginPath();
    ctx.moveTo(x(0), y(0));
    ctx.lineTo(x(life), y(drift));
    ctx.stroke();
    if (Math.abs(drift) >= 0.5) {
      ctx.fillStyle = C.coral;
      ctx.fillText(money(inst * n - basis, scale, { sign: true }), L - 8, y(drift));
    }
    // fa-money's cumulative charges: each within half a unit of exact, the last one on it.
    const r = life > 60 ? 2 : 3.2;
    ctx.strokeStyle = "rgba(245,192,74,0.45)";
    ctx.lineWidth = 1;
    ctx.beginPath();
    cum.forEach((v, k) => (k ? ctx.lineTo(x(k), y(off(v, k))) : ctx.moveTo(x(0), y(0))));
    ctx.stroke();
    for (let k = 1; k <= life; k++) {
      const odd = cum[k]! - cum[k - 1]! !== inst;
      ctx.fillStyle = C.credit;
      ctx.beginPath();
      ctx.arc(x(k), y(off(cum[k]!, k)), r, 0, Math.PI * 2);
      ctx.fill();
      if (odd) {
        ctx.strokeStyle = "#fff";
        ctx.lineWidth = 1.5;
        ctx.beginPath();
        ctx.arc(x(k), y(off(cum[k]!, k)), r + 2.2, 0, Math.PI * 2);
        ctx.stroke();
      }
    }
    // The catch-up post books the cumulative amount at once, so it lands on the same dot.
    const cx = x(catchUp);
    ctx.strokeStyle = C.known;
    ctx.lineWidth = 1.5;
    ctx.setLineDash([3, 3]);
    ctx.beginPath();
    ctx.moveTo(cx, top - 6);
    ctx.lineTo(cx, bottom);
    ctx.stroke();
    ctx.setLineDash([]);
    ctx.fillStyle = C.known;
    ctx.beginPath();
    ctx.arc(cx, y(off(cum[catchUp]!, catchUp)), r + 1.5, 0, Math.PI * 2);
    ctx.fill();
    const tag = `catch-up ${money(cum[catchUp]!, scale)}`;
    const flip = cx + 6 + ctx.measureText(tag).width > w - 4;
    ctx.textAlign = flip ? "right" : "left";
    ctx.fillText(tag, cx + (flip ? -6 : 6), top - 8);
    ctx.lineWidth = 1;
    ctx.fillStyle = C.faint;
    ctx.textBaseline = "alphabetic";
    ctx.textAlign = "left";
    ctx.fillText("0", x(0), h - 10);
    ctx.textAlign = "right";
    ctx.fillText(`period ${life}`, x(life), h - 10);
  };

  const describe = () => {
    if (!reply?.ok) return;
    const scale = reply.scale as number;
    const m = (x: bigint | string) => money(x, scale);
    const cum = (reply.cumulative as string[]).map(BigInt);
    const basis = BigInt(reply.basis);
    const inst = BigInt(reply.installment);
    const drift = inst * BigInt(life) - basis;
    const charges = cum.slice(1).map((v, i) => v - cum[i]!);
    const odd = charges.filter((c) => c !== inst).length;
    reads.innerHTML = `<div class="read"><small>Last cumulative charge</small><b class="sc-ok">${m(cum[life]!)}</b><span>exactly cost less salvage</span></div><div class="read"><small>Installment × ${life}</small><b class="${drift ? "sc-bad" : ""}">${m(inst * BigInt(life))}</b><span>${drift ? `${drift > 0n ? "over" : "short"} by ${m(drift < 0n ? -drift : drift)}` : "lands on the target this time"}</span></div><div class="read"><small>Catch-up after ${catchUp}</small><b class="sc-known">${m(cum[catchUp]!)}</b><span>the same as ${catchUp} regular charges added up</span></div>`;
    lawsEl.innerHTML = `<table class="data sc-laws"><thead><tr><th>Law</th><th class="r">Installment</th><th class="r">× ${life}</th><th class="r">Cumulative at ${life}</th></tr></thead><tbody>${(reply.by_law as { law: string; installment: string; repeated: string; cumulative_end: string }[])
      .map((r) => {
        const off = BigInt(r.repeated) !== basis;
        return `<tr${r.law === lawIn.value ? ' class="on"' : ""}><td>${esc(r.law)}</td><td class="r num">${m(r.installment)}</td><td class="r num ${off ? "sc-bad" : ""}">${m(r.repeated)}</td><td class="r num sc-ok">${m(r.cumulative_end)}</td></tr>`;
      })
      .join("")}</tbody></table>`;
    say.innerHTML = `${esc(story)}${story ? " " : ""}${odd ? `${odd} of ${life} periods ${odd === 1 ? "charges a different amount" : "charge different amounts"} from the installment (ringed); ${life - odd === 1 ? "the other one charges" : "the rest charge"} ${m(inst)}.` : `Every period charges ${m(inst)}.`} <span class="ms">fa-money: ${life + 1} cumulative amounts and nine laws in ${reply.ms.toFixed(1)} ms.</span>`;
  };

  const update = async () => {
    const mine = ++ticket;
    catchInput.max = String(life);
    catchSlider.set(Math.min(catchUp, life));
    const r = await call("exact.schedule", {
      cost: costIn.value.replaceAll(",", ""),
      salvage: salvageIn.value.replaceAll(",", "") || "0",
      unit: unitIn.value,
      life,
      law: lawIn.value,
    });
    if (mine !== ticket) return;
    if (!r.ok) {
      reply = undefined;
      say.innerHTML = `<b class="no-text">Refused by fa-money:</b> <code>${esc(r.error ?? "")}</code>`;
      root.classList.add("stale");
      return;
    }
    root.classList.remove("stale");
    reply = r;
    draw();
    describe();
  };

  const load = (key: string) => {
    const p = PRESETS[key]!;
    costIn.value = p.cost;
    salvageIn.value = p.salvage;
    unitIn.value = p.unit;
    lawIn.value = p.law;
    life = p.life;
    lifeSlider.set(life);
    catchUp = Math.min(4, life);
    story = p.say;
    for (const b of presets) b.classList.toggle("on", b.dataset.preset === key);
    void update();
  };

  let timer = 0;
  for (const el of [costIn, salvageIn])
    el.addEventListener("input", () => {
      story = "";
      for (const b of presets) b.classList.remove("on");
      clearTimeout(timer);
      timer = window.setTimeout(() => void update(), 160);
    });
  for (const el of [unitIn, lawIn]) el.addEventListener("change", () => void update());
  $(root, "[data-presets]").addEventListener("click", (event) => {
    const b = (event.target as Element).closest<HTMLButtonElement>("[data-preset]");
    if (b) load(b.dataset.preset!);
  });
  fit(canvas, (cw, ch, r) => {
    w = cw;
    h = ch;
    ratio = r;
    draw();
  });
  load("licence");
}
