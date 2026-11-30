/**
 * The hero: a T-account drawn as an orbit. Debit-normal accounts sit on the left, credit-normal
 * accounts on the right, and every posted entry flows across the stem from the accounts it credits
 * to the accounts it debits. Proposals in the console are decided by the oracle compiled to
 * WebAssembly; a refused one breaks against the stem and writes nothing.
 */
import { money } from "../client/engine";
import { accounts, C as Cr, D as Dr, fill, post, refusalValues, replay, seed, totals, type RefusalRow, type Run, type Step } from "./book";
import { $, $$, C, clamp, embedded, esc, fit, loop, reduced } from "./lib";

interface Node {
  code: string;
  name: string;
  normal: "D" | "C";
  x: number;
  y: number;
  r: number;
  target: number;
  balance: bigint;
  pulse: number;
}
interface Flow {
  from: Node;
  to: Node;
  t: number;
  speed: number;
  weight: number;
  refused: boolean;
  seed: number;
}

export default async function (root: HTMLElement) {
  const canvas = $<HTMLCanvasElement>(root, ".orbit canvas");
  const ctx = canvas.getContext("2d")!;
  const refusals = embedded<Record<string, RefusalRow>>(document, "refusals");
  const verdict = $(root, "[data-verdict]");
  const tally = { posted: $(root, '[data-n="posted"]'), refused: $(root, '[data-n="refused"]') };
  const balanceLine = $(root, "[data-balance]");
  const engineLine = $(root, "[data-engine]");
  const tape = $(root, "[data-tb]");

  const shown = accounts.filter((a) => a.leaf !== false && a.unit === 0);
  const nodes: Node[] = shown.map((a) => ({ code: a.code, name: a.name, normal: a.normal, x: 0, y: 0, r: 4, target: 4, balance: 0n, pulse: 0 }));
  const byCode = new Map(nodes.map((n) => [n.code, n]));
  let flows: Flow[] = [];
  let w = 0;
  let h = 0;
  let ratio = 1;
  let gate = { x: 0, top: 0, bottom: 0 };

  const layout = () => {
    const left = nodes.filter((n) => n.normal === "D");
    const right = nodes.filter((n) => n.normal === "C");
    // Room for the labels outside each arc, the DEBIT/CREDIT bar above, the journal tape below.
    const tape = w >= 700 ? 125 : 20;
    const cx = w / 2;
    const ry = Math.max(80, Math.min((h - tape - 120) / 2, 230));
    const cy = 86 + ry;
    const rx = Math.max(90, Math.min(w / 2 - 150, 330));
    const place = (list: Node[], side: -1 | 1) =>
      list.forEach((n, i) => {
        const a = ((i + 0.5) / list.length - 0.5) * Math.PI * 0.78;
        n.x = cx + side * rx * Math.cos(a);
        n.y = cy + ry * Math.sin(a) * 1.05;
      });
    place(left, -1);
    place(right, 1);
    gate = { x: cx, top: cy - ry - 30, bottom: cy + ry + 14 };
  };
  const scale = (b: bigint) => {
    const v = Number(b < 0n ? -b : b) / 100;
    // Smaller circles on a phone, so the labels beside them fit.
    return clamp(5 + Math.sqrt(v) * 0.11, 5, w > 0 && w < 560 ? 20 : 30);
  };

  const flowsFor = (legs: { side: string; account: string; m: string }[], refused: boolean) => {
    const credits = legs.filter((l) => l.side === "C");
    const debits = legs.filter((l) => l.side === "D");
    const total = debits.reduce((n, l) => n + Number(l.m), 0) || 1;
    for (const c of credits)
      for (const d of debits) {
        const from = byCode.get(c.account);
        const to = byCode.get(d.account) ?? byCode.get("1000");
        if (!from || !to) continue;
        const weight = (Number(c.m) * Number(d.m)) / total / 100;
        const count = refused ? 10 : clamp(Math.round(6 + Math.sqrt(weight) * 0.25), 6, 26);
        for (let i = 0; i < count; i++)
          flows.push({ from, to, t: -i * 0.045, speed: 0.55 + Math.random() * 0.2, weight, refused, seed: Math.random() });
      }
  };

  const view = loop(root, (dt, now) => {
    ctx.setTransform(ratio, 0, 0, ratio, 0, 0);
    ctx.clearRect(0, 0, w, h);
    // The T: a bar across the top and a stem down the middle. Debits left, credits right.
    const glow = ctx.createLinearGradient(gate.x - 220, 0, gate.x + 220, 0);
    glow.addColorStop(0, "rgba(76,201,240,0)");
    glow.addColorStop(0.5, "rgba(255,255,255,0.22)");
    glow.addColorStop(1, "rgba(245,192,74,0)");
    ctx.strokeStyle = glow;
    ctx.lineWidth = 1.5;
    ctx.beginPath();
    ctx.moveTo(gate.x - Math.min(w * 0.44, 400), gate.top);
    ctx.lineTo(gate.x + Math.min(w * 0.44, 400), gate.top);
    ctx.stroke();
    const stem = ctx.createLinearGradient(0, gate.top, 0, gate.bottom);
    stem.addColorStop(0, "rgba(255,255,255,0.28)");
    stem.addColorStop(1, "rgba(255,255,255,0)");
    ctx.strokeStyle = stem;
    ctx.beginPath();
    ctx.moveTo(gate.x, gate.top);
    ctx.lineTo(gate.x, gate.bottom);
    ctx.stroke();
    ctx.font = `600 11px "JetBrains Mono", ui-monospace, monospace`;
    ctx.textAlign = "center";
    ctx.fillStyle = "rgba(76,201,240,0.75)";
    ctx.fillText("DEBIT", gate.x - 70, gate.top - 12);
    ctx.fillStyle = "rgba(245,192,74,0.8)";
    ctx.fillText("CREDIT", gate.x + 70, gate.top - 12);

    // Flows: from the credited account across the stem to the debited one.
    const alive: Flow[] = [];
    for (const f of flows) {
      f.t += dt * f.speed;
      if (f.t < 0) {
        alive.push(f);
        continue;
      }
      const t = f.refused ? Math.min(f.t, 0.5) : f.t;
      const bend = (f.seed - 0.5) * 60;
      const mx = gate.x + bend * 0.3;
      const my = (f.from.y + f.to.y) / 2 + bend;
      const x = (1 - t) * (1 - t) * f.from.x + 2 * (1 - t) * t * mx + t * t * f.to.x;
      const y = (1 - t) * (1 - t) * f.from.y + 2 * (1 - t) * t * my + t * t * f.to.y;
      if (f.refused && f.t >= 0.5) {
        // Breaks against the law at the stem.
        const k = (f.t - 0.5) * 3;
        if (k < 1) {
          ctx.fillStyle = `rgba(251,113,133,${(1 - k).toFixed(3)})`;
          for (let i = 0; i < 3; i++) {
            const a = f.seed * 9 + i * 2.1;
            ctx.beginPath();
            ctx.arc(x + Math.cos(a) * k * 28, y + Math.sin(a) * k * 28, 1.6, 0, Math.PI * 2);
            ctx.fill();
          }
          alive.push(f);
        }
        continue;
      }
      if (f.t >= 1) {
        f.to.pulse = 1;
        continue;
      }
      const c = f.refused ? C.refuse : x < gate.x ? C.debit : C.credit;
      ctx.fillStyle = c;
      ctx.globalAlpha = 0.85;
      ctx.beginPath();
      ctx.arc(x, y, 1.8, 0, Math.PI * 2);
      ctx.fill();
      ctx.globalAlpha = 0.18;
      ctx.beginPath();
      ctx.arc(x, y, 5, 0, Math.PI * 2);
      ctx.fill();
      ctx.globalAlpha = 1;
      alive.push(f);
    }
    flows = alive;

    // Accounts.
    for (const n of nodes) {
      n.r += (n.target - n.r) * Math.min(1, dt * 4);
      n.pulse = Math.max(0, n.pulse - dt * 1.6);
      const colour = n.normal === "D" ? C.debit : C.credit;
      const halo = ctx.createRadialGradient(n.x, n.y, 0, n.x, n.y, n.r * 2.6 + n.pulse * 18);
      halo.addColorStop(0, n.normal === "D" ? "rgba(76,201,240,0.28)" : "rgba(245,192,74,0.28)");
      halo.addColorStop(1, "rgba(0,0,0,0)");
      ctx.fillStyle = halo;
      ctx.beginPath();
      ctx.arc(n.x, n.y, n.r * 2.6 + n.pulse * 18, 0, Math.PI * 2);
      ctx.fill();
      ctx.fillStyle = "#070b14";
      ctx.strokeStyle = colour;
      ctx.lineWidth = 1.6;
      ctx.beginPath();
      ctx.arc(n.x, n.y, n.r, 0, Math.PI * 2);
      ctx.fill();
      ctx.stroke();
      ctx.fillStyle = colour;
      ctx.globalAlpha = 0.35 + n.pulse * 0.5;
      ctx.beginPath();
      ctx.arc(n.x, n.y, n.r * 0.55, 0, Math.PI * 2);
      ctx.fill();
      ctx.globalAlpha = 1;
      const outward = n.normal === "D" ? -1 : 1;
      ctx.textAlign = outward < 0 ? "right" : "left";
      const amount = money(n.balance);
      ctx.font = `600 12.5px Inter, ui-sans-serif, system-ui`;
      const width = ctx.measureText(n.name).width;
      ctx.font = `500 11px "JetBrains Mono", ui-monospace, monospace`;
      const room = Math.max(width, ctx.measureText(amount).width);
      // Keep the label inside the canvas when the orbit is narrow.
      const lx = outward > 0 ? Math.min(n.x + n.r + 10, w - 4 - room) : Math.max(n.x - n.r - 10, 4 + room);
      ctx.font = `600 12.5px Inter, ui-sans-serif, system-ui`;
      ctx.fillStyle = "#e8eef7";
      ctx.fillText(n.name, lx, n.y - 2);
      ctx.font = `500 11px "JetBrains Mono", ui-monospace, monospace`;
      ctx.fillStyle = n.balance === 0n ? C.faint : n.normal === "D" ? "#8bdcf7" : "#fcd98a";
      ctx.fillText(amount, lx, n.y + 13);
      ctx.fillStyle = C.faint;
      ctx.font = `500 9.5px "JetBrains Mono", ui-monospace, monospace`;
      ctx.fillText(n.code, lx, n.y + 26);
    }
    void now;
  });
  // Sized after the loop exists: fit measures once immediately, and each size change redraws.
  fit(canvas, (cw, ch, r) => {
    w = cw;
    h = ch;
    ratio = r;
    layout();
    view.poke();
  });


  /* ---------- The book ---------- */
  const user: Step[] = [];
  let last: Run | undefined;
  let posted = 0;
  let refused = 0;
  let sales = 0;
  let lastSale: Step | undefined;
  // Readers see entries numbered from 1; the oracle indexes them from 0.
  const no = (index: number | undefined) => `#${(index ?? 0) + 1}`;
  // The entry "Reverse the last entry" corrects: the reader's latest sale, or before there is
  // one, the seed's latest entry, #7 "Customer pays" (seed-7). The seed's only sale, #4, is
  // already collected by #7, so reversing it would leave Receivables negative.
  const seedLatest = seed.find((s) => s.key === "seed-7")!;
  let target = { index: 6, legs: seedLatest.legs!, what: "Customer pays" };
  const reversed = new Set<number>();

  const show = (run: Run, animate: Step[] = []) => {
    last = run;
    for (const n of nodes) {
      const row = run.tb.find((r) => r.account === n.code);
      const net = row ? BigInt(row.debits) - BigInt(row.credits) : 0n;
      n.balance = n.normal === "C" ? -net : net;
      n.target = scale(n.balance);
    }
    const t = totals(run.tb);
    balanceLine.innerHTML = `Σ debits <b>${money(t.dr)}</b> = Σ credits <b>${money(t.cr)}</b> <span class="okmark">${t.dr === t.cr ? "balanced" : "out of balance"}</span>`;
    engineLine.textContent = `fa-reference · WebAssembly · ${run.ms.toFixed(1)} ms for ${run.steps.length} steps`;
    tape.innerHTML = `<p class="micro">The journal</p><ol>${run.journal
      .slice(-6)
      .reverse()
      .map(
        (e) =>
          `<li><span class="num">${no(e.index)}</span><span class="d">${e.date.slice(5)}</span><span class="c">${esc(e.class === "Original" ? e.period : e.class)}</span><span class="legs">${e.legs
            .map((l) => `<i class="${l.side === "D" ? "dr" : "cr"}">${l.side} ${esc(l.account)} ${money(l.m)}</i>`)
            .join("")}</span></li>`,
      )
      .join("")}</ol>`;
    for (const s of animate) if (s.legs) flowsFor(s.legs, false);
    view.poke();
  };

  const decide = async (step: Step) => {
    user.push(step);
    const run = await replay([...seed, ...user]);
    const v = run.steps.at(-1)!;
    const values = refusalValues(step, last);
    if (v.verdict === "posted") {
      posted++;
      flowsFor(step.legs!, false);
      verdict.innerHTML = `<p class="micro">The kernel says</p><p class="verdict-main ok"><b>Posted</b> as entry ${no(v.index)} in ${esc(v.period ?? "")}</p><p class="verdict-why">${esc(step.label ?? "")}: ${step.legs!.length} legs, debits equal credits in every unit. It is in the journal now, and every balance above is refolded from it.</p>`;
      if (step.key?.startsWith("sale-")) {
        lastSale = step;
        target = { index: v.index!, legs: step.legs!, what: "the last sale" };
      }
      if (step.class === "Reversal" && step.reverses !== undefined) reversed.add(step.reverses);
    } else if (v.verdict === "recorded") {
      verdict.innerHTML = `<p class="micro">The kernel says</p><p class="verdict-main ok"><b>Already recorded</b> as entry ${no(v.index)}</p><p class="verdict-why">The same idempotency key with the same content returns the entry it already wrote, so a retry after a timeout writes nothing new.</p>`;
    } else {
      refused++;
      if (step.legs) flowsFor(step.legs, true);
      user.pop();
      const r = refusals[v.code ?? ""];
      verdict.innerHTML = `<p class="micro">The kernel says</p><p class="verdict-main no"><b>Refused</b> <code>${esc(v.code ?? "")}</code> ${esc(r?.name ?? "")}</p><p class="verdict-why"><span>Law</span>${esc(r ? fill(r.cite, values) : "")}</p><p class="verdict-why"><span>Fix</span>${esc(r ? fill(r.fix, values) : "")}</p>`;
    }
    tally.posted.textContent = String(posted);
    tally.refused.textContent = String(refused);
    show(run);
  };

  const day = () => `2026-03-${String(clamp(10 + sales, 10, 28)).padStart(2, "0")}`;
  const sale = (key: string, amount = 100000): Step =>
    post(day(), key, "A sale with 7% tax", [Dr("1200", String(amount + (amount * 7) / 100)), Cr("4000", String(amount)), Cr("2300", String((amount * 7) / 100))]);
  const actions: Record<string, () => Step> = {
    sale: () => sale(`sale-${++sales}`),
    notax: () => post(day(), `notax-${++sales}`, "A sale without its tax leg", [Dr("1200", "107000"), Cr("4000", "100000")]),
    closed: () => post("2026-01-20", `jan-${++sales}`, "A sale dated in January", sale("x").legs!),
    retry: () => lastSale ?? { ...seedLatest, label: "The request that wrote entry #7, sent again" },
    conflict: () => ({ ...sale(lastSale?.key ?? seedLatest.key!, 120000), label: `Key ${lastSale?.key ?? seedLatest.key} with a new amount` }),
    parent: () => post(day(), `parent-${++sales}`, "Cash into the Assets summary", [Dr("10", "50000"), Cr("3000", "50000")]),
    reverse: () =>
      post(
        day(),
        `rev-${target.index}-${++sales}`,
        reversed.has(target.index) ? `A second reversal of entry ${no(target.index)}` : `The exact reversal of entry ${no(target.index)}, ${target.what}`,
        target.legs.map((l) => ({ ...l, side: l.side === "D" ? "C" : "D" })),
        { class: "Reversal", reverses: target.index },
      ),
  };

  let busy = false;
  for (const button of $$<HTMLButtonElement>(root, "[data-preset]"))
    button.addEventListener("click", async () => {
      if (busy) return;
      busy = true;
      for (const b of $$<HTMLButtonElement>(root, "[data-preset]")) b.classList.toggle("on", b === button);
      try {
        await decide(actions[button.dataset.preset!]!());
      } catch (error) {
        verdict.innerHTML = `<p class="verdict-main no">The engine did not answer: ${esc(String(error))}</p>`;
      } finally {
        busy = false;
      }
    });

  // Open on the book's history, posting its seed entries one after another.
  const seedPosts = seed.filter((s) => s.t === "post");
  const first = await replay(seed);
  if (reduced) show(first);
  else {
    for (let i = 0; i < seedPosts.length; i++) {
      const upTo = seed.indexOf(seedPosts[i]!) + 1;
      const partial = await replay(seed.slice(0, upTo));
      show(partial, [seedPosts[i]!]);
      await new Promise((r) => setTimeout(r, 380));
    }
    show(first);
  }
  view.running = !reduced;
}
