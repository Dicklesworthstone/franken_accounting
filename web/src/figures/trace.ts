/**
 * Tracing a claimant's deposit through a commingled account under the four registered tracing laws.
 * The engine answers at the claim date and again at every movement after the deposit, so the chart
 * shows where the four laws part company, not only where they end.
 */
import { call, money, type Reply } from "../client/engine";
import { $, $$, embedded, esc, onWidth, seg } from "./lib";

interface Move {
  date: string;
  side: "in" | "out";
  amount: string;
}
interface Preset {
  say: string;
  claim: string;
  source: number;
  moves: Move[];
}
interface Law {
  code: string;
  name: string;
  citation: string;
  procedure: string;
}
interface Traced extends Reply {
  /** LIBR, FIFO and LIFO come from the oracle; ProRata from production's law, with the oracle's figure in `oracle`. */
  laws: { law: string; engine: string; traced: string; oracle?: string; carriers: number[] }[];
  balance: { index: number; date: string; balance: string }[];
}

const PRESETS: Record<string, Preset> = {
  textbook: {
    say: "The account holder has 5,000 of their own. The claimant’s 10,000 goes in, 12,000 goes out, 4,000 more of the holder’s goes in, then 2,000 out. Four laws, four answers.",
    claim: "2026-06-30",
    source: 1,
    moves: [
      { date: "2026-01-05", side: "in", amount: "5,000.00" },
      { date: "2026-02-01", side: "in", amount: "10,000.00" },
      { date: "2026-03-01", side: "out", amount: "12,000.00" },
      { date: "2026-04-01", side: "in", amount: "4,000.00" },
      { date: "2026-05-01", side: "out", amount: "2,000.00" },
    ],
  },
  pool: {
    say: "A Ponzi pool: investor A puts in 10,000, then investor B, the claimant, puts in 10,000. The “returns” paid out to A are B’s money. Under first-in first-out, B keeps almost everything; under last-in first-out, nothing.",
    claim: "2026-05-29",
    source: 1,
    moves: [
      { date: "2026-01-12", side: "in", amount: "10,000.00" },
      { date: "2026-02-09", side: "in", amount: "10,000.00" },
      { date: "2026-03-16", side: "out", amount: "6,000.00" },
      { date: "2026-04-13", side: "out", amount: "5,000.00" },
    ],
  },
  refill: {
    say: "The account is drained to 500 three weeks after the claimant’s deposit, then refilled with 20,000 of the holder’s own money. Refilling does not bring the claimant’s money back.",
    claim: "2026-06-30",
    source: 1,
    moves: [
      { date: "2026-01-06", side: "in", amount: "2,000.00" },
      { date: "2026-02-03", side: "in", amount: "8,000.00" },
      { date: "2026-02-24", side: "out", amount: "9,500.00" },
      { date: "2026-04-07", side: "in", amount: "20,000.00" },
      { date: "2026-05-12", side: "out", amount: "3,000.00" },
    ],
  },
};

/** Each law's presumption, in one line, and its colour on the chart. */
const LAW: Record<string, { key: string; short: string; colour: string; rule: string }> = {
  libr: {
    key: "LIBR",
    short: "Lowest intermediate balance",
    colour: "#2dd4bf",
    rule: "The holder is presumed to spend their own money first, so the claim never exceeds the lowest balance since the deposit. Replenishment is a registered option, off here.",
  },
  fifo: {
    key: "FIFO",
    short: "First in, first out",
    colour: "#f5c04a",
    rule: "The oldest money leaves first, as in a running bank account, so the deposit is spent only after everything older.",
  },
  lifo: {
    key: "LIFO",
    short: "Last in, first out",
    colour: "#f472b6",
    rule: "The newest money leaves first, so the claimant’s deposit is spent before anything older.",
  },
  pro_rata: {
    key: "ProRata",
    short: "Pro-rata sharing",
    colour: "#4cc9f0",
    rule: "Every withdrawal takes from everyone in proportion to their share at that moment. Courts reach for it when tracing would let one victim gain at another’s expense.",
  },
};
const ISO = /^\d{4}-\d{2}-\d{2}$/;
/** A real calendar date in YYYY-MM-DD: the shape, and a month and day that exist. */
const isDate = (s: string) => {
  if (!ISO.test(s)) return false;
  const d = new Date(`${s}T00:00:00Z`);
  return !Number.isNaN(d.getTime()) && d.toISOString().slice(0, 10) === s;
};
const day = (iso: string) => Date.UTC(Number(iso.slice(0, 4)), Number(iso.slice(5, 7)) - 1, Number(iso.slice(8, 10)));
const short = (iso: string) => new Date(day(iso)).toLocaleDateString("en-GB", { day: "numeric", month: "short", timeZone: "UTC" });
const thousands = (cents: number) => {
  const v = cents / 100;
  return v >= 1000 ? `${(v / 1000).toLocaleString("en-US", { maximumFractionDigits: 1 })}k` : v.toLocaleString("en-US");
};

export default async function (root: HTMLElement) {
  const laws = embedded<Law[]>(root, "tracing");
  const list = $(root, "[data-moves]");
  const chart = $(root, "[data-chart]");
  const lawsEl = $(root, "[data-laws]");
  const say = $(root, "[data-say]");
  const claimIn = $<HTMLInputElement>(root, "[data-claim]");
  let moves: Move[] = [];
  let source = 1;
  let order = "statement";
  let focus = "";
  let timer = 0;
  let request = 0;

  const row = (m: Move, i: number) =>
    `<li class="trace-move ${m.side}${i === source ? " mine" : ""}" data-i="${i}"><label class="trace-claimant" title="Trace this deposit"><input type="radio" name="trace-source" value="${i}"${i === source ? " checked" : ""}${m.side === "out" ? " disabled" : ""} aria-label="Trace deposit ${i + 1}"><span>${i === source ? "claimant" : `#${i + 1}`}</span></label><input data-f="date" aria-label="Date" value="${esc(m.date)}" spellcheck="false" inputmode="numeric"><div class="side" role="group" aria-label="Direction"><button type="button" data-side="in" aria-pressed="${m.side === "in"}">In</button><button type="button" data-side="out" aria-pressed="${m.side === "out"}">Out</button></div><input data-f="amount" aria-label="Amount" value="${esc(m.amount)}" inputmode="decimal" spellcheck="false"><button type="button" class="x" data-remove aria-label="Remove this movement"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" aria-hidden="true"><path d="M6 6l12 12M18 6 6 18"/></svg></button></li>`;
  const drawList = () => {
    list.innerHTML = moves.map(row).join("");
  };

  const fail = (message: string) => {
    lawsEl.innerHTML = `<p class="trace-error">${esc(message)}</p>`;
    chart.classList.add("stale");
    chart.dataset.error = message;
    chart.setAttribute("aria-hidden", "true");
  };

  const compute = async () => {
    const mine = ++request;
    const claim = claimIn.value.trim();
    claimIn.classList.toggle("bad", !isDate(claim));
    if (!ISO.test(claim)) return fail("Write the claim date as YYYY-MM-DD.");
    if (!isDate(claim)) return fail(`The claim date ${claim} is not a date.`);
    const parsed = (await call("parse", { texts: moves.map((m) => `${m.amount.replaceAll(",", "").trim()} USD`) })).amounts as {
      ok: boolean;
      m?: string;
      error?: string;
    }[];
    let problem = "";
    $$(list, ".trace-move").forEach((li, i) => {
      const bad = !parsed[i]?.ok || parsed[i]?.m === "0" || parsed[i]!.m!.startsWith("-");
      const badDate = !isDate(moves[i]!.date);
      li.classList.toggle("bad", bad || badDate);
      if (!problem && badDate)
        problem = ISO.test(moves[i]!.date) ? `Movement #${i + 1}: ${moves[i]!.date} is not a date.` : `Movement #${i + 1}: write the date as YYYY-MM-DD.`;
      if (!problem && bad) problem = `Movement #${i + 1}: ${parsed[i]?.ok ? "an amount above zero" : `fa-money refused it (${parsed[i]?.error})`}.`;
    });
    if (problem) return fail(problem);
    const src = moves[source];
    if (!src || src.side !== "in") return fail("Choose a deposit to trace: the claimant’s money.");
    if (src.date > claim) return fail("The claim date is before the claimant’s deposit.");
    const body = (claimDay: string) => ({
      claim: claimDay,
      source,
      order,
      moves: moves.map((m, i) => ({ date: m.date, m: (m.side === "in" ? "" : "-") + parsed[i]!.m! })),
    });
    const final = (await call("forensics.trace", body(claim))) as Traced;
    if (mine !== request) return;
    if (!final.ok) return fail(`The engine refused this history: ${final.error ?? "no reason given"}.`);
    // The traced amount at every movement from the deposit to the claim date.
    const days = [...new Set(moves.map((m) => m.date).filter((d) => d >= src.date && d <= claim))].sort();
    const series: { date: string; traced: Record<string, number> }[] = [];
    for (const d of days) {
      const r = (await call("forensics.trace", body(d))) as Traced;
      if (!r.ok) continue;
      series.push({ date: d, traced: Object.fromEntries(r.laws.map((l) => [l.law, Number(l.traced)])) });
    }
    if (mine !== request) return;
    chart.classList.remove("stale");
    delete chart.dataset.error;
    chart.removeAttribute("aria-hidden");
    draw(final, series, claim, BigInt(parsed[source]!.m!));
  };
  const soon = () => {
    clearTimeout(timer);
    timer = window.setTimeout(() => void compute(), 140);
  };

  const draw = (final: Traced, series: { date: string; traced: Record<string, number> }[], claim: string, deposit: bigint) => {
    // Drawn at the box's own width, so the labels stay at their real size on a phone.
    const W = Math.round(Math.min(640, Math.max(340, chart.clientWidth - 12 || 640)));
    const H = W < 520 ? 300 : 372;
    const L = 46;
    const R = 92;
    const T = 22;
    const B = 34;
    const dates = final.balance.map((b) => b.date);
    const t0 = day(dates[0] ?? claim) - 6 * 86400000;
    const t1 = Math.max(day(claim), day(dates.at(-1) ?? claim)) + 4 * 86400000;
    const x = (iso: string) => L + ((day(iso) - t0) / (t1 - t0)) * (W - L - R);
    const top = Math.max(...final.balance.map((b) => Number(b.balance)), Number(deposit), 1);
    const y = (v: number) => T + (1 - Math.max(0, v) / top) * (H - T - B);
    let s = `<svg viewBox="0 0 ${W} ${H}" class="trace-svg" role="img" aria-label="The account's balance over time, and the claimant's traceable amount under each law.">`;
    // Grid and axis.
    for (const f of [0, 0.5, 1]) s += `<line class="grid" x1="${L}" x2="${W - R}" y1="${y(top * f)}" y2="${y(top * f)}"/><text class="axis" x="${L - 8}" y="${y(top * f) + 4}" text-anchor="end">${thousands(top * f)}</text>`;
    // Balance, as a step area.
    let path = `M${x(dates[0]!)} ${y(0)}`;
    let prev = 0;
    for (const b of final.balance) {
      path += ` L${x(b.date)} ${y(prev)} L${x(b.date)} ${y(Number(b.balance))}`;
      prev = Number(b.balance);
    }
    path += ` L${x(claim)} ${y(prev)}`;
    s += `<path class="bal" d="${path} L${x(claim)} ${y(0)} Z"/><path class="bal-line" d="${path}"/>`;
    // Movements: ticks on the floor.
    moves.forEach((m, i) => {
      if (!isDate(m.date)) return;
      const cls = i === source ? "mv dep" : `mv ${m.side}`;
      s += `<line class="${cls}" x1="${x(m.date)}" x2="${x(m.date)}" y1="${y(0) + 3}" y2="${y(0) + 12}"/>`;
    });
    s += `<text class="axis" x="${x(moves[source]!.date)}" y="${H - 6}" text-anchor="middle">${short(moves[source]!.date)}</text>`;
    // The claim date.
    s += `<line class="claim" x1="${x(claim)}" x2="${x(claim)}" y1="${T - 6}" y2="${y(0)}"/><text class="axis claim-t" x="${x(claim)}" y="${T - 10}" text-anchor="middle">claim · ${short(claim)}</text>`;
    // One step line per law, from the deposit to the claim.
    const ends: { key: string; v: number; y: number; colour: string }[] = [];
    laws.forEach((law, k) => {
      const meta = LAW[law.code]!;
      if (!series.length) return;
      // Equal answers would draw one line over another: each law sits a hair apart.
      const off = (k - 1.5) * 2.2;
      const yy = (v: number) => (y(v) + off).toFixed(1);
      let d = `M${x(series[0]!.date)} ${yy(series[0]!.traced[meta.key] ?? 0)}`;
      let last = series[0]!.traced[meta.key] ?? 0;
      for (const p of series.slice(1)) {
        const v = p.traced[meta.key] ?? 0;
        d += ` L${x(p.date)} ${yy(last)} L${x(p.date)} ${yy(v)}`;
        last = v;
      }
      d += ` L${x(claim)} ${yy(last)}`;
      const dim = focus && focus !== meta.key ? " dim" : "";
      s += `<path class="law${dim}" data-key="${meta.key}" d="${d}" stroke="${meta.colour}"/>`;
      ends.push({ key: meta.key, v: last, y: y(last), colour: meta.colour });
    });
    // End labels, nudged apart.
    ends.sort((a, b) => a.y - b.y);
    for (let i = 1; i < ends.length; i++) if (ends[i]!.y - ends[i - 1]!.y < 13) ends[i]!.y = ends[i - 1]!.y + 13;
    // Labels pushed below the floor climb back up, keeping their spacing.
    for (let i = ends.length - 1; i >= 0; i--) ends[i]!.y = Math.min(ends[i]!.y, i === ends.length - 1 ? y(0) + 2 : ends[i + 1]!.y - 13);
    for (const e of ends) s += `<text class="end${focus && focus !== e.key ? " dim" : ""}" data-key="${e.key}" x="${x(claim) + 8}" y="${e.y + 4}" fill="${e.colour}">${e.key} ${thousands(e.v)}</text>`;
    s += "</svg>";
    chart.innerHTML = `${s}<p class="trace-legend"><span><i class="lg-bal"></i>balance</span><span><i class="lg-mv dep"></i>claimant’s deposit</span><span><i class="lg-mv in"></i>other deposit</span><span><i class="lg-mv out"></i>withdrawal</span>${laws
      .map((l) => `<span><i class="lg-ln" style="background:${LAW[l.code]!.colour}"></i>${LAW[l.code]!.key}</span>`)
      .join("")}</p>`;

    lawsEl.innerHTML = laws
      .map((law) => {
        const meta = LAW[law.code]!;
        const r = final.laws.find((l) => l.law === meta.key)!;
        const traced = BigInt(r.traced);
        const pct = deposit ? Number((traced * 10000n) / deposit) / 100 : 0;
        const carriers = r.carriers.map((i) => `${short(moves[i]?.date ?? "")} (#${i + 1})`).join(", ");
        // Pro rata is production's law through fa-money; say so, and show the oracle's figure when it differs.
        const engine =
          r.engine === "fa-money"
            ? `<p class="trace-engine">Production’s law: each withdrawal split by fa-money’s largest-remainder allocation.${
                r.oracle !== undefined && r.oracle !== r.traced ? ` fa-reference’s oracle floors the claimant’s share and gets ${money(BigInt(r.oracle))} here.` : ""
              }</p>`
            : "";
        return `<article class="trace-law${focus === meta.key ? " on" : ""}" data-law="${meta.key}" style="--law:${meta.colour}" tabindex="0"><p class="trace-key"><b>${meta.key}</b><span>${esc(meta.short)}</span></p><p class="trace-val">${money(traced)}</p><p class="trace-pct">${pct.toLocaleString("en-US", { maximumFractionDigits: 2 })}% of the deposit is still traceable</p><p class="trace-rule">${esc(meta.rule)}</p><p class="trace-cite">${esc(law.citation)}</p>${engine}<p class="trace-out">${carriers ? `Carried out by the withdrawal${r.carriers.length > 1 ? "s" : ""} of ${carriers}` : "No withdrawal carried it out."}</p><p class="trace-proc"><code>${esc(law.procedure)}</code></p></article>`;
      })
      .join("");
  };

  const load = (name: string) => {
    const p = PRESETS[name]!;
    moves = p.moves.map((m) => ({ ...m }));
    source = p.source;
    claimIn.value = p.claim;
    say.textContent = p.say;
    for (const b of $$(root, "[data-preset]")) b.classList.toggle("on", b.dataset.preset === name);
    drawList();
    void compute();
  };

  root.addEventListener("click", (event) => {
    const t = event.target as HTMLElement;
    const preset = t.closest<HTMLButtonElement>("[data-preset]");
    if (preset) return load(preset.dataset.preset!);
    const li = t.closest<HTMLElement>(".trace-move");
    const side = t.closest<HTMLButtonElement>("[data-side]");
    if (li && side) {
      const i = Number(li.dataset.i);
      moves[i]!.side = side.dataset.side as "in" | "out";
      if (moves[i]!.side === "out" && source === i) source = moves.findIndex((m) => m.side === "in");
      drawList();
      say.textContent = "";
      return soon();
    }
    if (li && t.closest("[data-remove]") && moves.length > 2) {
      const i = Number(li.dataset.i);
      moves.splice(i, 1);
      if (source === i) source = moves.findIndex((m) => m.side === "in");
      else if (source > i) source--;
      drawList();
      say.textContent = "";
      return soon();
    }
    if (t.closest("[data-add]")) {
      const last = moves.at(-1);
      const next = last && isDate(last.date) ? new Date(day(last.date) + 14 * 86400000).toISOString().slice(0, 10) : "2026-06-01";
      moves.push({ date: next, side: "out", amount: "1,000.00" });
      drawList();
      say.textContent = "";
      return soon();
    }
  });
  list.addEventListener("input", (event) => {
    const input = event.target as HTMLInputElement;
    const li = input.closest<HTMLElement>(".trace-move");
    if (!li || !input.dataset.f) return;
    moves[Number(li.dataset.i)]![input.dataset.f as "date" | "amount"] = input.value;
    say.textContent = "";
    soon();
  });
  list.addEventListener("change", (event) => {
    const input = event.target as HTMLInputElement;
    if (input.name !== "trace-source") return;
    source = Number(input.value);
    drawList();
    soon();
  });
  claimIn.addEventListener("input", soon);
  lawsEl.addEventListener("pointerover", (event) => {
    const card = (event.target as Element).closest<HTMLElement>("[data-law]");
    const next = card?.dataset.law ?? "";
    if (next === focus) return;
    focus = next;
    for (const el of $$(chart, ".law, .end")) el.classList.toggle("dim", !!focus && el.dataset.key !== focus);
    for (const c of $$(lawsEl, "[data-law]")) c.classList.toggle("on", c.dataset.law === focus);
  });
  lawsEl.addEventListener("pointerleave", () => {
    focus = "";
    for (const el of $$(chart, ".law, .end")) el.classList.remove("dim");
    for (const c of $$(lawsEl, "[data-law]")) c.classList.remove("on");
  });
  seg(root, "order", (v) => {
    order = v;
    soon();
  });
  load("textbook");
  // Redraw at a new width (a phone turned sideways); the first call lands inside load's debounce.
  let first = true;
  onWidth(chart, () => {
    if (first) return void (first = false);
    soon();
  });
}
