/**
 * The close board. One engine call builds the synthetic group, translates every foreign company with
 * the oracle's current-rate method, checks each of the 1,240 declared intercompany pairs on its own
 * with production Concordat's `match_intercompany_pairs`, and runs production `consolidate` over all
 * 307 companies. The board shows every company; the console shows Concordat's verdict in its own
 * words, with entity ids shown as company codes.
 */
import { $, $$, esc, reduced, sleep } from "./lib";
import { REGIONS, ccyColour, chain, effective, group, percent, usd, us, type Group, type RunOptions } from "./_world-run";

/** Bounds on the slider, in dollars. */
const BOUNDS = [0, 1, 10, 100, 1_000, 2_500, 5_000, 10_000, 20_000, 50_000, 100_000];
const DEFAULT_BOUND = BOUNDS.indexOf(50_000);

const CAL_NOTE = ["", "", "", "52 or 53 weeks a year"];
const KIND_NOTE: Record<string, string> = {
  UnmatchedIntercompanyPair: "an unmatched pair",
  InvestmentEquityMismatch: "investment ≠ share of capital",
  Input: "the input itself",
};

export default async function (root: HTMLElement) {
  const board = $(root, "[data-board]");
  const detail = $(root, "[data-detail]");
  const verdict = $(root, "[data-verdict]");
  const pipe = $(root, "[data-pipe]");
  const boundInput = $<HTMLInputElement>(root, '[data-range="gcbound"] input');
  const boundOut = $<HTMLOutputElement>(root, '[data-range="gcbound"] output');
  const fixes = $$<HTMLButtonElement>(root, "[data-fix]");
  const whatifs = $$<HTMLButtonElement>(root, "[data-what]");
  const reset = $<HTMLButtonElement>(root, "[data-reset]");

  const state = {
    fix_transit: false,
    fix_rate: false,
    bound: DEFAULT_BOUND,
    whatif: "" as NonNullable<RunOptions["whatif"]>,
    sel: -1,
  };
  const options = (): RunOptions => ({
    fix_transit: state.fix_transit,
    fix_rate: state.fix_rate,
    bound: BOUNDS[state.bound]! * 100,
    whatif: state.whatif,
  });

  let g = await group(options());

  /* ---------- The board: every company, by region and country ---------- */
  const order = [...g.members].sort(
    (a, b) =>
      g.countries[a.country]![2] - g.countries[b.country]![2] ||
      a.country - b.country ||
      a.kind - b.kind ||
      a.code.localeCompare(b.code),
  );
  board.innerHTML = REGIONS.map((name, r) => {
    const inRegion = order.filter((m) => g.countries[m.country]![2] === r);
    const ccys = new Set(inRegion.map((m) => m.ccy)).size;
    const countries = [...new Set(inRegion.map((m) => m.country))];
    return `<section class="gc-region" aria-label="${esc(name)}"><header><b>${esc(name)}</b><span>${inRegion.length} · ${ccys} ${ccys === 1 ? "currency" : "currencies"}</span></header><div class="gc-rows">${countries
      .map((c) => {
        const ms = inRegion.filter((m) => m.country === c);
        return `<div class="gc-row"><span class="gc-cc" title="${esc(g.countries[c]![1])}">${esc(g.countries[c]![0])}</span><span class="gc-ts">${ms.map((m) => tile(g, m.i)).join("")}</span></div>`;
      })
      .join("")}</div></section>`;
  }).join("");
  const tiles = $$<HTMLButtonElement>(board, ".gc-t");
  const tileOf = new Map(tiles.map((t) => [Number(t.dataset.i), t]));

  const select = (i: number, focus = false) => {
    if (!tileOf.has(i)) return;
    state.sel = i;
    for (const t of tiles) {
      const on = Number(t.dataset.i) === i;
      t.classList.toggle("sel", on);
      t.tabIndex = on ? 0 : -1;
      t.setAttribute("aria-pressed", String(on));
    }
    if (focus) tileOf.get(i)!.focus();
    detail.innerHTML = describe(g, i);
  };
  board.addEventListener("click", (e) => {
    const t = (e.target as Element).closest<HTMLButtonElement>(".gc-t");
    if (!t) return;
    select(Number(t.dataset.i));
    // On a phone the panel sits below the whole board: bring it to the tap.
    if (matchMedia("(max-width: 999px)").matches && e.detail > 0)
      detail.scrollIntoView({ block: "nearest", behavior: reduced ? "auto" : "smooth" });
  });
  board.addEventListener("keydown", (e) => {
    const t = (e.target as Element).closest<HTMLButtonElement>(".gc-t");
    if (!t) return;
    const at = tiles.indexOf(t);
    let next = -1;
    if (e.key === "ArrowRight") next = Math.min(tiles.length - 1, at + 1);
    else if (e.key === "ArrowLeft") next = Math.max(0, at - 1);
    else if (e.key === "Home") next = 0;
    else if (e.key === "End") next = tiles.length - 1;
    else if (e.key === "ArrowDown" || e.key === "ArrowUp") {
      // The nearest tile on the next line of tiles, up or down.
      const box = t.getBoundingClientRect();
      const down = e.key === "ArrowDown";
      let best = Infinity;
      for (const [j, o] of tiles.entries()) {
        const b = o.getBoundingClientRect();
        const dy = down ? b.top - box.bottom : box.top - b.bottom;
        if (dy < -2 || j === at) continue;
        const score = dy * 4 + Math.abs(b.left - box.left);
        if (score < best) {
          best = score;
          next = j;
        }
      }
    }
    if (next >= 0) {
      e.preventDefault();
      select(Number(tiles[next]!.dataset.i), true);
    }
  });

  /* ---------- Statuses ---------- */
  const stage = (name: string, html: string, mark: "ok" | "no" | "" = "") => {
    const li = $(pipe, `[data-stage="${name}"]`);
    li.classList.toggle("ok", mark === "ok");
    li.classList.toggle("no", mark === "no");
    $(li, ".gc-fill").innerHTML = html;
  };
  const stages = () => {
    const foreign = g.members.filter((m) => m.ccy !== 0).length;
    const cta = g.members.reduce((s, m) => s + m.cta, 0n);
    const refused = g.pairs.filter((p) => p.refused).length;
    const r = g.run;
    stage(
      "books",
      `<b class="gc-big">${g.n}</b><span>trial balances</span><small>${g.lines.toLocaleString("en-US")} lines · ${g.ccys.length} currencies · ${g.countries.length} countries</small>`,
      "ok",
    );
    stage(
      "translate",
      `<b class="gc-big">${foreign}</b><span>into USD</span><small>current rate · CTA ${usd(cta, "short", true)} · ${us(g.us.translate)}</small>`,
      "ok",
    );
    stage(
      "match",
      `<b class="gc-big">${(g.pairs.length - refused).toLocaleString("en-US")}<em>/${g.pairs.length.toLocaleString("en-US")}</em></b><span>pairs within ${usd(g.bound, "short")}</span><small>${refused ? `<b class="no-text">${refused} refused</b>` : "none refused"} · ${us(g.us.match)}</small>`,
      refused ? "no" : "ok",
    );
    stage(
      "consolidate",
      r.ok
        ? `<b class="gc-big">${r.entries!.toLocaleString("en-US")}</b><span>eliminations</span><small>${r.balanced!.toLocaleString("en-US")} balanced · ${r.legs!.toLocaleString("en-US")} legs · ${us(g.us.consolidate)}</small>`
        : `<b class="gc-big gc-x">refused</b><span>${esc(KIND_NOTE[r.kind ?? ""] ?? r.kind ?? "")}</span><small>${r.pair ? `<code>${esc(r.pair)}</code> · ` : ""}${us(g.us.consolidate)}</small>`,
      r.ok ? "ok" : "no",
    );
    stage(
      "prove",
      r.ok
        ? `<b class="gc-big">${usd(r.proof!.consolidated)}</b><span>equity reconciled</span><small>NCI ${usd(r.proof!.nci)} · <code>${r.digest!.slice(0, 8)}</code></small>`
        : `<b class="gc-big gc-x">none</b><span>nothing to prove</span><small>a refused run returns no statements</small>`,
      r.ok ? "ok" : "",
    );
  };
  const paint = () => {
    const bad = new Set<number>();
    for (const p of g.refused) bad.add(p.a).add(p.b);
    const stop = new Set<number>();
    const r = g.run;
    if (!r.ok) {
      if (r.a !== undefined && r.a >= 0) stop.add(r.a);
      if (r.b !== undefined && r.b >= 0) stop.add(r.b);
      if (r.error?.includes("cycle")) stop.add(0).add(g.members.findIndex((m) => m.code === "JP-03"));
    }
    root.classList.toggle("gc-ok", r.ok);
    for (const t of tiles) {
      const i = Number(t.dataset.i);
      t.classList.toggle("bad", bad.has(i));
      t.classList.toggle("stop", stop.has(i));
    }
    stages();
    verdict.innerHTML = say(g);
    for (const b of fixes) b.setAttribute("aria-pressed", String(b.dataset.fix === "transit" ? state.fix_transit : state.fix_rate));
    for (const b of whatifs) b.setAttribute("aria-pressed", String(b.dataset.what === state.whatif));
    if (state.sel >= 0) detail.innerHTML = describe(g, state.sel);
  };

  /* ---------- Controls ---------- */
  let ticket = 0;
  const rerun = async () => {
    const mine = ++ticket;
    root.classList.add("gc-busy");
    try {
      const next = await group(options());
      if (mine !== ticket) return;
      g = next;
      paint();
    } finally {
      if (mine === ticket) root.classList.remove("gc-busy");
    }
  };
  const showBound = () => {
    const v = BOUNDS[state.bound]!;
    const text = v === 0 ? "$0, exact" : `$${v.toLocaleString("en-US")}`;
    boundOut.textContent = text;
    boundInput.value = String(state.bound);
    boundInput.setAttribute("aria-valuetext", text);
    boundInput.style.setProperty("--p", `${(state.bound / (BOUNDS.length - 1)) * 100}%`);
  };
  let wait = 0;
  boundInput.addEventListener("input", () => {
    state.bound = Number(boundInput.value);
    showBound();
    clearTimeout(wait);
    wait = window.setTimeout(rerun, 90);
  });
  for (const b of fixes)
    b.addEventListener("click", () => {
      if (b.dataset.fix === "transit") state.fix_transit = !state.fix_transit;
      else state.fix_rate = !state.fix_rate;
      state.whatif = "";
      void rerun();
    });
  for (const b of whatifs)
    b.addEventListener("click", () => {
      const what = b.dataset.what as typeof state.whatif;
      state.whatif = state.whatif === what ? "" : what;
      // Each break is tried on a group that otherwise closes.
      state.fix_transit = state.fix_rate = true;
      state.bound = DEFAULT_BOUND;
      showBound();
      void rerun();
    });
  reset.addEventListener("click", () => {
    state.fix_transit = state.fix_rate = false;
    state.whatif = "";
    state.bound = DEFAULT_BOUND;
    showBound();
    void rerun();
  });
  for (const el of [verdict, detail])
    el.addEventListener("click", (e) => {
      const a = (e.target as Element).closest<HTMLElement>("[data-pick]");
      if (a) select(Number(a.dataset.pick), true);
    });
  showBound();

  /* ---------- The first run, stage by stage ---------- */
  const lis = $$(pipe, "li");
  for (const li of lis) li.classList.add("wait");
  root.classList.add("gc-intro");
  stages();
  select(g.refused[0]?.b ?? 0);
  verdict.innerHTML = `<p class="gc-say">Running ${g.n} companies through Concordat…</p>`;
  for (const [k, li] of lis.entries()) {
    li.classList.remove("wait");
    if (k === 2) paint();
    await sleep(k === 0 ? 500 : 320);
  }
  root.classList.remove("gc-intro");
  paint();
}

function tile(g: Group, i: number) {
  const m = g.members[i]!;
  const cls = `gc-t${m.kind === 0 ? " gc-top" : m.kind === 2 ? "" : " gc-hold"}${m.bps < 10000 ? " gc-part" : ""}`;
  const label = m.code.includes("-") ? m.code.slice(-2) : m.code.slice(0, 2);
  const tip = `${m.code} · ${m.name} · ${g.ccys[m.ccy]![0]}${m.bps < 10000 ? ` · ${m.bps / 100}% owned` : ""}`;
  return `<button type="button" class="${cls}" data-i="${i}" tabindex="-1" aria-pressed="false" aria-label="${esc(tip)}" title="${esc(tip)}" style="--c:${ccyColour(m.ccy)}"><span aria-hidden="true">${esc(label)}</span></button>`;
}

/* ---------- Words ---------- */

const pick = (g: Group, i: number) => `<button type="button" class="gc-pick" data-pick="${i}">${esc(g.members[i]!.code)}</button>`;

/** Concordat's message with 128-bit entity and account ids shown as the page's codes. */
function readable(g: Group, text: string) {
  return esc(text).replace(/\b[0-9a-f]{32}\b/g, (hex) => {
    if (hex.startsWith("fa")) {
      const m = g.members[parseInt(hex.slice(-8), 16) - 1];
      return m ? `<abbr title="${hex}">${esc(m.code)}</abbr>` : hex;
    }
    const n = parseInt(hex.slice(-8), 16);
    const rel = n & 0xffff;
    return `<abbr title="${hex}">${n >>> 16}${rel ? `-${String(rel - 1).padStart(4, "0")}` : ""}</abbr>`;
  });
}

function say(g: Group): string {
  const r = g.run;
  const bound = usd(g.bound, "exact");
  if (r.ok) {
    return `<p class="gc-head ok">consolidate() returned in ${us(g.us.consolidate)}</p>
<dl class="gc-out gc-kv">${(
      [
        ["matched pairs", r.matched!.toLocaleString("en-US")],
        ["eliminations", `${r.entries!.toLocaleString("en-US")}, ${r.balanced!.toLocaleString("en-US")} balanced`],
        ["non-controlling interest", usd(r.proof!.nci, "exact")],
        ["consolidated equity", usd(r.proof!.consolidated, "exact")],
        ["equity proof", "parent + subsidiaries + eliminations + NCI ✓"],
        ["run digest", `${r.digest!.slice(0, 32)}…`],
      ] as const
    )
      .map(([k, v]) => `<dt>${k}</dt><dd>${esc(v)}</dd>`)
      .join("")}</dl>
<p class="gc-say">Production Concordat checked every pair and stake, derived every elimination and non-controlling interest, evaluated the statements and proved equity. The USD amounts it worked on come from the oracle’s translation and remeasurement, the reference production translation is tested against. The whole engine call took ${g.ms.toFixed(0)} ms in this browser. Nothing was posted: the same inputs give the same ${r.bytes!.toLocaleString("en-US")} canonical bytes and the same BLAKE3 digest. <a class="txt" href="#eliminate">See the eliminations and the proof</a>.</p>`;
  }
  let lead = "";
  if (r.kind === "UnmatchedIntercompanyPair") {
    const special = g.refused.find((p) => p.code === r.pair);
    lead =
      special?.why === "transit"
        ? `${pick(g, r.a!)} invoiced ${pick(g, r.b!)} for a shipment on 30 December. The goods reached the buyer on 4 January and it has not booked them, so one side of the pair carries ${usd(r.residual!, "exact")} and the other nothing.`
        : special?.why === "stale"
          ? `${pick(g, r.b!)} carries its EUR 40,000,000.00 loan from ${pick(g, r.a!)} at the 30 September rate. Translated, the two sides differ by ${usd(r.residual!, "exact")}, over the ${bound} bound.`
          : `${pick(g, r.a!)} and ${pick(g, r.b!)} each translated their side, and the two differ by ${usd(r.residual!, "exact")}, more than the ${bound} bound. Raise the bound or find the difference.`;
  } else if (r.kind === "InvestmentEquityMismatch") {
    const over = BigInt(r.investment!) - BigInt(r.expected!);
    lead = `${pick(g, r.a!)} carries ${usd(r.investment!, "exact")} of investments, but its share of its ${r.subs!.length} subsidiaries’ capital is ${usd(r.expected!, "exact")}. The ${usd(over, "exact")} it paid over book value would become goodwill, after allocating fair values to what it bought. Concordat has no acquisition accounting yet, so it refuses rather than guess.`;
  } else if (r.error?.includes("cycle")) {
    const jp = g.members.findIndex((m) => m.code === "JP-03");
    lead = `${pick(g, jp)} now owns 10% of ${pick(g, 0)}, which owns it through three links. Concordat reads ownership as a forest, one parent per company, and refuses a loop.`;
  } else if (r.error?.includes("1024")) {
    lead = `One run takes at most 1,024 member companies, and this one has 1,025. Concordat checks the count before it reads a balance.`;
  }
  const others = g.refused.filter((p) => p.code !== r.pair);
  const more = others.length
    ? `<p class="gc-say">Checked one at a time, ${g.refused.length.toLocaleString("en-US")} of ${g.pairs.length.toLocaleString("en-US")} pairs fail: ${g.refused
        .slice(0, 5)
        .map((p) => `<code>${esc(p.code)}</code>`)
        .join(", ")}${g.refused.length > 5 ? ` and ${(g.refused.length - 5).toLocaleString("en-US")} more` : ""}. Concordat stops at the first in code order.</p>`
    : "";
  return `<p class="gc-head no">consolidate() refused the run</p>
<pre class="gc-out">${readable(g, r.error ?? "")}</pre>
<p class="gc-say">${lead}</p>${more}`;
}

function describe(g: Group, i: number): string {
  const m = g.members[i]!;
  const [ccy, scale] = [g.ccys[m.ccy]![0], g.ccys[m.ccy]![1]];
  const links = chain(g, i);
  const eff = effective(g, i);
  const path = links
    .map((j, k) => `${k ? `<i>${(g.members[j]!.bps / 100).toLocaleString("en-US")}%</i>` : ""}${pick(g, j)}`)
    .join("");
  const ni = m.revenue - m.expense;
  const equity = m.capital + m.retained + m.cta + ni;
  const pairs = g.pairs.filter((p) => p.a === i || p.b === i);
  const bad = pairs.filter((p) => p.refused).length;
  const cal = g.cals[m.cal]!;
  const nci = g.run.nci?.find((n) => n[0] === i);
  const kind = ["The group’s parent", "A holding company", `${m.func} company`, "The group’s in-house bank"][m.kind]!;
  const row = (k: string, v: string, cls = "") => `<tr${cls ? ` class="${cls}"` : ""}><th>${k}</th><td class="num">${v}</td></tr>`;
  const minority = m.parent >= 0 && eff.num !== eff.den ? ` · outside holders <b>${percent({ num: eff.den - eff.num, den: eff.den })}</b>` : "";
  return `<p class="micro">${esc(kind)} · ${esc(g.countries[m.country]![1])} · ${esc(ccy)}${scale !== 2 ? `, ${scale} decimals` : ""}</p>
<h4>${esc(m.name)}</h4>
${links.length > 1 ? `<p class="gc-chain">${path}</p>` : ""}
<p class="gc-eff">Group share <b>${percent(eff)}</b>${minority}</p>
<table class="data gc-tb"><tbody>
${row("Assets", usd(m.assets))}
${row("Liabilities", usd(m.liabilities))}
${row("Equity with this year", usd(equity))}
${m.ccy ? row("of which CTA", usd(m.cta, "short", true)) : ""}
${m.revenue ? row("Revenue", usd(m.revenue)) : ""}
${row("Net income", usd(ni, "short", true), ni < 0n ? "neg" : "")}
</tbody></table>
<p class="gc-fine">In USD, ${m.ccy ? "translated by the oracle" : "as booked"}; ${m.lines} trial-balance lines. ${pairs.length} intercompany pair${pairs.length === 1 ? "" : "s"}${bad ? `, <b class="no-text">${bad} refused</b>` : ""}.</p>
${nci ? `<p class="gc-fine">Non-controlling interest from Concordat: ${usd(BigInt(nci[1]) + BigInt(nci[2]) + BigInt(nci[3]))} (capital ${usd(nci[1])}, reserves ${usd(nci[2])}, this year ${usd(nci[3], "short", true)}).</p>` : ""}
<p class="gc-fine gc-cal"><b>${esc(cal.label)}</b> statutory year${m.cal ? `, ${CAL_NOTE[m.cal]}` : ""}: in fa-time, 31 Dec 2026 falls in <code>${esc(cal.period)}</code>, ${esc(cal.from)} to ${esc(cal.to)}.</p>`;
}
