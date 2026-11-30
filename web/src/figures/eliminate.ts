/**
 * What consolidation did, and the proof that it kept equity whole. Every number here is production
 * Concordat's output for the closed group: its elimination entries (each one checked balanced by
 * `EliminationEntry::is_balanced`), its FA-INV-13.core equity reconciliation, its consolidated balance
 * sheet and income statement (fa-statements' `evaluate`), and its run digest. The page adds up legs
 * per account to draw the bridge, and sets the attribution of net income and of equity under the
 * statements, from Concordat's own NCI entries and equity proof.
 */
import { $, $$, esc } from "./lib";
import { group, usd, us, type Group } from "./_world-run";

const KINDS: Record<string, [string, string]> = {
  pair: ["Intercompany pairs", "a declared pair: both sides reversed, any translation difference to its account"],
  group: ["Cash pool", "the group's shared pool accounts, which must net to exactly zero"],
  capital: ["Capital", "a parent's investment against its subsidiary's capital, and the non-controlling interest's share of it"],
  reserves: ["NCI in reserves", "the non-controlling interest's share of retained earnings and CTA, moved within equity"],
  earnings: ["NCI in earnings", "the non-controlling interest's share of the year's net income, attributed within equity"],
};

export default async function (root: HTMLElement) {
  const eq = $(root, "[data-eq]");
  const bridge = $(root, "[data-bridge]");
  const list = $(root, "[data-list]");
  const legs = $(root, "[data-legs]");
  const filter = $<HTMLInputElement>(root, "input[data-find]");
  const kindsEl = $(root, "[data-kinds]");
  const shuffle = $<HTMLButtonElement>(root, "[data-shuffle]");
  const digests = $(root, "[data-digests]");
  const statements = $(root, "[data-statements]");

  const g = await group({ fix_transit: true, fix_rate: true, detail: true });
  const r = g.run;
  if (!r.ok) throw Error(r.error);

  eq.innerHTML = equation(g);
  bridge.innerHTML = bridgeOf(g);
  statements.innerHTML = statementsOf(g);

  /* ---------- Entries ---------- */
  let kind = "";
  const kinds = r.kinds!;
  kindsEl.innerHTML =
    `<button type="button" data-k="" aria-pressed="true"><b>${r.entries!.toLocaleString("en-US")}</b><span>All entries</span></button>` +
    kinds
      .map(([k, bsN, , isN]) => {
        const n = Number(bsN) + Number(isN);
        return `<button type="button" data-k="${k}" aria-pressed="false" title="${esc(KINDS[k]![1])}"><b>${n.toLocaleString("en-US")}</b><span>${esc(KINDS[k]![0])}</span></button>`;
      })
      .join("");
  const entries = r.list!.map(([code, k, income, who, n, debits]) => ({ code, shown: codes(g, code), k, income, who, n, debits }));
  const draw = () => {
    const q = filter.value.trim().toUpperCase();
    const hits = entries.filter((e) => (!kind || e.k === kind) && (!q || e.shown.includes(q) || (e.who >= 0 && g.members[e.who]!.code.includes(q))));
    list.innerHTML =
      hits
        .slice(0, 120)
        .map(
          (e) =>
            `<li><button type="button" data-code="${esc(e.code)}"><code>${esc(e.shown)}</code><span class="ge-k ${e.k}">${esc(KINDS[e.k]![0])}${e.income ? " · income" : ""}</span><span class="num">${e.n} legs</span><span class="num">${usd(e.debits)}</span></button></li>`,
        )
        .join("") +
      (hits.length > 120
        ? `<li class="ge-more">and ${(hits.length - 120).toLocaleString("en-US")} more: narrow the search</li>`
        : hits.length
          ? ""
          : `<li class="ge-more">No entry matches</li>`);
  };
  kindsEl.addEventListener("click", (e) => {
    const b = (e.target as Element).closest<HTMLButtonElement>("button");
    if (!b) return;
    kind = b.dataset.k!;
    for (const x of $$<HTMLButtonElement>(kindsEl, "button")) x.setAttribute("aria-pressed", String(x === b));
    draw();
  });
  filter.addEventListener("input", draw);
  let ticket = 0;
  const open = async (code: string) => {
    const mine = ++ticket;
    for (const b of $$<HTMLButtonElement>(list, "button")) b.classList.toggle("on", b.dataset.code === code);
    legs.innerHTML = `<p class="ge-wait">Running the close again for <code>${esc(codes(g, code))}</code>…</p>`;
    const again = await group({ fix_transit: true, fix_rate: true, entry: code });
    if (mine !== ticket) return;
    const e = again.run.entry;
    if (!e) {
      legs.innerHTML = `<p class="ge-wait">Not found.</p>`;
      return;
    }
    let dr = 0n;
    let cr = 0n;
    const rows = e.legs
      .map(([who, account, name, d, c]) => {
        dr += BigInt(d);
        cr += BigInt(c);
        return `<tr><td>${esc(again.members[who]?.code ?? "")}</td><td><code>${esc(account)}</code> ${esc(name)}</td><td class="num dr">${d === "0" ? "" : usd(d, "exact")}</td><td class="num cr">${c === "0" ? "" : usd(c, "exact")}</td></tr>`;
      })
      .join("");
    legs.innerHTML = `<p class="ge-code"><code>${esc(codes(g, e.code))}</code></p><p class="ge-desc">${esc(codes(g, e.description))}</p>
<div class="ge-scroll"><table class="data ge-legtab"><thead><tr><th>Company</th><th>Account</th><th class="r">Debit</th><th class="r">Credit</th></tr></thead><tbody>${rows}</tbody>
<tfoot><tr><td colspan="2">${e.balanced ? '<span class="ok-text">✓ balanced</span> (is_balanced, FA-INV-01)' : '<span class="no-text">✗ not balanced</span>'}</td><td class="num">${usd(dr, "exact")}</td><td class="num">${usd(cr, "exact")}</td></tr></tfoot></table></div>`;
  };
  list.addEventListener("click", (e) => {
    const b = (e.target as Element).closest<HTMLButtonElement>("button[data-code]");
    if (b) void open(b.dataset.code!);
  });
  draw();
  const jp = g.members.findIndex((m) => m.code === "JP-00");
  void open((entries.find((e) => e.k === "capital" && e.who === jp) ?? entries[0]!).code);

  /* ---------- Same inputs, any order, same bytes ---------- */
  digests.innerHTML = digestRows(r.digest!, null, 0);
  shuffle.addEventListener("click", async () => {
    shuffle.disabled = true;
    const seed = Math.floor(Math.random() * 2 ** 31);
    digests.innerHTML = digestRows(r.digest!, "…", seed);
    const again = await group({ fix_transit: true, fix_rate: true, shuffle: seed });
    digests.innerHTML = digestRows(r.digest!, again.run.digest_shuffled ?? "", seed, again.run.us_shuffled);
    shuffle.disabled = false;
  });
}

/** Concordat's codes and descriptions name entities by 128-bit id; the page shows its company codes. */
function codes(g: Group, text: string) {
  return text.replace(/fa[0-9a-f]{30}/g, (hex) => g.members[parseInt(hex.slice(-8), 16) - 1]?.code ?? hex);
}

function digestRows(first: string, second: string | null, seed: number, micros?: number) {
  const same = second && second !== "…" ? second === first : null;
  return `<div class="ge-dig"><small>In the order the page built it</small><code>${first}</code></div>
<div class="ge-dig${same === true ? " same" : same === false ? " differ" : ""}"><small>${second === null ? "Shuffled: press the button" : `Members, balances, pairs, stakes and accounts shuffled, seed ${seed}`}</small><code>${second ?? "not run yet"}</code></div>
${same === null ? "" : `<p class="${same ? "ok-text" : "no-text"}">${same ? "✓ The same digest" : "✗ The digests differ"}${micros ? `; Concordat ran again in ${us(micros)}` : ""}</p>`}`;
}

function equation(g: Group) {
  const p = g.run.proof!;
  const v = (k: keyof typeof p) => BigInt(p[k]);
  const parts: [string, bigint, string][] = [
    ["Parent’s equity", v("parent"), "eq-a"],
    ["Subsidiaries’ equity", v("subsidiaries"), "eq-b"],
    ["Eliminations", v("eliminations"), "eq-c"],
    ["Non-controlling interest", v("nci"), "eq-d"],
  ];
  // A waterfall on one scale.
  const top = parts.reduce((s, [, x]) => s + (x > 0n ? x : 0n), 0n);
  const W = 1000;
  const x = (c: bigint) => (Number(c) / Number(top)) * W;
  let run = 0n;
  const bars = parts
    .map(([label, val, cls], k) => {
      const from = run;
      run += val;
      const a = x(val >= 0n ? from : run);
      const w = Math.abs(x(val));
      return `<g class="${cls}"><rect x="${a.toFixed(1)}" y="${k * 30}" width="${Math.max(w, 1.5).toFixed(1)}" height="22" rx="3"/></g>`;
    })
    .join("");
  const total = v("consolidated");
  const ctl = v("controlling");
  const bottom = `<g class="eq-t"><rect x="0" y="${parts.length * 30 + 10}" width="${x(ctl).toFixed(1)}" height="26" rx="3"/></g><g class="eq-d"><rect x="${x(ctl).toFixed(1)}" y="${parts.length * 30 + 10}" width="${x(v("nci")).toFixed(1)}" height="26" rx="3"/></g>`;
  const terms = parts
    .map(([label, val, cls], k) => `${k ? `<i>${val < 0n ? "−" : "+"}</i>` : ""}<span class="${cls}"><small>${esc(label)}</small><b>${usd(val < 0n ? -val : val)}</b></span>`)
    .join("");
  return `<div class="ge-terms">${terms}<i>=</i><span class="eq-t"><small>Consolidated equity</small><b>${usd(total)}</b></span></div>
<svg class="ge-fall" viewBox="0 -4 ${W} ${parts.length * 30 + 44}" preserveAspectRatio="none" role="img" aria-label="Waterfall from the members' equity to consolidated equity">${bars}${bottom}</svg>
<div class="ge-terms small"><span class="eq-t"><small>Consolidated</small><b>${usd(total, "exact")}</b></span><i>=</i><span class="eq-t"><small>Controlling interest</small><b>${usd(ctl, "exact")}</b></span><i>+</i><span class="eq-d"><small>Non-controlling interest</small><b>${usd(v("nci"), "exact")}</b></span></div>
<p class="ge-check ${v("parent") + v("subsidiaries") + v("eliminations") + v("nci") === total ? "ok-text" : "no-text"}">Checked to the cent by Concordat before it returned (FA-INV-13.core), and again here: ${usd(v("parent"), "exact")} + ${usd(v("subsidiaries"), "exact")} ${usd(v("eliminations"), "exact").replace("−", "− ")} + ${usd(v("nci"), "exact")} = ${usd(total, "exact")}.</p>`;
}

/** Members' sum, what the eliminations took out, and what is left, per account of the shared chart. */
function bridgeOf(g: Group) {
  const r = g.run;
  const names = new Map(r.chart!.map(([code, name, t]) => [code, [name, t] as const]));
  const rows = r.bridge!.map(([code, members, elim]) => ({ code, members: BigInt(members), elim: BigInt(elim), t: names.get(code)![1] }));
  // Show balances on their normal side.
  const sign = (t: number) => (t === 1 || t === 5 ? 1n : -1n);
  const max = rows.reduce((m, x) => {
    const a = x.members * sign(x.t);
    const b = (x.members + x.elim) * sign(x.t);
    return [a, b, a < 0n ? -a : 0n, b < 0n ? -b : 0n].reduce((s, y) => (y > s ? y : s), m);
  }, 1n);
  const pct = (c: bigint) => (Number(c) / Number(max)) * 100;
  const groups = [
    [1, "Assets"],
    [2, "Liabilities"],
    [3, "Equity"],
    [4, "Revenue"],
    [5, "Expenses"],
  ] as const;
  return groups
    .map(([t, title]) => {
      const mine = rows.filter((x) => x.t === t && (x.members !== 0n || x.elim !== 0n));
      return `<div class="ge-bgroup"><p class="micro">${title}</p>${mine
        .map((x) => {
          const before = x.members * sign(x.t);
          const after = (x.members + x.elim) * sign(x.t);
          const gone = x.elim !== 0n && after === 0n;
          const w1 = Math.max(0, pct(before));
          const w2 = Math.max(0, pct(after));
          return `<div class="ge-b${gone ? " gone" : ""}${x.elim === 0n ? " kept" : ""}"><span class="ge-bn">${esc(names.get(x.code)![0])}</span><span class="ge-bar"><i class="was" style="width:${w1.toFixed(2)}%"></i><i class="now" style="width:${w2.toFixed(2)}%"></i></span><span class="num">${usd(before)}</span><span class="num ge-arrow">${gone ? "→ 0" : x.elim === 0n ? "" : `→ ${usd(after)}`}</span></div>`;
        })
        .join("")}</div>`;
    })
    .join("");
}

/**
 * fa-statements' consolidated statements, each followed by its attribution (ASC 810-10-45, IFRS 10.B94):
 * net income to the parent and to the non-controlling interests, from the NCI credits of Concordat's
 * income-statement entries, and equity the same way, from Concordat's equity proof.
 */
function statementsOf(g: Group) {
  const r = g.run;
  const row = (cls: string, label: string, v: string | bigint) =>
    `<tr class="${cls}"><th>${esc(label)}</th><td class="num">${usd(v, "exact")}</td></tr>`;
  const rows = (lines: [string, string, string][], keep: string[]) =>
    keep
      .map((k) => lines.find(([c]) => c === k)!)
      .map(([c, label, v]) => row(c, label, v))
      .join("");
  const value = (lines: [string, string, string][], k: string) => BigInt(lines.find(([c]) => c === k)![2]);
  const tab = (title: string, body: string) => `<table class="data ge-st"><caption>${title}</caption><tbody>${body}</tbody></table>`;
  const ok = (good: boolean, text: string) => `<p class="ge-check ${good ? "ok-text" : "no-text"}">${good ? "✓" : "✗"} ${text}</p>`;
  const ni = value(r.is!, "net_income");
  const ue = value(r.bs!, "unclosed_earnings");
  const nciNi = BigInt(r.nci_period!);
  const total = value(r.bs!, "total_equity");
  const ctl = BigInt(r.proof!.controlling);
  const nci = BigInt(r.proof!.nci);
  return (
    tab(
      "Consolidated balance sheet, 31 Dec 2026",
      rows(r.bs!, ["assets", "liabilities", "equity", "unclosed_earnings", "total_equity"]) +
        row("attr", "Attributable to the parent", ctl) +
        row("attr", "Non-controlling interests", nci) +
        rows(r.bs!, ["liabilities_and_equity", "balance_check"]),
    ) +
    tab(
      "Consolidated income statement, FY2026",
      rows(r.is!, ["revenue", "expense", "net_income"]) +
        row("attr", "Attributable to the parent", ni - nciNi) +
        row("attr", "Attributable to non-controlling interests", nciNi),
    ) +
    ok(ue === ni, `The balance sheet’s unclosed earnings equal the income statement’s net income: ${usd(ni, "exact")}.`) +
    ok(ctl + nci === total, `Equity attributable to the parent and to non-controlling interests adds up to total equity: ${usd(total, "exact")}.`)
  );
}
