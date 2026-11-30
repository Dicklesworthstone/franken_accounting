/**
 * Brenmarra's 27 months of construction, month by month: the authorized budget, what is committed,
 * what is spent and the forecast at completion. Every number comes from one run of the project's
 * journal on the reference oracle in this page; the WBS budget lines are balance limits, so a
 * commitment that would take a line past its authorization is refused by the kernel's law.
 */
import { catalog, fill } from "./book";
import { $, esc, onWidth, range, toggle } from "./lib";
import { book, dollars, monthLabel, short, usd, WBS_COLOURS, type Book, type Refusal } from "./_projects-book";

const CONSTRUCTION = 27;

export default async function (root: HTMLElement) {
  const refusals = catalog();
  const chart = $(root, "[data-chart]");
  const lines = $(root, "[data-lines]");
  const reads = $(root, "[data-reads]");
  const say = $(root, "[data-say]");
  const stats = $(root, "[data-stats]");
  let b: Book = await book();
  let width = 0;
  let month = 18;
  let pending = 0;

  const coSlider = range(root, "co", (v) => `${usd(String(Math.round(v * 100)))}`, () => refresh());
  const supplement = toggle(root, "supplement", () => refresh());
  const monthSlider = range(root, "month", (v) => monthLabel(v), (v) => {
    month = v;
    draw();
  });

  function refresh() {
    clearTimeout(pending);
    pending = window.setTimeout(async () => {
      const co = String(Math.round(coSlider.value * 100));
      try {
        b = await book({ co, supplement: supplement.on });
        draw();
      } catch (error) {
        say.innerHTML = `<p class="no-text">${esc(String(error))}</p>`;
      }
    }, 90);
  }

  function chartSvg(w: number) {
    const phone = w < 620;
    const h = phone ? 280 : 430;
    const L = phone ? 44 : 58;
    const R = 14;
    const T = 16;
    const B = 30;
    const top = 1.32e9;
    const n = CONSTRUCTION + 1;
    const x = (i: number) => L + ((w - L - R) * i) / n;
    const y = (v: number) => T + (h - T - B) * (1 - v / top);
    const ms = b.months.slice(0, CONSTRUCTION);
    const spent = [0, ...ms.map((m) => dollars(m.spent))];
    const reserved = [0, ...ms.map((m) => dollars(m.spent) + dollars(m.open))];
    const eac = [dollars(ms[0]!.eac), ...ms.map((m) => dollars(m.eac))];
    const lines = [dollars(b.afe) - dollars(ms[0]!.contingency), ...ms.map((m) => dollars(b.afe) - dollars(m.contingency))];
    const pts = (vals: number[]) => vals.map((v, i) => `${x(i).toFixed(1)},${y(v).toFixed(1)}`).join(" ");
    const area = (upper: number[], lower: number[]) =>
      `M${pts(upper).split(" ").join(" L")} L${lower
        .map((v, i) => [x(i), y(v)] as const)
        .reverse()
        .map(([a, c]) => `${a.toFixed(1)},${c.toFixed(1)}`)
        .join(" L")} Z`;
    const step = (vals: number[]) => vals.map((v, i) => `${i ? "H" : "M"}${x(i).toFixed(1)} ${i ? `V${y(v).toFixed(1)}` : y(v).toFixed(1)}`).join(" ");
    const zero = spent.map(() => 0);
    let grid = "";
    for (const v of [0, 0.25e9, 0.5e9, 0.75e9, 1e9, 1.25e9]) {
      grid += `<line class="pj-grid" x1="${L}" x2="${w - R}" y1="${y(v)}" y2="${y(v)}"/><text class="pj-axis" x="${L - 8}" y="${y(v) + 4}" text-anchor="end">${v ? (v >= 1e9 ? `$${(v / 1e9).toFixed(2)}B` : `$${v / 1e6}M`) : "0"}</text>`;
    }
    for (let i = 0; i <= n; i += phone ? 6 : 3) {
      grid += `<text class="pj-axis" x="${x(i)}" y="${h - 9}" text-anchor="middle">${monthLabel(i).replace(" 20", " ’")}</text>`;
    }
    const refusal = b.refusals[0];
    const at = month + 1;
    // The refusal came on the 8th: about a quarter of the way through its month.
    const rx = refusal ? x(refusal.month + 0.25) : 0;
    const ry = refusal ? y(reserved[refusal.month]! + 0.25 * (reserved[refusal.month + 1]! - reserved[refusal.month]!)) : 0;
    const marker = refusal
      ? `<g class="pj-refused"><line x1="${rx}" x2="${rx}" y1="${T}" y2="${h - B}"/><circle cx="${rx}" cy="${ry}" r="5.5"/><text x="${rx - 8}" y="${T + 12}" text-anchor="end">${refusal.code}</text></g>`
      : "";
    const svc = `<g class="pj-service"><line x1="${x(n - 1)}" x2="${x(n - 1)}" y1="${T}" y2="${h - B}"/><text x="${x(n - 1) - 6}" y="${h - B - 8}" text-anchor="end">in service 1 Apr</text></g>`;
    const cursor = `<g class="pj-cursor"><line x1="${x(at)}" x2="${x(at)}" y1="${T}" y2="${h - B}"/><circle cx="${x(at)}" cy="${y(spent[at]!)}" r="4" class="s"/><circle cx="${x(at)}" cy="${y(reserved[at]!)}" r="4" class="c"/><circle cx="${x(at)}" cy="${y(eac[at]!)}" r="4" class="e"/></g>`;
    return `<svg viewBox="0 0 ${w} ${h}" width="${w}" height="${h}" role="img" aria-label="Authorized budget, committed cost, spent cost and forecast at completion by month, January 2025 to March 2027">
<defs><pattern id="pj-hatch" width="7" height="7" patternUnits="userSpaceOnUse" patternTransform="rotate(45)"><rect width="7" height="7" fill="rgb(163 230 53 / 0.10)"/><line x1="0" y1="0" x2="0" y2="7" stroke="rgb(163 230 53 / 0.45)" stroke-width="2"/></pattern>
<linearGradient id="pj-spent" x1="0" x2="0" y1="0" y2="1"><stop offset="0" stop-color="#a3e635" stop-opacity="0.85"/><stop offset="1" stop-color="#a3e635" stop-opacity="0.25"/></linearGradient></defs>
${grid}
<path d="${area(reserved, spent)}" fill="url(#pj-hatch)"/>
<path d="${area(spent, zero)}" fill="url(#pj-spent)"/>
<line class="pj-afe" x1="${L}" x2="${w - R}" y1="${y(dollars(b.afe))}" y2="${y(dollars(b.afe))}"/><text class="pj-afe-t" x="${L + 8}" y="${y(dollars(b.afe)) - 6}">AFE ${short(b.afe, 2)}</text>
<path class="pj-lines-sum" d="${step(lines)}"/>
<path class="pj-eac" d="${step(eac)}"/>
${marker}${svc}${cursor}
<rect class="pj-hit" x="${L}" y="${T}" width="${w - L - R}" height="${h - T - B}" fill="transparent"/>
</svg>`;
  }

  function drawChart() {
    chart.innerHTML = chartSvg(width);
    const hit = chart.querySelector<SVGRectElement>("rect.pj-hit");
    const svg = chart.querySelector("svg")!;
    const pick = (event: PointerEvent) => {
      const box = svg.getBoundingClientRect();
      const L = width < 620 ? 44 : 58;
      const frac = (event.clientX - box.left - L) / (box.width - L - 14);
      const i = Math.round(frac * (CONSTRUCTION + 1)) - 1;
      const m = Math.max(0, Math.min(CONSTRUCTION - 1, i));
      if (m !== month) {
        month = m;
        monthSlider.set(m);
        draw();
      }
    };
    hit?.addEventListener("pointermove", pick);
    hit?.addEventListener("pointerdown", pick);
  }

  function drawLines() {
    const m = b.months[month]!;
    lines.innerHTML = b.wbs
      .map((line, k) => {
        const afe = dollars(line.afe);
        const spent = dollars(m.actual[k] ?? "0");
        const open = dollars(m.committed[k] ?? "0");
        const room = afe - spent - open;
        const opened = line.opened === undefined || line.opened <= month;
        const colour = WBS_COLOURS[line.code] ?? "#a3e635";
        return `<li class="pj-line${opened ? "" : " pj-later"}" style="--c:${colour}">
<span class="pj-line-name"><b>${esc(line.code)}</b> ${esc(line.name)}</span>
<span class="pj-track" title="${esc(`${line.account}: spent ${usd(m.actual[k] ?? "0")}, committed ${usd(m.committed[k] ?? "0")}, budget ${usd(line.afe)}`)}"><i class="s" style="width:${(100 * spent) / afe}%"></i><i class="o" style="width:${(100 * open) / afe}%"></i></span>
<span class="pj-line-num">${opened ? `${short(String(Math.round(room * 100)))} left of ${short(line.afe)}` : "not yet opened"}</span></li>`;
      })
      .join("");
  }

  function drawReads() {
    const m = b.months[month]!;
    const spent = BigInt(m.spent);
    const eac = BigInt(m.eac);
    const variance = BigInt(b.afe) - eac;
    const cell = (label: string, value: string, note: string, cls = "") =>
      `<div class="read ${cls}"><small>${esc(label)}</small><b>${esc(value)}</b><span>${esc(note)}</span></div>`;
    const unfunded = BigInt(m.unfunded);
    const budgeted = b.wbs.filter((l) => l.code !== "300S").reduce((n, l) => n + BigInt(l.afe), 0n);
    reads.innerHTML =
      cell("Spent", usd(m.spent), `posted by the end of ${monthLabel(month)}: invoices, certified claims and accruals`) +
      cell("Committed, not invoiced", usd(m.open), "pending holds on the budget lines", "pj-read-open") +
      cell("Forecast at completion", usd(m.eac), `${variance >= 0n ? "under" : "over"} the AFE by ${usd(variance < 0n ? -variance : variance)}`, "pj-read-eac") +
      cell("Cost to complete", usd(eac - spent), unfunded ? `includes ${usd(unfunded)} with no budget line` : "forecast less spent") +
      cell("Contingency left", usd(m.contingency), `of ${usd(BigInt(b.afe) - budgeted)} in the AFE`, unfunded ? "pj-read-bad" : "");
  }

  function refusalText(r: Refusal) {
    const row = refusals[r.code];
    const fix = row ? fill(row.fix, { admissible: usd(r.admissible), account: r.account }) : "";
    return `<p class="pj-say-head"><span class="no-text">Refused</span> 8 ${esc(monthLabel(r.month))} · ${esc(r.key)}${r.member !== null ? ` · hold ${r.member + 1} of the batch` : ""}</p>
<p><code>${esc(r.code)}</code> ${esc(row?.name ?? "")}: ${esc(row?.cite ?? "")}. Requested ${esc(usd(r.requested))} into <code>${esc(r.account)}</code>.</p>
<p class="pj-fix">Fix: ${esc(fix).replace(/`(.+?)`/g, "<code>$1</code>")}</p>`;
  }

  function drawSay() {
    const r = b.refusals.find((x) => x.month <= month);
    const supp = b.wbs.find((l) => l.code === "300S");
    const co = b.packages.find((p) => p.id === "CO-17")!;
    const parts: string[] = [];
    if (r) {
      parts.push(refusalText(r));
      if (supp && (supp.opened ?? 99) <= month)
        parts.push(
          `<p class="pj-say-head"><span class="ok-text">Posted</span> the same day · <code>${esc(supp.account)}</code> opened with a limit of ${esc(usd(supp.afe))} from contingency, and the six holds of ${esc(co.id)} posted there as one batch.</p>`,
        );
      else parts.push(`<p class="pj-say-head"><span class="no-text">Unfunded</span> ${esc(usd(co.value))} of change-order work has no budget line to commit against. The forecast includes it; no hold can post until a line has room.</p>`);
    } else if (month >= co.award) {
      parts.push(`<p class="pj-say-head"><span class="ok-text">Posted</span> 8 ${esc(monthLabel(co.award))} · ${esc(co.id)}, ${esc(usd(co.value))}, fits inside WBS 300’s remaining budget, so its holds post on <code>${esc(co.account)}</code> with no supplementary line.</p>`);
    } else if (month >= co.known) {
      parts.push(`<p class="pj-say-head"><span class="pj-amber">Forecast</span> ${esc(monthLabel(co.known))} · a geotechnical finding under the mill foundations. ${esc(co.id)} enters the forecast at ${esc(usd(co.value))}; it is not yet committed.</p>`);
    } else {
      const awarded = b.packages.filter((p) => p.award === month && !p.accrued);
      parts.push(
        awarded.length
          ? `<p class="pj-say-head">${esc(monthLabel(month))} · awarded ${awarded.map((p) => `${esc(p.id)} ${esc(p.name)} (${esc(short(p.value))}, ${p.events.length} hold${p.events.length === 1 ? "" : "s"})`).join("; ")}.</p>`
          : `<p class="pj-say-head">${esc(monthLabel(month))} · no new commitments; invoices resolve earlier holds.</p>`,
      );
    }
    say.innerHTML = parts.join("");
  }

  function draw() {
    if (!width) return;
    drawChart();
    drawLines();
    drawReads();
    drawSay();
    stats.innerHTML = `${b.stats.entries} journal entries: ${b.stats.holds} holds, ${b.stats.resolutions} invoices that resolve them, ${b.stats.originals} originals and ${b.stats.adjusting} adjusting entries, built by the oracle and fa-statements in ${Math.max(1, Math.round(b.ms))} ms in this browser. Committed and spent on the budget lines at March 2027, <b>${usd(b.ledger_cost)}</b>, ${b.agrees ? '<span class="ok-text">equals</span>' : '<span class="no-text">differs from</span>'} the contracts and accruals added up one by one.`;
  }

  onWidth(chart, (w) => {
    width = w;
    draw();
  });
}
