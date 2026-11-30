/**
 * The first quarter as known on each day from March 31 to July 15. The x axis is recorded time;
 * each lane is one schedule line, re-derived by fa-statements from the entries known that day. The
 * band underneath is fa-policy's verdict on the examiner's token for a read as known that day. The
 * May 14 adjustment's path through the period law runs in the oracle. Op: `banks.known`.
 */
import { $, esc, onWidth } from "./lib";
import { ask, dayIndex, departure, failed, nice, short, usd } from "./_banks-lib";

interface Day {
  day: string;
  seq: number;
  v: string[];
  admitted: boolean;
  code?: string;
  denial?: string;
}
interface Late {
  seq: number;
  rec: string;
  eff: string;
  text: string;
  legs: { side: "D" | "C"; code: string; m: string }[];
}
interface Mark {
  day: string;
  key: string;
  label: string;
  seq: number;
}
interface Law {
  period?: string;
  t?: string;
  ops?: string;
  approvals?: number;
  verdict: string;
  code?: string;
  from?: string;
  to?: string;
  index?: number;
}

const START = "2026-03-31";
const LABELS: Record<string, string> = {
  RCON2170: "Total assets",
  RCON2122: "Total loans",
  RCON3123: "Allowance",
  RCONB529: "Net loans",
  RCON1773: "AFS securities",
  RCON2145: "All other assets",
  RCON2948: "Total liabilities",
  RCON3210: "Equity capital",
  RIAD4107: "Interest income",
  RIAD4073: "Interest expense",
  RIAD4074: "Net interest income",
  RIADJJ33: "Provision",
  RIAD4302: "Income taxes",
  RIAD4340: "Net income",
};
const LANES = ["RCON2170", "RCON1773", "RCON3123", "RCON3210", "RIAD4073", "RIADJJ33", "RIAD4302", "RIAD4340"];
const LAW: Record<string, string> = {
  "FA-REF-011": "refused: the writer does not hold the op this period state needs",
  "FA-REF-012": "refused: not enough approvals",
};

export default async function (root: HTMLElement) {
  const chart = $(root, "[data-chart]");
  const panel = $(root, "[data-panel]");
  const lateEl = $(root, "[data-late]");
  const lawEl = $(root, "[data-law]");
  const slider = $<HTMLInputElement>(root, "[data-range='day'] input");
  const output = $(root, "[data-range='day'] output");
  let r;
  try {
    r = await ask("banks.known");
  } catch (e) {
    failed(chart, e);
    return;
  }
  const days = r.days as Day[];
  const codes = [...(r.watch_rc as string[]), ...(r.watch_ri as string[])];
  const marks = (r.marks as Mark[]).filter((m) => m.day >= START);
  const late = r.late as Late[];
  const filedIdx = days.findIndex((d) => d.day === "2026-04-28");
  let at = days.findIndex((d) => d.day === "2026-06-08");
  let width = 0;
  slider.max = String(days.length - 1);
  slider.value = String(at);

  const value = (i: number, code: string) => BigInt(days[i]!.v[codes.indexOf(code)]!);

  const draw = () => {
    if (!width) return;
    const phone = width < 600;
    const labelW = phone ? 0 : 150;
    const valueW = phone ? 0 : 118;
    const x0 = labelW + 6;
    const x1 = width - valueW - 8;
    const laneH = phone ? 50 : 56;
    const head = 40;
    const lanesTop = head + 10;
    const lateY = lanesTop + LANES.length * laneH + 12;
    const bandY = lateY + 30;
    const H = bandY + 46;
    const dx = (x1 - x0) / (days.length - 1);
    const X = (i: number) => x0 + i * dx;
    let svg = `<svg viewBox="0 0 ${width} ${H}" width="${width}" height="${H}" class="bk-known-svg">`;
    // Marks.
    const rows: number[] = [];
    for (const m of marks) {
      const i = dayIndex(m.day, START);
      const mx = X(i);
      const text = phone ? ({ qe: "Mar 31", soft: "Soft", closed: "Closed", filed: "Filed", late: "May 14", amended: "Amended", exam: "Exam", reversal: "Jul 9", now: "Today" } as Record<string, string>)[m.key] ?? m.label : m.label;
      const w = text.length * (phone ? 5.4 : 6) + 6;
      const end = mx + w > width - 2;
      const lo = end ? mx - w : mx;
      let row = rows.findIndex((e) => e < lo);
      if (row < 0) {
        row = rows.length;
        rows.push(0);
      }
      rows[row] = lo + w;
      svg += `<path d="M${mx.toFixed(1)} ${(10 + row * 13).toFixed(1)}V${bandY + 26}" class="bk-kmark ${m.key}"/><text x="${(end ? mx - 3 : mx + 3).toFixed(1)}" y="${(9 + row * 13).toFixed(1)}" text-anchor="${end ? "end" : "start"}" class="bk-kmark-label ${m.key}">${esc(text)}</text>`;
    }
    // Lanes: each line's own range, stepped at the days it changed.
    LANES.forEach((code, li) => {
      const top = lanesTop + li * laneH;
      const vals = days.map((_, i) => Number(value(i, code)));
      const lo = Math.min(...vals);
      const hi = Math.max(...vals);
      const pad = (hi - lo) * 0.15 || 1;
      // On a phone the lane's label sits on its own row above the line.
      const plotTop = phone ? 19 : 7;
      const Y = (v: number) => top + laneH - 5 - ((v - lo + pad) / (hi - lo + 2 * pad)) * (laneH - 5 - plotTop);
      let d = "";
      vals.forEach((v, i) => {
        d += i ? `H${X(i).toFixed(1)}V${Y(v).toFixed(1)}` : `M${X(0).toFixed(1)} ${Y(v).toFixed(1)}`;
      });
      const changed = vals[vals.length - 1] !== vals[0];
      svg += `<path d="M${x0} ${top + laneH - 0.5}H${x1}" class="bk-lane-rule"/>`;
      svg += `<path d="${d}" class="bk-step${code.startsWith("RIAD") ? " ri" : ""}${changed ? "" : " flat"}"/>`;
      vals.forEach((v, i) => {
        if (i && v !== vals[i - 1]) svg += `<circle cx="${X(i).toFixed(1)}" cy="${Y(v).toFixed(1)}" r="2.6" class="bk-step-dot"/>`;
      });
      const cv = vals[at]!;
      svg += `<circle cx="${X(at).toFixed(1)}" cy="${Y(cv).toFixed(1)}" r="3.6" class="bk-step-now"/>`;
      if (phone) {
        svg += `<text x="${x0}" y="${top + 11}" class="bk-lane-label">${esc(LABELS[code]!)} <tspan class="bk-lane-v">${esc(short(value(at, code)))}</tspan></text>`;
      } else {
        svg += `<text x="${labelW}" y="${top + laneH / 2 + 4}" text-anchor="end" class="bk-lane-label">${esc(LABELS[code]!)}</text><text x="${width - 4}" y="${top + laneH / 2 + 4}" text-anchor="end" class="bk-lane-v">${esc(short(value(at, code)))}</text>`;
      }
    });
    // Late entries, on recorded time, all dated March 31.
    svg += `<text x="${phone ? x0 : labelW}" y="${phone ? lateY - 4 : lateY + 4}" text-anchor="${phone ? "start" : "end"}" class="bk-lane-label">${phone ? "" : "Entries dated Mar 31"}</text>`;
    for (const e of late) {
      const i = dayIndex(e.rec, START);
      svg += `<path d="M${X(i).toFixed(1)} ${lateY - 6}l6 6-6 6-6-6z" class="bk-late${i <= at ? " known" : ""}"><title>${esc(`${nice(e.rec)}: ${e.text}`)}</title></path>`;
    }
    // The examiner's token, day by day.
    const exam = days.findIndex((d) => !d.admitted);
    svg += `<text x="${phone ? x0 : labelW}" y="${phone ? bandY - 4 : bandY + 13}" text-anchor="${phone ? "start" : "end"}" class="bk-lane-label">${phone ? "Examiner’s token: read as known that day" : "Token admits the read"}</text>`;
    svg += `<rect x="${x0}" y="${bandY}" width="${((exam < 0 ? days.length - 1 : exam - 0.5) * dx).toFixed(1)}" height="18" rx="4" class="bk-band ok"/>`;
    if (exam > 0) {
      svg += `<rect x="${X(exam - 0.5).toFixed(1)}" y="${bandY}" width="${(x1 - X(exam - 0.5)).toFixed(1)}" height="18" rx="4" class="bk-band no"/>`;
      svg += `<text x="${(X(exam) + 6).toFixed(1)}" y="${bandY + 13}" class="bk-band-text">${esc(days[exam]!.code ?? "")}${phone ? "" : " refused"}</text>`;
    }
    svg += `<text x="${(x0 + 6).toFixed(1)}" y="${bandY + 13}" class="bk-band-text">admitted</text>`;
    // The cursor.
    svg += `<path d="M${X(at).toFixed(1)} ${head - 2}V${bandY + 22}" class="bk-cursor-line"/>`;
    chart.innerHTML = svg + "</svg>";
    chart.dataset.x0 = String(x0);
    chart.dataset.dx = String(dx);
  };

  const describe = () => {
    const d = days[at]!;
    const lateKnown = late.filter((e) => e.rec <= d.day);
    output.textContent = `${nice(d.day)} · commit ${d.seq.toLocaleString("en-US")}`;
    slider.setAttribute("aria-valuetext", `${nice(d.day)}, commit ${d.seq}`);
    slider.style.setProperty("--p", `${(at / (days.length - 1)) * 100}%`);
    const rows = codes
      .map((c) => {
        const now = value(at, c);
        const filed = value(filedIdx, c);
        const diff = now - filed;
        return `<tr class="${diff ? "moved" : ""}"><td><b>${esc(c)}</b> ${esc(LABELS[c]!)}${departure(c) ? ` <span class="bk-flagmark" title="${esc(departure(c)!.flag)}">⚑</span>` : ""}</td><td class="r num">${usd(now)}</td><td class="r num ${diff ? (diff > 0n ? "bk-up" : "bk-down") : ""}">${diff ? usd(diff, true) : "·"}</td></tr>`;
      })
      .join("");
    panel.innerHTML = `<p class="bk-known-verdict ${d.admitted ? "ok" : "no"}">${d.admitted ? `<b>Admitted.</b> The examiner’s token reads the book as known at commit ${d.seq.toLocaleString("en-US")}.` : `<b>${esc(d.code ?? "")}.</b> ${esc(d.denial ?? "")}`}</p>
<table class="data bk-known-table"><thead><tr><th>Line, first quarter</th><th class="r">As known ${esc(nice(d.day))}</th><th class="r">Since filing</th></tr></thead><tbody>${rows}</tbody></table>
<p class="bk-known-foot"><span class="bk-flagmark">⚑</span> The crate’s line departs from the form; select it in the schedule figure above to see how.</p>`;
    lateEl.innerHTML = `<p class="micro">${lateKnown.length} of ${late.length} late entries known on ${esc(nice(d.day))}</p>
<ol class="bk-late-list">${late
      .map(
        (e) =>
          `<li class="${e.rec <= d.day ? "known" : ""}"><span class="num">${esc(nice(e.rec))}</span> ${esc(e.text)} <span class="bk-legs">${e.legs.map((l) => `<i class="${l.side === "D" ? "dr" : "cr"}">${l.side} ${esc(l.code)} ${usd(l.m)}</i>`).join("")}</span></li>`,
      )
      .join("")}</ol>`;
  };

  const law = r.period_law as Law[];
  const transitions = law.filter((l) => l.t);
  const posts = law.filter((l) => l.ops);
  lawEl.innerHTML = `<p class="micro">The May 14 entry against closed March, in the oracle</p>
<p class="bk-law-setup">FY2026-P01, P02 and P03 are each opened, soft-closed and closed (${transitions.filter((t) => t.verdict === "transitioned").length} of ${transitions.length} transitions accepted). Then the auditor’s adjustment, dated March 31, is posted three ways:</p>
<ol class="bk-law">${posts
    .map(
      (p) =>
        `<li class="${p.verdict === "posted" ? "ok" : "no"}"><code>${esc(p.ops!.replaceAll(" + ", ", "))}</code><span>${p.approvals} ${p.approvals === 1 ? "approval" : "approvals"}</span><b>${p.verdict === "posted" ? `posted into ${esc(p.period ?? "")}` : `${esc(p.code ?? "")} ${esc(LAW[p.code ?? ""] ?? "refused")}`}</b></li>`,
    )
    .join("")}</ol>`;

  const setAt = (i: number) => {
    at = Math.max(0, Math.min(days.length - 1, i));
    slider.value = String(at);
    draw();
    describe();
  };
  slider.addEventListener("input", () => setAt(Number(slider.value)));
  const pick = (event: PointerEvent) => {
    const box = chart.getBoundingClientRect();
    setAt(Math.round((event.clientX - box.left - Number(chart.dataset.x0)) / Number(chart.dataset.dx)));
  };
  chart.addEventListener("pointerdown", (event) => {
    pick(event);
    chart.setPointerCapture(event.pointerId);
  });
  chart.addEventListener("pointermove", (event) => {
    if (chart.hasPointerCapture(event.pointerId)) pick(event);
  });
  root.addEventListener("click", (event) => {
    const b = (event.target as Element).closest<HTMLButtonElement>("[data-jump]");
    if (b) setAt(days.findIndex((d) => d.day === b.dataset.jump));
  });
  onWidth(chart, (w) => {
    width = w;
    draw();
  });
  describe();
}
