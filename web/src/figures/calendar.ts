/**
 * Fiscal calendars from fa-time: twelve fiscal years of a calendar's periods (53-week years
 * marked), one year in detail with its opening, adjustment and closing periods, a close calendar
 * counted in business days against a declared holiday table, and a date resolved to its period
 * the way an entry's effective date is (§7.3), with a discriminator for the year-end periods.
 */
import { call, type Reply } from "../client/engine";
import { $, $$, esc, onWidth, range, seg } from "./lib";

interface Period {
  code: string;
  ordinal: number;
  kind: string;
  start: string;
  last: string;
  days: number;
  due?: string;
  calendar_days?: number;
  holidays?: string[];
}
interface Year {
  fy: number;
  start: string;
  end: string;
  days: number;
  periods: Period[];
}

const DAY = 86400000;
const t = (date: string) => Date.parse(`${date}T00:00:00Z`);
const add = (date: string, n: number) => new Date(t(date) + n * DAY).toISOString().slice(0, 10);
const span = (a: string, b: string) => Math.round((t(b) - t(a)) / DAY);
const MONTH = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
const DOW = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];
/** "1 Feb", and "Sun, 1 Feb 2026": spelled out here so every browser writes them the same way. */
const short = (date: string) => `${Number(date.slice(8, 10))} ${MONTH[Number(date.slice(5, 7)) - 1]}`;
const long = (date: string) => `${DOW[new Date(t(date)).getUTCDay()]}, ${short(date)} ${date.slice(0, 4)}`;

/** Year-end choices per calendar kind: [value, label, request fields]. */
const ENDS: Record<string, [string, string, Record<string, unknown>][]> = {
  monthly: [
    ["1", "31 December", { start_month: 1 }],
    ["4", "31 March", { start_month: 4 }],
    ["7", "30 June", { start_month: 7 }],
    ["10", "30 September", { start_month: 10 }],
  ],
  weeks: [
    ["sat-jan", "Saturday nearest 31 January", { rule: "nearest", weekday: 6, month: 1 }],
    ["sat-dec", "Last Saturday of December", { rule: "last", weekday: 6, month: 12 }],
    ["sat-sep", "Last Saturday of September", { rule: "last", weekday: 6, month: 9 }],
    ["sun-jun", "Sunday nearest 30 June", { rule: "nearest", weekday: 7, month: 6 }],
  ],
};
const KINDS: Record<string, Record<string, unknown>> = {
  monthly: { kind: "monthly" },
  "445": { kind: "weeks", pattern: "445" },
  "454": { kind: "weeks", pattern: "454" },
  "544": { kind: "weeks", pattern: "544" },
  thirteen: { kind: "thirteen" },
};

/**
 * US federal holidays as observed (a Saturday holiday on the Friday before, a Sunday one on the
 * Monday after). This table is the page's input data; fa-time applies whatever table it is given
 * and infers none.
 */
function holidays(from: number, to: number) {
  const out: string[] = [];
  const ymd = (y: number, m: number, d: number) => new Date(Date.UTC(y, m - 1, d)).toISOString().slice(0, 10);
  const nth = (y: number, m: number, wd: number, n: number) => {
    const first = new Date(Date.UTC(y, m - 1, 1)).getUTCDay();
    return ymd(y, m, 1 + ((wd - first + 7) % 7) + 7 * (n - 1));
  };
  const last = (y: number, m: number, wd: number) => {
    const end = new Date(Date.UTC(y, m, 0));
    return ymd(y, m, end.getUTCDate() - ((end.getUTCDay() - wd + 7) % 7));
  };
  const observed = (y: number, m: number, d: number) => {
    const wd = new Date(Date.UTC(y, m - 1, d)).getUTCDay();
    return ymd(y, m, d + (wd === 6 ? -1 : wd === 0 ? 1 : 0));
  };
  for (let y = from; y <= to; y++) {
    out.push(
      observed(y, 1, 1),
      nth(y, 1, 1, 3),
      nth(y, 2, 1, 3),
      last(y, 5, 1),
      observed(y, 6, 19),
      observed(y, 7, 4),
      nth(y, 9, 1, 1),
      nth(y, 10, 1, 2),
      observed(y, 11, 11),
      nth(y, 11, 4, 4),
      observed(y, 12, 25),
    );
  }
  return out;
}
const HOLIDAYS = holidays(2019, 2034);

const FROM = 2021;
const TO = 2032;
const TODAY = "2026-11-24";

export default async function (root: HTMLElement) {
  const yearsSvg = $<SVGSVGElement>(root, "[data-years]");
  const yearSvg = $<SVGSVGElement>(root, "[data-year]");
  const endIn = $<HTMLSelectElement>(root, "[data-end]");
  const table = $(root, "[data-table]");
  const probeOut = $(root, "[data-probe]");
  const say = $(root, "[data-say]");
  const kindsEl = $(root, "[data-kinds]");
  let kind = "454";
  let adjustments = 1;
  let bd = 4;
  let years: Year[] = [];
  let fy = 0;
  let probe = "";
  let named: string | undefined;
  let width = 1000;
  let stripW = 900;
  let ticket = 0;
  let ms = 0;

  const matrix = await call("time.matrix");
  const kinds = (matrix.kinds ?? []) as { kind: string; refusal: string; admits: string[] }[];
  const special = kinds.find((k) => k.kind === "Adjustment");
  kindsEl.innerHTML = special
    ? `<p class="micro">Year-end periods admit</p><p class="cal-admits">${special.admits.map((a) => `<span>${esc(a)}</span>`).join("")}</p><p class="fine">Opening, adjustment and closing periods take only these classes, in any state; anything else is refused <code>${esc(special.refusal)}</code>. From the production admissibility registry.</p>`
    : "";

  const fillEnds = () => {
    const list = ENDS[kind === "monthly" ? "monthly" : "weeks"]!;
    const keep = list.some(([v]) => v === endIn.value) ? endIn.value : list[0]![0];
    endIn.innerHTML = list.map(([v, label]) => `<option value="${v}"${v === keep ? " selected" : ""}>${esc(label)}</option>`).join("");
  };

  const request = () => {
    const list = ENDS[kind === "monthly" ? "monthly" : "weeks"]!;
    const end = list.find(([v]) => v === endIn.value) ?? list[0]!;
    return { ...KINDS[kind], ...end[2], adjustments, close_bd: bd, holidays: HOLIDAYS, from: FROM, to: TO };
  };

  const load = async () => {
    const mine = ++ticket;
    const reply: Reply = await call("time.calendar", request());
    if (mine !== ticket) return;
    if (!reply.ok) {
      say.innerHTML = `<b class="no-text">fa-time refused the calendar:</b> <code>${esc(reply.error ?? "")}</code>`;
      return;
    }
    ms = reply.ms;
    years = reply.years;
    if (!years.some((y) => y.fy === fy)) fy = (years.find((y) => y.start <= TODAY && TODAY <= y.end) ?? years[0]!).fy;
    const year = years.find((y) => y.fy === fy)!;
    if (!probe || probe < year.start || probe > year.end) probe = year.end;
    drawYears();
    await drawYear();
  };

  /** Twelve fiscal years, each period a block; the 53rd week in coral. */
  const drawYears = () => {
    const wide = width >= 700;
    const L = wide ? 212 : 70;
    const R = width - 10;
    const rowH = wide ? 26 : 22;
    const maxDays = 371;
    const x = (d: number) => L + (d / maxDays) * (R - L);
    let s = "";
    years.forEach((y, i) => {
      const top = 8 + i * rowH;
      const normal = y.periods.filter((p) => p.kind === "Normal");
      const weeks = y.days / 7;
      const long = y.days === 371;
      const on = y.fy === fy;
      s += `<g class="cal-row${on ? " on" : ""}${long ? " long" : ""}" data-fy="${y.fy}" tabindex="0" role="button" aria-label="FY${y.fy}: ${esc(y.start)} to ${esc(y.end)}, ${kind === "monthly" ? `${y.days} days` : `${weeks} weeks`}">`;
      s += `<rect class="hit" x="0" y="${top - 2}" width="${width}" height="${rowH}"/>`;
      s += `<text class="fy" x="6" y="${top + rowH / 2}">FY${y.fy}</text>`;
      if (wide) s += `<text class="span" x="62" y="${top + rowH / 2}">${short(y.start)} – ${short(y.end)} ${y.end.slice(0, 4)}</text>`;
      normal.forEach((p, j) => {
        const a = span(y.start, p.start);
        const q = Math.floor((j * 4) / normal.length);
        s += `<rect class="blk q${q}" x="${x(a).toFixed(1)}" y="${top + 3}" width="${Math.max(1, x(a + p.days) - x(a) - 1.2).toFixed(1)}" height="${rowH - 8}" rx="2.5"><title>${esc(p.code)}: ${esc(p.start)} to ${esc(p.last)}</title></rect>`;
      });
      if (long && kind !== "monthly") s += `<rect class="w53" x="${x(364).toFixed(1)}" y="${top + 1}" width="${(x(371) - x(364)).toFixed(1)}" height="${rowH - 4}" rx="2.5"/>`;
      const label = kind === "monthly" ? `${y.days} d` : `${weeks} wk`;
      s += `<text class="wk${long ? " hot" : ""}" x="${R - 2}" y="${top + rowH / 2}">${label}</text></g>`;
    });
    const h = 8 + years.length * rowH + 6;
    yearsSvg.setAttribute("viewBox", `0 0 ${width} ${h}`);
    yearsSvg.style.height = `${h}px`;
    yearsSvg.innerHTML = s;
  };

  /** One fiscal year by day: periods, year-end periods stacked on the last day, holidays, close dates. */
  const drawYear = async () => {
    const year = years.find((y) => y.fy === fy)!;
    const reply = await call("time.calendar", { ...request(), from: fy, to: fy, probes: [{ day: probe, ...(named ? { named } : {}) }] });
    const result = reply.ok ? reply.probes[0] : undefined;
    const width = stripW;
    const wide = width >= 640;
    const L = 10;
    const R = width - (wide ? 150 : 64);
    const x = (d: number) => L + (d / year.days) * (R - L);
    const normal = year.periods.filter((p) => p.kind === "Normal");
    const extra = year.periods.filter((p) => p.kind !== "Normal");
    const top = 34;
    const bandH = wide ? 64 : 46;
    let s = "";
    // Months of the civil calendar along the top; on a narrow strip, every other name.
    let labelled = 0;
    for (let d = 0; d < year.days; d++) {
      const date = add(year.start, d);
      if (date.endsWith("-01")) {
        const m = Number(date.slice(5, 7)) - 1;
        s += `<line class="mline" x1="${x(d).toFixed(1)}" x2="${x(d).toFixed(1)}" y1="14" y2="${top + bandH + 36}"/>`;
        if (wide || labelled++ % 2 === 0) s += `<text class="mon" x="${(x(d) + 3).toFixed(1)}" y="22">${MONTH[m]}${m === 0 ? ` ${date.slice(2, 4)}` : ""}</text>`;
      }
    }
    normal.forEach((p, j) => {
      const a = span(year.start, p.start);
      const q = Math.floor((j * 4) / normal.length);
      const on = result?.period === p.code;
      s += `<g class="per${on ? " on" : ""}"><rect class="blk q${q}" x="${x(a).toFixed(1)}" y="${top}" width="${Math.max(1, x(a + p.days) - x(a) - 1.5).toFixed(1)}" height="${bandH}" rx="5"/>`;
      if (x(a + p.days) - x(a) > 26) s += `<text class="pn" x="${(x(a) + 4).toFixed(1)}" y="${top + (wide ? 20 : 15)}">P${String(p.ordinal).padStart(2, "0")}</text>`;
      if (wide && x(a + p.days) - x(a) > 40) s += `<text class="pw" x="${(x(a) + 4).toFixed(1)}" y="${top + (wide ? 38 : 30)}">${kind === "monthly" ? `${p.days}d` : `${p.days / 7}w`}</text>`;
      s += `</g>`;
      // The close: its due day, BD+n after the period's last day.
      if (p.due) {
        const dd = span(year.start, p.due);
        const lx = x(span(year.start, p.last) + 1);
        const stepped = (p.holidays ?? []).length > 0;
        s += `<path class="due${stepped ? " hol" : ""}" d="M${lx.toFixed(1)} ${top + bandH + 4} V${top + bandH + 12} H${Math.min(R + 40, x(dd + 1)).toFixed(1)} V${top + bandH + 4}"/>`;
      }
    });
    // Holidays of the table inside this year.
    for (const hday of HOLIDAYS) {
      if (hday < year.start || hday > year.end) continue;
      const d = span(year.start, hday);
      s += `<circle class="holi" cx="${(x(d) + (x(d + 1) - x(d)) / 2).toFixed(1)}" cy="${top + bandH + 24}" r="3"><title>Holiday ${esc(hday)}</title></circle>`;
    }
    // The year-end periods: each shares the last civil day; stacked beside it.
    const ex = R + 8;
    extra
      .filter((p) => p.kind !== "Opening")
      .forEach((p, i) => {
        const on = result?.period === p.code;
        s += `<g class="xper${on ? " on" : ""}"><rect x="${ex}" y="${top + i * 17}" width="${wide ? 130 : 52}" height="15" rx="4"/><text x="${ex + 6}" y="${top + i * 17 + 11}">${esc(wide ? `${p.code.replace(`FY${fy}-`, "")} · ${p.kind.toLowerCase()}` : p.code.replace(`FY${fy}-`, ""))}</text></g>`;
      });
    const open = extra.find((p) => p.kind === "Opening");
    if (open) s += `<text class="opening" x="${L}" y="${top + bandH + 44}">${esc(open.code)} shares ${short(open.start)} with P01</text>`;
    // The probed day.
    const pd = span(year.start, probe);
    const px = x(pd) + (x(pd + 1) - x(pd)) / 2;
    s += `<g class="probe"><line x1="${px.toFixed(1)}" x2="${px.toFixed(1)}" y1="${top - 8}" y2="${top + bandH + 30}"/><circle cx="${px.toFixed(1)}" cy="${top - 8}" r="4"/></g>`;
    s += `<rect class="pick" x="${L}" y="${top - 12}" width="${R - L}" height="${bandH + 44}" data-pick/>`;
    const h = top + bandH + 52;
    yearSvg.setAttribute("viewBox", `0 0 ${width} ${h}`);
    yearSvg.style.height = `${h}px`;
    yearSvg.innerHTML = s;
    yearSvg.dataset.days = String(year.days);
    yearSvg.dataset.l = String(L);
    yearSvg.dataset.r = String(R);

    // The probe's answer, with the discriminators it could name.
    if (result) {
      const many = result.candidates.length > 1;
      probeOut.innerHTML =
        `<p class="micro">${long(probe)} resolves to</p>` +
        (result.refused
          ? `<p class="cal-verdict no">Refused</p><p class="fine">${esc(result.refused)}</p>`
          : `<p class="cal-verdict">${esc(result.period)}</p><p class="fine">${esc(result.kind)} period of FY${result.fy}${named ? `, named by the entry` : many ? ", the default for an unnamed date" : ""}.</p>`) +
        (many
          ? `<p class="fine">${result.candidates.length} periods contain this day. An entry names one to post into it:</p><div class="btnrow cal-names">${[undefined, ...result.candidates, `FY${fy}-P05`]
              .map((c) => `<button type="button" class="preset${c === named ? " on" : ""}" data-named="${c ?? ""}">${c ? esc(c) : "no name"}${c && !result.candidates.includes(c) ? " (not this day)" : ""}</button>`)
              .join("")}</div>`
          : `<p class="fine">Click a day in the strip, or the last day of the year, where several periods meet.</p>`);
    }
    // The period table.
    const holidayCount = normal.reduce((n, p) => n + (p.holidays ?? []).length, 0);
    table.innerHTML = `<thead><tr><th>Period</th><th>First day</th><th>Last day</th><th class="r">${kind === "monthly" ? "Days" : "Weeks"}</th><th>Close due (BD+${bd})</th><th>Holidays stepped over</th></tr></thead><tbody>${normal
      .map(
        (p) =>
          `<tr${result?.period === p.code ? ' class="on"' : ""}><td><code>${esc(p.code)}</code></td><td>${esc(long(p.start))}</td><td>${esc(long(p.last))}</td><td class="r num">${kind === "monthly" ? p.days : p.days / 7}</td><td>${p.due ? esc(long(p.due)) : ""}</td><td>${(p.holidays ?? []).map((x) => esc(short(x))).join(", ")}</td></tr>`,
      )
      .join("")}${extra
      .map((p) => `<tr class="x"><td><code>${esc(p.code)}</code></td><td colspan="2">${esc(long(p.start))}, shared</td><td class="r num">0</td><td colspan="2">${esc(p.kind)} period</td></tr>`)
      .join("")}</tbody>`;
    const long53 = years.filter((y) => y.days === 371).map((y) => `FY${y.fy}`);
    say.innerHTML = `FY${fy} runs ${esc(long(year.start))} to ${esc(long(year.end))}${kind === "monthly" ? "" : `, ${year.days / 7} weeks`}. ${
      kind === "monthly"
        ? "Calendar months never need a 53rd week."
        : long53.length
          ? `Between FY${FROM} and FY${TO}, ${long53.join(" and ")} ${long53.length > 1 ? "have" : "has"} 53 weeks; the extra week joins the last period.`
          : `No year between FY${FROM} and FY${TO} has 53 weeks under this rule.`
    } The close is due ${bd} business day${bd > 1 ? "s" : ""} after each period ends; ${holidayCount ? `${holidayCount} holiday${holidayCount > 1 ? "s push" : " pushes"} a due date this year` : "no holiday falls inside a close window this year"}. <span class="ms">fa-time: ${years.length} years and ${years.reduce((n, y) => n + y.periods.length, 0)} periods in ${ms.toFixed(1)} ms.</span>`;
  };

  // ---- Controls.
  seg(root, "cal", (v) => {
    kind = v;
    fillEnds();
    void load();
  });
  endIn.addEventListener("change", () => void load());
  range(root, "adj", (v) => String(v), (v) => {
    adjustments = v;
    named = undefined;
    void load();
  });
  range(root, "bd", (v) => `BD+${v}`, (v) => {
    bd = v;
    void load();
  });
  yearsSvg.addEventListener("click", (event) => {
    const row = (event.target as Element).closest<SVGGElement>("[data-fy]");
    if (!row) return;
    fy = Number(row.dataset.fy);
    const year = years.find((y) => y.fy === fy)!;
    probe = year.end;
    named = undefined;
    drawYears();
    void drawYear();
  });
  yearsSvg.addEventListener("keydown", (event) => {
    if (event.key !== "Enter" && event.key !== " ") return;
    event.preventDefault();
    (event.target as Element).dispatchEvent(new MouseEvent("click", { bubbles: true }));
  });
  yearSvg.addEventListener("click", (event) => {
    const box = yearSvg.getBoundingClientRect();
    const scale = stripW / box.width;
    const px = (event.clientX - box.left) * scale;
    const L = Number(yearSvg.dataset.l);
    const R = Number(yearSvg.dataset.r);
    const days = Number(yearSvg.dataset.days);
    if (px < L || px > R) return;
    const year = years.find((y) => y.fy === fy)!;
    probe = add(year.start, Math.min(days - 1, Math.floor(((px - L) / (R - L)) * days)));
    named = undefined;
    void drawYear();
  });
  probeOut.addEventListener("click", (event) => {
    const b = (event.target as Element).closest<HTMLButtonElement>("[data-named]");
    if (!b) return;
    named = b.dataset.named || undefined;
    void drawYear();
  });
  // Arrow keys move the probed day while the strip has focus.
  yearSvg.addEventListener("keydown", (event) => {
    const step = event.key === "ArrowRight" ? 1 : event.key === "ArrowLeft" ? -1 : 0;
    if (!step) return;
    event.preventDefault();
    const year = years.find((y) => y.fy === fy)!;
    const next = add(probe, step);
    if (next < year.start || next > year.end) return;
    probe = next;
    named = undefined;
    void drawYear();
  });

  fillEnds();
  onWidth(root, (w) => {
    width = Math.round(Math.min(w, 1200));
    if (years.length) drawYears();
  });
  onWidth($(root, ".cal-strip"), (w) => {
    stripW = Math.round(Math.min(w, 1200));
    if (years.length) void drawYear();
  });
  for (const b of $$<HTMLButtonElement>(root, '[data-seg="cal"] button')) b.setAttribute("aria-pressed", String(b.dataset.v === kind));
  await load();
}
