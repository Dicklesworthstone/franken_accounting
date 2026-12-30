/**
 * A prior-period error found after January was locked. Each move most ledgers allow is replayed
 * through the oracle: the ones that would rewrite what was reported are refused, the correction in
 * the open period posts, and the readings come from the oracle's bitemporal grid.
 */
import { money } from "../client/engine";
import { C as Cr, D, catalog, fill, post, replay, type Run, type Step } from "./book";
import { $, $$, esc } from "./lib";

const DAY0 = Date.UTC(2026, 0, 1);
const dayOf = (date: string) => Math.round((Date.parse(`${date}T00:00:00Z`) - DAY0) / 86400000);
const L = 112;
const R = 968;
const HORIZON = 90;
const xAt = (date: string) => L + (dayOf(date) / HORIZON) * (R - L);
const LANES = [
  ["FY2026-P01", "January"],
  ["FY2026-P02", "February"],
  ["FY2026-P03", "March"],
] as const;
const laneY = (i: number) => 34 + i * 58;
const LANE_H = 40;
const NOW = "2026-03-12";

interface Event {
  recorded: string;
  step: Step;
  note?: string;
}
const story: Event[] = [
  { recorded: "2026-01-01", step: { t: "period", period: "FY2026-P01", to: "open" } },
  { recorded: "2026-01-01", step: { t: "period", period: "FY2026-P02", to: "open" } },
  { recorded: "2026-01-01", step: { t: "period", period: "FY2026-P03", to: "open" } },
  { recorded: "2026-01-02", step: post("2026-01-02", "r1", "Owner invests", [D("1000", "5000000"), Cr("3000", "5000000")]) },
  {
    recorded: "2026-01-20",
    step: post("2026-01-20", "r2", "Invoice #2", [D("1200", "2100000"), Cr("4000", "2100000")]),
    note: "21,000 · should be 12,000",
  },
  { recorded: "2026-01-29", step: post("2026-01-29", "r3", "Invoice #3", [D("1200", "750000"), Cr("4000", "750000")]) },
  { recorded: "2026-02-04", step: { t: "period", period: "FY2026-P01", to: "close" } },
  { recorded: "2026-02-06", step: { t: "period", period: "FY2026-P01", to: "lock" } },
  { recorded: "2026-02-12", step: post("2026-02-12", "r4", "Customer pays #3", [D("1000", "750000"), Cr("1200", "750000")]) },
  { recorded: "2026-02-24", step: post("2026-02-24", "r5", "Invoice #5", [D("1200", "500000"), Cr("4000", "500000")]) },
  { recorded: "2026-03-03", step: { t: "period", period: "FY2026-P02", to: "close" } },
  { recorded: "2026-03-09", step: post("2026-03-09", "r6", "Invoice #6", [D("1200", "600000"), Cr("4000", "600000")]) },
];
const base = story.map((e) => e.step);
const fix = () => [D("4000", "900000"), Cr("1200", "900000")];
const MOVES: Record<string, { step: Step; lane: number; label: string }> = {
  original: { step: post("2026-01-31", "fix-1", "", fix()), lane: 0, label: "Original into Jan" },
  adjust: {
    step: post("2026-01-31", "fix-2", "", fix(), { class: "Adjusting", ops: ["post", "post_closed"], approvals: 1 } as Partial<Step>),
    lane: 0,
    label: "Adjusting into Jan",
  },
  reopen: { step: { t: "period", period: "FY2026-P01", to: "reopen" }, lane: 0, label: "Reopen Jan" },
  restate: {
    step: post("2026-01-31", "fix-3", "", fix(), { class: "Restatement", ops: ["post", "restate"], approvals: 2 } as Partial<Step>),
    lane: 0,
    label: "Restatement, no case",
  },
  march: { step: post(NOW, "fix-4", "", fix(), { class: "Adjusting" }), lane: 2, label: "Adjusting in March" },
};
/** Entries posted before the Lock: AS ORIGINALLY REPORTED reads January as known then. */
const AT_LOCK = story.slice(0, story.findIndex((e) => e.step.to === "lock")).filter((e) => e.step.t === "post").length;
const STATE_FILL: Record<string, string> = {
  Open: "rgba(74,222,128,0.10)",
  SoftClosed: "rgba(245,192,74,0.14)",
  Closed: "rgba(255,122,89,0.14)",
  Locked: "rgba(167,139,250,0.22)",
};

interface Attempt {
  move: string;
  verdict: string;
  code?: string;
}

export default async function (root: HTMLElement) {
  const refusals = catalog();
  const svg = $<SVGSVGElement>(root, ".rs-svg");
  const say = $(root, "[data-say]");
  const cols = $(root, "[data-readings]");
  const buttons = $$<HTMLButtonElement>(root, "[data-move]");
  let accepted: Step[] = [];
  let attempts: Attempt[] = [];

  const readings = async () => {
    const days = ["2026-01-31", "2026-03-31"];
    const grid = (account: string) => replay([...base, ...accepted], { grid: { account, days } });
    const [rev, ar] = await Promise.all([grid("4000"), grid("1200")]);
    const at = (run: Run, k: number, d: number, sign: bigint) => BigInt(run.grid!.rows[k]![d]!) * sign;
    const last = rev.grid!.rows.length - 1;
    const read = (k: number, d: number) => ({ revenue: at(rev, k, d, -1n), receivables: at(ar, k, d, 1n) });
    return {
      original: read(AT_LOCK, 0),
      current: read(last, 0),
      quarter: read(last, 1),
      ms: rev.ms + ar.ms,
    };
  };

  const drawLanes = () => {
    let s = "";
    // Lanes and their state over recorded time.
    LANES.forEach(([code, name], i) => {
      const y = laneY(i);
      s += `<text class="lane-name" x="10" y="${y + 17}">${name}</text><text class="lane-code" x="10" y="${y + 31}">${code}</text>`;
      const changes = story.filter((e) => e.step.t === "period" && e.step.period === code);
      const all = [...changes.map((e) => ({ at: e.recorded, to: e.step.to! }))];
      if (code === "FY2026-P01" && accepted.some((st) => st.to === "reopen")) all.push({ at: NOW, to: "reopen" });
      const stateOf = (to: string) => ({ open: "Open", soft_close: "SoftClosed", close: "Closed", lock: "Locked", reopen: "Open" })[to] ?? to;
      all.forEach((c, j) => {
        const x = xAt(c.at);
        const end = all[j + 1] ? xAt(all[j + 1]!.at) : R;
        const st = stateOf(c.to);
        s += `<rect x="${x.toFixed(1)}" y="${y}" width="${Math.max(0, end - x).toFixed(1)}" height="${LANE_H}" rx="6" fill="${STATE_FILL[st]}"/>`;
        if (end - x > 60) s += `<text class="band" x="${(x + 8).toFixed(1)}" y="${y + 13}">${st.toUpperCase()}</text>`;
      });
    });
    // Months along recorded time.
    for (const [m, date] of [
      ["1 Jan", "2026-01-01"],
      ["1 Feb", "2026-02-01"],
      ["1 Mar", "2026-03-01"],
      ["31 Mar", "2026-03-31"],
    ] as const) {
      const x = xAt(date);
      s += `<line class="tick" x1="${x}" x2="${x}" y1="24" y2="${laneY(2) + LANE_H + 4}"/><text class="axis" x="${x}" y="${laneY(2) + LANE_H + 18}">${m}</text>`;
    }
    s += `<text class="axis-name" x="${R}" y="${laneY(2) + LANE_H + 34}">recorded time →</text>`;
    // The AS ORIGINALLY REPORTED pin at the Lock.
    const lockX = xAt("2026-02-06");
    s += `<g class="pin"><line x1="${lockX}" x2="${lockX}" y1="10" y2="${laneY(0) + LANE_H}"/><circle cx="${lockX}" cy="10" r="4"/><text x="${lockX + 8}" y="14">AS ORIGINALLY REPORTED · the first Lock</text></g>`;
    // Entries: in the lane of the period they count in, at the moment they were recorded.
    for (const e of story) {
      if (e.step.t !== "post") continue;
      const lane = new Date(`${e.step.date}T00:00:00Z`).getUTCMonth();
      const x = xAt(e.recorded);
      const y = laneY(lane) + LANE_H / 2 + 4;
      s += `<circle class="entry ${e.note ? "err" : ""}" cx="${x}" cy="${y}" r="${e.note ? 6 : 4.5}"/>`;
      if (e.note) s += `<text class="err-note" x="${x - 6}" y="${laneY(lane) + LANE_H + 13}">#2 ${esc(e.note)}</text>`;
    }
    // Now, and each attempt from it.
    const nowX = xAt(NOW);
    s += `<line class="now" x1="${nowX}" x2="${nowX}" y1="20" y2="${laneY(2) + LANE_H + 4}"/><text class="now-l" x="${nowX}" y="18">12 MAR · FOUND</text>`;
    attempts.forEach((a, i) => {
      const move = MOVES[a.move]!;
      const x = nowX + 14 + i * 26;
      const ty = laneY(move.lane);
      const ok = a.verdict === "posted" || a.verdict === "transitioned";
      if (ok) {
        s += `<g class="try ok"><line x1="${x}" x2="${x}" y1="26" y2="${ty + LANE_H / 2 - 7}"/><circle cx="${x}" cy="${ty + LANE_H / 2 + 4}" r="6"/></g>`;
      } else {
        s += `<g class="try no"><line x1="${x}" x2="${x}" y1="26" y2="${ty - 6}"/><path d="M${x - 5} ${ty - 11}l10 10M${x + 5} ${ty - 11}l-10 10"/><text x="${x}" y="${ty + 6}" transform="rotate(90 ${x} ${ty + 6})">${esc((a.code ?? "").replace("FA-REF-", ""))}</text></g>`;
      }
    });
    svg.innerHTML = s;
    // On a narrow screen the lanes scroll: keep the latest attempt in view.
    if (attempts.length) {
      const box = svg.parentElement!;
      box.scrollLeft = box.scrollWidth;
    }
  };

  const drawReadings = async () => {
    const r = await readings();
    const restated = { revenue: r.original.revenue - 900000n, receivables: r.original.receivables - 900000n };
    const top = [r.original, r.current, r.quarter].reduce((m, v) => (v.revenue > m ? v.revenue : m), 1n);
    const bar = (v: bigint) => `<span class="rs-bar"><span style="width:${((Number(v) / Number(top)) * 100).toFixed(1)}%"></span></span>`;
    const col = (title: string, sub: string, v: { revenue: bigint; receivables: bigint }, cls = "") =>
      `<div class="rs-col ${cls}"><p class="rs-h">${title}</p><p class="rs-sub">${sub}</p><p class="rs-v"><small>Revenue</small><b>${money(v.revenue)}</b>${bar(v.revenue)}</p><p class="rs-v"><small>Receivables</small><b>${money(v.receivables)}</b>${bar(v.receivables)}</p></div>`;
    const fixed = accepted.some((s) => s.key === "fix-4");
    cols.innerHTML =
      col("January", "as originally reported · known at the Lock", r.original, "orig") +
      col("January", "as currently stated · known now", r.current, r.current.revenue === r.original.revenue ? "same" : "") +
      col("Q1 to 31 March", `as currently stated${fixed ? " · corrected" : " · still wrong"}`, r.quarter, fixed ? "fixed" : "wrong") +
      col("January", "restated by a case · arithmetic, not posted here", restated, "case");
  };

  const act = async (name: string) => {
    if (name === "reset") {
      accepted = [];
      attempts = [];
      say.innerHTML = "12 March. A customer disputes invoice #2: it was 12,000.00, booked as 21,000.00. January is Locked.";
      for (const b of buttons) b.disabled = false;
      drawLanes();
      await drawReadings();
      return;
    }
    const move = MOVES[name]!;
    const run = await replay([...base, ...accepted, move.step]);
    const v = run.steps.at(-1)!;
    attempts.push({ move: name, verdict: v.verdict, code: v.code });
    if (v.verdict === "posted" || v.verdict === "transitioned") {
      accepted.push(move.step);
      $(root, `[data-move="${name}"]`).setAttribute("disabled", "");
      say.innerHTML = `<b class="ok-text">Posted #${v.index} in ${esc(v.period ?? "")}.</b> An Adjusting entry in the open period: revenue and receivables down 9,000.00 from 12 March. January’s report is untouched, so both readings of January still say what was issued, and the quarter is right. This is the path for an immaterial error.`;
    } else {
      const r = refusals[v.code ?? ""];
      const values = { class: move.step.class ?? "Original", state: "Locked", period: "FY2026-P01", rule: "PeriodControl, Locked, Reopen", op: "restate" };
      const lead: Record<string, string> = {
        original: "January is Locked: no Original posts into it, with any op.",
        adjust: "Even an Adjusting entry with post_closed and an approval cannot enter a Locked period.",
        reopen: "A Locked period reopens only under an approved restatement case, with two approvals from people who prepared none of the case’s entries (fa period reopen --case). This page holds no case, so it refuses. The case can also correct January without reopening it.",
        restate: "The period law admits a Restatement into Locked January with restate and two approvals, and a second law says it posts only as an approved case’s entry.",
      };
      say.innerHTML = `<b class="no-text">Refused ${esc(v.code ?? "")} ${esc(r?.name ?? "")}.</b> ${esc(lead[name] ?? "")} <span class="fine">Fix: ${esc(r ? fill(r.fix, values) : "")}</span>`;
    }
    drawLanes();
    await drawReadings();
  };

  root.addEventListener("click", (event) => {
    const b = (event.target as Element).closest<HTMLButtonElement>("[data-move]");
    if (b && !b.disabled) void act(b.dataset.move!);
  });
  drawLanes();
  await drawReadings();
}
