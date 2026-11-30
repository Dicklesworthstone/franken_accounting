/**
 * The bitemporal grid: effective days across, knowledge (entries in recorded order) down. Each cell
 * is the oracle's balance through that day, folded from the first k entries. Two stories: a
 * borrowing-base certificate later disputed, and a quarter's subsequent events. An instant typed
 * in RFC 3339 is resolved to a recorded sequence by fa-time's `resolve_instant` over the story's
 * retained clock ticks, which picks the row.
 */
import { call, money } from "../client/engine";
import { C as Cr, D, post, replay, type Step } from "./book";
import { $, $$, C, clamp, esc, fit, range, seg } from "./lib";

const DAY0 = Date.UTC(2026, 0, 1);
const iso = (i: number) => new Date(DAY0 + i * 86400000).toISOString().slice(0, 10);
const nice = (i: number, year = true) =>
  new Date(DAY0 + i * 86400000).toLocaleDateString("en-GB", { day: "numeric", month: "short", ...(year ? { year: "numeric" } : {}), timeZone: "UTC" });
const dayOf = (date: string) => Math.round((Date.parse(`${date}T00:00:00Z`) - DAY0) / 86400000);
const MONTHS = ["JAN", "FEB", "MAR", "APR", "MAY"];
const MONTH_START = [0, 31, 59, 90, 120];

interface Told {
  step: Step;
  /** When the books learned it, in this story. */
  recorded: string;
  what: string;
}
interface Control {
  recorded: string;
  step: Step;
  label: string;
  /** The moment a report went out: a heavier line, and the default reading. */
  report?: boolean;
}
interface Story {
  days: number;
  accounts: string[];
  account: string;
  day: number;
  instant: string;
  /** What the instant is, in a few words. */
  moment: string;
  told: Told[];
  controls: Control[];
}

const open = (p: string): Control => ({ recorded: "2026-01-01", step: { t: "period", period: p, to: "open" }, label: "" });
const ctl = (recorded: string, period: string, to: string, label: string, report = false): Control => ({
  recorded,
  step: { t: "period", period, to },
  label,
  report,
});
const T = (recorded: string, step: Step, what: string): Told => ({ recorded, step, what });

const STORIES: Record<string, Story> = {
  lender: {
    days: 90,
    accounts: ["1200", "4000", "1000"],
    account: "1200",
    day: 58,
    instant: "2026-03-03T17:30:00-05:00",
    moment: "the certificate was signed",
    told: [
      T("2026-01-02", post("2026-01-02", "a1", "", [D("1000", "5000000"), Cr("3000", "5000000")]), "Owner invests 50,000"),
      T("2026-01-12", post("2026-01-12", "a2", "", [D("1200", "800000"), Cr("4000", "800000")]), "Invoice 8,000"),
      T("2026-01-28", post("2026-01-28", "a3", "", [D("1000", "800000"), Cr("1200", "800000")]), "Customer pays 8,000"),
      T("2026-02-06", post("2026-02-06", "a4", "", [D("1200", "1250000"), Cr("4000", "1250000")]), "Invoice 12,500"),
      T("2026-02-18", post("2026-02-18", "a5", "", [D("1200", "640000"), Cr("4000", "640000")]), "Invoice 6,400"),
      T("2026-03-02", post("2026-03-02", "a6", "", [D("1000", "1250000"), Cr("1200", "1250000")]), "Customer pays 12,500"),
      T("2026-03-05", post("2026-02-24", "a7", "", [D("1200", "420000"), Cr("4000", "420000")], { ops: ["post", "post_softclosed"] }), "Backdated invoice 4,200"),
      T("2026-03-10", post("2026-02-27", "a8", "", [Cr("1200", "640000"), D("4000", "640000")], { class: "Reversal", reverses: 4 }), "Reverses #5, wrong client"),
      T("2026-03-16", post("2026-03-16", "a9", "", [D("1200", "900000"), Cr("4000", "900000")]), "Invoice 9,000"),
      T("2026-03-25", post("2026-03-25", "a10", "", [D("1000", "420000"), Cr("1200", "420000")]), "Customer pays 4,200"),
    ],
    controls: [
      open("FY2026-P01"),
      open("FY2026-P02"),
      open("FY2026-P03"),
      ctl("2026-02-03", "FY2026-P01", "close", "January closed · 3 Feb"),
      ctl("2026-03-03", "FY2026-P02", "soft_close", "February soft-closed · 3 Mar"),
    ],
  },
  quarter: {
    days: 151,
    accounts: ["1200", "6000", "1000"],
    account: "1200",
    day: 89,
    instant: "2026-05-08T16:05:00-04:00",
    moment: "the Q1 report went out",
    told: [
      T("2026-01-14", post("2026-01-14", "q1", "", [D("1200", "6400000"), Cr("4000", "6400000")]), "Invoice Halvorsen 64,000"),
      T("2026-02-11", post("2026-02-11", "q2", "", [D("1200", "3850000"), Cr("4000", "3850000")]), "Invoice Marlow 38,500"),
      T("2026-03-18", post("2026-03-18", "q3", "", [D("1200", "2200000"), Cr("4000", "2200000")]), "Invoice Okafor 22,000"),
      T("2026-04-09", post("2026-04-09", "q4", "", [D("1000", "2200000"), Cr("1200", "2200000")]), "Okafor pays 22,000"),
      T("2026-04-20", post("2026-03-31", "q5", "", [D("6000", "6400000"), Cr("1200", "6400000")], { class: "Adjusting" }), "Write off Halvorsen 31 Mar"),
      T("2026-04-28", post("2026-04-15", "q6", "", [D("6000", "1200000"), Cr("1400", "1200000")]), "Flood, 15 Apr: stock lost"),
      T("2026-05-14", post("2026-05-14", "q7", "", [D("1000", "3850000"), Cr("1200", "3850000")]), "Marlow pays 38,500"),
      T("2026-05-21", post("2026-05-21", "q8", "", [D("1200", "1500000"), Cr("4000", "1500000")]), "Invoice 15,000"),
    ],
    controls: [
      open("FY2026-P01"),
      open("FY2026-P02"),
      open("FY2026-P03"),
      open("FY2026-P04"),
      open("FY2026-P05"),
      ctl("2026-02-04", "FY2026-P01", "close", "January closed · 4 Feb"),
      ctl("2026-03-04", "FY2026-P02", "close", "February closed · 4 Mar"),
      ctl("2026-04-03", "FY2026-P03", "soft_close", "March soft-closed · 3 Apr"),
      ctl("2026-04-30", "FY2026-P03", "close", "March closed · 30 Apr"),
      ctl("2026-05-08", "FY2026-P03", "lock", "Q1 report issued: March locked · 8 May", true),
    ],
  },
};

const NORMAL: Record<string, "D" | "C"> = { "1000": "D", "1200": "D", "4000": "C", "6000": "D" };
const NAMES: Record<string, string> = { "1000": "Cash", "1200": "Receivables", "4000": "Revenue", "6000": "Expenses" };

interface Commit {
  seq: number;
  /** Entries before it, so a commit's row. */
  row: number;
  kind: "entry" | "control" | "tick";
}
/**
 * The story's commit stream: on each day, its entries and period controls in recorded order, then
 * one TimeEvidence tick at 23:00 UTC. The tick cadence is this story's; fa-time resolves over
 * whatever ticks a book retains.
 */
function commits(s: Story) {
  const stream: Commit[] = [];
  const ticks: { seq: number; at: string }[] = [];
  const steps: Step[] = [];
  /** Each control's row: how many entries were recorded before it. */
  const controlRow = new Map<Control, number>();
  let seq = 0;
  let row = 0;
  for (let d = 0; d < s.days; d++) {
    const date = iso(d);
    const today: { order: number; c?: Control; t?: Told }[] = [];
    s.controls.forEach((c, i) => c.recorded === date && today.push({ order: i, c }));
    s.told.forEach((t, i) => t.recorded === date && today.push({ order: 100 + i, t }));
    // Period opens and closes recorded the same day as an entry come first.
    today.sort((a, b) => a.order - b.order);
    for (const x of today) {
      seq += 1;
      if (x.t) {
        row += 1;
        steps.push(x.t.step);
        stream.push({ seq, row, kind: "entry" });
      } else {
        steps.push(x.c!.step);
        controlRow.set(x.c!, row);
        stream.push({ seq, row, kind: "control" });
      }
    }
    seq += 1;
    stream.push({ seq, row, kind: "tick" });
    ticks.push({ seq, at: `${date}T23:00:00Z` });
  }
  return { stream, ticks, steps, controlRow, frontier: seq };
}

export default async function (root: HTMLElement) {
  const canvas = $<HTMLCanvasElement>(root, "canvas");
  const ctx = canvas.getContext("2d")!;
  const say = $(root, "[data-say]");
  const readThen = $(root, '[data-read="then"]');
  const readNow = $(root, '[data-read="now"]');
  const readDelta = $(root, '[data-read="delta"]');
  const instantIn = $<HTMLInputElement>(root, "[data-instant]");
  const bracket = $(root, "[data-bracket]");
  const accountButtons = $$<HTMLButtonElement>(root, '[data-seg="account"] button');
  const cache = new Map<string, bigint[][]>();

  let story = STORIES.lender!;
  let key = "lender";
  let built = commits(story);
  const load = async (account: string) => {
    const id = `${key}:${account}`;
    if (!cache.has(id)) {
      const days = Array.from({ length: story.days }, (_, i) => iso(i));
      const run = await replay(built.steps, { grid: { account, days } });
      const verdicts = run.steps.filter((s) => s.t === "post");
      if (verdicts.some((v) => v.verdict !== "posted")) throw Error(`asknown: an entry was refused ${JSON.stringify(run.steps)}`);
      const sign = NORMAL[account] === "C" ? -1n : 1n;
      cache.set(id, run.grid!.rows.map((row) => row.map((v) => BigInt(v) * sign)));
    }
    return cache.get(id)!;
  };

  let account = story.account;
  let rows = await load(account);
  let k = 6;
  let d = story.day;
  let w = 0;
  let h = 0;
  let ratio = 1;
  let N = rows.length;
  /** The row the typed instant resolved to, if the reader has not picked one by hand since. */
  let resolvedRow: number | undefined;
  let gutter = 0;
  let chartTop = 0;
  let chartH = 0;
  let axisY = 0;
  let gridTop = 0;
  let rowH = 0;
  let x0 = 0;
  let cellW = 0;

  const geometry = () => {
    const wide = w >= 760;
    gutter = wide ? 236 : 34;
    x0 = gutter + 8;
    cellW = (w - x0 - 6) / story.days;
    chartTop = 14;
    chartH = wide ? 150 : 118;
    axisY = chartTop + chartH + 22;
    gridTop = axisY + 12;
    rowH = wide ? 25 : 21;
    const want = Math.round(gridTop + N * rowH + 12);
    if (Math.abs(canvas.clientHeight - want) > 1) canvas.style.height = `${want}px`;
  };

  const draw = () => {
    if (!w) return;
    ctx.setTransform(ratio, 0, 0, ratio, 0, 0);
    ctx.clearRect(0, 0, w, h);
    const top = rows.reduce((m, r) => r.reduce((mm, v) => (v > mm ? v : v < -mm ? -v : mm), m), 1n);
    const max = Number(top);
    const X = (i: number) => x0 + i * cellW;
    const now = rows[N - 1]!;
    const then = rows[k]!;

    ctx.font = `500 10.5px "JetBrains Mono", ui-monospace, monospace`;
    ctx.textBaseline = "middle";
    MONTH_START.forEach((start, i) => {
      if (start >= story.days) return;
      ctx.fillStyle = C.faint;
      ctx.fillText(MONTHS[i]!, X(start) + 4, axisY);
      ctx.strokeStyle = C.line2;
      ctx.beginPath();
      ctx.moveTo(Math.round(X(start)) + 0.5, chartTop);
      ctx.lineTo(Math.round(X(start)) + 0.5, gridTop + N * rowH);
      ctx.stroke();
    });

    const Y = (v: bigint) => chartTop + chartH - (Number(v) / max) * (chartH - 8);
    ctx.strokeStyle = C.line;
    ctx.beginPath();
    ctx.moveTo(x0, Y(0n) + 0.5);
    ctx.lineTo(w - 6, Y(0n) + 0.5);
    ctx.stroke();
    ctx.fillStyle = "rgba(255,122,89,0.16)";
    for (let i = 0; i < story.days; i++) {
      if (then[i] === now[i]) continue;
      const a = Y(then[i]!);
      const b = Y(now[i]!);
      ctx.fillRect(X(i), Math.min(a, b), cellW + 0.5, Math.abs(a - b));
    }
    const path = (row: bigint[]) => {
      ctx.beginPath();
      row.forEach((v, i) => {
        const y = Y(v);
        if (i === 0) ctx.moveTo(X(i), y);
        else ctx.lineTo(X(i), y);
        ctx.lineTo(X(i + 1), y);
      });
    };
    ctx.setLineDash([4, 4]);
    ctx.strokeStyle = "rgba(232,238,247,0.55)";
    ctx.lineWidth = 1.3;
    path(now);
    ctx.stroke();
    ctx.setLineDash([]);
    ctx.strokeStyle = C.known;
    ctx.lineWidth = 2.2;
    path(then);
    ctx.stroke();
    ctx.lineWidth = 1;

    for (let r = 0; r < N; r++) {
      const y = gridTop + r * rowH;
      const row = rows[r]!;
      const prev = r ? rows[r - 1]! : undefined;
      const rec = r ? dayOf(story.told[r - 1]!.recorded) : -1;
      for (let i = 0; i < story.days; i++) {
        const v = row[i]!;
        const t = Math.min(1, Math.abs(Number(v)) / max);
        const changed = prev !== undefined && prev[i] !== v;
        const past = changed && i < rec;
        ctx.fillStyle = v === 0n ? "rgba(190,210,240,0.035)" : past ? `rgba(255,122,89,${0.22 + 0.6 * t})` : `rgba(167,139,250,${(changed ? 0.2 : 0.1) + 0.62 * t})`;
        ctx.fillRect(X(i) + (cellW > 3 ? 0.5 : 0), y + 1.5, Math.max(1, cellW - (cellW > 3 ? 1 : 0)), rowH - 3);
      }
      if (r) {
        ctx.fillStyle = "#fff";
        const rx = X(rec) + cellW / 2;
        ctx.beginPath();
        ctx.moveTo(rx, y + rowH - 6);
        ctx.lineTo(rx - 3.5, y + rowH + 0.5);
        ctx.lineTo(rx + 3.5, y + rowH + 0.5);
        ctx.fill();
      }
      ctx.textBaseline = "middle";
      ctx.font = `600 10.5px "JetBrains Mono", ui-monospace, monospace`;
      ctx.fillStyle = r === k ? "#fff" : C.muted;
      ctx.fillText(r ? `#${r}` : "—", 4, y + rowH / 2);
      if (gutter > 100) {
        ctx.font = `500 10.5px "JetBrains Mono", ui-monospace, monospace`;
        ctx.fillStyle = r === k ? C.soft : C.faint;
        ctx.fillText(r ? nice(dayOf(story.told[r - 1]!.recorded), false) : "", 32, y + rowH / 2);
        ctx.font = `${r === k ? 600 : 500} 12px Inter, ui-sans-serif, system-ui`;
        ctx.fillStyle = r === k ? "#fff" : C.soft;
        const label = r ? story.told[r - 1]!.what : "Nothing recorded yet";
        ctx.fillText(label.length > 26 ? `${label.slice(0, 25)}…` : label, 84, y + rowH / 2);
      }
    }
    // Period controls between rows, at the row of the entries before them. Controls that share a
    // row are labelled side by side, the latest rightmost, so they read in recorded order.
    const cursor = new Map<number, number>();
    for (const c of [...story.controls].reverse()) {
      if (!c.label) continue;
      const after = built.controlRow.get(c) ?? 0;
      const y = gridTop + (after + 1) * rowH;
      const right = cursor.get(after) ?? w - 10;
      // One line per row: solid green if a report went out there, dashed gold otherwise.
      if (!cursor.has(after)) {
        const report = story.controls.some((o) => o.report && built.controlRow.get(o) === after);
        ctx.setLineDash(report ? [] : [3, 3]);
        ctx.strokeStyle = report ? "rgba(74,222,128,0.85)" : "rgba(245,192,74,0.55)";
        ctx.lineWidth = report ? 1.6 : 1;
        ctx.beginPath();
        ctx.moveTo(gutter > 100 ? 4 : x0, y + 0.5);
        ctx.lineTo(w - 6, y + 0.5);
        ctx.stroke();
        ctx.lineWidth = 1;
      }
      ctx.font = `600 9.5px "JetBrains Mono", ui-monospace, monospace`;
      ctx.fillStyle = c.report ? C.ok : C.credit;
      ctx.textAlign = "right";
      const text = c.label.toUpperCase();
      ctx.fillText(text, right, y - 6);
      cursor.set(after, right - ctx.measureText(text).width - 18);
      ctx.textAlign = "left";
    }
    ctx.setLineDash([]);

    const ky = gridTop + k * rowH;
    ctx.strokeStyle = "rgba(255,255,255,0.85)";
    ctx.lineWidth = 1.5;
    ctx.strokeRect(x0 - 2, ky + 0.5, w - x0 - 4, rowH - 1);
    const dx = X(d) + cellW / 2;
    ctx.strokeStyle = "rgba(255,255,255,0.5)";
    ctx.lineWidth = 1;
    ctx.beginPath();
    ctx.moveTo(dx, chartTop);
    ctx.lineTo(dx, gridTop + N * rowH);
    ctx.stroke();
    ctx.fillStyle = "#fff";
    ctx.beginPath();
    ctx.arc(dx, Y(then[d]!), 4.5, 0, Math.PI * 2);
    ctx.fill();
    ctx.strokeStyle = C.known;
    ctx.lineWidth = 2;
    ctx.beginPath();
    ctx.arc(dx, ky + rowH / 2, 6, 0, Math.PI * 2);
    ctx.stroke();
    ctx.lineWidth = 1;
    ctx.font = `600 11.5px "JetBrains Mono", ui-monospace, monospace`;
    const text = money(then[d]!);
    const tw = ctx.measureText(text).width;
    const tx = dx + 10 + tw > w ? dx - 10 - tw : dx + 10;
    ctx.fillStyle = "#fff";
    ctx.fillText(text, tx, Y(then[d]!) - 10);
  };

  const describe = () => {
    const then = rows[k]![d]!;
    const now = rows[N - 1]![d]!;
    const by: string[] = [];
    for (let r = k + 1; r < N; r++) if (rows[r]![d] !== rows[r - 1]![d]) by.push(`#${r}`);
    const name = NAMES[account]!;
    const when = k ? `${nice(dayOf(story.told[k - 1]!.recorded))}, after entry #${k}` : "";
    readThen.querySelector("b")!.textContent = money(then);
    readThen.querySelector("span")!.textContent = `${name} through ${nice(d)}, as known ${k ? `after #${k}` : "before any entry"}`;
    readNow.querySelector("b")!.textContent = money(now);
    readNow.querySelector("span")!.textContent = `the same day, after all ${N - 1} entries`;
    readDelta.querySelector("b")!.textContent = by.length ? by.join(" ") : "nothing";
    readDelta.querySelector("span")!.textContent = by.length
      ? `${money(now - then, 2, { sign: true })} recorded later, about this day or earlier`
      : "no later entry touched this day";
    const backdated = by.filter((r) => {
      const t = story.told[Number(r.slice(1)) - 1]!;
      return dayOf(t.recorded) > dayOf(t.step.date!);
    });
    // Entries recorded before this row that are dated on or before the day: what the row already knew.
    const earlier = story.told.slice(0, k).flatMap((t, i) => (dayOf(t.recorded) > d && dayOf(t.step.date!) <= d && rows[i + 1]![d] !== rows[i]![d] ? [`#${i + 1}`] : []));
    // The story's moment is named only when the reading comes from the story's own instant; any
    // other typed instant is only that.
    const typed = resolvedRow === k;
    const lead = !k
      ? "Before any entry was recorded"
      : typed && instantIn.value.trim() === story.instant
        ? `When ${esc(story.moment)} (${when})`
        : typed
          ? `At the instant typed above (${when})`
          : `On ${when}`;
    let text =
      then === now
        ? `${lead}, the books said ${name.toLowerCase()} through ${nice(d)} was <b>${money(then)}</b>, and they still do.`
        : `${lead}, the books said ${name.toLowerCase()} through ${nice(d)} was <b>${money(then)}</b>. Known now, it is <b class="now">${money(now)}</b>.${backdated.length ? ` ${backdated.join(" and ")} ${backdated.length > 1 ? "were" : "was"} recorded ${k ? `after entry #${k}` : "later"} but dated on or before ${nice(d, false)}: <span class="past">the past changed</span>, and ${k ? `row #${k}` : "the first row"} still shows what was known then.` : ""}`;
    if (earlier.length)
      text += ` ${earlier.join(" and ")} ${earlier.length > 1 ? "were" : "was"} recorded after ${nice(d, false)} and dated on or before it, <span class="sub">so the reading at this row already includes ${earlier.length > 1 ? "them" : "it"}</span>.`;
    say.innerHTML = text;
  };

  const known = range(
    root,
    "known",
    (v) => (v ? `entry #${v} · ${nice(dayOf(story.told[v - 1]!.recorded), false)}` : "nothing yet"),
    (v) => {
      k = v;
      resolvedRow = undefined;
      update();
    },
  );
  const day = range(
    root,
    "day",
    (v) => nice(v),
    (v) => {
      d = v;
      update();
    },
  );
  const knownInput = $<HTMLInputElement>(root, '[data-range="known"] input');
  const dayInput = $<HTMLInputElement>(root, '[data-range="day"] input');
  const update = () => {
    knownInput.max = String(N - 1);
    dayInput.max = String(story.days - 1);
    known.set(k);
    day.set(d);
    describe();
    draw();
  };

  /** fa-time resolves the typed instant to a recorded sequence over the story's ticks. */
  let asked = 0;
  const resolve = async () => {
    const mine = ++asked;
    const text = instantIn.value.trim();
    const reply = await call("time.instant", { ticks: built.ticks, frontier: built.frontier, at: [text] });
    if (mine !== asked) return;
    const r = reply.resolved?.[0];
    instantIn.classList.toggle("bad", !reply.ok || !!r?.refused);
    if (!reply.ok || !r || r.refused) {
      const why: string = r?.refused ?? reply.error ?? "";
      // fa-time counts in nanoseconds since 1970; the page writes those as UTC times.
      const shown = why.replace(/(\d{12,}) ns/g, (_, ns: string) => new Date(Number(BigInt(ns) / 1_000_000n)).toISOString().replace(".000Z", "Z"));
      bracket.innerHTML = `<b class="no-text">Refused.</b> fa-time: <code>${esc(shown)}</code>.${
        /precedes the first/.test(why)
          ? " The books hold no clock evidence before their first tick, so they cannot say what was known then."
          : /^(Malformed|InvalidDate|InvalidTime)/.test(why)
            ? " An instant needs a real date, a time and an offset (Z or ±hh:mm), such as 2026-03-03T17:30:00-05:00."
            : ""
      }`;
      return;
    }
    const commit = built.stream.find((c) => c.seq === r.seq)!;
    k = commit.row;
    resolvedRow = k;
    const hm = (t: string) => `${nice(dayOf(t.slice(0, 10)), false)} ${t.slice(11, 16)}Z`;
    bracket.innerHTML = `<span class="ak-utc">${esc(r.utc.replace(".000000000", ""))}</span> resolves to recorded sequence <b>${r.seq}</b>, so ${k ? `row <b>#${k}</b>` : "the row before any entry"}. It falls after the tick at seq ${r.lower_seq} (${hm(r.lower_at)})${r.upper_seq != null ? ` and before the tick at seq ${r.upper_seq} (${hm(r.upper_at)})` : ", and no later tick exists yet"}: the books place it no more finely than that <i>${esc(r.precision)}</i>. <span class="ms">${reply.ms.toFixed(1)} ms</span>`;
    update();
  };
  let timer = 0;
  instantIn.addEventListener("input", () => {
    clearTimeout(timer);
    timer = window.setTimeout(() => void resolve(), 160);
  });

  const pick = (event: PointerEvent) => {
    const box = canvas.getBoundingClientRect();
    const px = event.clientX - box.left;
    const py = event.clientY - box.top;
    if (px < x0 - 4) return;
    d = clamp(Math.floor((px - x0) / cellW), 0, story.days - 1);
    if (py >= gridTop) {
      k = clamp(Math.floor((py - gridTop) / rowH), 0, N - 1);
      if (k !== resolvedRow) resolvedRow = undefined;
    }
    update();
  };
  let dragging = false;
  canvas.addEventListener("pointerdown", (event) => {
    dragging = true;
    canvas.setPointerCapture(event.pointerId);
    pick(event);
  });
  canvas.addEventListener("pointermove", (event) => {
    if (dragging || event.pointerType === "mouse") pick(event);
  });
  canvas.addEventListener("pointerup", () => (dragging = false));
  canvas.addEventListener("pointercancel", () => (dragging = false));

  const accountSeg = seg(root, "account", async (v) => {
    account = v;
    rows = await load(v);
    update();
  });
  const showAccounts = () => {
    for (const b of accountButtons) b.hidden = !story.accounts.includes(b.dataset.v!);
    accountSeg.set(account);
  };
  seg(root, "story", async (v) => {
    key = v;
    story = STORIES[v]!;
    built = commits(story);
    account = story.account;
    d = story.day;
    rows = await load(account);
    N = rows.length;
    showAccounts();
    instantIn.value = story.instant;
    geometry();
    await resolve();
  });

  fit(canvas, (cw, ch, r) => {
    w = cw;
    h = ch;
    ratio = r;
    geometry();
    draw();
  });
  showAccounts();
  instantIn.value = story.instant;
  await resolve();
}
