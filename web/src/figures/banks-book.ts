/**
 * The synthetic bank at a glance: its March 31 balance sheet as two stacked columns, one block per
 * account, and its journal as one bar per recorded day, with the six late adjustments drawn as arcs
 * back to the day they are dated. Everything comes from one `banks.book` call.
 */
import { $, esc, onWidth } from "./lib";
import { ask, bare, dayIndex, failed, groupOf, isoOf, nice, short, usd } from "./_banks-lib";

interface Account {
  code: string;
  name: string;
  type: number;
  leaf: boolean;
  stock: string;
  flow: string;
  entries: number;
}
interface Day {
  day: string;
  kind: string;
  n: number;
  gross: string;
}
interface Mark {
  day: string;
  key: string;
  label: string;
  seq: number;
}

/** Entry kinds, gathered into the bands the calendar stacks. */
const BANDS: { key: string; label: string; noun: string; colour: string; kinds: string[] }[] = [
  { key: "loan", label: "loan", noun: "loan", colour: "#4cc9f0", kinds: ["loan", "collection", "charge-off", "recovery"] },
  { key: "dep", label: "deposit", noun: "deposit", colour: "#f5c04a", kinds: ["deposit", "deposit-interest"] },
  { key: "int", label: "interest", noun: "interest", colour: "#a78bfa", kinds: ["interest", "accrual"] },
  { key: "fee", label: "fee and trading", noun: "fee or trading", colour: "#4ade80", kinds: ["fee", "trading"] },
  { key: "sec", label: "securities and borrowing", noun: "securities or borrowing", colour: "#93c5fd", kinds: ["securities", "borrowing"] },
  { key: "exp", label: "expense, provision and tax", noun: "expense, provision or tax", colour: "#ff7a59", kinds: ["expense", "payroll", "provision", "tax", "other", "equity"] },
];
/** Mark labels short enough for a phone. */
const SHORT: Record<string, string> = { qe: "Mar 31", filed: "Filed", amended: "Amended", exam: "Exam", now: "Today" };
const bandOf = (kind: string) => BANDS.find((b) => b.kinds.includes(kind));
const FIRST = "2026-01-01";
const LAST = "2026-07-15";
const QE = "2026-03-31";

export default async function (root: HTMLElement) {
  const reads = $(root, "[data-reads]");
  const tower = $(root, "[data-tower]");
  const cal = $(root, "[data-cal]");
  const say = $(root, "[data-say]");
  let r;
  try {
    r = await ask("banks.book");
  } catch (e) {
    failed($(root, ".bk-book"), e);
    return;
  }
  const accounts = r.accounts as Account[];
  const days = r.days as Day[];
  const marks = r.marks as Mark[];
  const leaves = accounts.filter((a) => a.leaf && a.stock !== "0");
  const stock = (code: string) => BigInt(accounts.find((a) => a.code === code)?.stock ?? "0");
  const sum = (test: (a: Account) => boolean) => leaves.filter(test).reduce((n, a) => n + BigInt(a.stock), 0n);
  const assets = sum((a) => a.type === 1);
  const deposits = -sum((a) => a.code.startsWith("21"));
  const loans = sum((a) => a.code.startsWith("14") && a.code !== "1430");
  const income = -sum((a) => a.type === 4 || a.type === 5);
  const equity = -sum((a) => a.type === 3) + income;
  const adjustments = days.filter((d) => d.kind === "adjustment");

  reads.innerHTML = [
    ["Total assets", short(assets), "March 31, as known July 15"],
    ["Loans, gross", short(loans), `allowance ${short(-stock("1430"))}`],
    ["Deposits", short(deposits), "five deposit accounts"],
    ["Equity capital", short(equity), `first-quarter net income ${short(income)}`],
    ["Journal", `${r.entries.toLocaleString("en-US")} entries`, `${r.legs.toLocaleString("en-US")} legs, Jan 1 to Jul 15`],
  ]
    .map(([k, v, n]) => `<div class="read"><small>${esc(k!)}</small><b>${esc(v!)}</b><span>${esc(n!)}</span></div>`)
    .join("");

  /* ---------- The balance sheet ---------- */
  interface Block {
    code: string;
    label: string;
    value: bigint;
    contra: boolean;
    colour: string;
    group: string;
    entries: number;
  }
  const blockOf = (a: Account, value: bigint, contra = false): Block => ({
    code: a.code,
    label: bare(a.name),
    value,
    contra,
    colour: groupOf(a.code).colour,
    group: groupOf(a.code).label,
    entries: a.entries,
  });
  const left: Block[] = leaves.filter((a) => a.type === 1).map((a) => blockOf(a, BigInt(a.stock) < 0n ? -BigInt(a.stock) : BigInt(a.stock), BigInt(a.stock) < 0n));
  const right: Block[] = [
    ...leaves.filter((a) => a.type === 2).map((a) => blockOf(a, -BigInt(a.stock))),
    ...leaves.filter((a) => a.type === 3).map((a) => blockOf(a, BigInt(a.stock) > 0n ? BigInt(a.stock) : -BigInt(a.stock), BigInt(a.stock) > 0n)),
    {
      code: "4–5",
      label: "Net income, first quarter",
      value: income,
      contra: false,
      colour: groupOf("3").colour,
      group: "Equity",
      entries: leaves.filter((a) => a.type >= 4).reduce((n, a) => n + a.entries, 0),
    },
  ];
  const all = [...left, ...right];
  let focus = -1;

  const describe = (b: Block) =>
    `<b>${esc(b.code)}</b> ${esc(b.label)}: <span class="num">${b.contra ? "−" : ""}${usd(b.value)}</span>${b.contra ? " (a contra balance, drawn hatched)" : ""}. ${b.entries.toLocaleString("en-US")} ${b.entries === 1 ? "entry" : "entries"} this year touch it.`;

  const drawTower = (w: number) => {
    const phone = w < 560;
    const H = phone ? 430 : 520;
    const labelW = phone ? 92 : 150;
    const gap = phone ? 10 : 18;
    const colW = Math.max(40, (w - labelW * 2 - gap) / 2);
    const xa = labelW;
    const xb = labelW + colW + gap;
    const top = 26;
    const gross = (blocks: Block[]) => blocks.reduce((n, b) => n + (b.contra ? 0n : b.value), 0n);
    const maxGross = Number(gross(left) > gross(right) ? gross(left) : gross(right));
    const k = (H - top - 8) / maxGross;
    let svg = `<svg viewBox="0 0 ${w} ${H}" width="${w}" height="${H}" class="bk-tower-svg"><defs><pattern id="bk-hatch" width="5" height="5" patternUnits="userSpaceOnUse" patternTransform="rotate(45)"><rect width="5" height="5" fill="rgba(251,113,133,.18)"/><path d="M0 0v5" stroke="#fb7185" stroke-width="2"/></pattern></defs>`;
    svg += `<text x="${xa + colW}" y="14" text-anchor="end" class="bk-col-head">Assets</text><text x="${xb}" y="14" class="bk-col-head">Liabilities and equity</text>`;
    const labels: { side: "l" | "r"; y: number; group: string; value: bigint; colour: string; y0: number; y1: number }[] = [];
    const column = (blocks: Block[], x: number, side: "l" | "r") => {
      let y = top;
      let group = "";
      let gy = y;
      let gv = 0n;
      let gc = "";
      const flush = () => {
        if (group) labels.push({ side, y: (gy + y) / 2, group, value: gv, colour: gc, y0: gy, y1: y });
      };
      const contras: [Block, number][] = [];
      blocks.forEach((b) => {
        const index = all.indexOf(b);
        if (b.contra) {
          contras.push([b, index]);
          return;
        }
        if (b.group !== group) {
          flush();
          group = b.group;
          gy = y;
          gv = 0n;
          gc = b.colour;
        }
        const h = Math.max(0.8, Number(b.value) * k);
        svg += `<rect data-i="${index}" x="${x}" y="${y.toFixed(2)}" width="${colW}" height="${h.toFixed(2)}" fill="${b.colour}" class="bk-blk${focus === index ? " on" : ""}"><title>${esc(b.code)} ${esc(b.label)}</title></rect>`;
        y += h;
        gv += b.value;
      });
      flush();
      // A contra balance is drawn inside the group it reduces, at that group's top edge.
      for (const [b, index] of contras) {
        const host = labels.find((l) => l.side === side && (b.code === "1430" ? l.group === "Loans" : l.group === "Equity"));
        if (!host) continue;
        const h = Math.max(2, Number(b.value) * k);
        svg += `<rect data-i="${index}" x="${x}" y="${host.y0.toFixed(2)}" width="${colW}" height="${h.toFixed(2)}" fill="url(#bk-hatch)" class="bk-blk contra${focus === index ? " on" : ""}"><title>${esc(b.code)} ${esc(b.label)}</title></rect>`;
        host.value -= b.value;
      }
    };
    column(left, xa, "l");
    column(right, xb, "r");
    // Group labels, pushed apart so they never overlap, with a leader to their block.
    for (const side of ["l", "r"] as const) {
      const list = labels.filter((l) => l.side === side).sort((a, b) => a.y - b.y);
      const step = phone ? 25 : 28;
      let last = -Infinity;
      for (const l of list) {
        const want = Math.max(l.y, last + step);
        last = want;
        const tx = side === "l" ? xa - 10 : xb + colW + 10;
        const anchor = side === "l" ? "end" : "start";
        const edge = side === "l" ? xa - 2 : xb + colW + 2;
        svg += `<path d="M${edge} ${l.y.toFixed(1)}L${side === "l" ? tx + 4 : tx - 4} ${want.toFixed(1)}" class="bk-lead" stroke="${l.colour}"/>`;
        svg += `<text x="${tx}" y="${(want - 2).toFixed(1)}" text-anchor="${anchor}" class="bk-glabel">${esc(phone && l.group === "Fed funds, repos" ? "Repos" : l.group)}</text><text x="${tx}" y="${(want + 11).toFixed(1)}" text-anchor="${anchor}" class="bk-gvalue">${short(l.value)}</text>`;
      }
    }
    tower.innerHTML = svg + "</svg>";
  };

  /* ---------- The calendar ---------- */
  const span = dayIndex(LAST, FIRST) + 1;
  const perDay = new Map<number, Map<string, { n: number; gross: bigint }>>();
  for (const d of days) {
    const i = dayIndex(d.day, FIRST);
    const m = perDay.get(i) ?? new Map();
    const band = d.kind === "adjustment" || d.kind === "opening" ? d.kind : bandOf(d.kind)?.key ?? "exp";
    const cell = m.get(band) ?? { n: 0, gross: 0n };
    cell.n += d.n;
    cell.gross += BigInt(d.gross);
    m.set(band, cell);
    perDay.set(i, m);
  }
  const kindCount = (i: number) => [...(perDay.get(i)?.values() ?? [])].reduce((n, c) => n + c.n, 0);
  let maxN = 0;
  for (const i of perDay.keys()) maxN = Math.max(maxN, kindCount(i));
  let cursor = dayIndex("2026-05-14", FIRST);

  const dayText = (i: number) => {
    const m = perDay.get(i);
    const iso = isoOf(i, FIRST);
    if (!m) return `${nice(iso, true)}: no entries recorded.`;
    const n = kindCount(i);
    const gross = [...m.values()].reduce((s, c) => s + c.gross, 0n);
    const special = [
      m.has("adjustment") ? `<b class="bk-adj-text">${m.get("adjustment")!.n} adjusting ${m.get("adjustment")!.n === 1 ? "entry" : "entries"} dated March 31</b>` : "",
      m.has("opening") ? "the opening entry that carries year-end balances forward" : "",
    ].filter(Boolean);
    const counted = BANDS.filter((b) => m.has(b.key)).map((b) => {
      const c = m.get(b.key)!.n;
      return `${c} ${b.noun} ${c === 1 ? "entry" : "entries"}`;
    });
    const parts = [...special, ...counted];
    const list = parts.length > 1 ? `${parts.slice(0, -1).join(", ")} and ${parts.at(-1)}` : parts[0] ?? "";
    const mark = marks.find((x) => x.day === iso);
    return `<b>${nice(iso, true)}</b>${mark ? ` · ${esc(mark.label)}` : ""}: ${n} ${n === 1 ? "entry" : "entries"} recorded, ${short(gross)} of debits: ${list}.`;
  };

  const drawCal = (w: number) => {
    const phone = w < 560;
    const H = phone ? 300 : 340;
    const padL = phone ? 6 : 10;
    const padR = phone ? 6 : 10;
    const base = H - 34;
    const top = phone ? 92 : 100;
    const dx = (w - padL - padR) / span;
    const x = (i: number) => padL + i * dx;
    const kY = (base - top) / maxN;
    let svg = `<svg viewBox="0 0 ${w} ${H}" width="${w}" height="${H}" class="bk-cal-svg">`;
    // Quarter shading and month ticks.
    svg += `<rect x="${x(0)}" y="${top - 8}" width="${(dayIndex(QE, FIRST) + 1) * dx}" height="${base - top + 8}" class="bk-q1"/>`;
    for (let m = 0; m < 7; m++) {
      const iso = `2026-${String(m + 1).padStart(2, "0")}-01`;
      const i = dayIndex(iso, FIRST);
      if (i >= span) break;
      svg += `<path d="M${x(i)} ${base}v6" class="bk-tick"/><text x="${x(i) + 3}" y="${base + 18}" class="bk-month">${new Date(iso + "T00:00:00Z").toLocaleDateString("en-US", { month: "short", timeZone: "UTC" })}</text>`;
    }
    svg += `<text x="${x(2)}" y="${top + 6}" class="bk-qlabel">${phone ? "Q1, entry by entry" : "First quarter, entry by entry"}</text>`;
    svg += `<text x="${x(dayIndex(phone ? "2026-05-20" : "2026-04-03", FIRST))}" y="${top + 6}" class="bk-qlabel">${phone ? "Batches" : "Daily batches"}</text>`;
    // Bars.
    for (const [i, m] of perDay) {
      let y = base;
      const bw = Math.max(1, dx - (phone ? 0.4 : 1));
      for (const band of BANDS) {
        const c = m.get(band.key);
        if (!c) continue;
        const h = Math.min(base - top, c.n * kY);
        y -= h;
        svg += `<rect x="${x(i).toFixed(2)}" y="${y.toFixed(2)}" width="${bw.toFixed(2)}" height="${h.toFixed(2)}" fill="${band.colour}" class="bk-bar"/>`;
      }
      if (m.has("opening")) {
        svg += `<rect x="${x(i).toFixed(2)}" y="${top - 8}" width="${Math.max(2, bw).toFixed(2)}" height="${base - top + 8}" class="bk-open"/>`;
      }
    }
    // Arcs from each late adjustment back to the day it is dated.
    const qx = x(dayIndex(QE, FIRST)) + dx / 2;
    for (const a of adjustments) {
      const ax = x(dayIndex(a.day, FIRST)) + dx / 2;
      const lift = Math.min(top - 30, 18 + (ax - qx) * 0.22);
      svg += `<path d="M${ax.toFixed(1)} ${base}C${ax.toFixed(1)} ${(top - lift).toFixed(1)} ${qx.toFixed(1)} ${(top - lift).toFixed(1)} ${qx.toFixed(1)} ${base}" class="bk-arc"/><circle cx="${ax.toFixed(1)}" cy="${base}" r="3.2" class="bk-arc-dot"/>`;
    }
    // Marks, labelled in rows so that no two labels collide.
    const rows: number[] = [];
    const shown = phone ? marks.filter((m) => ["qe", "filed", "amended", "exam", "now"].includes(m.key)) : marks;
    for (const m of [...marks].sort((a, b) => a.day.localeCompare(b.day))) {
      const mx = x(dayIndex(m.day, FIRST)) + dx / 2;
      svg += `<path d="M${mx.toFixed(1)} ${top - 4}V${base}" class="bk-mark ${m.key}"/>`;
    }
    for (const m of [...shown].sort((a, b) => a.day.localeCompare(b.day))) {
      const mx = x(dayIndex(m.day, FIRST)) + dx / 2;
      const text = phone ? SHORT[m.key] ?? m.label : m.label;
      const width = text.length * (phone ? 5.6 : 6.1) + 8;
      const anchorEnd = mx + width > w - 4;
      const lo = anchorEnd ? mx - width : mx;
      let row = rows.findIndex((end) => end < lo);
      if (row < 0) {
        row = rows.length;
        rows.push(0);
      }
      rows[row] = lo + width;
      const ty = 14 + row * 14;
      svg += `<path d="M${mx.toFixed(1)} ${ty + 3}V${top - 4}" class="bk-mark-lead"/><text x="${(anchorEnd ? mx - 3 : mx + 3).toFixed(1)}" y="${ty}" text-anchor="${anchorEnd ? "end" : "start"}" class="bk-mark-label ${m.key}">${esc(text)}</text>`;
    }
    const cx = x(cursor);
    svg += `<rect x="${(cx - 1).toFixed(1)}" y="${top - 8}" width="${Math.max(3, dx + 2).toFixed(1)}" height="${base - top + 14}" class="bk-cursor"/>`;
    cal.innerHTML = svg + "</svg>";
    cal.dataset.dx = String(dx);
    cal.dataset.pad = String(padL);
  };

  const sayDay = () => {
    say.innerHTML = dayText(cursor);
  };
  const sayBlock = () => {
    if (focus >= 0) say.innerHTML = describe(all[focus]!);
  };

  let width = 0;
  let calWidth = 0;
  onWidth(tower, (w) => {
    width = w;
    drawTower(w);
  });
  onWidth(cal, (w) => {
    calWidth = w;
    drawCal(w);
  });

  tower.addEventListener("pointerover", (event) => {
    const el = (event.target as Element).closest<SVGElement>("[data-i]");
    if (!el) return;
    focus = Number(el.dataset.i);
    drawTower(width);
    sayBlock();
  });
  tower.addEventListener("keydown", (event) => {
    if (!["ArrowDown", "ArrowUp", "ArrowLeft", "ArrowRight", "Home", "End"].includes(event.key)) return;
    event.preventDefault();
    const n = all.length;
    if (event.key === "Home") focus = 0;
    else if (event.key === "End") focus = n - 1;
    else focus = (focus + (event.key === "ArrowDown" || event.key === "ArrowRight" ? 1 : -1) + n) % n;
    drawTower(width);
    sayBlock();
  });
  const pick = (event: PointerEvent) => {
    const box = cal.getBoundingClientRect();
    const dx = Number(cal.dataset.dx);
    const i = Math.floor((event.clientX - box.left - Number(cal.dataset.pad)) / dx);
    if (i < 0 || i >= span) return;
    cursor = i;
    drawCal(calWidth);
    sayDay();
  };
  cal.addEventListener("pointermove", pick);
  cal.addEventListener("pointerdown", pick);
  cal.addEventListener("keydown", (event) => {
    const step = event.shiftKey ? 7 : 1;
    if (event.key === "ArrowRight") cursor = Math.min(span - 1, cursor + step);
    else if (event.key === "ArrowLeft") cursor = Math.max(0, cursor - step);
    else if (event.key === "Home") cursor = 0;
    else if (event.key === "End") cursor = span - 1;
    else return;
    event.preventDefault();
    drawCal(calWidth);
    sayDay();
  });
  sayDay();
}
