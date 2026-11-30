/**
 * The indirect method, leg by leg. The engine selects whole non-cash journal legs, classifies every
 * cash leg and hands both lists to fa-statements' `evaluate_cash_flow`, which checks that the
 * indirect and direct operating totals agree and that the cash accounts tie out.
 */
import { type Reply } from "../client/engine";
import { $, esc, onWidth, seg } from "./lib";
import { big, dollars, latest, refusal, seq, usd } from "./_statements-util";

interface Section {
  in: string;
  out: string;
  net: string;
}
interface Cash extends Reply {
  label: string;
  break: string;
  net_income_input: string;
  from: string;
  through: string;
  cash_legs: number;
  adjustment_legs: number;
  transfers: number;
  cash_accounts: string[];
  by_account: Partial<Record<"NonCash" | "WorkingCapital" | "NonOperating", [string, string, string][]>>;
  direct: Partial<Record<"Operating" | "Investing" | "Financing", [string, string, string][]>>;
  digest?: string;
  unit?: {
    opening: string;
    operating: Section;
    investing: Section;
    financing: Section;
    net_income: string;
    non_cash: string;
    working_capital: string;
    non_operating: string;
    indirect: string;
    residual: string;
    net_change: string;
    closing: string;
    tie_out: string;
  };
  refused?: { message: string; line?: string; residual?: string };
}

const CATEGORY: Record<string, string> = {
  NonCash: "Non-cash charges added back",
  WorkingCapital: "Working-capital changes",
  NonOperating: "Investing gains taken out",
};
const SHORT: Record<string, string> = {
  "1110": "Trade receivables",
  "1190": "Allowance",
  "1210": "Merchandise inventory",
  "1220": "Service parts",
  "1310": "Prepaid insurance",
  "2010": "Trade payables",
  "2110": "Accrued wages",
  "2120": "Payroll taxes payable",
  "2140": "Income taxes payable",
  "1320": "Income taxes receivable",
  "2150": "Contract liabilities",
  "6210": "Depreciation",
  "6030": "Stock compensation",
  "6310": "Bad debt expense",
  "4900": "Gain on disposals",
};

export default async function (root: HTMLElement) {
  const bridge = $(root, "[data-bridge]");
  const direct = $(root, "[data-direct]");
  const verdict = $(root, "[data-verdict]");
  const tie = $(root, "[data-tie]");
  const counts = $(root, "[data-counts]");
  let year = "2026";
  let broken = "";
  let data: Cash | null = null;
  let width = 700;

  const run = latest(
    "statements.cash",
    (r) => {
      data = r as Cash;
      draw();
    },
    (m) => (verdict.innerHTML = refusal("The engine refused", m)),
  );
  const ask = () => run({ year: Number(year), break: broken });
  seg(root, "cyear", (v) => {
    year = v;
    ask();
  });
  seg(root, "cbreak", (v) => {
    broken = v;
    ask();
  });

  function draw() {
    if (!data) return;
    const d = data;
    const ni = big(d.net_income_input);
    type Row = { label: string; code?: string; v: bigint; kind: "total" | "step"; group?: string };
    const rows: Row[] = [{ label: "Net income", v: ni, kind: "total" }];
    let indirect = ni;
    for (const cat of ["NonCash", "WorkingCapital", "NonOperating"] as const) {
      for (const [code, name, v] of d.by_account[cat] ?? []) {
        rows.push({ label: SHORT[code] ?? name, code, v: big(v), kind: "step", group: cat });
        indirect += big(v);
      }
    }
    rows.push({ label: "Net cash from operations", v: indirect, kind: "total" });
    const ops = d.direct.Operating ?? [];
    const dIn = ops.reduce((s, r) => s + big(r[1]), 0n);
    const dOut = ops.reduce((s, r) => s + big(r[2]), 0n);
    const directNet = dIn - dOut;

    /* ---------- The indirect bridge: a horizontal waterfall ---------- */
    const w = width;
    // On a phone each row is two lines: label and amount, then the bar across the full width.
    const phone = w < 600;
    const L = phone ? 6 : 220;
    const R = phone ? w - 6 : w - 114;
    const rowH = phone ? 36 : 24;
    const barTop = phone ? 17 : 3;
    const barH = phone ? 13 : 18;
    const textY = phone ? 12 : 15;
    let run = 0n;
    const spans: [number, number][] = rows.map((r) => {
      if (r.kind === "total") {
        run = r.v;
        return [0, dollars(r.v)];
      }
      const a = dollars(run);
      run += r.v;
      return [a, dollars(run)];
    });
    const lo = Math.min(0, ...spans.flat());
    const hi = Math.max(0, ...spans.flat());
    const x = (v: number) => L + ((v - lo) / (hi - lo || 1)) * (R - L);
    // First the row positions, so each connector can run to the next bar wherever it is.
    let y = 6;
    let lastGroup = "";
    const parts: string[] = [];
    const tops = rows.map((r, i) => {
      if (r.group && r.group !== lastGroup) {
        lastGroup = r.group;
        parts.push(`<text x="6" y="${y + 17}" class="st-wf-group">${esc(CATEGORY[r.group]!)}</text>`);
        y += 22;
      } else if (!r.group && i > 0) y += 8;
      const top = y;
      y += rowH;
      return top;
    });
    rows.forEach((r, i) => {
      const top = tops[i]!;
      const [a, b] = spans[i]!;
      const x0 = Math.min(x(a), x(b));
      const x1 = Math.max(x(a), x(b));
      const cls = r.kind === "total" ? "st-wf-total" : r.v < 0n ? "st-wf-neg" : "st-wf-pos";
      const text = r.kind === "total" ? usd(r.v) : usd(r.v, true);
      const coded = r.code && !phone;
      parts.push(
        `<g class="st-wf-row ${cls}">${coded ? `<text x="6" y="${top + textY}" class="st-wf-code">${r.code}</text>` : ""}<text x="${coded ? 40 : 6}" y="${top + textY}" class="st-wf-label">${esc(phone && r.code ? `${r.code} ${r.label}` : r.label)}</text><rect x="${x0.toFixed(1)}" y="${top + barTop}" width="${Math.max(1.5, x1 - x0).toFixed(1)}" height="${barH}" rx="2"/><text x="${w - 4}" y="${top + textY}" text-anchor="end" class="st-wf-amt">${esc(text)}</text></g>`,
      );
      if (i < rows.length - 1) {
        const xe = x(b);
        parts.push(`<line x1="${xe.toFixed(1)}" x2="${xe.toFixed(1)}" y1="${top + barTop + barH}" y2="${tops[i + 1]! + barTop}" class="st-wf-link"/>`);
      }
    });
    const zero = x(0);
    const H = y + 8;
    bridge.innerHTML = `<p class="micro">Indirect method: net income to operating cash</p><svg class="chart st-wf" viewBox="0 0 ${w} ${H}" width="${w}" height="${H}" role="img" aria-label="Net income ${esc(usd(ni))} to net cash from operations ${esc(usd(indirect))}, one bar per account."><line x1="${zero.toFixed(1)}" x2="${zero.toFixed(1)}" y1="0" y2="${H}" class="st-wf-zero"/>${parts.join("")}</svg>`;

    /* ---------- The direct method: everything in, everything out ---------- */
    const lines = ops.map(([label, i, o]) => ({ label, i: big(i), o: big(o) }));
    const inflows = lines.filter((l) => l.i > 0n).sort((a, b) => (b.i > a.i ? 1 : -1));
    const outflows = lines.filter((l) => l.o > 0n).sort((a, b) => (b.o > a.o ? 1 : -1));
    const top = Math.max(dollars(dIn), dollars(dOut), 1);
    const scale = (v: bigint) => (dollars(v) / top) * 100;
    const strip = (list: { label: string; v: bigint }[], cls: string) =>
      `<div class="st-strip ${cls}">${list
        .map((l) => `<span style="width:${scale(l.v).toFixed(3)}%" title="${esc(l.label)}: ${esc(usd(l.v))}"><i>${esc(l.label)}</i></span>`)
        .join("")}</div>`;
    direct.innerHTML = `<p class="micro">Direct method: operating cash in and out</p>
<div class="st-dm"><div class="st-dm-row"><small>In · ${esc(usd(dIn))}</small>${strip(
      inflows.map((l) => ({ label: l.label, v: l.i })),
      "in",
    )}</div><div class="st-dm-row"><small>Out · ${esc(usd(dOut))}</small>${strip(
      outflows.map((l) => ({ label: l.label, v: l.o })),
      "out",
    )}</div><div class="st-dm-row"><small>Net · ${esc(usd(directNet))}</small><div class="st-strip net"><span style="margin-left:${(100 - Math.abs(scale(directNet))).toFixed(3)}%;width:${Math.abs(scale(directNet)).toFixed(3)}%"></span></div></div></div>
<table class="data st-dm-table"><tbody>${[...inflows.map((l) => [l.label, l.i] as const), ...outflows.map((l) => [l.label, -l.o] as const)]
      .map(([label, v]) => `<tr><td>${esc(label)}</td><td class="st-amt ${v < 0n ? "cr-text" : "dr-text"}">${esc(usd(v, true))}</td></tr>`)
      .join("")}<tr class="st-dm-total"><td>Net cash from operations</td><td class="st-amt">${esc(usd(directNet))}</td></tr></tbody></table>`;

    /* ---------- The verdict and the tie-out ---------- */
    counts.textContent = `${seq(d.cash_legs)} cash legs on ${d.cash_accounts.join(", ")} · ${seq(d.adjustment_legs)} adjustment legs · ${d.transfers} internal transfers between cash accounts`;
    if (d.unit) {
      const u = d.unit;
      verdict.innerHTML = `<div class="st-ok" role="status"><b>fa-statements accepts ${esc(d.label)}.</b><p>Indirect ${esc(usd(u.indirect))} and direct ${esc(usd(u.operating.net))}: residual <code>${esc(usd(u.residual))}</code>. Opening cash plus the year’s change less closing cash: <code>${esc(usd(u.tie_out))}</code>. fa-statements digest <code>${d.digest!.slice(0, 16)}</code>.</p></div>`;
      const steps: [string, bigint, string][] = [
        ["Cash, 1 Jan", big(u.opening), "total"],
        ["Operations", big(u.operating.net), "step"],
        ["Investing", big(u.investing.net), "step"],
        ["Financing", big(u.financing.net), "step"],
        ["Cash, 31 Dec", big(u.closing), "total"],
      ];
      let acc = 0n;
      const spans2 = steps.map(([, v, k]) => {
        if (k === "total") {
          acc = v;
          return [0, dollars(v)] as const;
        }
        const a = dollars(acc);
        acc += v;
        return [a, dollars(acc)] as const;
      });
      const hi2 = Math.max(...spans2.flat());
      tie.innerHTML = `<div class="st-tie-row">${steps
        .map(([label, v, k], i) => {
          const [a, b] = spans2[i]!;
          const bottom = (Math.min(a, b) / hi2) * 100;
          const height = (Math.abs(b - a) / hi2) * 100;
          return `<div class="st-tie-col ${k === "total" ? "total" : v < 0n ? "neg" : "pos"}"><div class="st-tie-bar"><i style="--a:${bottom.toFixed(2)}%;--h:${Math.max(0.8, height).toFixed(2)}%"></i></div><b>${esc(k === "total" ? usd(v) : usd(v, true))}</b><small>${esc(label)}</small></div>`;
        })
        .join("")}</div>`;
    } else {
      const r = d.refused!;
      const gap = r.residual ? `<p>The page’s own sums of the same lists: indirect ${esc(usd(indirect))}, direct ${esc(usd(directNet))}, a difference of ${esc(usd(indirect - directNet))}.</p>` : "";
      verdict.innerHTML = refusal(`fa-statements refuses ${d.label}`, r.message, gap);
      tie.innerHTML = `<p class="st-tie-none">No statement, so nothing to tie out.</p>`;
    }
  }

  onWidth(bridge, (w) => {
    width = w;
    draw();
  });
  ask();
}
