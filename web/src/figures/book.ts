/**
 * The small book the journal figures keep: a chart, a quarter of periods and a seed history.
 * The engine is stateless, so a figure keeps its own list of steps and replays the whole list
 * through the oracle on every change. A book this size replays in a few milliseconds.
 */
import { call, money, type Reply } from "../client/engine";

export interface Account {
  code: string;
  name: string;
  /** Debit-normal (assets, expenses) or credit-normal (liabilities, equity, revenue). */
  normal: "D" | "C";
  unit?: number;
  leaf?: boolean;
}

export const accounts: Account[] = [
  { code: "1000", name: "Cash", normal: "D", unit: 0 },
  { code: "1100", name: "Cash · EUR", normal: "D", unit: 1 },
  { code: "1200", name: "Receivables", normal: "D", unit: 0 },
  { code: "1400", name: "Inventory", normal: "D", unit: 0 },
  { code: "1600", name: "Equipment", normal: "D", unit: 0 },
  { code: "2000", name: "Payables", normal: "C", unit: 0 },
  { code: "2300", name: "Sales tax", normal: "C", unit: 0 },
  { code: "3000", name: "Equity", normal: "C", unit: 0 },
  { code: "4000", name: "Revenue", normal: "C", unit: 0 },
  { code: "5000", name: "Cost of sales", normal: "D", unit: 0 },
  { code: "6000", name: "Expenses", normal: "D", unit: 0 },
  { code: "10", name: "Assets (summary)", normal: "D", leaf: false },
];
export const accountName = (code: string) => accounts.find((a) => a.code === code)?.name ?? code;

export interface LegSpec {
  side: "D" | "C";
  account: string;
  m: string;
  unit?: number;
}
export interface Step {
  t: "post" | "period";
  date?: string;
  key?: string;
  class?: string;
  legs?: LegSpec[];
  ops?: string[];
  reverses?: number;
  period?: string;
  to?: string;
  /** What the page calls it. */
  label?: string;
}

const leg = (side: "D" | "C", account: string, m: string): LegSpec => ({ side, account, m, unit: 0 });
export const post = (date: string, key: string, label: string, legs: LegSpec[], extra: Partial<Step> = {}): Step => ({
  t: "post",
  date,
  key,
  label,
  legs,
  ...extra,
});
export const D = (account: string, m: string) => leg("D", account, m);
export const C = (account: string, m: string) => leg("C", account, m);

/** January closed, February soft-closed, March open: a quarter in the middle of its close. */
export const seed: Step[] = [
  { t: "period", period: "FY2026-P01", to: "open" },
  { t: "period", period: "FY2026-P02", to: "open" },
  { t: "period", period: "FY2026-P03", to: "open" },
  post("2026-01-02", "seed-1", "Owner invests", [D("1000", "5000000"), C("3000", "5000000")]),
  post("2026-01-15", "seed-2", "Inventory on credit", [D("1400", "1200000"), C("2000", "1200000")]),
  post("2026-01-28", "seed-3", "Buy equipment", [D("1600", "800000"), C("1000", "800000")]),
  post("2026-02-10", "seed-4", "Sale on account", [D("1200", "535000"), C("4000", "500000"), C("2300", "35000")]),
  post("2026-02-10", "seed-5", "Cost of that sale", [D("5000", "210000"), C("1400", "210000")]),
  post("2026-02-20", "seed-6", "Pay the supplier", [D("2000", "600000"), C("1000", "600000")]),
  post("2026-03-03", "seed-7", "Customer pays", [D("1000", "535000"), C("1200", "535000")]),
  { t: "period", period: "FY2026-P01", to: "close" },
  { t: "period", period: "FY2026-P02", to: "soft_close" },
];

export interface Run extends Reply {
  steps: { t: string; verdict: string; code?: string; index?: number; period?: string; from?: string; to?: string }[];
  journal: { index: number; class: string; date: string; period: string; reverses: number | null; legs: LegSpec[] }[];
  periods: { code: string; start: string; end: string; state: string }[];
  tb: { account: string; unit: number; debits: string; credits: string; entries: number }[];
  history?: { account: string; unit: number; debits: string; credits: string }[][];
  grid?: { account: string; days: string[]; rows: string[][] };
}

/** Replays steps through the oracle: every account of the chart, then the steps in order. */
export async function replay(steps: Step[], extra: Record<string, unknown> = {}): Promise<Run> {
  const reply = (await call("ledger", {
    fy: 2026,
    accounts: accounts.map((a) => ({ code: a.code, unit: a.unit, leaf: a.leaf ?? true })),
    steps: steps.map(({ label: _label, ...s }) => s),
    ...extra,
  })) as Run;
  if (!reply.ok) throw Error(reply.error);
  return reply;
}

/** The refusal catalog, embedded once in the page (home.ts) for every figure to read. */
export const catalog = () => JSON.parse(document.querySelector('script[data-embed="refusals"]')!.textContent!) as Record<string, RefusalRow>;

export interface RefusalRow {
  code: string;
  name: string;
  exit: string;
  cite: string;
  fix: string;
}

/** Fills a catalog fix template's {placeholders} from what the page knows about the proposal. */
export function fill(template: string, values: Record<string, string>) {
  return template.replace(/\{(\w+)\}/g, (whole, key: string) => values[key] ?? whole);
}

/** What a refusal's template needs, worked out from the proposal and the book. */
export function refusalValues(step: Step, run: Run | undefined): Record<string, string> {
  const legs = step.legs ?? [];
  const sum = (side: "D" | "C") => legs.filter((l) => l.side === side).reduce((n, l) => n + BigInt(l.m || "0"), 0n);
  const dr = sum("D");
  const cr = sum("C");
  const period = run?.periods.find((p) => step.date && p.start <= step.date && step.date <= p.end);
  const odd = legs.find((l) => accounts.find((a) => a.code === l.account)?.leaf === false) ?? legs.find((l) => !accounts.some((a) => a.code === l.account));
  return {
    side: dr > cr ? "credit" : "debit",
    gap: money(dr > cr ? dr - cr : cr - dr),
    account: odd?.account ?? legs[0]?.account ?? "",
    class: step.class ?? "Original",
    state: period?.state ?? "Future",
    period: period?.code ?? "",
    op: period?.state === "SoftClosed" ? "post_softclosed" : period?.state === "Closed" ? "post_closed" : "post",
  };
}

/** The signed balance of one account from a trial-balance row, in its normal direction. */
export function balanceOf(tb: { account: string; debits: string; credits: string }[], code: string) {
  const row = tb.find((r) => r.account === code);
  if (!row) return 0n;
  const net = BigInt(row.debits) - BigInt(row.credits);
  return accounts.find((a) => a.code === code)?.normal === "C" ? -net : net;
}
export const totals = (tb: Run["tb"]) =>
  tb.reduce(
    (t, r) => ({ dr: t.dr + BigInt(r.debits), cr: t.cr + BigInt(r.credits) }),
    { dr: 0n, cr: 0n },
  );
