/**
 * The group close, shared by chapter 07's figures: one call to `group.run` builds the synthetic group
 * (307 companies, 34 currencies) in the engine, translates it with the oracle, checks every pair and
 * consolidates it with production Concordat. Replies are cached per request, so figures that ask for
 * the same run share it.
 */
import { call, type Reply } from "../client/engine";

export interface RunOptions {
  fix_transit?: boolean;
  fix_rate?: boolean;
  /** Per-pair bound on a translation residual, in USD cents. */
  bound?: number;
  whatif?: "" | "premium" | "cycle" | "oversize";
  shuffle?: number;
  detail?: boolean;
  entry?: string;
}

export interface Member {
  i: number;
  code: string;
  name: string;
  country: number;
  ccy: number;
  parent: number;
  bps: number;
  /** 0 the parent, 1 a holding, 2 an operating company, 3 the treasury. */
  kind: number;
  cal: number;
  func: string;
  depth: number;
  children: number[];
  /** USD cents: assets, liabilities, capital, retained, cta, revenue, expense. */
  assets: bigint;
  liabilities: bigint;
  capital: bigint;
  retained: bigint;
  cta: bigint;
  revenue: bigint;
  expense: bigint;
  lines: number;
}

export interface Pair {
  rel: number;
  /** A revenue/expense pair (true) or a balance pair. */
  pl: boolean;
  a: number;
  b: number;
  denom: number;
  loan: boolean;
  residual: bigint;
  refused: boolean;
  /** 1 the year-end shipment, 2 the stale-rate loan. */
  special: number;
}

export interface Refused {
  code: string;
  a: number;
  b: number;
  a_net: string;
  b_net: string;
  residual: string;
  why: "transit" | "stale" | "bound";
  pl: boolean;
}

export interface Run {
  ok: boolean;
  error?: string;
  kind?: string;
  pair?: string;
  a?: number;
  b?: number;
  a_net?: string;
  b_net?: string;
  residual?: string;
  investment?: string;
  expected?: string;
  subs?: number[];
  digest?: string;
  digest_shuffled?: string;
  us_shuffled?: number;
  bytes?: number;
  matched?: number;
  entries?: number;
  balanced?: number;
  legs?: number;
  kinds?: [string, string, string, string, string][];
  proof?: Record<"parent" | "subsidiaries" | "eliminations" | "nci" | "controlling" | "consolidated", string>;
  bs?: [string, string, string][];
  is?: [string, string, string][];
  nci?: [number, string, string, string, string][];
  /** Net income attributed to non-controlling interests: the NCI credits of the income statement's entries. */
  nci_period?: string;
  bridge?: [number, string, string][];
  bridge_is?: [number, string, string][];
  chart?: [number, string, number][];
  list?: [string, string, number, number, number, string][];
  entry?: { code: string; description: string; balanced: boolean; legs: [number, string, string, string, string][] };
}

export interface Group {
  n: number;
  bound: bigint;
  ccys: [string, number, string, string][];
  countries: [string, string, number][];
  cals: { label: string; period: string; from: string; to: string; year_from: string; year_to: string; periods: number }[];
  members: Member[];
  pairs: Pair[];
  refused: Refused[];
  lines: number;
  accounts: number;
  pool: { members: number; balance: string; interest: string };
  run: Run;
  us: { build: number; translate: number; match: number; consolidate: number };
  /** Milliseconds the whole engine call took in this browser. */
  ms: number;
}

const cache = new Map<string, Promise<Group>>();

export function group(options: RunOptions = {}): Promise<Group> {
  const key = JSON.stringify(options);
  let p = cache.get(key);
  if (!p) {
    p = load(options);
    p.catch(() => cache.delete(key));
    cache.set(key, p);
    // Keep the cache small: a dragged slider asks for many bounds.
    if (cache.size > 24) cache.delete(cache.keys().next().value!);
  }
  return p;
}

async function load(options: RunOptions): Promise<Group> {
  const request: Record<string, unknown> = { ...options };
  if (options.bound !== undefined) request.bound = String(options.bound);
  const r: Reply = await call("group.run", request);
  if (!r.ok) throw Error(r.error);
  const tb = r.tb as string[][];
  const members: Member[] = (r.members as any[][]).map((m, i) => ({
    i,
    code: m[0],
    name: m[1],
    country: m[2],
    ccy: m[3],
    parent: m[4],
    bps: m[5],
    kind: m[6],
    cal: m[7],
    func: m[8],
    depth: 0,
    children: [],
    assets: BigInt(tb[i]![0]!),
    liabilities: BigInt(tb[i]![1]!),
    capital: BigInt(tb[i]![2]!),
    retained: BigInt(tb[i]![3]!),
    cta: BigInt(tb[i]![4]!),
    revenue: BigInt(tb[i]![5]!),
    expense: BigInt(tb[i]![6]!),
    lines: Number(tb[i]![7]),
  }));
  for (const m of members) {
    if (m.parent >= 0) members[m.parent]!.children.push(m.i);
    let d = 0;
    for (let p = m.parent; p >= 0; p = members[p]!.parent) d++;
    m.depth = d;
  }
  return {
    n: r.n,
    bound: BigInt(r.bound),
    ccys: r.ccys,
    countries: r.countries,
    cals: r.cals,
    members,
    pairs: (r.pairs as any[][]).map((p) => ({
      rel: p[0],
      pl: p[1] === 1,
      a: p[2],
      b: p[3],
      denom: p[4],
      loan: p[5] === 1,
      residual: BigInt(p[6]),
      refused: p[7] === 1,
      special: p[8],
    })),
    refused: r.refused,
    lines: r.lines,
    accounts: r.accounts,
    pool: r.pool,
    run: r.run,
    us: r.us,
    ms: r.ms,
  };
}

/* ---------- Reading the group ---------- */

export const REGIONS = ["Americas", "Europe", "United Kingdom", "Asia Pacific", "Gulf and Africa"];

/** The group's stake in a company through every link above it, exactly: a product of basis points. */
export function effective(g: Group, i: number): { num: bigint; den: bigint } {
  let num = 1n;
  let den = 1n;
  for (let m = g.members[i]!; m.parent >= 0; m = g.members[m.parent]!) {
    num *= BigInt(m.bps);
    den *= 10000n;
  }
  return { num, den };
}

/** A fraction as a percentage with up to `digits` decimals, exact to the digit shown (truncated). */
export function percent(f: { num: bigint; den: bigint }, digits = 2) {
  const scaled = (f.num * 100n * 10n ** BigInt(digits)) / f.den;
  const s = scaled.toString().padStart(digits + 1, "0");
  const int = s.slice(0, s.length - digits);
  const frac = s.slice(s.length - digits).replace(/0+$/, "");
  const exact = (f.num * 100n * 10n ** BigInt(digits)) % f.den === 0n;
  return `${exact ? "" : "≈"}${int}${frac ? "." + frac : ""}%`;
}

export const chain = (g: Group, i: number) => {
  const out: number[] = [];
  for (let m = i; m >= 0; m = g.members[m]!.parent) out.unshift(m);
  return out;
};

/* ---------- Money ---------- */

const group3 = (s: string) => s.replace(/\B(?=(\d{3})+(?!\d))/g, ",");

/** USD cents to text: exact with cents, or short ($1.27bn, $412.3m, $86.4k). */
export function usd(cents: bigint | string, mode: "exact" | "short" = "short", sign = false): string {
  let c = typeof cents === "bigint" ? cents : BigInt(cents);
  const neg = c < 0n;
  if (neg) c = -c;
  const pre = neg ? "−" : sign ? "+" : "";
  if (mode === "exact") {
    const s = c.toString().padStart(3, "0");
    return `${pre}$${group3(s.slice(0, -2))}.${s.slice(-2)}`;
  }
  const dollars = Number(c) / 100;
  const [div, unit] = dollars >= 1e9 ? [1e9, "bn"] : dollars >= 1e6 ? [1e6, "m"] : dollars >= 1e3 ? [1e3, "k"] : [1, ""];
  const v = dollars / div;
  const text = unit ? v.toFixed(v >= 100 ? 0 : v >= 10 ? 1 : 2) : v.toFixed(2);
  return `${pre}$${text}${unit}`;
}

/** A local-currency mantissa with its own scale, grouped. */
export function local(m: bigint | string, scale: number) {
  let v = typeof m === "bigint" ? m : BigInt(m);
  const neg = v < 0n;
  if (neg) v = -v;
  const s = v.toString().padStart(scale + 1, "0");
  const int = group3(scale ? s.slice(0, -scale) : s);
  return (neg ? "−" : "") + int + (scale ? "." + s.slice(-scale) : "");
}

/** A rate held as USD per unit times 10^7. */
export const rate = (r: string | bigint) => {
  const v = Number(r) / 1e7;
  return v >= 1 ? v.toFixed(4) : v >= 0.01 ? v.toFixed(5) : v.toPrecision(3);
};

export const us = (micros: number) => (micros >= 1000 ? `${(micros / 1000).toFixed(micros >= 100_000 ? 0 : 1)} ms` : `${micros} µs`);

export const hue: Record<number, string> = {};
/** One color per currency, spread around the wheel; USD is the chapter's teal. */
export function ccyColour(i: number, alpha = 1) {
  if (i === 0) return `rgb(45 212 191 / ${alpha})`;
  const h = (i * 137.508 + 200) % 360;
  return `hsl(${h.toFixed(0)} 70% 64% / ${alpha})`;
}
