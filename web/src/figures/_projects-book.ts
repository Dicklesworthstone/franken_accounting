/**
 * Chapter 09's shared book: one run of `projects.book` (the Brenmarra project on the reference
 * oracle, its statements from fa-statements), cached per request so the chapter's figures share it.
 */
import { call, money, type Reply } from "../client/engine";

export interface Line {
  code: string;
  account: string;
  name: string;
  afe: string;
  opened?: number;
}
export interface Month {
  label: string;
  end: string;
  entries: number;
  actual: string[];
  committed: string[];
  spent: string;
  open: string;
  eac: string;
  contingency: string;
  unfunded: string;
  idc: string;
}
export interface Pkg {
  id: string;
  name: string;
  wbs: string;
  account: string;
  estimate: string;
  value: string;
  award: number;
  known: number;
  retention: boolean;
  refused: boolean;
  milestones: boolean;
  accrued?: boolean;
  posted: string;
  released: string;
  events: [number, string][];
}
export interface Refusal {
  month: number;
  key: string;
  member: number | null;
  code: string;
  account: string;
  admissible: string;
  requested: string;
}
export interface CertLeg {
  ordinal: number;
  side: "D" | "C";
  account: string;
  held: string;
  /** The exact share is floor + remainder / the hold's per-side total. */
  floor: string;
  remainder: string;
  posted: string;
  released: string;
  increment: number;
}
export interface Cert {
  pkg: string;
  name: string;
  event: number;
  month: number;
  rate: string;
  /** The hold's per-side total, and the one target both sides post. */
  common: string;
  target: string;
  legs: CertLeg[];
}
export interface Component {
  account: string;
  name: string;
  wbs: string;
  direct: string;
  owners: string;
  idc: string;
  cost: string;
  life: number | null;
}
export interface RollForward {
  fy: number;
  ok: boolean;
  error?: string;
  digest?: string;
  bytes?: number;
  movements?: number;
  buckets?: { class: number; reason: string }[];
  rows?: { account: string; name: string; opening: string; closing: string; net: string; activity: string[] }[];
}
export interface Book extends Reply {
  afe: string;
  co: string;
  wbs: Line[];
  months: Month[];
  ledger_cost: string;
  package_cost: string;
  agrees: boolean;
  packages: Pkg[];
  refusals: Refusal[];
  certs: Cert[];
  register: Component[];
  reserve_t: number;
  mined_2027: string[];
  stats: { entries: number; holds: number; resolutions: number; originals: number; adjusting: number; refused: number; transfer: number };
  rollforward: RollForward[];
  balance_sheet: {
    definition: string;
    digest: string;
    lines: { code: string; label: string; amounts: string[] }[];
    assets: { account: string; name: string; amounts: string[] }[];
  };
}

export interface BookOptions {
  /** The change order's amount, a USD mantissa. */
  co?: string;
  /** Whether the controller may open a supplementary AFE line from contingency. */
  supplement?: boolean;
  /** An entry key to leave out of the lead schedules. */
  omit?: string;
}

const cache = new Map<string, Promise<Book>>();
export function book(options: BookOptions = {}): Promise<Book> {
  const key = JSON.stringify(options);
  if (!cache.has(key)) {
    const p = call("projects.book", options as Record<string, unknown>).then((r) => {
      if (!r.ok) throw Error(r.error ?? "projects.book failed");
      return r as Book;
    });
    p.catch(() => cache.delete(key));
    cache.set(key, p);
    if (cache.size > 24) cache.delete(cache.keys().next().value!);
  }
  return cache.get(key)!;
}

/** The default change order: 21,750,000.00 USD. */
export const CO_DEFAULT = "2175000000";
/** Month 0 is January of this year. */
export const START = 2025;

/** Exact dollars and cents. */
export const usd = (m: string | bigint) => money(m);
/** For drawing only: a mantissa in cents as a float of dollars. */
export const dollars = (m: string | bigint) => Number(m) / 100;
/** 1,130.0M, 55.6M, 412.5K: exact amounts are always one click or one row away. */
export function short(m: string | bigint, digits = 1) {
  const v = dollars(m);
  const a = Math.abs(v);
  const s = a >= 1e9 ? `${(a / 1e9).toFixed(2)}B` : a >= 1e6 ? `${(a / 1e6).toFixed(digits)}M` : a >= 1e3 ? `${(a / 1e3).toFixed(digits)}K` : a.toFixed(2);
  return (v < 0 ? "−" : "") + s;
}
export const big = (m: string) => BigInt(m);
export const sum = (list: string[]) => list.reduce((n, v) => n + BigInt(v), 0n);

/** The month index's label, January 2025 being month 0. */
export function monthLabel(m: number) {
  const names = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
  return `${names[m % 12]} ${START + Math.floor(m / 12)}`;
}

/** Colours for the WBS lines, in budget order; the supplementary line takes grinding's colour. */
export const WBS_COLOURS: Record<string, string> = {
  "100": "#94a3b8",
  "200": "#60a5fa",
  "300": "#a3e635",
  "300S": "#d9f99d",
  "400": "#2dd4bf",
  "500": "#f5c04a",
  "600": "#a78bfa",
  "700": "#f472b6",
  "800": "#ff7a59",
  "900": "#fb7185",
};
