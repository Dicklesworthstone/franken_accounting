/**
 * Shared pieces for chapter 08's figures: one cached call per distinct engine request, amounts in
 * the page's style, and the bank's account groups. Every figure asks the chapter's engine module
 * (web/engine/src/banks.rs), which regenerates the synthetic bank on each call and runs the
 * production crates over it.
 */
import { call, money, type Reply } from "../client/engine";

const cache = new Map<string, Promise<Reply>>();

/** One engine request, made once per page: the same request returns the same promise. */
export function ask(op: string, request: Record<string, unknown> = {}): Promise<Reply> {
  const key = op + JSON.stringify(request);
  let p = cache.get(key);
  if (!p) {
    p = call(op, request).then((r) => {
      if (!r.ok) throw Error(r.error ?? `${op} failed`);
      return r;
    });
    p.catch(() => cache.delete(key));
    cache.set(key, p);
  }
  return p;
}

/** Cents as dollars and cents. */
export const usd = (m: string | bigint, sign = false) => money(m, 2, { sign });

/** Cents as a short figure: $50.9B, $446.6M, $3.9M, $91,000. */
export function short(m: string | bigint | number) {
  const v = Number(typeof m === "number" ? m : BigInt(m)) / 100;
  const a = Math.abs(v);
  const s = v < 0 ? "−" : "";
  if (a >= 1e9) return `${s}$${(a / 1e9).toFixed(a >= 1e10 ? 1 : 2)}B`;
  if (a >= 1e6) return `${s}$${(a / 1e6).toFixed(a >= 1e8 ? 0 : 1)}M`;
  if (a >= 1e3) return `${s}$${Math.round(a / 1e3).toLocaleString("en-US")}K`;
  return `${s}$${a.toFixed(0)}`;
}

/** Thousands of dollars, as a filer keys them. */
export const thousands = (m: string | bigint) => money(m, 0);

export const abs = (v: bigint) => (v < 0n ? -v : v);
export const big = (s: string | bigint) => (typeof s === "bigint" ? s : BigInt(s));
export const num = (s: string | bigint) => Number(big(s));

const DAY = 86400000;
export const dayIndex = (iso: string, from = "2026-01-01") => Math.round((Date.parse(iso) - Date.parse(from)) / DAY);
export const isoOf = (i: number, from = "2026-01-01") => new Date(Date.parse(from) + i * DAY).toISOString().slice(0, 10);
/** 2026-05-14 as May 14. */
export const nice = (iso: string, weekday = false) =>
  new Date(iso + "T00:00:00Z").toLocaleDateString("en-US", {
    month: "short",
    day: "numeric",
    timeZone: "UTC",
    ...(weekday ? { weekday: "short" } : {}),
  });

/** Which colour an account takes in the figures: by what it is on the balance sheet. */
export const GROUPS: { key: string; label: string; colour: string; test: (code: string) => boolean }[] = [
  { key: "cash", label: "Cash", colour: "#7dd3fc", test: (c) => c.startsWith("11") },
  { key: "sec", label: "Securities", colour: "#a78bfa", test: (c) => c.startsWith("12") },
  { key: "ff", label: "Fed funds, repos", colour: "#93c5fd", test: (c) => c.startsWith("13") },
  { key: "loans", label: "Loans", colour: "#4cc9f0", test: (c) => c.startsWith("14") && c !== "1430" },
  { key: "acl", label: "Allowance", colour: "#fb7185", test: (c) => c === "1430" },
  { key: "oth", label: "Other assets", colour: "#64748b", test: (c) => /^1[5-9]/.test(c) },
  { key: "dep", label: "Deposits", colour: "#f5c04a", test: (c) => c.startsWith("21") },
  { key: "bor", label: "Borrowings", colour: "#fb923c", test: (c) => /^2[2-5]/.test(c) },
  { key: "oliab", label: "Other liabilities", colour: "#a16207", test: (c) => c.startsWith("26") },
  { key: "eq", label: "Equity", colour: "#e879f9", test: (c) => c.startsWith("3") },
  { key: "rev", label: "Revenue", colour: "#4ade80", test: (c) => c.startsWith("4") },
  { key: "exp", label: "Expense", colour: "#ff7a59", test: (c) => c.startsWith("5") },
];
export const groupOf = (code: string) => GROUPS.find((g) => g.test(code)) ?? GROUPS[5]!;

/** The chart's names carry their RC line in brackets; the figures show the name alone. */
export const bare = (name: string) => name.replace(/\s*\((?:RC|RI)[^)]*\)\s*$/, "");

export const SVGNS = "http://www.w3.org/2000/svg";

/** Writes a message into a figure when the engine cannot answer. */
export function failed(el: Element, error: unknown) {
  el.innerHTML = `<p class="bk-fail">The engine did not answer: ${String((error as Error)?.message ?? error).replaceAll("<", "&lt;")}</p>`;
}

/**
 * Where the crate's 2026Q1 definitions depart from the public forms. `label` stands in for the
 * crate's label when that label misdescribes what the line holds, `flag` is the short note on the
 * row, and `note` is the drill panel's paragraph. The codes and item numbers are the forms' own.
 */
export interface Departure {
  label?: string;
  flag: string;
  note: string;
}
const DEPARTS: Record<string, Departure> = {
  RCON2122: {
    label: "Loans and leases, held for sale and for investment",
    flag: "form: an RC-C total; RC reports 5369 and B528",
    note: "On the form, RCON2122 is the Schedule RC-C total. Schedule RC reports loans held for sale as item 4.a (RCON5369) and loans held for investment as item 4.b (RCONB528). The crate’s definition has neither line and puts both under 2122.",
  },
  RCONB529: {
    label: "Loans and leases, net of the allowance",
    flag: "form: B528 less 3123; here it includes held for sale",
    note: "On the form, item 4.d (RCONB529) is loans held for investment less the allowance. The crate computes RCON2122 less RCON3123, so its B529 also holds the loans held for sale in account 1410. Total assets are the same either way, because the form adds RCON5369 separately.",
  },
  RCON2145: {
    label: "All other assets",
    flag: "form: premises and fixed assets; other assets are 2160",
    note: "On the form, RCON2145 is premises and fixed assets (item 6), and other assets are RCON2160 (item 11). Fed funds sold, resale agreements, trading assets, other real estate and intangibles are items of their own. The crate’s definition puts every remaining asset account under 2145.",
  },
  RCON2930: {
    label: "All other liabilities",
    flag: "form: other liabilities only; subordinated notes are 3200",
    note: "On the form, RCON2930 is other liabilities (item 20). Fed funds purchased, repurchase agreements, trading liabilities and subordinated notes (RCON3200) are items of their own. The crate’s definition puts every liability other than deposits and other borrowed money under 2930.",
  },
  RCON3632: {
    label: "Retained earnings, with AOCI",
    flag: "form: retained earnings; AOCI is B530",
    note: "On the form, RCON3632 is retained earnings (item 26.a), which includes the year’s income so far, and accumulated other comprehensive income is item 26.b (RCONB530). The crate’s definition puts AOCI (account 3500) under 3632 as well.",
  },
  RIAD4065: {
    flag: "form: B488, B489 and 4060; 4065 is another item",
    note: "On the form, interest and dividend income on securities is item 1.d, reported as RIADB488, RIADB489 and RIAD4060. RIAD4065 is a different item. The crate’s definition files securities income under 4065.",
  },
};
const HC_DEPOSITS: Departure = {
  flag: "not a Y-9C code; HC deposits are BHDM and BHFN items",
  note: "BHCK2200 is not an FR Y-9C item. The Y-9C reports deposits as BHDM6631 and BHDM6636 (domestic offices) and BHFN6631 and BHFN6636 (foreign offices).",
};
/** The crate builds HC from its RC definition by swapping the code prefix. */
export const HC_NOTE =
  "Code-mapped illustration. The crate builds HC by copying its Schedule RC definition and replacing each RCON prefix with BHCK, so the amounts are RC’s and some codes, BHCK2200 among them, are not FR Y-9C items. A holding company’s HC consolidates the parent and its nonbank subsidiaries; this page has the bank’s books only.";

export function departure(code: string): Departure | undefined {
  if (code === "BHCK2200") return HC_DEPOSITS;
  if (code.startsWith("BHCK")) {
    const d = DEPARTS[`RCON${code.slice(4)}`];
    return d && { ...d, note: `Copied from the RC definition. ${d.note}` };
  }
  return DEPARTS[code];
}
