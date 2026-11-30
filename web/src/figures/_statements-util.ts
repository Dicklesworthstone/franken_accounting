/** Shared pieces for chapter 04's figures: one engine call at a time, exact money, statement tables. */
import { call, money, type Reply } from "../client/engine";
import { esc } from "./lib";

/** Dollars and cents from a mantissa in cents, with the page's minus sign. */
export const usd = (cents: string | bigint, sign = false) => money(cents, 2, { sign });
/** Whole thousands or millions, as a presented line shows them. */
export const whole = (n: string | bigint) => money(n, 0);
export const big = (s: string | undefined) => BigInt(s ?? "0");
/** For drawing only: dollars as a float. Text always comes from `usd`. */
export const dollars = (cents: string | bigint) => Number(cents) / 100;

/**
 * Runs `op` with the latest request only: a request made while one is running replaces any
 * that is waiting, and a reply that is no longer the latest is dropped.
 */
export function latest(op: string, apply: (r: Reply, request: Record<string, unknown>) => void, fail?: (message: string) => void) {
  let running = false;
  let waiting: Record<string, unknown> | null = null;
  let token = 0;
  const go = async (request: Record<string, unknown>) => {
    running = true;
    const mine = ++token;
    try {
      const r = await call(op, request);
      if (mine === token && !waiting) {
        if (r.ok) apply(r, request);
        else fail?.(r.error ?? "The engine refused the request.");
      }
    } catch (error) {
      fail?.(String(error));
    } finally {
      running = false;
      if (waiting) {
        const next = waiting;
        waiting = null;
        void go(next);
      }
    }
  };
  return (request: Record<string, unknown>) => {
    if (running) waiting = request;
    else void go(request);
  };
}

export function debounce<A extends unknown[]>(fn: (...a: A) => void, ms: number) {
  let t = 0;
  return (...a: A) => {
    clearTimeout(t);
    t = window.setTimeout(() => fn(...a), ms);
  };
}

/** `2026-02-26` as `26 Feb 2026`. */
const MONTHS = "Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split(" ");
export const day = (iso: string) => {
  const [y, m, d] = iso.split("-");
  return `${Number(d)} ${MONTHS[Number(m) - 1]} ${y}`;
};
export const seq = (n: number) => n.toLocaleString("en-US");

export interface DefLine {
  code: string;
  label: string;
  src: "accounts" | "formula";
  expr?: string;
  sign?: "debit" | "credit";
  add?: string[];
  sub?: string[];
  footing: "none" | "single" | "double";
}
export interface Definition {
  name: string;
  title: string;
  version: number;
  kind: string;
  digest: string;
  bytes: number;
  check_lines: string[];
  lines: DefLine[];
}
export interface Evaluated extends Definition {
  page_hash: string;
  mapped: number;
  columns: { label: string; from: string | null; through: string }[];
  values: { code: string; amounts: string[] }[];
}

/** A statement table: one row per definition line, footing rules as the crate's Markdown IR draws them. */
export function statementRows(
  def: { lines: DefLine[]; check_lines: string[] },
  values: Map<string, string[]>,
  columns: number,
  opts: { pick?: boolean; selected?: [string, number] | null; cell?: (code: string, col: number, amount: string) => string } = {},
) {
  return def.lines
    .map((l) => {
      const amounts = values.get(l.code) ?? [];
      const check = def.check_lines.includes(l.code);
      const cls = [`st-row`, l.src === "formula" ? "st-total" : "st-acct", `st-f-${l.footing}`, check ? "st-check" : ""].join(" ");
      const cells = Array.from({ length: columns }, (_, c) => {
        const a = amounts[c] ?? "0";
        const on = opts.selected && opts.selected[0] === l.code && opts.selected[1] === c ? " st-on" : "";
        const neg = a.startsWith("-") ? " st-neg" : "";
        const inner = opts.cell ? opts.cell(l.code, c, a) : esc(usd(a));
        return opts.pick
          ? `<td class="st-amt${neg}${on}"><button type="button" data-line="${l.code}" data-col="${c}" aria-label="${esc(l.label)}, column ${c + 1}: ${esc(usd(a))}. Explain it">${inner}</button></td>`
          : `<td class="st-amt${neg}">${inner}</td>`;
      }).join("");
      return `<tr class="${cls}" data-row="${l.code}"><th scope="row">${esc(l.label)}</th>${cells}</tr>`;
    })
    .join("");
}

export const valueMap = (values: { code: string; amounts: string[] }[]) => new Map(values.map((v) => [v.code, v.amounts]));

/** A refusal box with the crate's own message. */
export const refusal = (title: string, message: string, extra = "") =>
  `<div class="st-refused" role="status"><b>${esc(title)}</b><p>${esc(message)}</p>${extra}</div>`;
