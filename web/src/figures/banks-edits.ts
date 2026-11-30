/**
 * Four faults, and the clean book, against three schedules. Each card is fa-statements' answer for one schedule under
 * one fault: a refusal from the statement layer, or the edit report with each edit as a beam that
 * tilts by the sign of its delta. Lines that differ from the clean book are listed even when every
 * edit passes. Op: `banks.edits` (evaluate, then evaluate_regulatory_edits), as known at filing.
 */
import { $, $$, esc } from "./lib";
import { ask, departure, failed, usd } from "./_banks-lib";

interface Row {
  id: string;
  kind: string;
  description: string;
  lhs: string;
  op: string;
  rhs: string;
  delta: string;
  passed: boolean;
  lhs_terms: { line: string; w: number }[];
  rhs_terms: { line: string; w: number }[];
}
interface Schedule {
  schedule: "RC" | "RI" | "HC";
  refused?: string;
  form?: string;
  form_at_quarter?: string;
  certificate?: string;
  rows?: Row[];
  lines?: { code: string; amount: string }[];
}

const NAMES = { RC: "FFIEC 041 · RC", RI: "FFIEC 041 · RI", HC: "FR Y-9C · HC, code-mapped" };

/** What a refusal means, in a line, from the crate's own message. */
function plain(message: string) {
  const identity = message.match(/identity `([^`]+)`.* is (-?\d+), not zero/);
  if (identity) return `The balance check comes to <b class="num">${usd(identity[2]!)}</b>, not zero. The schedule is not produced.`;
  const partition = message.match(/mapped more than once \[\("(\d+)", \[([^\]]+)\]/);
  if (partition) {
    const lines = partition[2]!.replaceAll('"', "").split(", ");
    return `Account <b>${partition[1]}</b> lands on ${lines.map((l) => `<b>${esc(l)}</b>`).join(" and ")}. Every leaf must land on exactly one line.`;
  }
  const attribute = message.match(/line `([^`]+)` requires missing Instrument\((\w+)\) attribute `([^`]+)`/);
  if (attribute) return `Line <b>${esc(attribute[1]!)}</b> declares an input from the ${esc(attribute[2]!)} instruments, <code>${esc(attribute[3]!)}</code>, and none was supplied.`;
  return "";
}

/** A beam on a pivot: level when the edit holds, tipped towards the heavier side when it fails. */
function beam(row: Row) {
  const d = BigInt(row.delta);
  const tilt = row.passed ? 0 : d > 0n ? -10 : 10;
  return `<svg viewBox="0 0 60 30" width="60" height="30" class="bk-beam ${row.passed ? "ok" : "no"}" aria-hidden="true"><path d="M30 18l-6 10h12z" class="bk-pivot"/><g style="transform:rotate(${tilt}deg);transform-origin:30px 17px" class="bk-beam-arm"><path d="M4 17H56"/><rect x="1" y="9" width="12" height="7" rx="1.5"/><rect x="47" y="9" width="12" height="7" rx="1.5"/></g></svg>`;
}

/** The edit's lines that the crate defines differently from the form. */
function flags(row: Row) {
  const codes = [...new Set([...row.lhs_terms, ...row.rhs_terms].map((t) => t.line))].filter((c) => departure(c));
  return codes.length ? `<p class="bk-e-flag">⚑ ${codes.map(esc).join(", ")} as the crate defines ${codes.length === 1 ? "it" : "them"}, not as the form does</p>` : "";
}

/** One side of an edit: `RCON2122 − RCON3123`. */
const side = (terms: { line: string; w: number }[]) =>
  terms.map((t, i) => `${i ? (t.w < 0 ? "− " : "+ ") : t.w < 0 ? "− " : ""}${esc(t.line)}`).join(" ");

export default async function (root: HTMLElement) {
  const grid = $(root, "[data-grid]");
  const say = $(root, "[data-say]");
  const buttons = $$<HTMLButtonElement>(root, "[data-break]");
  let token = 0;

  const show = async (brk: string) => {
    const mine = ++token;
    for (const b of buttons) b.setAttribute("aria-pressed", String(b.dataset.break === brk));
    root.classList.add("bk-busy");
    let clean, now;
    try {
      [clean, now] = await Promise.all([ask("banks.edits", { known: "filed" }), ask("banks.edits", { known: "filed", break: brk })]);
    } catch (e) {
      failed(grid, e);
      return;
    } finally {
      root.classList.remove("bk-busy");
    }
    if (mine !== token) return;
    const base = new Map<string, string>();
    for (const s of clean.schedules as Schedule[]) for (const l of s.lines ?? []) base.set(`${s.schedule}:${l.code}`, l.amount);
    const notes: string[] = [];
    grid.innerHTML = (now.schedules as Schedule[])
      .map((s) => {
        if (s.refused) {
          notes.push(`${s.schedule} refuses`);
          return `<article class="bk-card refused"><header><b>${NAMES[s.schedule]}</b><span class="bk-verdict no">Refused</span></header>
<p class="bk-plain">${plain(s.refused)}</p><p class="bk-msg"><span class="micro">fa-statements says</span>${esc(s.refused)}</p><p class="bk-after">The edits never run: there is no schedule to check.</p></article>`;
        }
        const rows = s.rows ?? [];
        const bad = rows.filter((r) => !r.passed);
        const moved = (s.lines ?? [])
          .map((l) => ({ code: l.code, amount: BigInt(l.amount), was: BigInt(base.get(`${s.schedule}:${l.code}`) ?? l.amount) }))
          .filter((l) => l.amount !== l.was && !l.code.includes("check"));
        if (bad.length) notes.push(`${s.schedule}: ${bad.map((b) => `${b.id} fails by ${usd(b.delta, true)}`).join(", ")}`);
        else if (moved.length) {
          const last = moved.at(-1)!;
          notes.push(`${s.schedule} passes ${rows.length === 2 ? "both" : `all ${rows.length}`} of its edits while ${last.code} is off by ${usd(last.amount - last.was, true)}`);
        } else notes.push(`${s.schedule} comes out as filed`);
        return `<article class="bk-card${bad.length ? " failing" : moved.length ? " quiet" : ""}"><header><b>${NAMES[s.schedule]}</b><span class="bk-verdict ${bad.length ? "no" : "ok"}">${bad.length ? `${bad.length} of ${rows.length} ${bad.length === 1 ? "edit fails" : "edits fail"}` : `${rows.length} of ${rows.length} pass`}</span></header>
<ol class="bk-edits">${rows
          .map(
            (r) => `<li class="${r.passed ? "ok" : "no"}">${beam(r)}<div><p><b>${esc(r.id.replace(/^(FFIEC041|FRY9C)-/, ""))}</b> <span class="bk-kind">${esc(r.kind)}</span></p><p class="bk-eq num">${side(r.lhs_terms)} ${esc(r.op)} ${side(r.rhs_terms)}</p><p class="bk-vals num">${usd(r.lhs)} ${esc(r.op)} ${usd(r.rhs)}</p>${r.passed ? "" : `<p class="bk-delta num">Δ ${usd(r.delta, true)}</p>`}${flags(r)}</div></li>`,
          )
          .join("")}</ol>
${moved.length ? `<div class="bk-moved"><p class="micro">${bad.length ? "Lines that differ from the book" : "Every edit passes. These lines are wrong:"}</p><ul>${moved
          .map((l) => `<li><b>${esc(l.code)}</b> <span class="num">${usd(l.amount)}</span> <span class="num ${l.amount > l.was ? "bk-up" : "bk-down"}">${usd(l.amount - l.was, true)}</span></li>`)
          .join("")}</ul></div>` : ""}
<p class="bk-cert">${esc(s.form_at_quarter ?? "")} · certificate <code>${esc((s.certificate ?? "").slice(0, 16))}</code></p></article>`;
      })
      .join("");
    say.innerHTML =
      brk === "none"
        ? "As filed, all three schedules come out and all eight edits pass. Pick a fault."
        : `${notes.map((n) => esc(n)).join(". ")}.`;
  };

  root.addEventListener("click", (event) => {
    const b = (event.target as Element).closest<HTMLButtonElement>("[data-break]");
    if (b) void show(b.dataset.break!);
  });
  await show("none");
}
