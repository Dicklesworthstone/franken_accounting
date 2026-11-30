/**
 * Write an entry and post it. Amounts are parsed by fa-money's own parser; the proposal is replayed
 * through the oracle after the book's history and every entry this reader has already posted.
 */
import { call, money } from "../client/engine";
import { fill, refusalValues, replay, seed, totals, type LegSpec, type RefusalRow, type Run, type Step } from "./book";
import { $, $$, embedded, esc, toggle } from "./lib";

interface Parsed {
  text: string;
  ok: boolean;
  m?: string;
  unit?: number;
  error?: string;
}

const UNITS: Record<number, [string, number]> = { 0: ["USD", 2], 1: ["EUR", 2], 3: ["JPY", 0] };

/** Pretty JSON with the keys and values coloured the way the page colours them. */
function show(obj: Record<string, unknown>) {
  const rows = Object.entries(obj).map(([k, v]) => {
    const value =
      typeof v === "string"
        ? `<span class="s">"${esc(v)}"</span>`
        : typeof v === "boolean"
          ? `<span class="b">${v}</span>`
          : typeof v === "number"
            ? `<span class="n">${v}</span>`
            : `<span class="s">${esc(JSON.stringify(v))}</span>`;
    return `  <span class="k">"${esc(k)}"</span>: ${value}`;
  });
  return `{\n${rows.join(",\n")}\n}`;
}

export default async function (root: HTMLElement) {
  const refusals = embedded<Record<string, RefusalRow>>(document, "refusals");
  const legs = $(root, "[data-legs]");
  const out = $(root, "[data-out]");
  const log = $(root, "[data-log]");
  const sums = $(root, "[data-sums]");
  const date = $<HTMLSelectElement>(root, "[data-date]");
  const key = $<HTMLInputElement>(root, "[data-key]");
  const template = legs.firstElementChild!.cloneNode(true) as HTMLElement;
  const soft = toggle(root, "softclosed", () => undefined);
  let accepted: Step[] = [];
  let lastRun: Run | undefined;
  let sumSeq = 0;
  let busy = false;

  const read = async () => {
    const rows = $$(legs, "[data-leg]");
    const texts = rows.map((r) => `${$<HTMLInputElement>(r, "[data-amount]").value.trim().replaceAll(",", "")} ${$<HTMLSelectElement>(r, "[data-unit]").value}`);
    const reply = await call("parse", { texts });
    const parsed = reply.amounts as Parsed[];
    return rows.map((r, i) => ({
      row: r,
      side: ($(r, '[aria-pressed="true"]').dataset.side ?? "D") as "D" | "C",
      account: $<HTMLSelectElement>(r, "[data-account]").value,
      parsed: parsed[i]!,
    }));
  };

  const updateSums = async () => {
    const mine = ++sumSeq;
    const list = await read();
    if (mine !== sumSeq) return list;
    const by = new Map<number, { dr: bigint; cr: bigint }>();
    let bad = "";
    for (const l of list) {
      l.row.classList.toggle("bad", !l.parsed.ok);
      if (!l.parsed.ok) {
        bad ||= `${l.parsed.text}: ${l.parsed.error}`;
        continue;
      }
      const t = by.get(l.parsed.unit!) ?? { dr: 0n, cr: 0n };
      if (l.side === "D") t.dr += BigInt(l.parsed.m!);
      else t.cr += BigInt(l.parsed.m!);
      by.set(l.parsed.unit!, t);
    }
    sums.innerHTML =
      [...by]
        .map(([u, t]) => {
          const [code, scale] = UNITS[u] ?? [String(u), 2];
          const ok = t.dr === t.cr;
          // Only each unit's balance, summed by the page; every other law is the kernel's to judge.
          return `<span class="${ok ? "" : "no-text"}">${code}: Dr ${money(t.dr, scale)} ${ok ? "=" : "≠"} Cr ${money(t.cr, scale)}${ok ? "" : ` · off by ${money(t.dr > t.cr ? t.dr - t.cr : t.cr - t.dr, scale)}`}</span>`;
        })
        .join("") + (bad ? `<span class="no-text">fa-money: ${esc(bad)}</span>` : "");
    return list;
  };

  const postIt = async () => {
    const list = await updateSums();
    const broken = list.find((l) => !l.parsed.ok);
    if (broken) {
      out.innerHTML = show({
        verdict: "refused before posting",
        from: "fa-money Amount::parse",
        text: broken.parsed.text,
        error: broken.parsed.error ?? "",
        fix: "write the amount at the unit's scale, or name a rounding law explicitly",
      });
      return;
    }
    const legSpecs: LegSpec[] = list.map((l) => ({ side: l.side, account: l.account, m: l.parsed.m!, unit: l.parsed.unit }));
    const step: Step = {
      t: "post",
      date: date.value,
      key: key.value,
      legs: legSpecs,
      ops: soft.on ? ["post", "post_softclosed"] : ["post"],
    };
    const run = await replay([...seed, ...accepted, step]);
    const v = run.steps.at(-1)!;
    // Per-unit gap for the balance law's fix.
    const values = refusalValues(step, lastRun ?? run);
    for (const [u] of Object.entries(UNITS)) {
      const mine = legSpecs.filter((l) => String(l.unit) === u);
      const dr = mine.filter((l) => l.side === "D").reduce((n, l) => n + BigInt(l.m), 0n);
      const cr = mine.filter((l) => l.side === "C").reduce((n, l) => n + BigInt(l.m), 0n);
      if (dr !== cr) {
        values.side = dr > cr ? "credit" : "debit";
        values.gap = `${money(dr > cr ? dr - cr : cr - dr, UNITS[Number(u)]![1])} ${UNITS[Number(u)]![0]}`;
        break;
      }
    }
    lastRun = run;
    const item = document.createElement("li");
    if (v.verdict === "posted" || v.verdict === "recorded") {
      if (v.verdict === "posted") accepted.push(step);
      const t = totals(run.tb);
      out.innerHTML = show(
        v.verdict === "posted"
          ? {
              verdict: "posted",
              entry: `#${(v.index ?? 0) + 1}`,
              period: v.period ?? "",
              legs: legSpecs.length,
              book_debits: money(t.dr),
              book_credits: money(t.cr),
              balanced: t.dr === t.cr,
            }
          : { verdict: "recorded", entry: `#${(v.index ?? 0) + 1}`, note: "identical retry: the entry already written, nothing new" },
      );
      out.className = "well refusal ok";
      item.innerHTML = `<b class="ok-text">${v.verdict === "posted" ? "Posted" : "Recorded"} #${(v.index ?? 0) + 1}</b> <span>${esc(key.value)} · ${esc(date.value)}</span>`;
      // A fresh key for the next one, so a second post is a new entry unless the reader means a retry.
      if (v.verdict === "posted") key.value = key.value.replace(/(\d+)$/, (d) => String(Number(d) + 1));
    } else {
      const r = refusals[v.code ?? ""];
      out.innerHTML = show({
        verdict: "refused",
        code: v.code ?? "",
        name: r?.name ?? "",
        exit: r?.exit ?? "refusal",
        why: r ? fill(r.cite, values) : "",
        fix: r ? fill(r.fix, values) : "",
        nothing_written: true,
      });
      out.className = "well refusal no";
      item.innerHTML = `<b class="no-text">${esc(v.code ?? "")}</b> <span>${esc(r?.name ?? "")}</span>`;
    }
    log.prepend(item);
    while (log.children.length > 6) log.lastElementChild!.remove();
  };

  legs.addEventListener("click", (event) => {
    const target = event.target as HTMLElement;
    const side = target.closest<HTMLButtonElement>("[data-side]");
    if (side) {
      for (const b of $$(side.parentElement!, "button")) b.setAttribute("aria-pressed", String(b === side));
      void updateSums();
    }
    if (target.closest("[data-remove]") && legs.children.length > 1) {
      target.closest("[data-leg]")!.remove();
      void updateSums();
    }
  });
  legs.addEventListener("input", () => void updateSums());
  legs.addEventListener("change", () => void updateSums());
  $(root, "[data-add]").addEventListener("click", () => {
    const row = template.cloneNode(true) as HTMLElement;
    $<HTMLInputElement>(row, "[data-amount]").value = "0.00";
    legs.append(row);
    void updateSums();
  });
  $(root, "[data-post]").addEventListener("click", async () => {
    if (busy) return;
    busy = true;
    try {
      await postIt();
    } catch (error) {
      out.textContent = `The engine did not answer: ${String(error)}`;
    } finally {
      busy = false;
    }
  });
  $(root, "[data-reset]").addEventListener("click", () => {
    accepted = [];
    log.innerHTML = "";
    out.textContent = "{ }";
    out.className = "well refusal";
    key.value = "inv-10442";
    date.value = "2026-03-14";
    legs.replaceChildren(template.cloneNode(true), template.cloneNode(true));
    const [a, b] = $$(legs, "[data-leg]");
    $<HTMLSelectElement>(a!, "[data-account]").value = "1200";
    $<HTMLSelectElement>(b!, "[data-account]").value = "4000";
    for (const btn of $$(b!, "[data-side]")) btn.setAttribute("aria-pressed", String(btn.dataset.side === "C"));
    void updateSums();
  });
  await updateSums();
}
