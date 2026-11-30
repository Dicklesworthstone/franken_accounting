/**
 * A stored balance table beside a fold of the journal. The stored side can be edited, and drifts
 * silently; the fold has nothing to edit and is recomputed by the oracle at any effective date.
 */
import { money } from "../client/engine";
import { accounts, replay, seed, type Run } from "./book";
import { $, $$, esc, range } from "./lib";

const DAY0 = Date.UTC(2026, 0, 1);
const iso = (i: number) => new Date(DAY0 + i * 86400000).toISOString().slice(0, 10);
const nice = (i: number) => new Date(DAY0 + i * 86400000).toLocaleDateString("en-GB", { day: "numeric", month: "short", year: "numeric", timeZone: "UTC" });

export default async function (root: HTMLElement) {
  const stored = $(root, "[data-stored]");
  const folded = $(root, "[data-folded]");
  const storedSay = $(root, "[data-stored-say]");
  const foldedSay = $(root, "[data-folded-say]");
  const verifySay = $(root, "[data-verify-say]");
  const journalEl = $(root, "[data-journal]");
  const days = Array.from({ length: 90 }, (_, i) => iso(i));
  const run: Run & { asof?: Run["tb"][] } = await replay(seed, { asof: days });
  const leaves = accounts.filter((a) => a.leaf !== false && a.unit === 0);
  const signed = (tb: Run["tb"], code: string) => {
    const row = tb.find((r) => r.account === code);
    const net = row ? BigInt(row.debits) - BigInt(row.credits) : 0n;
    return accounts.find((a) => a.code === code)?.normal === "C" ? -net : net;
  };
  const latest = run.asof![89]!;
  const store = new Map(leaves.map((a) => [a.code, signed(latest, a.code)]));
  const edited = new Set<string>();
  let at = 89;
  let focus = "";

  const drawStored = (verdict?: Map<string, boolean>) => {
    stored.innerHTML = `<thead><tr><th>Account</th><th class="r">Balance</th><th></th></tr></thead><tbody>${leaves
      .map((a) => {
        const v = verdict?.get(a.code);
        return `<tr class="${edited.has(a.code) ? "edited" : ""} ${v === false ? "mismatch" : v === true ? "match" : ""}"><td>${a.code} ${esc(a.name)}</td><td class="r num">${money(store.get(a.code)!)}</td><td class="nudge"><button type="button" data-nudge="${a.code}" data-by="-10000" aria-label="Lower ${esc(a.name)} by 100">−</button><button type="button" data-nudge="${a.code}" data-by="10000" aria-label="Raise ${esc(a.name)} by 100">+</button></td></tr>`;
      })
      .join("")}</tbody>`;
    const sum = (normal: "D" | "C") =>
      leaves.filter((a) => a.normal === normal).reduce((n, a) => n + store.get(a.code)!, 0n);
    const drift = sum("D") - sum("C");
    storedSay.innerHTML = edited.size
      ? `${edited.size} row${edited.size > 1 ? "s" : ""} changed. ${drift === 0n ? "The table still balances, so a trial balance check passes." : `The table is now off by ${money(drift < 0n ? -drift : drift)}, and nothing says which row moved.`}`
      : "Each row is a number someone, or something, can change.";
  };

  const drawFolded = () => {
    const tb = run.asof![at]!;
    folded.innerHTML = `<thead><tr><th>Account</th><th class="r">Fold through ${esc(nice(at).replace(" 2026", ""))}</th></tr></thead><tbody>${leaves
      .map((a) => `<tr data-explain="${a.code}" class="${focus === a.code ? "on" : ""}" tabindex="0"><td>${a.code} ${esc(a.name)}</td><td class="r num">${money(signed(tb, a.code))}</td></tr>`)
      .join("")}</tbody>`;
    const live = run.journal.filter((e) => e.date <= days[at]!).length;
    foldedSay.innerHTML = `Nothing to edit. Each row is folded from ${live} of ${run.journal.length} journal entries effective through ${esc(nice(at))}. Select a row to see its entries.`;
    journalEl.innerHTML = `<p class="micro">The journal · newest last</p><ol>${run.journal
      .map((e) => {
        const touches = !focus || e.legs.some((l) => l.account === focus);
        const live = e.date <= days[at]!;
        return `<li class="${live ? "" : "later"} ${touches ? "" : "dim"}"><span class="num">#${e.index + 1} · ${e.date.slice(5)}</span>${e.legs
          .map((l) => `<i class="${l.side === "D" ? "dr" : "cr"} ${focus && l.account === focus ? "hit" : ""}">${l.side} ${l.account} ${money(l.m)}</i>`)
          .join("")}</li>`;
      })
      .join("")}</ol>`;
  };

  root.addEventListener("click", (event) => {
    const nudge = (event.target as Element).closest<HTMLButtonElement>("[data-nudge]");
    if (nudge) {
      const code = nudge.dataset.nudge!;
      store.set(code, store.get(code)! + BigInt(nudge.dataset.by!));
      edited.add(code);
      verifySay.textContent = "Refold the journal and compare";
      drawStored();
      return;
    }
    const row = (event.target as Element).closest<HTMLElement>("[data-explain]");
    if (row) {
      focus = focus === row.dataset.explain ? "" : row.dataset.explain!;
      drawFolded();
    }
  });
  root.addEventListener("keydown", (event) => {
    const row = (event.target as Element).closest<HTMLElement>("[data-explain]");
    if (!row || (event.key !== "Enter" && event.key !== " ")) return;
    event.preventDefault();
    focus = focus === row.dataset.explain ? "" : row.dataset.explain!;
    drawFolded();
    $<HTMLElement>(root, `[data-explain="${row.dataset.explain}"]`).focus();
  });
  $(root, "[data-verify]").addEventListener("click", async () => {
    const fresh = await replay(seed, { asof: [days[89]!] });
    const tb = (fresh as Run & { asof: Run["tb"][] }).asof[0]!;
    const verdict = new Map(leaves.map((a) => [a.code, signed(tb, a.code) === store.get(a.code)]));
    const bad = [...verdict.values()].filter((v) => !v).length;
    drawStored(verdict);
    verifySay.innerHTML = bad
      ? `<b class="no-text">${bad} of ${leaves.length} disagree</b> with a fold of ${fresh.journal.length} entries (${fresh.ms.toFixed(1)} ms). Those are the rows that were changed.`
      : `<b class="ok-text">All ${leaves.length} agree</b> with a fold of ${fresh.journal.length} entries (${fresh.ms.toFixed(1)} ms).`;
  });
  range(root, "asof", (v) => nice(v), (v) => {
    at = v;
    drawFolded();
  });
  drawStored();
  drawFolded();
}
