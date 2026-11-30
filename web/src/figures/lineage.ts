/**
 * Correcting a miscoded invoice without editing it. Each move is judged by fa-palimpsest's
 * production laws over entries sealed by fa-model: a Replacement posts only paired with the
 * exact Reversal of its target in one commit, a target is reversed once, and a
 * Reclassification moves no more than its target has left. The books are then read back with
 * `explain_lineage` as known at every commit: as originally posted, and as currently stated.
 */
import { call, money } from "../client/engine";
import { catalog } from "./book";
import { $, $$, esc } from "./lib";

interface LegIn {
  side: "D" | "C";
  account: string;
  m: string;
}
interface Move {
  kind: "reverse" | "replace" | "replace_alone" | "reclassify";
  target: number;
  date: string;
  key: string;
  reason: number;
  description: string;
  legs?: LegIn[];
  reversal_legs?: LegIn[];
}
interface ChainEntry {
  at: number;
  vid: string;
  digest: string;
  proposal: string;
  class: string;
  date: string;
  commit: number;
  live: boolean;
  reverses_reversal: boolean;
  legs: LegIn[];
  edges: { kind: string; law: string; target: number | null; reason: number }[];
}
interface Reply {
  ok: boolean;
  error?: string;
  ms: number;
  /** `text_by` says whose words a message is; `proposed` is the vid of an entry that was refused. */
  moves: { move: number; kind: string; verdict: string; code?: string; message?: string; text_by?: string; proposed?: string }[];
  chain: ChainEntry[];
  fully_reversed: boolean;
  replaced_by: number | null;
  accounts: [string, string][];
  readings: { known_at: number; entries: number; positions: { account: string; debits: string; credits: string; net: string }[] }[];
}

const D = (account: string, m: string): LegIn => ({ side: "D", account, m });
const C = (account: string, m: string): LegIn => ({ side: "C", account, m });
const ORIGINAL = {
  date: "2026-03-09",
  key: "ap-2291",
  description: "Invoice AP-2291: 12 laptops at 1,400.00 and 12 docks at 150.00",
  legs: [D("6000", "1860000"), C("2000", "1860000")],
};
const NAMES: Record<string, string> = { "6000": "Expenses", "1600": "Equipment", "2000": "Payables" };
const MOVES: Record<string, { label: string; move: Move; needs?: "replaced" }> = {
  replace: {
    label: "Replace it",
    move: { kind: "replace", target: 0, date: "2026-03-16", key: "ap-2291-fix", reason: 2, description: "AP-2291 to Equipment", legs: [D("1600", "1860000"), C("2000", "1860000")] },
  },
  docks: {
    label: "Reclassify the docks",
    needs: "replaced",
    move: { kind: "reclassify", target: 2, date: "2026-03-20", key: "ap-2291-docks", reason: 2, description: "Docks are under the 500.00 capitalization threshold", legs: [C("1600", "180000"), D("6000", "180000")] },
  },
  alone: {
    label: "Post the Replacement alone",
    move: { kind: "replace_alone", target: 0, date: "2026-03-16", key: "ap-2291-alone", reason: 2, description: "AP-2291 to Equipment", legs: [D("1600", "1860000"), C("2000", "1860000")] },
  },
  same: {
    label: "Replace with the same legs",
    move: { kind: "replace", target: 0, date: "2026-03-16", key: "ap-2291-same", reason: 2, description: "AP-2291 again", legs: ORIGINAL.legs },
  },
  short: {
    label: "Reverse 18,000.00 of it",
    move: { kind: "reverse", target: 0, date: "2026-03-16", key: "ap-2291-short", reason: 4, description: "Partial reversal", reversal_legs: [C("6000", "1800000"), D("2000", "1800000")] },
  },
  again: {
    label: "Reverse #1 again",
    needs: "replaced",
    move: { kind: "reverse", target: 0, date: "2026-03-23", key: "ap-2291-rev-2", reason: 2, description: "Second reversal" },
  },
  over: {
    label: "Reclassify 19,000.00",
    needs: "replaced",
    move: { kind: "reclassify", target: 2, date: "2026-03-20", key: "ap-2291-over", reason: 2, description: "More than the entry holds", legs: [C("1600", "1900000"), D("6000", "1900000")] },
  },
};
const SHOWN = ["6000", "1600", "2000"];

export default async function (root: HTMLElement) {
  const refusals = catalog();
  const say = $(root, "[data-say]");
  const chainEl = $(root, "[data-chain]");
  const readEl = $(root, "[data-readings]");
  const buttons = $$<HTMLButtonElement>(root, "[data-act]");
  let accepted: Move[] = [];
  let run: Reply;
  let reading = 0;
  let busy = false;

  const lineage = async (moves: Move[]) => {
    const r = (await call("journal.lineage", { principal: "ap-clerk", original: ORIGINAL, moves })) as Reply;
    if (!r.ok) throw Error(r.error);
    return r;
  };
  /** Entries are shown numbered from 1; the engine indexes them from 0. */
  const no = (at: number | null) => `#${(at ?? 0) + 1}`;
  /** The crates speak in vids; the page names them: entries by number, accounts by code. */
  const human = (text: string, r: Reply, proposed?: string) => {
    let t = text;
    for (const [vid, code] of r.accounts) t = t.replaceAll(vid, `${code} ${NAMES[code] ?? ""}`.trim());
    for (const e of r.chain) t = t.replaceAll(e.vid, no(e.at));
    if (proposed) t = t.replaceAll(proposed, "(the one proposed)");
    // Any vid still unnamed is an entry this page does not show.
    t = t.replace(/\b[0-9a-f]{32}\b/g, "(an entry not shown)");
    return t.replaceAll(" (0)", " (USD)").replace(/\((\d+) > (\d+)\)/, (_, a: string, b: string) => `(${money(a)} > ${money(b)})`);
  };
  const SOURCE: Record<string, string> = { "fa-palimpsest": "fa-palimpsest", "fa-journal": "fa-journal’s wording", page: "this page" };

  const drawChain = () => {
    const r = run;
    const groups = new Map<number, ChainEntry[]>();
    for (const e of r.chain) groups.set(e.commit, [...(groups.get(e.commit) ?? []), e]);
    chainEl.innerHTML = [...groups]
      .map(([commit, list]) => {
        const cards = list
          .map((e) => {
            const kind = e.class === "Reversal" ? "rev" : e.class === "Replacement" ? "rep" : e.class === "Reclassification" ? "rcl" : "orig";
            const edge = e.edges
              .map((g) => `<p class="jr-edge"><span>→ ${no(g.target)}</span> ${esc(g.kind)} <i>${esc(g.law.replaceAll("_", " "))}</i></p>`)
              .join("");
            return `<article class="jr-lc ${kind} ${e.live ? "" : "dead"}"><header><b>${no(e.at)}</b> ${esc(e.class)} <span>${esc(e.date.slice(5))}</span></header>${edge}<p class="jr-lc-legs">${e.legs
              .map((l) => `<i class="${l.side === "D" ? "dr" : "cr"}">${l.side === "D" ? "Dr" : "Cr"} ${l.account} ${money(l.m)}</i>`)
              .join("")}</p><p class="jr-lc-id" title="vid ${e.vid} · entry digest ${e.digest}">vid ${e.vid.slice(0, 8)} · digest ${e.digest.slice(0, 8)}</p>${e.live ? "" : '<p class="jr-lc-st">reversed</p>'}</article>`;
          })
          .join("");
        return `<div class="jr-commit ${list.length > 1 ? "pair" : ""}"><p class="micro">Commit ${commit}${list.length > 1 ? " · one batch" : ""}</p><div class="jr-commit-cards">${cards}</div></div>`;
      })
      .join("");
  };

  const drawReadings = () => {
    const r = run;
    const n = r.readings.length;
    if (reading < 1 || reading > n) reading = n;
    const at = r.readings[reading - 1]!;
    const net = (rd: Reply["readings"][number], code: string) => {
      const p = rd.positions.find((x) => x.account === code);
      return p ? BigInt(p.net) : 0n;
    };
    const signed = (code: string, v: bigint) => (code === "2000" ? -v : v);
    const top = Number(ORIGINAL.legs[0]!.m);
    const cols = r.readings
      .map((rd) => `<button type="button" data-known="${rd.known_at}" aria-pressed="${rd.known_at === reading}">${rd.known_at === 1 ? "As originally posted" : rd.known_at === n ? "As currently stated" : `At commit ${rd.known_at}`}<small>commit ${rd.known_at} · ${rd.entries} ${rd.entries === 1 ? "entry" : "entries"}</small></button>`)
      .join("");
    const rows = SHOWN.map((code) => {
      const v = signed(code, net(at, code));
      const cells = r.readings.map((rd) => `<td class="num ${rd.known_at === reading ? "on" : ""}">${money(signed(code, net(rd, code)))}</td>`).join("");
      return `<tr><th>${code} ${NAMES[code]}</th><td class="jr-rd-bar"><span style="width:${((Number(v < 0n ? -v : v) / top) * 100).toFixed(1)}%" class="${code === "2000" ? "cr" : "dr"}"></span></td>${cells}</tr>`;
    }).join("");
    readEl.innerHTML = `<div class="seg jr-rd-pick" role="group" aria-label="Known at">${cols}</div><table class="data jr-rd"><thead><tr><th>Net, by explain_lineage</th><th></th>${r.readings.map((rd) => `<th class="num">commit ${rd.known_at}</th>`).join("")}</tr></thead><tbody>${rows}</tbody></table><p class="fine">${
      reading === 1 ? "The books as known when AP-2291 was posted. Nothing written since can change this reading." : reading === n ? `Every entry in the lineage: ${r.replaced_by !== null ? `#1 is replaced by ${no(r.replaced_by)}` : r.fully_reversed ? "#1 is fully reversed" : "#1 stands"}${r.chain.some((e) => e.class === "Reclassification") ? ", and part of #3 is reclassified" : ""}.` : `The books as known at commit ${reading}.`
    }</p>`;
  };

  const sync = () => {
    const replaced = accepted.some((m) => m.kind === "replace");
    const docked = accepted.some((m) => m.key === "ap-2291-docks");
    for (const b of buttons) {
      const act = b.dataset.act!;
      const m = MOVES[act];
      b.disabled =
        busy ||
        (m?.needs === "replaced" && !replaced) ||
        ((act === "replace" || act === "alone" || act === "same" || act === "short") && replaced) ||
        (act === "docks" && docked);
    }
  };

  const attempt = async (act: string) => {
    if (busy) return;
    if (act === "edit") {
      say.innerHTML = `<b class="no-text">There is no edit verb.</b> Nothing in the CLI, the MCP surface or the library changes a posted entry. Each entry’s digest is committed in the journal’s Merkle tree, so a changed byte would show.`;
      return;
    }
    busy = true;
    sync();
    try {
      if (act === "reset") {
        accepted = [];
        run = await lineage([]);
        reading = 1;
        say.textContent = "AP-2291, 18,600.00 of laptops and docks, went to Expenses on 9 March. The laptops belong in Equipment.";
      } else {
        const m = MOVES[act]!;
        const r = await lineage([...accepted, m.move]);
        const v = r.moves.at(-1)!;
        if (v.verdict === "posted") {
          accepted.push(m.move);
          run = r;
          reading = r.readings.length;
          say.innerHTML =
            m.move.kind === "replace"
              ? `<b class="ok-text">Posted #2 and #3 in one commit.</b> #2 is the exact side-swap of #1; #3 carries the right account. Palimpsest checked the pair with <code>validate_replacement_pair</code>. #1 stays in the journal, reversed.`
              : `<b class="ok-text">Posted #${r.chain.length}.</b> 1,800.00 of the docks moves from Equipment back to Expenses. <code>validate_reclassification</code> checked it against what #3 has left.`;
        } else {
          const row = refusals[v.code ?? ""];
          say.innerHTML = `<b class="no-text">Refused ${esc(v.code ?? "")}</b> ${esc(row?.name ?? "")}. <span class="jr-pal">${esc(SOURCE[v.text_by ?? ""] ?? "fa-palimpsest")}: ${esc(human(v.message ?? "", r, v.proposed))}</span>`;
        }
      }
      drawChain();
      drawReadings();
    } catch (error) {
      say.innerHTML = `<b class="no-text">The engine did not answer:</b> ${esc(String(error))}`;
    } finally {
      busy = false;
      sync();
    }
  };

  root.addEventListener("click", (event) => {
    const t = event.target as Element;
    const b = t.closest<HTMLButtonElement>("[data-act]");
    if (b && !b.disabled) return void attempt(b.dataset.act!);
    const k = t.closest<HTMLButtonElement>("[data-known]");
    if (k) {
      reading = Number(k.dataset.known);
      drawReadings();
    }
  });
  run = await lineage([]);
  reading = 1;
  drawChain();
  drawReadings();
  sync();
}
