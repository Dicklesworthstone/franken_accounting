/**
 * Presentation rounding, three ways. fa-statements rounds each line by the chosen law and, where a
 * formula's rounded parts no longer add to its rounded total, inserts a residual line of its own.
 * The two other columns are the page's arithmetic on the crate's exact amounts, labeled as such.
 */
import { type Reply } from "../client/engine";
import { $, esc, seg } from "./lib";
import { big, latest, refusal, usd, whole } from "./_statements-util";

interface Line {
  code: string;
  label: string;
  residual: boolean;
  footing: string;
  add?: string[];
  sub?: string[];
  exact: string[];
  shown: string[];
  error: string[];
}
interface Round extends Reply {
  law: string;
  digits: number;
  divisor: string;
  digest: string;
  columns: { label: string }[];
  lines: Line[];
  markdown?: string;
  markdown_refused?: string;
}

export default async function (root: HTMLElement) {
  const panels = $(root, "[data-panels]");
  const score = $(root, "[data-score]");
  const md = $(root, "[data-md]");
  const state = { law: "HalfEven", digits: "5", stmt: "bs", col: "1" };
  const run = latest(
    "statements.round",
    (r) => draw(r as Round),
    (m) => (panels.innerHTML = refusal("The engine refused", m)),
  );
  const ask = () => run({ law: state.law, digits: Number(state.digits), stmt: state.stmt });
  for (const k of ["law", "digits", "stmt"] as const)
    seg(root, `r${k}`, (v) => {
      state[k] = v;
      ask();
    });
  let last: Round | null = null;
  seg(root, "rcol", (v) => {
    state.col = v;
    if (last) draw(last);
  });

  function draw(d: Round) {
    last = d;
    const c = Number(state.col);
    const all = d.lines;
    const main = all.filter((l) => !l.residual);
    const by = new Map(main.map((l) => [l.code, l]));
    const divisor = big(d.divisor);
    const unit = d.digits === 5 ? "thousands" : "millions";

    // Column 1: every line rounded on its own (these are the crate's own per-line roundings).
    const naive = new Map(main.map((l) => [l.code, big(l.shown[c])]));
    // Column 2: account lines rounded, totals re-added from the rounded parts.
    const forced = new Map<string, bigint>();
    for (const l of main) {
      if (!l.add) forced.set(l.code, big(l.shown[c]));
      else forced.set(l.code, l.add.reduce((s, x) => s + forced.get(x)!, 0n) - l.sub!.reduce((s, x) => s + forced.get(x)!, 0n));
    }
    const sumOf = (l: Line, m: Map<string, bigint>) =>
      l.add!.reduce((s, x) => s + m.get(x)!, 0n) - l.sub!.reduce((s, x) => s + m.get(x)!, 0n);

    let naiveBad = 0;
    let forcedBad = 0;
    let crateBad = 0;
    const residuals = all.filter((l) => l.residual && big(l.shown[c]) !== 0n).length;
    const rowsNaive = main.map((l) => {
      const v = naive.get(l.code)!;
      let flag = "";
      if (l.add) {
        const diff = v - sumOf(l, naive);
        if (diff !== 0n) {
          naiveBad++;
          flag = `<em class="st-flag" title="The lines above add to ${esc(whole(sumOf(l, naive)))}">${diff > 0n ? "+" : "−"}${(diff < 0n ? -diff : diff).toString()}</em>`;
        }
      }
      return [l, v, flag] as const;
    });
    const rowsForced = main.map((l) => {
      const v = forced.get(l.code)!;
      let flag = "";
      if (l.add) {
        const truth = big(l.shown[c]);
        const diff = v - truth;
        if (diff !== 0n) {
          forcedBad++;
          flag = `<em class="st-flag" title="${esc(l.label)} rounds to ${esc(whole(truth))}">${diff > 0n ? "+" : "−"}${(diff < 0n ? -diff : diff).toString()}</em>`;
        }
      }
      return [l, v, flag] as const;
    });
    // The crate's column: residual lines included; a formula foots over its operands and its residual.
    const crateMap = new Map(all.map((l) => [l.code, big(l.shown[c])]));
    const rowsCrate = all.map((l) => {
      const v = crateMap.get(l.code)!;
      let flag = "";
      if (l.add) {
        const res = crateMap.get(`${l.code}_rounding`) ?? 0n;
        if (v !== sumOf(l, crateMap) + res) {
          crateBad++;
          flag = `<em class="st-flag">✗</em>`;
        }
      }
      return [l, v, flag] as const;
    });

    const cell = (l: Line, v: bigint, flag: string) =>
      `<tr class="st-row st-f-${l.footing}${l.residual ? " st-resid" : l.add ? " st-total" : " st-acct"}${flag ? " st-bad" : ""}${l.residual && v !== 0n ? " st-live" : ""}"><th scope="row">${esc(l.residual ? "Presentation rounding" : l.label)}</th><td class="st-amt${v < 0n ? " st-neg" : ""}">${flag}${esc(whole(v))}</td></tr>`;
    const panel = (title: string, sub: string, cls: string, rows: readonly (readonly [Line, bigint, string])[], bad: number, good: string) =>
      `<div class="st-panel ${cls}"><p class="st-panel-head"><b>${title}</b><small>${sub}</small></p><table class="st-table st-mini"><tbody>${rows
        .map(([l, v, f]) => cell(l, v, f))
        .join("")}</tbody></table><p class="st-panel-foot ${bad ? "bad" : "good"}">${bad ? `${bad} ${bad === 1 ? "total does" : "totals do"} not ${cls === "forced" ? "match the exact amount, rounded" : "foot"}` : good}</p></div>`;

    panels.innerHTML =
      panel("Round every line", "The crate’s rounded lines, residual lines left out", "naive", rowsNaive, naiveBad, "Every total foots this time") +
      panel("Re-add the totals", "The page adds up the rounded parts", "forced", rowsForced, forcedBad, "Every total matches this time") +
      panel("fa-statements", `apply_presentation_rounding · ${d.law}`, "crate", rowsCrate, crateBad, `Every total foots${residuals ? ` and equals its exact amount rounded, with ${residuals} residual ${residuals === 1 ? "line" : "lines"}` : ""}`);

    const drift = main.filter((l) => !l.add).reduce((s, l) => s + (big(l.error[c]) < 0n ? -big(l.error[c]) : big(l.error[c])), 0n);
    score.innerHTML = `<span>USD ${unit} (one shown unit is ${esc(whole(divisor))} cents), ${esc(d.law)}, ${esc(d.columns[c]!.label)}</span><span>${esc(usd(drift))} rounded away across the account lines</span><span>Presentation digest <code>${d.digest.slice(0, 12)}</code></span>`;
    md.innerHTML = d.markdown
      ? `<pre class="well">${esc(d.markdown)}</pre>`
      : `<p class="st-refused">${esc(d.markdown_refused ?? "")}</p>`;
  }

  ask();
}
