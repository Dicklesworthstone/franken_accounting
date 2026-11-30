/**
 * A statement definition is a TOML file. fa-statements parses it, lints its partition of the chart
 * and evaluates it over Larkspur's folds, or refuses and says which accounts are unmapped or
 * mapped twice.
 */
import { type Reply } from "../client/engine";
import { $, $$, esc } from "./lib";
import { debounce, latest, refusal, usd, valueMap, statementRows, type Definition } from "./_statements-util";

interface Custom extends Reply {
  toml?: string;
  parsed: boolean;
  error?: string;
  def?: Definition;
  lint?: {
    clean: boolean;
    covered: number;
    mapped: number;
    unmapped: string[];
    unknown: string[];
    summary: string[];
    outside: string[];
    empty_lines: string[];
    twice: string[][];
  };
  tiles?: { code: string; name: string; type: string; covered: boolean; balance: string; lines: string[] }[];
  statement?: { page_hash: string; columns: { label: string }[]; values: { code: string; amounts: string[] }[] };
  refused?: { message: string };
}

const HUES = [205, 160, 42, 280, 12, 120, 330, 185, 60, 245, 95, 300, 25, 140, 220, 350, 75, 265, 175, 5];

export default async function (root: HTMLElement) {
  const text = $<HTMLTextAreaElement>(root, "[data-toml]");
  const status = $(root, "[data-status]");
  const tiles = $(root, "[data-tiles]");
  const lint = $(root, "[data-lint]");
  const out = $(root, "[data-out]");
  const presets = $$<HTMLButtonElement>(root, "[data-preset]");
  let focus: string | null = null;
  let last: Custom | null = null;

  const run = latest(
    "statements.custom",
    (r) => draw(r as Custom),
    (m) => (status.innerHTML = refusal("The engine refused", m)),
  );
  const edit = debounce(() => {
    for (const b of presets) b.setAttribute("aria-pressed", "false");
    run({ toml: text.value });
  }, 350);
  text.addEventListener("input", edit);
  for (const b of presets)
    b.addEventListener("click", () => {
      for (const o of presets) o.setAttribute("aria-pressed", String(o === b));
      focus = null;
      run({ preset: b.dataset.preset });
    });

  function draw(d: Custom) {
    last = d;
    root.classList.toggle("st-stale", !d.parsed);
    if (d.toml !== undefined && d.toml !== text.value) text.value = d.toml;
    if (!d.parsed) {
      // Nothing from the last definition that parsed stays on screen.
      status.innerHTML = refusal("fa-statements cannot read this definition", d.error ?? "");
      lint.innerHTML = "";
      tiles.innerHTML = "";
      out.innerHTML = "";
      return;
    }
    const def = d.def!;
    const hue = new Map(def.lines.filter((l) => l.src === "accounts").map((l, i) => [l.code, HUES[i % HUES.length]!]));
    status.innerHTML = `<p class="st-defsum"><b>${esc(def.title)}</b><span><code>${esc(def.name)}</code> v${def.version} · ${esc(def.kind)} · ${def.lines.length} lines · ${def.bytes} canonical bytes · digest <code>${def.digest.slice(0, 16)}</code></span></p>`;

    // The chart as tiles, grouped by account type.
    const types = ["Asset", "Liability", "Equity", "Revenue", "Expense"];
    const twice = new Set(d.lint!.twice.map((t) => t[0]));
    const unmapped = new Set(d.lint!.unmapped);
    tiles.innerHTML = types
      .map((t) => {
        const list = d.tiles!.filter((x) => x.type === t);
        return `<div class="st-tgroup"><p class="micro">${t}</p><div class="st-tgrid">${list
          .map((x) => {
            const cls = !x.covered ? "out" : twice.has(x.code) ? "twice" : unmapped.has(x.code) ? "none" : "ok";
            const h = x.lines.length ? hue.get(x.lines[0]!) : undefined;
            const dim = focus && !x.lines.includes(focus) ? " dim" : "";
            const style = h !== undefined && cls === "ok" ? ` style="--h:${h}"` : "";
            const why =
              cls === "out"
                ? "outside this statement’s coverage"
                : cls === "twice"
                  ? `mapped to ${x.lines.join(" and ")}`
                  : cls === "none"
                    ? "covered but mapped to no line"
                    : `on ${x.lines[0]}`;
            return `<button type="button" class="st-tile ${cls}${dim}"${style} data-code="${x.code}" title="${x.code} ${esc(x.name)}: ${esc(why)}. FY2026 balance ${esc(usd(x.balance))}"><b>${x.code}</b><span>${esc(x.name)}</span></button>`;
          })
          .join("")}</div></div>`;
      })
      .join("");

    const l = d.lint!;
    const items: string[] = [];
    if (l.unmapped.length) items.push(`<li class="bad">Unmapped: <code>${l.unmapped.join("</code> <code>")}</code></li>`);
    for (const [code, ...lines] of l.twice) items.push(`<li class="bad"><code>${code}</code> is on ${lines.map((x) => `<code>${esc(x)}</code>`).join(" and ")}</li>`);
    if (l.unknown.length) items.push(`<li class="warn">Codes not in the chart: <code>${l.unknown.map(esc).join("</code> <code>")}</code></li>`);
    if (l.summary.length) items.push(`<li class="warn">Summary accounts named: <code>${l.summary.join("</code> <code>")}</code></li>`);
    if (l.outside.length) items.push(`<li class="warn">Named but outside coverage: <code>${l.outside.join("</code> <code>")}</code></li>`);
    if (l.empty_lines.length) items.push(`<li class="warn">Lines that match no account: <code>${l.empty_lines.map(esc).join("</code> <code>")}</code></li>`);
    lint.innerHTML = `<p class="st-lint-head ${l.clean ? "good" : "bad"}"><b>${l.mapped} of ${l.covered}</b> covered leaf accounts mapped exactly once${l.clean ? ". The lint is clean." : "."}</p>${items.length ? `<ul class="st-lint">${items.join("")}</ul>` : ""}<div class="st-keys">${def.lines
      .filter((x) => x.src === "accounts")
      .map(
        (x) =>
          `<button type="button" class="st-key" style="--h:${hue.get(x.code)}" data-key="${x.code}" aria-pressed="${focus === x.code}" title="${esc(x.expr ?? "")}"><i></i>${esc(x.label)}</button>`,
      )
      .join("")}</div>`;

    if (d.statement) {
      const s = d.statement;
      out.innerHTML = `<table class="st-table"><thead><tr><th>${esc(def.title)}</th>${s.columns.map((c) => `<th class="st-amt">${esc(c.label)}</th>`).join("")}</tr></thead><tbody>${statementRows(def, valueMap(s.values), s.columns.length)}</tbody></table><p class="st-tablefoot">Evaluated by <code>evaluate_custom</code> over the same folds as the year above. Page hash (BLAKE3 of the crate’s canonical output) <code>${s.page_hash.slice(0, 16)}</code>.</p>`;
    } else if (d.refused) {
      out.innerHTML = refusal("fa-statements refuses to evaluate it", d.refused.message, `<p>No partial statement is produced.</p>`);
    }
  }

  root.addEventListener("click", (e) => {
    const k = (e.target as Element).closest<HTMLButtonElement>("[data-key]");
    if (!k || !last) return;
    focus = focus === k.dataset.key ? null : k.dataset.key!;
    draw(last);
  });

  presets[0]?.setAttribute("aria-pressed", "true");
  run({ preset: presets[0]?.dataset.preset ?? "bs" });
}
