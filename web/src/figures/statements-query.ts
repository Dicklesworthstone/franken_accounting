/**
 * fa-query, the GQL profile rewriter, compiled to WebAssembly. It turns profile text into a native
 * read pinned to one sequence, or refuses with a byte offset and a fix. The page then resolves the
 * coordinate against Larkspur's book and, for the three CALLs it can honestly answer, answers them.
 */
import { type Reply } from "../client/engine";
import { $, $$, esc } from "./lib";
import { debounce, latest, seq, usd } from "./_statements-util";

interface Query extends Reply {
  refusal?: { law: string; at: number; message: string; fix: string };
  profiled?: { known_at: string; period: string | null; branch: string | null; certify: boolean; effective: string | null; selection: string };
  resolved?: { seq: number; note: string };
  unresolved?: string;
  span?: { from: string; through: string };
  native?: { statement: string; period_range: boolean; aggregate?: [string, string][]; open_amount: boolean };
  statement?: { title: string; rows: [string, string, string, string][] };
  balances?: { through: string; rows: [string, string, string, string][]; legs?: number };
  refused?: { message: string };
}

export default async function (root: HTMLElement) {
  const input = $<HTMLTextAreaElement>(root, "[data-q]");
  const stages = $(root, "[data-stages]");
  const presets = $$<HTMLButtonElement>(root, "[data-qp]");
  const enc = new TextEncoder();

  const run = latest(
    "statements.query",
    (r) => draw(r as Query, input.value),
    (m) => (stages.innerHTML = `<div class="st-stage bad"><p>${esc(m)}</p></div>`),
  );
  const ask = debounce(() => run({ text: input.value }), 250);
  input.addEventListener("input", () => {
    for (const b of presets) b.setAttribute("aria-pressed", "false");
    ask();
  });
  for (const b of presets)
    b.addEventListener("click", () => {
      for (const o of presets) o.setAttribute("aria-pressed", String(o === b));
      input.value = b.dataset.qp!;
      run({ text: input.value });
    });

  /** The character index of a UTF-8 byte offset, for the caret. */
  const charAt = (text: string, byte: number) => {
    let n = 0;
    for (let i = 0; i < text.length; i++) {
      if (n >= byte) return i;
      n += enc.encode(text[i]!).length;
    }
    return text.length;
  };

  function highlight(native: string) {
    return esc(native)
      .replace(/(FOR SYSTEM_TIME AS OF SEQ \d+)/, `<mark class="st-q-seq">$1</mark>`)
      .replace(/(__fa_[a-z0-9_]+)/g, `<span class="st-q-gen">$1</span>`);
  }

  function draw(d: Query, text: string) {
    const parts: string[] = [];
    if (d.refusal) {
      const r = d.refusal;
      const i = charAt(text, r.at);
      parts.push(`<div class="st-stage bad"><p class="st-stage-n">1 · fa-query refuses</p><p class="st-law">${esc(r.law)} law · byte ${r.at}</p>
<pre class="st-q-text">${esc(text.slice(0, i))}<mark class="st-q-at">${esc(text.slice(i, i + 1) || " ")}</mark>${esc(text.slice(i + 1))}</pre>
<p class="st-q-msg">${esc(r.message)}</p><p class="st-q-fix"><b>Fix</b> ${esc(r.fix)}</p></div>`);
      stages.innerHTML = parts.join("");
      return;
    }
    const p = d.profiled!;
    const chip = (k: string, v: string | null) => `<span class="st-qchip${v ? "" : " off"}"><small>${k}</small>${esc(v ?? "none")}</span>`;
    parts.push(`<div class="st-stage"><p class="st-stage-n">1 · fa-query rewrites</p><div class="st-qchips">${chip("selection", p.selection)}${chip("known at", p.known_at)}${chip("period", p.period)}${chip("effective", p.effective)}${chip("branch", p.branch)}${p.certify ? chip("certify", "EXPLAIN (CERTIFICATE)") : ""}</div></div>`);
    if (d.resolved) {
      parts.push(`<div class="st-stage"><p class="st-stage-n">2 · This page resolves the coordinate</p><p class="st-q-seqbig">seq ${seq(d.resolved.seq)}</p><p class="st-q-note">${esc(d.resolved.note)}${d.span ? `. FOR PERIOD covers ${d.span.from} to ${d.span.through}` : ""}.</p></div>`);
    }
    if (d.unresolved && !d.resolved) {
      parts.push(`<div class="st-stage bad"><p class="st-stage-n">2 · This page cannot resolve it</p><p class="st-q-msg">${esc(d.unresolved)}</p></div>`);
    }
    if (d.native) {
      const n = d.native;
      parts.push(`<div class="st-stage"><p class="st-stage-n">3 · The native read fgdb would run</p><pre class="st-q-native">${highlight(n.statement)}</pre>${
        n.aggregate
          ? `<table class="data st-q-agg"><thead><tr><th>Column</th><th>Computed by fa-query after the read</th></tr></thead><tbody>${n.aggregate.map(([c, w]) => `<tr><td>${esc(c)}</td><td>${esc(w)}</td></tr>`).join("")}</tbody></table>`
          : ""
      }<p class="st-q-note">Not run here: fgdb, the storage engine, has no WebAssembly build. The read is shown as the CLI would hand it over.</p></div>`);
    } else if (d.statement) {
      parts.push(`<div class="st-stage ok"><p class="st-stage-n">3 · fa-statements evaluates ${esc(d.statement.title.toLowerCase())}</p><table class="st-table st-mini"><tbody>${d.statement.rows
        .map(
          ([code, label, v, src]) =>
            `<tr class="st-row ${src === "formula" ? "st-total st-f-single" : "st-acct"}"><th scope="row">${esc(label)}<small> ${esc(code)}</small></th><td class="st-amt${v.startsWith("-") ? " st-neg" : ""}">${esc(usd(v))}</td></tr>`,
        )
        .join("")}</tbody></table><p class="st-q-note">The crate’s registered definition over this page’s fold at seq ${seq(d.resolved!.seq)}. The CLI answers this CALL as <code>fa statement</code>.</p></div>`);
    } else if (d.balances) {
      const b = d.balances;
      parts.push(`<div class="st-stage ok"><p class="st-stage-n">3 · This page folds the journal</p><table class="data st-q-tb"><thead><tr><th>Account</th><th class="st-amt">Debits</th><th class="st-amt">Credits</th></tr></thead><tbody>${b.rows
        .map(([code, name, dr, cr]) => `<tr><td>${code} ${esc(name)}</td><td class="st-amt dr-text">${esc(usd(dr))}</td><td class="st-amt cr-text">${esc(usd(cr))}</td></tr>`)
        .join("")}</tbody></table><p class="st-q-note">Every entry effective on or before ${b.through}, as known at seq ${seq(d.resolved!.seq)}${b.legs !== undefined ? `, ${seq(b.legs)} legs` : ""}. The page’s own fold. The CLI answers this CALL as <code>${d.profiled!.selection.includes("explain") ? "fa explain balance" : "fa tb"}</code>, folding through fgdb.</p></div>`);
    } else if (d.refused) {
      parts.push(`<div class="st-stage bad"><p class="st-stage-n">3 · fa-statements refuses</p><p class="st-q-msg">${esc(d.refused.message)}</p></div>`);
    } else if (d.unresolved && d.resolved) {
      parts.push(`<div class="st-stage bad"><p class="st-stage-n">3 · Not answered here</p><p class="st-q-msg">${esc(d.unresolved)}</p></div>`);
    }
    stages.innerHTML = parts.join("");
  }

  presets[0]?.setAttribute("aria-pressed", "true");
  input.value = presets[0]?.dataset.qp ?? input.value;
  run({ text: input.value });
}
