/**
 * The capitalization rule, compiled by fa-canon in WebAssembly and evaluated against eight coded
 * invoices for the grinding area. Nothing posts: the figure shows the legs the rule would generate,
 * or the compiler's or evaluator's refusal, and the batch's totals by account.
 */
import { call, money, type Reply } from "../client/engine";
import { $, $$, esc } from "./lib";
import { ACCOUNTS, INVOICES, LINE_COLOURS, LINES, PRESETS, resources } from "./_projects-rules";

interface Leg {
  side: "D" | "C";
  account: string;
  m: string;
  dims: string[];
}
interface Evaluated {
  code: string;
  ok: boolean;
  error?: string;
  effective?: string;
  event_digest?: string;
  legs?: Leg[];
  balanced?: boolean;
  debits?: string;
}
interface Result extends Reply {
  compiled: boolean;
  name?: string;
  ir_digest?: string;
  line?: number;
  column?: number;
  message?: string;
  invoices?: Evaluated[];
}

const cents = (amount: string) => BigInt(amount.replace(".", ""));
const DATE = (iso: string) => {
  const [y, m, d] = iso.split("-").map(Number);
  return `${d} ${["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"][m! - 1]} ${y}`;
};

export default async function (root: HTMLElement) {
  const src = $<HTMLTextAreaElement>(root, "[data-src]");
  const compileOut = $(root, "[data-compile]");
  const totals = $(root, "[data-totals]");
  const reads = $(root, "[data-reads]");
  const list = $(root, "[data-invoices]");
  const say = $(root, "[data-say]");
  const buttons = $$<HTMLButtonElement>(root, "[data-preset]");
  const request = INVOICES.map((inv) => ({ code: inv.code, date: inv.date, resources: resources(inv) }));
  let baseline: Map<string, bigint> | null = null;
  let timer = 0;
  let seq = 0;

  function byAccount(r: Result) {
    const sums = new Map<string, bigint>();
    for (const inv of r.invoices ?? []) {
      if (!inv.ok) continue;
      for (const l of inv.legs ?? []) sums.set(`${l.side}${l.account}`, (sums.get(`${l.side}${l.account}`) ?? 0n) + BigInt(l.m));
    }
    return sums;
  }

  function drawTotals(r: Result) {
    const sums = byAccount(r);
    if (!baseline) baseline = sums;
    const order = ["D1710-300", "D6150", "D1300", "D1450", "C2020", "C2010"];
    const debitTotal = order.filter((k) => k[0] === "D").reduce((n, k) => n + (sums.get(k) ?? 0n), 0n);
    const bar = (side: "D" | "C") =>
      order
        .filter((k) => k[0] === side)
        .map((k) => {
          const v = sums.get(k) ?? 0n;
          if (!v || !debitTotal) return "";
          const [name, colour] = ACCOUNTS[k.slice(1)]!;
          return `<i style="width:${((100 * Number(v)) / Number(debitTotal)).toFixed(3)}%;--c:${colour}" title="${esc(`${k.slice(1)} ${name}: ${money(v)}`)}"></i>`;
        })
        .join("");
    const rows = order
      .map((k) => {
        const v = sums.get(k) ?? 0n;
        const was = baseline!.get(k) ?? 0n;
        const d = v - was;
        const [name, colour] = ACCOUNTS[k.slice(1)]!;
        return `<tr style="--c:${colour}"><td><i class="pj-swatch"></i>${k[0] === "D" ? "Dr" : "Cr"} <code>${esc(k.slice(1))}</code> ${esc(name)}</td><td class="num">${esc(money(v))}</td><td class="num pj-delta">${d ? `<span class="${d > 0n ? "pj-up" : "pj-down"}">${d > 0n ? "+" : "−"}${esc(money(d < 0n ? -d : d))}</span>` : ""}</td></tr>`;
      })
      .join("");
    const passed = (r.invoices ?? []).filter((i) => i.ok).length;
    const cell = (label: string, value: string, note: string, cls = "") => `<div class="read ${cls}"><small>${esc(label)}</small><b>${esc(value)}</b><span>${esc(note)}</span></div>`;
    reads.innerHTML =
      cell("Invoices that post", `${passed} of ${INVOICES.length}`, `${INVOICES.length - passed} refused, nothing written for them`, passed < INVOICES.length ? "pj-read-bad" : "pj-read-ok") +
      cell("To CIP 1710-300", money(sums.get("D1710-300") ?? 0n), "capitalized") +
      cell("To expense 6150", money(sums.get("D6150") ?? 0n), "training");
    totals.innerHTML = `<table class="data pj-pol-sum"><thead><tr><th>By account, invoices that post</th><th class="num">Amount</th><th class="num">Against approved</th></tr></thead><tbody>${rows}</tbody></table>
<div class="pj-pol-bars" aria-hidden="true"><div class="pj-stack">${bar("D")}</div><div class="pj-stack">${bar("C")}</div></div>`;
  }

  function drawInvoices(r: Result) {
    list.innerHTML = INVOICES.map((inv, k) => {
      const e = r.invoices?.[k];
      const gross = Object.values(inv.lines).reduce((n, v) => n + cents(v!), 0n);
      const parts = LINES.filter((l) => inv.lines[l])
        .map((l) => `<i style="width:${((100 * Number(cents(inv.lines[l]!))) / Number(gross)).toFixed(3)}%;--c:${LINE_COLOURS[l]}" title="${esc(`${l}: ${inv.lines[l]}`)}"></i>`)
        .join("");
      const lines = LINES.filter((l) => inv.lines[l])
        .map((l) => `<span style="--c:${LINE_COLOURS[l]}"><i class="pj-swatch"></i>${l} ${esc(money(cents(inv.lines[l]!)))}</span>`)
        .join("");
      const missing = inv.missing?.length ? `<span class="pj-missing">no ${inv.missing.join(", ")} line</span>` : "";
      let result = "";
      if (!r.compiled) result = `<p class="pj-inv-wait">Not evaluated: the rule did not compile.</p>`;
      else if (!e) result = "";
      else if (!e.ok) result = `<p class="pj-inv-no" title="${esc(e.error ?? "")}"><span class="no-text">Refused</span> ${explain(e.error ?? "")}</p>`;
      else
        result = `<table class="pj-legs"><tbody>${(e.legs ?? [])
          .map((l) => {
            const [name, colour] = ACCOUNTS[l.account] ?? [l.account, "#999"];
            return `<tr style="--c:${colour}"><td class="${l.side === "D" ? "dr-text" : "cr-text"}">${l.side === "D" ? "Dr" : "Cr"}</td><td><i class="pj-swatch"></i><code>${esc(l.account)}</code> ${esc(name)}${l.dims.length ? ` <small title="${esc(l.dims.join(" "))}">${esc(l.dims.map((d) => d.split("=")[1] ?? d).join(" "))}</small>` : ""}</td><td class="num">${esc(money(l.m))}</td></tr>`;
          })
          .join("")}</tbody></table>`;
      return `<li class="pj-inv-row${e && !e.ok ? " refused" : ""}"><div class="pj-inv-head"><b>${esc(inv.code)}</b><span>${esc(DATE(inv.date))}</span><span class="pj-inv-what">${esc(inv.what)}</span></div>
<div class="pj-inv-bar" aria-hidden="true">${parts}</div><p class="pj-inv-lines">${lines}${missing}</p>${result}</li>`;
    }).join("");
  }

  /** The evaluator's refusal in the page's terms: amounts as money, the grant by its line in the rule. */
  function explain(error: string) {
    const over = /authority grant #\d+ on (\S+) permits at most (\d+) minor units of unit #\d+, but its generated legs total (\d+)/.exec(error);
    if (over) {
      const [, account, ceiling, total] = over;
      const grant = src.value
        .split("\n")
        .map((l) => l.trim())
        .find((l) => l.startsWith(`debit "${account}" upto`) || l.startsWith(`credit "${account}" upto`));
      return `Over the rule’s authority. The grant <code>${esc(grant ?? account ?? "")}</code> allows at most ${esc(money(ceiling!))} USD on <code>${esc(account!)}</code> for one invoice; this invoice’s legs there total ${esc(money(total!))}. Splitting the legs does not raise the ceiling, so a person has to post it.`;
    }
    return esc(error).replace(/`(.+?)`/g, "<code>$1</code>");
  }

  function drawCompile(r: Result) {
    if (!r.ok) {
      compileOut.innerHTML = `<span class="no-text">Engine error</span> ${esc(r.error ?? "")}`;
      return;
    }
    if (r.compiled)
      compileOut.innerHTML = `<span class="ok-text">Compiled</span> <code>${esc(r.name ?? "")}</code> · balanced for every event · IR digest <code title="${esc(r.ir_digest ?? "")}">${esc((r.ir_digest ?? "").slice(0, 16))}…</code> · ${Math.max(1, Math.round(r.ms))} ms`;
    else {
      const at = (r.line ?? 1) > 1 || (r.column ?? 1) > 1 ? ` at line ${r.line}, column ${r.column}` : "";
      compileOut.innerHTML = `<span class="no-text">Refused${at}</span> ${esc(r.message ?? "")}`;
      mark(r.line ?? 0, r.column ?? 0);
    }
  }

  function mark(line: number, column: number) {
    // Put the caret where the compiler points, without stealing focus from someone typing.
    if (document.activeElement === src || line < 1) return;
    const rows = src.value.split("\n");
    const at = rows.slice(0, line - 1).reduce((n, r) => n + r.length + 1, 0) + Math.max(0, column - 1);
    src.setSelectionRange(at, Math.min(src.value.length, at + 1));
  }

  async function run() {
    const mine = ++seq;
    const r = (await call("projects.policy", { source: src.value, invoices: request })) as Result;
    if (mine !== seq) return;
    drawCompile(r);
    if (r.ok && r.compiled) drawTotals(r);
    totals.classList.toggle("pj-stale", !(r.ok && r.compiled));
    reads.classList.toggle("pj-stale", !(r.ok && r.compiled));
    drawInvoices(r);
  }

  src.addEventListener("input", () => {
    for (const b of buttons) b.setAttribute("aria-pressed", "false");
    say.textContent = "Your edit. The compiler checks it as you type.";
    clearTimeout(timer);
    timer = window.setTimeout(run, 220);
  });
  for (const b of buttons)
    b.addEventListener("click", () => {
      const p = PRESETS.find(([key]) => key === b.dataset.preset)!;
      for (const x of buttons) x.setAttribute("aria-pressed", String(x === b));
      src.value = p[2];
      say.textContent = p[3];
      void run();
    });
  await run();
}
