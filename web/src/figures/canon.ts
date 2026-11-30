/**
 * A live Canon editor. fa-canon compiles the rule in this tab: it parses, type-checks units, resolves
 * rounding laws and proves the rule balanced per unit, or names the line and column it refuses. A
 * compiled rule is then evaluated against a sealed event of the kind it names, with the resources
 * and inputs it declares, and the legs, digests and authority ceilings come back from the same
 * code the CLI runs. Presets include two real policies: Japanese consumption tax rounded once per
 * rate, and a month-end accrual that schedules its own reversal.
 */
import { call } from "../client/engine";
import { $, $$, esc } from "./lib";

const BASE = `rule sale_with_tax v1 for event Sale {
  inputs { as_of: date }
  authority {
    debit "1200" upto "10700.00 USD" dims { cost_center = "CC10" }
    credit "4000" upto "10000.00 USD"
    credit "2300" upto "700.00 USD"
  }
  let net = event.resource("net", "USD")
  let tax = net * 7 / 100 round HalfEven
  debit "1200" net + tax dims { cost_center = "CC10" }
  credit "4000" net
  credit "2300" tax
  effective as_of
}`;

const JAPAN = `rule sale_jp_qualified v1 for event Sale {
  inputs { as_of: date }
  let food = event.resource("food", "JPY")
  let other = event.resource("other", "JPY")
  # Consumption tax: once per invoice for each rate, rounded down
  let tax8 = food * 8 / 100 round Floor
  let tax10 = other * 10 / 100 round Floor
  debit "1200" food + other + tax8 + tax10
  credit "4000" food dims { product = "food" }
  credit "4000" other dims { product = "general" }
  credit "2310" tax8
  credit "2320" tax10
  effective as_of
}`;

const ACCRUAL = `rule accrue_utilities v1 for event Accrual produces Adjusting {
  inputs { as_of: date, back: date }
  authority {
    debit "6100" upto "25000.00 USD" dims { cost_center = "CC10" }
    credit "2100" upto "25000.00 USD"
  }
  let bill = event.resource("estimate", "USD")
  debit "6100" bill dims { cost_center = "CC10" }
  credit "2100" bill
  effective as_of
  reverses back
}`;

const PRESETS: Record<string, { src: string; values: Record<string, string>; say: string }> = {
  base: {
    src: BASE,
    values: { net: "1234.57" },
    say: "The README’s rule. Seven percent of 1,234.57 is 86.4199, which HalfEven books as 86.42. The compiler has already proved that 1200 = 4000 + 2300 for every possible net amount, not just this one.",
  },
  japan: {
    src: JAPAN,
    values: { food: "2629", other: "2766" },
    say: "A Japanese sale with food at the reduced 8% and other goods at 10%, tax rounded down once per rate: 210 and 276 yen, the same as the invoice figure above. The proof covers both rates at once: 1200 equals the two revenue legs plus the two tax legs, whatever the amounts.",
  },
  accrual: {
    src: ACCRUAL,
    values: { estimate: "18420.00", as_of: "2026-03-31", back: "2026-04-01" },
    say: "A month-end accrual of an unbilled utility estimate. The rule produces an Adjusting entry dated 31 March and schedules its reversal for 1 April, when the real bill arrives. Move the reversal date to 31 March or earlier and evaluation refuses: a reversal has to come after the entry it reverses.",
  },
  droptax: {
    src: BASE.replace('  credit "2300" tax\n', ""),
    values: { net: "1234.57" },
    say: "Without the tax credit, debits exceed credits by the tax. Canon does not add a balancing leg: the rule does not compile.",
  },
  plus1: {
    src: BASE.replace('credit "2300" tax\n', 'credit "2300" tax + 1\n'),
    values: { net: "1234.57" },
    say: "A bare 1 has no unit. One dollar? One yen? One cent? The compiler will not guess.",
  },
  noround: {
    src: BASE.replace(" round HalfEven", ""),
    values: { net: "1234.57" },
    say: "Every division that can leave a remainder has to name the law that rounds it.",
  },
  badlaw: {
    src: BASE.replace("round HalfEven", "round Banker"),
    values: { net: "1234.57" },
    say: "Laws resolve against the registered set at compile time, so a rule cannot cite a law the code does not implement.",
  },
  over: {
    src: BASE,
    values: { net: "10000.01" },
    say: "The rule compiles, but its authority block caps receivables at 10,700.00. One cent more and evaluation refuses. Splitting the leg in two would not help, because the ceiling covers the whole cell.",
  },
  tie: {
    src: BASE,
    values: { net: "1.50" },
    say: "Seven percent of 1.50 is 0.105, exactly half a cent. HalfEven books 0.10. Change the law to HalfUp and it books 0.11. The IR digest changes too, because the rounding law is part of the rule’s identity.",
  },
};

const KEYWORDS = "rule|for|event|inputs|let|debit|credit|effective|round|authority|upto|dims|produces|reverses|date|amount";
const LAWS = "HalfUp|HalfDown|HalfEven|HalfAwayFromZero|HalfTowardZero|Ceiling|Floor|TowardZero|AwayFromZero";
const TOKEN = new RegExp(`(#.*$)|("(?:[^"\\\\]|\\\\.)*")|\\b(${KEYWORDS}|v\\d+)\\b|\\b(${LAWS})\\b|(\\b\\d+\\b)`, "gm");

/** Source text as coloured spans: the same characters, so it lies exactly under the textarea. */
function highlight(src: string) {
  let out = "";
  let at = 0;
  for (const m of src.matchAll(TOKEN)) {
    out += esc(src.slice(at, m.index));
    const cls = m[1] ? "c" : m[2] ? "s" : m[3] ? "k" : m[4] ? "l" : "n";
    out += `<span class="${cls}">${esc(m[0])}</span>`;
    at = m.index! + m[0].length;
  }
  return out + esc(src.slice(at)) + "\n";
}

interface Leg {
  side: "D" | "C";
  account: string;
  amount: string;
  m: string;
  dims: string[];
}
interface Field {
  name: string;
  kind: "resource" | "date" | "amount";
  unit?: string;
}

/**
 * What the event and the inputs must supply, read from the source so the page can offer a field
 * for each. This is only the form: fa-canon parses and checks the rule itself.
 */
function fields(src: string): { kind: string; list: Field[] } {
  const kind = /\bfor\s+event\s+(\w+)/.exec(src)?.[1] ?? "Sale";
  const list: Field[] = [];
  for (const m of src.matchAll(/event\.resource\(\s*"([^"]+)"\s*,\s*"([A-Z]+)"\s*\)/g))
    if (!list.some((f) => f.name === m[1])) list.push({ name: m[1]!, kind: "resource", unit: m[2] });
  const inputs = /\binputs\s*\{([^}]*)\}/.exec(src)?.[1] ?? "";
  for (const m of inputs.matchAll(/(\w+)\s*:\s*(date|amount\(\s*"([A-Z]+)"\s*\))/g))
    list.push(m[2] === "date" ? { name: m[1]!, kind: "date" } : { name: m[1]!, kind: "amount", unit: m[3] });
  return { kind, list };
}

export default async function (root: HTMLElement) {
  const src = $<HTMLTextAreaElement>(root, "[data-src]");
  const hl = $(root, "[data-hl]");
  const gutter = $(root, "[data-gutter]");
  const fieldsEl = $(root, "[data-fields]");
  const eventTitle = $(root, "[data-event-title]");
  const verdict = $(root, "[data-verdict]");
  const legsEl = $(root, "[data-legs]");
  const digests = $(root, "[data-digests]");
  const editor = $(root, "[data-editor]");
  const presets = $$<HTMLButtonElement>(root, "[data-preset]");
  let story = PRESETS.base!.say;
  let lastDigest = "";
  let ticket = 0;
  let timer = 0;
  let shape = "";
  const values: Record<string, string> = {};

  const paint = (err?: { line: number; column: number }) => {
    const lines = src.value.split("\n");
    hl.innerHTML = highlight(src.value);
    gutter.innerHTML = lines.map((_, i) => `<span class="${err && err.line === i + 1 ? "bad" : ""}">${i + 1}</span>`).join("");
    editor.querySelector(".xerr")?.remove();
    if (err && err.line >= 1 && err.line <= lines.length) {
      const mark = document.createElement("span");
      mark.className = "xerr";
      mark.style.setProperty("--line", String(err.line - 1));
      mark.style.setProperty("--col", String(err.column - 1));
      $(editor, ".code-in").append(mark);
    }
  };

  /** One field per resource and declared input; rebuilt only when that list changes. */
  const form = () => {
    const f = fields(src.value);
    const next = `${f.kind}|${f.list.map((x) => `${x.name}:${x.kind}:${x.unit ?? ""}`).join(",")}`;
    if (next === shape) return f;
    shape = next;
    eventTitle.textContent = `The recorded event: ${f.kind === "Accrual" ? "an" : "a"} ${f.kind}, and the rule’s inputs`;
    fieldsEl.innerHTML = f.list
      .map((x) => {
        const v = values[x.name] ?? (x.kind === "date" ? "2026-03-20" : "100.00");
        values[x.name] = v;
        const label = x.kind === "resource" ? `Resource “${x.name}”, ${x.unit}` : x.kind === "date" ? `Input ${x.name}, a date` : `Input ${x.name}, ${x.unit}`;
        return `<label class="field"><span>${esc(label)}</span><input data-field="${esc(x.name)}" value="${esc(v)}" spellcheck="false" ${x.kind === "date" ? "" : 'inputmode="decimal"'} aria-label="${esc(label)}"${x.kind === "date" ? "" : ` title="Type another unit after the number, such as 1234.57 EUR, to see the rule refuse it"`}></label>`;
      })
      .join("");
    return f;
  };

  const compile = async () => {
    const mine = ++ticket;
    const f = form();
    for (const input of $$<HTMLInputElement>(fieldsEl, "input")) input.classList.remove("bad");
    // An amount typed with its own unit ("1234.57 EUR") is sent as typed, so the rule can refuse it.
    const withUnit = (v: string, unit?: string) => {
      const t = v.trim().replaceAll(",", "");
      return /\s[A-Za-z]{2,}$/.test(t) ? t : `${t} ${unit}`;
    };
    const resources = f.list.filter((x) => x.kind === "resource").map((x) => ({ label: x.name, amount: withUnit(values[x.name] ?? "", x.unit) }));
    const inputs = Object.fromEntries(
      f.list.filter((x) => x.kind !== "resource").map((x) => [x.name, x.kind === "date" ? (values[x.name] ?? "").trim() : withUnit(values[x.name] ?? "", x.unit)]),
    );
    const parsed = resources.length ? ((await call("parse", { texts: resources.map((r) => r.amount) })).amounts as { ok: boolean; error?: string; text: string }[]) : [];
    const badAmount = parsed.findIndex((p) => !p.ok);
    const badDate = f.list.find((x) => x.kind === "date" && !/^\d{4}-\d{2}-\d{2}$/.test((values[x.name] ?? "").trim()));
    const request: Record<string, unknown> = { source: src.value };
    if (badAmount < 0 && !badDate) {
      request.event = { kind: f.kind, resources, occurred_on: (inputs.as_of as string | undefined) ?? "2026-03-20" };
      request.inputs = inputs;
    }
    const reply = await call("canon", request);
    if (mine !== ticket) return;
    if (badAmount >= 0) $<HTMLInputElement>(fieldsEl, `[data-field="${resources[badAmount]!.label}"]`).classList.add("bad");
    if (badDate) $<HTMLInputElement>(fieldsEl, `[data-field="${badDate.name}"]`).classList.add("bad");
    const ms = `<span class="ms">fa-canon, ${reply.ms.toFixed(1)} ms</span>`;
    const tell = story ? `<p class="canon-say">${esc(story)}</p>` : "";
    if (!reply.ok && reply.compiled === undefined) {
      paint();
      verdict.innerHTML = `<div class="xcv no"><b>The engine refused the request</b><p>${esc(reply.error ?? "")}</p></div>${tell}`;
      return;
    }
    if (reply.compiled === false) {
      paint({ line: reply.line, column: reply.column });
      verdict.innerHTML = `<div class="xcv no"><p class="xcv-head"><b>Does not compile</b><span>line ${reply.line}, column ${reply.column}</span></p><p class="xcv-msg">${esc(reply.message)}</p><p class="xcv-then">A rule that does not compile cannot be proposed, activated or derived from, so nothing it would have posted can post. ${ms}</p></div>${tell}`;
      legsEl.innerHTML = "";
      digests.innerHTML = "";
      lastDigest = "";
      return;
    }
    paint();
    const changed = lastDigest && lastDigest !== reply.ir_digest;
    lastDigest = reply.ir_digest;
    const d = reply.derivation as { effective: string; reverse_on?: string | null; event_digest: string; inputs_digest: string; legs: Leg[]; balanced: boolean } | undefined;
    const why =
      badAmount >= 0
        ? `“${esc(parsed[badAmount]!.text)}”: fa-money says <code>${esc(parsed[badAmount]!.error ?? "")}</code>.`
        : badDate
          ? `The ${esc(badDate.name)} input is a date, written 2026-03-20.`
          : reply.eval_error
            ? esc(reply.eval_error)
            : reply.error
              ? esc(reply.error)
              : "";
    const kind = fields(src.value).kind;
    verdict.innerHTML = `<div class="xcv ${d ? "ok" : "warn"}"><p class="xcv-head"><b>${d ? "Compiled and proved balanced" : "Compiled, then refused at evaluation"}</b><span>${esc(reply.name)}</span></p>${
      d ? `<p class="xcv-msg">Debits equal credits in every unit, for every event this rule can match.</p>` : `<p class="xcv-msg">${why}</p>`
    }<p class="xcv-then">${d ? `Derived from the ${esc(kind)}: ${d.legs.length} legs, effective ${esc(d.effective)}${d.reverse_on ? `, reversing on ${esc(d.reverse_on)}` : ""}.` : "The rule is sound; this event and its inputs are not allowed through it."} ${ms}</p></div>${tell}`;
    if (d) {
      // Totals per unit, from fa-money's own rendering of each leg.
      const units = new Map<string, { scale: number; dr: bigint; cr: bigint }>();
      for (const l of d.legs) {
        const [num, unit = ""] = l.amount.split(" ");
        const u = units.get(unit) ?? { scale: (num!.split(".")[1] ?? "").length, dr: 0n, cr: 0n };
        if (l.side === "D") u.dr += BigInt(l.m);
        else u.cr += BigInt(l.m);
        units.set(unit, u);
      }
      const fmt = (m: bigint, scale: number) => {
        const s = m.toString().padStart(scale + 1, "0");
        const int = s.slice(0, s.length - scale).replace(/\B(?=(\d{3})+(?!\d))/g, ",");
        return scale ? `${int}.${s.slice(s.length - scale)}` : int;
      };
      legsEl.innerHTML = `<thead><tr><th>Side</th><th>Account</th><th class="r">Amount</th><th>Dimensions</th></tr></thead><tbody>${d.legs
        .map(
          (l) =>
            `<tr class="${l.side === "D" ? "dr" : "cr"}"><td>${l.side === "D" ? "Debit" : "Credit"}</td><td>${esc(l.account)}</td><td class="r num">${esc(l.amount)}</td><td>${l.dims.map((x) => `<code>${esc(x)}</code>`).join(" ")}</td></tr>`,
        )
        .join("")}</tbody><tfoot>${[...units]
        .map(
          ([unit, u]) =>
            `<tr><td colspan="2">Debits · Credits ${esc(unit)}</td><td class="r num">${fmt(u.dr, u.scale)} · ${fmt(u.cr, u.scale)}</td><td>${u.dr === u.cr ? `<span class="ok-text">balanced ✓</span>` : `<span class="no-text">unbalanced</span>`}</td></tr>`,
        )
        .join("")}</tfoot>`;
    } else legsEl.innerHTML = "";
    const short = (h: string) => `${h.slice(0, 16)}…${h.slice(-6)}`;
    digests.innerHTML = `<div class="xdg${changed ? " xchanged" : ""}"><small>IR digest${changed ? " · changed" : ""}</small><code title="${esc(reply.ir_digest)}">${short(reply.ir_digest)}</code><span>The rule’s content address. The same source always compiles to it.</span></div>${
      d
        ? `<div class="xdg"><small>Event digest</small><code title="${esc(d.event_digest)}">${short(d.event_digest)}</code><span>The sealed ${esc(kind)} it derived from.</span></div><div class="xdg"><small>Inputs digest</small><code title="${esc(d.inputs_digest)}">${short(d.inputs_digest)}</code><span>The declared inputs, each one bound.</span></div>`
        : ""
    }`;
  };

  const soon = () => {
    paint();
    clearTimeout(timer);
    timer = window.setTimeout(() => void compile(), 140);
  };

  const load = (key: string) => {
    const p = PRESETS[key]!;
    src.value = p.src;
    for (const k of Object.keys(values)) delete values[k];
    Object.assign(values, { as_of: p.values.as_of ?? "2026-03-20" }, p.values);
    shape = "";
    lastDigest = "";
    story = p.say;
    for (const b of presets) b.classList.toggle("on", b.dataset.preset === key);
    paint();
    void compile();
  };
  const edited = () => {
    story = "";
    for (const b of presets) b.classList.remove("on");
    soon();
  };
  src.addEventListener("input", edited);
  src.addEventListener("keydown", (event) => {
    // Tab indents by two spaces, as the rule is written, instead of leaving the editor.
    if (event.key !== "Tab" || event.shiftKey) return;
    event.preventDefault();
    const { selectionStart: a, selectionEnd: b } = src;
    src.setRangeText("  ", a, b, "end");
    edited();
  });
  fieldsEl.addEventListener("input", (event) => {
    const input = event.target as HTMLInputElement;
    if (!input.dataset.field) return;
    values[input.dataset.field] = input.value;
    edited();
  });
  $(root, "[data-presets]").addEventListener("click", (event) => {
    const b = (event.target as Element).closest<HTMLButtonElement>("[data-preset]");
    if (b) load(b.dataset.preset!);
  });
  load("base");
}
