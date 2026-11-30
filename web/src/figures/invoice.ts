/**
 * One invoice's tax two ways, by fa-money's `mul_rate` under a named rounding law: rounded on
 * every line and summed, or rounded once per tax rate on the invoice's net. Then the per-invoice
 * entry, valued into the book's functional currency by `value_legs`, which absorbs the rounding
 * residual into one designated converted leg; beside it, each leg converted on its own.
 */
import { call, money, type Reply } from "../client/engine";
import { $, $$, esc } from "./lib";

interface Line {
  item: string;
  amount: string;
  rate: string;
}
interface Preset {
  unit: string;
  law: string;
  /** What the rate charges, in column heads: "Tax" or "Service charge". */
  charge: string;
  /** Each rate, and the account its charge is credited to when that is not a tax payable. */
  rates: { name: string; num: string; den: string; account?: string; label?: string }[];
  lines: Line[];
  base: string;
  fx: string;
  say: string;
}
const L = (item: string, amount: string, rate: string): Line => ({ item, amount, rate });
const PRESETS: Record<string, Preset> = {
  tokyo: {
    unit: "JPY",
    law: "Floor",
    charge: "Tax",
    rates: [
      { name: "8%", num: "8", den: "100" },
      { name: "10%", num: "10", den: "100" },
    ],
    lines: [
      L("Onigiri ×2", "398", "8%"),
      L("Bento", "1280", "8%"),
      L("Green tea", "215", "8%"),
      L("Strawberries", "648", "8%"),
      L("Umbrella", "1980", "10%"),
      L("Batteries", "329", "10%"),
      L("Bread roll", "88", "8%"),
      L("Phone cable", "457", "10%"),
    ],
    base: "USD",
    fx: "1 / 154.60",
    say: "A Tokyo receipt with food at the reduced 8% and other goods at 10%. Japan’s qualified-invoice rules round consumption tax once per invoice for each rate, not line by line. Rounded down per line, the tax is 483 yen; once per rate, it is 486.",
  },
  nyc: {
    unit: "USD",
    law: "HalfUp",
    charge: "Tax",
    rates: [{ name: "8.875%", num: "8875", den: "100000" }],
    lines: [
      L("Coffee", "3.75", "8.875%"),
      L("Croissant", "4.25", "8.875%"),
      L("Notebook", "6.99", "8.875%"),
      L("Pens ×3", "2.29", "8.875%"),
      L("Phone case", "19.99", "8.875%"),
      L("USB cable", "9.49", "8.875%"),
      L("Umbrella", "14.99", "8.875%"),
      L("Mints", "2.49", "8.875%"),
      L("Sunglasses", "24.99", "8.875%"),
      L("Lip balm", "3.49", "8.875%"),
    ],
    base: "EUR",
    fx: "0.9214",
    say: "Ten items at New York City’s combined 8.875% sales tax. Rounded half up on every line, the tax is 8.22; rounded once on the receipt total, it is 8.23. Every line’s tax ends in a fraction of a cent, and rounding them one at a time loses a cent. One rate is assumed for every line to keep the example simple: in New York an unheated croissant sold to go is generally exempt.",
  },
  kwd: {
    unit: "KWD",
    law: "HalfEven",
    charge: "Service charge",
    rates: [{ name: "service 5%", num: "5", den: "100", account: "4100", label: "Service charge revenue" }],
    lines: [L("Room, 3 nights", "135.750", "service 5%"), L("Dinner", "18.375", "service 5%"), L("Laundry", "4.125", "service 5%"), L("Parking", "2.500", "service 5%"), L("Minibar", "3.885", "service 5%")],
    base: "USD",
    fx: "3.2537",
    say: "A Kuwaiti dinar hotel bill with a 5% service charge. Kuwait has no VAT, so the charge is not a tax: this entry credits it to service-charge revenue, where a hotel that passes it to staff would credit a payable instead. The dinar has three decimal places, so the smallest unit is one fils, and the same laws round to it.",
  },
};
const RATE_HINT = "A rate as written: a decimal, or a fraction such as 1 / 154.37";

/** A typed rate, as an exact integer fraction: "162.37" → 16237/100, "1 / 154.37" → 100/15437. */
function fraction(text: string): [bigint, bigint] | undefined {
  const dec = (s: string): [bigint, bigint] | undefined => {
    const m = /^\s*(\d+)(?:\.(\d+))?\s*$/.exec(s);
    if (!m) return undefined;
    const frac = m[2] ?? "";
    return [BigInt(m[1]! + frac), 10n ** BigInt(frac.length)];
  };
  const parts = text.split("/");
  if (parts.length === 1) {
    const r = dec(parts[0]!);
    return r && r[0] !== 0n ? r : undefined;
  }
  if (parts.length !== 2) return undefined;
  const a = dec(parts[0]!);
  const b = dec(parts[1]!);
  if (!a || !b || a[0] === 0n || b[0] === 0n) return undefined;
  return [a[0] * b[1], a[1] * b[0]];
}

export default async function (root: HTMLElement) {
  const tbody = $(root, "[data-lines]");
  const unitIn = $<HTMLSelectElement>(root, "[data-unit]");
  const lawIn = $<HTMLSelectElement>(root, "[data-law]");
  const baseIn = $<HTMLSelectElement>(root, "[data-base]");
  const fxIn = $<HTMLInputElement>(root, "[data-fx]");
  const groupsEl = $(root, "[data-groups]");
  const lawsEl = $(root, "[data-laws]");
  const legsEl = $(root, "[data-legs]");
  const say = $(root, "[data-say]");
  const presets = $$<HTMLButtonElement>(root, "[data-preset]");
  const chargeHead = $(root, "[data-charge-head]");
  let preset = PRESETS.tokyo!;
  let lines: Line[] = [];
  let story = "";
  let ticket = 0;
  fxIn.title = RATE_HINT;

  const drawLines = () => {
    tbody.innerHTML = lines
      .map(
        (l, i) =>
          `<tr data-row="${i}"><td><input class="nm" data-k="item" value="${esc(l.item)}" aria-label="Line ${i + 1} item" spellcheck="false"></td><td class="r"><input data-k="amount" value="${esc(l.amount)}" inputmode="decimal" aria-label="${esc(l.item)} net amount"></td><td><select data-k="rate" aria-label="${esc(l.item)} tax rate">${preset.rates.map((r) => `<option${r.name === l.rate ? " selected" : ""}>${esc(r.name)}</option>`).join("")}</select></td><td class="r num" data-tax="${i}"></td></tr>`,
      )
      .join("");
  };

  const load = (key: string) => {
    preset = PRESETS[key]!;
    lines = preset.lines.map((l) => ({ ...l }));
    unitIn.value = preset.unit;
    lawIn.value = preset.law;
    baseIn.value = preset.base;
    fxIn.value = preset.fx;
    chargeHead.textContent = `${preset.charge} on the line`;
    lawIn.setAttribute("aria-label", `Rounding law for the ${preset.charge.toLowerCase()}`);
    story = preset.say;
    for (const b of presets) b.classList.toggle("on", b.dataset.preset === key);
    drawLines();
    void update();
  };

  const update = async () => {
    const mine = ++ticket;
    const unit = unitIn.value;
    const fx = fraction(fxIn.value);
    fxIn.classList.toggle("bad", !fx);
    const reply: Reply = await call("exact.invoice", {
      unit,
      law: lawIn.value,
      rates: preset.rates,
      lines: lines.map((l) => ({ amount: l.amount.replaceAll(",", ""), rate: l.rate })),
      ...(fx && baseIn.value !== unit ? { base: baseIn.value, fx_num: String(fx[0]), fx_den: String(fx[1]), fx_law: "HalfEven" } : {}),
    });
    if (mine !== ticket) return;
    for (const input of $$<HTMLInputElement>(tbody, "input")) input.classList.remove("bad");
    if (!reply.ok) {
      const bad = lines.findIndex((l) => (reply.error ?? "").startsWith(`\`${l.amount.replaceAll(",", "")}\``));
      if (bad >= 0) $<HTMLInputElement>(tbody, `[data-row="${bad}"] [data-k="amount"]`).classList.add("bad");
      say.innerHTML = `<b class="no-text">Refused by fa-money:</b> <code>${esc(reply.error ?? "")}</code>${/ExceedsScale/.test(reply.error ?? "") ? ` A ${esc(unit)} amount has ${reply.error?.match(/scale: (\d+)/)?.[1]} decimal places, and fa-money will not round what was typed.` : ""}`;
      root.classList.add("stale");
      return;
    }
    root.classList.remove("stale");
    const scale = reply.scale as number;
    const m = (x: string | bigint) => money(x, scale);
    (reply.lines as { tax: string }[]).forEach((l, i) => {
      const cell = tbody.querySelector(`[data-tax="${i}"]`);
      if (cell) cell.textContent = m(l.tax);
    });
    const groups = reply.groups as { name: string; rate: string; net: string; per_line: string; per_invoice: string }[];
    const totalLine = groups.reduce((a, g) => a + BigInt(g.per_line), 0n);
    const totalInvoice = groups.reduce((a, g) => a + BigInt(g.per_invoice), 0n);
    const net = groups.reduce((a, g) => a + BigInt(g.net), 0n);
    groupsEl.innerHTML = `<div class="iv-tscroll"><table class="data iv-groups"><thead><tr><th>${esc(preset.charge)} rate</th><th class="r">Net</th><th class="r">Per line</th><th class="r">Once per invoice</th><th class="r">Difference</th></tr></thead><tbody>${groups
      .map((g) => {
        const d = BigInt(g.per_invoice) - BigInt(g.per_line);
        return `<tr><td>${esc(g.name)} <span class="iv-frac">${esc(g.rate)}</span></td><td class="r num">${m(g.net)}</td><td class="r num">${m(g.per_line)}</td><td class="r num">${m(g.per_invoice)}</td><td class="r num ${d ? "iv-diff" : ""}">${d ? m(d) : "0"}</td></tr>`;
      })
      .join("")}<tr class="iv-total"><td>Invoice</td><td class="r num">${m(net)}</td><td class="r num">${m(totalLine)}</td><td class="r num">${m(totalInvoice)}</td><td class="r num ${totalInvoice !== totalLine ? "iv-diff" : ""}">${totalInvoice !== totalLine ? m(totalInvoice - totalLine) : "0"}</td></tr></tbody></table></div>`;
    const byLaw = reply.by_law as { law: string; per_line: string; per_invoice: string }[];
    lawsEl.innerHTML = `<p class="micro">The whole invoice’s ${esc(preset.charge.toLowerCase())} under each law</p><div class="iv-laws">${byLaw
      .map((r) => {
        const d = BigInt(r.per_invoice) - BigInt(r.per_line);
        return `<div class="iv-law${r.law === lawIn.value ? " on" : ""}"><b>${esc(r.law)}</b><span>${m(r.per_line)}</span><span>${m(r.per_invoice)}</span><i class="${d ? "iv-diff" : ""}">${d ? (d > 0n ? "+" : "−") + m(d < 0n ? -d : d) : "same"}</i></div>`;
      })
      .join("")}</div><p class="iv-key"><span>per line</span><span>once per rate</span></p>`;
    // The per-invoice entry in the functional currency.
    if (reply.legs) {
      const bs = reply.base_scale as number;
      const b = (x: string | bigint) => money(x, bs);
      const legs = reply.legs as { account: string; name: string; side: "D" | "C"; m: string; alone: string; base?: string }[];
      const res = reply.residual as { leg: number; by: string } | undefined;
      const sumSide = (side: string, key: "alone" | "base") => legs.filter((l) => l.side === side).reduce((a, l) => a + BigInt(l[key] ?? "0"), 0n);
      const aloneD = sumSide("D", "alone");
      const aloneC = sumSide("C", "alone");
      legsEl.innerHTML = `<p class="micro">The per-invoice entry, valued in ${esc(baseIn.value)} at ${esc(fxIn.value)} (HalfEven)</p><div class="iv-tscroll"><table class="data iv-legs"><thead><tr><th>Leg</th><th class="r">${esc(unit)}</th><th class="r">Each leg alone</th><th class="r">value_legs</th></tr></thead><tbody>${legs
        .map(
          (l, i) =>
            `<tr${res && res.leg === i ? ' class="iv-absorb"' : ""}><td><span class="iv-side ${l.side}">${l.side === "D" ? "Dr" : "Cr"}</span> ${esc(l.account)} ${esc(l.name)}</td><td class="r num">${m(l.m)}</td><td class="r num">${b(l.alone)}</td><td class="r num">${l.base ? b(l.base) : "refused"}${res && res.leg === i ? ` <i>${BigInt(res.by) > 0n ? "+" : "−"}${b(BigInt(res.by) < 0n ? -BigInt(res.by) : BigInt(res.by))}</i>` : ""}</td></tr>`,
        )
        .join("")}<tr class="iv-total"><td>Debits − credits</td><td class="r num">0</td><td class="r num ${aloneD !== aloneC ? "iv-diff" : ""}">${aloneD === aloneC ? "0" : b(aloneD - aloneC)}</td><td class="r num">${reply.valuation_refused ? "refused" : b(BigInt(reply.base_debits) - BigInt(reply.base_credits))}</td></tr></tbody></table></div><p class="fine">${
        reply.valuation_refused
          ? `fa-money refused the valuation: ${esc(reply.valuation_refused)}`
          : res
            ? `Converted one by one, the legs do not balance in ${esc(baseIn.value)}. <code>value_legs</code> does not add a rounding leg: it moves the ${b(BigInt(res.by) < 0n ? -BigInt(res.by) : BigInt(res.by))} difference into the valuation of one converted leg, the largest on the side that needs it, and records which.`
            : `At this rate the converted legs balance on their own, so <code>value_legs</code> absorbs nothing. Change the rate to find one that does not.`
      }</p>`;
    } else
      legsEl.innerHTML = !fx
        ? `<p class="fine no-text">“${esc(fxIn.value)}” is not a rate fa-money can take. Write a positive decimal, such as 0.9214, or one over a price, such as 1 / 154.60; the page turns it into an exact fraction of two integers.</p>`
        : `<p class="fine">Choose a functional currency other than ${esc(unit)} to value the entry.</p>`;
    say.innerHTML = `${esc(story)} <span class="ms">fa-money: ${lines.length} lines, ${groups.length} rate${groups.length > 1 ? "s" : ""}, nine laws both ways${reply.legs ? ", and a valuation" : ""}, in ${reply.ms.toFixed(1)} ms.</span>`;
  };

  tbody.addEventListener("input", (event) => {
    const el = event.target as HTMLInputElement | HTMLSelectElement;
    const row = Number(el.closest<HTMLElement>("[data-row]")?.dataset.row);
    const k = el.dataset.k as keyof Line;
    lines[row]![k] = el.value;
    if (k !== "item") {
      story = "";
      for (const b of presets) b.classList.remove("on");
      void update();
    }
  });
  let timer = 0;
  fxIn.addEventListener("input", () => {
    clearTimeout(timer);
    timer = window.setTimeout(() => void update(), 160);
  });
  for (const el of [unitIn, lawIn, baseIn]) el.addEventListener("change", () => void update());
  $(root, "[data-presets]").addEventListener("click", (event) => {
    const b = (event.target as Element).closest<HTMLButtonElement>("[data-preset]");
    if (b) load(b.dataset.preset!);
  });
  load("tokyo");
}
