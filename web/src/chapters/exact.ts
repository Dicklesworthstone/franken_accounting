import { readFileSync } from "node:fs";
import { join } from "node:path";
import { lawCount, laws, repoRoot } from "../data";
import { escape, planUrl, repo } from "../layout";
import { chapterClose, chapterOpen, embed, figure, range, section, spell, type Chapter } from "../parts";

/** Each rounding law's one-line definition, from the registry the code is gated against. */
const roundingDefs = (Bun.TOML.parse(readFileSync(join(repoRoot, "registries/rounding_laws.toml"), "utf8")) as { law: { name: string; definition: string }[] }).law.map(
  (l) => [l.name, l.definition] as const,
);
const LAW_NAMES = roundingDefs.map(([name]) => name);
const canvasNote =
  "Cost centers as cells, shaded by headcount; a white dot marks one that received one more minor unit than its floor. Arrow keys move between cost centers.";

export const exact: Chapter = {
  id: "exact",
  number: "03",
  label: "Exactness",
  short: "Exact",
  icon: "exact",
  colour: "#f5c04a",
  title: "No float *ever* touches an amount.",
  thesis: `Amounts are 128-bit integers at the unit’s registered scale. Every rounding, allocation and conversion names one of ${lawCount} registered laws, and fa-money refuses to round without one. Posting rules compile only if they provably balance. No comparison has a tolerance, and no balancing leg is ever invented.`,
  blurb:
    "fa-money in the browser: 4,096-way allocations with receipts that refuse a moved cent, tax per line or per invoice, nine rounding laws, and posting rules that must balance to compile.",
  card: {
    figure: "chargeback",
    crop: ".cb-field canvas",
    headline: "Every leftover cent *has an address*.",
    line: "A shared-services pool charged to 340 cost centers by headcount. Each lit cell got one more cent, by law, and a receipt proves it.",
    facts: ["fa-money · LargestRemainder", "receipts refuse a moved cent", "nine rounding laws, no floats"],
  },
  sections: [
    ["allocate", "Allocation laws"],
    ["chargeback", "At scale"],
    ["fx", "Rounding laws"],
    ["invoice", "Tax and valuation"],
    ["schedule", "Schedules"],
    ["canon", "Rules that compile"],
  ],
};

const reg = (file: string) => `${repo}/blob/main/registries/${file}`;
const src = (file: string) => `${repo}/blob/main/crates/fa-money/src/${file}`;
const opts = (list: string[], on: string) => list.map((v) => `<option value="${v}"${v === on ? " selected" : ""}>${v}</option>`).join("");
const UNITS = ["USD", "EUR", "GBP", "JPY", "CHF", "KWD", "BTC"];
const presetRow = (list: [string, string][]) =>
  `<div class="btnrow presets" data-presets>${list.map(([k, t], i) => `<button type="button" class="preset${i ? "" : " on"}" data-preset="${k}">${escape(t)}</button>`).join("")}</div>`;

export const renderExact = () =>
  chapterOpen(exact) +
  section({
    id: "allocate",
    eyebrow: "Allocation laws",
    title: "Every leftover cent *has an address*.",
    kicker: `Split 100.00 three ways and one cent is left over. A ledger can round each line and let the total drift, or tip the difference onto the last line without saying so. fa-money has ${spell(laws.allocation.length)} registered allocation laws. Each conserves the total to the last minor unit, and each says where every leftover unit went. Change the total, the weights or the caps: every row below is fa-money’s answer, computed in this tab.`,
    more: ["The allocation law registry", reg("allocation_laws.toml")],
    body: figure({
      name: "allocate",
      todo: "Edit the total and the targets. Watch where the leftover goes.",
      kind: "live",
      source: ["money"],
      room: [1500, 1150, 980],
      body: `<div class="alloc">
${presetRow([
  ["three", "100.00 three ways"],
  ["cent", "One cent, four ways"],
  ["rent", "Rent by floor area"],
  ["yen", "Yen have no cents"],
  ["short", "Caps too small"],
])}
<div class="alloc-grid">
<div class="alloc-setup">
<div class="alloc-total"><label class="field"><span>Total</span><input data-total inputmode="decimal" value="100.00" spellcheck="false" aria-label="Total to allocate"></label><label class="field"><span>Unit</span><select data-unit aria-label="Unit">${opts(["USD", "JPY", "KWD", "BTC"], "USD")}</select></label></div>
<table class="data targets"><thead><tr><th>Target</th><th class="r">Weight</th><th class="r" title="ByUnitsThenValue breaks equal remainders by this value">Value</th><th class="r" title="Waterfall fills each target up to its cap">Cap</th><th></th></tr></thead><tbody data-targets></tbody></table>
<div class="alloc-more"><button type="button" class="btn sm" data-add>+ Add a target</button><label class="field xinline"><span>Tiered: all to the first target up to</span><input data-band inputmode="decimal" value="30.00" spellcheck="false" aria-label="Tiered first band"></label><label class="field xinline"><span>Named residual goes to</span><select data-target aria-label="Residual recipient"></select></label></div>
<p class="alloc-say" data-say aria-live="polite"></p>
</div>
<div class="alloc-laws" data-laws aria-live="polite"></div>
<div class="alloc-naive"><div class="alloc-naive-head"><p class="micro">The usual shortcut: round each line on its own</p><p class="alloc-key"><span class="lost">unallocated</span><span class="made">invented</span><span class="even">conserved</span></p></div><div class="naive-scroll"><table class="data naive" data-naive></table></div></div>
<div class="xfloat" data-float></div>
</div>
</div>`,
      note: `Each law runs through fa-money’s \`AllocationRequest::execute\`, which checks the law against the registry catalog and re-proves conservation in 256-bit arithmetic before it returns a share: \`LargestRemainder\`, \`ProRataResidualToNamed\`, \`Waterfall\`, \`Tiered\`, \`EqualSplitResidualFirst\` and \`ByUnitsThenValue\`. The per-line grid is \`pro_rata_residual_to_named\` under each of the nine rounding laws: its transcript keeps every independently rounded share and the signed residual it then hands to the named target. Totals and caps are parsed by \`Amount::parse\`, which refuses digits beyond the unit’s scale. The float row is the browser’s own arithmetic, for contrast only.`,
    }),
  }) +
  section({
    id: "chargeback",
    eyebrow: "At scale",
    title: "340 cost centers, *one receipt*.",
    kicker:
      "Last quarter’s IT shared services cost 4,817,293.17 dollars, charged back to 340 cost centers by headcount. Round each charge to the cent on its own and the charges no longer add up to the pool. Largest remainder gives every cost center the floor of its exact share, then hands the leftover cents, one each, to the largest fractional remainders. fa-money then writes a receipt: the request, every share and the rounding transcript. The receiving controller recomputes it from their own headcounts and compares every byte, so a cent or a person moved between two cost centers is caught even though the total still foots.",
    more: ["Allocation receipts in fa-money", src("allocation/receipt.rs")],
    body: figure({
      name: "chargeback",
      todo: "Point at a cost center. Change the pool, the unit, the count, or the shortcut’s law.",
      kind: "live",
      source: ["money", "tree"],
      room: [1180, 920, 860],
      body: `<div class="cb">
<div class="cb-top"><div class="btnrow presets cb-sizes" data-sizes role="group" aria-label="Number of cost centers"></div>
<div class="cb-inputs"><label class="field"><span>Pool</span><input data-total inputmode="decimal" value="4817293.17" spellcheck="false" aria-label="Cost pool to charge back"></label><label class="field"><span>Unit</span><select data-unit aria-label="Unit">${opts(["USD", "EUR", "JPY", "KWD", "BTC"], "USD")}</select></label><label class="field"><span>Shortcut rounds each line by</span><select data-law aria-label="Rounding law for the line-by-line shortcut">${opts(LAW_NAMES, "HalfEven")}</select></label></div></div>
<div class="cb-big" data-big aria-live="polite"></div>
<div class="cb-grid"><div class="cb-field"><canvas tabindex="0" aria-label="${escape(canvasNote)}"></canvas><p class="cb-hover" data-hover aria-live="polite"></p></div>
<div class="cb-side"><div class="cb-laws"><p class="micro">Line by line, under each law: what is left over</p><div data-laws></div><p class="cb-key"><span class="made">more than the pool</span><span class="lost">less than the pool</span></p></div><div class="cb-receipt" data-receipt></div></div></div>
<p class="cb-say" data-say aria-live="polite"></p></div>`,
      note: "The headcounts are synthetic: a seeded draw between 2 and 180 people per cost center, the same on every visit. The allocation is fa-money’s `AllocationRequest::execute` under LargestRemainder; the lit cells are the ones whose share is one minor unit above the floor of the exact share, which fa-money’s Floor transcript gives. The receipt is fa-money’s `receipt_bytes`, replayed by `replay_receipt_for` against the recipient’s own request, and its digest is the verifier’s BLAKE3. The allocation catalog caps one request at 4,096 targets, so 4,097 is refused whole.",
    }),
  }) +
  section({
    id: "fx",
    eyebrow: "Rounding laws",
    title: "Nine ways to round. *You name one.*",
    kicker: `Convert 1,234.57 euros to yen and the answer falls between two whole yen. Which yen you book is a policy, and the hardware should not be choosing it. fa-money converts at an exact rational rate under a metered arithmetic budget, and refuses to round unless the caller names one of the ${spell(laws.rounding.length)} registered laws. The oracle recomputes every row with its own arithmetic, and the page shows whether they agree.`,
    more: ["The rounding law registry", reg("rounding_laws.toml")],
    body: figure({
      name: "fx",
      todo: "Pick a conversion, or type your own amount and rate.",
      kind: "live",
      source: ["money", "oracle"],
      room: [1180, 900, 820],
      body: `<div class="fxfig">
${presetRow([
  ["eurjpy", "Euros to yen"],
  ["tie", "A tie the float misses"],
  ["refund", "A refund on a tie"],
  ["kwd", "Dollars to dinars"],
  ["btc", "Dollars to bitcoin"],
])}
<div class="fx-inputs"><label class="field"><span>Amount</span><input data-amount inputmode="decimal" value="1234.57" spellcheck="false" aria-label="Amount"></label><label class="field"><span>From</span><select data-from aria-label="From unit">${opts(UNITS, "EUR")}</select></label><label class="field fx-rate"><span>Rate, as written</span><input data-rate value="162.37" spellcheck="false" aria-label="Rate: a decimal, or a fraction such as 1 / 97342.15"></label><label class="field"><span>To</span><select data-to aria-label="To unit">${opts(UNITS, "JPY")}</select></label></div>
<div class="fx-exact" data-exact aria-live="polite"></div>
<div class="fx-table" data-laws></div>
<div class="xfloat" data-float></div>
</div>${embed("rounding", Object.fromEntries(roundingDefs))}`,
      note: "Each row is `Amount::convert` in fa-money, at an exact rational rate under a metered arithmetic budget. The oracle column is `fa_reference::fx::round_convert`, written separately for testing; it checks magnitudes only, so it is blank for a negative amount. The exact quotient, its remainder in lowest terms and its decimal digits come from the engine’s 256-bit arithmetic; the page only writes the typed rate as a fraction of two integers. The float row is the browser’s own arithmetic, for contrast only.",
    }),
  }) +
  section({
    id: "invoice",
    eyebrow: "Tax and valuation",
    title: "Tax per line or per invoice: *a policy, named*.",
    kicker:
      "Round the tax on each line and add it up, or add up the lines and round once: on one till receipt the two differ by a few yen or cents. Tax rules and contracts choose differently, so fa-money does not choose. `mul_rate` multiplies by an exact rate and rounds under the law the caller names. Then the per-invoice entry is valued into the book’s functional currency: converted one by one, the legs can miss by a cent, and fa-money moves that cent into one leg’s valuation instead of inventing a rounding leg.",
    more: ["Valuation in fa-money", src("valuation.rs")],
    body: figure({
      name: "invoice",
      todo: "Edit a line, the law or the rate. Find a rate where the converted legs miss by a cent.",
      kind: "live",
      source: ["money"],
      room: [1320, 1040, 900],
      body: `<div class="iv">
${presetRow([
  ["tokyo", "Tokyo receipt, 8% and 10%"],
  ["nyc", "New York, 8.875%"],
  ["kwd", "Kuwaiti dinar, three decimals"],
])}
<div class="iv-grid"><div class="iv-left">
<div class="iv-inputs"><label class="field"><span>Unit</span><select data-unit aria-label="Invoice unit">${opts(["JPY", "USD", "EUR", "KWD"], "JPY")}</select></label><label class="field"><span>Rounding law</span><select data-law aria-label="Rounding law for tax">${opts(LAW_NAMES, "Floor")}</select></label></div>
<div class="iv-scroll"><table class="data iv-lines"><thead><tr><th>Item</th><th class="r">Net</th><th>Rate</th><th class="r" data-charge-head>Tax on the line</th></tr></thead><tbody data-lines></tbody></table></div>
<div data-groups></div></div>
<div class="iv-right"><div class="iv-lawbox" data-laws></div>
<div class="iv-fx"><label class="field"><span>Functional currency</span><select data-base aria-label="Functional currency">${opts(["USD", "EUR", "GBP", "JPY"], "USD")}</select></label><label class="field"><span>Rate, functional per invoice unit</span><input data-fx value="1 / 154.37" spellcheck="false" aria-label="Exchange rate, functional currency per invoice unit"></label></div>
<div data-legs></div></div></div>
<p class="iv-say" data-say aria-live="polite"></p></div>`,
      note: "Every tax or service-charge amount is fa-money’s `Amount::mul_rate` at an exact rational rate, rounded under the law selected, on each line or once per rate group. The entry’s functional-currency values are `value_legs`, which checks that the invoice’s own legs balance, converts each leg, and absorbs any rounding difference into the largest converted leg on the side that needs it. The column beside it is `Amount::convert` on each leg alone. Line amounts are parsed by `Amount::parse`, so a yen amount with decimals is refused rather than rounded. The rate is written by the page as a fraction of two integers.",
    }),
  }) +
  section({
    id: "schedule",
    eyebrow: "Schedules",
    title: "Schedules that *end on the cent*.",
    kicker:
      "Depreciate or amortize in equal installments and the rounded installment, repeated, misses the target by a few cents. fa-money’s straight-line law rounds the running total through each period once, and each period books the difference. The last period lands exactly on cost less salvage, and a catch-up posted several periods late equals the regular charges it replaces.",
    more: ["Straight-line in fa-money", src("straight_line.rs")],
    body: figure({
      name: "schedule",
      todo: "Change the cost, the life or the law. Move the catch-up post.",
      kind: "live",
      source: ["money"],
      room: [960, 820, 760],
      body: `<div class="sc">
${presetRow([
  ["licence", "10,000.00 over 7 months"],
  ["truck", "A truck over 60 months"],
  ["yen", "A million yen over 36"],
])}
<div class="sc-inputs"><label class="field"><span>Cost</span><input data-cost inputmode="decimal" value="10000.00" spellcheck="false" aria-label="Cost"></label><label class="field"><span>Salvage</span><input data-salvage inputmode="decimal" value="0.00" spellcheck="false" aria-label="Salvage value"></label><label class="field"><span>Unit</span><select data-unit aria-label="Unit">${opts(["USD", "EUR", "JPY", "KWD"], "USD")}</select></label><label class="field"><span>Law</span><select data-law aria-label="Rounding law">${opts(LAW_NAMES, "HalfEven")}</select></label></div>
<div class="sc-ranges">${range("life", "Useful life", 1, 120, 1, 7, "7 periods")}${range("catch", "Catch-up", 1, 7, 1, 4, "first post after 4 periods")}</div>
<div class="sc-grid"><div class="sc-plot"><canvas aria-label="Each schedule's distance from the exact one, in minor units, period by period: fa-money's rounded running total stays within half a unit and ends on it; the repeated installment drifts away"></canvas><p class="sc-key"><span class="stair">fa-money, the rounded running total</span><span class="rep">installment × periods</span><span class="band">within half a unit of exact</span><span class="cat">catch-up post</span></p></div><div class="sc-laws" data-laws></div></div>
<div class="reads sc-reads" data-reads></div>
<p class="sc-say" data-say aria-live="polite"></p></div>`,
      note: "Each cumulative amount is fa-money’s `straight_line::cumulative(cost, salvage, k, life, law)`: the depreciable basis times k over life, as an exact fraction, rounded once. A period’s charge is the difference between two of them. The repeated-installment line is that same function at k = 1, multiplied by the life in the page, to show what a schedule that rounds each period on its own books. The chart plots both as their distance from the exact schedule, basis × k ÷ life, in minor units.",
    }),
  }) +
  section({
    id: "canon",
    eyebrow: "Canon, the rule language",
    title: "Posting rules that *must balance to compile*.",
    kicker:
      "A Canon rule turns one recorded business event into legs. The compiler type-checks units and resolves every rounding law against the registry. It then proves, unit by unit, that the debit and credit expressions are equal as exact linear forms. If it cannot prove the rule balanced, the rule does not compile, and no residual leg is ever invented. Start from the README’s `sale_with_tax`, a Japanese sale taxed once per rate, or a month-end accrual that schedules its own reversal. fa-canon compiles and runs each one in this tab. Edit them.",
    more: ["Canon in the plan", planUrl],
    body: figure({
      name: "canon",
      todo: "Edit the rule or the event. Try to make it lie.",
      kind: "live",
      source: ["canon", "money"],
      room: [1300, 940, 800],
      body: `<div class="canonfig">
${presetRow([
  ["base", "The rule as written"],
  ["japan", "Japan, 8% and 10%"],
  ["accrual", "Accrue and reverse"],
  ["droptax", "Drop the tax credit"],
  ["plus1", "Add a bare 1"],
  ["noround", "Divide without a law"],
  ["badlaw", "Invent a rounding law"],
  ["over", "Sell past the authority"],
  ["tie", "Land on a half cent"],
])}
<div class="canon-grid">
<div class="canon-left">
<div class="xeditor" data-editor><div class="xgutter" data-gutter aria-hidden="true"></div><div class="code"><div class="code-in"><pre class="xhl" data-hl aria-hidden="true"></pre><textarea data-src wrap="off" spellcheck="false" autocapitalize="off" autocomplete="off" aria-label="Canon rule source"></textarea></div></div></div>
<div class="canon-event"><p class="micro" data-event-title>The recorded event</p><div class="canon-event-row canon-fields" data-fields></div></div>
</div>
<div class="canon-right"><p class="micro">What fa-canon returns</p><div class="canon-verdict" data-verdict aria-live="polite"></div><table class="data canon-legs" data-legs></table><div class="canon-digests" data-digests></div></div>
</div></div>`,
      note: "`fa_canon::compile` parses, type-checks and proves the rule. `fa_canon::evaluate` derives the legs from a sealed event of the kind the rule names, with the resources and inputs typed here; the page reads the source only to offer a field for each. The authority block caps each output cell, independently of the caller’s capabilities. The IR digest is the rule’s content address: the same source always compiles to the same digest, and `fa rule propose` journals the rule under it. In the product, `fa rule check`, `fa rule eval` and `fa rule derive` run this same compiler and evaluator.",
    }),
  }) +
  chapterClose;
