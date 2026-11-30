import { verbs } from "../data";
import { ENTITIES, FAULTS, members, roster } from "../figures/_journal-payroll";
import { escape, planUrl, repo } from "../layout";
import { chapterClose, chapterOpen, figure, grouped, icon, section, seg, toggle, type Chapter } from "../parts";

// The payroll is synthetic and built by the page; these counts are the same file the figure posts.
const people = roster();
const batch = members(people, "none").list;
const legCount = batch.reduce((n, m) => n + m.legs.length, 0);
const staff = Object.fromEntries(ENTITIES.map((e) => [e.code, e.staff])) as Record<string, number>;

export const journal: Chapter = {
  id: "journal",
  number: "01",
  label: "The journal",
  short: "Journal",
  icon: "journal",
  colour: "#4cc9f0",
  title: "There are *no balance rows*.",
  thesis:
    "The journal is the database. An entry is an immutable set of balanced legs, written once through one commit path that checks the balance law, the period law, the writer’s authority and segregation of duties. Registers, trial balances and statements are folds over the journal, and `fa verify registers` folds them again and compares.",
  blurb: `Post a ${people.length}-person, four-currency payroll as one batch, send a closed-month adjustment through the production authority checks, hold and capture against a card limit, and correct a miscoded invoice without editing it.`,
  card: {
    figure: "payroll",
    crop: ".jr-pay-main",
    steps: [{ click: "[data-post]" }, { wait: 2400 }],
    headline: `${people.length} payslips, *one commit*.`,
    line: `Four companies and four currencies under one batch key. One net-pay line 0.01 short refuses all ${batch.length} entries and names the employee.`,
    facts: ["fa-reference · post_batch", `${grouped(legCount)} legs · 4 currencies`, "FA-REF-001 per legal entity"],
  },
  sections: [
    ["compose", "Every refusal names its law"],
    ["payroll", "A payroll in one commit"],
    ["policy", "Who may post"],
    ["holds", "Holds and captures"],
    ["fold", "Balances are folds"],
    ["lineage", "Corrections are lineage"],
  ],
};

const dates: [string, string][] = [
  ["2026-03-14", "14 Mar 2026 · March is Open"],
  ["2026-02-12", "12 Feb 2026 · February is SoftClosed"],
  ["2026-01-20", "20 Jan 2026 · January is Closed"],
  ["2026-04-02", "2 Apr 2026 · April is still Future"],
  ["2028-02-10", "10 Feb 2028 · no such fiscal year"],
];
const accountOptions: [string, string][] = [
  ["1000", "1000 Cash (USD)"],
  ["1100", "1100 Cash · EUR (EUR only)"],
  ["1200", "1200 Receivables"],
  ["1400", "1400 Inventory"],
  ["1600", "1600 Equipment"],
  ["2000", "2000 Payables"],
  ["2300", "2300 Sales tax"],
  ["3000", "3000 Equity"],
  ["4000", "4000 Revenue"],
  ["5000", "5000 Cost of sales"],
  ["6000", "6000 Expenses"],
  ["10", "10 Assets (a summary account)"],
  ["9999", "9999 (not in the chart)"],
];
const options = (list: [string, string][], on: string) =>
  list.map(([v, t]) => `<option value="${v}"${v === on ? " selected" : ""}>${escape(t)}</option>`).join("");
const legRow = (side: "D" | "C", account: string, amount: string, unit = "USD") =>
  `<li class="legrow" data-leg><div class="side" role="group" aria-label="Side"><button type="button" data-side="D" aria-pressed="${side === "D"}">Dr</button><button type="button" data-side="C" aria-pressed="${side === "C"}">Cr</button></div><select aria-label="Account" data-account>${options(accountOptions, account)}</select><input aria-label="Amount" data-amount inputmode="decimal" value="${amount}" spellcheck="false"><select aria-label="Unit" data-unit>${options(
    [
      ["USD", "USD"],
      ["EUR", "EUR"],
      ["JPY", "JPY"],
    ],
    unit,
  )}</select><button type="button" class="x" data-remove aria-label="Remove this leg">${icon("cross")}</button></li>`;

const hasEdit = verbs.some((v) => /^(edit|update|modify|amend|delete)$/.test(v.name));

/* ---------- Payroll ---------- */
const payroll = () => `<div class="jr-pay">
<div class="jr-pay-ctl"><label class="field"><span>Plant one fault in the file</span><select data-fault>${Object.entries(FAULTS)
  .map(([k, f]) => `<option value="${k}">${escape(f.label)}${f.who && f.who !== "recharge" ? ` (${f.who})` : ""}</option>`)
  .join("")}</select></label>
<div class="btnrow"><button type="button" class="btn go" data-post>Post the batch</button><button type="button" class="btn sm" data-again>Send it again</button><button type="button" class="btn sm" data-changed>Send it again, one line changed</button><button type="button" class="btn sm ghost" data-reset>${icon("redo")}Start over</button></div></div>
<p class="jr-say" data-say aria-live="polite"></p>
<p class="jr-pay-facts" data-facts></p>
<div class="jr-pay-main"><div class="jr-pay-left"><div class="jr-pay-grid" data-cells role="img" aria-label="One cell per entry in the batch, grouped by legal entity"></div><div class="jr-pay-detail" data-detail></div></div>
<div class="jr-regs" data-regs></div></div>
<ul class="jr-key"><li><i class="dr"></i>Debits: 6100 salaries, 6150 employer taxes, 6900 recharge, 1900 due from subsidiaries</li><li><i class="cr"></i>Credits: 2100 net pay, 2200 tax withheld, 2210 employer taxes, 2900 due to parent, 4900 recharge income</li></ul>
</div>`;

/* ---------- Policy ---------- */
const approverChips: [id: string, label: string, sub: string][] = [
  ["marcus", "Marcus, CFO", "Human · approve"],
  ["marcus2", "Marcus again", "the same principal"],
  ["priya", "Priya, controller", "Human · approve"],
  ["dana", "Dana, AP lead", "Human · no approve"],
  ["reviewer", "review-agent", "Agent profile"],
  ["bot", "audit-bot", "System profile"],
];
const presets: [id: string, label: string][] = [
  ["clean", "A clean approval"],
  ["self", "Self-approval"],
  ["none", "No approval"],
  ["twice", "One approver, twice"],
  ["staff", "Staff, closed month"],
  ["agent", "An agent on trunk"],
  ["human", "An AI needs a human"],
  ["edited", "Edited after approval"],
  ["ceiling", "Over the token’s ceiling"],
];
const policy = () => `<div class="jr-pol">
<div class="jr-pol-presets" role="group" aria-label="Scenarios">${presets.map(([id, label]) => `<button type="button" class="jr-preset" data-preset="${id}" aria-pressed="false">${escape(label)}</button>`).join("")}</div>
<div class="jr-pol-grid"><div class="jr-pol-ctl">
<div class="jr-pol-entry" data-entry></div>
<label class="field"><span>Prepared by</span><select data-preparer><option value="priya">Priya, controller · Human</option><option value="sam">Sam, staff accountant · Human</option><option value="assistant">close-assistant · an AI over MCP</option><option value="agent">recon-agent · Agent profile</option></select></label>
<div class="jr-pol-row"><p class="micro">Class</p>${seg(
  "pclass",
  "Entry class",
  [
    ["Original", "Original"],
    ["Adjusting", "Adjusting"],
    ["Reversal", "Reversal"],
  ],
  "Adjusting",
)}</div>
<div class="jr-pol-row"><p class="micro">March is</p>${seg(
  "pstate",
  "March is",
  [
    ["Open", "Open"],
    ["SoftClosed", "SoftClosed"],
    ["Closed", "Closed"],
  ],
  "Closed",
)}</div>
<div class="jr-pol-row"><p class="micro">Approvals cited</p><div class="jr-chips">${approverChips
  .map(([id, label, sub]) => `<button type="button" class="jr-chip" data-approver="${id}" aria-pressed="false">${escape(label)}<small>${escape(sub)}</small></button>`)
  .join("")}</div></div>
<div class="toggles">${toggle("edited", "Change 48,250.00 to 48,520.00 after approval")}${toggle("ceiling", "Preparer’s token: 25,000.00 a leg")}</div>
</div>
<div class="jr-pol-out"><div class="jr-gates" data-gates></div><div class="jr-pol-verdict" data-verdict aria-live="polite"></div><div class="jr-digests" data-digest></div></div></div>
</div>`;

/* ---------- Holds ---------- */
const holdButtons: [act: string, label: string, kind?: string][] = [
  ["hotel", "Hotel holds 600.00 for 7 days"],
  ["flight", "Airline holds 1,240.00"],
  ["car", "Car rental holds 350.00 for 3 days"],
  ["laptops", "Laptop order holds 24,000.00"],
  ["capHotel", "Hotel captures 512.40", "res"],
  ["capHotel2", "Hotel captures 25.00 more", "res"],
  ["capFlight", "Airline captures 1,300.00", "res"],
  ["voidFlight", "Airline voids its hold", "res"],
  ["capCar", "Car rental captures 300.00", "res"],
];
const holds = () => `<div class="jr-holds">
<div class="jr-hold-acts"><div><p class="micro">Authorize</p><div class="btnrow">${holdButtons
  .filter((b) => !b[2])
  .map(([act, label]) => `<button type="button" class="btn sm" data-act="${act}">${escape(label)}</button>`)
  .join("")}</div></div>
<div><p class="micro">Resolve</p><div class="btnrow">${holdButtons
  .filter((b) => b[2])
  .map(([act, label]) => `<button type="button" class="btn sm" data-act="${act}" disabled>${escape(label)}</button>`)
  .join("")}</div></div>
<div><p class="micro">Time</p><div class="btnrow"><button type="button" class="btn sm" data-act="tick">${icon("clock")}Clock +4 days</button><button type="button" class="btn sm" data-act="sweep">Run the expiry sweep</button><button type="button" class="btn sm ghost" data-act="reset">${icon("redo")}Start over</button></div></div></div>
<div class="jr-avail" data-avail></div>
<p class="jr-clock" data-clock></p>
<div class="jr-time" data-time></div>
<div class="jr-hold-foot"><p class="jr-say" data-say aria-live="polite">A fresh card: 25,000.00 of limit, nothing held, nothing captured.</p><ol class="jr-hold-log" data-log></ol></div>
</div>`;

/* ---------- Lineage ---------- */
const lineage = () => `<div class="jr-lin">
<div class="jr-lin-acts"><div><p class="micro">The right way</p><div class="btnrow"><button type="button" class="btn sm go" data-act="replace">Replace it with Equipment</button><button type="button" class="btn sm" data-act="docks">Then move the docks back to Expenses</button></div></div>
<div><p class="micro">Ways that are refused</p><div class="btnrow"><button type="button" class="btn sm" data-act="edit">Edit entry #1</button><button type="button" class="btn sm" data-act="alone">Post the Replacement alone</button><button type="button" class="btn sm" data-act="same">Replace with identical legs</button><button type="button" class="btn sm" data-act="short">Reverse only 18,000.00</button><button type="button" class="btn sm" data-act="again">Reverse #1 a second time</button><button type="button" class="btn sm" data-act="over">Reclassify 19,000.00</button><button type="button" class="btn sm ghost" data-act="reset">${icon("redo")}Start over</button></div></div></div>
<p class="jr-say" data-say aria-live="polite">AP-2291, 18,600.00 for 12 laptops and 12 docks, went to 6000 Expenses on 9 March. The laptops belong in 1600 Equipment.</p>
<div class="jr-chain" data-chain></div>
<div class="jr-readings" data-readings></div>
</div>`;

export const renderJournal = () =>
  chapterOpen(journal) +
  section({
    id: "compose",
    eyebrow: "Folio, the only writer",
    title: "Every refusal names *its law*.",
    kicker:
      "Write an entry and post it. The oracle runs the kernel’s checks: balance in every unit, leaf accounts only, each account’s unit policy, the period’s state, your capability, and one content per idempotency key. A refusal gives the code, the law it enforces and the fix. A refused entry writes nothing.",
    more: ["The refusal catalog", `${repo}/blob/main/registries/refusal_catalog.toml`],
    body: figure({
      name: "compose",
      todo: "Edit the entry, then post it. Try to break it.",
      kind: "live",
      source: ["oracle", "money"],
      room: [900, 640, 560],
      body: `<div class="compose"><div class="compose-entry">
<div class="compose-meta"><label class="field"><span>Effective date</span><select data-date>${options(dates, "2026-03-14")}</select></label><label class="field"><span>Idempotency key</span><input data-key value="inv-10442" spellcheck="false"></label></div>
<ol class="legs" data-legs>${legRow("D", "1200", "1250.00")}${legRow("C", "4000", "1250.00")}</ol>
<div class="compose-foot"><div class="btnrow"><button type="button" class="btn sm" data-add>+ Add a leg</button>${toggle("softclosed", "Hold post_softclosed")}</div><p class="sums" data-sums></p></div>
<div class="btnrow compose-go"><button type="button" class="btn go" data-post>Post it</button><button type="button" class="btn sm" data-reset>${icon("redo")}Start over</button></div>
</div>
<div class="compose-out"><p class="micro">What the kernel returns</p><pre class="well refusal" data-out aria-live="polite">{ }</pre><p class="micro">This session’s attempts</p><ol class="attempts" data-log></ol></div></div>`,
      note: `Amounts are parsed by fa-money’s own \`Amount::parse\`: \`1250.005 USD\` is refused with \`ExceedsScale\` rather than rounded, so the caller has to name a rounding law. The refusal’s text is the catalog row for its code, with the proposal’s values filled in by the page. Every leg here sits in one legal entity; the payroll below shows the per-entity check.`,
    }),
  }) +
  section({
    id: "payroll",
    eyebrow: "Atomic batches",
    title: `${people.length} payslips, *one commit*.`,
    kicker: `March payroll for a group of four companies: ${staff.US} people at the US parent paid in dollars, ${staff.UK} at the UK subsidiary in pounds, ${staff.DE} in Germany in euros and ${staff.JP} in Japan in yen, plus the parent’s dollar recharge of shared HR and IT costs. That is ${batch.length} entries and ${grouped(legCount)} legs under one batch key. Plant one bad line and the kernel refuses the batch at that line and writes none of the other ${batch.length - 1}. Post it clean, then send it again the way a payroll system does after a timeout.`,
    more: ["Batches and idempotency in the plan", planUrl],
    body: figure({
      name: "payroll",
      todo: "Plant a fault, post the batch, then send it again. Point at a cell to see its legs.",
      kind: "live",
      source: ["oracle"],
      room: [1180, 860, 760],
      body: payroll(),
      note: `Synthetic data: ${people.length} invented employees with salaries from a seeded generator. Employer taxes are one flat rate per company. The US rate of 7.65% is modeled on FICA and the UK rate of 13.8% on employer National Insurance before April 2025; the German and Japanese rates and all withholding are rough illustrations, with no thresholds or caps. None of it is current law or tax advice. The page builds the payslips in TypeScript on integer minor units and sums the file itself (the outlined bars). The oracle’s \`post_batch\` decides the batch, and its fold of the journal by legal entity fills the bars. With legal entities declared, each entry must balance in every currency inside every entity (FA-REF-001), so a recharge line tagged to the wrong company is refused even though its dollars balance.`,
    }),
  }) +
  section({
    id: "policy",
    eyebrow: "Authority",
    title: "Who may post *into a closed month*.",
    kicker:
      "A 48,250.00 accrual for March utilities, dated 31 March, after March has closed. Four authority checks judge it: the preparer’s capability, the period matrix for this class and state, whether each approval still binds this exact proposal, and the segregation-of-duties rule for the cell. Change who prepares it, who approves it, or one digit after approval.",
    more: ["Capabilities and SoD in the plan", planUrl],
    body: figure({
      name: "policy",
      todo: "Pick a scenario, or change the people. Every change reruns all four checks.",
      kind: "live",
      source: ["policy", "registry"],
      room: [1180, 820, 700],
      body: policy(),
      note: "All four checks are production code compiled to WebAssembly: `fa_policy::admit_base_for_post`, fa-registry’s embedded copy of `admissibility.toml`, `Approval::check_binding` over fa-model’s BLAKE3 proposal digest, and `Steward::segregate` over the embedded `sod_policy.toml`. Refusal codes come from the crates. Messages and fixes from fa-policy’s checks are its own text, with principal ids replaced by names. The period-law refusal is written by fa-journal, which is not compiled into the page, so the page’s engine rebuilds its message and fix in fa-journal’s wording from the same matrix, and the figure labels it that way. The page shows every gate’s result; the kernel stops at the first refusal. A Human-profile token driven by an AI over MCP is judged as an Agent for segregation of duties.",
    }),
  }) +
  section({
    id: "holds",
    eyebrow: "Two-phase posting",
    title: "A card hold is *an entry too*.",
    kicker:
      "A team travel card with a 25,000.00 limit. An authorization posts a Pending entry that holds part of the limit. A capture resolves it for the final amount and releases the rest; a void releases all of it. A timed hold nobody resolves falls due when the journaled clock passes its deadline, and the expiry sweep releases it. Holds over the limit, captures over the hold, second captures and captures after the deadline are refused.",
    more: ["Two-phase posting in the plan", planUrl],
    body: figure({
      name: "holds",
      todo: "Authorize, capture, void, move the clock, sweep.",
      kind: "live",
      source: ["oracle"],
      room: [980, 700, 640],
      body: holds(),
      note: "A Resolution names its Pending target and which of the target’s legs it captures; one with no legs voids. Availability is the limit less posted and pending credits on 2050. Time comes only from journaled clock ticks, never from this browser’s clock, and the sweep is the oracle’s `sweep_batch`, which posts an expiry for each due hold. Each click replays the card’s whole history through the oracle.",
    }),
  }) +
  section({
    id: "fold",
    eyebrow: "Registers are folds",
    title: "Balances are *recomputed*, not stored.",
    kicker:
      "A ledger that stores a balance per account keeps a second copy beside the journal. Nudge a stored balance on the left: if two rows move together the table still adds up, and nothing says which row changed. FrankenAccounting stores no balances. Each register is a fold over the journal at a coordinate, and verifying it means folding again and comparing.",
    more: ["Registers in the plan", planUrl],
    body: figure({
      name: "fold",
      todo: "Nudge a stored balance, then verify. Drag the date to refold.",
      kind: "live",
      source: ["oracle"],
      room: [980, 620, 560],
      body: `<div class="fold"><div class="fold-side stored"><p class="micro">A stored balance table</p><table class="data balances" data-stored></table><p class="fold-say" data-stored-say>Each row is a number someone, or something, can change.</p></div>
<div class="fold-mid"><button type="button" class="btn go" data-verify>${icon("check")}Verify registers</button><p class="micro" data-verify-say>Refold the journal and compare</p></div>
<div class="fold-side folded"><p class="micro">A fold of the journal</p><table class="data balances" data-folded></table><p class="fold-say" data-folded-say></p></div></div>
<div class="fold-time"><label class="range" data-range="asof"><span><b>Effective through</b><output>31 Mar 2026</output></span><input type="range" aria-label="Effective through" min="0" max="89" step="1" value="89" style="--p:100%"></label><div class="fold-journal" data-journal></div></div>`,
      note: "The fold is the oracle’s `stock_known` over the journal at the chosen effective date, as known now. The stored table lives only in this page. In the product, `fa verify registers` and `fa verify book` refold every register from the journal and compare digests.",
    }),
  }) +
  section({
    id: "lineage",
    eyebrow: "Palimpsest",
    title: "Corrections are *lineage*, never edits.",
    kicker: `There is no edit verb: ${hasEdit ? "" : "none of the "}${verbs.length} verbs in the registry ${hasEdit ? "includes one" : "changes a posted entry"}. A miscoded invoice stays in the journal. \`fa replace\` posts two entries in one commit: the exact reversal of the original and the corrected entry, each pointing at it. A reclassification then moves part of an entry without reversing all of it. The books read the same lineage two ways: as originally posted, and as currently stated.`,
    more: ["Supersession in the plan", planUrl],
    body: figure({
      name: "lineage",
      todo: "Correct a miscoded invoice the right way, then try the ways that are refused.",
      kind: "live",
      source: ["palimpsest"],
      room: [1000, 760, 680],
      body: lineage(),
      note: "Every move is judged by fa-palimpsest’s production laws over entries sealed by fa-model: `validate_replacement_pair`, `check_target_reversible` and `validate_reclassification` with `remaining_after_reclassifications`. The readings are `explain_lineage` net positions with only the entries known at each commit. Refusal codes come from the crates, and each message names its source: fa-palimpsest’s own error text, or fa-journal’s wording for the checks fa-journal makes (a second reversal, a reversal that is not an exact side-swap), rebuilt by the page’s engine because fa-journal is not compiled into the page. Vids are replaced by entry numbers and account codes. The page assigns the commit order; the product’s journal assigns it at commit.",
    }),
  }) +
  chapterClose;
