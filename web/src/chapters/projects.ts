import { escape, planUrl } from "../layout";
import { chapterClose, chapterOpen, figure, range, section, seg, status, toggle, type Chapter } from "../parts";
import { APPROVED, PRESETS } from "../figures/_projects-rules";

const plan = (anchor: string) => `${planUrl}#${anchor}`;
const fm = "https://github.com/Dicklesworthstone/franken_mining";

export const projects: Chapter = {
  id: "projects",
  number: "09",
  label: "Capital projects",
  short: "Projects",
  icon: "crane",
  colour: "#a3e635",
  title: "The budget is a *balance limit*.",
  thesis:
    "Brenmarra is an invented copper concentrator, built over 27 months on a 1,250,000,000.00 USD authorization for expenditure (AFE). Its whole construction ledger runs in this page: 655 journal entries on the reference kernel, a capitalization rule compiled by fa-canon, allocations and depreciation by fa-money, and lead schedules and balance sheets by fa-statements. Follow it from contract award to the asset register.",
  blurb:
    "A synthetic 1.25 billion dollar copper concentrator, run in the browser: budget lines as balance limits, a change order the ledger refuses, a capitalization rule, the transfer to fixed assets and depletion that ends at exactly zero.",
  card: {
    figure: "projects-burn",
    crop: ".pj-burn-main",
    steps: [{ wait: 400 }],
    headline: "The budget is a *balance limit*.",
    line: "Change order 17 asks for 21,750,000.00 on a budget line with 13,539,324.65 left. The kernel refuses all six holds.",
    facts: ["655 entries in the browser", "FA-REF-091 availability", "fa-money · fa-canon · fa-statements"],
  },
  sections: [
    ["projects-burn", "Budget and commitments"],
    ["projects-certify", "Partial certification"],
    ["projects-policy", "Capitalization rule"],
    ["projects-allocate", "Indirect costs"],
    ["projects-service", "Placed in service"],
    ["projects-deplete", "Depreciation and depletion"],
    ["projects-mining", "FrankenMining"],
  ],
};

const legend = (items: [cls: string, text: string][]) =>
  `<ul class="legend pj-legend">${items.map(([c, t]) => `<li class="${c}">${escape(t)}</li>`).join("")}</ul>`;

const burn = () => `<div class="pj-burn">
<div class="controls pj-controls">${range("month", "Month end", 0, 26, 1, 18, "Jul 2026")}${range("co", "Change order 17", 5000000, 40000000, 250000, 21750000, "21,750,000.00")}<div class="pj-toggle-cell">${toggle("supplement", "Controller may open a supplementary AFE line", true)}</div></div>
<div class="pj-burn-main"><div class="pj-burn-plot"><div class="pj-chart" data-chart></div>
${legend([["pj-k-spent", "Spent"], ["pj-k-open", "Committed, not yet invoiced"], ["pj-k-lines", "Budget lines authorized"], ["pj-k-eac", "Forecast at completion"], ["pj-k-ref", "Refused"]])}</div>
<div class="pj-burn-side"><p class="micro">Budget lines at the month end</p><ol class="pj-lines" data-lines></ol></div></div>
<div class="reads pj-reads" data-reads></div>
<div class="pj-say" data-say aria-live="polite"></div>
<p class="pj-stats" data-stats></p>
</div>`;

const certify = () => `<div class="pj-cert">
${seg("cert", "Certified claim", [["P202", "P202 conveyor · 92.4%"], ["P501", "P501 embankment · 96.12%"], ["P401", "P401 flotation · 97.25%"], ["P301", "P301 SAG mill · 98.5%"]], "P202")}
<div class="pj-cert-out" data-cert aria-live="polite"></div>
</div>`;

const policy = () => `<div class="pj-pol">
<div class="pj-pol-edit">
<div class="btnrow presets" role="group" aria-label="Versions of the rule">${PRESETS.map(([key, label], i) => `<button type="button" class="btn sm" data-preset="${key}" aria-pressed="${i === 0}">${escape(label)}</button>`).join("")}</div>
<label class="pj-src-wrap"><span class="sr">The capitalization rule, in Canon</span><textarea class="well pj-src" data-src spellcheck="false" autocapitalize="off" autocomplete="off" rows="27">${escape(APPROVED)}</textarea></label>
<p class="pj-compile" data-compile aria-live="polite">Compiling…</p>
</div>
<div class="pj-pol-out"><p class="pj-pol-say" data-say>${escape(PRESETS[0]![3])}</p><div class="reads pj-reads" data-reads></div><div data-totals></div></div>
<ol class="pj-inv" data-invoices></ol>
</div>`;

const allocate = () => `<div class="pj-alloc">
<div class="controls pj-controls">
<div><p class="micro">Pool</p>${seg("pool", "Pool", [["cip700", "EPCM and owner’s costs"], ["idc", "Borrowing costs"], ["mills", "SAG and ball mills"]], "cip700")}</div>
<div><p class="micro">Spread over</p>${seg("n", "Targets", [["6", "6 components"], ["64", "64 tags"], ["512", "512 tags"], ["4096", "4,096 tags"]], "6")}</div>
</div>
<p class="pj-alloc-say" data-say aria-live="polite"></p>
<div class="pj-alloc-grid"><div><p class="micro" data-rem-title>Each target’s leftover fraction of a cent, largest first</p><div class="pj-rem" data-rem></div></div>
<div><p class="micro">Round every line on its own instead: cents left over or invented, by rounding law</p><div class="pj-laws" data-laws></div></div></div>
<div class="pj-alloc-table" data-table></div>
<div class="pj-receipt" data-receipt></div>
</div>`;

const service = () => `<div class="pj-svc">
<div class="pj-sankey" data-sankey></div>
<p class="pj-svc-say" data-entry></p>
<div class="pj-svc-stack">
<div class="pj-rf"><div class="pj-rf-head">${seg("fy", "Fiscal year", [["2025", "FY2025"], ["2026", "FY2026"], ["2027", "FY2027"]], "2027")}<label class="field pj-omit"><span>Leave one entry out of the schedule</span><select data-omit>
<option value="">Nothing left out</option><option value="placed-in-service">placed-in-service, 1 Apr 2027</option><option value="depreciation-1812-35">depreciation-1812-35, Dec 2027</option><option value="interest-20">interest-20, Sep 2026</option><option value="P301-invoice-3">P301-invoice-3, Dec 2025</option></select></label></div>
<div class="pj-rf-out" data-rf aria-live="polite"></div></div>
<div class="pj-bs"><p class="micro">The project company’s balance sheet at each year end, by fa-statements’ embedded definition</p><div data-bs></div></div>
</div></div>`;

const deplete = () => `<div class="pj-dep">
<div class="controls pj-controls">${range("revise", "Revise the reserve in", 0, 20, 1, 0, "never")}${range("by", "Revision", -30, 30, 1, -12, "−12%")}</div>
<div class="pj-dep-chart" data-chart></div>
${legend([["pj-k-charge", "Charge each year, exact law"], ["pj-k-book", "Carrying amount, exact law"], ["pj-k-naive", "Exact law less the rounded-rate shortcut, cumulative"]])}
<div class="reads pj-reads" data-reads></div>
<div class="pj-sl"><p class="micro" data-sl-title>SAG and ball mills, straight line over 300 months</p><div class="pj-strip" data-strip></div><p class="pj-sl-say" data-sl-say></p></div>
</div>`;

const BRIDGE: [part: string, fmDoes: string, faDoes: string, bridge: string][] = [
  [
    "13 · Capital project accounting: AFE, CIP, sustaining or growth, capitalized borrowing costs",
    "Built: `is_non_sustaining` in fmine-metrics applies the World Gold Council’s sustaining test to a project.",
    "Built: project dimensions, CIP leaf accounts and balance limits, as this chapter uses them.",
    "Not built: passing each project’s attested classification into the books.",
  ],
  [
    "4 · Mineral property register and DD&A by units of production, with prospective revisions",
    "Not built: the units-of-production rate from its reserves register.",
    "Built: native straight-line depreciation in fa-journal’s asset schedule. Planned: an Adjusting rule with an amount input, and a native units-of-production schedule later.",
    "Not built.",
  ],
  [
    "16 · Chart, dimensions, Canon account-determination rules, statement definitions",
    "Not built: a mining pack shipped as data.",
    "Built: Canon rules, statement definitions and schema-change controls.",
    "Not built: installing a FrankenMining pack through those controls.",
  ],
];

const code = (s: string) => escape(s).replace(/`(.+?)`/g, "<code>$1</code>");

const mining = () => `<div class="pj-fm">
<p class="pj-fm-lede">${status("design", "Bridge in design")} FrankenMining is a separate project for gold, copper, silver and tin producers. Its plan gives FrankenAccounting the books and keeps the mining judgment for itself. Parts of each side exist; the bridge between them does not, so this chapter’s Brenmarra book is built by hand.</p>
<table class="data pj-fm-table"><thead><tr><th>FrankenMining plan §21.5, part</th><th>FrankenMining side</th><th>FrankenAccounting side</th><th>The bridge</th></tr></thead><tbody>
${BRIDGE.map(([p, a, b, c]) => `<tr><td>${escape(p)}</td><td>${code(a)}</td><td>${escape(b)}</td><td>${escape(c)}</td></tr>`).join("")}
</tbody></table>
<p class="pj-fm-note">FrankenMining’s plan (§1 and gate GB-32) takes its capital-overrun reference class from <a href="https://doi.org/10.1080/00137910802058533">Bertisen and Davis (2008)</a>, a study of 63 international mining and smelting projects: final capital cost averaged 14% above the feasibility estimate, about half the projects landed outside ±15%, and about 1 in 13 at least doubled. The plan marks those figures as still to be checked against the paper’s denominators. A forecast from that reference class could sit beside the bottom-up forecast at completion in the first figure; neither project has built the link.</p>
</div>`;

export const renderProjects = () =>
  chapterOpen(projects) +
  section({
    id: "projects-burn",
    eyebrow: "Budget, commitments, actuals",
    title: "Each budget line is an account that *refuses* to overrun.",
    kicker:
      "The AFE’s eight work-breakdown (WBS) lines are construction-in-progress accounts, each with an upper balance limit equal to its approved budget; the other 98,300,000.00 is contingency. Awarding a contract posts every billing event in it as a pending hold, so committed cost counts against the line before any invoice arrives. In July 2026 change order 17 asks for 21,750,000.00 on the grinding line, which has 13,539,324.65 left, and the kernel refuses the whole six-hold batch. The controller opens a supplementary line funded from contingency and the same batch posts. Practical completion releases half the retention; the other half stays held for the defects period.",
    more: ["Balance limits in the plan, §5.5", plan("55-balance-limits-and-escrow")],
    body: figure({
      name: "projects-burn",
      todo: "Drag through the months. Reprice the change order, or take away the supplementary line.",
      kind: "live",
      source: ["oracle", "money"],
      room: [1180, 900, 780],
      body: burn(),
      note: "Synthetic project: 24 contracts and change orders with invented values, billed by milestone or by monthly progress, with 10% retention on construction work. The reference kernel (fa-reference) posts every hold, invoice, funding draw and payment and enforces each line’s limit (FA-INV-15). fa-money splits the retention and certified claims. The forecast at completion is arithmetic in this site’s engine module, not a FrankenAccounting feature: awarded value less released holds, known but unawarded work at estimate, and the owner’s costs. Every run checks its committed part against the ledger’s availability cells. The chart and the bars are rounded for drawing (point at a bar for its exact amounts); the readouts are exact.",
    }),
  }) +
  section({
    id: "projects-certify",
    eyebrow: "Partial certification",
    title: "A claim certified at 92.4% posts *both sides* to the cent.",
    kicker:
      "The engineer certifies part of a progress claim. fa-money’s balanced proportional post rounds one target for the whole hold, then splits it over each side by largest remainder. Posted debits equal posted credits, and the uncertified part goes back to the budget line leg by leg. The kernel takes the result as one Resolution that names the legs it posts and releases the rest (plan §5.4).",
    more: ["Two-phase entries in the plan, §5.4", plan("54-two-phase-entries")],
    body: figure({
      name: "projects-certify",
      todo: "Pick a certified claim. The bars are the hold; the solid part posts.",
      kind: "live",
      source: ["money", "oracle"],
      room: [620, 520, 480],
      body: certify(),
      note: "The transcript is fa-money’s `ProportionalPostRequest` with `BalancedLargestRemainder`: each leg’s exact share is its floor plus a remainder over the hold’s total, and at most one unit per side moves on ties and leftovers. The fraction of a cent shown beside each leg is computed by the page from those two integers for display.",
    }),
  }) +
  section({
    id: "projects-policy",
    eyebrow: "Capitalization policy",
    title: "What gets capitalized is a *rule* you can read and run.",
    kicker:
      "Coded invoices for the grinding area arrive with seven cost lines. A Canon rule sends equipment, installation, freight and commissioning to construction in progress, training to expense, spares to stores and recoverable tax to a receivable, and holds 10% retention on installation. The compiler proves the rule balances for every possible invoice before it runs one. The authority block caps what the rule may post on its own.",
    more: ["Canon in the plan, §10", plan("10-canon-posting-rules-and-typed-intents-bet-a6-part-1")],
    body: figure({
      name: "projects-policy",
      todo: "Edit the rule or pick a version. It recompiles and reruns all eight invoices as you type.",
      kind: "live",
      source: ["canon"],
      room: [1300, 900, 760],
      body: policy(),
      note: "The rule is compiled and evaluated by fa-canon in WebAssembly; nothing is posted. The eight invoices are synthetic and illustrative: the book in the first figure posts each billing event as a single CIP amount. IAS 16.16–17 sets out which costs belong in an asset; this rule is one company’s reading of it, and FrankenAccounting does not judge accounting policy.",
    }),
  }) +
  section({
    id: "projects-allocate",
    eyebrow: "Indirect costs",
    title: "153,824,620.37 of EPCM and owner’s costs, spread *to the cent*.",
    kicker:
      "When the plant starts, the indirect pools have to land on the components they paid for. This book’s policy spreads WBS 700 (EPCM and owner’s costs) and the capitalized borrowing costs over the six plant components by direct cost, with fa-money’s largest-remainder law: floor every exact share, then hand the leftover cents to the largest remainders. The same law then runs on up to 4,096 tagged items and writes a receipt anyone can replay.",
    more: ["Allocation laws in the plan, §6.3", plan("63-allocation-laws")],
    body: figure({
      name: "projects-allocate",
      todo: "Pick a pool and a level of detail. Then move one cent inside the receipt.",
      kind: "live",
      source: ["money", "oracle"],
      room: [1100, 860, 720],
      body: allocate(),
      note: "Six components: the weights are the book’s own direct costs, and the shares are the ones the oracle posted on 1 April 2027. Tagged items: the weights come from a seeded generator, so they are synthetic. Each rounding-law row is fa-money’s `pro_rata_residual_to_named` under that law: the residual is what a named line would have to absorb. The receipt is fa-money’s canonical `AllocationOutcome` bytes, replayed against the request with `replay_receipt_for`.",
    }),
  }) +
  section({
    id: "projects-service",
    eyebrow: "Placed in service",
    title: "1 April 2027: one entry moves the plant from *CIP* to the register.",
    kicker:
      "The plant is ready for use on 1 April 2027. One Original entry empties every CIP account into seven asset accounts, each with its own useful life, and borrowing costs stop being capitalized that day (IAS 23.22) and go to interest expense. fa-statements then builds a lead schedule for each year: opening balance, movements by entry class and reason, closing balance. Leave one entry out and the schedule is refused.",
    more: ["Statements in the plan, §12.1", plan("121-statement-definitions-as-data-reports-as-certified-computations")],
    body: figure({
      name: "projects-service",
      todo: "Follow a contract into the register. Then leave an entry out of a year’s schedule.",
      kind: "live",
      source: ["oracle", "statements", "money"],
      room: [1500, 1150, 980],
      body: service(),
      note: "Flow widths are drawn from the oracle’s posted amounts (rounded for drawing). Roll-forwards are fa-statements’ `roll_forward::evaluate` over the oracle’s movements, with the opening and closing balances taken from its own fold; balance sheets use fa-statements’ embedded `balance-sheet` definition. The book holds the project company’s capital accounts and funding only, so 2027 shows a loss: no sales, no operating costs and no inventory. Half the retention (33,153,110.88) is released to accounts payable on 30 April 2027 and paid in May; the other half stays in retention payable until the 12-month defects period ends in April 2028, after the book’s last month.",
    }),
  }) +
  section({
    id: "projects-deplete",
    eyebrow: "Depreciation and depletion",
    title: "Mine development depleted to *exactly zero* over 412.6 million tonnes.",
    kicker:
      "Pre-strip and mine development, 141,800,937.80, are depleted by units of production. The page runs fa-money’s cumulative law with tonnes in place of periods: each year’s charge is the rounded cumulative target less what is already recognized, so the last tonne leaves nothing. The usual shortcut, a rate per tonne rounded to four decimals, misses by thousands of dollars. Revise the reserve partway and both methods start again from the carrying amount. In a real mine, depletion and plant depreciation are production costs: they go into the cost of concentrate inventory and reach cost of sales when it is sold. This book skips inventory and posts them straight to cost-of-sales accounts, as if each month’s concentrate were sold that month.",
    more: ["Allocation laws in the plan, §6.3", plan("63-allocation-laws")],
    body: figure({
      name: "projects-deplete",
      todo: "Revise the reserve in a later year and watch where each method ends.",
      kind: "live",
      source: ["money"],
      room: [1100, 880, 760],
      body: deplete(),
      note: "Units of production is not a native FrankenAccounting schedule today. The page calls fa-money’s `straight_line::cumulative` with tonnes mined in place of periods elapsed; in FrankenMining’s design the mine computes the rate and FrankenAccounting records each charge through an Adjusting rule. The mine plan and reserve are synthetic. The straight-line strip uses the same function, which fa-journal’s native asset schedule also calls; that schedule does not run in the browser, so the book posts the same amounts as Adjusting entries.",
    }),
  }) +
  section({
    id: "projects-mining",
    eyebrow: "FrankenMining",
    title: "Where a mine plan would hand its numbers to the books.",
    kicker:
      "The persona for this chapter is a miner running large capital projects. FrankenMining’s plan splits the work: the mining system computes physical drivers, classifications and rates; FrankenAccounting records them as entries and checks them.",
    more: ["FrankenMining on GitHub", fm],
    body: figure({
      name: "projects-mining",
      todo: "Three of the seventeen parts of the planned mining accounting pack.",
      body: mining(),
      note: "The table quotes FrankenMining’s plan, §21.5. The integration is in design in both projects; nothing in this chapter calls FrankenMining.",
    }),
  }) +
  chapterClose;
