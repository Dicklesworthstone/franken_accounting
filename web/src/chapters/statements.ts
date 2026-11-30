import { escape, planUrl, repo } from "../layout";
import { chapterClose, chapterOpen, figure, range, section, seg, toggle, type Chapter } from "../parts";

/*
 * Every figure in this chapter reads one synthetic book that the engine generates from a fixed seed
 * (web/engine/src/statements.rs). The counts and amounts quoted in the copy are that book's, checked
 * against the engine's output when the copy was written.
 */
const ENTRIES = "11,901";
const LEGS = "38,786";

export const statements: Chapter = {
  id: "statements",
  number: "04",
  label: "Statements",
  short: "Statements",
  icon: "file",
  colour: "#60a5fa",
  title: "Statements you can *take apart*.",
  thesis: `fa-statements, the production statement crate, runs in this page. A statement definition is a data file. The crate evaluates it over a fold of the journal at one known-at sequence, refuses when a leaf account lands on no line or on two, and refuses when a check line is not zero. Every figure below reads the same synthetic company: Larkspur Valve Supply, a distributor of industrial valves and pumps with a repair shop, ${ENTRIES} entries from January 2024 to February 2027, generated and folded in your browser.`,
  blurb:
    "A distributor’s balance sheet, income statement, cash flows and equity roll-forward, evaluated in the browser by the production fa-statements crate, with each line traced to its journal legs, a restatement, rounding that foots, definitions as TOML and GQL queries.",
  card: {
    figure: "statements-cash",
    crop: "[data-bridge]",
    headline: "Net income to cash, *one leg at a time*.",
    line: "Larkspur’s FY2026 cash flows from 6,829 journal legs picked one at a time. fa-statements requires the direct and indirect operating totals to agree to the cent.",
    facts: ["fa-statements · evaluate_cash_flow", `${ENTRIES} synthetic entries`, "Residual 0.00"],
  },
  sections: [
    ["st-year", "Every line traces to its legs"],
    ["st-cash", "Net income to cash"],
    ["st-restate", "As reported and as restated"],
    ["st-round", "Thousands that still foot"],
    ["st-custom", "A statement is a file"],
    ["st-query", "Ask in GQL"],
  ],
};

/* ---------- The year ---------- */
const year = () => `<div class="st-year">
<div class="st-tl" data-tl aria-hidden="false"></div>
<div class="st-tl-ctl">${range("known", "Known at", 0, 164, 1, 164, "HEAD")}<div class="st-marks" data-marks role="group" aria-label="Jump to a moment in the book’s history"></div></div>
<div class="reads st-reads" data-reads></div>
<div class="st-year-grid"><div class="st-year-main">${seg(
  "ystmt",
  "Statement",
  [
    ["bs", "Balance sheet"],
    ["is", "Income statement"],
    ["cf", "Cash flows"],
    ["eq", "Equity"],
  ],
  "bs",
)}<div class="st-table-wrap" data-table></div></div>
<aside class="st-why" data-why aria-live="polite" aria-label="Where the selected amount comes from"></aside></div>
<p class="st-say" data-say aria-live="polite"></p>
</div>`;

/* ---------- Cash ---------- */
const cash = () => `<div class="st-cash">
<div class="st-ctl">${seg(
  "cyear",
  "Year",
  [
    ["2026", "FY2026"],
    ["2025", "FY2025"],
  ],
  "2026",
)}${seg(
  "cbreak",
  "Inputs to the crate",
  [
    ["", "As selected"],
    ["noncash", "Drop the add-backs"],
    ["sale", "Sale cash as operating"],
    ["judgment", "Sale and gain as operating"],
    ["payroll", "Payroll account not cash"],
  ],
  "",
)}</div>
<p class="st-counts" data-counts></p>
<div class="st-cash-grid"><div class="st-bridge" data-bridge></div><div class="st-direct" data-direct></div></div>
<div class="st-verdict" data-verdict aria-live="polite"></div>
<div class="st-tie" data-tie></div>
</div>`;

/* ---------- Restatement ---------- */
const restate = () => `<div class="st-rs">
<div class="st-lane" data-lane></div>
<div class="st-ctl">${seg(
  "rstmt",
  "Statement",
  [
    ["is", "Income statement"],
    ["bs", "Balance sheet"],
  ],
  "is",
)}${toggle("rbreak", "Leave the nominal legs out of the closing transfers")}</div>
<div class="st-rs-grid"><div class="st-rs-main" data-table></div>
<div class="st-rs-side"><p class="micro">The entries recorded on 14 September 2026</p><div class="st-case" data-case></div><p class="micro">FY2025 equity roll-forward</p><div data-equity></div></div></div>
<div class="st-rs-ir"><p class="micro">The crate’s restatement diff, over the registered definition</p><div data-ir></div></div>
</div>`;

/* ---------- Rounding ---------- */
const rounding = () => `<div class="st-round">
<div class="st-ctl">${seg(
  "rstmt",
  "Statement",
  [
    ["bs", "Balance sheet"],
    ["is", "Income statement"],
  ],
  "bs",
)}${seg(
  "rdigits",
  "Scale",
  [
    ["5", "Thousands"],
    ["8", "Millions"],
  ],
  "5",
)}${seg(
  "rcol",
  "Column",
  [
    ["0", "FY2026"],
    ["1", "FY2025"],
  ],
  "1",
)}${seg(
  "rlaw",
  "Rounding law",
  [
    ["HalfEven", "Half even"],
    ["HalfUp", "Half up"],
    ["Floor", "Floor"],
    ["Ceiling", "Ceiling"],
    ["TowardZero", "Toward zero"],
  ],
  "HalfEven",
)}</div>
<p class="st-score" data-score></p>
<div class="st-panels" data-panels></div>
<details class="st-md"><summary>The registered balance sheet through the crate’s Markdown IR, rounded the same way</summary><div data-md></div></details>
</div>`;

/* ---------- Custom definitions ---------- */
const PRESETS: [string, string][] = [
  ["bs", "Larkspur balance sheet"],
  ["is", "Larkspur income statement"],
  ["lender", "Lender’s EBITDA view"],
  ["template", "The crate’s US GAAP template"],
  ["stale", "Last year’s income statement"],
  ["double", "Allowance mapped twice"],
];
const custom = () => `<div class="st-custom">
<div class="st-presets" role="group" aria-label="Definitions">${PRESETS.map(([k, label]) => `<button type="button" class="st-preset" data-preset="${k}" aria-pressed="false">${escape(label)}</button>`).join("")}</div>
<div class="st-custom-grid"><label class="st-editor"><span class="micro">The definition, in TOML</span><textarea data-toml spellcheck="false" autocapitalize="off" autocomplete="off" rows="24" aria-label="Statement definition in TOML"></textarea></label>
<div class="st-custom-side"><div data-status></div><div data-lint></div><div class="st-tiles" data-tiles></div></div>
<div class="st-custom-out" data-out></div></div>
</div>`;

/* ---------- Queries ---------- */
const QUERIES: [string, string][] = [
  ["December 2025, as reported", "CALL fa.statement('income-statement') FOR PERIOD 'FY2025-P12' AS ORIGINALLY REPORTED"],
  ["December 2025, as stated now", "CALL fa.statement('income-statement') FOR PERIOD 'FY2025-P12'"],
  ["Inventory as the lender saw it", "CALL fa.explain_balance('1210') FOR PERIOD 'FY2025-P12' AS ISSUED TO 'lender'"],
  ["Trial balance at an instant", "CALL fa.trial_balance FOR PERIOD 'FY2025-P12' AS KNOWN AT '2026-02-27T00:00:00Z'"],
  [
    "Inventory credits over a year",
    "MATCH (l:Leg)-[:POSTS_TO]->(a:Account), (l)-[:IN_UNIT]->(u:Unit {code: 'USD'}) WHERE a.code = '1210' AND l.side = 1 RETURN u.code AS unit, COUNT(*) AS legs, SUM(l.amount) AS credits FOR PERIOD 'FY2026-P01'..'FY2026-P12'",
  ],
  ["A sum with no unit", "MATCH (l:Leg)-[:POSTS_TO]->(a:Account) RETURN a.code, SUM(l.amount) AS total"],
  ["An amount against a literal", "MATCH (l:Leg) WHERE l.amount > 100000 RETURN l"],
  ["A range, as reported", "CALL fa.statement('income-statement') FOR PERIOD 'FY2025-P01'..'FY2025-P12' AS ORIGINALLY REPORTED"],
  ["A scenario, in the past", "MATCH (a:Account) AT BRANCH 'scenario:lender-case' RETURN a.code AS KNOWN AT 9000"],
];
const query = () => `<div class="st-query">
<div class="st-presets" role="group" aria-label="Queries">${QUERIES.map(([label, q]) => `<button type="button" class="st-preset" data-qp="${escape(q)}" aria-pressed="false">${escape(label)}</button>`).join("")}</div>
<label class="st-qbox"><span class="micro">Query, in the FrankenAccounting GQL profile</span><textarea data-q rows="3" spellcheck="false" autocapitalize="off" autocomplete="off" aria-label="Query">${escape(QUERIES[0]![1])}</textarea></label>
<div class="st-stages" data-stages aria-live="polite"></div>
</div>`;

export const renderStatements = () =>
  chapterOpen(statements) +
  section({
    id: "st-year",
    eyebrow: "Four statements from one fold",
    title: "Every line *traces to its legs*.",
    kicker:
      "Larkspur’s FY2026 statements with FY2025 beside them, both columns read at the same known-at sequence. Drag the frontier back through the book’s history. Before a year is closed, its earnings sit on the balance sheet as earnings not yet closed. A year still running is labeled with the frontier date and dimmed. At 26 February 2026 you see FY2025 the way the board and the lender received it. Select any amount to see the accounts fa-statements mapped to its line, their movement month by month and the largest legs behind them.",
    more: ["Statements in the plan", planUrl],
    body: figure({
      name: "statements-year",
      todo: "Drag the frontier or jump to a moment. Select any amount.",
      kind: "live",
      source: ["statements"],
      room: [1700, 1300, 1120],
      body: year(),
      note: `Synthetic data, generated by the page’s engine from a fixed seed: ${ENTRIES} entries and ${LEGS} legs of invoices, collections on a lag, supplier bills and Thursday payment runs, payroll twice a month, depreciation, a term loan and a revolver, quarterly tax, dividends, one share issue and three year-end closes. The engine folds the journal at the frontier. fa-statements’ \`evaluate_custom\` turns the folds into the balance sheet and income statement, \`evaluate_cash_flow\` and \`evaluate_equity_roll_forward\` into the other two. The monthly bars, the list of legs and the count of legs recorded after the frontier come from the page’s own fold, and entry ids are the page’s own BLAKE3 hashes.`,
    }),
  }) +
  section({
    id: "st-cash",
    eyebrow: "Cash flows, indirect method",
    title: "Net income to cash, *one leg at a time*.",
    kicker:
      "fa-statements does not infer a cash-flow statement from account codes. The caller names the cash accounts, classifies every cash leg as operating, investing, financing or a transfer between cash accounts, and picks whole non-cash journal legs for the indirect method, each with a category and a sign. The crate then requires the indirect and direct operating totals to agree to the cent, and opening cash plus the year’s change to equal closing cash. Change one input and read what it says.",
    more: ["Cash flows in the plan", planUrl],
    body: figure({
      name: "statements-cash",
      todo: "Pick a year, then change one input.",
      kind: "live",
      source: ["statements"],
      room: [1500, 1050, 940],
      body: cash(),
      note: "fa-statements leaves the choice of legs to the caller. The page chooses this way: in an entry with an operating cash leg, every other balance-sheet leg is a working-capital change. In an investing or financing entry, income legs (the gain on an equipment sale) are taken out of operating cash, because the proceeds are investing cash. In an entry with no cash leg, a depreciation, stock-compensation or bad-debt leg is added back as non-cash; otherwise its balance-sheet legs are working-capital changes. Closing entries and transfers between Larkspur’s three cash accounts are left out. The bars, the direct-method strips and the sums under a refusal are the page’s; the accepted totals, residuals and digest are the crate’s. Moving the whole equipment sale into operating is accepted because the arithmetic is consistent, yet under ASC 230 the proceeds from selling equipment are investing cash, so the statement is misclassified. fa-statements checks the arithmetic, not the classification.",
    }),
  }) +
  section({
    id: "st-restate",
    eyebrow: "Restatement",
    title: "What the lender received, *and what is true now*.",
    kicker:
      "Larkspur issued its FY2025 statements to the board and the lender on 26 February 2026. On 14 September 2026 a recount found that a pallet of control valves had been counted twice in the December count, so inventory was overstated by $412,300. The correction is a Restatement entry dated 31 December 2025 with its income-tax effect, followed by a reclose of FY2025. FY2025’s tax had already been paid at the old amount, so a third entry moves the $103,075 overpaid to an income tax receivable, which is applied to the October estimated payment. Nothing that was issued is edited. The originally reported column is the same definition run at the issuance’s sequence; the current column is a run at HEAD.",
    more: ["Restatement in the plan", planUrl],
    body: figure({
      name: "statements-restate",
      todo: "Switch statements. Then take the nominal legs out of the roll-forward.",
      kind: "live",
      source: ["statements"],
      room: [1900, 1300, 1150],
      body: restate(),
      note: "Both columns are fa-statements runs over folds at two sequences; the delta column and its bars are the page’s subtraction. The table under them is the crate’s `render_restatement_diff_ir` over the registered definition, which refuses unless both statements share the definition and periods and the original was known no later than the current one. In the product, `AS ORIGINALLY REPORTED` resolves to the known-at sequence of the period’s first statement issuance; with no issuance it falls back to the period’s first Lock, never its first Close, and a period neither issued nor locked is refused. This book records one issuance a year, and the page reads its sequence from the book. Delta bars are green where the change raises net income or equity and red where it lowers them.",
    }),
  }) +
  section({
    id: "st-round",
    eyebrow: "Presentation rounding",
    title: "Thousands that *still foot*.",
    kicker:
      "Round each line of a statement to thousands and some totals stop adding up, because the parts round one way and the total another. Re-add the totals from the rounded parts instead and each total adds up, but Larkspur’s balance sheet at 31 December 2025, half even, then shows total assets of 21,302 against liabilities and equity of 21,304. Both are 21,303 thousand. fa-statements rounds each line by a named law and, where a formula no longer foots, inserts a residual line just above it with the difference. The exact amounts are what a certificate binds; the rounding is for display.",
    more: ["Rounding laws in the plan", planUrl],
    body: figure({
      name: "statements-round",
      todo: "Change the law, the scale or the column.",
      kind: "live",
      source: ["statements", "money"],
      room: [1700, 1150, 1000],
      body: rounding(),
      note: "The left column is the crate’s own per-line rounding with its residual lines left out. The middle column is the page’s arithmetic: it re-adds each formula from the rounded parts. The right column is `apply_presentation_rounding`, with fa-money’s rounding laws. The registered balance sheet under the panels takes its footing rules from the crate’s Markdown IR, which puts a double rule under check lines, total equity and net income. Larkspur’s own definitions follow US practice instead: the page draws a double rule under total assets, total liabilities and equity, and net income, and a single rule under other formula lines.",
    }),
  }) +
  section({
    id: "st-custom",
    eyebrow: "Definitions are data",
    title: "A statement is *a file*.",
    kicker:
      "A definition is TOML: named account sets built from types, codes, code prefixes, unions and differences, then lines that sum a set or add and subtract earlier lines. Before it evaluates anything, fa-statements checks that the definition partitions the chart, so that every leaf account the statement covers lands on exactly one line. Edit the file, or load one that is wrong: last year’s income statement was written before account 6590 existed, and a working-capital view maps the allowance twice.",
    more: ["Custom statements in the plan", planUrl],
    body: figure({
      name: "statements-custom",
      todo: "Load a definition or edit the TOML. Select a line in the key to light its accounts.",
      kind: "live",
      source: ["statements"],
      room: [2100, 1500, 1250],
      body: custom(),
      note: "Parsing, the canonical digest, the lint and the evaluation are fa-statements’ `CustomStatementDefinition::from_toml`, `lint_custom_statement_definition` and `evaluate_custom`. The US GAAP template is the crate’s built-in, written out with `to_toml`. Its partition of Larkspur’s chart is clean, and it still puts prepaid insurance into property and equipment, because its rule for that line is every asset outside cash, receivables and inventory. A clean partition does not make a classification right. Tile colors and the FY2026 balances in the tooltips are the page’s.",
    }),
  }) +
  section({
    id: "st-query",
    eyebrow: "fa-query",
    title: "Ask in GQL, *answered at a sequence*.",
    kicker:
      "fa-query is the read side’s language: a profile of GQL with accounting clauses (`AS KNOWN AT`, `AS ORIGINALLY REPORTED`, `FOR PERIOD`, `EFFECTIVE`, `AT BRANCH`) and `CALL`s for the registered reads. It executes nothing itself. It rewrites the text into a native read pinned to one sequence, or refuses with the law, the byte and a fix. A sum of amounts must pin its unit, and a restatement view reads one period.",
    more: ["fa-query in the repository", `${repo}/tree/main/crates/fa-query`],
    body: figure({
      name: "statements-query",
      todo: "Pick a query or write your own.",
      kind: "live",
      source: ["query", "statements"],
      room: [1100, 820, 760],
      body: query(),
      note: "The rewrite and every refusal are fa-query’s own. The page then resolves the coordinate against Larkspur’s book: HEAD, a sequence, the last commit before an instant (this book stamps commits by day), or the issuance sequence for a restatement view. It answers three CALLs itself: `fa.statement` by evaluating the registered definition with fa-statements, and `fa.trial_balance` and `fa.explain_balance` with its own fold. The CLI answers those as `fa statement`, `fa tb` and `fa explain balance`. Native reads are shown and not run, because fgdb, the storage engine, has no WebAssembly build. `fa.open_items`, `fa.access_log` and Lantern procedures are not answered here.",
    }),
  }) +
  chapterClose;
