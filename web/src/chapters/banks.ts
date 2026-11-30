import { escape } from "../layout";
import { chapterClose, chapterOpen, figure, icon, range, section, seg, status, type Chapter } from "../parts";

/*
 * Chapter 08. Every number on this page comes from the chapter's engine module
 * (web/engine/src/banks.rs), which generates the synthetic bank and runs fa-statements, fa-policy,
 * fa-verify, fa-model and the fa-reference oracle over it in the reader's browser. The figures in
 * the copy below were read off that engine's output; the engine is deterministic, so they hold.
 */

export const banks: Chapter = {
  id: "banks",
  number: "08",
  label: "Banks and examiners",
  short: "Banks",
  icon: "bank",
  colour: "#e879f9",
  title: "Call Reports that *open down to the entry*.",
  thesis:
    "Ninefold Bank is synthetic: $50.9 billion of assets, 2,422 journal entries from January 1 to July 15, 2026, and a first-quarter Call Report filed April 28 and amended May 19. In this page `fa-statements` derives the bank’s FFIEC 041 Schedules RC and RI from the journal, with a code-mapped sketch of Schedule HC from the FR Y-9C its holding company files. It runs the edit checks and opens any line onto the entries that make it, and the page flags each line where the crate’s 2026Q1 definitions depart from the forms. Then a token pinned to the first day of the examination scopes the examiner’s reads, and a sample of entries is checked against the bank’s checkpoint without taking the book.",
  blurb:
    "A synthetic $50.9 billion bank’s FFIEC 041 schedules derived from 2,422 journal entries in the browser, each departure from the form flagged, broken four ways, read as known on the exam date, and sampled with inclusion proofs.",
  card: {
    figure: "banks-schedule",
    crop: ".bk-flow",
    steps: [{ click: ".bk-row[data-line=RCON2170]" }, { wait: 1200 }],
    headline: "Every Call Report line *opens onto its entries*.",
    line: "2,422 synthetic journal entries, folded in the browser and evaluated into FFIEC 041 Schedule RC by fa-statements. Each of 70 accounts lands on exactly one line.",
    facts: ["fa-statements · FFIEC 041 RC", "$50.9 billion synthetic bank", "fa-policy · fa-verify"],
  },
  sections: [
    ["banks-bank", "The bank"],
    ["banks-schedule", "From line to entry"],
    ["banks-edits", "Breaking the edits"],
    ["banks-known", "As known on the exam date"],
    ["banks-token", "The examiner’s token"],
    ["banks-sample", "A sample without the book"],
  ],
};

/* ---------- 1. The bank ---------- */
const book = () => `<div class="bk-book">
<div class="reads bk-reads" data-reads></div>
<div class="bk-book-grid">
<div class="bk-tower-wrap"><p class="micro">Balance sheet, March 31, as known July 15</p><div class="bk-tower" data-tower tabindex="0" role="group" aria-label="The balance sheet by account. Use the arrow keys to step through the accounts."></div></div>
<div class="bk-cal-wrap"><p class="micro">The journal by recorded day · the arcs are adjustments recorded late and dated March 31</p><div class="bk-cal" data-cal tabindex="0" role="group" aria-label="Entries recorded each day from January 1 to July 15. Use the left and right arrow keys to move by a day, with Shift by a week."></div>
<ul class="legend bk-legend"><li style="--k:#4cc9f0">Loans</li><li style="--k:#f5c04a">Deposits</li><li style="--k:#a78bfa">Interest</li><li style="--k:#4ade80">Fees, trading</li><li style="--k:#93c5fd">Securities, borrowings</li><li style="--k:#ff7a59">Expenses, provision, tax</li><li style="--k:#e879f9">Late adjustments</li></ul></div>
</div>
<p class="bk-say" data-say aria-live="polite"></p>
</div>`;

/* ---------- 2. Schedules ---------- */
const schedule = () => `<div class="bk-sch">
<div class="bk-ctl">
<div class="bk-ctl-row"><p class="micro">Schedule</p>${seg(
  "form",
  "Schedule",
  [
    ["RC", "041 RC"],
    ["RI", "041 RI"],
    ["HC", "Y-9C HC, mapped"],
  ],
  "RC",
)}</div>
<div class="bk-ctl-row"><p class="micro">As known</p>${seg(
  "known",
  "As known on",
  [
    ["filed", "Filed Apr 28"],
    ["amended", "Amended May 19"],
    ["exam", "Exam Jun 8"],
    ["now", "Jul 15"],
  ],
  "filed",
)}</div>
<div class="toggles"><button type="button" class="toggle" data-toggle="k" aria-pressed="false"><i></i>In thousands</button></div>
</div>
<p class="bk-sch-head" data-head></p>
<div class="bk-sch-main">
<div class="bk-flow" data-flow></div>
<div class="bk-drill" data-drill aria-live="polite"></div>
</div>
<p class="bk-round" data-round aria-live="polite"></p>
</div>`;

/* ---------- 3. Edits ---------- */
const faults: [id: string, title: string, what: string][] = [
  ["none", "As filed", "Every leaf account on one line, both declared attributes supplied."],
  ["override", "A cell typed over", "The allowance keyed from the CECL model’s run before the April 8 true-up, 14,260,000.00 lower; net interest income keyed from the ALM model, 1,250,000.00 lower."],
  ["dropped", "Two rows lost", "The trial-balance extract arrives without 2603 Other liabilities and 5900 Applicable income taxes."],
  ["mistyped", "A new account, mistyped", "1435 Recoveries is opened in the allowance’s code range but typed Revenue, and the quarter’s three recoveries post to it."],
  ["attribute", "No loan categories", "The instrument snapshot that gives each loan its Call Report category is missing."],
];
const coverage: [kind: "today" | "target", what: string][] = [
  ["today", "`fa statement regulatory` evaluates the crate’s 2026Q1 FFIEC 041 Schedule RC and RI definitions over a real book, certifies the result and replays it (tested in `fa-cli`)."],
  ["today", "Edit sets `FFIEC041@2026Q1` and `FRY9C@2026Q1`: eight illustrative identities, versioned in `registries/regulatory_edits/` and checked as they load."],
  ["target", "Definitions that follow the agencies’ instructions item by item. Today’s RC and RI depart from the forms on the six lines flagged ⚑ in the schedule figure."],
  ["target", "An FR Y-9C Schedule HC with the Y-9C’s own items, consolidating the holding company. Today’s HC definition is the RC definition with each RCON prefix replaced by BHCK."],
  ["target", "The agencies’ published validity and quality edits, under their own edit numbers (bead fa-doa9), including edits across schedules: `evaluate_regulatory_edits` checks one schedule at a time."],
  ["target", "FFIEC 031, for banks with foreign offices or $100 billion or more in assets: the crate names the form and has no schedules for it yet."],
  ["target", "Schedules such as RC-K, RC-N and RC-R, whose lines need instrument attributes the general ledger does not hold (plan §12.6)."],
  ["target", "FDIC Part 370 deposit files at a point in time (bead fa-p370)."],
];
const copyHtml = (s: string) => escape(s).replace(/`(.+?)`/g, "<code>$1</code>");
const edits = () => `<div class="bk-ed">
<div class="bk-faults" role="group" aria-label="Fault">${faults
  .map(([id, t, w]) => `<button type="button" class="bk-fault" data-break="${id}" aria-pressed="${id === "none"}"><b>${escape(t)}</b><small>${escape(w)}</small></button>`)
  .join("")}</div>
<div class="bk-cards" data-grid></div>
<p class="bk-say" data-say aria-live="polite"></p>
<div class="bk-cover"><p class="micro">What exists for bank regulatory reporting</p><ul>${coverage.map(([k, w]) => `<li>${status(k)}<span>${copyHtml(w)}</span></li>`).join("")}</ul></div>
</div>`;

/* ---------- 4. As known ---------- */
const known = () => `<div class="bk-known">
<div class="bk-known-ctl">${range("day", "As known on", 0, 106, 1, 69, "Jun 8")}
<div class="btnrow">${[
  ["2026-03-31", "Mar 31"],
  ["2026-04-28", "Filed"],
  ["2026-05-19", "Amended"],
  ["2026-06-08", "Exam"],
  ["2026-07-15", "Today"],
]
  .map(([d, t]) => `<button type="button" class="btn sm ghost" data-jump="${d}">${t}</button>`)
  .join("")}</div></div>
<div class="bk-known-main"><div class="bk-known-chart" data-chart role="img" aria-label="First-quarter lines as known on each recorded day from March 31 to July 15, with the token's verdict underneath"></div><div class="bk-known-panel" data-panel aria-live="polite"></div></div>
<div class="bk-known-late" data-late></div>
<div class="bk-law-wrap" data-law></div>
</div>`;

/* ---------- 5. Token ---------- */
const token = () => `<div class="bk-tokfig">
<div class="bk-tok-top"><div class="bk-matrix-wrap"><p class="micro">fa-policy’s profile templates by op</p><div class="bk-matrix" data-matrix></div>
<ul class="legend bk-mlegend"><li class="bk-l-def">Granted by default</li><li class="bk-l-ceil">Within the ceiling</li><li class="bk-l-held">Held by the examiner’s token</li></ul></div>
<div class="bk-tok-card" data-token></div></div>
<div class="bk-tok-bottom"><div data-acts></div><div data-issue></div></div>
</div>`;

/* ---------- 6. Sample ---------- */
const sample = () => `<div class="bk-samp">
<div class="bk-samp-ctl"><button type="button" class="btn sm" data-redraw>${icon("redo")}Draw another sample</button>${seg(
  "tamper",
  "Evidence",
  [
    ["none", "Honest evidence"],
    ["amount", "Each leg of one entry 1.00 higher"],
    ["omit", "One allowance entry left out"],
  ],
  "none",
)}</div>
<div class="bk-tree" data-tree></div>
<div class="bk-sizes" data-sizes></div>
<p class="bk-say" data-say aria-live="polite"></p>
<div class="bk-samp-grid"><div data-list></div><div><div data-checks></div><div class="bk-scope" data-scope></div></div></div>
</div>`;

export const renderBanks = () =>
  chapterOpen(banks) +
  section({
    id: "banks-bank",
    eyebrow: "The bank",
    title: "A *$50.9 billion* bank in 2,422 entries.",
    kicker:
      "Ninefold Bank’s chart is the repo’s `us-bank-call-report` template with 23 sub-accounts for loan types, deposit products and securities. Its journal opens with year-end balances, then posts each commercial loan as it funds, daily retail batches, deposit flows, month-end accruals, the CECL provision, charge-offs, payroll and taxes. From April on it posts daily batches only, which keeps the book small enough to rebuild on every call. Six adjusting entries dated March 31 are recorded after the quarter ends.",
    body: figure({
      name: "banks-book",
      todo: "Hover the balance sheet. Move along the journal with the pointer or the arrow keys.",
      kind: "live",
      room: [900, 760, 640],
      note: "The bank, its journal and this fold are generated by the chapter’s engine module, compiled to WebAssembly and run in this tab; no production crate computes this figure. The bank, its loans, its people and its numbers are synthetic.",
      body: book(),
    }),
  }) +
  section({
    id: "banks-schedule",
    eyebrow: "From line to entry",
    title: "Pick a line, *see what makes it*.",
    kicker:
      "This is the regulatory reporting team’s view. `fa-statements` holds each schedule as a definition: a line is a set of accounts or a formula over other lines, and a check line must come to zero. Before it produces a schedule it confirms that every leaf account lands on exactly one line. Select a line to fold the journal behind it: its accounts, their weekly movement through the quarter, and the largest entries, with the ones recorded after March 31 first. A ⚑ marks each line where the crate’s 2026Q1 definition departs from the form; on RC, its net loans include loans held for sale, and its other-assets, other-liabilities and retained-earnings lines gather items the form reports separately.",
    body: figure({
      name: "banks-schedule",
      todo: "Pick a schedule and a date. Select any line, or step through them with the arrow keys.",
      kind: "live",
      source: ["statements"],
      room: [1500, 1300, 1080],
      note: "Live: `fa-statements` evaluates the schedule (`evaluate_with_instrument_attributes`), runs its edit set and, in thousands, applies its presentation rounding. Line codes and account mappings are the crate’s own 2026Q1 definitions: a starting point named after the public forms, not the agencies’ instructions and not a filing. Where the crate’s label misdescribes what a line holds, the page shows its own and quotes the crate’s in the drill. The page supplies the two declared instrument attributes, since it has no instrument graph. The trial-balance fold and the drill are the chapter’s engine module.",
      body: schedule(),
    }),
  }) +
  section({
    id: "banks-edits",
    eyebrow: "Breaking the edits",
    title: "Four ways to *break a schedule*.",
    kicker:
      "The registered edit sets hold eight illustrative identities that FrankenAccounting wrote to show the mechanism. Seven restate a formula of the schedule’s own definition, so they can fail only when a number changes after evaluation. The agencies’ published edits also test one schedule against another, such as Schedule RC-C’s total loans against RC items 4.a and 4.b; `evaluate_regulatory_edits` checks one schedule at a time, and the registry has no such edit yet. Pick a fault. A typed-over cell fails an edit by the exact amount. A lost trial-balance row, a mistyped account or a missing loan attribute stops the statement layer before any edit runs. Watch Schedule RI: under two of the faults both of its edits pass while its net income is wrong.",
    body: figure({
      name: "banks-edits",
      todo: "Pick a fault.",
      kind: "live",
      source: ["statements", "registry"],
      room: [1500, 1100, 880],
      note: "Live, as known when the Call Report was filed. The typed-over cell changes one evaluated line after evaluation, as a preparer keying a number would; the other faults change what goes in. The edit report and its certificate are `evaluate_regulatory_edits`.",
      body: edits(),
    }),
  }) +
  section({
    id: "banks-known",
    eyebrow: "As known on the exam date",
    title: "The quarter *as the bank knew it*, day by day.",
    kicker:
      "March closed on April 21. The Call Report went in April 28, an auditor’s adjustment was booked into closed March on May 14, and the amendment followed on May 19. The examination starts June 8. On July 9 the bank reverses interest on two nonaccrual loans, again dated March 31. Drag along recorded time: each lane is a first-quarter line re-derived from the entries known that day. The examiner’s token is pinned to June 8, and `fa-policy` refuses any later view.",
    body: figure({
      name: "banks-known",
      todo: "Drag across the chart, use the slider, or jump to a date.",
      kind: "live",
      source: ["statements", "policy", "oracle"],
      room: [1300, 960, 820],
      note: "Live: each day’s values are `fa-statements` evaluations over the entries recorded by that day, and the band is `fa-policy`’s `current` and `reach` for the token in the next section. The period-law rows run in `fa-reference`, the oracle, because the production journal needs storage a browser tab does not have. In the CLI the same view is `--as-known-at <seq>`.",
      body: known(),
    }),
  }) +
  section({
    id: "banks-token",
    eyebrow: "The examiner’s token",
    title: "Read, verify, produce, *pinned to June 8*.",
    kicker:
      "Examiners have access to a bank’s books by law, and no token grants it. The token is how the system scopes and pins the examiner’s reads. `fa-policy`’s Regulator template allows at most `read`, `verify`, `produce` and `partial_view`, and refuses to issue a token without a books caveat, an expiry and a redaction contract. This one also pins every read to what the book knew on June 8, so the examiner works from one fixed book while the bank keeps posting. Each act below is decided by `fa-policy` before anything is read.",
    body: figure({
      name: "banks-token",
      todo: "Hover an act to find its op in the matrix.",
      kind: "live",
      source: ["policy", "registry"],
      room: [1500, 1100, 900],
      note: "Live: `Capability::from_template`, `validate_template`, `admit`, `admit_read`, `current`, `reach` and `require`, over the templates and redaction contracts compiled into `fa-policy`. In the product, every read in a bound session is also journaled as an access event; this page has no journal to write one to.",
      body: token(),
    }),
  }) +
  section({
    id: "banks-sample",
    eyebrow: "A sample without the book",
    title: "Check 24 entries *without the other 2,250*.",
    kicker:
      "The bank publishes a checkpoint: the root of a Merkle tree over its journal, here through commit 2,274 on June 8. The examiner draws a seeded sample of first-quarter entries and asks for each one with its inclusion path, about a kilobyte apiece. `fa-verify` rebuilds each leaf from the entry’s own bytes and climbs the path to the root. A scope proof then shows that 30 entries are every entry on the allowance account, 1430, dated December 31 through March 31 in the June 8 checkpoint. Proofs carry no amounts, so the page adds up those 30 entries itself and compares the total with RCON3123.",
    body: figure({
      name: "banks-sample",
      todo: "Draw another sample, or hand over altered evidence.",
      kind: "live",
      source: ["tree"],
      room: [1500, 1150, 980],
      note: "Live: entries are encoded with `fa-model`’s production `fa:entry:v1` encoder and checked by `fa-verify`’s `verify_inclusion`, `verify_consistency` and `verify_scope`, linked into the page’s engine. The page builds the checkpoints and does not sign them; the product signs each one, and witness quorum is a target. The page’s tree holds entries only, where the product’s also commits attestations and access events. The sample is the page’s own seeded draw.",
      body: sample(),
    }),
  }) +
  chapterClose;
