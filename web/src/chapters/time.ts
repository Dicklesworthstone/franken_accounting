import { readFileSync } from "node:fs";
import { join } from "node:path";
import { admissibilityCells, repoRoot } from "../data";
import { escape, readmeUrl, repo } from "../layout";
import { chapterClose, chapterOpen, embed, figure, icon, range, read, section, seg, status, type Chapter } from "../parts";

export const time: Chapter = {
  id: "time",
  number: "02",
  label: "Time",
  short: "Time",
  icon: "clock",
  colour: "#a78bfa",
  title: "Two clocks on *every entry*.",
  thesis:
    "Every entry carries two times: the effective date it counts on, and the recorded sequence at which the books learned it. Opening, closing, locking and reopening a period are entries too, and every later entry is checked against them when it commits. So the books can say what was true on a day, and what they said about that day at any earlier moment.",
  blurb:
    "Bitemporal books in the browser: what the ledger said when a certificate was signed, fiscal calendars with 53-week years, and the period law checked cell by cell.",
  card: {
    figure: "asknown",
    crop: ".ak-plot",
    headline: "What the books said *when it was signed*.",
    line: "Effective days across, recorded entries down. A backdated invoice changes the past only from the row it was recorded on.",
    facts: ["fa-time · resolve_instant", "150 of 150 period-law cells agree", "4-4-5 · 4-5-4 · 52/53 weeks"],
  },
  sections: [
    ["asknown", "As known at"],
    ["calendar", "Fiscal calendars"],
    ["periods", "Period law"],
    ["restate", "Restatements"],
  ],
};

/** The legal PeriodControl transitions with the op, approvals and case each needs, from the registry. */
const periodStates = Bun.TOML.parse(readFileSync(join(repoRoot, "registries/period_states.toml"), "utf8")) as {
  transition: { action: string; from: string; to: string; capability: string; approvals: number; requires_case: boolean }[];
  state: { name: string; description: string }[];
};
const rules = periodStates.transition.map((t) => ({
  action: t.action,
  from: t.from,
  to: t.to,
  op: t.capability,
  approvals: t.approvals,
  caseBound: t.requires_case,
}));
const stateNotes = Object.fromEntries(periodStates.state.map((s) => [s.name, s.description]));

/** A restatement case's life cycle, as fa-journal's case module journals it (plan §8.3). */
const LIFE: [state: string, verb: string, journals: string][] = [
  ["Proposed", "fa case open", "The case body: its kind, the periods it affects, the narrative document. Extension 19."],
  ["Determined", "fa case determine", "The day non-reliance was determined and the document that records who decided. For a Restatement, the Form 8-K Item 4.02 clock starts that day. Extension 20."],
  ["Rehearsed", "fa case rehearse", "The scenario the correction ran on, and the digest of its diff certificate, which must cover every affected period. Extension 21."],
  ["Approved", "fa case approve", "An effect manifest that two Human approvers sign. Neither may have planned any of the case’s entries. Extension 22."],
  ["Posted", "fa case post", "Every entry of the manifest posts in one atomic batch, each tagged as a member of the case. Extensions 23 and 24."],
  ["Disclosed", "fa case disclose", "The Disclosure document, and a review of it recorded by someone other than its uploader. Extension 25."],
  ["Closed", "fa case close", "The case’s last record."],
];

const blobUrl = (path: string) => `${repo}/blob/main/${path}`;

export const renderTime = () =>
  chapterOpen(time) +
  section({
    id: "asknown",
    eyebrow: "As known at",
    title: "What the books said *when it was signed*.",
    kicker:
      "At 17:30 New York time on 3 March, a borrower signs a borrowing-base certificate for its lender: receivables at 28 February. Two later entries change February. An invoice is recorded on 5 March and dated 24 February, and a reversal is recorded on 10 March. A year on, in a dispute, the question is what the books said at the moment of signing. Each row below is the whole ledger after one more entry, in the order the books learned them; each column is a day of effect. fa-time turns the signing instant into a recorded sequence, and that picks the row. The second story is a quarter’s subsequent events: what belongs in the Q1 report, and what does not.",
    more: ["As known at, in the README", readmeUrl],
    body: figure({
      name: "asknown",
      todo: "Type an instant, or drag across the grid: a moment of knowledge and a day of effect",
      kind: "live",
      source: ["time", "oracle"],
      room: [940, 820, 780],
      body: `<div class="ak">
<div class="ak-top">${seg(
        "story",
        "Story",
        [
          ["lender", "Borrowing-base certificate"],
          ["quarter", "Subsequent events, Q1"],
        ],
        "lender",
      )}${seg(
        "account",
        "Account",
        [
          ["1200", "1200 Receivables"],
          ["4000", "4000 Revenue"],
          ["6000", "6000 Expenses"],
          ["1000", "1000 Cash"],
        ],
        "1200",
      )}</div>
<div class="ak-instant"><label class="field"><span>Known at, an RFC 3339 instant</span><input data-instant spellcheck="false" autocomplete="off" aria-label="Known-at instant, RFC 3339 with an offset" value="2026-03-03T17:30:00-05:00"></label><p class="ak-bracket" data-bracket aria-live="polite"></p></div>
<p class="ak-legend"><span class="sw then"></span>as known at the row<span class="sw now"></span>as known now<span class="sw tick"></span>recorded on<span class="sw past"></span>changed a day before it was recorded</p>
<div class="ak-plot"><canvas aria-label="Bitemporal grid: effective days across, recorded entries down"></canvas></div>
<div class="ak-controls">${range("known", "Known after", 0, 10, 1, 6, "entry 6 · 2 Mar")}${range("day", "Effective day", 0, 89, 1, 58, "28 Feb 2026")}</div>
<div class="reads ak-reads">${read("then", "The books said", "…", "")}${read("now", "Known now", "…", "")}${read("delta", "Changed since by", "…", "")}</div>
<p class="ak-say" data-say aria-live="polite"></p></div>`,
      note: "Every cell is the oracle’s balance through that effective day, folded from the first k entries in recorded order. The instant is resolved by fa-time’s `resolve_instant`, compiled to WebAssembly, over this story’s clock ticks: one TimeEvidence tick at 23:00 UTC each day, after that day’s entries. It returns the commit just before the first tick later than the instant, and it never claims an entry’s exact commit time, only the bucket between two ticks. In the product, a statement issued to the lender is journaled with `fa statement issue --issued-to lender`, and `fa tb --period FY2026-P02 --as-issued-to lender` reads the books as they stood at that issuance; `fa tb --as-known-at` and GQL’s `AS KNOWN AT` read the same two axes. The write-off in the second story is dated 31 March and recorded 20 April, before the report: the report includes it. The flood is dated 15 April: Q1 does not move.",
    }),
  }) +
  section({
    id: "calendar",
    eyebrow: "Fiscal calendars",
    title: "A retail year *has 53 weeks* every five or six years.",
    kicker:
      "A US retailer’s fiscal year ends on the Saturday nearest 31 January and runs in 4-5-4 weeks, so some years have a 53rd week. A manufacturer may close 4-4-5, a subsidiary on calendar months ending in June. fa-time builds each year’s periods from the calendar’s rule. It adds opening, adjustment and closing periods that share a civil day with a normal period and are reached only by naming them. It counts the close in business days against a holiday table it is given. Pick a calendar, a year and a day.",
    more: ["fa-time’s calendars", blobUrl("crates/fa-time/src/calendar.rs")],
    body: figure({
      name: "calendar",
      todo: "Pick a calendar and a year, then click a day; the last day of a year resolves three ways",
      kind: "live",
      source: ["time"],
      room: [1180, 1000, 940],
      body: `<div class="cal">
<div class="cal-top">${seg(
        "cal",
        "Calendar",
        [
          ["monthly", "Calendar months"],
          ["445", "4-4-5"],
          ["454", "4-5-4"],
          ["544", "5-4-4"],
          ["thirteen", "13 × 4 weeks"],
        ],
        "454",
      )}<label class="field"><span>Year ends</span><select data-end aria-label="Year-end rule"></select></label></div>
<div class="cal-ranges">${range("adj", "Adjustment periods", 0, 4, 1, 1, "1")}${range("bd", "Close due", 1, 10, 1, 4, "BD+4")}</div>
<div class="cal-years"><svg data-years role="group" aria-label="Twelve fiscal years, each period a block"></svg></div>
<div class="cal-detail"><div class="cal-main"><div class="cal-strip"><svg data-year tabindex="0" role="img" aria-label="The chosen fiscal year by day. Click a day, or use the arrow keys, to resolve it to a period"></svg></div>
<p class="cal-say" data-say aria-live="polite"></p>
<div class="cal-scroll"><table class="data cal-table" data-table></table></div></div>
<div class="cal-side"><div class="cal-probe" data-probe aria-live="polite"></div><div class="cal-kinds" data-kinds></div></div></div></div>`,
      note: "Periods, year bounds and the resolved period come from fa-time’s `FiscalCalendar` and `resolve_period`, compiled to WebAssembly. How fa-time numbers a fiscal year depends on the calendar. A monthly year takes the calendar year it ends in. A week year takes the year of its anchor month: FY2027 ends on the Saturday nearest 31 January 2027, and under a Saturday-nearest-31-December rule FY2025 ends on 3 January 2026, as fa-time’s own test has it. Retailers that follow the NRF calendar name the year ending 30 January 2027 “fiscal 2026”, after the year it starts in; fa-time calls it FY2027. The close dates are `BusinessCalendar::add_business_days` from each period’s last day, Monday to Friday, over US federal holidays as observed, a table this page computes from the holiday rules and passes in: fa-time applies the table it is given and infers none. Which classes the year-end periods admit comes from the production admissibility registry.",
    }),
  }) +
  section({
    id: "periods",
    eyebrow: "Period law",
    title: "Closing a period is *a state change with rules*.",
    kicker: `A period moves Future → Open → SoftClosed → Closed → Locked, and back only by a reopen with its own op and approvals. What each state admits is a table of entry class by state, Appendix C of the plan, ${admissibilityCells} rows in the registry the journal enforces at commit. The oracle transcribes the same table by hand, separately. This figure loads both and compares every cell. Then pick a state, a transition or a cell, and the oracle replays a book to decide it.`,
    more: ["The admissibility registry", blobUrl("registries/admissibility.toml")],
    body: figure({
      name: "periods",
      todo: "Click a state, a transition, or any cell of the matrix",
      kind: "live",
      source: ["time", "registry", "oracle"],
      room: [1260, 1040, 960],
      body: `<div class="pm">
<p class="pm-agree" data-agree aria-live="polite"></p>
<div class="pm-machine"><svg class="pm-svg" viewBox="0 0 1000 322" role="group" aria-label="Period state machine"></svg></div>
<div class="pm-grid"><div class="pm-matrix" data-matrix></div>
<div class="pm-side"><p class="micro">The oracle decides</p><div class="pm-out" data-out aria-live="polite"><p class="pm-hint">Choose a state, a transition, or a cell. Each choice replays a fresh book to that state and asks the oracle.</p></div>
<ul class="legend pm-legend"><li class="k-ok">admitted</li><li class="k-credit">admitted with an op</li><li class="k-refuse">refused</li><li class="k-case">inside a case or a migration run</li></ul></div></div>
${embed("period-rules", { rules, notes: stateNotes })}</div>`,
      note: "The matrix is fa-registry’s `Admissibility::decide_disposition`, the production table, for every posting class, state and disposition family, compared with fa-reference’s hand transcription; the edges are fa-time’s `transition` compared with the oracle’s. Ops and approvals on the edges come from `period_states.toml`. A click runs a plain post, or a transition, through the oracle on a book whose periods sit in each state, holding the cell’s op and approvals. Where the period law admits an entry and another law still refuses this plain post, the figure says which. Some classes post only through their own verb: `fa reclass`, `fa close`, `fa case post`, or a migration run.",
    }),
  }) +
  section({
    id: "restate",
    eyebrow: "Restatements",
    title: "Reported stays reported. *Restated is new.*",
    kicker:
      "January was closed and locked, and its statements went out. Six weeks later, invoice #2 turns out to be 21,000.00 that should have been 12,000.00. Try the usual fixes. The oracle refuses each one that would quietly rewrite what was reported, and accepts the correction that leaves the report readable. Both readings stay one query away. A material error goes through a restatement case, whose seven steps are below.",
    more: ["Restatement cases in the README", readmeUrl],
    body: figure({
      name: "restate",
      todo: "Try to fix a locked January. Then read the books both ways.",
      kind: "live",
      source: ["oracle"],
      room: [1380, 1180, 1080],
      body: `<div class="rs">
<div class="rs-moves btnrow" data-moves><button type="button" class="btn sm" data-move="original">Post the fix into January</button><button type="button" class="btn sm" data-move="adjust">Adjust January (post_closed + 1 approval)</button><button type="button" class="btn sm" data-move="reopen">Reopen January</button><button type="button" class="btn sm" data-move="restate">Restate January, no case</button><button type="button" class="btn sm go" data-move="march">Correct it in March</button><button type="button" class="btn sm" data-move="reset">${icon("redo")}Start over</button></div>
<p class="rs-say" data-say aria-live="polite">12 March. A customer disputes invoice #2: it was 12,000.00, booked as 21,000.00. January is Locked.</p>
<div class="rs-lanes"><svg class="rs-svg" viewBox="0 0 1000 250" role="img" aria-label="Three period lanes over recorded time, with each attempted correction"></svg></div>
<div class="rs-read"><div class="rs-cols" data-readings></div></div>
<div class="rs-case"><div class="rs-case-head"><p class="micro">A material error: restate January inside a case</p>${status("today", "Runs today, in the CLI")}</div>
<ol class="rs-life">${LIFE.map(([state, verb, journals], i) => `<li><span class="rs-n">${i + 1}</span><b>${escape(state)}</b><code>${escape(verb)}</code><p>${escape(journals)}</p></li>`).join("")}</ol>
<pre class="well"><code><span class="c"># Then both readings of January, from the same book:</span>
fa tb --period FY2026-P01 --as-originally-reported
fa tb --period FY2026-P01 --as-currently-stated
fa case diff 1 --statements --certify</code></pre><p class="fine">fa-journal implements all seven steps, and fa-cli’s tests run a Restatement case end to end, from <code>fa case open</code> to <code>fa case diff</code>, against a Closed period. A case needs fgdb’s storage, so it does not run in this page. The browser’s oracle has no case object and refuses a Restatement outside one, as the product does: a case-bound entry posts only through <code>fa case post</code>. Restating a period does not reopen it. Reopening a Closed or Locked period is a separate move under an approved case, <code>fa period reopen FY2026-P01 --case 1</code>: two people who prepared none of the case’s entries approve it, and without a case it is refused (FA-REF-008). The dashed column above is the arithmetic of the case’s two legs, not a posting. Steps and extension numbers are from fa-journal’s case module.</p></div></div>`,
      note: "Each move replays the whole book through the oracle and posts one more entry or transition. The readings are the oracle’s `grid`: revenue and receivables through 31 January as known at the Lock, and as known now. AS ORIGINALLY REPORTED pins a period’s first statement issuance, else its first Lock, never its first Close. In the CLI, the March entry names the period it corrects with `--prior-period-error FY2026-P01`, so the engagement’s rollover count sees it.",
    }),
  }) +
  chapterClose;
