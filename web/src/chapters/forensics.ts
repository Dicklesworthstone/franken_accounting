import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { procedures, repoRoot } from "../data";
import { escape, repo } from "../layout";
import { chapterClose, chapterOpen, embed, figure, grouped, icon, section, seg, spell, type Chapter } from "../parts";

export const forensics: Chapter = {
  id: "forensics",
  number: "06",
  label: "Forensics",
  short: "Forensics",
  icon: "lantern",
  colour: "#ff7a59",
  title: "Real records, *worked line by line*.",
  thesis: `Lantern is the forensic layer: ${procedures.length} registered procedures that read the same journal the books are kept in. Each one is deterministic, cites the entries it flags and carries an evidence class. This chapter runs fa-reference’s independent implementation of them in your browser, beside recorded runs of the real fa binary, on a Madoff customer account from a trustee’s court filing, on a quarter of U.S. House payments, and on synthetic books with planted frauds. A flag is an observation for an examiner to explain, never a finding of fraud.`,
  blurb:
    "Lantern’s forensic procedures run in your browser on a Madoff customer account from a trustee’s court filing, on 2,315 U.S. House disbursement records and on synthetic books with planted frauds.",
  sections: [
    ["madoff", "A Madoff account"],
    ["house", "House payments"],
    ["casebook", "Planted-truth casebook"],
    ["trace", "Four tracing laws"],
    ["procedures", "Every procedure"],
  ],
  card: {
    figure: "blmis",
    crop: "[data-chart]",
    // The card's tilted stage loses the right edge of the shot, where this chart's story ends (2007 to 2008),
    // so the chart gets a right margin before it is captured.
    steps: [{ eval: "document.querySelector('#fig-blmis [data-chart]').style.cssText += 'width:1000px;padding-right:250px'" }, { wait: 2800 }],
    headline: "Madoff account 1ZA192, *to the dollar*.",
    line: "75 printed rows from a trustee’s exhibit, folded by the net investment method in your browser.",
    facts: ["Net investment −$9,947,031", "75 of 75 balances reproduced", "fa-money + fa-reference"],
  },
};

/* ---------- Build-time reads (this chapter's own; data.ts carries the shared fields) ---------- */
const toml = (name: string) => Bun.TOML.parse(readFileSync(resolve(repoRoot, "registries", name), "utf8")) as any;
const procRegistry = toml("procedures.toml");
const calibration = toml("lantern_calibration.toml");
const tracing = toml("tracing_laws.toml");
const param = (proc: string, name: string) => procRegistry.parameter.find((p: any) => p.procedure === proc && p.name === name)?.default;

const full = new Map<string, any>(procRegistry.procedure.map((p: any) => [p.id, p]));
const measured = new Map<string, any>(calibration.procedure.map((r: any) => [r.id, r]));
const corpora = calibration.seeds * 7;
const recorded = JSON.parse(readFileSync(resolve(import.meta.dir, "../recorded/forensics-blmis.json"), "utf8"));

/* ---------- Where each procedure runs in this chapter ---------- */
type Run = "page" | "cli";
const CASEBOOK = [
  "jet.round_amounts",
  "jet.period_end_timing",
  "jet.post_closing",
  "jet.weekend",
  "jet.self_approved",
  "jet.thin_descriptions",
  "jet.unusual_accounts",
  "duplicates.same_same_same",
  "duplicates.same_same_different",
  "cutoff.period_boundary",
  "graph.round_trips",
  "graph.structuring",
  "numbers.sequence_gaps",
];
const TRACE = ["trace.libr", "trace.fifo", "trace.lifo", "trace.pro_rata"];
const BLMIS_PAGE = ["jet.round_amounts", "jet.weekend", "duplicates.same_same_same", "duplicates.same_same_different", "numbers.relative_size_factor", "benford.first_digit"];
const BLMIS_CLI = [...Object.keys(recorded.procedures.finding_counts), recorded.net_investment.procedure];
const HOUSE = [
  "benford.first_digit",
  "benford.second_digit",
  "benford.first_two_digits",
  "jet.round_amounts",
  "jet.weekend",
  "duplicates.same_same_same",
  "duplicates.same_same_different",
  "numbers.relative_size_factor",
  "graph.structuring",
];
const CASES: [id: string, label: string, anchor: string][] = [
  ["blmis", "Madoff account", "#madoff"],
  ["house", "House payments", "#house"],
  ["casebook", "Casebook", "#casebook"],
  ["trace", "Tracing", "#trace"],
];
const runs = new Map<string, Record<string, Run[]>>();
const ran = (id: string, at: string, how: Run) => {
  if (!full.has(id)) throw Error(`forensics: ${id} is not in registries/procedures.toml`);
  const r = runs.get(id) ?? {};
  (r[at] ??= []).includes(how) || r[at]!.push(how);
  runs.set(id, r);
};
for (const id of BLMIS_PAGE) ran(id, "blmis", "page");
for (const id of BLMIS_CLI) ran(id, "blmis", "cli");
for (const id of HOUSE) ran(id, "house", "page");
for (const id of [...CASEBOOK, "benford.first_digit"]) ran(id, "casebook", "page");
for (const id of TRACE) ran(id, "trace", "page");

const firstSentence = (s: string) => {
  const m = s.match(/^(.+?[.:])(\s|$)/);
  return (m ? m[1]! : s).replace(/:$/, ".");
};

const calibrated = procedures.filter((p) => p.calibrated).length;
const familyCount = new Map<string, number>();
for (const p of procedures) familyCount.set(p.family, (familyCount.get(p.family) ?? 0) + 1);
const families = [...familyCount].sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0])).map(([f]) => f);

const FAMILY: Record<string, string> = {
  graph: "Graph patterns",
  jet: "Journal-entry tests",
  trace: "Fund tracing",
  recon: "Reconciliation",
  numbers: "Number tests",
  duplicates: "Duplicates",
  benford: "Digit tests",
  solvency: "Solvency",
  lookback: "Lookback",
  distribution: "Distributions",
  aging: "Aging",
  reversal: "Reversals",
  ponzi: "Ponzi",
  payroll: "Payroll",
  party: "Parties",
  expense: "Expenses",
  events: "Events",
  damages: "Damages",
  cutoff: "Cutoff",
  confirm: "Confirmations",
  completeness: "Completeness",
};

/* ---------- The Madoff account ---------- */
const BLMIS_DIR = resolve(repoRoot, "crates/fa-oracles/data/blmis_glantz_1za192");
function csv(text: string) {
  const rows: string[][] = [];
  for (const line of text.trim().split("\n")) {
    const cells: string[] = [];
    let cur = "";
    let quoted = false;
    for (const ch of line) {
      if (ch === '"') quoted = !quoted;
      else if (ch === "," && !quoted) {
        cells.push(cur);
        cur = "";
      } else cur += ch;
    }
    cells.push(cur);
    rows.push(cells);
  }
  const [head, ...body] = rows;
  return body.map((r) => Object.fromEntries(head!.map((h, i) => [h, r[i] ?? ""])));
}
const blmisSource = JSON.parse(readFileSync(resolve(BLMIS_DIR, "source.json"), "utf8"));
const blmisRows = csv(readFileSync(resolve(BLMIS_DIR, "rows.csv"), "utf8")).map((r) => ({
  id: r.row_id!,
  page: Number(r.pdf_page),
  line: Number(r.source_line),
  hash: r.raw_line_sha256!.slice(0, 12),
  date: r.date_literal!,
  desc: r.description!,
  reported: r.reported_literal!,
  deposits: r.deposits_literal!,
  withdrawals: r.withdrawals_literal!,
  transfers_in: r.transfers_in_literal!,
  transfers_out: r.transfers_out_literal!,
  balance: r.printed_balance_literal!,
  two_year: r.two_year_literal!,
}));
if (blmisRows.length !== blmisSource.row_count) throw Error("forensics: 1ZA192 row count drifted from source.json");
const BLMIS = {
  rows: blmisRows,
  footer: blmisSource.footer.cells,
  footerAt: `PDF page ${blmisSource.footer.pdf_page}, line ${blmisSource.footer.source_line}`,
  notes: blmisSource.footnote_meaning,
  url: blmisSource.source_url,
  sha: blmisSource.source_sha256,
  recorded,
};
const docket = (blmisSource.source_url as string).match(/(\d{2}-\d{5})docket(\d+)/);
const adv = docket ? `Adv. Pro. No. ${docket[1]}` : "the complaint";

/* ---------- The House payments ---------- */
const house = JSON.parse(readFileSync(resolve(import.meta.dir, "../../static/data/forensics/house-cao-2026q2-ap.json"), "utf8"));
const hc = house.controls;
const usd = (cents: string | number) => {
  const c = BigInt(cents);
  const a = c < 0n ? -c : c;
  return `${c < 0n ? "−" : ""}$${grouped(Number(a / 100n))}.${String(a % 100n).padStart(2, "0")}`;
};
const BANDS = {
  first: [param("benford.first_digit", "mad_close"), param("benford.first_digit", "mad_acceptable"), param("benford.first_digit", "mad_marginal")].map((v) => v * 1_000_000),
  second: [param("benford.second_digit", "mad_close"), param("benford.second_digit", "mad_acceptable"), param("benford.second_digit", "mad_marginal")].map((v) => v * 1_000_000),
  two: [param("benford.first_two_digits", "mad_close"), param("benford.first_two_digits", "mad_acceptable"), param("benford.first_two_digits", "mad_marginal")].map((v) => v * 100_000),
};
const benfordMin = param("benford.first_digit", "min_population") ?? 500;
const HOUSE_FIG = {
  bands: BANDS,
  min: benfordMin,
  structuring: { min: param("graph.structuring", "min_count"), window: param("graph.structuring", "window_days") },
  url: "/data/forensics/house-cao-2026q2-ap.json",
};

/* ---------- casebook ---------- */
const SCHEMES: [string, string][] = [
  ["ponzi", "Ponzi"],
  ["kiting-bank", "Check kiting"],
  ["shell-network", "Shell network"],
  ["channel-stuffing", "Channel stuffing"],
  ["worldcom-capitalization", "Capitalized costs"],
  ["ghost-payroll", "Ghost payroll"],
  ["clean-retailer", "Clean control"],
];
const caseProcs = Object.fromEntries(
  [...CASEBOOK, "benford.first_digit"].map((id) => {
    const p = full.get(id)!;
    return [id, { summary: firstSentence(p.summary), evidence: p.evidence, calibrated: p.calibration !== "uncalibrated" }];
  }),
);

/* ---------- trace ---------- */
const LAWS = tracing.law
  .filter((l: any) => TRACE.includes(l.procedure_single))
  .map((l: any) => ({ code: l.code, name: l.name, citation: l.citation, procedure: l.procedure_single }));

/* ---------- procedures ---------- */
const procData = Object.fromEntries(
  procedures.map((p) => {
    const f = full.get(p.id)!;
    const m = measured.get(p.id);
    return [
      p.id,
      {
        summary: f.summary,
        version: f.version,
        claim: f.claim,
        evidence: f.evidence,
        complexity: f.complexity,
        tie: f.tie_break,
        runs: runs.get(p.id) ?? {},
        cal: m
          ? { tp: m.true_positives, fn: m.false_negatives, recall: m.recall_lower_bps, clean: m.clean_entries, flagged: m.clean_flagged, cleanUpper: m.clean_rate_upper_bps }
          : null,
      },
    ];
  }),
);
const dots = (id: string) => {
  const r = runs.get(id);
  return `<span class="procs-dots" aria-hidden="true">${CASES.map(([c]) => {
    const how = r?.[c];
    return `<b class="procs-dot procs-dot-${c}${how?.includes("page") ? " procs-dot-page" : ""}${how?.includes("cli") ? " procs-dot-cli" : ""}"></b>`;
  }).join("")}</span>`;
};
const tiles = families
  .map((fam) => {
    const list = procedures.filter((p) => p.family === fam).sort((a, b) => Number(runs.has(b.id)) - Number(runs.has(a.id)) || Number(b.calibrated) - Number(a.calibrated) || a.id.localeCompare(b.id));
    return `<section class="procs-fam" data-family="${fam}"><h4><span>${escape(FAMILY[fam] ?? fam)}</span><b>${list.length}</b></h4><ul>${list
      .map(
        (p) =>
          `<li><button type="button" class="procs-tile${p.calibrated ? " procs-cal" : ""}${p.claim === "invariant" ? " procs-inv" : ""}${runs.has(p.id) ? " procs-here" : ""}" data-id="${p.id}" aria-label="${escape(p.id)}"><i aria-hidden="true"></i><span>${escape(p.id.slice(fam.length + 1).replaceAll("_", " "))}</span>${dots(p.id)}</button></li>`,
      )
      .join("")}</ul></section>`;
  })
  .join("");
const count = (c: string) => [...runs.values()].filter((r) => r[c]).length;
const runsHere = runs.size;

export const renderForensics = () =>
  chapterOpen(forensics) +
  section({
    id: "madoff",
    eyebrow: "A real Ponzi account",
    title: "Madoff account 1ZA192, *worked to the dollar*.",
    kicker: `When Bernard L. Madoff Investment Securities failed in December 2008, its trustee had to decide what each customer was owed. The Second Circuit upheld the trustee’s method: add the cash a customer put in, subtract the cash taken out, and ignore the profits the statements reported, because those profits were fictitious (In re Bernard L. Madoff Investment Securities LLC, 654 F.3d 229, 2d Cir. 2011). Below is one customer account from an exhibit to one of the trustee’s court complaints: all ${blmisRows.length} printed rows, December 1992 to October 2008. Your browser decodes every printed cell with fa-money’s parser, folds the account by that net investment method, checks each printed running balance and runs fa-reference’s independent implementation of Lantern’s procedures over the entries.`,
    more: ["The account’s workload document", `${repo}/blob/main/docs/blmis_glantz_workload.md`],
    body: figure({
      name: "blmis",
      todo: "Switch how transfers count, then move along the chart to read each printed row",
      kind: "live",
      source: ["money", "oracle", "cli"],
      room: [1500, 1180, 1060],
      body: `<div class="fx-blmis">
<div class="fx-bl-top"><div class="fx-bl-mode"><p class="micro">Count transfers between accounts</p>${seg(
        "transfers",
        "Count transfers",
        [
          ["credited", "As the trustee credited them"],
          ["reported", "At statement amounts"],
          ["cash", "Not at all (cash only)"],
        ],
        "credited",
      )}</div><div class="fx-bl-result" data-result aria-live="polite"></div></div>
<div class="fx-bl-chart" data-chart tabindex="0" role="img" aria-label="Running principal of account 1ZA192, December 1992 to October 2008"></div>
<div class="fx-bl-read" data-read aria-live="polite"></div>
<div class="fx-bl-lower"><div class="fx-bl-work" data-work></div><div class="fx-bl-runs" data-runs></div></div>
</div>${embed("blmis", BLMIS)}`,
      note: `Source: Exhibit B-2 of the trustee’s second amended complaint in ${adv} (Bankr. S.D.N.Y.), docket 93, filed ${blmisSource.filed_on}, PDF pages ${blmisSource.pdf_pages[0]} to ${blmisSource.pdf_pages.at(-1)}; the repository pins the PDF by SHA-256 (\`${String(blmisSource.source_sha256).slice(0, 12)}…\`) and keeps this account’s transaction cells, not the complaint, as oracle data. The exhibit is the trustee’s computation in a complaint: not a court finding, not BLMIS’s own ledger, printed in whole dollars, and the account holder is not named here. Of the three transfer credits, the page recomputes the 1993 transfer out from this account’s own rows, the recorded production replay recomputed the 2005 credit from account 1ZB143’s rows, and the 1996 credit is the trustee’s figure, taken as an input because the sending account’s history is not in this complaint. The two-year check is arithmetic on the exhibit under the rule shown; it is not a legal lookback determination, and Lantern’s \`lookback.fraudulent_transfer\` does not compute this column. The “fa CLI” figures were recorded by the repository’s own replays of the real \`fa\` binary (commits \`${recorded.procedures.commit.slice(0, 8)}\` and \`${recorded.net_investment.commit.slice(0, 8)}\`, 3 November 2026), checked in under \`evidence/blmis/\`; they are not run by this page. Signing keys in those runs are local test keys, not the trustee’s or a court’s.`,
    }),
  }) +
  section({
    id: "house",
    eyebrow: "A real public ledger",
    title: "A quarter of House payments, *nine procedures*.",
    kicker: `The U.S. House publishes every disbursement, quarter by quarter. This is every accounts-payable record of one House office, the Chief Administrative Officer, for April to June 2026: ${grouped(hc.records)} records, ${grouped(hc.positive_records)} payments and ${spell(hc.negative_records)} credits, to ${grouped(hc.payees)} payees, taken from the publisher’s own file and checked against its pinned SHA-256. Your browser runs nine Lantern procedures over all of them through fa-reference’s independent implementation. Each flag is a question for an auditor, and the record often answers it: two lines of one voucher, or a per diem rate paid again and again.`,
    more: ["The House disbursements adapter", `${repo}/blob/main/docs/HOUSE_DISBURSEMENTS.md`],
    body: figure({
      name: "disburse",
      todo: "Pick a digit test, then a procedure, then a split-purchase threshold",
      kind: "live",
      source: ["oracle"],
      room: [2300, 1700, 1500],
      body: `<div class="fx-house" data-house>
<div class="fx-hs-head"><div class="fx-hs-stats"><p><b>${grouped(hc.records)}</b>records</p><p><b>${usd(hc.positive_cents)}</b>in ${grouped(hc.positive_records)} payments</p><p><b>${usd(hc.negative_cents)}</b>in ${spell(hc.negative_records)} credits</p><p><b>${grouped(hc.payees)}</b>payees</p><p><b>${hc.object_codes}</b>object codes</p></div><p class="fx-hs-status" data-status aria-live="polite">Waiting to run…</p></div>
<div class="fx-hs-grid"><div class="fx-hs-digits"><div class="fx-hs-bar"><p class="micro">Benford’s law</p>${seg(
        "digit",
        "Digit test",
        [
          ["first", "First digit"],
          ["second", "Second digit"],
          ["two", "First two digits"],
        ],
        "two",
      )}</div><div class="fx-hs-chart" data-digits></div><div class="fx-hs-verdict" data-verdict></div></div>
<div class="fx-hs-procs"><p class="micro">What each procedure flagged, April to June</p><div data-procs class="fx-hs-plist"></div></div></div>
<div class="fx-hs-split"><div class="fx-hs-bar"><p class="micro">Split purchases: payments to one payee, each under a line, close together, adding up past it</p><div class="fx-hs-knobs">${seg(
        "scope",
        "Which records",
        [
          ["named", "Codes that name the line"],
          ["every", "Every code, as a screen"],
        ],
        "named",
      )}${seg(
        "threshold",
        "Threshold",
        [
          ["100000", "$1,000"],
          ["1000000", "$10,000"],
          ["2500000", "$25,000"],
        ],
        "2500000",
      )}${seg(
        "window",
        "Days between payments",
        [
          ["3", "3 days"],
          ["7", "7 days"],
          ["14", "14 days"],
        ],
        "7",
      )}</div></div><div data-split class="fx-hs-groups"></div></div>
<div class="fx-hs-detail" data-detail aria-live="polite"></div>
</div>${embed("disburse", HOUSE_FIG)}`,
      note: `Source: U.S. House, Statement of Disbursements detail, April 1 to June 30, 2026 (${grouped(house.source.bytes)} bytes, SHA-256 \`${house.source.sha256.slice(0, 12)}…\`), fetched and verified by \`tools/public-data/house_disbursements.py\`. Under the House’s terms of use, government-produced materials on house.gov are not copyright protected. The extract at \`/data/forensics/house-cao-2026q2-ap.json\` keeps the ${grouped(hc.records)} AP records of that one office and replaces payee names with numbered labels. “(card)” marks a published name that begins with CITI, a government charge-card payment; “(card billing account)” marks the two such names with no merchant, CITIBANK GOV CARD SERVICE and CITIBANK, which settle many cardholders’ charges. Every row keeps its record number, counted from 1, in the original file. \`web/tools/forensics/house_extract.py\` writes the extract from the adapter’s prepared output. The ${grouped(hc.records)} records are ${grouped(hc.positive_records)} payments and ${spell(hc.negative_records)} credits; the digit tests count a credit by its size, and the split test counts payments only. A disbursement report is not a general ledger, so the page models each record as a two-leg analysis entry (payee debited, one offset credited, reversed for a credit) and infers no cash account, purchase order or approval. The split lines come from the House’s own object-code names: $1,000 from 2623 (software less than $1,000), $10,000 from 3115 (computer software purchases less than $10,000), and $25,000 from 3104, 3105, 3106 and 3112 (office equipment leases, office equipment, furniture and fixtures, and computer hardware, each named less than $25,000; 3124 is computer hardware at $25,000 or more). By default a line runs only over the codes that name it. “Every code” runs it as a screen over all the other records, leaving out the two card billing accounts. The publication does not state the House’s approval limits. The split test is \`graph.structuring\` with its floor at a tenth of the line and two payments enough for a chain; the registry’s defaults ($8,000 to $10,000, ${spell(HOUSE_FIG.structuring.min)} transfers, ${spell(HOUSE_FIG.structuring.window)} days) are tuned for cash structuring. Benford’s conformity bands are the registry’s. The repository’s native run on this office’s quarter (\`evidence/public_spend/house-2026-q2-cao-native-2026-11-04.json\`, \`fa\` at \`68b80d4e\`) posted all 3,855 of its records, AP, GL and AR together, as 352 journals with 7,710 legs and checked balances, source readback and reports, with Beancount and hledger agreeing; it ran no Lantern procedure. No production run of these procedures over this extract is recorded.`,
    }),
  }) +
  section({
    id: "casebook",
    eyebrow: "Planted-truth casebook",
    title: "Plant a fraud. *See what fires.*",
    kicker: `fa-gen writes a synthetic book from a seed and plants known schemes in it, with an answer key that names the entries carrying each one. Pick a scheme and a seed. Your browser generates the book and runs ${spell(CASEBOOK.length)} Lantern procedures over it through the oracle. A lit cell is one procedure citing one entry. Open the answer key to compare.`,
    more: ["The calibration record", `${repo}/blob/main/registries/lantern_calibration.toml`],
    body: figure({
      name: "casebook",
      todo: "Choose a scheme and a seed, then hover the entries",
      kind: "live",
      source: ["gen", "oracle"],
      room: [1100, 980, 900],
      body: `<div class="fx-casebook">
<div class="case-controls">${seg("scheme", "Scheme", SCHEMES, "ponzi")}<div class="case-knobs"><label class="field case-seed"><span>Seed</span><input data-seed inputmode="numeric" value="7" spellcheck="false"></label><button type="button" class="btn sm" data-reseed>${icon("redo")}New seed</button>${seg(
        "scale",
        "Scale",
        [
          ["1", "1×"],
          ["2", "2×"],
          ["3", "3×"],
          ["4", "4×"],
        ],
        "1",
      )}</div></div>
<div class="case-head" data-head aria-live="polite"><p class="case-title">Generating…</p></div>
<div class="case-matrix" data-matrix></div><p class="case-swipe">Tap a column to read its entry.</p>
<div class="case-lower"><div class="case-entry" data-entry></div><div class="case-benford" data-benford></div></div>
<div class="case-key"><button type="button" class="btn" data-answer aria-expanded="false">${icon("lock")}Open the answer key</button><div class="case-facts" data-facts hidden></div></div>
</div>${embed("casebook", { procs: caseProcs, benfordMin })}`,
      note: `Every book here is synthetic. On fa-gen’s corpora the ${spell(calibrated)} calibrated procedures flag every planted fact and nothing else; the calibration record measures that over seeds 1 to ${calibration.seeds} of all seven scenarios. That holds by construction, because the generator’s background avoids every planted pattern, so it measures recall on planted patterns and says nothing about false positives on real books (the House figure above shows what fires on a real ledger). Benford’s test makes no conformity claim below ${benfordMin} eligible legs, and these books are smaller. In the product, \`fa jet\` and \`fa benford\` run whole families, \`fa procedure run <id>\` runs one at a recorded coordinate, \`fa finding record\` keeps the run as a numbered workpaper that people \`review\`, \`export\` and \`replay\`, and \`fa triage\` and \`fa next\` put open findings in an agent’s queue.`,
    }),
  }) +
  section({
    id: "trace",
    eyebrow: "Four tracing laws",
    title: "One bank statement, *four lawful answers*.",
    kicker:
      "Money taken from a victim goes into an account with other money, and then money leaves. How much of what remains is the victim’s? Each tracing law answers with a different presumption about which dollars left first. Courts sometimes decline to trace at all: in Charles Ponzi’s own bankruptcy the Supreme Court made his investors share ratably (Cunningham v. Brown, 265 U.S. 1, 1924), and the Madoff trustee netted cash in against cash out. Edit the account below and your browser traces one deposit under all four registered laws at once.",
    more: ["The tracing laws", `${repo}/blob/main/registries/tracing_laws.toml`],
    body: figure({
      name: "trace",
      todo: "Edit the movements, move the claim date, pick whose deposit is traced",
      kind: "live",
      source: ["oracle", "money"],
      room: [1100, 860, 640],
      body: `<div class="fx-trace">
<div class="trace-edit"><div class="btnrow trace-presets" data-presets><button type="button" class="preset on" data-preset="textbook">The textbook case</button><button type="button" class="preset" data-preset="pool">Two victims, one pool</button><button type="button" class="preset" data-preset="refill">Drained, then refilled</button></div><p class="trace-say" data-say></p>
<ol class="trace-moves" data-moves></ol>
<div class="trace-foot"><button type="button" class="btn sm" data-add>+ Add a movement</button><label class="field trace-claim"><span>Claim date</span><input data-claim value="2026-06-30" spellcheck="false" inputmode="numeric"></label></div>
<div class="trace-order"><p class="micro">Same-day order</p>${seg(
        "order",
        "Same-day order",
        [
          ["statement", "Statement order"],
          ["withdrawals_first", "Withdrawals first"],
          ["deposits_first", "Deposits first"],
        ],
        "statement",
      )}</div></div>
<div class="trace-chart" data-chart></div><div class="trace-laws" data-laws aria-live="polite"></div>
</div>${embed("tracing", LAWS)}`,
      note: "The account and its movements are synthetic. LIBR, FIFO and LIFO are traced by fa-reference’s independent implementation of Lantern’s tracing laws. Pro rata follows production’s law, as fa-lantern runs it and `registries/tracing_laws.toml` registers it: each withdrawal is split between the claimant’s money and the rest by fa-money’s largest-remainder allocation. fa-reference’s pro rata floors the claimant’s share at each withdrawal instead, so on the textbook case and on “Drained, then refilled” it keeps one cent more (1,428.58 and 341.47); the card shows the oracle’s figure whenever the two differ. Amounts go through fa-money’s parser. The lines show each law’s traceable amount after every movement, recomputed at each date. Which law governs is for the court to decide. In the product, `fa trace libr --account 1000 --source <entry vid> --effective-through 2026-06-30` runs one law, the `trace.network_*` procedures follow money across accounts, and `fa production open` and `fa exhibit mark` number what is produced to the other side.",
    }),
  }) +
  section({
    id: "procedures",
    eyebrow: "Every procedure",
    title: `${procedures.length} procedures, *and where each one ran*.`,
    kicker: `Each Lantern procedure is a row in \`registries/procedures.toml\`: its version, the kind of claim it makes, its evidence class, its cost and whether it has been calibrated. ${spell(calibrated, true)} are measured against fa-gen’s labeled corpora; the other ${procedures.length - calibrated} are marked uncalibrated. The four dots on a tile show where it ran in this chapter: on the Madoff account, the House payments, the casebook or the tracing figure. A filled dot ran in your browser, a ring is a recorded run of the real \`fa\` binary, and a dot inside a ring is both.`,
    more: ["The procedure registry", `${repo}/blob/main/registries/procedures.toml`],
    body: figure({
      name: "procedures",
      todo: "Filter by case, then hover a procedure",
      kind: "registry",
      source: ["registry", "cli"],
      room: [1500, 1000, 780],
      body: `<div class="procs"><div class="procs-bar">${seg(
        "pfilter",
        "Show",
        [
          ["all", `All ${procedures.length}`],
          ["here", `Ran in this chapter ${runsHere}`],
          ...CASES.map(([c, label]) => [c, `${label} ${count(c)}`] as [string, string]),
          ["cal", `Calibrated ${calibrated}`],
        ],
        "all",
      )}<label class="field procs-find"><span>Find</span><input data-find placeholder="round, ponzi, trace…" spellcheck="false" autocomplete="off"></label></div>
<div class="procs-body"><div class="procs-grid" data-grid>${tiles}</div><aside class="procs-detail" data-detail aria-live="polite"></aside></div>
<p class="procs-legend"><span><i class="procs-lg procs-cal"></i>Calibrated on fa-gen corpora</span><span><i class="procs-lg"></i>Uncalibrated</span><span><i class="procs-lg procs-inv"></i>Invariant claim</span>${CASES.map(([c, label]) => `<span><b class="procs-dot procs-dot-${c} procs-dot-page"></b>${escape(label)}</span>`).join("")}<span><b class="procs-dot procs-dot-blmis procs-dot-cli"></b>Recorded fa run</span></p></div>
${embed("procs", { procs: procData, families: families.length, corpora, scale: calibration.scale, cases: CASES, cli: { procedures: recorded.procedures.commit, net: recorded.net_investment.commit } })}`,
      note: `Calibrated means measured over seeds 1 to ${calibration.seeds} of all seven fa-gen scenarios (${corpora} synthetic books) at registered defaults, with precision and recall as 95% Wilson intervals in exact integers. Those rates describe the patterns fa-gen plants, not any real book. A statistical claim is a score or a threshold test; an invariant claim is an exact reconciliation, such as an attested balance refolded from the journal. Neither says why a pattern is there. That is the examiner’s work.`,
    }),
  }) +
  chapterClose;
