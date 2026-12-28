import { bundle, mcpClusters, ops, profiles, verbs } from "../data";
import { escape, planUrl, repo } from "../layout";
import { chapterClose, chapterOpen, figure, icon, range, section, seg, status, type Chapter } from "../parts";
import { agents } from "./agents";
import { banks } from "./banks";
import { engine } from "./engine";
import { exact } from "./exact";
import { forensics } from "./forensics";
import { journal } from "./journal";
import { projects } from "./projects";
import { proof } from "./proof";
import { statements } from "./statements";
import { time } from "./time";

export const world: Chapter = {
  id: "world",
  number: "07",
  label: "The group close",
  short: "Group",
  icon: "world",
  colour: "#2dd4bf",
  title: "307 companies, 34 currencies. *One close.*",
  thesis:
    "Closing a multinational means folding hundreds of companies’ books into one set of statements, and every intercompany balance, stake and currency has to come out exactly. This chapter builds a synthetic group of 307 companies in 43 countries and closes it with Concordat, FrankenAccounting’s production consolidation code, compiled into this page. It checks 1,240 intercompany pairs, derives every elimination and every non-controlling interest, refuses what it cannot do exactly, and proves that consolidated equity adds up to the cent.",
  sections: [
    ["consolidate", "The close board"],
    ["ownership", "Ownership and NCI"],
    ["eliminate", "Eliminations and the proof"],
    ["groupfx", "Currency"],
    ["who", "Who uses what"],
    ["records", "Real public records"],
  ],
  blurb:
    "A synthetic 307-company group in 34 currencies, consolidated in the browser by FrankenAccounting’s production Concordat: intercompany matching, eliminations, non-controlling interests and an equity proof.",
  card: {
    figure: "consolidate",
    crop: ".gc-shot",
    steps: [{ click: '[data-fix="transit"]' }, { wait: 700 }, { click: '[data-fix="rate"]' }, { wait: 1400 }],
    headline: "307 companies. *One close.*",
    line: "A synthetic multinational consolidated in the browser by FrankenAccounting’s production Concordat.",
    facts: ["1,240 intercompany pairs", "2,222 balanced eliminations", "fa-statements in WebAssembly"],
  },
};

const blob = (path: string) => `${repo}/blob/main/${path}`;

/* ---------- Who uses what ---------- */

interface Persona {
  id: string;
  who: string;
  role: string;
  profile: string;
  question: string;
  gets: string[];
  verbs: string[];
  clusters: string[];
  state: ["today" | "target" | "design", string][];
  /** The chapters of this site that matter most to this seat, most important first. */
  read: Chapter[];
}

const personas: Persona[] = [
  {
    id: "controller",
    who: "Group controller",
    role: "Closes a multinational group across companies, currencies and calendars",
    profile: "Controller",
    question: "Is every period closed and rehearsed, does the group consolidate exactly, and what did the books say on close day?",
    gets: [
      "A close rehearsed on a draft with `fa close dry-run --certify` before anything posts, then run under segregation of duties",
      "`fa consolidate` over one multi-entity book: eliminations from OWNS edges and account roles, the non-controlling interest, and an equity proof",
      "FX revaluation under named rounding laws, and restatements as approved cases with an as-reported versus as-restated diff",
    ],
    verbs: ["close", "period", "consolidate", "fx", "case", "tb", "explain"],
    clusters: ["fa.close", "fa.time", "fa.fx", "fa.read"],
    state: [
      ["today", "Multi-entity books and fa consolidate"],
      ["today", "fa fx translate and fa fx remeasure, and fa consolidate --input over member books kept apart, each in its own functional currency"],
      ["target", "Posting the CTA (fa-q3cx); posting a run’s eliminations to trunk under approval (fa-76hy)"],
    ],
    read: [world, statements, time, exact],
  },
  {
    id: "auditor",
    who: "External auditor",
    role: "A CPA firm testing books it did not keep",
    profile: "Auditor",
    question: "Is this general-ledger extract complete, and can I re-perform every test from the bytes?",
    gets: [
      "A general-ledger export with a completeness proof, in FrankenAccounting’s profile of the AICPA Audit Data Standards; a recipient who needs the AICPA layout itself needs a field and currency mapping",
      "Journal-entry tests, Benford, duplicates and seeded, reproducible monetary-unit sampling",
      "A snapshot pinned at engagement start, and a witness signature on the year-end checkpoint",
    ],
    verbs: ["engagement", "sample", "jet", "benford", "export", "checkpoint", "verify"],
    clusters: ["fa.audit", "fa.notary", "fa.io", "fa.forensics"],
    state: [["today", "Engagements, sampling, JET and ADS export"]],
    read: [proof, forensics, journal, statements],
  },
  {
    id: "examiner",
    who: "Bank examiner",
    role: "A supervisor making sense of a large bank’s books",
    profile: "Regulator",
    question: "What did the bank’s books say on the examination date as known then, and what changed afterwards?",
    gets: [
      "Point-in-time positions with `fa tb --as-of … --as-known-at …`: a backdated entry appears at head but cannot change an earlier report",
      "A scoped, read-only capability with a mandatory examination expiry and every access logged",
      "Call-report schedules rendered from the bank’s own statements, and certified bundles any examiner can re-verify",
    ],
    verbs: ["tb", "explain", "query", "certificate", "proof", "verify"],
    clusters: ["fa.read", "fa.query", "fa.notary"],
    state: [
      ["today", "As-known-at reads and scoped capabilities"],
      ["today", "FFIEC 031/041 and FR Y-9C forms in fa-statements"],
    ],
    read: [banks, time, proof, agents],
  },
  {
    id: "inspector",
    who: "Government auditor",
    role: "An inspector general or public auditor looking for fraud, waste and abuse",
    profile: "Regulator",
    question: "Which payments carry the marks of abuse, and will each finding replay identically a year from now?",
    gets: [
      "Registered procedures for duplicates, round amounts, weekend and after-close postings, structuring, round trips and sequence gaps",
      "Findings as reproducible observations with cited entries and a certificate, never accusations",
      "Whole public spending releases replayed end to end, with source pins and publisher controls",
    ],
    verbs: ["procedure", "jet", "benford", "finding", "sample", "query"],
    clusters: ["fa.forensics", "fa.findings", "fa.audit"],
    state: [["today", "Procedures, findings and certificates"]],
    read: [forensics, world, proof],
  },
  {
    id: "forensic",
    who: "Forensic accountant",
    role: "An expert in litigation, untangling a fraud for a court",
    profile: "Investigator",
    question: "Where did the money go under each tracing rule a court might adopt, and can the other side check it offline?",
    gets: [
      "LIBR, FIFO, LIFO and pro-rata tracing as code, Ponzi net-investment and but-for damages on a scenario branch",
      "Legal holds, and Bates-numbered productions journaled so a number never repeats",
      "Self-verifying bundles that opposing experts check with `fa-verify` and nothing else",
    ],
    verbs: ["trace", "procedure", "scenario", "production", "produce", "proof", "bundle"],
    clusters: ["fa.forensics", "fa.scenario", "fa.notary", "fa.case"],
    state: [["today", "Tracing, Ponzi procedures and productions"]],
    read: [forensics, proof, time, world],
  },
  {
    id: "capital",
    who: "Capital-projects accountant",
    role: "Cost accounting for a mine, a plant or a long build",
    profile: "Preparer",
    question: "Which costs went to which project, by which allocation law, and does our rebuilt trial balance agree with the ERP?",
    gets: [
      "Project, fund and cost-center dimensions on every leg, with allocations whose residual cents land by a named law",
      "Depreciation schedules, and a capitalization screen over role-tagged fixed-asset accounts",
      "In FrankenMining’s design, FrankenAccounting is the book of record reached as a subprocess: beside an ERP, it rebuilds the ERP’s trial balance from extracts and cites every difference",
    ],
    verbs: ["dimension", "allocate", "schedule", "depreciate", "procedure", "recon", "tb"],
    clusters: ["fa.dimensions", "fa.schedule", "fa.post", "fa.match"],
    state: [
      ["today", "Dimensions, allocation laws and schedules"],
      ["design", "FrankenMining integration"],
    ],
    read: [projects, exact, journal],
  },
  {
    id: "agent",
    who: "AI agent",
    role: "An operator that reads everything and proposes, never approves",
    profile: "Agent",
    question: "What needs attention first, what am I allowed to do, and how do I propose a fix a person can approve?",
    gets: [
      "`fa triage` and `fa next` for where to start, and refusals that name the law and the fix",
      "Drafts and scenario branches for proposals; the Agent profile never writes trunk, approves, closes or erases",
      "The same verbs over MCP, with a sandbox book from `fa demo init`",
    ],
    verbs: ["triage", "next", "draft", "scenario", "explain", "capabilities", "robot-docs"],
    clusters: ["fa.orient", "fa.draft", "fa.scenario"],
    state: [["today", "Triage, drafts, scenarios and MCP"]],
    read: [agents, journal, engine],
  },
];

// Every name the page shows must exist in the registries this page was built from.
for (const p of personas) {
  if (!profiles.some((x) => x.name === p.profile)) throw Error(`persona ${p.id}: no profile ${p.profile}`);
  for (const v of p.verbs) if (!verbs.some((x) => x.name === v)) throw Error(`persona ${p.id}: no verb ${v}`);
  for (const c of p.clusters) if (!mcpClusters.some((x) => x.name === c)) throw Error(`persona ${p.id}: no MCP cluster ${c}`);
}

const profileOf = (name: string) => profiles.find((p) => p.name === name)!;
const code = (s: string) => escape(s).replace(/`([^`]+)`/g, '<code class="k">$1</code>');
const chapters = [journal, time, exact, statements, proof, forensics, world, banks, projects, agents, engine];

const matrix = () => {
  const head = ops
    .map(
      (o) =>
        `<th scope="col" class="${o.agentForbidden ? "never" : ""}" title="${escape(o.summary)}${o.agentForbidden ? " Never granted to the Agent profile." : ""}"><span>${escape(o.name.replaceAll("_", " "))}</span></th>`,
    )
    .join("");
  const chapterHead = chapters
    .map((c) => `<th scope="col" class="ch" title="${escape(c.label)}" style="--chc:${c.colour}"><span>${c.number}</span></th>`)
    .join("");
  const rows = personas
    .map((p, i) => {
      const ceiling = profileOf(p.profile).ceiling;
      const cells = ops
        .map((o) => {
          const has = ceiling.includes(o.name);
          return `<td class="${has ? "on" : ""}" title="${escape(p.who)} · ${escape(o.name)}: ${has ? "within the profile’s ceiling" : "not in this profile"}"><i></i></td>`;
        })
        .join("");
      const reads = chapters
        .map((c) => {
          const rank = p.read.indexOf(c);
          return `<td class="ch${rank >= 0 ? " on" : ""}${rank === 0 ? " first" : ""}" style="--chc:${c.colour}" title="${escape(p.who)} · ${c.number} ${escape(c.label)}${rank >= 0 ? "" : ": not a first stop"}"><i></i></td>`;
        })
        .join("");
      return `<tr data-p="${i}" tabindex="0" aria-label="${escape(p.who)}"${i === 0 ? ' class="sel"' : ""}><th scope="row"><b>${escape(p.who)}</b><small>${escape(p.profile)}${profileOf(p.profile).external ? " · external" : ""}</small></th>${cells}<td class="count">${ceiling.length}</td>${reads}</tr>`;
    })
    .join("");
  return `<div class="pm-scroll"><table class="pmatrix"><thead><tr><th class="corner"><span class="micro">Seat · profile</span></th>${head}<th class="count" scope="col"><span>ops</span></th>${chapterHead}</tr></thead><tbody>${rows}</tbody></table></div>`;
};

const card = (p: Persona, i: number) => {
  const prof = profileOf(p.profile);
  const verbChips = p.verbs
    .map((v) => {
      const row = verbs.find((x) => x.name === v)!;
      return `<li title="${escape(row.summary)}"><code>fa ${escape(v)}</code>${row.writes ? '<i class="w" title="writes the journal">w</i>' : ""}</li>`;
    })
    .join("");
  const clusterChips = p.clusters
    .map((c) => {
      const row = mcpClusters.find((x) => x.name === c)!;
      return `<li title="${escape(row.doc)}"><code>${escape(c)}</code><small>${row.tools.length}</small></li>`;
    })
    .join("");
  const read = p.read
    .map((c) => `<a class="pc-ch" href="#${c.id}" style="--chc:${c.colour}"><span>${c.number}</span>${escape(c.label)}</a>`)
    .join("");
  return `<article class="pcard" data-card="${i}"${i ? " hidden" : ""}>
<div class="pc-main"><p class="micro">${escape(p.role)}</p><h4>${escape(p.who)}</h4><blockquote>“${escape(p.question)}”</blockquote>
<ul class="pc-gets">${p.gets.map((g) => `<li>${code(g)}</li>`).join("")}</ul>
<p class="pc-state">${p.state.map(([k, t]) => status(k, t)).join("")}</p>
<p class="micro">Read first</p><p class="pc-read">${read}</p></div>
<div class="pc-side"><p class="micro">Profile</p><p class="pc-profile"><b>${escape(prof.name)}</b>${prof.external ? '<span class="ext">external</span>' : ""}</p><p class="pc-summary">${escape(prof.summary)}</p>
<p class="micro">CLI verbs</p><ul class="pc-chips">${verbChips}</ul>
<p class="micro">MCP clusters · tools</p><ul class="pc-chips mcp">${clusterChips}</ul></div></article>`;
};

/* ---------- Real public records ---------- */

const tile = (o: {
  id: string;
  big: string;
  unit: string;
  name: string;
  source: string;
  art: string;
  ran: string;
  not: string;
  links: [string, string][];
}) => `<article class="rtile" data-tile="${o.id}"><header><p class="micro">${escape(o.source)}</p><p class="rbig"><b>${o.big}</b><span>${escape(o.unit)}</span></p><h4>${escape(o.name)}</h4></header>
<div class="rart">${o.art}</div>
<p class="rran">${code(o.ran)}</p><p class="rnot"><span>Not</span>${escape(o.not)}</p>
<p class="rlinks">${o.links.map(([t, h]) => `<a class="txt" href="${h}">${escape(t)}${h.startsWith("http") ? icon("out") : ""}</a>`).join("")}</p></article>`;

/** Proportional stages, on a log scale so a 25,930 sits beside a 127. */
const funnel = (stages: [number, string][]) => {
  const top = Math.log10(Math.max(...stages.map(([n]) => n)));
  return `<ol class="wfunnel">${stages
    .map(([n, label]) => `<li><span class="fbar" style="--w:${((Math.log10(n) / top) * 100).toFixed(1)}%"></span><b>${n.toLocaleString("en-US")}</b><span>${escape(label)}</span></li>`)
    .join("")}</ol>`;
};

const checks = (n: number) => `<div class="wdots" role="img" aria-label="${n} verifier checks, all passing">${"<i></i>".repeat(n)}</div>`;

const universityChecks = Number(bundle.verification.fresh_decompression_recheck.checks_passed);
const universityBytes = Number(bundle.compressed_bytes).toLocaleString("en-US");

const records = () =>
  `<div class="wrecords"><p class="rcaveat">${status("today", "Ran natively")} These are published records: bankruptcy exhibits, a state general-ledger publication, government spending releases. They are aggregates and extracts, <b>not anyone’s original double-entry ledger</b>. The books built from them use declared analysis accounts, are signed with test keys, and establish no audit opinion and no fraud finding.</p>
<div class="rwall">${[
    tile({
      id: "blmis",
      big: "3,793",
      unit: "dated observations",
      name: "BLMIS bankruptcy exhibits",
      source: "Exhibits to three of the trustee’s complaints",
      art: `<div class="wfall" data-waterfall aria-live="polite"><p class="micro">Account 1ZA192, folded by the oracle in this page</p><div class="wf-rows"></div></div>`,
      ran: "13 account tables from three original filings: 2,298 entries and 4,596 balanced legs, every source line cited to its page. The native net-investment procedure reproduces the exhibit’s printed closing principal for account 1ZA192, −⁠$9,947,031.",
      not: "the firm’s general ledger, or a legal determination about any transfer",
      links: [
        ["BLMIS account workload", blob("docs/blmis_glantz_workload.md")],
        ["Execution record", blob("evidence/blmis/glantz-six-current-native-2026-11-03.json")],
      ],
    }),
    tile({
      id: "oklahoma",
      big: "373,357",
      unit: "rows profiled",
      name: "Oklahoma OMES general ledger, FY2024 Q4",
      source: "State of Oklahoma publication",
      art: funnel([
        [373357, "rows in the publication, all profiled"],
        [1317, "rows of three complete agencies replayed"],
        [1303, "exact monetary legs in 48 entries"],
      ]),
      ran: "Every monthly, cumulative and gross account cell reconciled; ADS exports with independently verified proofs; a one-cent tamper refused.",
      not: "transaction-level journals: the publication is monthly activity with no opening balances",
      links: [
        ["Public-ledger workflow", blob("docs/public_ledger.md")],
        ["Execution record", blob("evidence/public_ledger/validation-2026-11-03.json")],
      ],
    }),
    tile({
      id: "house",
      big: "3,855",
      unit: "original transactions",
      name: "U.S. House disbursements, one office, Apr–Jun 2026",
      source: "House Statement of Disbursements",
      art: funnel([
        [7710, "legs, two for each transaction"],
        [3855, "original transactions"],
        [352, "journals"],
        [174, "publisher controls, all reconciled"],
      ]),
      ran: "The Chief Administrative Officer’s whole quarter, every monetary record, no sample: all 174 publisher controls (120 category, 52 program, 2 office) reconciled before any write, then 352 journals and 7,710 legs through 118 native calls of `fa` and `fa-verify` built at commit 68b80d4e. A balanced one-cent alteration was refused against the publisher’s controls.",
      not: "bank balances, historical approvals or audited statements",
      links: [["House workload", blob("docs/HOUSE_DISBURSEMENTS.md")]],
    }),
    tile({
      id: "hmrc",
      big: "2,860",
      unit: "postings agreed",
      name: "HMRC spending, March 2025",
      source: "UK government release",
      art: `<div class="wagree"><div><b>FrankenAccounting</b><span>2,860 postings</span></div><div><b>Beancount</b><span>2,860 postings</span></div><div><b>hledger</b><span>2,860 postings</span></div><p>135 account and currency cells agree on gross debits, gross credits, net balances and posting counts.</p></div>`,
      ran: "1,430 source rows became 127 entries and 2,860 legs, keeping all 42 expense areas and 160 suppliers. 601 independent verification checks passed; the external tools ran on untouched exports.",
      not: "a complete ledger: spending extracts with a declared Equity offset",
      links: [
        ["External oracle", blob("docs/conformance/plaintext-external-oracle.md")],
        ["Execution record", blob("evidence/public_spend/hmrc-2025-03-attribution-native-2026-11-03.json")],
      ],
    }),
    tile({
      id: "dwp",
      big: "13,099",
      unit: "original records",
      name: "DWP spending, January 2025",
      source: "UK government release",
      art: funnel([
        [13099, "original records"],
        [1091, "migration entries"],
        [25930, "monetary legs"],
      ]),
      ran: "The source-bound run bound all 25,930 import rows before staging, then passed 29 checks in 168 native calls. The source controls and evidence account for all 283 negative and 134 zero-value rows.",
      not: "original double-entry books, or evidence of wrongdoing",
      links: [["Public-data helper", blob("tools/public-data/README.md")]],
    }),
    tile({
      id: "university",
      big: String(universityChecks),
      unit: "verifier checks",
      name: "A university department’s report",
      source: "Oklahoma public-ledger fixture",
      art: checks(universityChecks),
      ran: `A real signed checkpoint, report bundle and receipt in ${universityBytes} compressed bytes. Its decompressed files pass every verifier check with neither the native book nor a private key. The proof chapter runs them in this page.`,
      not: "a full-tree or hosted-job pass, or an audited financial statement",
      links: [
        ["Run it here", "#proof"],
        ["The bundle", blob("examples/public_ledger/university_source_bound/README.md")],
      ],
    }),
  ].join("")}</div></div>`;

/* ---------- The close board ---------- */

const stageShell = (name: string, step: string, title: string, src: string) =>
  `<li data-stage="${name}"><p class="gc-step"><span>${step}</span>${escape(title)}</p><div class="gc-fill"></div><p class="gc-src">${escape(src)}</p></li>`;

const board = () => `<div class="gc">
<div class="gc-shot">
<ol class="gc-pipe" data-pipe>
${stageShell("books", "1", "Books", "synthetic, from a fixed seed")}
${stageShell("translate", "2", "Translate", "fa-reference oracle")}
${stageShell("match", "3", "Match pairs", "Concordat · fa-statements")}
${stageShell("consolidate", "4", "Consolidate", "Concordat · fa-statements")}
${stageShell("prove", "5", "Prove", "FA-INV-13.core")}
</ol>
<div class="gc-main">
<div class="gc-board" data-board role="group" aria-label="Every company in the group. Arrow keys move between companies."></div>
<aside class="gc-detail" data-detail aria-live="polite"></aside>
</div>
<ul class="gc-key" aria-label="Key">
<li class="gc-k-ccy">Color: the company’s currency</li><li class="gc-k-hold">Holding company</li><li class="gc-k-part">Partly owned</li><li class="gc-k-bad">In a refused pair</li><li class="gc-k-stop">Where Concordat stopped</li>
</ul>
</div>
<div class="gc-console">
<div class="gc-verdict" data-verdict aria-live="polite"></div>
<div class="gc-controls">
<p class="micro">Fix what was refused</p>
<div class="gc-btns"><button type="button" class="btn sm" data-fix="transit" aria-pressed="false">Book the 30 Dec shipment at the buyer</button><button type="button" class="btn sm" data-fix="rate" aria-pressed="false">Remeasure the euro loan at the 31 Dec rate</button></div>
${range("gcbound", "Bound on a pair’s translation difference", 0, 10, 1, 9, "$50,000")}
<p class="micro">Or break the group on purpose</p>
<div class="gc-btns"><button type="button" class="btn sm" data-what="premium" aria-pressed="false">Pay $1m over book for a company</button><button type="button" class="btn sm" data-what="cycle" aria-pressed="false">Have a great-grandchild own 10% of the parent</button><button type="button" class="btn sm" data-what="oversize" aria-pressed="false">Grow to 1,025 companies</button></div>
<button type="button" class="btn sm ghost" data-reset>${icon("redo")}Start again</button>
</div>
</div>
</div>`;

/* ---------- Ownership ---------- */

const owners = () => `<div class="gown">
<div class="go-tree"><svg viewBox="0 0 1000 1000" data-tree role="img" aria-label="The group's ownership tree: the parent at the center, regional holdings on the first ring, country holdings on the second, operating companies outside. The table beside it lists every partly owned company."></svg></div>
<div class="go-side"><div class="go-card" data-owner aria-live="polite"></div>
<div class="go-scroll"><table class="data go-table" data-nci aria-label="Non-controlling interest by company"></table></div></div>
</div>`;

/* ---------- Eliminations and the proof ---------- */

const eliminate = () => `<div class="gelim">
<div class="ge-eq" data-eq></div>
<div class="ge-grid">
<div class="ge-bridge"><p class="micro">The shared chart: the members’ sum, and what is left after the eliminations</p><div data-bridge></div></div>
<div class="ge-entries"><p class="micro">Every entry Concordat derived</p><div class="ge-kinds" data-kinds role="group" aria-label="Kind of entry"></div>
<label class="ge-find"><span class="micro">Find an entry or company</span><input type="search" data-find placeholder="JP-00, ELIM-EQ, IC-0588…" autocomplete="off" spellcheck="false"></label>
<ol class="ge-list" data-list></ol><div class="ge-legs" data-legs aria-live="polite"></div></div>
</div>
<div class="ge-grid ge-low">
<div class="ge-statements" data-statements></div>
<div class="ge-same"><p class="micro">Same inputs, any order, same bytes</p><p class="ge-say">Concordat sorts what it is given before it works. Shuffle every list in the input and run the close again: the canonical bytes, and so the BLAKE3 digest, must not move.</p><button type="button" class="btn sm" data-shuffle>${icon("redo")}Shuffle and run again</button><div class="ge-digests" data-digests aria-live="polite"></div></div>
</div>
</div>`;

/* ---------- Currency ---------- */

const currency = () => `<div class="gfx">
<div class="gx-pairs"><header><h4>Every pair, by how far its two sides miss</h4></header>
<div class="gx-counts" data-counts></div>
<div class="gx-scroll"><svg class="gx-strip" viewBox="0 0 1000 300" data-strip role="img" aria-label="Each intercompany pair's translation residual on a log scale from one cent to $100,000, with the bound"></svg></div>
<ul class="legend"><li class="k-debit">A balance: receivable against payable, loan against loan</li><li class="k-credit">A flow: sales against purchases, interest against interest</li><li class="k-refuse">Over the bound</li></ul>
${range("gxbound", "Bound on a pair’s translation difference", 0, 9, 1, 9, "$50,000")}
<div class="gx-said" data-said aria-live="polite"></div></div>
<div class="gx-one"><header><h4>One company, translated</h4>${status("today", "Reference oracle, in this page")}</header>
${seg(
  "gxco",
  "Company",
  [
    ["JP-03", "JPY"],
    ["DE-01", "EUR"],
    ["GB-01", "GBP"],
    ["KW-01", "KWD"],
    ["BR-01", "BRL"],
    ["CL-01", "CLP"],
  ],
  "JP-03",
)}
<p class="gx-name" data-trname></p>
<div class="gx-grid"><div class="gx-tscroll"><table class="data gx-table" data-tr></table></div>
<div class="gx-side">${range("gxclose", "Closing rate", -8, 8, 1, 0, "")}<div data-ctafig></div><svg class="gx-curve" viewBox="0 0 500 180" data-curve role="img" aria-label="The cumulative translation adjustment against the closing rate"></svg></div></div></div>
</div>
<div class="gx-today">
<div><p class="micro">${status("today", "Production, in this page")}</p><ul>
<li>Concordat consolidates any set of units, each on its own, and never converts an amount.</li>
<li>A declared pair must net to zero, or to a difference inside its bound, which goes to the pair’s named account.</li>
<li>An investment must equal the controlling share of the capital it funds; one account may carry several subsidiaries.</li>
<li>A non-controlling interest takes its share of book capital, reserves and earnings, passed up through partly owned holdings.</li>
<li>It refuses an unmatched pair, a wrong investment, an ownership loop, or more than 1,024 members.</li></ul></div>
<div><p class="micro">${status("design", "This page’s choices")}</p><ul>
<li>Every book, stake and rate is synthetic.</li>
<li>Translation into USD runs the oracle’s current-rate reference (ASC 830-30, IAS 21.39). Production’s <code>translate_current_rate</code> is tested against it (fa-rn6g), but its crate needs fgdb’s storage layer, which has no wasm32 build.</li>
<li>The account Concordat charges with the non-controlling interests’ share of net income is typed as equity here, so consolidated net income includes that share. The repository’s role registry types it as an expense.</li>
<li>Investments are carried at the historical USD of the capital they fund; the CTA takes the difference.</li>
<li>Intercompany purchases are expensed in the year, so no intercompany profit sits in inventory.</li></ul></div>
<div><p class="micro">${status("target", "Open work: fa-76hy, fa-q3cx")}</p><ul>
<li>Posting the CTA, its recycling and remeasurement gains from a basis the kernel derives from the journal (fa-q3cx, plan §12.4).</li>
<li>Eliminations posted on a consolidation branch and promoted under approval (fa-76hy, plan §12.3). Today each consolidation run computes the group’s eliminations anew and certifies them.</li>
<li>Goodwill and acquisition accounting, including a non-controlling interest at fair value, pre-acquisition earnings, and unrealized profit in inventory.</li></ul></div>
</div>`;

export const renderWorld = () =>
  chapterOpen(world) +
  section({
    id: "consolidate",
    eyebrow: "The close board",
    title: "Every company, every pair, *one run*.",
    kicker:
      "Each tile is one of the 307 companies, colored by its currency. When the board comes into view the page runs the whole close: it translates the 260 trial balances kept in other currencies into USD, checks each of the 1,240 declared intercompany pairs on its own, and calls Concordat’s `consolidate` once over everything. The first run is refused: a shipment the buyer has not booked, and a loan carried at a stale rate. Fix them, move the bound on translation differences, or break the group on purpose, and read what Concordat says each time.",
    more: ["Consolidation in the plan, §12.3", planUrl],
    body: figure({
      name: "consolidate",
      todo: "Run the close, fix what it refuses, then break it",
      kind: "live",
      source: ["statements", "oracle"],
      room: [2300, 1500, 1250],
      body: board(),
      note: "The group, its books, stakes and rates are synthetic, generated by this page’s engine module from a fixed seed (`web/engine/src/group.rs`); no company here is real. Translation into USD runs the oracle’s current-rate reference computation. Production translation exists (`translate_current_rate` in fa-registers, fa-rn6g) and is tested against that oracle, but fa-registers needs fgdb’s storage layer, which has no wasm32 build. Nothing posts a CTA yet (fa-q3cx). The shipped `fa consolidate` runs over one multi-entity book, or with `--input` over member books kept apart, each in its own functional currency and translated from retained Rate documents; posting a run’s eliminations to trunk is fa-76hy. Pair checks, eliminations, non-controlling interests, the statements and the equity proof are production Concordat (`fa_statements::concordat`). Each company’s statutory year is the page’s choice and its periods come from `fa-time`: the Japanese, Indian, New Zealand and South African companies run April to March, the Australian ones July to June, and two U.S. retailers keep 4-4-5 weeks. In this page’s one-book consolidation every company shares the book’s calendar; a statutory calendar belongs to a company’s statutory book (plan §7.2). Times are this browser’s.",
    }),
  }) +
  section({
    id: "ownership",
    eyebrow: "Ownership and non-controlling interests",
    title: "Who owns what, *and what outside holders get*.",
    kicker:
      "Concordat takes ownership as a forest: each company has one parent and a stake in whole basis points. Eighteen companies are partly owned, and seven of those are holdings with companies of their own, such as Franken Japan K.K., 75% held, over fourteen subsidiaries. Concordat works out the non-controlling interest in each one’s capital, reserves and earnings exactly, one link at a time up the tree. It measures that interest at its share of the subsidiary’s book net assets, with no fair-value step, which matches only IFRS 3’s proportionate-share option; US GAAP (ASC 805) measures a non-controlling interest at fair value on the acquisition date.",
    more: ["Concordat’s source", blob("crates/fa-statements/src/concordat.rs")],
    body: figure({
      name: "owners",
      todo: "Point at a company, or move through the table: its chain of stakes and its non-controlling interest",
      kind: "live",
      source: ["statements"],
      room: [1500, 1100, 900],
      body: owners(),
      note: "The radial layout is the page’s: the parent at the center, then regional holdings, country holdings and operating companies, each dot sized by revenue, with an arc for the share outside holders own. Effective shares are exact products of the stakes, worked out in the page. The NCI columns are the credits Concordat’s own entries post to the non-controlling-interest account: on capital in the investment eliminations, on reserves (retained earnings and CTA) in a reclassification within equity, and on this year’s earnings against account 3350, net income attributed to non-controlling interests. IFRS 3’s proportionate option measures the share of identifiable net assets at their acquisition-date fair values; Concordat takes book values as given, and has no acquisition accounting yet.",
    }),
  }) +
  section({
    id: "eliminate",
    eyebrow: "Eliminations and the proof",
    title: "2,222 entries, *and equity still adds up*.",
    kicker:
      "Nobody writes these entries by hand. Concordat derives each one from the members’ figures and the ownership forest: 1,583 from their balances for the balance sheet, and 639 from the year’s activity for the income statement. It checks that each entry balances, and before it returns checks consolidated equity against the parent’s equity, the subsidiaries’ equity, the eliminations and the non-controlling interest. Open any entry to see its legs. Then shuffle every list in the input and run it again.",
    more: ["FA-INV-13 in the plan", planUrl],
    body: figure({
      name: "eliminate",
      todo: "Open an entry, follow an account through the bridge, shuffle the input",
      kind: "live",
      source: ["statements"],
      room: [2400, 1700, 1400],
      body: eliminate(),
      note: "Everything here is Concordat’s output except the bridge, where the page adds up the members’ balances and the entries’ legs for each account of the shared chart. The statements are fa-statements’ own balance-sheet and income-statement definitions, evaluated by Concordat over the eliminated totals. Consolidated net income includes the non-controlling interests’ share, and is then attributed to the parent and to them (ASC 810-10-45, IFRS 10.B94). The attribution lines and the equity split come from Concordat’s own entries and proof. For that presentation the page types account 3350, which Concordat charges with the non-controlling share, as equity; `registries/account_roles.toml` types that role as an expense, which would put net income after the share. Opening an entry runs the whole close again and reads that entry from the new run.",
    }),
  }) +
  section({
    id: "groupfx",
    eyebrow: "Currency",
    title: "34 currencies, *translated into one*.",
    kicker:
      "Concordat never converts an amount: give it members in 34 units and it consolidates each unit on its own. To close this group in USD, the page first translates every foreign company with the oracle’s current-rate method, the reference production’s translation is tested against. Of the 415 balance pairs whose sides keep different currencies, 396 agree to the cent once translated and 19 miss by one cent. None of the 415 cross-currency flows agree, because each side books them at its own transaction rates. So every declared pair carries a bound and an account for the difference.",
    more: ["FX translation in the plan, §12.4", planUrl],
    body: figure({
      name: "cta",
      todo: "Drag the bound; pick a company and move its closing rate",
      kind: "live",
      source: ["statements", "oracle"],
      room: [1900, 1500, 1200],
      body: currency(),
      note: "Rates are illustrative, not market data. A company holding a balance in another currency remeasures it at the closing rate, and books flows at its own transaction rates, both with the oracle’s `round_convert`; that is why flows miss by more than balances. A balance’s difference goes to the CTA and a flow’s to profit or loss. Moving the bound reruns the whole close; the strip counts the pairs over it from Concordat’s per-pair results. The table and the CTA curve come from the oracle’s translation at 17 closing rates; investments stay at the historical USD of the capital they fund.",
    }),
  }) +
  section({
    id: "who",
    eyebrow: "Who uses what",
    title: "Seven seats, *one journal*.",
    kicker: `The people who keep the books, check them and take them apart all work from the same journal; what differs is the capability. Each of the ${profiles.length} profiles has a ceiling of operations, issued and revoked in the journal itself: external profiles never post, and the Agent profile never approves. The last columns say which chapters of this site each seat should read first.`,
    more: ["Who it is for, in the README", `${repo}#who-it-is-for`],
    body: figure({
      name: "personas",
      todo: "Pick a seat: what it can do, the verbs it uses, where to read next",
      kind: "registry",
      source: ["registry"],
      room: [1400, 1000, 900],
      body: `<div class="wpersonas">${matrix()}<div class="pcards">${personas.map(card).join("")}</div></div>`,
      note: `Profiles, operations, verbs and MCP clusters are read from \`registries/capability_caveats.toml\` and \`registries/verbs.toml\` when the page is built, and the build fails if a seat names one that does not exist. A red mark over an operation means the Agent profile can never hold it. A profile is a ceiling: each grant is narrower, scoped and journaled. The chapter columns are this site’s reading guide, not a registry.`,
    }),
  }) +
  section({
    id: "records",
    eyebrow: "Real public records",
    title: "Run on *real records*, with what each does not prove.",
    kicker:
      "Bankruptcy exhibits, a state general-ledger publication, government spending releases and a university department’s ledger have run through the native engine end to end, with pinned sources, exact controls and independent verification. Each tile says what ran and what it does not establish.",
    more: ["Real-data runs in the README", `${repo}#authentic-public-ledger-replay`],
    body: figure({
      name: "records",
      todo: "What ran on real data, and what each result does not claim",
      source: ["transcript", "oracle"],
      room: [2200, 1400, 1000],
      body: records(),
      note: "Counts are from the README and the retained execution records it links, at the commit this page was built from. The BLMIS waterfall posts the exhibit’s four printed footer totals as summary entries and folds them in this page; the native run replays all 75 dated rows of that account. Hosted CI jobs that covered some of these workloads did not pass as a whole; their separate fixture failures are recorded beside the results.",
    }),
  }) +
  chapterClose;
