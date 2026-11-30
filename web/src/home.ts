import { renderAgents, agents } from "./chapters/agents";
import { renderBanks, banks } from "./chapters/banks";
import { renderProjects, projects } from "./chapters/projects";
import { renderStatements, statements } from "./chapters/statements";
import { renderEngine, engine } from "./chapters/engine";
import { renderExact, exact } from "./chapters/exact";
import { renderForensics, forensics } from "./chapters/forensics";
import { renderJournal, journal } from "./chapters/journal";
import { renderProof, proof } from "./chapters/proof";
import { renderTime, time } from "./chapters/time";
import { renderWorld, world } from "./chapters/world";
import { code, families, laws, lawCount, mcpTools, negativeEntries, procedures, refusals, status as built, verbs } from "./data";
import { planUrl, readmeUrl, repo } from "./layout";
import { embed, figure, grouped, icon, status, title } from "./parts";

import type { Chapter } from "./parts";

/** The chapters in reading order, each with its renderer. */
const parts: [Chapter, () => string][] = [
  [journal, renderJournal],
  [time, renderTime],
  [exact, renderExact],
  [statements, renderStatements],
  [proof, renderProof],
  [forensics, renderForensics],
  [world, renderWorld],
  [banks, renderBanks],
  [projects, renderProjects],
  [agents, renderAgents],
  [engine, renderEngine],
];
export const chapters = parts.map(([c]) => c);

export const homeNav = chapters
  .map(
    (c) =>
      `<a href="#${c.id}" data-spy="${c.id}" style="--chapter:${c.colour}"><span class="joint" aria-hidden="true"></span>${c.short}</a>`,
  )
  .join("");

/** What the hero's console can try. Each is replayed through the oracle with the book's history before it. */
const presets: [id: string, label: string, hint: string][] = [
  ["sale", "Record a sale", "Three legs: receivable, revenue and 7% tax. It balances, so it posts."],
  ["notax", "Forget the tax leg", "Debits exceed credits by the tax. Nothing is written."],
  ["closed", "Backdate into January", "January is closed. Period law refuses at commit."],
  ["retry", "Retry the same request", "Same key and content: the earlier entry comes back and nothing new posts."],
  ["conflict", "Same key, new amount", "A key names one request. Resending it with a different amount is refused."],
  ["parent", "Post to a summary account", "Only leaf accounts take legs."],
  ["reverse", "Reverse the last entry", "A correction is a new entry that points at the one it corrects. Reversing the same entry twice is refused."],
];

const hero = () => `
<section class="hero" aria-labelledby="hero-title" id="fig-ledger" data-fig="ledger">
<div class="hero-grid wrap">
<div class="hero-copy"><p class="pill"><span class="joint on" aria-hidden="true"></span>Open source<i></i>For people and AI agents<i></i>In development</p>
<h1 class="d1" id="hero-title"><span>Books that</span> <span><em class="g">prove themselves</em>.</span></h1>
<p class="lede">FrankenAccounting is a double-entry ledger written in Rust. It stores the journal and computes every balance from it, so any figure on any statement can be recomputed and traced to its entries. Each entry records the day it took effect and the moment the books learned of it. A correction is a new entry linked to the one it corrects. Anyone holding a book’s published files can check them offline with a separate verifier. Most figures on this page run its crates in your browser, compiled to WebAssembly, and each says which.</p>
<div class="cta"><a class="btn go" href="#journal">See what it does${icon("down")}</a><a class="btn" href="${repo}">${icon("star")}Star on GitHub</a></div></div>
<div class="orbit" aria-hidden="true"><canvas></canvas><div class="orbit-tb" data-tb></div></div>
</div>
<div class="wrap console-wrap"><div class="console">
<div class="console-try"><p class="micro">Try to post</p><div class="presets" role="group" aria-label="Proposals">${presets
  .map(([id, label, hint]) => `<button type="button" class="preset" data-preset="${id}" title="${hint}">${label}</button>`)
  .join("")}</div></div>
<div class="console-out" aria-live="polite"><div class="verdict" data-verdict><p class="micro">The kernel says</p><p class="verdict-main">Pick a proposal. The reference kernel, compiled to WebAssembly, decides it in this tab.</p></div></div>
<div class="console-tally"><p class="tally"><b data-n="posted">0</b> posted <span class="sep"></span> <b data-n="refused" class="r">0</b> refused</p><p class="balance" data-balance>Σ debits = Σ credits</p><p class="engine-line" data-engine>fa-reference · WebAssembly</p></div>
</div>${embed("refusals", Object.fromEntries(refusals.map((r) => [r.code, r])))}</div>
</section>
<div class="wrap"><ul class="stats">${stats()
  .map(([n, label, note, to]) => `<li><a href="${to}"><b>${n}</b><strong>${label}</strong><span>${note}</span></a></li>`)
  .join("")}</ul></div>`;

const stats = (): [string, string, string, string][] => [
  ["0", "stored balances", "Every balance is computed from the journal and can be checked by computing it again.", "#fold"],
  ["2", "clocks on every entry", "The day it took effect and the moment the books learned it. Ask for either.", "#asknown"],
  [String(lawCount), "named laws", `${laws.rounding.length} rounding, ${laws.allocation.length} allocation, ${laws.fx.length} FX, ${laws.tracing.length} tracing and more, all in integer arithmetic.`, "#allocate"],
  [String(procedures.length), "forensic procedures", `In ${families.length} families, from journal-entry tests to network tracing.`, "#procedures"],
  [String(refusals.length), "refusal codes", "Each names the law it enforces and how to fix the proposal.", "#compose"],
  ["0", "lines of unsafe", `<code>#![forbid(unsafe_code)]</code> in all ${code.crates} crates, ${code.lines >= 1e6 ? `${(code.lines / 1e6).toFixed(2)} million` : `${grouped(Math.round(code.lines / 1000))} thousand`} lines of Rust.`, "#architecture"],
];

/** The ideas the field already had, and where the plan puts each one to work. */
const ideas: [year: number, name: string, who: string, gives: string, where: string][] = [
  [1494, "Double entry", "Pacioli, Summa", "Every entry balances, so errors show up as an imbalance.", "#compose"],
  [1816, "First in, first out tracing", "Clayton’s Case", "A rule for which money left a mixed account first.", "#trace"],
  [1924, "Pro-rata sharing", "Cunningham v. Brown", "Victims of a Ponzi scheme share losses in proportion.", "#trace"],
  [1938, "Benford’s law", "Frank Benford", "Natural amounts start with 1 far more often than 9.", "#casebook"],
  [1979, "Merkle trees", "Ralph Merkle", "One hash commits to a whole list, and proves any member.", "#accumulator"],
  [1982, "REA", "William McCarthy", "Resources, events and agents: the ledger as a graph of what happened.", "#consolidate"],
  [1985, "Bitemporal data", "Snodgrass and Ahn", "Valid time and transaction time as separate axes.", "#asknown"],
  [2002, "Journal-entry testing", "SAS 99, now AS 2401", "Auditors test entries for the marks of override and fraud.", "#casebook"],
  [2005, "Event sourcing", "Martin Fowler", "State is a fold over an append-only log of events.", "#fold"],
  [2006, "Reversal and replacement", "Fowler, accounting patterns", "Correct by adding entries, keeping the original visible.", "#lineage"],
  [2013, "Certificate Transparency", "RFC 6962", "Append-only logs that outsiders audit with signed tree heads.", "#verifier"],
  [2013, "Audit Data Standards", "AICPA", "A standard layout for handing a ledger to an auditor.", "#records"],
  [2020, "Immutable integer transfers", "TigerBeetle", "Transfers in integer units that are never updated, with two-phase holds.", "#holds"],
];

const thesis = () => `
<section class="thesis" id="thesis" aria-labelledby="thesis-title"><div class="wrap">
<div class="sec-head wide reveal"><div><p class="kick small"><span class="joint on" aria-hidden="true"></span>Why it exists</p>
<h2 class="d2" id="thesis-title">${title("Thirteen ideas from 1494 to 2020, *in one ledger*.")}</h2>
<p class="kicker">Most of what FrankenAccounting does was worked out long ago, each piece somewhere different: in a court case, a paper, an audit standard or a database. Business software tends to use a few of them. many ERP ledgers keep running balances in summary tables that are updated in place; small-business tools let you edit a posted entry; fintech ledgers record transfers and stop there; audit tools begin with an export of the general ledger. FrankenAccounting puts all thirteen behind one commit path in one Rust codebase. Its README says no shipping system has done that before; we know of none.</p></div><a class="more" href="${readmeUrl.replace("#readme", "#tldr")}">Read the TL;DR${icon("right")}</a></div>
${figure({
  name: "composition",
  todo: "Point at an idea to light its thread; each one links to where it shows up below",
  kind: "registry",
  room: [520, 460, 420],
  body: `<div class="composition"><svg class="comp-art" viewBox="0 90 1200 330" role="img" aria-label="Thirteen ideas from 1494 to 2020 on a timeline, each feeding into FrankenAccounting."></svg><ol class="comp-list">${ideas
    .map(
      ([year, name, who, gives, where], i) =>
        `<li data-i="${i}"><a href="${where}"><span class="num">${year}</span><b>${name}</b><small>${who}</small><span class="gives">${gives}</span></a></li>`,
    )
    .join("")}</ol></div>`,
  note: "The ideas and their years, with where each shows up below. What FrankenAccounting adds is the wiring: one commit pipeline, one graph, one verb registry and one proof format shared by all of them.",
})}
</div></section>`;

const close = () => `
<section class="libcta" aria-labelledby="close-title"><div class="lattice" aria-hidden="true"></div><div class="wrap"><div class="reveal">
<p class="kick"><span class="joint on" aria-hidden="true"></span>Open source, built in the open</p>
<h2 class="d2" id="close-title">${title("Read the plan. *Run the verifier.*")}</h2>
<p class="lede">The complete design is public: every subsystem, the sixteen invariants, the admissibility matrix, the CLI and MCP contract and the dependency ledger. The README separates what runs today from the target, and the project records its own failures, ${negativeEntries} entries so far, in a public negative-evidence log. Status at ${built.commit.slice(0, 12)} (${built.date}): ${built.verdict === "GREEN" ? status("today", "GREEN") : `<span class="status red">${built.verdict}</span>`}</p>
<div class="cta"><a class="btn go" href="${repo}">${icon("star")}Star on GitHub</a><a class="btn" href="${planUrl}">Read the plan${icon("right")}</a><a class="btn" href="${readmeUrl}">Read the README${icon("right")}</a></div>
<pre class="install"><code><span class="c"># From source, with the pinned nightly toolchain (release archives are pending)</span>
git clone ${repo}
cd franken_accounting && bash install.sh --from-source --verify
<span class="c"># A deterministic demo book with planted anomalies, then an agent's first two calls</span>
fa demo init --scenario ponzi --seed 7 --book ./books/ponzi --json
fa triage --book ./books/ponzi --json
fa next --book ./books/ponzi --json</code></pre>
<p class="fine">The project is in development and its main branch does not always build; the README’s status section records the last full verification. ${mcpTools} MCP tools and ${verbs.length} CLI verbs share one registry. Exact commands and their output are in the README’s <a class="txt" href="${readmeUrl.replace("#readme", "#try-it-today")}">Try it today</a>.</p></div></div></section>`;

export function home() {
  return hero() + thesis() + parts.map(([, render]) => render()).join("") + close();
}
