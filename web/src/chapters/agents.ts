import { readFileSync } from "node:fs";
import { join } from "node:path";
import { mcpTools, ops, profiles, repoRoot, verbs } from "../data";
import { escape, readmeUrl, repo } from "../layout";
import { chapterClose, chapterOpen, embed, figure, grouped, icon, section, spell, type Chapter } from "../parts";
import recording from "../recorded/agents-session.json";

export const agents: Chapter = {
  id: "agents",
  number: "10",
  label: "Agents",
  short: "Agents",
  icon: "agent",
  colour: "#f472b6",
  title: "Agents *propose*. People *approve*.",
  thesis:
    "An AI agent works the books with the same CLI and MCP tools people use, under an Agent capability that can never write trunk, approve, close, reopen or restate. It can read, run the forensic procedures, rehearse a posting and plan it into a draft. Its work reaches the journal only when a person who holds approve, and is not the agent, promotes that draft. That boundary holds only while the agent cannot run `fa` as the host user: a call without a token runs as whatever principal and ops the host operator asserts with `--as` and `--grant`.",
  blurb:
    "An AI agent finds a duplicate vendor payment, drafts the reversal and is refused at each line it may not cross, until a controller promotes the fix. Recorded from the real fa binary; in the browser, fa-policy recomputes each admission and the fa-reference oracle the period law and the duplicate search.",
  card: {
    figure: "session",
    crop: ".ag-session",
    steps: [{ click: '[data-go="8"]' }, { wait: 900 }],
    headline: "Agents *propose*. People *approve*.",
    line: "A re-keyed 18,420.00 USD payment: the agent finds it, drafts the reversal and is refused three times. A controller promotes it.",
    facts: ["fa-policy in the browser", "recorded from the real fa", "FA-REF-013: no agent on trunk"],
  },
  sections: [
    ["session", "A worked intervention"],
    ["capabilities", "Ten templates, twelve acts"],
    ["surface", "One registry, two command surfaces"],
  ],
};

/* ---------- The recorded intervention ---------- */
const rec = recording as {
  commit: string;
  build: string;
  version: string;
  book: { rows: any[]; bank_feb_closing_cents: string; name: string; statement: string };
  runs: { step: string; who: string; argv: string[]; exit: number; lines: any[]; stderr: string }[];
};
const bookId = String(rec.runs.find((r) => r.step === "triage")?.lines[0]?.book ?? "");
/** The bank's balance on a day: the book's cash without the re-keyed payment (computed here, at build time). */
const bankOn = (day: string) => {
  let cents = 0n;
  for (const r of rec.book.rows) {
    if (r.date > day || r.key === "pay:INV-4471:rerun") continue;
    for (const l of r.legs)
      if (l.account === "1010") {
        const m = BigInt(String(l.amount).replace(" USD", "").replace(".", ""));
        cents += l.side === "debit" ? m : -m;
      }
  }
  return String(cents);
};
/** The closing balance on the February statement agent-7 disclosed, in cents. */
const statementFeb = (() => {
  const m = rec.book.statement.match(/Closing balance 2026-02-28: (-?\d+)\.(\d\d) USD/);
  if (!m) throw new Error("the recorded statement has no February closing balance");
  return String(BigInt(m[1]!) * 100n + BigInt(m[2]!) * (m[1]!.startsWith("-") ? -1n : 1n));
})();
const company = rec.book.name.replace(/ \(synthetic\)$/, "");
const bookDir = String(rec.runs.find((r) => r.step === "triage")?.argv.at(rec.runs.find((r) => r.step === "triage")!.argv.indexOf("--book") + 1) ?? "");
const refusals = rec.runs.filter((r) => r.exit !== 0);
const agentRuns = rec.runs.filter((r) => r.who === "agent-7");

const sessionBody = `<div class="ag-session" tabindex="-1">
<div class="ag-left">
<div class="ag-term"><div class="ag-term-bar"><span class="dots" aria-hidden="true"><i></i><i></i><i></i></span><span class="ag-term-title">${escape(bookDir)} · <code>fa --json</code> · recorded</span><span class="ag-term-state" data-state>step 1</span></div>
<ol class="ag-term-lines" data-lines aria-live="polite"></ol></div>
<ol class="ag-steps" data-steps aria-label="Steps"></ol>
</div>
<div class="ag-right">
<div class="ag-tl-wrap" data-tl></div>
<div class="ag-live"><p class="micro">Recomputed in this tab</p><div data-live aria-live="polite"></div></div>
<div class="ag-tally" data-tally></div>
</div></div>
<div class="btnrow ag-controls"><button type="button" class="btn sm" data-prev>${icon("left")}Back</button><button type="button" class="btn sm go" data-play><i class="i-play">${icon("play")}</i><i class="i-pause">${icon("pause")}</i><span data-label>Play</span></button><button type="button" class="btn sm" data-next>Next${icon("right")}</button></div>
${embed("session", {
  commit: rec.commit,
  version: rec.version,
  book_id: bookId,
  rows: rec.book.rows.map((r) => ({ key: r.key, date: r.date, description: r.description, by: r.by, legs: r.legs, vid: r.vid })),
  runs: rec.runs,
  bank: { feb: statementFeb, mar: bankOn("2026-03-31") },
  statement: rec.book.statement,
  company,
})}`;

/* ---------- Capability profiles ---------- */
const TEMPLATE_ORDER = ["Agent", "Preparer", "Approver", "Controller", "Auditor", "Regulator", "Investigator", "Receiver", "Production", "Witness"];
const ordered = TEMPLATE_ORDER.map((n) => profiles.find((p) => p.name === n)).filter((p): p is (typeof profiles)[number] => !!p);
const opNames = ops.map((o) => o.name);
const forbidden = ops.filter((o) => o.agentForbidden).map((o) => o.name);
const agentProfile = profiles.find((p) => p.name === "Agent")!;
/** Ops outside the Agent ceiling that the registry does not mark agent_forbidden; Capability::new refuses them as well. */
const outside = opNames.filter((o) => !agentProfile.ceiling.includes(o) && !forbidden.includes(o));

const matrix = () => {
  const head = opNames
    .map((o) => {
      const op = ops.find((x) => x.name === o)!;
      return `<th scope="col" title="${escape(op.summary)}"><span>${escape(o)}</span>${op.agentForbidden ? '<i class="af" aria-label="never held by an Agent"></i>' : ""}</th>`;
    })
    .join("");
  const rows = ordered
    .map(
      (p, i) =>
        `<tr data-profile="${i}"><th scope="row"><button type="button" data-profile-pick="${i}">${escape(p.name)}</button></th>${opNames
          .map((o) => {
            const has = p.ceiling.includes(o);
            const never = p.name === "Agent" && !has ? (forbidden.includes(o) ? "never" : "never2") : "";
            const why = has ? "within the ceiling" : never === "never" ? "never: agent_forbidden" : never ? "never: outside the Agent ceiling" : "outside the ceiling";
            return `<td class="${has ? "has" : never}" title="${escape(`${p.name} · ${o}: ${why}`)}"><i></i></td>`;
          })
          .join("")}<td class="n num">${p.ceiling.length}</td></tr>`,
    )
    .join("");
  return `<div class="ag-caps-left"><p class="micro">Which ops each template’s ceiling allows (the registry’s [[profile]] rows)</p><div class="ag-caps-scroll"><table class="ag-caps-matrix"><thead><tr><th class="corner"><span class="micro">Template · op</span></th>${head}<th class="n"><span>ops</span></th></tr></thead><tbody>${rows}</tbody></table></div><ul class="legend ag-caps-legend"><li class="k-has">In the template’s ceiling</li><li class="k-af">agent_forbidden (${forbidden.length} ops)</li><li class="k-never">Never in an Agent token: agent_forbidden</li><li class="k-never2">Never in an Agent token: outside its ceiling (${outside.length} more)</li></ul><p class="ag-parity" data-parity></p><div data-never></div></div>`;
};

/* ---------- The agent surface ---------- */
const verbsToml = Bun.TOML.parse(readFileSync(join(repoRoot, "registries/verbs.toml"), "utf8")) as Record<string, any>;
const clusters = (verbsToml.mcp.cluster as any[]).map((c) => ({
  name: String(c.name),
  doc: String(c.doc),
  onDemand: Boolean(c.on_demand),
  tools: (verbsToml.mcp.tool as any[])
    .filter((t) => t.cluster === c.name)
    .map((t) => ({ name: String(t.name), verb: String(t.verb ?? ""), subs: (t.subcommands ?? []) as string[] })),
}));
const defaultClusters = clusters.filter((c) => !c.onDemand);
const writing = verbs.filter((v) => v.writes).length;
const envelopeFields = ["event", "data", ...(verbsToml.envelope.fields as string[]).map((f) => f.split(":")[0]!)];
const draftTool = (verbsToml.mcp.tool as any[]).find((t) => t.cluster === "fa.draft" && t.verb === "draft");
const draftVerb = verbs.find((v) => v.name === "draft");
/** The agent's trunk refusal from the recorded session: one real robot-mode line. */
const envelope = rec.runs.find((r) => r.step === "post-trunk")!.lines[0] as Record<string, unknown>;

const surfaceBody = `<div class="ag-sf">
<div class="ag-sf-stats">
<div class="read"><small>Registry</small><b>1 file</b><span><code>registries/verbs.toml</code>: CLI help, robot docs and MCP schemas are generated from it</span></div>
<div class="read"><small>CLI verbs</small><b>${verbs.length}</b><span>${writing} of them write; every one speaks <code>--json</code></span></div>
<div class="read"><small>MCP tools</small><b>${mcpTools}</b><span>in ${clusters.length} clusters; ${defaultClusters.length} load at launch, the rest with <code>--cluster</code></span></div>
<div class="read"><small>No promote tool</small><b>${draftTool ? draftTool.subcommands.length : 0} of ${draftVerb?.subcommands.length ?? 0}</b><span>draft actions MCP offers: ${draftTool ? draftTool.subcommands.map((s: string) => `<code>${escape(s)}</code>`).join(" ") : ""}; promote stays on the host CLI</span></div>
</div>
<div class="ag-sf-main">
<div class="ag-sf-map"><label class="field ag-sf-search"><span>Find a tool or verb</span><input data-search type="search" placeholder="draft, verify, procedure…" spellcheck="false" autocomplete="off"></label>
<div class="ag-sf-treemap" data-treemap></div>
<ul class="legend"><li class="k-default">Loaded at launch</li><li class="k-ondemand">On demand (<code>--cluster</code>)</li></ul></div>
<div class="ag-sf-side"><div class="ag-sf-detail" data-detail aria-live="polite"></div></div>
</div>
<div class="ag-sf-env"><div><p class="micro">One robot-mode line, recorded: agent-7’s reversal refused on trunk</p><pre class="well ag-env-json" data-env></pre></div><ol class="ag-env-keys" data-env-keys></ol></div>
</div>${embed("surface", {
  clusters,
  verbs: verbs.map((v) => ({ name: v.name, summary: v.summary, subs: v.subcommands, writes: v.writes })),
  fields: envelopeFields,
  recorded: envelope,
})}`;

export const renderAgents = () =>
  chapterOpen(agents) +
  section({
    id: "session",
    eyebrow: "A worked intervention",
    title: "A duplicate payment, *found by an agent, reversed by a person*.",
    kicker: `${company} is a synthetic valve maker with ${rec.book.rows.length} entries in its first quarter. On Feb 12 an AP clerk keyed the Feb 10 ACH to Corvid Castings a second time, from the payment run’s export; the bank paid it once. On Mar 18 agent-7, holding \`read\`, \`post\`, \`verify\` and \`produce\` with a 25,000.00 USD ceiling, finds the pair and discloses the activity page of February’s bank statement; the page with the account numbers stays withheld under the registry’s \`statement-account-block\` redaction contract. It drafts the reversal. February is closed and trunk is out of its reach, so the controller promotes the draft under an issued Human token. The host user is bound by none of this: \`fa --as\` asserts any principal, so the agent has to run under another account. Each step shows the real \`fa\` binary’s output beside the verdicts recomputed in this tab.`,
    more: ["Drafts and promotion in the README", `${repo}#mcp-launch-authority`],
    body: figure({
      name: "session",
      todo: "Step through it, or press play",
      kind: "example",
      source: ["cli", "policy", "oracle"],
      room: [1500, 1040, 760],
      body: sessionBody,
      note: `The terminal is recorded: ${agentRuns.length} runs by agent-7 and ${rec.runs.length - agentRuns.length} by people, ${refusals.length} of them refusals, from the real \`fa\` built at commit \`${rec.commit}\` (${rec.build.replace(/^fa-cli and its dependencies at [0-9a-f]+, /, "").replace("HEAD does not build without it", "the commit does not build without it")}). Long strings are cut where marked. The panel is live: \`fa-policy\` decides the read, the March rehearsal, the trunk refusal, the draft and all three promotions; \`fa-reference\` replays the ${rec.book.rows.length} entries, applies the period law to the February and March reversals and runs \`duplicates.same_same_different\`. The FA-REF-007 refusal (a promotion without \`--yes\`) is CLI confirmation, shown as recorded and not recomputed. The kernel’s order of \`fa-policy\` calls for a promotion (fa-journal \`draft.rs\`) is mirrored in the page’s engine module. February’s bank balance is the closing balance on the statement agent-7 disclosed; there is no March statement, so the Mar 31 bank figure is derived by this page as the books’ cash without the re-keyed payment. The tokens were issued with \`--as controller\`, the host operator’s embedded-owner route. Company, bank, vendors, amounts and documents are synthetic.`,
    }),
  }) +
  section({
    id: "capabilities",
    eyebrow: "Ten templates, twelve acts",
    title: `${spell(profiles.length, true)} capability templates against twelve acts, *decided by fa-policy*.`,
    kicker: `A capability has a base profile, Human or Agent (a third, System, is for the book’s own actors, such as the expiry sweep), and is issued from one of ${spell(profiles.length)} templates, the registry’s \`[[profile]]\` rows. Each row here is the widest token a template allows: every op in its ceiling, plus the caveats it requires (an auditor’s books and redaction, a regulator’s expiry, a production token’s known-at pin). The cells are fa-policy’s answers in this tab. An Agent token may read, rehearse and plan into a draft. Every trunk act in its row is FA-REF-013, the Agent rule, which fa-policy checks before the op itself; recording an approval is FA-REF-011, because no Agent token can hold \`approve\`. \`Capability::new\` refuses an Agent token any op outside its ${spell(agentProfile.ceiling.length)}-op ceiling: ${opNames.length - agentProfile.ceiling.length} of ${opNames.length} ops, the ${forbidden.length} marked \`agent_forbidden\` and ${spell(outside.length)} more.`,
    more: ["capability_caveats.toml", `${repo}/blob/main/registries/capability_caveats.toml`],
    body: figure({
      name: "capabilities",
      todo: "Select a cell for its refusal, or a template for its ceiling",
      kind: "live",
      source: ["policy", "registry"],
      room: [1500, 1100, 820],
      body: `<div class="ag-caps"><div class="ag-caps-acts" data-acts><p class="ag-wait">Asking fa-policy…</p></div><div class="ag-caps-panel" data-panel aria-live="polite"></div></div>${matrix()}`,
      note: `The act grid is computed in this tab by fa-policy’s own functions: \`admit_read\` with \`reach\` for a read at the head, \`admit_base_for_plan\` for a rehearsal, \`admit_base_for_post\` and \`reach_class\` for posts (class Reversal, 18,420.00 USD legs), \`admit_draft_container\` for a draft, the kernel’s promotion sequence for promote, \`Approval::by\` for an approval, and \`admit\` for close, restate, issue and hold. The ops matrix is the registry’s \`[[profile]]\` ceilings over its \`[[op]]\` list; the engine compares it with fa-policy’s compiled tables. The Agent template’s ceiling is ${agentProfile.ceiling.length} ops. A cell says what fa-policy admits; the kernel adds period law, evidence minimums and balance checks after it.`,
    }),
  }) +
  section({
    id: "surface",
    eyebrow: "One registry, two command surfaces",
    title: "The CLI and the MCP server *read one registry*.",
    kicker: `An agent can embed the \`fa\` library, drive the \`fa\` CLI with \`--json\`, or call \`fa-mcp\`. The CLI and the MCP server take their verbs, flags and tool schemas from \`registries/verbs.toml\`, so those two cannot drift apart, and every refusal code with its text and exit code is registered in \`registries/refusal_catalog.toml\`. Each stdout line is one JSON envelope, and \`next_actions\` names what to run next. An MCP session starts with ${spell(defaultClusters.length)} of ${clusters.length} clusters and loads the rest on demand, so ${grouped(mcpTools)} tools do not crowd an agent’s context. The MCP draft tool can open, plan, list, show and discard a draft; it has no promote.`,
    more: ["The agent surface in the README", readmeUrl.replace("#readme", "#tldr")],
    body: figure({
      name: "surface",
      todo: "Search the surface, or hover a cluster",
      kind: "registry",
      source: ["registry", "cli"],
      room: [1200, 900, 760],
      body: surfaceBody,
      note: `Clusters and tools are read from \`registries/verbs.toml\` when this page is built. The envelope is the agent’s trunk refusal from the recorded intervention above (commit \`${rec.commit}\`).`,
    }),
  }) +
  chapterClose;
