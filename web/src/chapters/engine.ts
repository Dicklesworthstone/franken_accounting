import { readFileSync, readdirSync, statSync } from "node:fs";
import { join } from "node:path";
import { clauses, code, invariants, repoRoot, status } from "../data";
import { escape, readmeUrl, repo } from "../layout";
import { chapterClose, chapterOpen, embed, figure, grouped, section, seg, spell, type Chapter } from "../parts";
import wasmProbe from "../recorded/engine-wasm32.json";

export const engine: Chapter = {
  id: "engine",
  number: "11",
  label: "The engine",
  short: "Engine",
  icon: "engine",
  colour: "#818cf8",
  title: "Thirty-one crates, *no unsafe code*.",
  get thesis() {
    return `${spell(code.crates, true)} Rust crates and ${(code.lines / 1e6).toFixed(2).replace(/0$/, "")} million lines, every crate under the workspace’s \`unsafe_code = "forbid"\`. Their direct dependencies are \`std\` and Franken-suite projects pinned to exact revisions, built with a pinned nightly toolchain. ${spell(wasmRows.filter((c) => c.ok).length, true)} of the crates compile to WebAssembly, and this site runs ${spell(inPage.length)} of them. The kernels are tested against an independent oracle, and ${spell(invariants.length)} invariants are split into clauses, each live clause naming the tests that check it.`;
  },
  blurb:
    "How franken_accounting is built: 31 Rust crates with no unsafe code, which of them compile to WebAssembly and why the rest cannot yet, 16 invariants with the tests behind each clause, and a sourced comparison by product category.",
  card: {
    figure: "architecture",
    crop: ".en-arch-graph",
    steps: [{ click: '[data-seg="colour"] [data-v="wasm"]' }, { wait: 500 }],
    headline: "Thirty-one crates, *no unsafe code*.",
    line: "The workspace as a dependency graph, colored by whether each crate compiles to wasm32. FrankenGraphDB’s storage layer is where it stops.",
    facts: ["unsafe_code = forbid", "17 of 31 compile to wasm32", "fa-verify: std only"],
  },
  sections: [
    ["architecture", "Architecture"],
    ["invariants", "Sixteen invariants"],
    ["compare", "How it compares"],
  ],
};

/* ---------- The crate graph, read from the workspace when the page is built ---------- */
interface Crate {
  name: string;
  desc: string;
  lines: number;
  tests: number;
  deps: string[];
  ext: string[];
  depth: number;
}
const FAMILY: [RegExp, string][] = [
  [/^fgdb/, "FrankenGraphDB"],
  [/^asupersync$/, "asupersync"],
  [/^fsym-/, "frankensympy"],
  [/^fnx-/, "franken_networkx"],
  [/^fastmcp-rust$/, "fastmcp_rust"],
  [/^(fmd-font|franken_markdown)$/, "franken_markdown"],
];
const family = (dep: string) => FAMILY.find(([re]) => re.test(dep))?.[1] ?? dep;
const walk = (dir: string, out: string[] = []) => {
  for (const name of readdirSync(dir)) {
    if (name === "target" || name.startsWith(".")) continue;
    const path = join(dir, name);
    if (statSync(path).isDirectory()) walk(path, out);
    else if (name.endsWith(".rs")) out.push(path);
  }
  return out;
};
const crates: Crate[] = code.crateNames
  .filter((n) => statSync(join(repoRoot, "crates", n, "Cargo.toml"), { throwIfNoEntry: false }))
  .map((name) => {
    const manifest = Bun.TOML.parse(readFileSync(join(repoRoot, "crates", name, "Cargo.toml"), "utf8")) as Record<string, any>;
    const deps = Object.entries((manifest.dependencies ?? {}) as Record<string, any>);
    let lines = 0;
    let tests = 0;
    for (const file of walk(join(repoRoot, "crates", name))) {
      const text = readFileSync(file, "utf8");
      for (let i = 0; i < text.length; i++) if (text.charCodeAt(i) === 10) lines++;
      tests += text.match(/#\[test\]/g)?.length ?? 0;
    }
    return {
      name,
      desc: String(manifest.package?.description ?? "").replace(/\s+/g, " "),
      lines,
      tests,
      deps: deps.filter(([, v]) => typeof v === "object" && v && "path" in v).map(([k]) => k),
      ext: [...new Set(deps.filter(([, v]) => !(typeof v === "object" && v && "path" in v)).map(([k]) => family(k)))],
      depth: 0,
    };
  });
const byName = new Map(crates.map((c) => [c.name, c]));
const depthOf = (c: Crate, seen = new Set<string>()): number => {
  if (seen.has(c.name)) return 0;
  seen.add(c.name);
  const ds = c.deps.map((d) => byName.get(d)).filter((d): d is Crate => !!d);
  return ds.length ? 1 + Math.max(...ds.map((d) => depthOf(d, seen))) : 0;
};
for (const c of crates) c.depth = depthOf(c);
const families = [...new Set(crates.flatMap((c) => c.ext))].sort();
const edges = crates.reduce((n, c) => n + c.deps.length, 0);
const verifyCrate = byName.get("fa-verify");

/* ---------- Which crates compile to wasm32, from a recorded `cargo check` per crate ---------- */
const probe = wasmProbe as { checked: string; commit: string; command: string; crates: { crate: string; ok: boolean; error: string | null }[] };
const wasm = probe.crates.filter((c) => byName.has(c.crate));
const failing = new Set(wasm.filter((c) => !c.ok).map((c) => c.crate));
/** The crates this site's engine links, read from web/engine/Cargo.toml. */
const engineManifest = Bun.TOML.parse(readFileSync(join(repoRoot, "web/engine/Cargo.toml"), "utf8")) as Record<string, any>;
const inPage = Object.entries((engineManifest.dependencies ?? {}) as Record<string, any>)
  .filter(([k, v]) => typeof v === "object" && v && "path" in v && byName.has(k))
  .map(([k]) => k);
/** Why a crate does not compile: the root cause for the storage path, otherwise the failing crate it builds on. */
const STORAGE =
  "fa-journal depends on fgdb, which depends on fgdb-chronicle, FrankenGraphDB’s storage crate. On wasm32 fgdb-chronicle compiles out its own transfer module, so its first error is the unresolved import crate::transfer, and the asupersync::fs and asupersync::atp modules it imports exist only when the target is not wasm32.";
const wasmWhy = (name: string): string => {
  if (!failing.has(name)) return "";
  if (name === "fa-journal") return STORAGE;
  const c = byName.get(name)!;
  const through = c.deps.find((d) => d === "fa-journal") ?? c.deps.find((d) => failing.has(d));
  const own =
    name === "fa-mcp"
      ? " Its own build stops earlier: asupersync’s tls feature, which the MCP stack enables, refuses wasm32 at compile time, and crossterm has no wasm32 backend."
      : "";
  return `Builds on ${through}, which does not compile.${own}`;
};
const wasmRows = crates.map((c) => ({
  name: c.name,
  ok: !failing.has(c.name),
  why: wasmWhy(c.name),
  page: inPage.includes(c.name),
  error: wasm.find((w) => w.crate === c.name)?.error ?? null,
}));
const oracleCrate = byName.get("fa-reference");

/* ---------- Invariant clauses ---------- */
const inv = Bun.TOML.parse(readFileSync(join(repoRoot, "registries/invariants.toml"), "utf8")) as Record<string, any>;
const clauseRows = (inv.clause as any[]).map((c) => ({
  inv: String(c.invariant),
  id: String(c.id),
  live: c.status === "live",
  statement: String(c.statement),
  strength: String(c.checker_strength ?? ""),
  gate: String(c.first_gate ?? ""),
  checkers: ((c.checkers ?? []) as string[]).map(String),
  negatives: ((c.negatives ?? []) as string[]).map(String),
  beads: ((c.activating ?? []) as string[]).map(String),
  owner: String(c.owner ?? ""),
}));
/** Whether `crate::file::name` names a function that exists in the tree when the page is built. */
const crateText = new Map<string, string>();
/** A reference is `crate::tests/file.rs::name` or a module path, `crate::lib::module::tests::name`. */
const resolves = (ref: string) => {
  const parts = ref.split("::");
  const crate = parts[0]!;
  const name = parts.at(-1)!.replace(/\W/g, "");
  if (parts.length < 2 || !name || !byName.has(crate)) return false;
  const fn = new RegExp(`fn\\s+${name}\\s*[(<]`);
  const file = parts[1]!.endsWith(".rs") ? join(repoRoot, "crates", crate, parts[1]!) : "";
  if (file) {
    if (!statSync(file, { throwIfNoEntry: false })) return false;
    const text = readFileSync(file, "utf8");
    if (fn.test(text)) return true;
    // `file.rs::module::name`, where the file declares `#[path = "…"] mod module;`.
    const via = parts.length > 3 ? text.match(new RegExp(`#\\[path = "([^"]+)"\\]\\s*mod ${parts[2]!.replace(/\W/g, "")};`))?.[1] : undefined;
    const sub = via ? join(file, "..", via) : "";
    return !!sub && !!statSync(sub, { throwIfNoEntry: false }) && fn.test(readFileSync(sub, "utf8"));
  }
  if (!crateText.has(crate))
    crateText.set(crate, walk(join(repoRoot, "crates", crate)).map((f) => readFileSync(f, "utf8")).join("\n"));
  return fn.test(crateText.get(crate)!);
};
const refs = [...new Set(clauseRows.flatMap((c) => [...c.checkers, ...c.negatives]))];
const found = new Set(refs.filter(resolves));
const strengths = [...new Set(clauseRows.filter((c) => c.live).map((c) => c.strength))];
const checkerCount = clauseRows.reduce((n, c) => n + c.checkers.length, 0);
const negativeCount = clauseRows.reduce((n, c) => n + c.negatives.length, 0);

/* ---------- The comparison, by category, from the README's own claims ---------- */
type Mark = "yes" | "part" | "no" | "na";
interface Row {
  what: string;
  fa: [state: "today" | "target", text: string];
  /** FrankenAccounting's own mark; a win unless stated. */
  faMark?: Mark;
  cells: [Mark, string][];
  why: string;
  /** Vendor documentation behind a cell that names a vendor, each fetched and read when this page was written. */
  src?: [label: string, url: string][];
}
const categories = ["ERP general ledgers", "Small-business bookkeeping", "Fintech ledger databases and APIs", "Audit and forensic analytics"];
const shortCat = ["ERP", "Small business", "Fintech ledgers", "Audit tools"];
const rows: Row[] = [
  {
    what: "Balances",
    fa: ["today", "Folds of the journal, recomputed by `fa verify registers`"],
    cells: [
      ["part", "Varies: many keep mutable totals tables; SAP’s universal journal writes line items to ACDOCA and serves the old totals through views"],
      ["no", "Stored and edited with the entries"],
      ["part", "Balance fields per account, updated by each transfer"],
      ["na", "Computed from an exported extract"],
    ],
    why: "README TL;DR: ERP general ledgers often “store balances in mutable summary tables”; fintech ledgers “stop at balances and transactions”; audit tooling “begins with export the GL to CSV”. SAP’s documentation: “Universal journal entries are written to a new table, ACDOCA. Consequently, updates are no longer made to some old tables”, and compatibility views “read the data from ACDOCA”.",
    src: [["SAP Help: Universal Journal Entry (Simple Finance 2.0)", "https://help.sap.com/saphelp_sfin200/helpdata/en/1f/cd9254f55aa327e10000000a441470/content.htm"]],
  },
  {
    what: "Corrections",
    fa: ["today", "Reversal and one-step Replace with SUPERSEDES lineage; no edit verb"],
    cells: [
      ["part", "Reversals are re-keyed; the trail sits in a separate change-document table"],
      ["no", "Entries edited in place"],
      ["part", "Immutable transfers; no entry-level lineage"],
      ["na", "Not the system of record"],
    ],
    why: "README TL;DR: ERPs “re-key reversals, and keep the audit trail in a separate change-document table”; small-business tools “edit entries in place”.",
  },
  {
    what: "Periods, close and lock",
    fa: ["today", "Journaled control entries, enforced at commit with approvals"],
    cells: [
      ["part", "Period flags"],
      ["part", "A closing-date lock, typically"],
      ["no", "No periods"],
      ["na", "Read from the extract"],
    ],
    why: "README TL;DR and How it compares: ERP periods are flags; a two-leg balance engine has “no periods, no close, no restatements”.",
  },
  {
    what: "The books as known at a past moment",
    fa: ["today", "Bitemporal by construction: `--as-known-at`, AS ORIGINALLY REPORTED"],
    cells: [
      ["no", "No “as known at” selector"],
      ["no", "Today’s state only"],
      ["no", "Not modeled"],
      ["part", "Only if the export was kept"],
    ],
    why: "README TL;DR: ERPs keep the trail “with no ‘as known at’ selector”; FrankenAccounting has `--as-known-at` and AS ORIGINALLY REPORTED on tb, statements and explain balance today.",
  },
  {
    what: "Evidence behind each entry",
    fa: ["today", "Documents, attestations and evidence minimums per class; rule versions are target (fa-c34)"],
    cells: [
      ["part", "Attachments"],
      ["part", "Attachments"],
      ["no", "Metadata fields"],
      ["part", "Sampled and requested separately"],
    ],
    why: "README How it compares: ERP evidence is “attachments”; fintech ledgers have none. The evidence closure is partly target: posting-rule versions (fa-c34).",
  },
  {
    what: "Proofs an outsider can check offline",
    fa: ["today", "Signed checkpoints, `.fab` bundles and the std-only `fa-verify`; witness quorums are target (fa-qtfd)"],
    cells: [
      ["no", "Vendor attestations"],
      ["no", "None"],
      ["no", "None"],
      ["no", "Workpapers, not proofs"],
    ],
    why: "README TL;DR, Proofs: available now; an external witness quorum is target.",
  },
  {
    what: "Forensic procedures over the live books",
    fa: ["today", "Registered, certified procedures in the database (`fa procedure run`)"],
    cells: [
      ["no", "Export first"],
      ["no", "Export first"],
      ["no", "Export first"],
      ["yes", "Their purpose, run on an export"],
    ],
    why: "README TL;DR: “audit and forensic tooling begins with export the GL to CSV”; FrankenAccounting’s procedures run via `fa procedure run` today.",
  },
  {
    what: "Exact arithmetic",
    fa: ["today", "i128 mantissas; every rounding names a registered law"],
    cells: [
      ["yes", "Decimal columns"],
      ["part", "Decimal, with display rounding"],
      ["yes", "Integers"],
      ["part", "Whatever the export carried"],
    ],
    why: "README How it compares: ERP decimal columns; fintech ledgers decimal or integer amounts. FrankenAccounting adds a named law for every rounding, allocation and FX conversion.",
  },
  {
    what: "Built for AI agents",
    fa: ["today", "Robot-mode CLI and MCP from one registry; drafts; refusals with fixes"],
    cells: [
      ["na", "Varies by vendor; not surveyed here"],
      ["yes", "Xero and Intuit publish MCP servers for their products"],
      ["part", "REST, GraphQL or client libraries"],
      ["na", "Not surveyed here"],
    ],
    why: "README How it compares: “Agent-native surface: CLI robot mode + MCP”; fintech ledger APIs offer REST or GraphQL. Xero’s GitHub organization publishes “a Model Context Protocol (MCP) server implementation for Xero”, and Intuit’s publishes “a comprehensive Model Context Protocol (MCP) server for QuickBooks Online”.",
    src: [
      ["XeroAPI/xero-mcp-server", "https://github.com/XeroAPI/xero-mcp-server"],
      ["intuit/quickbooks-online-mcp-server", "https://github.com/intuit/quickbooks-online-mcp-server"],
    ],
  },
  {
    what: "Who holds the books",
    fa: ["today", "You do: a directory on your machine"],
    cells: [
      ["part", "Vendor or on-premises"],
      ["part", "Usually the vendor’s cloud"],
      ["part", "Often the vendor’s SaaS"],
      ["na", "A copy"],
    ],
    why: "README How it compares: system-of-record custody.",
  },
  {
    what: "In production use",
    fa: ["today", "No. In development; the status line above is RED, and no production deployment is claimed"],
    faMark: "no",
    cells: [
      ["yes", "Shipping products"],
      ["yes", "Shipping products"],
      ["yes", "Shipping products"],
      ["yes", "Shipping products"],
    ],
    why: "FrankenAccounting’s own status file and README. Every other column describes products sold and supported today.",
  },
  {
    what: "Integrations",
    fa: ["today", "Registered import formats, the CLI, the MCP server and the library; no app marketplace"],
    faMark: "no",
    cells: [
      ["yes", "Vendor and partner connectors"],
      ["yes", "App marketplaces, such as the Xero App Store"],
      ["yes", "Bank and payment connections are their purpose"],
      ["part", "Import connectors for common ledgers"],
    ],
    why: "FrankenAccounting: `registries/formats.toml` and `registries/verbs.toml`. Xero runs an app marketplace of third-party integrations.",
    src: [["Xero App Store", "https://apps.xero.com/"]],
  },
  {
    what: "Vendor support",
    fa: ["today", "None: an MIT-licensed project with no support contract"],
    faMark: "no",
    cells: [
      ["yes", "Support portals and plans, such as SAP’s"],
      ["yes", "Help centers and live experts, such as QuickBooks’"],
      ["yes", "Vendor support"],
      ["yes", "Vendor support"],
    ],
    why: "FrankenAccounting’s LICENSE. SAP Support Portal: “To complete your support tasks or to get support from SAP, log into SAP for Me.” QuickBooks Support: “Whether you need quick answers or hands-on help from a live expert—we have your business covered.”",
    src: [
      ["SAP Support Portal", "https://support.sap.com/en/index.html"],
      ["QuickBooks Support", "https://quickbooks.intuit.com/learn-support/en-us"],
    ],
  },
  {
    what: "Independent assurance and auditor familiarity",
    fa: ["today", "No assurance report or certification, and no auditor has relied on it; outsiders can check its proofs themselves with `fa-verify`"],
    faMark: "no",
    cells: [
      ["yes", "Long familiar to auditors"],
      ["yes", "Xero gives SOC 2 reports to customers and their auditors"],
      ["part", "Varies by vendor"],
      ["yes", "Built for auditors"],
    ],
    why: "Xero’s assurance page: its SOC 2 report is available to accounting and bookkeeping partners, small business customers “and their auditors”. A design that can be checked offline is not the same as a record auditors and regulators already accept.",
    src: [["Xero security assurance reports", "https://www.xero.com/security/soc-report"]],
  },
];
const md = (s: string) => escape(s).replace(/`([^`]+)`/g, "<code>$1</code>");
const MARK: Record<Mark, string> = { yes: "✓", part: "◐", no: "✗", na: "—" };
/** A column's marks as a strip of dots, one per row, in row order. */
const sources = (r: Row) =>
  r.src?.length ? ` <span class="en-cmp-src">${r.src.map(([label, url]) => `<a class="txt" href="${escape(url)}" rel="noopener">${escape(label)}</a>`).join(" · ")}</span>` : "";
const strip = (marks: Mark[]) => `<span class="en-strip" aria-hidden="true">${marks.map((m) => `<i class="${m}"></i>`).join("")}</span>`;

const compareBody = `<div class="en-cmp-top">${seg(
  "lens",
  "Show",
  [
    ["claims", "The comparison"],
    ["sources", "With its sources"],
  ],
  "claims",
)}<p class="en-cmp-status">Status at <code>${escape(status.commit.slice(0, 12))}</code> (${escape(status.date)}): <span class="status red">${escape(status.verdict)}</span> · SLOs unmeasured · no performance claims</p></div>
<div class="en-cmp-scroll"><table class="en-cmp"><thead><tr><th scope="col"></th><th scope="col" class="fa">FrankenAccounting${strip(rows.map((r) => r.faMark ?? "yes"))}</th>${categories.map((c, i) => `<th scope="col">${escape(c)}${strip(rows.map((r) => r.cells[i]![0]))}</th>`).join("")}</tr></thead><tbody>${rows
  .map(
    (r, i) =>
      `<tr data-row="${i}" class="${r.fa[0]} ${r.faMark === "no" ? "behind" : ""}"><th scope="row"><button type="button" data-flip="${i}" aria-expanded="false" aria-controls="en-why-${i}">${escape(r.what)}</button></th><td class="fa ${r.faMark ?? "yes"}" data-cat="FA"><span class="m ${r.faMark ?? "yes"}">${MARK[r.faMark ?? "yes"]}</span>${md(r.fa[1])}</td>${r.cells
        .map(([m, t], j) => `<td class="${m}" data-cat="${escape(shortCat[j]!)}"><span class="m ${m}">${MARK[m]}</span>${md(t)}</td>`)
        .join("")}</tr><tr class="why" data-why="${i}" id="en-why-${i}"><td colspan="${categories.length + 2}">${md(r.why)}${sources(r)}</td></tr>`,
  )
  .join("")}</tbody></table></div>
<p class="en-cmp-not">FrankenAccounting is not an ERP, a payments processor, a UI, a tax engine or GAAP interpreter, a blockchain, or a SaaS. Materiality, treatment and recognition stay with professionals; the system records who made each judgment and keeps the arithmetic exact.</p>`;

const invBody = `<div class="en-inv-fig"><div class="en-inv-grid" data-grid>${invariants
  .map((v) => {
    const mine = clauseRows.filter((c) => c.inv === v.id);
    return `<div class="en-inv-row" data-inv="${escape(v.id)}"><p class="en-inv-name"><span class="num">${escape(v.id.replace("FA-INV-", ""))}</span>${escape(v.name)}</p><ol class="cl">${mine
      .map(
        (c) =>
          `<li><button type="button" class="c ${c.live ? "live" : "dormant"} s-${escape(c.strength || "none")}" data-clause="${escape(`${c.inv}.${c.id}`)}" aria-label="${escape(`${c.inv}.${c.id}: ${c.live ? "live" : "dormant"}`)}">${escape(c.id)}</button></li>`,
      )
      .join("")}</ol><span class="en-inv-count num">${v.live}/${v.live + v.dormant}</span></div>`;
  })
  .join("")}</div><div class="en-inv-detail" data-detail aria-live="polite"></div></div>
<ul class="legend en-inv-legend"><li class="s-differential">Differential against the oracle</li><li class="s-negative_fixture">Negative fixture</li><li class="s-unit">Unit</li><li class="s-exhaustive">Exhaustive</li><li class="s-model">Model or property</li><li class="s-none">Dormant: a bead activates it</li></ul>
${embed("clauses", {
  clauses: clauseRows.map((c) => ({ ...c, found: [...c.checkers, ...c.negatives].filter((r) => found.has(r)) })),
  invariants: (inv.invariant as any[]).map((v) => ({ id: String(v.id), name: String(v.name), enforcement: String(v.enforcement ?? "") })),
})}`;

const archBody = `<div class="en-arch-top">${seg(
  "colour",
  "Color the crates by",
  [
    ["role", "Role"],
    ["wasm", "Compiles to wasm32"],
  ],
  "role",
)}<ul class="legend en-arch-wl"><li class="en-k-page">Runs in this page</li><li class="en-k-ok">Compiles to wasm32</li><li class="en-k-no">Does not</li></ul></div><div class="en-arch"><div class="en-arch-graph"><svg class="en-arch-svg" data-svg role="group" aria-label="The workspace's crates, surfaces at the top and foundations at the bottom. Each crate is a button: focus it to read what it builds on, what builds on it and whether it compiles to wasm32."></svg></div>
<div class="en-arch-side" data-side aria-live="polite"></div></div>
<div class="en-arch-stats"><div class="read"><small>Crates</small><b>${code.crates}</b><span>${edges} internal dependency edges</span></div><div class="read"><small>Lines of Rust</small><b>${grouped(code.lines)}</b><span>tests included</span></div><div class="read"><small>Tests</small><b>${grouped(code.tests)}</b><span><code>#[test]</code> functions</span></div><div class="read"><small>Unsafe</small><b>0</b><span><code>unsafe_code = "forbid"</code>, inherited by every crate</span></div><div class="read"><small>Compile to wasm32</small><b>${wasmRows.filter((c) => c.ok).length} of ${crates.length}</b><span>${inPage.length} run in this page; the rest need FrankenGraphDB’s storage</span></div><div class="read"><small>Outside the workspace</small><b>${families.length}</b><span>Franken-suite projects at exact revisions, and <code>std</code></span></div></div>
${embed("crates", { crates, families, wasm: wasmRows })}`;

export const renderEngine = () =>
  chapterOpen(engine) +
  section({
    id: "architecture",
    eyebrow: "Architecture",
    title: "Small crates, *one direction*, and the line WebAssembly stops at.",
    kicker: `Foundations at the bottom: civil time, the registries, exact money. Above them the durable model, Folio the posting kernel, the registers, the Notary accumulator and Lantern’s forensics, then the \`fa\` library and its surfaces: the CLI, the daemon and the MCP server. ${verifyCrate ? `\`fa-verify\` (${grouped(verifyCrate.lines)} lines) depends on nothing but \`std\`` : "The verifier depends on nothing but `std`"}, and \`fa-reference\`, the oracle, builds on ${oracleCrate ? oracleCrate.deps.map((d) => `\`${d}\``).join(" and ") : "the foundations"} alone, never on the kernels it checks.`,
    more: ["Design philosophy in the README", readmeUrl.replace("#readme", "#design-philosophy")],
    body: figure({
      name: "architecture",
      todo: "Hover a crate to trace what it builds on and what builds on it",
      kind: "live",
      room: [1100, 760, 640],
      body: archBody,
      note: `Read from \`crates/*/Cargo.toml\` and the Rust sources when this page was built. Rows are dependency depth; edges are path dependencies. Direct external dependencies are grouped by project, each pinned at one revision in the workspace manifest. The wasm32 coloring is recorded: on ${probe.checked} at commit \`${probe.commit}\`, ${probe.command}. “Runs in this page” is read from \`web/engine/Cargo.toml\`.`,
    }),
  }) +
  section({
    id: "invariants",
    eyebrow: `${spell(invariants.length, true)} invariants`,
    title: `${grouped(clauses.total)} clauses, *each with its evidence*.`,
    kicker: `\`registries/invariants.toml\` splits each invariant into clauses. A live clause names the tests that check it and the negative fixtures that must be refused; a dormant clause names the bead that will activate it. ${clauses.live} of ${clauses.total} are live, with ${grouped(checkerCount)} checker and ${grouped(negativeCount)} negative-fixture references, and the registry sets \`waiver = "forbidden"\` on its checkers. When this page was built, ${found.size} of the ${refs.length} distinct test references resolved to a function in the tree.`,
    more: ["invariants.toml", `${repo}/blob/main/registries/invariants.toml`],
    body: figure({
      name: "invariants",
      todo: "Select a clause to see its statement and the tests behind it",
      kind: "registry",
      source: ["registry"],
      room: [1200, 780, 620],
      body: invBody,
      note: `Checker strengths on live clauses: ${strengths.map((s) => `\`${s}\``).join(", ")}. “Differential” compares the kernel with the fa-reference oracle over generated histories. A clause’s first gate (G1 to G3) is when the project’s gate scoreboard first requires it. A test reference resolves when its file exists and declares a function of that name. This page does not run the tests, and the project’s status is RED.`,
    }),
  }) +
  section({
    id: "compare",
    eyebrow: "How it compares",
    title: "Where it sits, *by category*.",
    kicker:
      "Each row is one property of a system of record, compared across four kinds of product. The design rows use the README’s claims; where a cell names a vendor, its source is the vendor’s own documentation, linked under the row. A column describes what is typical of its category, and individual products vary. The last four rows are where FrankenAccounting is behind today.",
    more: ["How it compares, in the README", readmeUrl.replace("#readme", "#how-it-compares")],
    body: figure({
      name: "compare",
      todo: "Select a row to see where its claim comes from",
      room: [1100, 900, 760],
      body: compareBody,
      note: "FrankenAccounting’s column keeps to what the README marks available now; where part of a row is still target work, the cell names its bead. The README’s own table also names products and gives the full design target; this page keeps to categories and to today, and names a vendor only where it links that vendor’s own page. The dots under each heading are that column’s marks, row by row, not a score.",
    }),
  }) +
  chapterClose;
