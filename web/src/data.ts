/**
 * What the page says about the project, read from the project itself at build time:
 * the registries every gate checks, the crates, and the README's own status line.
 * A number on the site that changes in the repository changes here on the next build.
 */
import { readFileSync, readdirSync, statSync } from "node:fs";
import { join, resolve } from "node:path";

export const repoRoot = resolve(import.meta.dir, "../..");
const registry = (name: string) =>
  Bun.TOML.parse(readFileSync(join(repoRoot, "registries", `${name}.toml`), "utf8")) as Record<string, any>;

/* ---------- Refusals ---------- */
export interface Refusal {
  code: string;
  name: string;
  exit: string;
  cite: string;
  fix: string;
}
export const refusals: Refusal[] = registry("refusal_catalog").refusal.map((r: any) => ({
  code: r.code,
  name: r.name,
  exit: r.exit,
  cite: r.cite,
  fix: r.fix,
}));

/* ---------- Lantern procedures ---------- */
export interface Procedure {
  id: string;
  family: string;
  summary: string;
  claim: string;
  calibrated: boolean;
  version: number;
}
export const procedures: Procedure[] = registry("procedures").procedure.map((p: any) => ({
  id: p.id,
  family: p.id.split(".")[0],
  summary: p.summary,
  claim: p.claim,
  calibrated: p.calibration !== "uncalibrated",
  version: p.version,
}));
export const families = [...new Set(procedures.map((p) => p.family))];

/* ---------- Invariants ---------- */
const inv = registry("invariants");
export interface Invariant {
  id: string;
  name: string;
  statement: string;
  live: number;
  dormant: number;
}
export const invariants: Invariant[] = inv.invariant.map((i: any) => {
  const clauses = inv.clause.filter((c: any) => c.invariant === i.id);
  return {
    id: i.id,
    name: i.name,
    // The registry opens each statement with its own bold name.
    statement: String(i.statement).replace(/^\*\*[^*]+\*\*\s*/, ""),
    live: clauses.filter((c: any) => c.status === "live").length,
    dormant: clauses.filter((c: any) => c.status !== "live").length,
  };
});
export const clauses = { total: inv.clause.length, live: inv.clause.filter((c: any) => c.status === "live").length };

/* ---------- Capabilities ---------- */
const caps = registry("capability_caveats");
export const ops: { name: string; summary: string; agentForbidden: boolean }[] = caps.op.map((o: any) => ({
  name: o.name,
  summary: o.summary,
  agentForbidden: Boolean(o.agent_forbidden),
}));
export const profiles: { name: string; ceiling: string[]; summary: string; external: boolean }[] = caps.profile.map(
  (p: any) => ({ name: p.name, ceiling: p.ops_ceiling, summary: p.summary, external: Boolean(p.external) }),
);
export const caveats = caps.caveat.length as number;

/* ---------- Verbs and MCP ---------- */
const verbsToml = registry("verbs");
export const verbs: { name: string; summary: string; subcommands: string[]; writes: boolean }[] = verbsToml.verb.map(
  (v: any) => ({ name: v.name, summary: v.summary, subcommands: v.subcommands ?? [], writes: Boolean(v.writes) }),
);
export const mcpClusters: { name: string; doc: string; tools: string[] }[] = verbsToml.mcp.cluster.map((c: any) => ({
  name: c.name,
  doc: c.doc,
  tools: verbsToml.mcp.tool.filter((t: any) => t.cluster === c.name).map((t: any) => t.name),
}));
export const mcpTools = verbsToml.mcp.tool.length as number;
export const subcommands = verbs.reduce((n, v) => n + Math.max(1, v.subcommands.length), 0);

/* ---------- Laws ---------- */
const rows = (name: string, key: string) => (registry(name)[key] as any[]).map((r) => String(r.name));
export const laws = {
  rounding: rows("rounding_laws", "law"),
  allocation: rows("allocation_laws", "law"),
  fx: rows("fx_laws", "law"),
  lot: rows("lot_laws", "law"),
  tracing: rows("tracing_laws", "law"),
  conversion: rows("conversion_laws", "conversion_law"),
  proportional: rows("proportional_post_laws", "law"),
};
export const lawCount = Object.values(laws).reduce((n, l) => n + l.length, 0);
export const formats: string[] = registry("formats").format.map((f: any) => String(f.name));
export const entryClasses = registry("entry_classes").class.length as number;
export const admissibilityCells = registry("admissibility").cell.length as number;

/* ---------- The code ---------- */
function walk(dir: string, out: string[] = []) {
  for (const name of readdirSync(dir)) {
    if (name === "target" || name.startsWith(".")) continue;
    const path = join(dir, name);
    if (statSync(path).isDirectory()) walk(path, out);
    else if (name.endsWith(".rs")) out.push(path);
  }
  return out;
}
const crateDirs = readdirSync(join(repoRoot, "crates")).filter((d) => statSync(join(repoRoot, "crates", d)).isDirectory());
let lines = 0;
let tests = 0;
for (const file of walk(join(repoRoot, "crates"))) {
  const text = readFileSync(file, "utf8");
  for (let i = 0; i < text.length; i++) if (text.charCodeAt(i) === 10) lines++;
  tests += text.match(/#\[test\]/g)?.length ?? 0;
}
export const code = { crates: crateDirs.length, crateNames: crateDirs, lines, tests };

const negative = readFileSync(join(repoRoot, "docs/NEGATIVE_EVIDENCE.md"), "utf8");
export const negativeEntries = negative.match(/^## /gm)?.length ?? 0;

/* ---------- Status, as the README states it ---------- */
const readme = readFileSync(join(repoRoot, "README.md"), "utf8");
const verified = readme.match(/Verified at ([0-9a-f]{7,40}) \((\d{4}-\d{2}-\d{2})\): ([A-Z]+)/);
export const status = {
  commit: verified?.[1] ?? "",
  date: verified?.[2] ?? "",
  verdict: verified?.[3] ?? "UNKNOWN",
};

/* ---------- The public-ledger bundle the proof chapter verifies ---------- */
export const bundleDir = join(repoRoot, "examples/public_ledger/university_source_bound");
export const bundle = JSON.parse(readFileSync(join(bundleDir, "manifest.json"), "utf8"));
