import { readdirSync, readFileSync, statSync } from "node:fs";
import { execFileSync } from "node:child_process";
import { join } from "node:path";
import { bundle, repoRoot } from "../data";
import { escape, planUrl, readmeUrl, repo } from "../layout";
import { chapterClose, chapterOpen, copy, embed, figure, grouped, icon, section, seg, status, type Chapter } from "../parts";
import museumRows from "../recorded/proof-museum-rows.json";

export const proof: Chapter = {
  id: "proof",
  number: "05",
  label: "Proof",
  short: "Proof",
  icon: "proof",
  colour: "#4ade80",
  title: "Check the books on an *air-gapped laptop*.",
  thesis:
    "Every entry and evidence record the journal commits goes into a Merkle accumulator, and the book signs checkpoints of its root. An outsider checks a whole report, a few records, or a witness quorum against that signature with `fa-verify`, a separate program with no dependencies, on a machine with no network.",
  blurb:
    "FrankenAccounting’s offline verifier, unchanged and compiled to WebAssembly, checks two real public-ledger evidence bundles, a five-record partial view and a witness quorum in the browser.",
  card: {
    figure: "partial",
    crop: ".pv-stage",
    steps: [{ wait: 600 }, { click: "[data-run]" }, { wait: 2400 }],
    headline: "Five of 103 records, *one signed root*.",
    line: "June 2024’s postings from a public Oklahoma ledger, each checked offline by the unchanged fa-verify.",
    facts: ["fa-verify, unchanged, in WebAssembly", "5 of 103 leaves · 3,030 bytes", "35 path hashes stand in for 98 records"],
  },
  sections: [
    ["accumulator", "The accumulator"],
    ["verifier", "fa-verify, in this tab"],
    ["partial", "Partial views"],
    ["grades", "What each check rests on"],
    ["witness", "Witnesses"],
    ["replay", "Same inputs, same bytes"],
  ],
};

/* ---------- Build-time facts about the verifier ---------- */
const rustLines = (dir: string): number =>
  readdirSync(dir).reduce((n, name) => {
    const path = join(dir, name);
    if (statSync(path).isDirectory()) return n + rustLines(path);
    return name.endsWith(".rs") ? n + readFileSync(path, "utf8").split("\n").length : n;
  }, 0);
const verifierLines = rustLines(join(repoRoot, "crates/fa-verify/src"));
const verifierTestLines = rustLines(join(repoRoot, "crates/fa-verify/tests"));
const verifierManifest = readFileSync(join(repoRoot, "crates/fa-verify/Cargo.toml"), "utf8");
// The verifier's own manifest declares no dependencies at all: keep the page's claim tied to it.
const noDependencies = !/^\[dependencies\][^[]*\S+\s*=/m.test(verifierManifest);

/** The commit the site, and so the verifier in the tab, was built from (read-only). */
const headCommit = execFileSync("git", ["-C", repoRoot, "rev-parse", "--short=10", "HEAD"], { encoding: "utf8" }).trim();

/* ---------- The two public-ledger bundles ---------- */
type BundleFile = { name: string; bytes: number; sha256: string; gzip_name: string; gzip_bytes: number; gzip_sha256: string };
const examples = join(repoRoot, "examples/public_ledger");
const museum = JSON.parse(readFileSync(join(examples, "museum_recovered_source_bound/manifest.json"), "utf8"));
// The page serves the museum's three gzip files from its own data directory: they must be the example's bytes.
for (const f of museum.files as BundleFile[]) {
  const ours = readFileSync(join(import.meta.dir, "../../static/data/proof/museum", f.gzip_name));
  const theirs = readFileSync(join(examples, "museum_recovered_source_bound", f.gzip_name));
  if (!ours.equals(theirs)) throw Error(`static/data/proof/museum/${f.gzip_name} differs from the example's file`);
}
interface Shelf {
  id: string;
  label: string;
  dir: string;
  m: any;
  checks: number;
  /** Where the page fetches each gzip file: a URL, or null for the build's own copy of the university bundle. */
  url: (gz: string) => string | null;
}
const shelf: Shelf[] = [
  { id: "university", label: "University · 91 checks", dir: "university_source_bound", m: bundle, checks: bundle.verification.fresh_decompression_recheck.checks_passed, url: () => null },
  { id: "museum", label: "Museum · 37 checks", dir: "museum_recovered_source_bound", m: museum, checks: museum.verification.checks_passed, url: (gz) => `/data/proof/museum/${gz}` },
];
const argsOf = (m: any) => [
  "report",
  "/data/report.fab",
  "--key",
  m.trusted_fixture_public_key as string,
  "--checkpoint",
  "/data/checkpoint.bin",
  "--receipt",
  "/data/report.receipt",
  "--expect",
  m.expected_certificate as string,
  "--json",
];
const what = (m: any): Record<string, string> => ({
  "report.fab": `The report bundle: ${m.report.canonical_records} canonical records, the book’s complete signed prefix, and ${m.report.native_input_count} native inputs, enough to recompute the report`,
  "checkpoint.bin": "The book’s signed checkpoint: a tree head over the journal accumulator",
  "report.receipt": "The signed production receipt that binds this bundle to its producer",
});
const TRUST: [key: string, label: string][] = [
  ["accounting", "Accounting"],
  ["key", "Key"],
  ["approvals", "Approvals"],
  ["document_review", "Document review"],
  ["contents", "Contents"],
];
const scope = (s: Shelf) => {
  const m = s.m;
  const src = m.source;
  return `<dl class="vf-scope${s.id === "university" ? "" : " off"}" data-scope="${s.id}">
<div><dt>Source</dt><dd>${escape(src.attribution)}: all ${grouped(src.published_rows)} published FY${src.fiscal_year} Q${src.quarter} rows for agency ${escape(src.agency)} (${escape(src.name)}), imported as ${grouped(src.monetary_legs)} monetary legs in ${src.native_entries} entries. The report selects ${escape(m.report.selected.join(", "))}, ${escape(m.report.dimension)} ${escape(m.report.dimension_value)}, known at sequence ${m.report.known_at}. <a class="txt" href="${src.catalog_url}">Catalog</a> · <a class="txt" href="${src.license_url}">CC BY</a> · <a class="txt" href="${repo}/tree/main/examples/public_ledger/${s.dir}">Example and README</a></dd></div>
${TRUST.filter(([k]) => m.trust_scope[k])
  .map(([k, label]) => `<div><dt>${label}</dt><dd>${escape(m.trust_scope[k])}</dd></div>`)
  .join("\n")}
<div><dt>Binding</dt><dd>${escape(src.binding_scope)}</dd></div>
<div><dt>Made with</dt><dd>Native binaries built from commit <code>${escape(m.build.engine_source_commit.slice(0, 10))}</code>, as the manifest records them. ${escape(m.build.scope)} Hosted workflow conclusion, kept as recorded: “${escape(m.build.workflow_conclusion)}”.</dd></div>
<div><dt>Run here</dt><dd>Not those binaries: fa-verify compiled to WebAssembly from the repository at commit <code>${escape(headCommit)}</code>, a later source, when this site was built.</dd></div>
</dl>`;
};
const pickLine = (s: Shelf) =>
  `${s.m.source.name}, Oklahoma agency ${s.m.source.agency} · FY${s.m.source.fiscal_year} Q${s.m.source.quarter} · ${grouped(s.m.compressed_bytes)} bytes compressed`;
const shelfData = Object.fromEntries(
  shelf.map((s) => [
    s.id,
    {
      args: argsOf(s.m),
      key: s.m.trusted_fixture_public_key,
      expect: s.m.expected_certificate,
      checks: s.checks,
      files: Object.fromEntries((s.m.files as BundleFile[]).map((f) => [f.name, { bytes: f.bytes, sha256: f.sha256, gzip: f.gzip_name, url: s.url(f.gzip_name) }])),
      what: what(s.m),
      line: pickLine(s),
    },
  ]),
);
const fileCards = (s: Shelf) =>
  (s.m.files as BundleFile[])
    .map(
      (f) =>
        `<div class="vf-file" data-file="${f.name}"><p class="vf-name"><b>${f.name}</b><span class="num" data-bytes>${grouped(f.bytes)} bytes</span></p><p class="vf-what" data-what>${escape(what(s.m)[f.name] ?? "")}</p><p class="vf-sha num" data-sha>SHA-256 ${f.sha256.slice(0, 16)}…</p></div>`,
    )
    .join("");
const cmdLine = (a: string[]) =>
  `<span class="c">$</span> fa-verify ${a.map((x) => (x.length > 40 ? `<span class="h" title="${x}">${x.slice(0, 12)}…${x.slice(-6)}</span>` : escape(x))).join(" ")}`;

/* ---------- The museum book, for the partial view ---------- */
// Account names from the published CSV the book was imported from (windows-1252, quoted).
const csv = new TextDecoder("windows-1252").decode(readFileSync(join(repoRoot, museum.source.fixture_path)));
const csvRows = csv.trim().split(/\r?\n/).map((line) => [...line.matchAll(/"((?:[^"]|"")*)"|([^,]+)/g)].map((m) => (m[1] ?? m[2] ?? "").replaceAll('""', '"')));
const header = csvRows[0]!;
const [ACCOUNT, ACCTDESCR] = [header.indexOf("ACCOUNT"), header.indexOf("ACCTDESCR")];
const accountNames = Object.fromEntries(csvRows.slice(1).map((r) => [r[ACCOUNT]!, r[ACCTDESCR]!]));
const codes = Object.fromEntries(
  Object.entries(museumRows.accounts as Record<string, { code: string }>).map(([vid, r]) => [vid, { code: r.code, name: accountNames[r.code] ?? "" }]),
);
const partialData = {
  key: museum.trusted_fixture_public_key,
  files: { fab: "/data/proof/museum/report.fab.gz", checkpoint: "/data/proof/museum/checkpoint.bin.gz" },
  codes,
};

/* ---------- The verifier's frozen vectors ---------- */
const fixtures = (name: string) =>
  Object.fromEntries(
    readFileSync(join(repoRoot, "crates/fa-verify/tests/fixtures", name), "utf8")
      .split("\n")
      .filter((l) => l.trim() && !l.startsWith("#"))
      .map((l) => l.split(" ") as [string, string]),
  );
const golden = fixtures("bundle_v1.txt");
const witnessKeys = fixtures("checkpoint_witness_v1.txt");
const advance = fixtures("checkpoint_witness_advance_v1.txt");
// Each data file the page serves must be exactly the pinned vector it is named after.
const same = (file: string, hex: string) => {
  const bytes = readFileSync(join(import.meta.dir, "../../static/data/proof", file));
  if (bytes.toString("hex") !== hex) throw Error(`static/data/proof/${file} is not the pinned vector`);
};
for (const [file, name] of [["entries", "bundle_entries"], ["account", "bundle_account"], ["prefix", "bundle_prefix"]]) same(`golden/${file}.fab`, golden[name!]!);
same("golden/prefix.receipt", golden.receipt!);
same("witness/initial.cp", witnessKeys.initial!);
for (const n of ["extended", "later_same_tree", "fork", "regression", "changed_state", "changed_index"]) same(`witness/${n.replaceAll("_", "-")}.cp`, advance[n]!);
for (const n of ["extend_proof", "later_same_tree_proof", "fork_proof", "regression_proof", "same_proof"])
  same(`witness/${n.replace("_proof", "").replaceAll("_", "-")}.proof`, advance[n]!);

const SCOPES: [id: string, label: string, grade: string, says: string][] = [
  ["entries", "Two named entries", "membership_only", "Leaves 3 and 4 are in the signed book, each with its record and documents. Nothing is said about what else the book holds."],
  ["account", "One account, every day", "scope_index_complete", "Every entry posting to rent (account 0x10) through sequence 7 is here, and no other. The premise, named in the output: the scope index as the checkpoint signs it."],
  ["prefix", "The whole prefix, with receipt", "seq_range_complete", "All five leaves in commit order, every record rebuilt from its payload, the cash balance refolded, and the producer’s signed receipt."],
];
const gradesData = {
  key: golden.public_key,
  scopes: Object.fromEntries(SCOPES.map(([id, label, grade, says]) => [id, { label, grade, says, url: `/data/proof/golden/${id}.fab` }])),
  receipt: "/data/proof/golden/prefix.receipt",
};

const CANDIDATES: [id: string, proof: string, label: string, says: string, seq: number, leaves: number][] = [
  ["extended", "extend", "Appends one leaf", "Sequence 9, two leaves: the pinned leaf, then 0xb2…", 9, 2],
  ["later-same-tree", "later-same-tree", "Later, nothing new", "Sequence 8, the same one leaf", 8, 1],
  ["fork", "fork", "A different history", "Sequence 10, two leaves under root 0xee…", 10, 2],
  ["regression", "regression", "A smaller tree", "Sequence 10, zero leaves", 10, 0],
  ["changed-state", "same", "Same sequence, new state", "Sequence 7, same root, a different state object", 7, 1],
  ["changed-index", "same", "Same sequence, new index", "Sequence 7, same root, a different scope index", 7, 1],
];
const witnessData = {
  book: "11".repeat(16),
  branch: "00".repeat(16),
  policy: "55".repeat(32),
  keys: { publisher: witnessKeys.publisher, witness_a: witnessKeys.witness_a, witness_b: witnessKeys.witness_b, witness_c: witnessKeys.witness_c, outsider: witnessKeys.outsider },
  pin: "/data/proof/witness/initial.cp",
  candidates: Object.fromEntries(CANDIDATES.map(([id, p, label, says, seq, leaves]) => [id, { label, says, seq, leaves, cp: `/data/proof/witness/${id}.cp`, proof: `/data/proof/witness/${p}.proof` }])),
};
const SIGNERS: [id: string, label: string, role: string][] = [
  ["publisher", "Publisher", "the book’s key"],
  ["witness_a", "Witness A", "configured"],
  ["witness_b", "Witness B", "configured"],
  ["witness_c", "Witness C", "configured"],
  ["outsider", "Outsider", "not in the policy"],
];
const LEDGER: [string, "today" | "target", string, string][] = [
  ["Signed checkpoints", "today", "The book signs each published checkpoint with its Ed25519 key (`TransparencyCheckpoint`).", "fa checkpoint create · Book::checkpoint_public_key"],
  ["Witness cosignatures", "today", "A witness cosigns with its own key after the book proves its history extends what that witness signed last; a second witness signs onto the first’s file.", "fa checkpoint witness · --onto"],
  ["Recipient quorum", "today", "The recipient names the publisher, the witness keys and N; unknown signers never count, and every configured signature present must verify.", "fa-verify witness · checkpoint --witness --quorum"],
  ["Continuity from a pin", "today", "Given a retained body digest and a consistency proof, refuse rollbacks, forks and two different bodies at one sequence.", "--previous · --expect-previous-body · --consistency"],
  ["Journaled witness policy and key rotation", "target", "WitnessPolicy and KeyRotation as records in the book itself, so a policy change is history too.", "fa-qtfd, the project’s issue for this work"],
];

/**
 * Corpus digests printed by a native build of the repository's `fa-gen` (release, macOS arm64), recorded
 * on 2026-11-24 with `fa-gen book --scenario <s> --seed <n> --scale <k> --json` for every scenario at
 * seeds 7 and 8 and scales 1 to 4. The replay and digest figures set the browser's digest beside the native one.
 */
const nativeDigests: Record<string, string> = {
  "ponzi/7/1": "f88853f63a9864a706e9befacf71262178656f86761998843f444a1efc21e6fb", "ponzi/7/2": "0c3ef7e7bc46cd54fd4cdc9c4d76ba9bfb0d1af9d0e0bbe8a6f91098ecdc16f3",
  "ponzi/7/3": "03b01d497cbde447ef628450c484176f5331cdc926e48ae80e78f6d92ad50304", "ponzi/7/4": "f90029a0512b08ee85f84cb6ab798fefb6281308d280cfbed3227b9f7537ba4b",
  "ponzi/8/1": "cebb447db4a3392e4b0aff2c51d7ca5980a5186493447837ef0a77fa070f0499", "ponzi/8/2": "8ee320f5a41c22c4c1800df5ce0e78cb7071b98bb2b34d41cba451ce07369165",
  "ponzi/8/3": "168598b3a415efacaa2b3090e9110df23e3669a994f8ebb94d56ee7380536377", "ponzi/8/4": "193c553d30fa222195e96af3ee7598ca36136cb85ea0ff70b59f2aed2525e6c2",
  "clean-retailer/7/1": "6de7e3a1766b11fde99e7ab8f709cc851386095abbc3f341dffb05b22add87fb", "clean-retailer/7/2": "d55cd17f9c79e29ee4d9bfbc2dae4c05aa1b38f6e96c84e2b875a29e6ee7a582",
  "clean-retailer/7/3": "66a7c837b58eabc33c1fd82aae2c44203ebd16ce9895826fc6fda14b4e4fbfa5", "clean-retailer/7/4": "4aa5b43174ccff34ce0319ef59b656b8297785a3a7cadc1342a912171c94e854",
  "clean-retailer/8/1": "f195c00057b640029c6b6d5d37adac43c4bc045c03dee8fa35b148c295bd268a", "clean-retailer/8/2": "d52770c3fa07754eb827b83dea658851def1be364f3370dfa736c309b5218a5d",
  "clean-retailer/8/3": "e29b0aef5643cc86f9b0eb6962a3fd80a510a85fbca381628d344f0a30717fab", "clean-retailer/8/4": "94dc6a27019bfcf78a4f29e0842855705666a84a908b095993d22f44bd951584",
  "channel-stuffing/7/1": "5c69c029362ee38f237225fc3c96049ca06dd3133025b3aa98b4947d84031479", "channel-stuffing/7/2": "a6e523af035c7a8359d5c3c694a6745c5e5bee84ef4dfcf2c68f0c8b1d1ec0b1",
  "channel-stuffing/7/3": "55b4812fcef2c746f17bbbf1a9464afde5a354aec23b992fcb834b8b3f9c20a1", "channel-stuffing/7/4": "c4fdcc7bacc0af6d7f1f589b134fa80b43c7fabf15a7acb090a6a992e3d4b09c",
  "channel-stuffing/8/1": "140c678ebf85200635e18e61782f44f0849f18185c35ed90c1df219f9c79bd14", "channel-stuffing/8/2": "0f9ed7fd42d6662090190eb5c35c4bbfa6d0281f8cc85e6ba8e5e9f6486d9d45",
  "channel-stuffing/8/3": "f43de38a7784d1a048754d5fcfb3fe38ae5ba1f6057ffd7e7f63e042cd2d230a", "channel-stuffing/8/4": "3ecf0d3cac08edcc4b25a48c2216a60874c62aeff9dc17719743bec3b5630a80",
  "kiting-bank/7/1": "13b7d212195e0b7d5e784d55ddc26f332acc56c243fe9c8c01485539e57db553", "kiting-bank/7/2": "3a40c04e262e51aa361a986c80030c2c86aa786e9c022d0e6d14a39230686c01",
  "kiting-bank/7/3": "033985c3ce79de91bea173479b7548ff962509311d687717a6464e929a398ad8", "kiting-bank/7/4": "ba50dbc321a4342bd2d64d7cfb2e7ae528501c60a935c107bda17ae0e49d6950",
  "kiting-bank/8/1": "300be6d42cee3f9849cf3edb6557d8dcfd28ccdea17e98796e16f6747ba503cd", "kiting-bank/8/2": "f10a7a291b6159df7ff20740b662af7d12ddea59a5fe0a8e81e6ca5af56e601a",
  "kiting-bank/8/3": "0210fb642ab2c665086957d4463f15ff42f389580de741f7c49f83f4a3500018", "kiting-bank/8/4": "fe8c19316fffd13e920d2cb7225a158827d34902b2dc8896fcb5710d05dfa6f6",
  "shell-network/7/1": "b29a891529e4b7971aeaa065505459f91a3c6e31d57041517ee4126e6e57e387", "shell-network/7/2": "2d6ee57d415ac118f7e6a5b58c83bceb10c10d251397eb30c4ee1e6985f50afd",
  "shell-network/7/3": "147a20eb03a43909d6c0931a57861964309f98b750ec39f63f2ac1a5ff5c8613", "shell-network/7/4": "42c8b66c0c101fe1878c35d6ba1bd617a7423640a70f56b267b99d03c459cd46",
  "shell-network/8/1": "1159011f091e93fa3d19604663503a7ea92e13258b24969ece07f42a50cfe27d", "shell-network/8/2": "b6169f9808d346a5341d82d15c9cfe0e09d928d3037e2242ebb3a20365382eeb",
  "shell-network/8/3": "1089ae9ab02ede4b0b3cbd89d1531c4a043771688139003bb3d284c8ab319390", "shell-network/8/4": "685ae4564ceb4cddedc2f5dd696caec9af17c68ae0eae41b4bea301ba961b5fc",
  "worldcom/7/1": "126ac7c760b9e7dab897d6d547133d9a0dc127a134ecbbe6b10da3c42607ff45", "worldcom/7/2": "771e6bab2b8569804b0ba410c785267f895669722ee036224cff4db37684d2c6",
  "worldcom/7/3": "c48f97eed1f1c1c63ade489e117cfcb5afbecaf00961ad49fd8c8ef25f0de3fb", "worldcom/7/4": "1fcd62a211394d6777a498382e17b0b4d59b07e68545099cf688c603478295b8",
  "worldcom/8/1": "7e6b29e0f12e942a9443c334975878667a221a5eb30d712d353829e09edb99b0", "worldcom/8/2": "a954a672e167f3082e931a98f176d6684a995197c1a50fffa21301d8af590921",
  "worldcom/8/3": "4ab3264d5d8fe9ab66d7d2f2060de40bef3c8d06af504254004a52c422e9a630", "worldcom/8/4": "295d4f8931c132f6028d1c18e1ba2179c56a71a079efe84c7352160c183b004a",
  "ghost-payroll/7/1": "d817b566eeffef08667d810af57566e86b62803865594440870b37b5bb10f56c", "ghost-payroll/7/2": "5a5c9059b69626571695cb3251728a88b050eb84cd4326e723c1d78dce5d0289",
  "ghost-payroll/7/3": "6a50af7948fb755c51f8467828e0a91bc8a55f4c898eff5217ec10dc668bdd04", "ghost-payroll/7/4": "dfabf640e377a9ad7c2d2718660e24208c325efdcb2781fd3e58c70d87d23d98",
  "ghost-payroll/8/1": "4a946c3a3e1aadd60ccf6b6e92b7411db914bd78b80b37ea2a6da0ca92501fa7", "ghost-payroll/8/2": "e2226c589b49e32e0836cadc7be3390ecfc1c2865c5533527f223e118b1976b1",
  "ghost-payroll/8/3": "2b983e6c02c1660e0a977309129d0230247b013577eed4a0ec39b4ea10ad4dfe", "ghost-payroll/8/4": "c7de49f6f2fc2ea9b9484a663acd8899e5bbbdc861f29903f69dfe7fd619d38a",
};

const scenarios: [string, string][] = [
  ["ponzi", "Cohort Ponzi scheme"],
  ["clean-retailer", "Clean retailer (control)"],
  ["channel-stuffing", "Channel stuffing"],
  ["kiting-bank", "Check kiting"],
  ["shell-network", "Shell network"],
  ["worldcom", "Line-cost capitalization"],
  ["ghost-payroll", "Ghost payroll"],
];
const machine = (side: "a" | "b", label: string) =>
  `<div class="rp-side" data-side="${side}"><div class="rp-top"><p class="micro">${label}</p><span class="rp-ms" data-ms></span></div>
<div class="rp-inputs"><label class="field"><span>Scenario</span><select data-scenario>${scenarios.map(([v, t]) => `<option value="${v}">${escape(t)}</option>`).join("")}</select></label><label class="field rp-seed"><span>Seed</span><input data-seed inputmode="numeric" value="7" spellcheck="false"></label>${seg(
    `scale-${side}`,
    "Scale",
    [
      ["1", "×1"],
      ["2", "×2"],
      ["3", "×3"],
      ["4", "×4"],
    ],
    "1",
  )}</div>
<svg class="rp-strip" data-strip viewBox="0 0 400 96" preserveAspectRatio="none" aria-hidden="true"></svg>
<div class="rp-facts" data-facts></div>
<div class="rp-digest" data-digest aria-label="Corpus digest"></div></div>`;

const u = shelf[0]!;
export const renderProof = () =>
  chapterOpen(proof) +
  section({
    id: "accumulator",
    eyebrow: "The accumulator",
    title: "Every record, *committed to one root*.",
    kicker:
      "The Notary appends each committed entry and evidence record to a Merkle accumulator in commit order: the Certificate Transparency tree shape, with BLAKE3 and FrankenAccounting’s own domain separation. One 32-byte root commits to the whole journal, and the book signs checkpoints of it. An inclusion proof shows that one record is under a root, using a handful of hashes. A consistency proof shows that a later root only appended to an earlier one. Rewrite one old entry and every root above it changes.",
    more: ["The Notary in the plan", planUrl],
    body: figure({
      name: "accumulator",
      todo: "Append entries and publish a checkpoint. Then try to rewrite history.",
      kind: "live",
      source: ["tree"],
      room: [920, 700, 640],
      body: `<div class="acc">
<div class="acc-bar"><div class="btnrow"><button type="button" class="btn sm go" data-act="append">+ Append an entry</button><button type="button" class="btn sm" data-act="publish">${icon("lock")}Publish a checkpoint</button><button type="button" class="btn sm danger" data-act="rewrite">Rewrite entry #4</button><button type="button" class="btn sm" data-act="reset">${icon("redo")}Start over</button></div><p class="acc-root" data-root></p></div>
<div class="acc-stage"><svg class="acc-tree" data-tree role="img" aria-label="The Merkle tree over the journal entries"></svg></div>
<div class="acc-panels"><div><p class="micro">Inclusion proof · select an entry in the tree</p><div class="well acc-proof" data-proof aria-live="polite"></div></div><div><p class="micro">Published checkpoints · each checked against today’s log</p><ol class="acc-cps" data-cps></ol></div></div>
<ol class="acc-legend legend"><li class="k-leaf">Entry leaf</li><li class="k-path">Path to the root</li><li class="k-sib">Proof hashes</li><li class="k-bad">Changed since the checkpoint</li></ol>
</div>`,
      note: "Every hash and every verdict comes from fa-verify’s own tree module compiled to WebAssembly: `leaf_hash` and `root_of` build the tree, `root_from_inclusion` rebuilds an inclusion path against the root a checkpoint published, and `consistent` decides whether each published root is a prefix of today’s log (RFC 6962, revised as RFC 9162). Here a leaf hashes one line of text; in a book it hashes the canonical envelope of a committed record, and a published checkpoint also carries the book’s Ed25519 signature, which this figure leaves out. The witness figure below checks real signatures.",
    }),
  }) +
  section({
    id: "verifier",
    eyebrow: "fa-verify, in this tab",
    title: "Recompute a real report *from its records*.",
    kicker: `\`fa-verify\` is a separate binary${noDependencies ? " with no dependencies outside Rust’s standard library" : ""}: its own BLAKE3, SHA-512 and Ed25519, in ${grouped(verifierLines)} lines of Rust with its unit tests, plus ${grouped(verifierTestLines)} lines of integration tests. It shares no code with the engine that wrote the bundle, only the published formats. Below, the unchanged binary compiled to WebAssembly checks one of two real evidence bundles built from the State of Oklahoma’s published general ledger. It verifies the signed checkpoint, rebuilds every record and recomputes each trial-balance row before it compares the certificate. The files stay in this tab.`,
    more: ["Reproduce it from the README", readmeUrl.replace("#readme", "#authentic-public-ledger-replay")],
    body: figure({
      name: "verifier",
      todo: "Pick a bundle and run the real verifier. Then flip one bit and run it again.",
      kind: "live",
      source: ["verify"],
      room: [2700, 960, 880],
      body: `<div class="vf">
<div class="vf-pick">${seg(
        "bundle",
        "Evidence bundle",
        shelf.map((s) => [s.id, s.label]),
        u.id,
      )}<p class="vf-pickline" data-pickline>${escape(pickLine(u))}</p></div>
<div class="vf-files" data-files>${fileCards(u)}</div>
<pre class="vf-cmd"><code data-cmd>${cmdLine(argsOf(u.m))}</code></pre>
<div class="vf-go"><button type="button" class="btn go" data-run>${icon("check")}Run fa-verify</button><span class="vf-cost" data-cost></span></div>
<div class="vf-main"><div class="vf-gridwrap"><div class="vf-grid" data-grid aria-label="The verifier's checks, in order"></div><p class="vf-hint" data-kinds></p></div><div class="vf-result"><div class="vf-verdict" data-verdict aria-live="polite"><p class="micro">Verdict</p><p class="vf-big">Not run yet</p></div><pre class="well vf-detail" data-detail>Select a check to see what it recomputed.</pre></div></div>
<div class="vf-tamper"><p class="micro">Tamper with one input</p><div class="vf-tamper-row">${seg(
        "target",
        "What to change",
        [
          ["report.fab", "report.fab"],
          ["checkpoint.bin", "checkpoint.bin"],
          ["report.receipt", "report.receipt"],
          ["key", "Trusted key"],
          ["expect", "Expected certificate"],
        ],
        "report.fab",
      )}<label class="range" data-range="offset"><span><b>Byte to flip</b><output>136,911</output></span><input type="range" aria-label="Byte to flip" min="0" max="273821" step="1" value="136911" style="--p:50%"></label><button type="button" class="btn danger" data-tamper>Flip one bit and verify</button></div></div>
${shelf.map(scope).join("\n")}
${embed("shelf", shelfData)}
</div>`,
      note: `The files are the gzip files in [examples/public_ledger](${repo}/tree/main/examples/public_ledger), decompressed here and checked against each manifest’s SHA-256 before use. The arguments are each example’s documented command. On the first failing check the verifier stops and exits 8. Its own run takes a few tens of milliseconds; the grid replays its checks in order so they can be read. Both books are signed with test keys, and each manifest keeps every caveat, including the one failed object test in the hosted workflow that built the binaries.`,
    }),
  }) +
  section({
    id: "partial",
    eyebrow: "Partial views",
    title: "Hand an examiner *five records* and nothing else.",
    kicker:
      "An examiner, an auditor or a counterparty often needs a few records and proof that they belong to the book the company signed, without the rest of it. Each leaf travels with its audit path: the sibling hashes from the leaf up to the root, which stand in for every record the examiner does not get. With the signed checkpoint, that is enough. Below is the museum bundle from the figure above: a book built from the published FY2024 Q4 ledger rows of the J. M. Davis Arms & Historical Museum, 103 leaves in all, 37 of them journal entries and 66 evidence records. Choose what to hand over. The engine cuts one inclusion-proof file per leaf, and the unchanged `fa-verify` checks each file against the signed root.",
    more: ["Portable proofs in the README", readmeUrl.replace("#readme", "#portable-proofs-and-the-offline-verifier")],
    body: figure({
      name: "partial",
      todo: "Pick records to hand over, then check each file the way the examiner would.",
      kind: "live",
      source: ["tree", "verify"],
      room: [1950, 940, 860],
      body: `<div class="pv">
<div class="pv-bar">${seg(
        "pick",
        "What to hand over",
        [
          ["june", "June 2024 postings"],
          ["sales", "Merchandise sales, 474135"],
          ["payroll", "Employer FICA, 513110"],
          ["own", "My own pick"],
        ],
        "june",
      )}<p class="pv-hint" data-hint>Or select leaves in the tree.</p></div>
<div class="pv-stage"><svg class="pv-tree" data-tree role="img" aria-label="The museum book's 103 leaves under its signed root"></svg></div>
<div class="pv-nums" data-nums></div>
<div class="pv-panels"><div class="pv-sent"><p class="micro">What the examiner receives</p><ol class="pv-files" data-files></ol></div><div class="pv-check"><div class="btnrow"><button type="button" class="btn go" data-run>${icon("check")}Check every file with fa-verify</button><button type="button" class="toggle" data-toggle="alter" aria-pressed="false"><i></i>Alter one record in transit</button></div><pre class="vf-cmd pv-cmd"><code data-cmd></code></pre><div class="pv-results" data-results aria-live="polite"></div></div></div>
<ol class="legend pv-legend" data-legend></ol>
${embed("partial", partialData)}
</div>`,
      note: `The page finds the complete prefix proof inside \`report.fab\` by its format tag. The engine’s \`proof.view\` op checks the checkpoint’s signature, checks all 103 leaves against the signed root with \`verify_prefix\`, and writes each file in the \`fa:acc-inclusion-proof:v1\` format with fa-verify’s own codec and tree code; the page only draws the tree’s shape. Inclusion proves membership and nothing more: these leaves are in the signed book, and the files cannot show that they are all the leaves for an account or a month. The next figure shows the bundle scopes that can. The report in this bundle is filtered to department ${museum.report.dimension_value}, so fa-verify prints account codes for that department’s ${Object.keys(codes).length} accounts, and the names come from the published CSV. The other ${museum.source.account_count - Object.keys(codes).length} accounts appear here by their internal ID. Leaf numbers are fa-verify’s accumulator indexes, which count from 0, as its proof files and reports do.`,
    }),
  }) +
  section({
    id: "grades",
    eyebrow: "What each check rests on",
    title: "Three ways to hand over part of a book, *and what each one proves*.",
    kicker:
      "An evidence bundle (`.fab`) names its scope, and the scope fixes what a recipient may conclude: membership only, complete for one account against the signed scope index, or complete for the whole prefix. `fa-verify bundle` grades every predicate on its own: pass, fail, or unrun when something it rests on failed, so nothing downstream of a failure is reported as passed. The library keeps no bundle-wide success bit; the command says `verified` and exits 0 only when every check passes. The graph is that code’s dependency structure, colored by a live run over fa-verify’s own pinned test bundles: a synthetic five-leaf journal with two documents.",
    more: ["Evidence bundles in the plan", planUrl],
    body: figure({
      name: "grades",
      todo: "Choose a scope, run the verifier, then flip one bit in one named part of the bundle.",
      kind: "live",
      source: ["verify"],
      room: [1360, 900, 800],
      body: `<div class="gr">
<div class="gr-bar">${seg(
        "scope",
        "Bundle scope",
        SCOPES.map(([id, label]) => [id, label]),
        "entries",
      )}<p class="gr-grade" data-grade></p></div>
<div class="gr-main"><div class="gr-stage"><svg class="gr-graph" data-graph role="img" aria-label="Each predicate fa-verify grades, and the ones it rests on"></svg></div><div class="gr-side"><div class="gr-book" data-book aria-label="The five-leaf journal and what this bundle carries"></div><div class="gr-verdict" data-verdict aria-live="polite"></div><pre class="well gr-detail" data-detail>Select a check in the graph.</pre></div></div>
<div class="gr-tamper"><label class="field"><span>Part of the bundle</span><select data-part></select></label><button type="button" class="btn danger" data-tamper>Flip one bit and verify</button><button type="button" class="btn sm" data-reset>${icon("redo")}As produced</button><p class="gr-says" data-says></p></div>
<ol class="legend gr-legend"><li class="k-ok">Pass</li><li class="k-bad">Fail</li><li class="k-unrun">Unrun: a premise failed</li><li class="k-input">What you supply</li></ol>
${embed("grades", gradesData)}
</div>`,
      note: "The bundles and the receipt are `bundle_v1.txt` from fa-verify’s tests, pinned byte for byte (the build checks them), with the public key of seed 0x11 × 32. The parts menu comes from the engine’s `proof.layout` op, which walks the bundle format as `fa_verify::bundle` documents it; every grade comes from the unchanged binary. Two documents (an invoice and a lease) hang off leaf 4; the account bundle carries their stubs without their bytes, and their commitments still verify. Leaf numbers are fa-verify’s own indexes, which count from 0.",
    }),
  }) +
  section({
    id: "witness",
    eyebrow: "Witnesses",
    title: "Cosigned checkpoints, *checked against your own pin*.",
    kicker:
      "A signature shows who signed a checkpoint. It does not show that the history behind it was kept: a publisher can sign two different histories. FrankenAccounting adds witnesses, and the recipient decides the policy: the publisher’s key, which witness keys count and how many must sign. `fa-verify witness` checks that policy offline and, given a body digest the recipient kept from an earlier checkpoint, checks that the new one extends it. The vectors here are the verifier’s own frozen test vectors, signed with development-only keys over synthetic roots, and every candidate carries five valid signatures, the forks included.",
    more: ["Witnesses in the README", readmeUrl.replace("#readme", "#portable-proofs-and-the-offline-verifier")],
    body: figure({
      name: "witness",
      todo: "Choose who signed and how many witnesses you require. Then test six candidates against your pin.",
      kind: "live",
      source: ["verify", "tree"],
      room: [3150, 980, 860],
      body: `<div class="wtn">
<div class="wtn-top"><div class="wtn-cp"><p class="micro">The checkpoint · sequence 7 · one leaf · book 0x11…</p><div class="wtn-signers" data-signers>${SIGNERS.map(
        ([id, label, role]) =>
          `<button type="button" class="wtn-signer" data-signer="${id}" aria-pressed="true"><b>${label}</b><span>${role}</span><i data-mark></i></button>`,
      ).join("")}</div><div class="wtn-row"><span class="micro">Witnesses required</span>${seg(
        "quorum",
        "Witnesses required",
        [
          ["1", "1 of 3"],
          ["2", "2 of 3"],
          ["3", "3 of 3"],
        ],
        "2",
      )}<button type="button" class="toggle" data-toggle="forge" aria-pressed="false"><i></i>Corrupt witness B’s signature</button></div></div>
<div class="wtn-out"><div class="wtn-verdict" data-verdict aria-live="polite"></div><ol class="wtn-checks" data-checks></ol></div></div>
<div class="wtn-pin"><p class="micro">Continuity · you kept body digest <code data-pinbody>627ff477…</code> from the checkpoint above</p><div class="wtn-line" data-line></div><div class="wtn-cands" data-cands>${CANDIDATES.map(
        ([id, , label, says]) => `<button type="button" class="wtn-cand" data-cand="${id}"><b>${escape(label)}</b><span>${escape(says)}</span><em data-res>Not checked</em></button>`,
      ).join("")}</div><pre class="vf-cmd wtn-cmd"><code data-cmd></code></pre></div>
<div class="wtn-ledger"><p class="micro">What runs today, and what is still target</p><ol>${LEDGER.map(
        ([what, s, text, where]) => `<li><div class="wtn-lh"><b>${escape(what)}</b>${status(s, s === "today" ? "Today" : "Target")}</div><p>${copy(text)}</p><code>${escape(where)}</code></li>`,
      ).join("")}</ol></div>
${embed("witness", witnessData)}
</div>`,
      note: "The vectors are `checkpoint_witness_v1.txt` and `checkpoint_witness_advance_v1.txt` from fa-verify’s tests, encoded and signed independently with Python’s `cryptography` Ed25519 over development-only seeds; the build checks the page’s copies byte for byte. Dropping a signer removes its row with the engine’s `proof.cosign` op; the rows sit outside the signed body, so the others stay valid and nothing is re-signed. Every verdict is the unchanged binary’s. Its report lists what it does not establish: global freshness, policy registration, witness authorization, key validity intervals, key rotation, organizational independence, index derivation, accounting truth and durable pin storage.",
    }),
  }) +
  section({
    id: "replay",
    eyebrow: "Same inputs, same bytes",
    title: "Run it twice. *Get the same books.*",
    kicker:
      "A certified report in FrankenAccounting can be re-executed with `fa replay`, which reproduces its rows byte for byte. The labeled scenario books that calibrate the forensic procedures follow the same rule: a scenario, a seed and a scale fix every entry, party and planted anomaly, and one BLAKE3 corpus digest covers all of it. Each side below starts a fresh copy of the engine. Same inputs give the same 64 hex digits. Change one input and the digest changes.",
    more: ["Replay in the README", readmeUrl.replace("#readme", "#try-it-today")],
    body:
      figure({
        name: "replay",
        todo: "Generate the same book on two engines. Then change one input.",
        kind: "live",
        source: ["gen"],
        room: [1480, 640, 560],
        body: `<div class="rp">${machine("a", "Engine A · a fresh instance")}<div class="rp-mid"><button type="button" class="btn go" data-run>${icon("redo")}Generate both</button><p class="rp-verdict" data-verdict aria-live="polite"></p></div>${machine("b", "Engine B · another fresh instance")}</div>
<ol class="legend rp-legend"><li class="k-ok">An entry, by date, its height the log of its amount</li><li class="k-coral">An entry behind a planted anomaly</li><li class="k-diff">A digest digit that differs from the other engine</li></ol>
<div class="rp-cli"><p class="micro">The same corpus from the repository’s test generator, natively</p><p><code class="k" data-cli>fa-gen book --scenario ponzi --seed 7 --scale 1 --json</code></p><p class="rp-native" data-native></p></div>
${embed("native-digests", nativeDigests)}`,
        note: "Both sides run `fa-gen`’s `generate` inside fa-web.wasm; each run instantiates the module from scratch, so nothing is shared between them but the inputs. The digest covers the chart, parties, entries, legs, dates and the planted-fact labels. `fa-gen`’s tests assert that each scenario at seed 7 is identical run to run and that seed 8 differs.",
      }) +
      figure({
        name: "digests",
        todo: "Generate all 56 books in this tab and compare each digest with the native build’s.",
        kind: "live",
        source: ["gen"],
        room: [440, 620, 560],
        body: `<div class="dg">
<div class="dg-bar"><button type="button" class="btn go" data-run>${icon("check")}Generate 56 books</button><p class="dg-sum" data-sum aria-live="polite"><b>56</b> books · native digests recorded, browser digests not yet computed</p></div>
<div class="dg-grid" data-grid></div>
<ol class="legend dg-legend"><li class="k-native">Native digest, macOS arm64</li><li class="k-wasm">This tab’s digest, WebAssembly</li></ol>
${embed("digests", { native: nativeDigests, scenarios })}
</div>`,
        note: "Each cell is one book: a scenario, a seed (7 or 8) and a scale (×1 to ×4). Its two stripes are the native digest and this tab’s: 32 bands each, one per byte, colored by the byte’s value, so equal stripes mean equal digests. The page compares all 64 hex digits, not the colors. The native digests come from a release build of `fa-gen` on macOS arm64, recorded on 2026-11-24 with `fa-gen book --scenario <s> --seed <n> --scale <k> --json`. The engine’s `proof.digests` op runs `fa-gen`’s `generate` for all 56 books in one call and returns only the digests and sizes.",
      }),
  }) +
  chapterClose;
