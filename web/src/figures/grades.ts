/**
 * What each of fa-verify's bundle predicates rests on. The unchanged verifier grades three pinned test
 * bundles (Entries, Account and Prefix scope); the graph is the dependency structure of
 * `fa_verify::bundle::verify_bundle`, colored by the grades of the live run. The parts menu comes
 * from the engine's `proof.layout` op, so a flipped bit lands inside one named part of the bundle.
 */
import { call, verify } from "../client/engine";
import { $, embedded, esc, seen, seg } from "./lib";
import { fetchBytes, hexOf, pretty } from "./_proof-util";

interface Check {
  check: string;
  scope: string;
  result: string;
  detail: Record<string, any>;
  reason: string | null;
}
interface Scope {
  label: string;
  grade: string;
  says: string;
  url: string;
}
interface Data {
  key: string;
  scopes: Record<string, Scope>;
  receipt: string;
}
interface Part {
  name: string;
  start: number;
  end: number;
}

/** What each predicate recomputes, read from fa_verify::bundle. */
const WHAT: Record<string, string> = {
  key: "Supplied by you, from somewhere other than the bundle: the book’s checkpoint public key.",
  fab: "The bundle file as received.",
  rcpt: "The detached production receipt, as received.",
  bundle: "Decodes the bundle: its format string and version (1.0, 1.1 or 1.2), the manifest and every section. Computes the bundle digest, BLAKE3(\"fa:bundle:v1\" ‖ bytes), which the receipt signs. If the bundle does not decode, nothing else runs.",
  checkpoint: "Checks the Ed25519 signature over the checkpoint’s body digest under the key you supplied. A signer you did not name is reported, not judged.",
  manifest: "The manifest’s book, branch, sequence and leaf count are the checkpoint’s; it names this checkpoint; its completeness claim is the only one its scope admits; and manifest_md is exactly the text the manifest generates.",
  membership_only: "Each listed envelope, with its audit path, hashes to the signed root at its index. Membership only: nothing about the leaves not listed.",
  scope_index_complete: "The scope proof shows which leaves the signed scope index lists for this account and day range, and that there are no others. Premise: the index as the checkpoint signs it, not recomputed from the journal.",
  seq_range_complete: "Every leaf of the prefix, in commit order, hashes to the signed root, so the set is complete through the checkpoint’s sequence.",
  entries: "The bundle carries an entry for exactly the in-scope leaves: none omitted, none padded.",
  record: "Recomputes the record digest from the payload bytes and rebuilds the envelope’s selection fields (accounts, units, effective day) from them. An envelope that disagrees with its own record is refused.",
  closure: "Every document the entry’s evidence list cites has exactly one stub in the bundle, and every stub is cited.",
  public_commitment: "The stub’s kind, length and chunk root hash to its document commitment. When the bytes are included, they must rebuild that chunk root and length.",
  recomputation: "Refolds the posted debits and credits of one account and unit from the prefix’s entries under fa:register-fold:v2 and compares them with the claimed balance.",
  production_receipt: "Checks the receipt’s Ed25519 signature over the bundle digest, the producer, the sequence it was produced at and the capability it used.",
};

interface Node {
  id: string;
  label: string;
  sub: string;
  deps: string[];
  input?: boolean;
  check?: Check;
  layer: number;
  x: number;
  y: number;
}

const idOf = (c: Check) => {
  const s = String(c.detail?.subject ?? "");
  const leaf = s.match(/^leaf (\d+)$/)?.[1];
  if (c.check === "record" || c.check === "closure") return `${c.check}:${leaf ?? s}`;
  if (c.check === "public_commitment") return `doc:${s.match(/document ([0-9a-f]{8})/)?.[1] ?? s}`;
  if (c.check === "recomputation") return `bal:${s.match(/^balance (\d+)/)?.[1] ?? "0"}`;
  return c.check;
};
const depsOf = (c: Check, receipt: boolean): string[] => {
  switch (c.check) {
    case "bundle":
      return ["fab"];
    case "checkpoint":
      return ["bundle", "key"];
    case "manifest":
    case "completeness":
      return ["checkpoint"];
    case "entries":
      return ["completeness"];
    case "record":
      return ["completeness"];
    case "closure":
      return [`record:${String(c.detail?.subject).replace("leaf ", "")}`];
    case "public_commitment":
      return ["bundle"];
    case "recomputation":
      return ["checkpoint"];
    case "production_receipt":
      return receipt ? ["bundle", "key", "rcpt"] : ["bundle", "key"];
    default:
      return ["checkpoint"];
  }
};
const labelOf = (c: Check): [string, string] => {
  const s = String(c.detail?.subject ?? "");
  switch (c.check) {
    case "record":
      return ["record", s];
    case "closure":
      return ["closure", s];
    case "public_commitment": {
      const m = s.match(/document ([0-9a-f]{6})[0-9a-f]* of leaf (\d+) \((.+)\)/);
      return m ? [`doc ${m[1]}…`, `leaf ${m[2]} · ${m[3] === "included" ? "with bytes" : "stub only"}`] : ["document", s];
    }
    case "recomputation":
      return ["balance", "refolded"];
    case "production_receipt":
      return ["receipt", "signature"];
    case "completeness":
      return ["completeness", c.scope];
    default:
      return [c.check, c.scope];
  }
};

const W = 900;
const NW = 140;
const NH = 42;
const GAP = 20;

export default async function (root: HTMLElement) {
  const data = embedded<Data>(root, "grades");
  const svg = $<SVGSVGElement>(root, "[data-graph]");
  const gradeEl = $(root, "[data-grade]");
  const book = $(root, "[data-book]");
  const verdictEl = $(root, "[data-verdict]");
  const detail = $(root, "[data-detail]");
  const partSel = $<HTMLSelectElement>(root, "[data-part]");
  const tamperBtn = $<HTMLButtonElement>(root, "[data-tamper]");
  const resetBtn = $<HTMLButtonElement>(root, "[data-reset]");
  const saysEl = $(root, "[data-says]");

  const files = new Map<string, Uint8Array>();
  const parts = new Map<string, Part[]>();
  const shape = new Map<string, Check[]>();
  let scope = "entries";
  let nodes: Node[] = [];
  let selected = "completeness";
  let running = false;
  let token = 0;

  const bytes = async (url: string) => {
    if (!files.has(url)) files.set(url, await fetchBytes(url));
    return files.get(url)!;
  };

  const build = (baseline: Check[], live: Check[] | null) => {
    const receipt = scope === "prefix";
    const byId = new Map((live ?? []).map((c) => [idOf(c), c]));
    const list: Node[] = [
      { id: "key", label: "trusted key", sub: "you supply it", deps: [], input: true, layer: 0, x: 0, y: 0 },
      { id: "fab", label: `${scope}.fab`, sub: "as received", deps: [], input: true, layer: 0, x: 0, y: 0 },
      ...(receipt ? [{ id: "rcpt", label: "prefix.receipt", sub: "as received", deps: [], input: true, layer: 0, x: 0, y: 0 }] : []),
    ];
    for (const c of baseline) {
      const [label, sub] = labelOf(c);
      list.push({ id: idOf(c), label, sub, deps: depsOf(c, receipt), check: byId.get(idOf(c)), layer: 0, x: 0, y: 0 });
    }
    // Layers by longest dependency chain; rows in order of appearance.
    const at = new Map(list.map((n) => [n.id, n]));
    const layer = (n: Node): number => (n.deps.length ? 1 + Math.max(...n.deps.map((d) => (at.get(d) ? layer(at.get(d)!) : 0))) : 0);
    for (const n of list) n.layer = layer(n);
    const layers = Math.max(...list.map((n) => n.layer)) + 1;
    const rows = Math.max(...Array.from({ length: layers }, (_, l) => list.filter((n) => n.layer === l).length));
    const H = Math.max(300, rows * (NH + GAP) + 40);
    for (let l = 0; l < layers; l++) {
      const col = list.filter((n) => n.layer === l);
      col.forEach((n, i) => {
        n.x = 20 + NW / 2 + (l * (W - 40 - NW)) / Math.max(1, layers - 1);
        n.y = H / 2 + (i - (col.length - 1) / 2) * (NH + GAP);
      });
    }
    nodes = list;
    return H;
  };

  const state = (n: Node, live: boolean) => {
    if (n.input) return "input";
    if (!live) return "idle";
    if (!n.check) return "unrun";
    return n.check.result === "pass" ? "pass" : n.check.result === "fail" ? "fail" : "unrun";
  };

  const draw = (live: Check[] | null) => {
    const base = shape.get(scope);
    if (!base) return;
    const H = build(base, live);
    const at = new Map(nodes.map((n) => [n.id, n]));
    let edges = "";
    for (const n of nodes) {
      for (const d of n.deps) {
        const p = at.get(d);
        if (!p) continue;
        const from = state(p, !!live);
        const to = state(n, !!live);
        const cls = to === "unrun" ? "unrun" : from === "fail" ? "fail" : to === "fail" ? "fail" : live ? "pass" : "";
        const x1 = p.x + NW / 2;
        const x2 = n.x - NW / 2;
        const mx = (x1 + x2) / 2;
        edges += `<path class="ge ${cls}" d="M${x1} ${p.y} C ${mx} ${p.y}, ${mx} ${n.y}, ${x2} ${n.y}"/>`;
      }
    }
    const boxes = nodes
      .map((n) => {
        const s = state(n, !!live);
        const mark = s === "pass" ? "✓" : s === "fail" ? "✗" : s === "unrun" ? "–" : "";
        return `<g class="gn ${s}${n.id === selected ? " sel" : ""}" data-id="${esc(n.id)}" tabindex="0" role="button" aria-label="${esc(`${n.label} ${n.sub}: ${s}`)}"><rect x="${n.x - NW / 2}" y="${n.y - NH / 2}" width="${NW}" height="${NH}" rx="9"/><text class="t1" x="${n.x - NW / 2 + 12}" y="${n.y - 3}">${esc(n.label)}</text><text class="t2" x="${n.x - NW / 2 + 12}" y="${n.y + 12}">${esc(n.sub.length > 17 ? `${n.sub.slice(0, 16)}…` : n.sub)}</text>${mark ? `<text class="mk" x="${n.x + NW / 2 - 14}" y="${n.y + 5}">${mark}</text>` : ""}</g>`;
      })
      .join("");
    svg.setAttribute("viewBox", `0 0 ${W} ${H}`);
    svg.innerHTML = `<g>${edges}</g>${boxes}`;
  };

  const show = (id: string) => {
    selected = id;
    const n = nodes.find((x) => x.id === id);
    if (!n) return;
    for (const g of svg.querySelectorAll<SVGGElement>("[data-id]")) g.classList.toggle("sel", g.dataset.id === id);
    const what = n.id === "completeness" ? WHAT[data.scopes[scope]!.grade] : WHAT[n.check?.check ?? n.id] ?? "";
    const why = n.check?.reason ? `\n<span class="c">// ${esc(n.check.reason)}</span>` : "";
    detail.innerHTML = `<span class="c">// ${esc(what ?? "")}</span>${why}${n.check ? `\n${pretty(n.check)}` : n.input ? "" : `\n<span class="c">// Not in this run’s report: a step it rests on did not complete.</span>`}`;
  };
  svg.addEventListener("click", (e) => {
    const g = (e.target as Element).closest<SVGGElement>("[data-id]");
    if (g) show(g.dataset.id!);
  });
  svg.addEventListener("keydown", (e) => {
    const g = (e.target as Element).closest<SVGGElement>("[data-id]");
    if (g && (e.key === "Enter" || e.key === " ")) {
      e.preventDefault();
      show(g.dataset.id!);
    }
  });

  /** The five-leaf journal and what this scope's bundle carries of it. */
  const drawBook = (checks: Check[]) => {
    const head = checks.find((c) => c.check === "bundle")?.detail ?? {};
    const n = Number(head.leaf_count ?? 5);
    const carried = new Set(checks.filter((c) => c.check === "record").map((c) => Number(String(c.detail.subject).replace("leaf ", ""))));
    const docs = checks.filter((c) => c.check === "public_commitment");
    const inline = docs.some((c) => String(c.detail.subject).includes("(included)"));
    const covered = (i: number) => (carried.has(i) ? "in" : scope === "entries" ? "out" : "none");
    const word = { in: "carried", none: "excluded by the index", out: "not covered" } as const;
    book.innerHTML = `<p class="micro">The book · ${n} leaves through sequence ${head.through_seq ?? 7}</p><ol>${Array.from({ length: n }, (_, i) => {
      const c = covered(i);
      return `<li class="${c}"><b>${i}</b><span>${word[c]}</span>${i === 4 && docs.length ? `<em>${docs.length} docs · ${inline ? "bytes" : "stubs"}</em>` : ""}</li>`;
    }).join("")}</ol>`;
  };

  const run = async (label: string, mutate?: { part?: Part; receipt?: boolean }) => {
    if (running) return;
    running = true;
    tamperBtn.disabled = resetBtn.disabled = true;
    const mine = ++token;
    const s = data.scopes[scope]!;
    try {
      const fab = (await bytes(s.url)).slice();
      const rc = (await bytes(data.receipt)).slice();
      if (mutate?.part) fab[(mutate.part.start + mutate.part.end) >> 1]! ^= 1;
      if (mutate?.receipt) rc[150]! ^= 1;
      const fs = new Map([
        ["b.fab", fab],
        ["b.receipt", rc],
      ]);
      const args = ["bundle", "/data/b.fab", "--key", data.key, ...(scope === "prefix" ? ["--receipt", "/data/b.receipt"] : []), "--json"];
      const r = await verify(args, fs);
      if (mine !== token) return;
      const checks = ((r.json?.checks ?? []) as Check[]).filter(Boolean);
      if (!mutate) {
        shape.set(scope, checks);
        drawBook(checks);
      }
      draw(checks);
      const pass = checks.filter((c) => c.result === "pass").length;
      const fail = checks.filter((c) => c.result === "fail");
      const unrun = nodes.filter((n) => !n.input && state(n, true) === "unrun").length;
      const good = r.code === 0 && r.json?.verdict === "verified";
      verdictEl.className = `gr-verdict ${good ? "good" : "bad"}`;
      verdictEl.innerHTML = `<p class="micro">${esc(label)}</p><p class="gr-big ${good ? "ok-text" : "no-text"}">${esc(r.json?.verdict ?? `exit ${r.code}`)}</p><p class="gr-counts"><span class="p">${pass} pass</span><span class="f">${fail.length} fail</span><span class="u">${unrun} unrun</span><span>exit ${r.code} · ${r.ms.toFixed(0)} ms</span></p>`;
      saysEl.innerHTML = good
        ? `<b>What the recipient may conclude:</b> ${esc(s.says)}`
        : `<b>Refused.</b> ${esc(fail[0] ? (fail[0].reason ?? fail[0].check) : (r.json?.error?.message ?? r.json?.message ?? `exit ${r.code}`))}`;
      show(fail[0] ? idOf(fail[0]) : selected && nodes.some((n) => n.id === selected) ? selected : "completeness");
    } catch (error) {
      verdictEl.innerHTML = `<p class="no-text">${esc(String(error))}</p>`;
    } finally {
      running = false;
      tamperBtn.disabled = resetBtn.disabled = false;
    }
  };

  const loadParts = async () => {
    if (!parts.has(scope)) {
      const fab = await bytes(data.scopes[scope]!.url);
      const reply = await call("proof.layout", { fab: hexOf(fab) });
      parts.set(scope, reply.ok ? (reply.parts as Part[]) : []);
    }
    const list = parts.get(scope)!;
    partSel.innerHTML =
      list.map((p, i) => `<option value="${i}">${esc(p.name)} · bytes ${p.start.toLocaleString("en-US")}–${(p.end - 1).toLocaleString("en-US")}</option>`).join("") +
      (scope === "prefix" ? `<option value="receipt">the detached receipt</option>` : "");
    const pick = list.findIndex((p) => /record/.test(p.name));
    if (pick >= 0) partSel.value = String(pick);
  };

  const setScope = async (v: string) => {
    scope = v;
    const s = data.scopes[v]!;
    gradeEl.innerHTML = `Completeness claim: <code>${esc(s.grade)}</code>`;
    selected = "completeness";
    await Promise.all([loadParts(), run("The bundle as produced")]);
  };
  seg(root, "scope", (v) => void setScope(v));
  tamperBtn.addEventListener("click", () => {
    const v = partSel.value;
    if (v === "receipt") return void run("One bit of the receipt flipped", { receipt: true });
    const p = parts.get(scope)?.[Number(v)];
    if (p) void run(`One bit flipped in ${p.name}`, { part: p });
  });
  resetBtn.addEventListener("click", () => void run("The bundle as produced"));

  svg.setAttribute("viewBox", `0 0 ${W} 300`);
  svg.innerHTML = `<text class="gr-load" x="${W / 2}" y="150">The graph appears when the verifier has run.</text>`;
  seen(root, () => void setScope(scope));
}
