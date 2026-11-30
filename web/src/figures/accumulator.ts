/**
 * The journal accumulator: the Merkle tree of RFC 6962, revised as RFC 9162, over the entries in commit
 * order, every hash from fa-verify's own tree code. Append entries, publish checkpoints, ask for an
 * inclusion proof, and rewrite an old entry. The engine's `proof.history` op hands each published root to
 * fa-verify's `consistent` and rebuilds inclusion paths against it; the page only reports those verdicts.
 * Entries are numbered from 1 on the page; the engine's leaf indexes start at 0.
 */
import { call } from "../client/engine";
import { $, esc } from "./lib";

const ENTRIES = [
  "2026-01-02 · Owner invests · Dr 1000 50,000.00 · Cr 3000 50,000.00",
  "2026-01-15 · Inventory on credit · Dr 1400 12,000.00 · Cr 2000 12,000.00",
  "2026-01-28 · Buy equipment · Dr 1600 8,000.00 · Cr 1000 8,000.00",
  "2026-02-10 · Sale on account · Dr 1200 5,350.00 · Cr 4000 5,000.00 · Cr 2300 350.00",
  "2026-02-10 · Cost of that sale · Dr 5000 2,100.00 · Cr 1400 2,100.00",
  "2026-02-20 · Pay the supplier · Dr 2000 6,000.00 · Cr 1000 6,000.00",
  "2026-03-03 · Customer pays · Dr 1000 5,350.00 · Cr 1200 5,350.00",
  "2026-03-09 · Laptop, to Expenses · Dr 6000 1,250.00 · Cr 1000 1,250.00",
  "2026-03-16 · Reversal of #8 · Cr 6000 1,250.00 · Dr 1000 1,250.00",
  "2026-03-16 · Laptop, to Equipment · Dr 1600 1,250.00 · Cr 1000 1,250.00",
  "2026-03-12 · Rent · Dr 6000 2,400.00 · Cr 1000 2,400.00",
  "2026-03-20 · Sale for cash · Dr 1000 3,210.00 · Cr 4000 3,000.00 · Cr 2300 210.00",
  "2026-03-20 · Cost of that sale · Dr 5000 1,260.00 · Cr 1400 1,260.00",
  "2026-03-25 · Remit sales tax · Dr 2300 560.00 · Cr 1000 560.00",
  "2026-03-31 · Depreciation · Dr 6000 300.00 · Cr 1600 300.00",
  "2026-03-31 · Accrue utilities · Dr 6000 410.00 · Cr 2000 410.00",
];
const TARGET = 3;
const REWRITTEN = "2026-02-10 · Sale on account · Dr 1200 53,500.00 · Cr 4000 50,000.00 · Cr 2300 3,500.00";

interface Node {
  h: string;
  leaf?: number;
  kids?: Node[];
}
interface History {
  ok: boolean;
  error?: string;
  root: string;
  leaves: string[];
  nodes: Node[];
  checkpoints: { size: number; published: string; prefix_today: string; path: string[]; consistent: boolean }[];
  proof?: { index: number; checkpoint: number | null; size: number; path: string[]; rebuilt: string | null; against: string; verified: boolean };
  ms: number;
}
interface Checkpoint {
  size: number;
  root: string;
}

const short = (h: string, n = 6) => h.slice(0, n);
const plural = (n: number, one: string, many = `${one}s`) => `${n} ${n === 1 ? one : many}`;
// Browsers coarsen their clocks, so a very short run reads as zero: say "under" rather than a false number.
const took = (ms: number) => (ms < 0.1 ? "under 0.1 ms" : `${ms.toFixed(1)} ms`);
const groups = (h: string) => h.match(/.{1,8}/g)!.join(" ");
const history = (leaves: string[], checkpoints: Checkpoint[] = [], index = 0) =>
  call("proof.history", { leaves, checkpoints, index }) as Promise<History>;

const W = 1000;
const LEVEL = 66;
const BOTTOM = 318;

export default async function (root: HTMLElement) {
  const svg = $<SVGSVGElement>(root, "[data-tree]");
  const rootEl = $(root, "[data-root]");
  const proofEl = $(root, "[data-proof]");
  const cpsEl = $(root, "[data-cps]");
  const rewrite = $<HTMLButtonElement>(root, '[data-act="rewrite"]');
  const append = $<HTMLButtonElement>(root, '[data-act="append"]');
  const publish = $<HTMLButtonElement>(root, '[data-act="publish"]');

  let n = 6;
  let selected = TARGET;
  let tampered = false;
  let checkpoints: Checkpoint[] = [];
  let focusCp = -1;
  let seen = new Set<string>();

  const leavesNow = () => ENTRIES.slice(0, n).map((e, i) => (tampered && i === TARGET ? REWRITTEN : e));
  const honest = () => ENTRIES.slice(0, n);

  const draw = (tree: Node, honestTree: Node | undefined, path: Set<string>, sibs: Set<string>, cons: Set<string>) => {
    const changed = new Set<string>();
    if (honestTree) {
      const walk = (a: Node, b: Node) => {
        if (a.h !== b.h) changed.add(a.h);
        a.kids?.forEach((k, i) => walk(k, b.kids![i]!));
      };
      walk(tree, honestTree);
    }
    const pad = 46;
    const step = n > 1 ? Math.min(118, (W - 2 * pad) / (n - 1)) : 0;
    const x0 = W / 2 - (step * (n - 1)) / 2;
    const leafX = (i: number) => x0 + i * step;
    const narrow = step < 70;
    const boxW = narrow ? Math.max(40, step - 8) : 64;
    let edges = "";
    let boxes = "";
    const fresh: string[] = [];
    const box = (node: Node, at: { x: number; y: number; height: number }, isRoot: boolean) => {
      const cls = [
        node.leaf !== undefined ? "leaf" : "inner",
        isRoot ? "root" : "",
        path.has(node.h) ? "path" : "",
        sibs.has(node.h) ? "sib" : "",
        cons.has(node.h) ? "cons" : "",
        changed.has(node.h) ? "bad" : "",
        node.leaf === selected ? "sel" : "",
      ]
        .filter(Boolean)
        .join(" ");
      const isNew = !seen.has(node.h);
      if (isNew) fresh.push(node.h);
      const w = isRoot ? 92 : node.leaf !== undefined ? boxW : narrow ? Math.max(40, boxW) : 64;
      const label = short(node.h, isRoot ? 8 : w < 52 ? 4 : 6);
      const delay = isNew ? `style="animation-delay:${(at.height * 0.09).toFixed(2)}s"` : "";
      boxes += `<g class="nd ${cls}${isNew ? " new" : ""}" ${delay} ${node.leaf !== undefined ? `data-leaf="${node.leaf}" tabindex="0" role="button" aria-label="Entry ${node.leaf + 1}"` : ""}><title>${node.leaf !== undefined ? `#${node.leaf + 1} ${esc(leavesNow()[node.leaf]!)}\n` : ""}${node.h}</title><rect x="${at.x - w / 2}" y="${at.y - 12}" width="${w}" height="24" rx="7"/><text x="${at.x}" y="${at.y + 4}">${label}</text>${
        node.leaf !== undefined ? `<text class="idx" x="${at.x}" y="${at.y + 34}">#${node.leaf + 1}</text>` : ""
      }</g>`;
    };
    // Layout: leaves along the bottom, each inner node over the middle of its span, raised by its height.
    const positions = new Map<Node, { x: number; y: number; height: number }>();
    const layout = (node: Node): { lo: number; hi: number; height: number; x: number; y: number } => {
      if (node.leaf !== undefined) {
        const p = { lo: node.leaf, hi: node.leaf, height: 0, x: leafX(node.leaf), y: BOTTOM };
        positions.set(node, p);
        return p;
      }
      const kids = node.kids!.map(layout);
      const lo = kids[0]!.lo;
      const hi = kids.at(-1)!.hi;
      const height = 1 + Math.max(...kids.map((k) => k.height));
      const p = { lo, hi, height, x: (leafX(lo) + leafX(hi)) / 2, y: BOTTOM - height * LEVEL };
      node.kids!.forEach((kid, i) => {
        const k = kids[i]!;
        // Bend across within one level, then drop straight: a child several levels down keeps clear of the nodes between.
        const bend = p.y + LEVEL;
        const mid = (p.y + 12 + bend - 12) / 2;
        const on = path.has(node.h) && path.has(kid.h);
        const tail = k.y - 12 > bend - 12 ? ` L ${k.x} ${k.y - 12}` : "";
        edges += `<path class="edge${on ? " on" : ""}${changed.has(kid.h) ? " bad" : ""}" d="M${p.x} ${p.y + 12} C ${p.x} ${mid}, ${k.x} ${mid}, ${k.x} ${bend - 12}${tail}"/>`;
      });
      positions.set(node, p);
      return p;
    };
    const top = layout(tree);
    // Frame the tree: as tall as its height needs, so a small tree is not lost in empty space.
    const y0 = top.y - 26;
    svg.setAttribute("viewBox", `0 ${y0} ${W} ${BOTTOM + 46 - y0}`);
    const visit = (node: Node, isRoot: boolean) => {
      box(node, positions.get(node)!, isRoot);
      node.kids?.forEach((k) => visit(k, false));
    };
    visit(tree, true);
    svg.innerHTML = `<g class="edges">${edges}</g><g class="boxes">${boxes}</g>`;
    // On a narrow screen the tree scrolls sideways: keep the selected entry in view.
    const stage = svg.parentElement!;
    if (stage.scrollWidth > stage.clientWidth) {
      stage.scrollLeft = (leafX(selected) / W) * stage.scrollWidth - stage.clientWidth / 2;
    }
    seen = new Set([...seen, ...fresh]);
  };

  const update = async () => {
    const leaves = leavesNow();
    const latest = checkpoints.at(-1);
    const [now, clean] = await Promise.all([history(leaves, checkpoints, selected), tampered ? history(honest()) : Promise.resolve(undefined)]);
    if (!now.ok) throw Error(now.error);
    const tree = now.nodes[0]!;
    const path = new Set<string>();
    const findPath = (node: Node): boolean => {
      if (node.leaf === selected || node.kids?.some(findPath)) {
        path.add(node.h);
        return true;
      }
      return false;
    };
    findPath(tree);
    // The proof hashes shown are the ones the engine checked: against the covering checkpoint when there is one.
    const proof = now.proof!;
    const sibs = new Set(proof.path);
    const cons = new Set(focusCp >= 0 ? (now.checkpoints[focusCp]?.path ?? []) : []);
    draw(tree, clean?.nodes[0], path, sibs, cons);

    rootEl.innerHTML = `<span class="micro">Root of ${n} entries</span><code>${groups(now.root)}</code><span class="ms">${took(now.ms)} in fa-verify’s tree code</span>`;

    const cpNo = proof.checkpoint === null ? 0 : proof.checkpoint + 1;
    const hashes = plural(proof.path.length, "hash", "hashes");
    proofEl.innerHTML = `<p class="pf-entry"><b>#${selected + 1}</b> ${esc(leaves[selected]!)}</p>
<p class="pf-row"><span>leaf</span><code>${short(now.leaves[selected]!, 16)}…</code></p>
<p class="pf-row"><span>path</span><span class="pf-path">${proof.path.map((h) => `<code class="sibc">${short(h, 8)}</code>`).join("")}</span></p>
<p class="pf-row"><span>${cpNo ? `checkpoint ${cpNo}` : "head"}</span><code>${short(proof.against, 16)}…</code></p>
<p class="pf-verdict ${proof.verified ? "ok-text" : "no-text"}">${
      proof.verified
        ? `${hashes} rebuild the ${cpNo ? `root published in checkpoint ${cpNo}` : "current root, not yet in a checkpoint"}. Entry #${selected + 1} is in it.`
        : `The path rebuilds ${short(proof.rebuilt ?? "", 8)}…, not the ${short(proof.against, 8)}… published in checkpoint ${cpNo}. The check fails: this is not the entry the book signed.`
    }</p>`;

    cpsEl.innerHTML = checkpoints.length
      ? now.checkpoints
          .map((c, i) => {
            const grown = n - c.size;
            return `<li class="${c.consistent ? "good" : "broken"}${focusCp === i ? " on" : ""}" data-cp="${i}" tabindex="0" role="button"><b>${i + 1}</b><span class="cp-main">size ${c.size} · root <code>${short(c.published, 10)}…</code></span><span class="cp-say">${
              c.consistent
                ? grown
                  ? `<code>consistent</code> accepts it: ${plural(c.path.length, "hash", "hashes")} prove${c.path.length === 1 ? "s" : ""} the first ${c.size} entries are unchanged and ${plural(grown, "entry", "entries")} ${grown === 1 ? "was" : "were"} appended.`
                  : "<code>consistent</code> accepts it: same size, same root."
                : `<code>consistent</code> refuses it. Today the first ${c.size} entries hash to <code>${short(c.prefix_today, 10)}…</code>, not the root published here: history was rewritten after this checkpoint.`
            }</span></li>`;
          })
          .join("")
      : `<li class="empty">No checkpoint yet. Publish one, then append or rewrite.</li>`;

    append.disabled = n >= ENTRIES.length;
    publish.disabled = latest?.size === n && latest.root === now.root;
    rewrite.textContent = tampered ? `Restore entry #${TARGET + 1}` : `Rewrite entry #${TARGET + 1}`;
  };

  root.addEventListener("click", async (event) => {
    const t = event.target as Element;
    const act = t.closest<HTMLButtonElement>("[data-act]")?.dataset.act;
    const leaf = t.closest<SVGGElement>("[data-leaf]");
    const cp = t.closest<HTMLElement>("[data-cp]");
    if (act === "append" && n < ENTRIES.length) {
      n += 1;
      selected = n - 1;
    } else if (act === "publish") {
      const now = await history(leavesNow());
      checkpoints.push({ size: n, root: now.root });
      focusCp = checkpoints.length - 1;
    } else if (act === "rewrite") {
      tampered = !tampered;
      selected = TARGET;
    } else if (act === "reset") {
      n = 6;
      selected = TARGET;
      tampered = false;
      checkpoints = [];
      focusCp = -1;
      seen = new Set();
      await start();
      return;
    } else if (leaf) {
      selected = Number(leaf.dataset.leaf);
    } else if (cp) {
      focusCp = focusCp === Number(cp.dataset.cp) ? -1 : Number(cp.dataset.cp);
    } else return;
    await update();
  });
  root.addEventListener("keydown", (event) => {
    if (event.key !== "Enter" && event.key !== " ") return;
    const t = event.target as Element;
    if (t.closest("[data-leaf], [data-cp]")) {
      event.preventDefault();
      (t as HTMLElement).dispatchEvent(new MouseEvent("click", { bubbles: true }));
    }
  });

  const start = async () => {
    // A book with one checkpoint already published over its first six entries.
    const first = await history(ENTRIES.slice(0, 6));
    checkpoints = [{ size: 6, root: first.root }];
    focusCp = 0;
    await update();
  };
  await start();
}
