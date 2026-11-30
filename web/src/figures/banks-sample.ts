/**
 * A partial view. The bank's June 8 checkpoint commits to its first 2,274 journal entries; the
 * examiner draws a seeded sample of first-quarter entries and checks each against the root with
 * fa-verify's inclusion proof, recomputing the leaf from the entry's own bytes. The drawing places
 * every sampled leaf in the RFC 9162 tree fa-verify uses and climbs its path to the root. A scope
 * proof shows one account's entries for the quarter are complete. Op: `banks.proof`.
 */
import { $, esc, onWidth, reduced, seg } from "./lib";
import { ask, failed, nice, usd } from "./_banks-lib";

interface Sample {
  seq: number;
  index: number;
  eff: string;
  rec: string;
  text: string;
  path: number;
  bytes: number;
  tampered: boolean;
  verified: boolean;
  record?: string;
  error?: string;
  legs?: { side: "D" | "C"; code: string; m: string }[];
}

/** RFC 9162: the left subtree of a node over n leaves holds the largest power of two below n. */
const split = (n: number) => {
  let k = 1;
  while (k * 2 < n) k *= 2;
  return k;
};
/** The nodes from the root down to leaf i of a tree over n leaves, as [lo, hi) ranges. */
function descent(i: number, n: number) {
  const out: [number, number][] = [];
  let lo = 0;
  let hi = n;
  while (hi - lo > 1) {
    out.push([lo, hi]);
    const k = split(hi - lo);
    if (i < lo + k) hi = lo + k;
    else lo += k;
  }
  out.push([lo, hi]);
  return out;
}

export default async function (root: HTMLElement) {
  const tree = $(root, "[data-tree]");
  const sizes = $(root, "[data-sizes]");
  const list = $(root, "[data-list]");
  const checks = $(root, "[data-checks]");
  const scopeEl = $(root, "[data-scope]");
  const say = $(root, "[data-say]");
  let seed = 2026;
  let tamper = "none";
  let width = 0;
  let r: any = null;
  let token = 0;

  const drawTree = () => {
    if (!r || !width) return;
    const phone = width < 600;
    const n = r.exam.leaf_count as number;
    const total = r.entries as number;
    const filed = r.filed.leaf_count as number;
    const H = phone ? 270 : 320;
    const padX = 8;
    const top = 26;
    const strip = H - 50;
    const X = (i: number) => padX + (i / total) * (width - padX * 2);
    const samples = r.sample as Sample[];
    const depthMax = Math.max(...samples.map((s) => descent(s.index, n).length - 1), 12);
    const Y = (d: number) => top + (d / depthMax) * (strip - top - 8);
    let svg = `<svg viewBox="0 0 ${width} ${H}" width="${width}" height="${H}" class="bk-tree-svg" role="img" aria-label="${esc(`${samples.length} inclusion paths from sampled leaves to the root over ${n} leaves`)}">`;
    // The journal as a strip of leaves: before filing, filing to exam, after the checkpoint.
    svg += `<rect x="${X(0)}" y="${strip}" width="${X(filed) - X(0)}" height="12" class="bk-strip filed"/>`;
    svg += `<rect x="${X(filed)}" y="${strip}" width="${X(n) - X(filed)}" height="12" class="bk-strip exam"/>`;
    svg += `<rect x="${X(n)}" y="${strip}" width="${X(total) - X(n)}" height="12" class="bk-strip after"/>`;
    svg += `<text x="${X(0)}" y="${strip + 26}" class="bk-strip-label">1</text><path d="M${X(filed)} ${strip + 12}v6M${X(n)} ${strip + 12}v20" class="bk-strip-tick"/><text x="${X(filed) - 3}" y="${strip + 26}" text-anchor="end" class="bk-strip-label">${phone ? `filed · ${filed.toLocaleString("en-US")}` : `filed Apr 28 · ${filed.toLocaleString("en-US")}`}</text><text x="${X(total)}" y="${strip + 26}" text-anchor="end" class="bk-strip-label">${total.toLocaleString("en-US")}${phone ? "" : " today"}</text><text x="${X(n) - 3}" y="${strip + 40}" text-anchor="end" class="bk-strip-label cp">${phone ? `checkpoint · ${n.toLocaleString("en-US")}` : `checkpoint Jun 8 · ${n.toLocaleString("en-US")} leaves`}</text>`;
    // Every sampled leaf's path to the root, and the sibling hashes its proof carries.
    const edges = new Set<string>();
    const nodes = new Map<string, { x: number; y: number; bad: boolean }>();
    const sibs = new Map<string, { x: number; y: number }>();
    for (const s of samples) {
      const path = descent(s.index, n);
      let px = 0;
      let py = 0;
      path.forEach(([lo, hi], d) => {
        const x = X((lo + hi) / 2);
        const y = d === path.length - 1 ? strip - 2 : Y(d);
        const key = `${lo}:${hi}`;
        const bad = !s.verified;
        const prev = nodes.get(key);
        nodes.set(key, { x, y, bad: (prev?.bad ?? false) || bad });
        if (d) edges.add(`${px.toFixed(1)},${py.toFixed(1)},${x.toFixed(1)},${y.toFixed(1)},${bad ? 1 : 0}`);
        if (d < path.length - 1) {
          const k = split(hi - lo);
          const [slo, shi] = s.index < lo + k ? [lo + k, hi] : [lo, lo + k];
          sibs.set(`${slo}:${shi}`, { x: X((slo + shi) / 2), y: Y(d + 1) });
        }
        px = x;
        py = y;
      });
    }
    let i = 0;
    for (const e of edges) {
      const [x1, y1, x2, y2, bad] = e.split(",").map(Number);
      svg += `<path d="M${x1} ${y1}L${x2} ${y2}" pathLength="1" class="bk-edge${bad ? " bad" : ""}" style="--i:${i++}"/>`;
    }
    for (const [key, s] of sibs) if (!nodes.has(key)) svg += `<circle cx="${s.x.toFixed(1)}" cy="${s.y.toFixed(1)}" r="2.2" class="bk-sib"/>`;
    for (const [, v] of nodes) svg += `<circle cx="${v.x.toFixed(1)}" cy="${v.y.toFixed(1)}" r="${v.y >= strip - 3 ? 3.2 : 2.4}" class="bk-node-p${v.bad ? " bad" : ""}"/>`;
    const rootBad = samples.some((s) => !s.verified);
    svg += `<circle cx="${X(n / 2).toFixed(1)}" cy="${Y(0).toFixed(1)}" r="7" class="bk-root${rootBad ? " bad" : ""}"/><text x="${(X(n / 2) + 12).toFixed(1)}" y="${(Y(0) + 4).toFixed(1)}" class="bk-root-label">root ${esc(r.exam.root.slice(0, phone ? 8 : 16))}…</text>`;
    // The July 9 entry, recorded after the checkpoint.
    const after = r.after;
    if (after) {
      const ax = X(after.seq - 1);
      svg += `<path d="M${ax.toFixed(1)} ${strip - 16}l5 8h-10z" class="bk-after-mark"/><text x="${(ax - 8).toFixed(1)}" y="${strip - 20}" text-anchor="end" class="bk-strip-label after">${phone ? "Jul 9" : "Jul 9 entry, after the checkpoint"}</text>`;
    }
    tree.innerHTML = svg + "</svg>";
    tree.classList.toggle("bk-grow", !reduced);
  };

  const render = () => {
    const samples = r.sample as Sample[];
    const ok = samples.filter((s) => s.verified).length;
    const bookKB = r.book_bytes / 1024;
    const proofKB = r.proof_bytes / 1024;
    const share = (r.proof_bytes / r.book_bytes) * 100;
    sizes.innerHTML = `<div class="bk-size"><span>Every entry’s bytes, the whole book</span><i style="--w:100%"></i><b class="num">${bookKB.toFixed(0)} KB</b></div>
<div class="bk-size proof"><span>${samples.length} entries with their inclusion proofs</span><i style="--w:${Math.max(0.8, share).toFixed(2)}%"></i><b class="num">${proofKB.toFixed(1)} KB</b></div>
<div class="bk-size cp"><span>The checkpoint the bank publishes</span><i style="--w:${Math.max(0.3, (r.exam.bytes.length / 2 / r.book_bytes) * 100).toFixed(3)}%"></i><b class="num">${r.exam.bytes.length / 2} bytes</b></div>`;
    list.innerHTML = `<p class="micro">${ok} of ${samples.length} sampled entries verified against the June 8 root</p><ol class="bk-sample">${samples
      .map(
        (s) => `<li class="${s.verified ? "ok" : "no"}${s.tampered ? " tampered" : ""}"><span class="bk-s-mark" aria-hidden="true">${s.verified ? "✓" : "✕"}</span><span class="num">#${s.seq.toLocaleString("en-US")}</span><span class="bk-s-day">${esc(nice(s.eff))}</span><span class="bk-s-text">${esc(s.text)}${s.tampered ? " <em>(each leg 1.00 higher)</em>" : ""}</span><span class="bk-s-proof num">${s.path} hashes · ${s.bytes.toLocaleString("en-US")} B</span>${s.verified ? "" : `<span class="bk-s-err">${esc(s.error ?? "")}</span>`}</li>`,
      )
      .join("")}</ol>`;
    const c = r.consistency;
    const a = r.after;
    checks.innerHTML = `<ul class="bk-checks">
<li class="${c.verified ? "ok" : "no"}"><b>Consistency</b> The June 8 tree extends the April 28 tree the Call Report was filed against: ${c.path} hashes, ${c.bytes} bytes. ${c.verified ? "Verified: nothing before commit 2,089 was rewritten." : esc(c.error)}</li>
${a ? `<li class="no"><b>After the checkpoint</b> Entry #${a.seq.toLocaleString("en-US")}, recorded ${esc(nice(a.rec))}, offered against the June 8 root: ${esc(a.error)}</li>` : ""}
</ul>`;
    const sc = r.scope;
    const sum = BigInt(sc.debits) - BigInt(sc.credits);
    const ties = -sum === BigInt(sc.rc_allowance);
    const entries = sc.entries as { seq: number; eff: string; net: string; text: string }[];
    const maxAbs = Math.max(...entries.slice(1).map((e) => Math.abs(Number(BigInt(e.net)))));
    scopeEl.innerHTML = `<p class="micro">Scope proof · account ${esc(sc.account)} · ${esc(nice(sc.from))} to ${esc(nice(sc.to))}</p>
<p class="bk-scope-head ${sc.verified ? "ok" : "no"}">${sc.verified ? `<b>Complete.</b> These ${sc.listed} entries are every entry on ${esc(sc.account)} dated in the range, out of ${Number(sc.index_tuples).toLocaleString("en-US")} account-day tuples the checkpoint indexes.` : `<b>Refused.</b> ${esc(sc.error ?? "")}`}</p>
<ol class="bk-scope-bars">${entries
      .map((e, i) => {
        const v = Number(BigInt(e.net));
        const w = i === 0 ? 100 : (Math.abs(v) / maxAbs) * 100;
        return `<li class="${v < 0 ? "cr" : "dr"}${i === 0 ? " opening" : ""}" title="${esc(`#${e.seq} ${nice(e.eff)} ${e.text}: ${usd(e.net, true)}`)}"><i style="--w:${w.toFixed(1)}%"></i></li>`;
      })
      .join("")}</ol>
<p class="bk-scope-key">One bar per entry, in index order. Amber adds to the allowance (provisions, recoveries, the opening balance, drawn striped and not to scale); blue takes from it (charge-offs).</p>
<p class="bk-tie ${ties ? "ok" : "no"}">The proof carries no amounts. Added up by the page from the listed entries themselves, credits less debits on 1430 come to <b class="num">${usd(-sum)}</b>, ${ties ? "equal to" : "not"} RCON3123 as known June 8, <b class="num">${usd(sc.rc_allowance)}</b>.</p>`;
    const tampered = samples.find((s) => s.tampered);
    say.innerHTML =
      tamper === "amount" && tampered
        ? `Entry #${tampered.seq.toLocaleString("en-US")} was handed over with each leg 1.00 higher. fa-verify recomputes its leaf from those bytes and the path no longer reaches the root.`
        : tamper === "omit"
          ? `The producer left one allowance entry out of the scope proof. The listed entries still look plausible, but their sum misses RCON3123 and fa-verify refuses the proof.`
          : `Seed ${seed}: ${samples.length} of the ${Number(r.pool).toLocaleString("en-US")} first-quarter entries known on June 8, drawn by the page’s seeded generator. fa-verify rebuilt every leaf from the entry’s bytes; the proofs average ${Math.round(r.proof_bytes / samples.length).toLocaleString("en-US")} bytes.`;
  };

  const load = async () => {
    const mine = ++token;
    root.classList.add("bk-busy");
    try {
      const next = await ask("banks.proof", { seed, tamper, sample: 24 });
      if (mine !== token) return;
      r = next;
    } catch (e) {
      failed(tree, e);
      return;
    } finally {
      root.classList.remove("bk-busy");
    }
    drawTree();
    render();
  };
  seg(root, "tamper", (v) => {
    tamper = v;
    void load();
  });
  $(root, "[data-redraw]").addEventListener("click", () => {
    seed += 1;
    void load();
  });
  onWidth(tree, (w) => {
    width = w;
    drawTree();
  });
  await load();
}
