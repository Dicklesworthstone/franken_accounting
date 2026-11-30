/**
 * Who owns what. The group's ownership forest drawn as a radial tree (the page lays it out), and the
 * non-controlling interest production Concordat derived for every partly owned company: on its
 * capital, on its reserves (retained earnings and CTA), and on this year's earnings, passed up through
 * partly owned holdings link by link.
 */
import { $, $$, esc } from "./lib";
import { ccyColour, chain, effective, group, percent, usd, type Group } from "./_world-run";

const SIZE = 1000;
const C0 = SIZE / 2;
const RINGS = [0, 150, 300, 445];

interface Spot {
  x: number;
  y: number;
  a: number;
  r: number;
}

export default async function (root: HTMLElement) {
  const svg = $<SVGSVGElement>(root, "svg[data-tree]");
  const table = $<HTMLTableElement>(root, "table[data-nci]");
  const card = $(root, "[data-owner]");
  const g = await group({ fix_transit: true, fix_rate: true });
  if (!g.run.ok) throw Error(g.run.error);

  /* ---------- Layout: each company gets an arc in proportion to the companies under it ---------- */
  const leaves = new Map<number, number>();
  const count = (i: number): number => {
    const kids = g.members[i]!.children;
    const n = kids.length ? kids.reduce((s, k) => s + count(k), 0) + 0.6 : 1;
    leaves.set(i, n);
    return n;
  };
  count(0);
  const spot = new Map<number, Spot>();
  const place = (i: number, from: number, to: number) => {
    const m = g.members[i]!;
    const a = (from + to) / 2;
    const r = RINGS[m.depth]!;
    spot.set(i, { x: C0 + r * Math.cos(a), y: C0 + r * Math.sin(a), a, r: radius(g, i) });
    let at = from;
    const total = m.children.reduce((s, k) => s + leaves.get(k)!, 0);
    for (const k of m.children) {
      const span = ((to - from) * leaves.get(k)!) / total;
      place(k, at, at + span);
      at += span;
    }
  };
  place(0, -Math.PI / 2, (3 * Math.PI) / 2);

  const nciOf = new Map(g.run.nci!.map((n) => [n[0], n]));
  const link = (i: number) => {
    const m = g.members[i]!;
    const p = spot.get(m.parent)!;
    const s = spot.get(i)!;
    // A curve that leaves the parent outward and arrives at the child radially.
    const rm = (RINGS[m.depth - 1]! + RINGS[m.depth]!) / 2;
    const c1 = m.depth === 1 ? { x: p.x, y: p.y } : { x: C0 + rm * Math.cos(p.a), y: C0 + rm * Math.sin(p.a) };
    const c2 = { x: C0 + rm * Math.cos(s.a), y: C0 + rm * Math.sin(s.a) };
    const part = m.bps < 10000;
    return `<path class="go-link${part ? " part" : ""}" data-l="${i}" d="M${p.x.toFixed(1)} ${p.y.toFixed(1)}C${c1.x.toFixed(1)} ${c1.y.toFixed(1)} ${c2.x.toFixed(1)} ${c2.y.toFixed(1)} ${s.x.toFixed(1)} ${s.y.toFixed(1)}"/>`;
  };
  const node = (i: number) => {
    const m = g.members[i]!;
    const s = spot.get(i)!;
    const part = m.bps < 10000;
    const minority = 1 - m.bps / 10000;
    // The minority's share as an arc around the company.
    const ring = part
      ? `<path class="go-arc" d="${arc(s.x, s.y, s.r + 5, -Math.PI / 2, -Math.PI / 2 + minority * 2 * Math.PI)}"/>`
      : "";
    const label =
      m.kind !== 2 || part
        ? `<text class="go-lab${m.kind !== 2 ? " hold" : ""}" x="${(s.x + (m.depth ? Math.cos(s.a) * (s.r + 10) : 0)).toFixed(1)}" y="${(s.y + (m.depth ? Math.sin(s.a) * (s.r + 10) : -s.r - 10)).toFixed(1)}" text-anchor="${m.depth === 0 ? "middle" : Math.cos(s.a) < -0.2 ? "end" : Math.cos(s.a) > 0.2 ? "start" : "middle"}" dominant-baseline="middle">${esc(m.code)}${part ? ` ${m.bps / 100}%` : ""}</text>`
        : "";
    return `<g class="go-node${m.kind !== 2 ? " hold" : ""}${part ? " part" : ""}" data-n="${i}"><circle cx="${s.x.toFixed(1)}" cy="${s.y.toFixed(1)}" r="${s.r.toFixed(1)}" style="--c:${ccyColour(m.ccy)}"/>${ring}${label}<title>${esc(`${m.code} · ${m.name} · ${g.ccys[m.ccy]![0]} · ${m.bps / 100}% held by ${g.members[m.parent]?.code ?? "nobody"}`)}</title></g>`;
  };
  const others = g.members.filter((m) => m.parent >= 0).map((m) => m.i);
  svg.innerHTML =
    RINGS.slice(1).map((r) => `<circle class="go-ring" cx="${C0}" cy="${C0}" r="${r}"/>`).join("") +
    `<g class="go-links">${others.map(link).join("")}</g>` +
    `<g class="go-nodes">${[...g.members.keys()].sort((a, b) => g.members[b]!.depth - g.members[a]!.depth).map(node).join("")}</g>`;

  /* ---------- The NCI table: every partly owned company, largest first ---------- */
  const total = (n: [number, string, string, string, string]) => BigInt(n[1]) + BigInt(n[2]) + BigInt(n[3]);
  const rows = [...g.run.nci!].sort((x, y) => (total(y) > total(x) ? 1 : total(y) < total(x) ? -1 : 0));
  const sum = rows.reduce((s, n) => s + total(n), 0n);
  const proof = BigInt(g.run.proof!.nci);
  table.innerHTML = `<thead><tr><th>Company</th><th class="r">Held</th><th class="r">Capital</th><th class="r">Reserves</th><th class="r">This year</th><th class="r">NCI</th></tr></thead><tbody>${rows
    .map((n) => {
      const m = g.members[n[0]]!;
      const below = m.children.length;
      return `<tr tabindex="0" data-row="${m.i}"><td><b>${esc(m.code)}</b><small>${esc(g.ccys[m.ccy]![0])}${below ? ` · ${below} below` : ""}</small></td><td class="num">${m.bps / 100}%</td><td class="num">${usd(n[1])}</td><td class="num">${usd(n[2])}</td><td class="num${BigInt(n[3]) < 0n ? " neg" : ""}">${usd(n[3], "short", true)}</td><td class="num">${usd(total(n))}</td></tr>`;
    })
    .join("")}</tbody><tfoot><tr><td colspan="5">${rows.length} companies · equals the proof’s NCI ${sum === proof ? '<span class="ok-text">✓</span>' : '<span class="no-text">✗</span>'}</td><td class="num">${usd(sum)}</td></tr></tfoot>`;

  /* ---------- Focus a company ---------- */
  const nodes = new Map($$<SVGGElement>(svg, ".go-node").map((n) => [Number(n.dataset.n), n]));
  const linksEl = new Map($$<SVGPathElement>(svg, ".go-link").map((l) => [Number(l.dataset.l), l]));
  const show = (i: number, dim = true) => {
    const path = new Set(chain(g, i));
    const under = new Set<number>();
    const walk = (k: number) => {
      under.add(k);
      for (const c of g.members[k]!.children) walk(c);
    };
    walk(i);
    svg.classList.toggle("focus", dim);
    for (const [k, n] of nodes) {
      n.classList.toggle("on", path.has(k) || under.has(k));
      n.classList.toggle("me", k === i);
    }
    for (const [k, l] of linksEl) l.classList.toggle("on", path.has(k) || (under.has(k) && k !== i));
    for (const tr of table.tBodies[0]!.rows) tr.classList.toggle("on", Number(tr.dataset.row) === i);
    card.innerHTML = explain(g, i, nciOf.get(i));
  };
  svg.addEventListener("pointerover", (e) => {
    const n = (e.target as Element).closest<SVGGElement>(".go-node");
    if (n) show(Number(n.dataset.n));
  });
  svg.addEventListener("click", (e) => {
    const n = (e.target as Element).closest<SVGGElement>(".go-node");
    if (n) show(Number(n.dataset.n));
  });
  table.addEventListener("focusin", (e) => {
    const tr = (e.target as Element).closest<HTMLTableRowElement>("tr[data-row]");
    if (tr) show(Number(tr.dataset.row));
  });
  table.addEventListener("pointerover", (e) => {
    const tr = (e.target as Element).closest<HTMLTableRowElement>("tr[data-row]");
    if (tr) show(Number(tr.dataset.row));
  });
  svg.addEventListener("pointerleave", () => svg.classList.remove("focus"));
  table.addEventListener("pointerleave", () => svg.classList.remove("focus"));
  table.addEventListener("focusout", () => svg.classList.remove("focus"));
  table.addEventListener("keydown", (e) => {
    const tr = (e.target as Element).closest<HTMLTableRowElement>("tr[data-row]");
    if (!tr || (e.key !== "ArrowDown" && e.key !== "ArrowUp")) return;
    e.preventDefault();
    const next = e.key === "ArrowDown" ? tr.nextElementSibling : tr.previousElementSibling;
    (next as HTMLElement | null)?.focus();
  });
  show(g.members.findIndex((m) => m.code === "JP-00"), false);
}

function radius(g: Group, i: number) {
  const m = g.members[i]!;
  if (m.kind === 0) return 16;
  if (m.kind !== 2) return 9;
  // Area roughly in proportion to revenue (USD cents), within limits that keep a dot visible and the ring legible.
  return Math.min(12, 2.8 + Math.sqrt(Number(m.revenue) / 1e9) * 0.75);
}

function arc(cx: number, cy: number, r: number, a0: number, a1: number) {
  const large = a1 - a0 > Math.PI ? 1 : 0;
  const p = (a: number) => `${(cx + r * Math.cos(a)).toFixed(1)} ${(cy + r * Math.sin(a)).toFixed(1)}`;
  return `M${p(a0)}A${r} ${r} 0 ${large} 1 ${p(a1)}`;
}

function explain(g: Group, i: number, nci?: [number, string, string, string, string]) {
  const m = g.members[i]!;
  const links = chain(g, i);
  const eff = effective(g, i);
  const steps = links
    .slice(1)
    .map((j) => `<li><b>${esc(g.members[j]!.code)}</b><span>${(g.members[j]!.bps / 100).toLocaleString("en-US")}%</span></li>`)
    .join("");
  const below = m.children.length;
  const tier =
    below && m.bps < 10000
      ? `<p class="go-say">The ${below} companies under ${esc(m.code)} pass their post-acquisition equity up to it at their own stakes. Of what arrives, ${(m.bps / 100).toLocaleString("en-US")}% goes on up to ${esc(g.members[m.parent]!.code)} and the rest is its non-controlling interest: Concordat splits each link exactly under its rounding law, never by multiplying percentages first.</p>`
      : "";
  const parts = nci
    ? `<dl class="go-nci"><div><dt>On capital</dt><dd>${usd(nci[1], "exact")}</dd></div><div><dt>On reserves</dt><dd>${usd(nci[2], "exact")}</dd></div><div><dt>On this year’s earnings</dt><dd>${usd(nci[3], "exact", true)}</dd></div></dl>`
    : `<p class="go-say">${m.parent < 0 ? "The top of the group." : eff.num === eff.den ? "Wholly owned through every link: no non-controlling interest." : "Wholly owned by its parent; its outside holders sit higher up the chain."}</p>`;
  return `<p class="micro">${esc(g.countries[m.country]![1])} · ${esc(g.ccys[m.ccy]![0])}</p><h4>${esc(m.name)}</h4>
${links.length > 1 ? `<ol class="go-chain"><li><b>GRP</b><span>top</span></li>${steps}</ol>` : ""}
<p class="go-eff">Group share <b>${percent(eff, 4)}</b></p>${parts}${tier}`;
}
