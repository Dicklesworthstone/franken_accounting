/**
 * The workspace's crates as a layered graph: each crate sits one row above the deepest crate it
 * depends on, so foundations are at the bottom and the surfaces at the top. The pinned Franken-suite
 * projects the workspace builds on are the row beneath everything. Read from the Cargo manifests
 * when the page was built. A second colouring shows which crates compile to wasm32, from a
 * recorded `cargo check` per crate, and which of those this page's engine links.
 */
import { $, embedded, esc, fmt, seg } from "./lib";

interface Crate {
  name: string;
  desc: string;
  lines: number;
  tests: number;
  deps: string[];
  ext: string[];
  depth: number;
}
interface Wasm {
  name: string;
  ok: boolean;
  why: string;
  page: boolean;
  error: string | null;
}

const W = 1000;
const ROW = 46;
const NODE_W = 112;
const NODE_H = 26;
const GAP = 10;

const ROLE: [RegExp, string, string][] = [
  [/^fa-verify$/, "verifier", "#4ade80"],
  [/^(fa-reference|fa-oracles|fa-conformance|fa-fuzz|fa-bench|fa-gen|fa-demo)$/, "checks", "#a78bfa"],
  [/^(fa|fa-cli|fad|fa-mcp)$/, "surface", "#f472b6"],
  [/^(fa-time|fa-registry|fa-money|fa-query|fa-verbs)$/, "foundation", "#4cc9f0"],
  [/./, "kernel", "#818cf8"],
];
const role = (name: string) => ROLE.find(([re]) => re.test(name))!;

export default function (root: HTMLElement) {
  const { crates, families, wasm } = embedded<{ crates: Crate[]; families: string[]; wasm: Wasm[] }>(root, "crates");
  const wasmOf = new Map(wasm.map((w) => [w.name, w]));
  let mode = "role";
  const svg = $<SVGSVGElement>(root, "[data-svg]");
  const side = $(root, "[data-side]");
  const byName = new Map(crates.map((c) => [c.name, c]));
  const users = new Map(crates.map((c) => [c.name, crates.filter((o) => o.deps.includes(c.name)).map((o) => o.name)]));
  const maxDepth = Math.max(...crates.map((c) => c.depth));
  const top = 34;
  const familyY = top + (maxDepth + 1) * ROW + 22;
  const H = familyY + NODE_H + 40;
  const pos = new Map<string, { x: number; y: number }>();

  // Bottom-up rows, each ordered by the mean position of what it builds on (fewer crossings).
  const placeRow = (names: string[], y: number) => {
    const total = names.length * NODE_W + (names.length - 1) * GAP;
    names.forEach((n, i) => pos.set(n, { x: (W - total) / 2 + i * (NODE_W + GAP) + NODE_W / 2, y }));
  };
  placeRow(families.concat("std"), familyY);
  for (let d = 0; d <= maxDepth; d++) {
    const row = crates.filter((c) => c.depth === d);
    const key = (c: Crate) => {
      const xs = [...c.deps, ...c.ext].map((n) => pos.get(n)?.x).filter((x): x is number => x !== undefined);
      return xs.length ? xs.reduce((a, b) => a + b, 0) / xs.length : W / 2;
    };
    row.sort((a, b) => key(a) - key(b));
    placeRow(
      row.map((c) => c.name),
      top + (maxDepth - d) * ROW,
    );
  }

  const curve = (a: { x: number; y: number }, b: { x: number; y: number }) => {
    const y1 = a.y + NODE_H / 2;
    const y2 = b.y - NODE_H / 2;
    const m = (y1 + y2) / 2;
    return `M${a.x.toFixed(1)} ${y1.toFixed(1)} C ${a.x.toFixed(1)} ${m.toFixed(1)}, ${b.x.toFixed(1)} ${m.toFixed(1)}, ${b.x.toFixed(1)} ${y2.toFixed(1)}`;
  };
  let markup = `<text x="14" y="${top - 18}" class="lab">surfaces</text><text x="14" y="${top + maxDepth * ROW + 4}" class="lab">foundations</text><text x="14" y="${familyY - 18}" class="lab">outside the workspace · pinned revisions</text>`;
  markup += `<line x1="0" x2="${W}" y1="${familyY - 30}" y2="${familyY - 30}" class="rule"/>`;
  markup += `<g class="edges">${crates
    .flatMap((c) => c.deps.map((d) => `<path d="${curve(pos.get(c.name)!, pos.get(d)!)}" data-from="${c.name}" data-to="${d}"/>`))
    .join("")}</g>`;
  markup += `<g class="ext-edges">${crates
    .flatMap((c) => c.ext.map((f) => `<path d="${curve(pos.get(c.name)!, pos.get(f)!)}" data-from="${c.name}" data-to="${esc(f)}"/>`))
    .join("")}</g>`;
  const maxLines = Math.max(...crates.map((c) => c.lines));
  markup += crates
    .map((c) => {
      const p = pos.get(c.name)!;
      const [, kind, colour] = role(c.name);
      const bar = Math.max(3, Math.sqrt(c.lines / maxLines) * (NODE_W - 12));
      const w = wasmOf.get(c.name);
      return `<g class="node ${kind}" data-node="${c.name}" data-w="${w?.page ? "page" : w?.ok ? "ok" : "no"}" tabindex="0" role="button" aria-label="${esc(`${c.name}, ${kind}, ${w?.page ? "runs in this page" : w?.ok ? "compiles to wasm32" : "does not compile to wasm32"}`)}" transform="translate(${(p.x - NODE_W / 2).toFixed(1)} ${(p.y - NODE_H / 2).toFixed(1)})" style="--c:${colour}"><rect width="${NODE_W}" height="${NODE_H}" rx="8"/><rect class="lb" x="6" y="${NODE_H - 5}" width="${bar.toFixed(1)}" height="2" rx="1"/><text x="${NODE_W / 2}" y="15.5" text-anchor="middle">${esc(c.name)}</text></g>`;
    })
    .join("");
  markup += families
    .concat("std")
    .map((f) => {
      const p = pos.get(f)!;
      return `<g class="node fam" data-node="${esc(f)}" tabindex="0" role="button" aria-label="${esc(f === "std" ? "std, the Rust standard library" : `${f}, a pinned Franken-suite project`)}" transform="translate(${(p.x - NODE_W / 2).toFixed(1)} ${(p.y - NODE_H / 2).toFixed(1)})"><rect width="${NODE_W}" height="${NODE_H}" rx="13"/><text x="${NODE_W / 2}" y="16.5" text-anchor="middle">${esc(f)}</text></g>`;
    })
    .join("");
  svg.setAttribute("viewBox", `0 0 ${W} ${H}`);
  svg.innerHTML = markup;
  // On a narrow screen the graph scrolls sideways: open it on the spine, not the left margin.
  const pane = svg.parentElement!;
  requestAnimationFrame(() => (pane.scrollLeft = (pane.scrollWidth - pane.clientWidth) / 2));

  const list = (names: string[]) => (names.length ? names.map((n) => `<code>${esc(n)}</code>`).join(" ") : '<span class="none">none</span>');
  const intro = () => {
    if (mode === "wasm") {
      const ok = wasm.filter((w) => w.ok);
      const page = wasm.filter((w) => w.page);
      side.innerHTML = `<p class="micro">wasm32-wasip1 · recorded cargo check</p><h4>${ok.length} of ${wasm.length} compile</h4><p>${page.length} of them run in this page: ${page.map((w) => `<code>${esc(w.name)}</code>`).join(" ")}.</p><p>The ${wasm.length - ok.length} that do not all sit on one path. ${esc(wasm.find((w) => w.name === "fa-journal")?.why ?? "")}</p><p>So the posting kernel, the registers, Notary, Lantern and the CLI run natively today, and this page uses the oracle for the journal and the production crates for everything around it.</p>`;
      return;
    }
    const verify = byName.get("fa-verify");
    side.innerHTML = `<p class="micro">${crates.length} crates · ${families.length} pinned projects · std</p><h4>Read it bottom up</h4><p>Each crate sits one row above the deepest crate it uses, so every edge points down. The bar under each name is its lines of code, on a square-root scale.</p><p><b class="ok-text">fa-verify</b> stands apart: ${verify ? `${fmt(verify.lines)} lines and ${fmt(verify.tests)} tests, ` : ""}its own BLAKE3 and SHA-512, and no dependencies at all, so whoever checks the books can audit the checker.</p><ul class="legend">${ROLE.map(([, kind, colour]) => `<li style="--k:${colour}">${kind}</li>`).join("")}</ul>`;
  };
  const show = (name: string) => {
    const c = byName.get(name);
    if (!c) {
      const used = crates.filter((x) => x.ext.includes(name)).map((x) => x.name);
      side.innerHTML = `<p class="micro">${name === "std" ? "The Rust standard library" : "A Franken-suite project, pinned at one revision"}</p><h4>${esc(name)}</h4><p>${name === "std" ? "Every crate uses it; fa-verify uses nothing else." : `Used directly by ${used.length} crate${used.length === 1 ? "" : "s"}.`}</p>${name === "std" ? "" : `<p class="k">Used by</p><p class="names">${list(used)}</p>`}`;
      return;
    }
    const [, kind] = role(c.name);
    const w = wasmOf.get(c.name);
    const wline = w
      ? `<p class="en-w ${w.page ? "page" : w.ok ? "ok" : "no"}"><b>${w.page ? "Runs in this page" : w.ok ? "Compiles to wasm32" : "Does not compile to wasm32"}</b>${w.why ? ` ${esc(w.why)}` : ""}${w.error ? `<code>${esc(w.error)}</code>` : ""}</p>`
      : "";
    side.innerHTML = `<p class="micro">${kind} · depth ${c.depth}</p>${wline}<h4>${esc(c.name)}</h4><p class="desc">${esc(c.desc.length > 260 ? `${c.desc.slice(0, 258)}…` : c.desc)}</p><div class="nums"><p><b class="num">${fmt(c.lines)}</b><span>lines</span></p><p><b class="num">${fmt(c.tests)}</b><span>tests</span></p><p><b class="num ok-text">0</b><span>unsafe</span></p></div><p class="k">Builds on</p><p class="names">${list(c.deps)}</p><p class="k">Pinned projects</p><p class="names">${list(c.ext)}</p><p class="k">Used by</p><p class="names">${list(users.get(c.name) ?? [])}</p>`;
  };
  const light = (name: string) => {
    svg.classList.toggle("focus", !!name);
    const near = new Set<string>([name]);
    if (byName.has(name)) {
      for (const d of byName.get(name)!.deps) near.add(d);
      for (const f of byName.get(name)!.ext) near.add(f);
      for (const u of users.get(name) ?? []) near.add(u);
    } else {
      for (const c of crates) if (c.ext.includes(name)) near.add(c.name);
    }
    for (const g of svg.querySelectorAll<SVGGElement>("[data-node]")) g.classList.toggle("near", near.has(g.dataset.node!));
    for (const g of svg.querySelectorAll<SVGGElement>("[data-node]")) g.classList.toggle("on", g.dataset.node === name);
    for (const e of svg.querySelectorAll<SVGPathElement>("path[data-from]")) {
      const hit = e.dataset.from === name || e.dataset.to === name;
      e.classList.toggle("hit", hit);
      e.classList.toggle("down", hit && e.dataset.from === name);
    }
  };
  const pick = (event: Event) => {
    const g = (event.target as Element).closest<SVGGElement>("[data-node]");
    if (!g) return;
    light(g.dataset.node!);
    show(g.dataset.node!);
  };
  svg.addEventListener("pointerover", pick);
  svg.addEventListener("focusin", pick);
  svg.addEventListener("click", pick);
  seg(root, "colour", (v) => {
    mode = v;
    svg.classList.toggle("wasm", v === "wasm");
    intro();
  });
  svg.addEventListener("pointerleave", () => {
    light("");
    intro();
  });
  intro();
}
