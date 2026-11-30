/**
 * A partial view of a real book: the museum example's 103 accumulator leaves under their signed root.
 * The engine (fa-verify's library) checks the signature and the complete prefix, then cuts one
 * fa:acc-inclusion-proof:v1 file per chosen leaf; the unchanged fa-verify binary checks each file the
 * way an examiner would, with nothing but that file, the checkpoint and the book's public key.
 */
import { call, verify } from "../client/engine";
import { $, embedded, esc, onWidth, seen, seg, toggle } from "./lib";
import { bytesOf, civil, fetchBytes, hexOf, plural } from "./_proof-util";

interface Leaf {
  k: number;
  c: number;
  s: number;
  o: number;
  d: number | null;
  n: number;
  h: string;
  a: string[];
  u: number[];
}
interface Cut {
  i: number;
  bytes: number;
  proof: string;
  path: string[];
  ok: boolean;
  error: string | null;
}
interface View {
  ok: boolean;
  error?: string;
  checkpoint: { book: string; through_seq: number; leaf_count: number; root: string; oid: string; bytes: number; signed_by: string[] };
  fab_bytes: number;
  prefix_bytes: number;
  leaves: Leaf[];
  proofs: Cut[];
  ms: number;
}
interface Data {
  key: string;
  files: { fab: string; checkpoint: string };
  codes: Record<string, { code: string; name: string }>;
}

/** What a leaf is: its envelope's kind and, for an entry, its class (registries/entry_classes.toml). */
const KINDS: [test: (l: Leaf) => boolean, id: string, label: string][] = [
  [(l) => l.k === 1 && l.c === 12, "post", "Migration posting"],
  [(l) => l.k === 1 && l.c === 22, "mctl", "MigrationControl"],
  [(l) => l.k === 1 && l.c === 17, "sctl", "SchemaControl"],
  [(l) => l.k === 2, "att", "Attestation"],
  [(l) => l.k === 3, "imp", "Import receipt"],
  [(l) => l.k === 5, "sup", "Supplemental evidence"],
  [() => true, "oth", "Other record"],
];
const kindOf = (l: Leaf) => KINDS.find(([t]) => t(l))!;

/** RFC 6962's split: the largest power of two smaller than n. */
const split = (n: number) => {
  let k = 1;
  while (k << 1 < n) k <<= 1;
  return k;
};
interface Span {
  lo: number;
  hi: number;
  height: number;
  kids?: [Span, Span];
}
const shape = (lo: number, hi: number): Span => {
  if (hi - lo === 1) return { lo, hi, height: 0 };
  const k = lo + split(hi - lo);
  const a = shape(lo, k);
  const b = shape(k, hi);
  return { lo, hi, height: 1 + Math.max(a.height, b.height), kids: [a, b] };
};
/** The sibling spans of leaf m's audit path, leaf to root: the same recursion as the engine's `path`. */
const siblings = (m: number, s: Span): Span[] => {
  if (!s.kids) return [];
  const [a, b] = s.kids;
  return m < a.hi ? [...siblings(m, a), b] : [...siblings(m, b), a];
};
const key = (s: Span) => `${s.lo}:${s.hi}`;

const W = 1000;
const PAD = 18;
const LEVEL = 34;
const TOP = 34;

export default async function (root: HTMLElement) {
  const data = embedded<Data>(root, "partial");
  const svg = $<SVGSVGElement>(root, "[data-tree]");
  const nums = $(root, "[data-nums]");
  const filesEl = $(root, "[data-files]");
  const results = $(root, "[data-results]");
  const cmd = $(root, "[data-cmd]");
  const legend = $(root, "[data-legend]");
  const hint = $(root, "[data-hint]");
  const runBtn = $<HTMLButtonElement>(root, "[data-run]");

  let fabHex = "";
  let cpHex = "";
  let cpBytes: Uint8Array = new Uint8Array();
  let leaves: Leaf[] = [];
  let tree: Span | undefined;
  let picks: number[] = [];
  let view: View | undefined;
  let verdicts = new Map<number, { ok: boolean; why: string }>();
  let alter = false;
  let focus = 0;
  let token = 0;
  let running = false;

  const vidOf = (code: string) => Object.entries(data.codes).find(([, v]) => v.code === code)?.[0];
  const preset = (id: string): number[] => {
    if (id === "june") return leaves.flatMap((l, i) => (l.k === 1 && l.c === 12 && l.d === 19904 ? [i] : []));
    const code = id === "sales" ? "474135" : id === "payroll" ? "513110" : "";
    const vid = code && vidOf(code);
    if (vid) return leaves.flatMap((l, i) => (l.a.includes(vid) ? [i] : []));
    return picks;
  };
  /** Up to two accounts by code and name; an account outside the report's department by its internal ID. */
  const accountText = (l: Leaf) => {
    if (!l.a.length) return "no accounts";
    const known = l.a.filter((a) => data.codes[a]);
    const shown = [...known, ...l.a.filter((a) => !data.codes[a])].slice(0, 2);
    const words = shown.map((a) => (data.codes[a] ? `${data.codes[a]!.code} ${data.codes[a]!.name}` : `account ${a.slice(0, 8)}…`));
    const rest = l.a.length - shown.length;
    return `${words.join(" · ")}${rest > 0 ? ` · +${rest} more` : ""}`;
  };
  const leafText = (i: number) => {
    const l = leaves[i]!;
    return `Leaf ${i} · sequence ${l.s} · ${kindOf(l)[2]}${l.d !== null ? ` · effective ${civil(l.d)}` : ""}`;
  };

  /** The tree: inner nodes over the middle of their span, leaves along the bottom as bars by kind. */
  /** Wide screens: leaves along the bottom, root on top. Phones: the tree on its side, one leaf per row. */
  let vertical = false;
  const draw = () => {
    if (!tree) return;
    const t = tree;
    const n = leaves.length;
    const VW = 400;
    const ROWH = 7.4;
    const VTOP = 46;
    const BASEX = 296;
    const VLEVEL = (BASEX - 22) / t.height;
    const step = (W - 2 * PAD) / n;
    const BASE = TOP + t.height * LEVEL;
    // Where a node sits, and where a leaf's bar starts, in either orientation.
    const at = (s: Span): [number, number] =>
      vertical ? [BASEX - s.height * VLEVEL, VTOP + ((s.lo + s.hi) / 2) * ROWH] : [PAD + ((s.lo + s.hi) / 2) * step, BASE - s.height * LEVEL];
    const barAt = (i: number): [number, number] => (vertical ? [BASEX + 6, VTOP + (i + 0.5) * ROWH] : [PAD + (i + 0.5) * step, BASE + 6]);
    const pickSet = new Set(picks);
    const anc = new Set<string>();
    const sib = new Set<string>();
    for (const m of picks) {
      const walk = (s: Span) => {
        anc.add(key(s));
        if (s.kids) walk(m < s.kids[0].hi ? s.kids[0] : s.kids[1]);
      };
      walk(t);
      for (const s of siblings(m, t)) sib.add(key(s));
    }
    const altered = alter && picks.length ? picks[0] : -1;
    const f = (v: number) => v.toFixed(1);
    let edges = "";
    let dots = "";
    const node = (s: Span) => {
      const k = key(s);
      if (!s.kids) return;
      const [sx, sy] = at(s);
      for (const c of s.kids) {
        const on = anc.has(k) && anc.has(key(c));
        const [cx, cy] = c.kids ? at(c) : barAt(c.lo);
        edges += `<path class="e${on ? " on" : ""}" d="M${f(sx)} ${f(sy)} L ${f(cx)} ${f(cy)}"/>`;
        node(c);
      }
      const cls = anc.has(k) ? "anc" : sib.has(k) ? "sib" : "";
      dots += s === t ? "" : `<circle class="nd ${cls}" cx="${f(sx)}" cy="${f(sy)}" r="${cls === "sib" ? 4.6 : cls === "anc" ? 3.8 : 2.4}"><title>${s.hi - s.lo} leaves, ${s.lo}–${s.hi - 1}</title></circle>`;
    };
    node(t);
    const bars = leaves
      .map((l, i) => {
        const [, id] = kindOf(l);
        const state = pickSet.has(i) ? (i === altered ? "pick alt" : "pick") : sib.has(`${i}:${i + 1}`) ? "sib" : picks.length ? "hid" : "";
        const v = verdicts.get(i);
        const mark = v ? (v.ok ? " ok" : " bad") : "";
        const rect = vertical
          ? `<rect x="${BASEX + 6}" y="${f(VTOP + i * ROWH + 0.7)}" width="${pickSet.has(i) ? 44 : 30}" height="${f(ROWH - 1.4)}" rx="1.6"/>`
          : `<rect x="${f(PAD + i * step + 0.6)}" y="${BASE + 6}" width="${f(Math.max(1.6, step - 1.2))}" height="30" rx="1.6"/>`;
        return `<g class="lf k-${id} ${state}${mark}" data-i="${i}" tabindex="${i === focus ? 0 : -1}" role="checkbox" aria-checked="${pickSet.has(i)}" aria-label="${esc(leafText(i))}"><title>${esc(`${leafText(i)}\n${accountText(l)}\nleaf hash ${l.h}`)}</title>${rect}</g>`;
      })
      .join("");
    const labels = picks
      .map((i) =>
        vertical
          ? `<text class="pl" x="${BASEX + 56}" y="${f(VTOP + (i + 0.5) * ROWH + 3.5)}" text-anchor="start">${i}</text>`
          : `<text class="pl" x="${f(PAD + (i + 0.5) * step)}" y="${BASE + 52}">${i}</text>`,
      )
      .join("");
    const cp = view?.checkpoint;
    const [rx, ry] = at(t);
    const label = cp ? `root ${cp.root.slice(0, 10)}… · signed` : "root";
    const rootBox = vertical
      ? `<path class="e on" d="M${f(rx)} ${f(ry)} L ${f(rx)} 30"/><g class="rt"><rect x="${f(rx - 14)}" y="6" width="236" height="26" rx="8"/><text x="${f(rx + 104)}" y="23">${label}</text></g>`
      : `<g class="rt"><rect x="${rx - 118}" y="${TOP - 26}" width="236" height="26" rx="8"/><text x="${rx}" y="${TOP - 9}">${label}</text></g>`;
    svg.classList.toggle("vert", vertical);
    svg.setAttribute("viewBox", vertical ? `0 0 ${VW} ${f(VTOP + n * ROWH + 12)}` : `0 0 ${W} ${BASE + 62}`);
    svg.innerHTML = `<g class="edges">${edges}</g>${dots}${rootBox}<g class="bars">${bars}</g>${labels}`;
  };
  onWidth(svg.parentElement!, (w) => {
    const v = w < 560;
    if (v === vertical) return;
    vertical = v;
    draw();
  });

  const legendHtml = () => {
    const counts = new Map<string, number>();
    for (const l of leaves) counts.set(kindOf(l)[1], (counts.get(kindOf(l)[1]) ?? 0) + 1);
    legend.innerHTML =
      KINDS.filter(([, id]) => counts.has(id))
        .map(([, id, label]) => `<li class="k-${id}">${label} · ${counts.get(id)}</li>`)
        .join("") + `<li class="k-sibhash">A hash in some audit path</li><li class="k-anc">Recomputed by the examiner</li>`;
  };

  const numbers = () => {
    if (!view) return;
    const files = view.proofs.reduce((t, p) => t + p.bytes, 0);
    const hashes = view.proofs.reduce((t, p) => t + p.path.length, 0);
    const distinct = new Set(view.proofs.flatMap((p) => p.path)).size;
    const sent = files + view.checkpoint.bytes;
    const hidden = leaves.length - picks.length;
    nums.innerHTML = `<div><b>${picks.length}</b><span>of ${leaves.length} leaves handed over</span></div>
<div><b>${sent.toLocaleString("en-US")}</b><span>bytes, of the ${view.fab_bytes.toLocaleString("en-US")}-byte bundle</span></div>
<div><b>${hashes}</b><span>path hashes (${distinct} distinct) stand in for ${plural(hidden, "record")} never sent</span></div>
<div><b class="mono">${view.checkpoint.root.slice(0, 8)}</b><span>signed root over ${view.checkpoint.leaf_count} leaves, through sequence ${view.checkpoint.through_seq}</span></div>`;
  };

  const fileList = () => {
    if (!view) return;
    const pad = (i: number) => String(i).padStart(3, "0");
    filesEl.innerHTML =
      `<li class="pv-f cp"><b>checkpoint.bin</b><span>${view.checkpoint.bytes} bytes · the signed tree head, the same file for every leaf</span></li>` +
      view.proofs
        .map((p) => {
          const l = leaves[p.i]!;
          const v = verdicts.get(p.i);
          return `<li class="pv-f${v ? (v.ok ? " ok" : " bad") : ""}" data-i="${p.i}"><b>leaf-${pad(p.i)}.proof</b><span>${p.bytes} bytes · ${esc(kindOf(l)[2])} · sequence ${l.s}${l.d !== null ? ` · ${civil(l.d)}` : ""} · ${p.path.length} hashes</span><span class="pv-acc">${esc(accountText(l))}</span>${
            v ? `<em>${v.ok ? "✓ verified" : `✗ ${esc(v.why)}`}</em>` : ""
          }</li>`;
        })
        .join("");
    const first = view.proofs[0];
    cmd.innerHTML = first
      ? `<span class="c">$</span> fa-verify inclusion leaf-${pad(first.i)}.proof --checkpoint checkpoint.bin --key <span class="h" title="${data.key}">${data.key.slice(0, 12)}…${data.key.slice(-6)}</span> --json`
      : `<span class="c"># Select at least one leaf.</span>`;
    runBtn.disabled = running || !view.proofs.length;
  };

  /** Ask the engine for the proofs of the current picks (and the leaves, the first time). */
  const cut = async () => {
    const mine = ++token;
    const reply = (await call("proof.view", {
      fab: fabHex,
      checkpoint: cpHex,
      key: data.key,
      pick: picks,
      ...(alter && picks.length ? { flip: { leaf: picks[0], byte: 60 } } : {}),
    })) as View;
    if (mine !== token) return;
    if (!reply.ok) {
      results.innerHTML = `<p class="no-text">${esc(reply.error ?? "the engine refused")}</p>`;
      return;
    }
    view = reply;
    if (!leaves.length) {
      leaves = reply.leaves;
      tree = shape(0, leaves.length);
      legendHtml();
    }
    verdicts = new Map();
    results.innerHTML = `<p class="pv-wait">${picks.length ? `${plural(picks.length, "file")} ready. The engine cut ${picks.length === 1 ? "it" : "them"} in ${reply.ms.toFixed(0)} ms after checking all ${leaves.length} leaves against the signed root.` : "Select leaves to hand over."}</p>`;
    draw();
    numbers();
    fileList();
  };

  const setPicks = (next: number[], mode?: string) => {
    picks = [...new Set(next)].sort((a, b) => a - b).slice(0, 24);
    if (mode) pickSeg.set(mode);
    hint.textContent = picks.length >= 24 ? "At most 24 leaves in this figure." : "Or select leaves in the tree.";
    void cut();
  };
  const pickSeg = seg(root, "pick", (v) => {
    if (!leaves.length) return;
    if (v === "own") return setPicks(picks.length ? picks : [focus], "own");
    setPicks(preset(v));
  });
  toggle(root, "alter", (on) => {
    alter = on;
    void cut();
  });

  const flipLeaf = (i: number) => {
    focus = i;
    setPicks(picks.includes(i) ? picks.filter((p) => p !== i) : [...picks, i], "own");
  };
  svg.addEventListener("click", (event) => {
    const g = (event.target as Element).closest<SVGGElement>("[data-i]");
    if (g) flipLeaf(Number(g.dataset.i));
  });
  // One tab stop for the whole row of leaves: arrows move, Enter or Space picks.
  svg.addEventListener("keydown", (event) => {
    const g = (event.target as Element).closest<SVGGElement>("[data-i]");
    if (!g || !leaves.length) return;
    const i = Number(g.dataset.i);
    const move = (vertical
      ? { ArrowDown: 1, ArrowUp: -1, ArrowRight: 10, ArrowLeft: -10, Home: -1e9, End: 1e9 }
      : { ArrowRight: 1, ArrowLeft: -1, ArrowUp: 10, ArrowDown: -10, Home: -1e9, End: 1e9 })[event.key as "Home"];
    if (move !== undefined) {
      event.preventDefault();
      focus = Math.max(0, Math.min(leaves.length - 1, i + move));
      draw();
      $(svg, `[data-i="${focus}"]`).focus();
    } else if (event.key === "Enter" || event.key === " ") {
      event.preventDefault();
      flipLeaf(i);
    }
  });

  runBtn.addEventListener("click", async () => {
    if (!view || running) return;
    running = true;
    runBtn.disabled = true;
    const proofs = view.proofs;
    const mine = token;
    results.innerHTML = `<p class="pv-wait">Running fa-verify once per file…</p>`;
    let total = 0;
    let ok = 0;
    try {
      for (const p of proofs) {
        const name = `leaf-${String(p.i).padStart(3, "0")}.proof`;
        const files = new Map([
          ["checkpoint.bin", cpBytes],
          [name, bytesOf(p.proof)],
        ]);
        const r = await verify(["inclusion", `/data/${name}`, "--checkpoint", "/data/checkpoint.bin", "--key", data.key, "--json"], files);
        if (mine !== token) return;
        total += r.ms;
        const report = r.json as { verdict?: string; checks?: { check: string; result: string; reason: string | null }[] } | null;
        const failed = report?.checks?.find((c) => c.result !== "pass");
        const good = r.code === 0 && report?.verdict === "verified";
        ok += good ? 1 : 0;
        verdicts.set(p.i, { ok: good, why: failed?.reason ?? (good ? "" : `exit ${r.code}`) });
        draw();
        fileList();
      }
      results.innerHTML = `<p class="${ok === proofs.length ? "ok-text" : "no-text"}"><b>${ok} of ${proofs.length}</b> files verified by fa-verify in ${total.toFixed(0)} ms, each against the root signed in checkpoint.bin.${
        ok === proofs.length
          ? ` The examiner learns that ${proofs.length === 1 ? "this leaf is" : "these leaves are"} in the book the key signed, and nothing about the other ${leaves.length - proofs.length}.`
          : " A changed record no longer hashes to its place under the signed root, so its path leads nowhere."
      }</p>`;
    } catch (error) {
      results.innerHTML = `<p class="no-text">${esc(String(error))}</p>`;
    } finally {
      running = false;
      runBtn.disabled = !view?.proofs.length;
    }
  });

  // Placeholder tree until the book arrives: the shape alone.
  svg.setAttribute("viewBox", `0 0 ${W} 330`);
  svg.innerHTML = `<text class="pv-load" x="${W / 2}" y="160">Loading the museum book…</text>`;
  seen(root, async () => {
    try {
      const [fab, cp] = await Promise.all([fetchBytes(data.files.fab), fetchBytes(data.files.checkpoint)]);
      fabHex = hexOf(fab);
      cpBytes = cp;
      cpHex = hexOf(cp);
      // The first call returns the leaves; presets need them, so pick after it.
      await cut();
      setPicks(preset(pickSeg.value || "june"));
    } catch (error) {
      svg.innerHTML = `<text class="pv-load" x="${W / 2}" y="160">${esc(String(error))}</text>`;
    }
  });
}
