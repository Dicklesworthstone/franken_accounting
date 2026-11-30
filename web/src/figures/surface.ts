/**
 * The agent surface: the MCP clusters as a treemap sized by tool count, searchable across tools and
 * CLI verbs, with one real robot-mode envelope annotated field by field. All of it is read from
 * registries/verbs.toml (and one recorded run) when the page is built.
 */
import { $, embedded, esc, onWidth } from "./lib";

interface Tool {
  name: string;
  verb: string;
  subs: string[];
}
interface Cluster {
  name: string;
  doc: string;
  onDemand: boolean;
  tools: Tool[];
}
interface Verb {
  name: string;
  summary: string;
  subs: string[];
  writes: boolean;
}
interface Data {
  clusters: Cluster[];
  verbs: Verb[];
  fields: string[];
  recorded: Record<string, unknown>;
}

interface Rect {
  x: number;
  y: number;
  w: number;
  h: number;
}

/** Squarified treemap (Bruls, Huizing, van Wijk): rows that keep tiles close to square. */
function squarify(values: number[], box: Rect): Rect[] {
  const out: Rect[] = new Array(values.length);
  const total = values.reduce((a, b) => a + b, 0);
  const scale = (box.w * box.h) / total;
  const order = values.map((v, i) => [v * scale, i] as const).sort((a, b) => b[0] - a[0]);
  let rect = { ...box };
  let row: (readonly [number, number])[] = [];
  const worst = (r: (readonly [number, number])[], side: number) => {
    const s = r.reduce((a, b) => a + b[0], 0);
    const max = Math.max(...r.map((x) => x[0]));
    const min = Math.min(...r.map((x) => x[0]));
    return Math.max((side * side * max) / (s * s), (s * s) / (side * side * min));
  };
  const lay = (r: (readonly [number, number])[]) => {
    const s = r.reduce((a, b) => a + b[0], 0);
    if (rect.w >= rect.h) {
      const w = s / rect.h;
      let y = rect.y;
      for (const [a, i] of r) {
        out[i] = { x: rect.x, y, w, h: a / w };
        y += a / w;
      }
      rect = { x: rect.x + w, y: rect.y, w: rect.w - w, h: rect.h };
    } else {
      const h = s / rect.w;
      let x = rect.x;
      for (const [a, i] of r) {
        out[i] = { x, y: rect.y, w: a / h, h };
        x += a / h;
      }
      rect = { x: rect.x, y: rect.y + h, w: rect.w, h: rect.h - h };
    }
  };
  for (const item of order) {
    const side = Math.min(rect.w, rect.h);
    if (!row.length || worst([...row, item], side) <= worst(row, side)) row.push(item);
    else {
      lay(row);
      row = [item];
    }
  }
  if (row.length) lay(row);
  return out;
}

const FIELD: Record<string, string> = {
  v: "Envelope version. A reader checks it before anything else.",
  event: "Names the schema of `data`. One event per stdout line.",
  book: "The book’s id, on every book event.",
  coordinate: "Where the answer was read: branch, known_at (a recorded sequence) and effective.",
  data: "The payload. For an error event, the refusal: its code, message, fix and cite.",
  certificate: "The replay certificate on certified reports; null on a refusal.",
  authority: "Who acted and under what: embedded-owner, mcp-launch-config or issued-token, with the exact ops.",
  warnings: "Non-refusal diagnostics.",
  next_actions: "Follow-up commands and why. Empty when there is nothing to do.",
};

function pretty(value: unknown, depth = 0, key = ""): string {
  const pad = "  ".repeat(depth + 1);
  const end = "  ".repeat(depth);
  if (typeof value === "string") {
    const shown = value.length > 40 ? `${value.slice(0, 16)}…${value.slice(-6)}` : value;
    return `<span class="s" title="${esc(value)}">"${esc(shown)}"</span>`;
  }
  if (typeof value === "number") return `<span class="n">${value}</span>`;
  if (typeof value === "boolean" || value === null) return `<span class="b">${value}</span>`;
  if (Array.isArray(value)) return value.length ? `[${value.map((v) => pretty(v, depth + 1)).join(", ")}]` : "[]";
  const entries = Object.entries(value as Record<string, unknown>);
  const parts = entries.map(
    ([k, v]) => `<span class="k${depth === 0 ? " kt" : ""}"${depth === 0 ? ` data-key="${esc(k)}"` : ""}>"${esc(k)}"</span>: ${pretty(v, depth + 1, k)}`,
  );
  // Small objects stay on one line, as a reader of robot output would print them.
  const flat = `{${parts.join(", ")}}`;
  if (depth > 0 && flat.replace(/<[^>]+>/g, "").length + depth * 2 + key.length < 100) return flat;
  return `{\n${parts.map((p) => pad + p).join(",\n")}\n${end}}`;
}

/** Part-of-whole bars: label, part, whole. */
const props = (rows: [string, number, number][]) =>
  `<ul class="ag-sf-props">${rows
    .map(([label, part, whole]) => `<li><span>${esc(label)}</span><b class="num">${part}<small>/${whole}</small></b><i style="--w:${((part / whole) * 100).toFixed(1)}%"></i></li>`)
    .join("")}</ul>`;

export default function (root: HTMLElement) {
  const data = embedded<Data>(root, "surface");
  const map = $(root, "[data-treemap]");
  const detail = $(root, "[data-detail]");
  const search = $<HTMLInputElement>(root, "[data-search]");
  const env = $(root, "[data-env]");
  const keys = $(root, "[data-env-keys]");
  const verbByName = new Map(data.verbs.map((v) => [v.name, v]));
  let focus = -1;
  let query = "";

  const cli = (t: Tool) => `fa ${t.verb}${t.subs.length === 1 ? ` ${t.subs[0]}` : t.subs.length ? ` ${t.subs.join("|")}` : ""}`;
  const matches = (c: Cluster) =>
    !query ||
    c.name.includes(query) ||
    c.tools.some((t) => t.name.includes(query) || t.verb.includes(query) || t.subs.some((s) => s.includes(query)));

  const showCluster = (i: number) => {
    const c = data.clusters[i]!;
    detail.innerHTML = `<p class="micro">${c.onDemand ? "On demand · <code>--cluster " + esc(c.name) + "</code>" : "Loaded at launch"}</p><h4>${esc(c.name)} <span class="num">${c.tools.length} tool${c.tools.length > 1 ? "s" : ""}</span></h4><p class="doc">${esc(c.doc)}</p><ol class="ag-sf-tools">${c.tools
      .map((t) => {
        const v = verbByName.get(t.verb);
        return `<li><code class="mcp">${esc(t.name)}</code><code class="cli">${esc(cli(t))}</code>${v?.writes ? '<i class="w">writes</i>' : ""}</li>`;
      })
      .join("")}</ol>`;
  };
  const showSearch = () => {
    const tools = data.clusters.flatMap((c) =>
      c.tools.filter((t) => t.name.includes(query) || t.verb.includes(query) || t.subs.some((s) => s.includes(query))).map((t) => ({ c, t })),
    );
    const verbs = data.verbs.filter((v) => v.name.includes(query) || v.subs.some((s) => s.includes(query)));
    detail.innerHTML = `<p class="micro">“${esc(query)}” · ${tools.length} tool${tools.length === 1 ? "" : "s"} · ${verbs.length} verb${verbs.length === 1 ? "" : "s"}</p><ol class="ag-sf-tools">${tools
      .slice(0, 12)
      .map(({ c, t }) => `<li><code class="mcp">${esc(c.name)}/${esc(t.name)}</code><code class="cli">${esc(cli(t))}</code></li>`)
      .join("")}</ol>${verbs.length ? `<ol class="ag-sf-verbs">${verbs
      .slice(0, 6)
      .map((v) => `<li><code>fa ${esc(v.name)}</code><span>${esc(v.summary.length > 150 ? `${v.summary.slice(0, 148)}…` : v.summary)}</span></li>`)
      .join("")}</ol>` : ""}`;
  };
  const showIntro = () => {
    const onDemand = data.clusters.filter((c) => c.onDemand);
    const launch = data.clusters.filter((c) => !c.onDemand);
    detail.innerHTML = `<p class="micro">${data.clusters.length} clusters · ${data.clusters.reduce((n, c) => n + c.tools.length, 0)} tools</p><h4>Start small, load on demand</h4><p class="doc">An MCP session launches with ${launch.length} clusters, ${launch.reduce((n, c) => n + c.tools.length, 0)} tools: ${launch.map((c) => `<code>${esc(c.name)}</code>`).join(" ")}. The other ${onDemand.length} load with <code>--cluster</code>, so an agent sees the tools for its job and not the rest.</p><p class="doc"><code>fa.draft</code> has no promote tool. Promotion to trunk is a person’s act on the host.</p>${props([
      ["Tools in a fresh MCP session", launch.reduce((n, c) => n + c.tools.length, 0), data.clusters.reduce((n, c) => n + c.tools.length, 0)],
      ["CLI verbs that can write", data.verbs.filter((v) => v.writes).length, data.verbs.length],
      ["CLI verbs an MCP tool reaches", new Set(data.clusters.flatMap((c) => c.tools.map((t) => t.verb))).size, data.verbs.length],
    ])}<p class="doc hint">Hover a tile for its tools and the CLI verbs behind them, or search.</p>`;
  };

  const draw = (width: number) => {
    const h = width < 560 ? 520 : width < 900 ? 440 : 400;
    map.style.height = `${h}px`;
    const rects = squarify(
      data.clusters.map((c) => c.tools.length),
      { x: 0, y: 0, w: width, h },
    );
    map.innerHTML = `<ul class="ag-sf-tiles" aria-label="MCP tool clusters, sized by tool count">${data.clusters
      .map((c, i) => {
        const r = rects[i]!;
        const small = r.w < 92 || r.h < 46;
        return `<li style="left:${r.x.toFixed(1)}px;top:${r.y.toFixed(1)}px;width:${r.w.toFixed(1)}px;height:${r.h.toFixed(1)}px"><button type="button" class="ag-sf-tile ${c.onDemand ? "od" : "dflt"} ${small ? "small" : ""} ${matches(c) ? "" : "dim"} ${i === focus ? "on" : ""}" data-i="${i}" aria-label="${esc(c.name)}: ${c.tools.length} tools, ${c.onDemand ? "loaded on demand" : "loaded at launch"}"><b>${esc(c.name.replace(/^fa\./, ""))}</b><span class="num">${c.tools.length}</span></button></li>`;
      })
      .join("")}</ul>`;
  };
  const refresh = () => {
    for (const t of map.querySelectorAll<HTMLElement>(".ag-sf-tile")) {
      const i = Number(t.dataset.i);
      t.classList.toggle("dim", !matches(data.clusters[i]!));
      t.classList.toggle("on", i === focus);
    }
  };

  map.addEventListener("pointerover", (event) => {
    const t = (event.target as Element).closest<HTMLElement>(".ag-sf-tile");
    if (!t) return;
    focus = Number(t.dataset.i);
    refresh();
    showCluster(focus);
  });
  map.addEventListener("click", (event) => {
    const t = (event.target as Element).closest<HTMLElement>(".ag-sf-tile");
    if (!t) return;
    focus = Number(t.dataset.i);
    refresh();
    showCluster(focus);
  });
  map.addEventListener("focusin", (event) => {
    const t = (event.target as Element).closest<HTMLElement>(".ag-sf-tile");
    if (!t) return;
    focus = Number(t.dataset.i);
    refresh();
    showCluster(focus);
  });
  search.addEventListener("input", () => {
    query = search.value.trim().toLowerCase().replace(/^fa[ .]/, "");
    focus = -1;
    refresh();
    if (query) showSearch();
    else showIntro();
  });

  // The recorded envelope, with each top-level key explained beside it.
  env.innerHTML = pretty(data.recorded);
  keys.innerHTML = data.fields
    .concat(["event", "data"])
    .filter((k, i, all) => all.indexOf(k) === i && k in data.recorded)
    .sort((a, b) => Object.keys(data.recorded).indexOf(a) - Object.keys(data.recorded).indexOf(b))
    .map((k) => `<li data-key="${esc(k)}"><code>${esc(k)}</code><span>${esc(FIELD[k] ?? "").replace(/`([^`]+)`/g, "<code>$1</code>")}</span></li>`)
    .join("");
  const light = (k: string) => {
    for (const el of root.querySelectorAll<HTMLElement>(".ag-sf-env [data-key]")) el.classList.toggle("on", el.dataset.key === k);
  };
  root.querySelector(".ag-sf-env")!.addEventListener("pointerover", (event) => {
    const el = (event.target as Element).closest<HTMLElement>("[data-key]");
    light(el?.dataset.key ?? "");
  });

  showIntro();
  onWidth(map, draw);
}
