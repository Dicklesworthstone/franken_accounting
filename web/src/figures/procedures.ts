/**
 * The Lantern procedure registry as a field of tiles, one per procedure, grouped by family. Four dots
 * on each tile say where it ran in this chapter (filled: in the page; ringed: a recorded run of the
 * real fa binary). Filters dim what does not match; hovering or focusing a tile reads its row.
 */
import { $, $$, embedded, esc, seg } from "./lib";

type Run = "page" | "cli";
interface Row {
  summary: string;
  version: number;
  claim: string;
  evidence: string;
  complexity: string;
  tie: string;
  runs: Record<string, Run[]>;
  cal: { tp: number; fn: number; recall: number; clean: number; flagged: number; cleanUpper: number } | null;
}
interface Data {
  procs: Record<string, Row>;
  families: number;
  corpora: number;
  cases: [id: string, label: string, anchor: string][];
  cli: { procedures: string; net: string };
}

const pct = (bps: number) => `${(bps / 100).toLocaleString("en-US", { maximumFractionDigits: 2 })}%`;

export default function (root: HTMLElement) {
  const { procs, families, corpora, cases, cli } = embedded<Data>(root, "procs");
  const tiles = $$<HTMLButtonElement>(root, ".procs-tile");
  const detail = $(root, "[data-detail]");
  const find = $<HTMLInputElement>(root, "[data-find]");
  const ids = Object.keys(procs);
  const label = new Map(cases.map(([c, l]) => [c, l]));
  const anchor = new Map(cases.map(([c, , a]) => [c, a]));
  let filter = "all";
  let pinned = "";

  const overview = () => {
    const shown = tiles.filter((t) => !t.classList.contains("off")).length;
    const here = ids.filter((id) => Object.keys(procs[id]!.runs).length).length;
    const per = cases
      .map(([c, l]) => `<li><b class="procs-dot procs-dot-${c} procs-dot-page"></b>${esc(l)}<span>${ids.filter((id) => procs[id]!.runs[c]).length}</span></li>`)
      .join("");
    detail.innerHTML = `<p class="micro">The registry</p><div class="procs-d-stats"><p><b>${ids.length}</b>procedures</p><p><b>${families}</b>families</p><p><b>${ids.filter((id) => procs[id]!.cal).length}</b>calibrated</p><p><b>${here}</b>ran in this chapter</p></div><ul class="procs-d-cases">${per}</ul><p class="procs-d-hint">${shown} match the filter. Hover, tab to or click a procedure to read its row and where it ran.</p>`;
  };

  const runLine = (id: string, c: string, how: Run[]) => {
    const where = `<a class="txt" href="${anchor.get(c)}">${esc(label.get(c)!)}</a>`;
    const bits = how.map((h) =>
      h === "page"
        ? id === "trace.pro_rata"
          ? "in your browser, by production’s law through fa-money’s largest-remainder allocation"
          : "in your browser, through fa-reference’s independent implementation"
        : `in a recorded run of <code>fa</code> at <code>${(id === "ponzi.net_investment" ? cli.net : cli.procedures).slice(0, 8)}</code>`,
    );
    return `<li><b class="procs-dot procs-dot-${c} ${how.map((h) => `procs-dot-${h}`).join(" ")}"></b><span>${where}: ${bits.join("; ")}</span></li>`;
  };

  const show = (id: string) => {
    const p = procs[id];
    if (!p) return overview();
    const cal = p.cal
      ? `<p class="procs-d-cal procs-d-ok">Calibrated. Found ${p.cal.tp} of ${p.cal.tp + p.cal.fn} planted instances across ${corpora} synthetic books: recall at least <b>${pct(p.cal.recall)}</b> (95% Wilson lower bound). Flagged ${p.cal.flagged} of ${p.cal.clean.toLocaleString("en-US")} clean-control entries, a rate under ${pct(p.cal.cleanUpper)} at 95%.</p>`
      : `<p class="procs-d-cal">Uncalibrated: the registry claims no measured rates for it.</p>`;
    const where = Object.entries(p.runs);
    const ran = where.length
      ? `<ul class="procs-d-ran">${where.map(([c, how]) => runLine(id, c, how)).join("")}</ul>`
      : `<p class="procs-d-ran none">Not run in this chapter.</p>`;
    detail.innerHTML = `<p class="micro">${esc(p.evidence)} · version ${p.version} · ${esc(p.claim)} claim</p><p class="procs-d-id"><code>${esc(id)}</code></p><p class="procs-d-sum">${esc(p.summary)}</p>${ran}<dl class="procs-d-facts"><div><dt>Cost</dt><dd>${esc(p.complexity)}</dd></div><div><dt>Tie-break</dt><dd>${esc(p.tie)}</dd></div></dl>${cal}<p class="procs-d-run"><code>fa procedure run ${esc(id)} --json</code></p>`;
  };

  const apply = () => {
    const q = find.value.trim().toLowerCase();
    for (const t of tiles) {
      const id = t.dataset.id!;
      const p = procs[id]!;
      const passes =
        (filter === "all" || (filter === "cal" && !!p.cal) || (filter === "here" && Object.keys(p.runs).length > 0) || !!p.runs[filter]) &&
        (!q || id.includes(q) || p.summary.toLowerCase().includes(q));
      t.classList.toggle("off", !passes);
    }
    for (const fam of $$(root, ".procs-fam")) fam.classList.toggle("off", !$$(fam, ".procs-tile:not(.off)").length);
    root.dataset.case = label.has(filter) ? filter : "";
    if (!pinned) overview();
  };

  const grid = $(root, "[data-grid]");
  grid.addEventListener("pointerover", (event) => {
    const t = (event.target as Element).closest<HTMLButtonElement>(".procs-tile");
    if (t) show(t.dataset.id!);
  });
  grid.addEventListener("pointerleave", () => (pinned ? show(pinned) : overview()));
  grid.addEventListener("focusin", (event) => {
    const t = (event.target as Element).closest<HTMLButtonElement>(".procs-tile");
    if (t) show(t.dataset.id!);
  });
  grid.addEventListener("click", (event) => {
    const t = (event.target as Element).closest<HTMLButtonElement>(".procs-tile");
    if (!t) return;
    pinned = pinned === t.dataset.id ? "" : t.dataset.id!;
    for (const x of tiles) x.classList.toggle("pinned", x.dataset.id === pinned);
    pinned ? show(pinned) : overview();
  });
  find.addEventListener("input", apply);
  seg(root, "pfilter", (v) => {
    filter = v;
    apply();
  });
  apply();
}
