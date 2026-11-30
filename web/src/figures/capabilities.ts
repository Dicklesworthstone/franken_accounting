/**
 * Ten capability templates against twelve acts, decided in this tab by fa-policy. Each profile gets the widest
 * capability its template allows: every op in its ceiling, plus the caveats the template requires
 * (books, redaction, expiry, a known-at pin). The matrix of ops comes from the registry at build
 * time; the engine checks it against fa-policy's compiled tables cell by cell.
 */
import { call } from "../client/engine";
import { $, $$, esc } from "./lib";

interface Act {
  act: string;
  ok: boolean;
  code?: string;
  kind?: string;
  caveat?: string;
  message?: string;
  cite?: string;
  fix?: string;
}
interface Template {
  name: string;
  cli: string;
  base: string;
  external: boolean;
  ceiling: string[];
  default: string[];
  required: string[];
  summary: string;
  acts: Act[];
}

const ACTS: Record<string, string> = {
  read: "Read at the head",
  rehearse: "Rehearse a posting",
  post_open: "Post into an open period",
  post_softclosed: "Post into a soft-closed period",
  post_closed: "Post into a closed period",
  draft: "Plan into a draft",
  promote: "Promote an agent draft",
  approve: "Record an approval",
  close: "Close a period",
  restate: "Restate",
  issue: "Issue a capability",
  hold: "Place a legal hold",
};
const md = (s: string) => esc(s).replace(/`([^`]+)`/g, "<code>$1</code>");

export default async function (root: HTMLElement) {
  const grid = $(root, "[data-acts]");
  const panel = $(root, "[data-panel]");
  const parity = $(root, "[data-parity]");
  const never = $(root, "[data-never]");
  const r = await call("agents.templates");
  if (!r.ok) {
    grid.innerHTML = `<p class="ag-wait">The engine did not answer: ${esc(String(r.error))}</p>`;
    return;
  }
  const templates = r.templates as Template[];
  const acts = Object.keys(ACTS);
  parity.innerHTML = `fa-policy’s compiled ceilings agree with <code>capability_caveats.toml</code> in <b>${r.parity.agree}</b> of <b>${r.parity.cells}</b> cells; ${
    (r.ops as any[]).every((o) => o.registry_agrees) ? "every op’s agent_forbidden flag agrees too" : "some agent_forbidden flags differ"
  }.`;
  const refused = (r.unissuable as any[]).filter((u) => !u.ok);
  never.innerHTML = `<p class="micro">An issuer asks for an Agent token with read and one more op: <code>Capability::new</code> refuses ${refused.length} of 22</p><ul class="ag-never">${(r.unissuable as any[])
    .map((u) => `<li class="${u.ok ? "ok" : "no"}" title="${esc(u.ok ? "issuable" : u.error)}"><span>${esc(u.op)}</span></li>`)
    .join("")}</ul>`;

  grid.innerHTML = `<table class="ag-acts"><thead><tr><th scope="col"><span class="micro">Template · act</span></th>${acts
    .map((a) => `<th scope="col" title="${esc(ACTS[a]!)}"><span>${esc(ACTS[a]!)}</span></th>`)
    .join("")}</tr></thead><tbody>${templates
    .map(
      (t, i) =>
        `<tr data-t="${i}"><th scope="row"><button type="button" data-pick="${i}" aria-pressed="${i === 0}">${esc(t.name)}${t.external ? "<small>external</small>" : ""}</button></th>${acts
          .map((a) => {
            const v = t.acts.find((x) => x.act === a);
            if (!v) return "<td></td>";
            return `<td class="${v.ok ? "ok" : v.code === "FA-REF-013" ? "trunk" : "no"}"><button type="button" data-cell="${i}:${a}" aria-label="${esc(`${t.name}, ${ACTS[a]}: ${v.ok ? "admitted" : v.code}`)}">${v.ok ? "✓" : esc(v.code!.replace("FA-REF-", ""))}</button></td>`;
          })
          .join("")}</tr>`,
    )
    .join("")}</tbody></table>`;

  const show = (i: number, act?: string) => {
    const t = templates[i]!;
    $$<HTMLButtonElement>(grid, "[data-pick]").forEach((b, j) => b.setAttribute("aria-pressed", String(i === j)));
    $$(grid, "tbody tr").forEach((tr, j) => tr.classList.toggle("on", i === j));
    $$(grid, "[data-cell]").forEach((b) => b.classList.toggle("on", b.dataset.cell === `${i}:${act}`));
    $$(root, "[data-profile]").forEach((tr) => tr.classList.toggle("on", tr.dataset.profile === String(i)));
    const v = act ? t.acts.find((x) => x.act === act) : undefined;
    const ok = t.acts.filter((a) => a.ok).length;
    panel.innerHTML = `<p class="ag-cap-name">${esc(t.name)} <small>template · ${esc(t.base)} base profile${t.external ? ", external" : ""}</small></p>
<p class="ag-cap-sum">${md(t.summary)}</p>
<dl class="ag-cap-dl"><dt>Ceiling</dt><dd>${t.ceiling.map((o) => `<code>${esc(o)}</code>`).join(" ")}</dd><dt>Issued by default</dt><dd>${t.default.map((o) => `<code>${esc(o)}</code>`).join(" ")}</dd><dt>Caveats it must carry</dt><dd>${t.required.map((o) => `<code>${esc(o)}</code>`).join(" ")}</dd></dl>
<p class="ag-cap-score"><b class="num">${ok}</b> of ${acts.length} acts admitted</p>
${
  v
    ? `<div class="ag-cap-verdict ${v.ok ? "ok" : "no"}"><p class="ag-cap-act">${esc(ACTS[v.act]!)}</p>${
        v.ok
          ? "<p>Admitted.</p>"
          : `<p><b>${esc(v.code!)}</b> <code>${esc(v.kind!)}${v.caveat ? `: ${esc(v.caveat)}` : ""}</code></p><p>${md(v.message!)}</p><p class="ag-cap-cite">${md(v.cite!)}</p><p class="fix"><b>Fix</b> ${md(v.fix!)}</p>`
      }</div>`
    : `<p class="ag-cap-hint">Select a cell for the refusal text fa-policy returns.</p>`
}`;
  };
  grid.addEventListener("click", (e) => {
    const cell = (e.target as Element).closest<HTMLButtonElement>("[data-cell]");
    if (cell) {
      const [i, a] = cell.dataset.cell!.split(":");
      return show(Number(i), a);
    }
    const pick = (e.target as Element).closest<HTMLButtonElement>("[data-pick]");
    if (pick) show(Number(pick.dataset.pick));
  });
  root.addEventListener("click", (e) => {
    const b = (e.target as Element).closest<HTMLButtonElement>("[data-profile-pick]");
    if (b) show(Number(b.dataset.profilePick));
  });
  show(0, "promote");
}
