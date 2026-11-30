/**
 * The invariant registry, clause by clause. Each square is one clause of registries/invariants.toml:
 * filled when live (it names the tests that check it), hollow when dormant (it names the bead that
 * will activate it), coloured by the strength of its strongest checker.
 */
import { $, $$, embedded, esc } from "./lib";

interface Clause {
  inv: string;
  id: string;
  live: boolean;
  statement: string;
  strength: string;
  gate: string;
  checkers: string[];
  negatives: string[];
  beads: string[];
  owner: string;
  /** The references that resolved to a function in the tree when the page was built. */
  found: string[];
}
interface Inv {
  id: string;
  name: string;
  enforcement: string;
}

const STRENGTH: Record<string, [string, string]> = {
  exhaustive: ["Exhaustive", "every case in a bounded space"],
  model: ["Model", "a model checker"],
  differential: ["Differential", "the kernel against the fa-reference oracle"],
  property: ["Property", "generated inputs against a stated property"],
  negative_fixture: ["Negative fixture", "a fixture that must be refused"],
  unit: ["Unit", "named example tests"],
  none: ["Dormant", "no checker yet; a bead activates it"],
};

/** `crate::tests/file.rs::name` as the crate and the test's name. */
const test = (found: string[]) => (path: string) => {
  const parts = path.split("::");
  const name = parts.at(-1) ?? path;
  const hit = found.includes(path);
  return `<li class="${hit ? "found" : "missing"}"><code class="crate">${esc(parts[0] ?? "")}</code><span title="${esc(path)}">${esc(name.replace(/_/g, " "))}</span><i title="${hit ? "This function exists in the tree" : "Not found in the tree when the page was built"}">${hit ? "in tree" : "not found"}</i></li>`;
};
const md = (s: string) =>
  esc(s)
    .replace(/\*\*([^*]+)\*\*/g, "<b>$1</b>")
    .replace(/`([^`]+)`/g, "<code>$1</code>");

export default function (root: HTMLElement) {
  const { clauses, invariants } = embedded<{ clauses: Clause[]; invariants: Inv[] }>(root, "clauses");
  const detail = $(root, "[data-detail]");
  const cells = $$<HTMLButtonElement>(root, "[data-clause]");
  const byKey = new Map(clauses.map((c) => [`${c.inv}.${c.id}`, c]));
  let pinned = "";

  const intro = () => {
    const live = clauses.filter((c) => c.live);
    const counts = new Map<string, number>();
    for (const c of clauses) counts.set(c.live ? c.strength : "none", (counts.get(c.live ? c.strength : "none") ?? 0) + 1);
    const max = Math.max(...counts.values());
    const gates = ["G1", "G2", "G3"].map((g) => [g, clauses.filter((c) => c.gate === g).length] as const);
    detail.innerHTML = `<p class="micro">${clauses.length} clauses · ${live.length} live · ${clauses.length - live.length} dormant</p><h4>How each clause is checked</h4><ol class="en-inv-bars">${Object.keys(STRENGTH)
      .filter((k) => counts.has(k))
      .map(
        (k) =>
          `<li class="s-${k}"><span>${STRENGTH[k]![0]}</span><i style="--w:${((counts.get(k)! / max) * 100).toFixed(1)}%"></i><b class="num">${counts.get(k)}</b><small>${STRENGTH[k]![1]}</small></li>`,
      )
      .join("")}</ol><p class="k">First required at gate</p><p class="gates">${gates.map(([g, n]) => `<span><b class="num">${n}</b> ${g}</span>`).join("")}</p><p class="hint">Select a clause for its statement, its tests and the fixtures that must fail.</p>`;
  };
  const show = (key: string) => {
    const c = byKey.get(key);
    if (!c) return intro();
    const inv = invariants.find((v) => v.id === c.inv);
    const strength = STRENGTH[c.live ? c.strength : "none"] ?? [c.strength, ""];
    detail.innerHTML = `<p class="micro">${esc(c.inv)} · ${esc(inv?.name ?? "")}</p><h4><code>${esc(c.id)}</code> <span class="chip ${c.live ? "live" : "dormant"}">${c.live ? "live" : "dormant"}</span></h4><p class="stmt">${md(c.statement)}</p><div class="facts"><p><small>Checked by</small><b class="s-${c.live ? c.strength : "none"}">${esc(strength[0])}</b></p><p><small>First gate</small><b>${esc(c.gate || "—")}</b></p><p><small>${c.live ? "Owner" : "Activated by"}</small><b>${esc(c.live ? c.owner : c.beads.join(", ") || "—")}</b></p></div>${
      c.checkers.length
        ? `<p class="k">${c.checkers.length} test${c.checkers.length === 1 ? "" : "s"} that check it</p><ul class="tests">${c.checkers.slice(0, 5).map(test(c.found)).join("")}${c.checkers.length > 5 ? `<li class="en-inv-more">and ${c.checkers.length - 5} more</li>` : ""}</ul>`
        : ""
    }${
      c.negatives.length
        ? `<p class="k">${c.negatives.length} fixture${c.negatives.length === 1 ? "" : "s"} that must be refused</p><ul class="tests neg">${c.negatives.slice(0, 3).map(test(c.found)).join("")}${c.negatives.length > 3 ? `<li class="en-inv-more">and ${c.negatives.length - 3} more</li>` : ""}</ul>`
        : ""
    }${!c.live ? `<p class="hint">Dormant clauses are written down before they are enforced, so the gap is on the record. A clause cannot be waived.</p>` : ""}`;
  };
  const light = (key: string) => {
    for (const b of cells) {
      b.classList.toggle("on", b.dataset.clause === key);
      b.setAttribute("aria-pressed", String(b.dataset.clause === key));
    }
    const inv = byKey.get(key)?.inv;
    for (const row of $$(root, ".en-inv-row")) row.classList.toggle("on", !!inv && row.dataset.inv === inv);
  };

  root.addEventListener("pointerover", (event) => {
    const b = (event.target as Element).closest<HTMLElement>("[data-clause]");
    if (!b || pinned) return;
    light(b.dataset.clause!);
    show(b.dataset.clause!);
  });
  $(root, "[data-grid]").addEventListener("pointerleave", () => {
    if (pinned) return;
    light("");
    intro();
  });
  root.addEventListener("click", (event) => {
    const b = (event.target as Element).closest<HTMLElement>("[data-clause]");
    if (!b) return;
    pinned = pinned === b.dataset.clause ? "" : b.dataset.clause!;
    light(pinned || b.dataset.clause!);
    show(pinned || b.dataset.clause!);
  });
  root.addEventListener("focusin", (event) => {
    const b = (event.target as Element).closest<HTMLElement>("[data-clause]");
    if (!b) return;
    light(b.dataset.clause!);
    show(b.dataset.clause!);
  });
  intro();
}
