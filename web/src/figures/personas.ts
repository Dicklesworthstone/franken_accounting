/**
 * Personas against the capability registry: each row is a profile's ceiling of operations, read from
 * registries/capability_caveats.toml at build time. Picking a row shows that seat's card.
 */
import { $$ } from "./lib";

export default function (root: HTMLElement) {
  const rows = $$<HTMLTableRowElement>(root, "tr[data-p]");
  const cards = $$<HTMLElement>(root, "[data-card]");
  const table = root.querySelector<HTMLTableElement>(".pmatrix")!;
  const pick = (i: number, focus = false) => {
    rows.forEach((r, j) => {
      r.classList.toggle("sel", i === j);
      r.setAttribute("aria-selected", String(i === j));
    });
    cards.forEach((c, j) => (c.hidden = i !== j));
    if (focus) rows[i]!.focus();
  };
  table.setAttribute("role", "grid");
  rows.forEach((r, i) => {
    r.addEventListener("click", () => pick(i));
    r.addEventListener("keydown", (event) => {
      if (event.key === "Enter" || event.key === " ") {
        event.preventDefault();
        pick(i);
      } else if (event.key === "ArrowDown" || event.key === "ArrowUp") {
        event.preventDefault();
        pick((i + (event.key === "ArrowDown" ? 1 : rows.length - 1)) % rows.length, true);
      }
    });
  });
  // Hovering a column lights it across every seat.
  table.addEventListener("pointerover", (event) => {
    const cell = (event.target as Element).closest("td, th");
    const index = cell ? [...cell.parentElement!.children].indexOf(cell) : -1;
    for (const row of table.rows) {
      for (const [j, c] of [...row.cells].entries()) c.classList.toggle("col", index > 0 && j === index);
    }
  });
  table.addEventListener("pointerleave", () => {
    for (const c of table.querySelectorAll(".col")) c.classList.remove("col");
  });
  pick(0);
}
