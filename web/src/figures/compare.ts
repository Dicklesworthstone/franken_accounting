/**
 * The comparison by category. Each row can open to show the README sentence it rests on; the lens
 * opens them all. Nothing here is measured: the comparison is of designs, as the README states them.
 */
import { $$, seg } from "./lib";

export default function (root: HTMLElement) {
  const rows = $$<HTMLTableRowElement>(root, "tr[data-row]");
  const whys = $$<HTMLTableRowElement>(root, "tr[data-why]");
  const open = new Set<number>();
  let all = false;

  const draw = () => {
    whys.forEach((w, i) => w.classList.toggle("open", all || open.has(i)));
    rows.forEach((r, i) => {
      r.classList.toggle("open", all || open.has(i));
      r.querySelector("[data-flip]")?.setAttribute("aria-expanded", String(all || open.has(i)));
    });
  };
  seg(root, "lens", (v) => {
    all = v === "sources";
    if (!all) open.clear();
    draw();
  });
  // The row's name is a button that opens the sentence its claims rest on.
  root.addEventListener("click", (event) => {
    const b = (event.target as Element).closest<HTMLButtonElement>("[data-flip]");
    if (!b) return;
    const i = Number(b.dataset.flip);
    if (open.has(i)) open.delete(i);
    else open.add(i);
    draw();
  });
  draw();
}
