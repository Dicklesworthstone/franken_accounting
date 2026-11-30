const $ = (selector, root = document) => root.querySelector(selector);
const $$ = (selector, root = document) => [...root.querySelectorAll(selector)];
const calm = matchMedia("(prefers-reduced-motion: reduce)").matches;

/* ---------- Header ---------- */
const bar = $(".progress i");
// The mark keeps books: as the page scrolls, lines post to its debit and credit sides in balanced pairs.
const lines = $$(".top .mark [data-line]");
let queued = 0;
function scrolled() {
  queued = 0;
  document.body.classList.toggle("scrolled", scrollY > 24);
  const room = document.documentElement.scrollHeight - innerHeight;
  if (bar) bar.style.transform = `scaleX(${room > 0 ? Math.min(1, scrollY / room) : 0})`;
  if (calm) return;
  const t = scrollY / 140;
  for (const line of lines) {
    const n = Number(line.dataset.line) % 3;
    // A debit line and the credit line opposite it always share one phase: every posting balances.
    const fill = (Math.sin(t - n * 1.1) + 1) / 2;
    line.style.strokeDashoffset = String((1 - fill) * 10 * 0.75);
  }
}
addEventListener("scroll", () => (queued ||= requestAnimationFrame(scrolled)), { passive: true });
scrolled();

const menu = $(".menu");
if (menu) {
  addEventListener("click", (event) => {
    if (menu.open && (!menu.contains(event.target) || event.target.closest("a"))) menu.open = false;
  });
  addEventListener("keydown", (event) => {
    if (event.key !== "Escape" || !menu.open) return;
    menu.open = false;
    $("summary", menu).focus();
  });
}
