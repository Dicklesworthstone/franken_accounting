/**
 * Thirteen ideas on a timeline from 1494 to 2020, each a thread running into one engine. Each thread
 * takes the colour of the chapter where the page shows that idea at work. Hovering an idea or its
 * card lights its thread.
 */
import { $, $$, esc, loop, reduced } from "./lib";

const NS = "http://www.w3.org/2000/svg";
const W = 1200;
const H = 420;
const AXIS = 330;
const SINK = { x: 1080, y: 190 };

export default function (root: HTMLElement) {
  const svg = $<SVGSVGElement>(root, ".comp-art");
  const items = $$<HTMLLIElement>(root, ".comp-list li");
  const ideas = items.map((li) => {
    const a = $<HTMLAnchorElement>(li, "a");
    const target = document.querySelector<HTMLElement>(a.getAttribute("href")!);
    const chapter = target?.closest<HTMLElement>(".chapter");
    const colour = chapter?.style.getPropertyValue("--chapter").trim() || "#f5c04a";
    return {
      li,
      year: Number($(li, ".num").textContent),
      name: $(li, "b").textContent ?? "",
      colour,
    };
  });

  // Years are crowded after 1900 and sparse before: place by rank, label by year.
  const x0 = 60;
  const x1 = 850;
  const xs = ideas.map((_, i) => x0 + ((x1 - x0) * i) / (ideas.length - 1));
  const paths: SVGPathElement[] = [];
  const dots: SVGCircleElement[] = [];
  let markup = `<defs><radialGradient id="sink-glow"><stop offset="0" stop-color="#f5c04a" stop-opacity=".55"/><stop offset="1" stop-color="#f5c04a" stop-opacity="0"/></radialGradient><linearGradient id="sink-fill" x1="0" y1="0" x2="1" y2="1"><stop offset="0" stop-color="#fde68a"/><stop offset=".5" stop-color="#f5c04a"/><stop offset=".55" stop-color="#7dd3fc"/><stop offset="1" stop-color="#4cc9f0"/></linearGradient></defs>`;
  markup += `<line x1="${x0 - 30}" y1="${AXIS}" x2="${x1 + 30}" y2="${AXIS}" stroke="rgb(190 210 240 / .16)"/>`;
  // Decade-free axis: a tick per idea, its year under it, its name rotated above the axis.
  ideas.forEach((idea, i) => {
    const x = xs[i]!;
    const lift = 70 + (i % 2) * 18;
    const d = `M${x} ${AXIS} C ${x} ${AXIS - lift - 40}, ${SINK.x - 260 + i * 6} ${SINK.y + (i - 6) * 9}, ${SINK.x - 30} ${SINK.y + (i - 6) * 2.2}`;
    markup += `<path class="thread" data-i="${i}" d="${d}" fill="none" stroke="${idea.colour}" stroke-opacity=".38" stroke-width="1.4"/>`;
    markup += `<text x="${x}" y="${AXIS + 26}" text-anchor="middle" class="yr">${idea.year}</text>`;
    markup += `<text x="${x + 4}" y="${AXIS - 14}" transform="rotate(-38 ${x + 4} ${AXIS - 14})" class="nm" data-i="${i}">${esc(idea.name)}</text>`;
    markup += `<circle class="dot" data-i="${i}" cx="${x}" cy="${AXIS}" r="5" fill="#04070d" stroke="${idea.colour}" stroke-width="2"/>`;
  });
  markup += `<circle cx="${SINK.x}" cy="${SINK.y}" r="120" fill="url(#sink-glow)"/>`;
  markup += `<g transform="translate(${SINK.x - 42} ${SINK.y - 42})"><rect width="84" height="84" rx="20" fill="#04070d" stroke="url(#sink-fill)" stroke-width="2"/><g fill="none" stroke-linecap="round" stroke-width="4.5"><path stroke="url(#sink-fill)" d="M14 23h56M42 23v46"/><path stroke="#4cc9f0" d="M19 36h15M19 47h15M19 58h11"/><path stroke="#f5c04a" d="M50 36h15M50 47h15M50 58h11"/></g></g>`;
  markup += `<text x="${SINK.x}" y="${SINK.y + 72}" text-anchor="middle" class="sink">FrankenAccounting</text><text x="${SINK.x}" y="${SINK.y + 90}" text-anchor="middle" class="yr">one commit path · one proof format</text>`;
  markup += `<g class="sparks"></g>`;
  svg.setAttribute("viewBox", `0 90 ${W} ${H - 90}`);
  svg.innerHTML = markup;
  paths.push(...$$<SVGPathElement>(svg, "path.thread"));
  dots.push(...$$<SVGCircleElement>(svg, "circle.dot"));
  const names = $$<SVGTextElement>(svg, "text.nm");
  const sparks = $(svg, ".sparks");
  const lengths = paths.map((p) => p.getTotalLength());

  let on = -1;
  const light = (i: number) => {
    on = i;
    paths.forEach((p, j) => {
      p.setAttribute("stroke-opacity", i < 0 ? ".38" : j === i ? "1" : ".1");
      p.setAttribute("stroke-width", j === i ? "2.6" : "1.4");
    });
    dots.forEach((d, j) => d.setAttribute("r", j === i ? "8" : "5"));
    names.forEach((n, j) => n.classList.toggle("on", j === i));
    items.forEach((li, j) => li.classList.toggle("on", j === i));
  };
  items.forEach((li, i) => {
    li.addEventListener("pointerenter", () => light(i));
    li.addEventListener("focusin", () => light(i));
    li.addEventListener("pointerleave", () => light(-1));
    li.addEventListener("focusout", () => light(-1));
  });
  svg.addEventListener("pointermove", (event) => {
    const box = svg.getBoundingClientRect();
    const x = ((event.clientX - box.left) / box.width) * W;
    const y = 90 + ((event.clientY - box.top) / box.height) * (H - 90);
    if (y < AXIS - 200 || x > x1 + 40) return light(-1);
    let best = 0;
    xs.forEach((xi, i) => {
      if (Math.abs(xi - x) < Math.abs(xs[best]! - x)) best = i;
    });
    light(best);
  });
  svg.addEventListener("pointerleave", () => light(-1));

  // Sparks: one bead travelling each thread into the engine, staggered.
  const beads = paths.map((p, i) => {
    const c = document.createElementNS(NS, "circle");
    c.setAttribute("r", "2.6");
    c.setAttribute("fill", ideas[i]!.colour);
    sparks.append(c);
    return { c, t: (i * 0.137) % 1 };
  });
  const place = () =>
    beads.forEach((b, i) => {
      const pt = paths[i]!.getPointAtLength(b.t * lengths[i]!);
      b.c.setAttribute("cx", pt.x.toFixed(1));
      b.c.setAttribute("cy", pt.y.toFixed(1));
      b.c.setAttribute("opacity", on < 0 || on === i ? (Math.sin(b.t * Math.PI) * 0.9 + 0.1).toFixed(2) : "0.08");
    });
  if (reduced) {
    place();
    return;
  }
  loop(root, (dt) => {
    for (const b of beads) b.t = (b.t + dt * 0.22) % 1;
    place();
  });
}
