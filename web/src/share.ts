/**
 * Renders the share images: media/share/<id>.jpg (1200x630, Open Graph) and <id>-wide.jpg
 * (1200x600, X) for the overview and for each chapter that declares a `card`. A card is the
 * chapter's headline beside a photograph of one of its live figures, taken in Chrome from the
 * built site after the card's steps have run, so every image shows the engine's real output.
 *
 *   bun run build && bun src/share.ts [ids...]
 *
 * OUT_DIR picks the built site to photograph, SHARE_OUT the folder to write (a preview folder
 * while designing; media/share by default), CHROME the browser binary.
 */
import { existsSync, mkdirSync, statSync } from "node:fs";
import { join, normalize, resolve } from "node:path";
import { chromium, type Locator, type Page } from "playwright-core";
import { chapters } from "./home";
import { escape } from "./layout";
import { title, type Card } from "./parts";

const root = resolve(import.meta.dir, "..");
const site = resolve(root, process.env.OUT_DIR ?? "out");
const into = resolve(root, process.env.SHARE_OUT ?? "media/share");
const chrome = process.env.CHROME ?? "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome";
const only = new Set(process.argv.slice(2));
if (!existsSync(join(site, "index.html"))) throw Error(`${site} has no build: run \`bun run build\` first.`);
mkdirSync(into, { recursive: true });

// The built site, served the way the Worker serves it.
const server = Bun.serve({
  port: 0,
  fetch(request) {
    const path = decodeURIComponent(new URL(request.url).pathname);
    let file = normalize(join(site, path));
    if (!file.startsWith(site)) return new Response("no", { status: 403 });
    if (existsSync(file) && statSync(file).isDirectory()) file = join(file, "index.html");
    if (!existsSync(file)) return new Response("not found", { status: 404 });
    // The card page is set from a string, so its fonts are cross-origin requests.
    const headers: Record<string, string> = { "access-control-allow-origin": "*" };
    if (file.endsWith(".wasm")) headers["content-type"] = "application/wasm";
    return new Response(Bun.file(file), { headers });
  },
});
const base = `http://localhost:${server.port}`;

interface Job {
  id: string;
  colour: string;
  number: string;
  label: string;
  card: Card;
  headline: string;
}
const jobs: Job[] = [
  {
    id: "home",
    colour: "#f5c04a",
    number: "",
    label: "Open source · Rust · WebAssembly",
    headline: "Books that *prove themselves*.",
    card: {
      figure: "ledger",
      crop: ".orbit canvas",
      steps: [{ wait: 5200 }],
      line: "Double-entry accounting for people and AI agents. Every figure on the site runs the real crates in your browser.",
      facts: ["fa-reference", "fa-money", "fa-statements"],
    },
  },
  ...chapters
    .filter((c) => c.card)
    .map((c) => ({ id: c.id, colour: c.colour, number: c.number, label: c.label, card: c.card!, headline: c.card!.headline ?? c.title })),
].filter((j) => !only.size || only.has(j.id));

/** Lighter tint of a hex colour, for the headline's gradient. */
const tint = (hex: string, by = 0.45) => {
  const n = Number.parseInt(hex.slice(1), 16);
  const mix = (c: number) => Math.round(c + (255 - c) * by);
  return `rgb(${mix(n >> 16)} ${mix((n >> 8) & 255)} ${mix(n & 255)})`;
};
const alpha = (hex: string, a: number) => {
  const n = Number.parseInt(hex.slice(1), 16);
  return `rgb(${n >> 16} ${(n >> 8) & 255} ${n & 255} / ${a})`;
};

const mark = `<svg width="38" height="30" viewBox="0 0 40 32" fill="none" stroke-linecap="round"><defs><linearGradient id="t" x1="0" y1="0" x2="1" y2="0"><stop offset="0" stop-color="#fde68a"/><stop offset=".5" stop-color="#f5c04a"/><stop offset=".55" stop-color="#7dd3fc"/><stop offset="1" stop-color="#4cc9f0"/></linearGradient></defs><path d="M3 5.5h34M20 5.5V29" stroke="url(#t)" stroke-width="2.6"/><path d="M6 11.5h10M6 17h10M6 22.5h7" stroke="#4cc9f0" stroke-width="2.4"/><path d="M24 11.5h10M24 17h10M24 22.5h7" stroke="#f5c04a" stroke-width="2.4"/></svg>`;

function cardHtml(j: Job, shot: string) {
  const c = j.colour;
  const facts = (j.card.facts ?? []).slice(0, 3);
  return `<!doctype html><html><head><meta charset="utf-8"><style>
@font-face{font-family:Inter;src:url(${base}/fonts/inter-latin.woff2) format("woff2");font-weight:100 900}
@font-face{font-family:Mono;src:url(${base}/fonts/mono-latin.woff2) format("woff2");font-weight:100 800}
*{box-sizing:border-box;margin:0;padding:0}
html,body{width:1200px;height:100%;overflow:hidden;background:#04070d}
body{position:relative;font-family:Inter,system-ui,sans-serif;color:#fff;-webkit-font-smoothing:antialiased}
.bg{position:absolute;inset:0;background:
  radial-gradient(760px 560px at 84% 48%, ${alpha(c, 0.3)}, transparent 70%),
  radial-gradient(560px 420px at 2% 112%, rgb(245 192 74 / .14), transparent 70%),
  radial-gradient(620px 380px at -4% -8%, rgb(76 201 240 / .11), transparent 70%)}
.grid{position:absolute;inset:0;background-image:linear-gradient(rgb(190 210 240 / .055) 1px,transparent 1px),linear-gradient(90deg,rgb(190 210 240 / .04) 1px,transparent 1px);background-size:100% 30px,150px 100%;-webkit-mask-image:radial-gradient(ellipse 80% 90% at 35% 50%,#000 25%,transparent 85%)}
.numeral{position:absolute;left:30px;bottom:-70px;font:800 340px/1 Inter;letter-spacing:-.08em;color:transparent;-webkit-text-stroke:1.5px ${alpha(c, 0.22)};background:linear-gradient(180deg,${alpha(c, 0.1)},transparent 70%);-webkit-background-clip:text}
.stage{position:absolute;right:-90px;top:50%;width:720px;transform:translateY(-50%) perspective(1700px) rotateY(-18deg) rotateX(7deg) rotateZ(-1.5deg);transform-origin:20% 50%}
.shot{position:relative;border-radius:22px;overflow:hidden;border:1px solid rgb(255 255 255 / .16);background:#0a111d;box-shadow:0 0 0 1px ${alpha(c, 0.45)},0 60px 140px -30px #000,0 0 140px -20px ${alpha(c, 0.6)}}
.shot img{display:block;width:100%;max-height:560px;object-fit:cover;object-position:left top}
.shot::after{content:"";position:absolute;inset:0;background:linear-gradient(112deg,rgb(255 255 255 / .12),transparent 30%,transparent 62%,rgb(4 7 13 / .55))}
.copy{position:absolute;left:64px;top:50px;bottom:46px;width:512px;display:flex;flex-direction:column}
.scrim{position:absolute;inset:0;background:linear-gradient(90deg,#04070d 0%,rgb(4 7 13 / .92) 34%,rgb(4 7 13 / .55) 47%,transparent 60%)}
.brand{display:flex;align-items:center;gap:12px;font-weight:750;font-size:23px;letter-spacing:-.025em}
.mid{margin-top:auto;margin-bottom:auto;padding-block:26px 20px}
.kick{display:flex;align-items:center;gap:12px;font:600 15px/1 Mono;letter-spacing:.16em;text-transform:uppercase;color:${c}}
.kick b{font-weight:700;color:#fff;background:${alpha(c, 0.18)};border:1px solid ${alpha(c, 0.5)};border-radius:8px;padding:6px 9px;letter-spacing:.04em}
h1{margin-top:18px;font-weight:820;font-size:76px;line-height:.98;letter-spacing:-.048em;text-wrap:balance}
h1 em{font-style:normal;background:linear-gradient(100deg,${c},${tint(c)});-webkit-background-clip:text;background-clip:text;color:transparent}
.line{margin-top:18px;font-size:21px;line-height:1.42;color:#b4c0d3;max-width:32ch;text-wrap:pretty}
.facts{display:flex;gap:8px;flex-wrap:wrap}
.facts span{font:500 14px/1 Mono;padding:9px 13px;border-radius:999px;border:1px solid rgb(255 255 255 / .14);background:rgb(4 7 13 / .7);color:#d3dbe8}
.facts span::before{content:"";display:inline-block;width:7px;height:7px;border-radius:50%;background:${c};margin-right:8px;vertical-align:1px;box-shadow:0 0 10px ${c}}
.url{position:absolute;right:30px;bottom:22px;font:500 14px/1 Mono;color:rgb(211 219 232 / .75);background:rgb(4 7 13 / .75);padding:7px 10px;border-radius:8px}
</style></head><body><div class="bg"></div><div class="grid"></div>${j.number ? `<div class="numeral">${j.number}</div>` : ""}
<div class="stage"><div class="shot"><img src="${shot}" alt=""></div></div><div class="scrim"></div>
<div class="copy"><div class="brand">${mark}FrankenAccounting</div>
<div class="mid"><p class="kick">${j.number ? `<b>${j.number}</b>` : ""}${escape(j.label)}</p><h1>${title(j.headline)}</h1><p class="line">${escape(j.card.line)}</p></div>
<div class="facts">${facts.map((f) => `<span>${escape(f)}</span>`).join("")}</div></div>
<div class="url">frankenaccounting.com/${j.id === "home" ? "" : `${j.id}/`}</div>
<script>
// Shrink the headline until the copy fits its column: three lines at most, nothing wider than the
// column, and the copy never runs into the chips. share.ts calls fit() once the webfonts have loaded,
// since it measures them, and the lookups live inside it because setContent reuses the window.
window.fit = async () => {
  const h = document.querySelector("h1"), copy = document.querySelector(".copy");
  await Promise.all([document.fonts.load("820 76px Inter"), document.fonts.load("400 21px Inter"), document.fonts.load("500 14px Mono")]);
  await document.fonts.ready;
  let size = 76;
  h.style.fontSize = size + "px";
  const tight = () => {
    const lines = Math.round(h.offsetHeight / (size * 0.98));
    return copy.scrollHeight > copy.clientHeight + 1 || lines > 3 || h.scrollWidth > copy.clientWidth + 1;
  };
  while (size > 40 && tight()) { size -= 2; h.style.fontSize = size + "px"; }
};
</script></body></html>`;
}

async function run(page: Page, fig: Locator, steps: Card["steps"]) {
  for (const step of steps ?? []) {
    if ("click" in step) await fig.locator(step.click).first().click();
    else if ("fill" in step) await fig.locator(step.fill[0]).first().fill(step.fill[1]);
    else if ("select" in step) await fig.locator(step.select[0]).first().selectOption(step.select[1]);
    else if ("eval" in step) await page.evaluate(step.eval);
    if ("wait" in step) await page.waitForTimeout(step.wait);
    else await page.waitForTimeout(450);
  }
}

const browser = await chromium.launch({ executablePath: chrome, args: ["--enable-gpu", "--ignore-gpu-blocklist"] });
const failures: string[] = [];
try {
  const page = await browser.newPage({ viewport: { width: 1440, height: 1000 }, deviceScaleFactor: 2 });
  const errors: string[] = [];
  page.on("pageerror", (e) => errors.push(String(e)));
  await page.goto(`${base}/`, { waitUntil: "networkidle" });
  const cardPage = await browser.newPage({ viewport: { width: 1200, height: 630 }, deviceScaleFactor: 1 });
  for (const j of jobs) {
    try {
      const fig = page.locator(`[data-fig="${j.card.figure}"]`).first();
      await fig.scrollIntoViewIfNeeded();
      await page.waitForFunction((f) => document.querySelector(`[data-fig="${f}"]`)?.hasAttribute("data-ready"), j.card.figure, {
        timeout: 30_000,
      });
      await page.waitForTimeout(900);
      await run(page, fig, j.card.steps);
      const target = j.card.crop ? fig.locator(j.card.crop).first() : fig.locator(".fig-body").first();
      await target.scrollIntoViewIfNeeded();
      await page.waitForTimeout(300);
      const png = await target.screenshot({ type: "png" });
      const shot = `data:image/png;base64,${Buffer.from(png).toString("base64")}`;
      await cardPage.setViewportSize({ width: 1200, height: 630 });
      await cardPage.setContent(cardHtml(j, shot), { waitUntil: "networkidle" });
      await cardPage.evaluate(() => (window as unknown as { fit: () => Promise<void> }).fit());
      await cardPage.screenshot({ path: join(into, `${j.id}.jpg`), type: "jpeg", quality: 90 });
      await cardPage.setViewportSize({ width: 1200, height: 600 });
      await cardPage.setContent(cardHtml(j, shot), { waitUntil: "networkidle" });
      await cardPage.evaluate(() => (window as unknown as { fit: () => Promise<void> }).fit());
      await cardPage.screenshot({ path: join(into, `${j.id}-wide.jpg`), type: "jpeg", quality: 90 });
      const kb = (n: string) => (statSync(join(into, n)).size / 1024).toFixed(0);
      console.log(`${j.id.padEnd(12)} ${kb(`${j.id}.jpg`)} KB, wide ${kb(`${j.id}-wide.jpg`)} KB`);
    } catch (error) {
      failures.push(`${j.id}: ${error instanceof Error ? error.message.split("\n")[0] : String(error)}`);
    }
  }
  if (errors.length) console.error(`page errors:\n  ${errors.join("\n  ")}`);
} finally {
  await browser.close();
  server.stop(true);
}
if (failures.length) {
  console.error(`share: ${failures.length} card${failures.length > 1 ? "s" : ""} failed\n  ${failures.join("\n  ")}`);
  process.exit(1);
}
console.log(`share: ${jobs.length} cards in ${into}`);
