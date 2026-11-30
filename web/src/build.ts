import { cpSync, existsSync, mkdirSync, readFileSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { bundleDir } from "./data";
import { chapters, home, homeNav } from "./home";
import { origin, shell, type Shell } from "./layout";
import { icon } from "./parts";

const root = resolve(import.meta.dir, "..");
// OUT_DIR lets two builds run side by side without clearing each other's output.
const out = resolve(root, process.env.OUT_DIR ?? "out");
rmSync(out, { recursive: true, force: true });

function emit(path: string, data: string | Uint8Array) {
  const dest = join(out, path);
  mkdirSync(dirname(dest), { recursive: true });
  writeFileSync(dest, data);
}
const hash = (data: string | Uint8Array) => Bun.hash(data).toString(16).padStart(16, "0").slice(0, 10);

/* ---------- The engines ---------- */
// Built by `bun run wasm` (engine/build.sh); content-hashed so that a deploy never mixes two versions.
const wasm: Record<string, string> = {};
// ENGINE_DIST picks another build of the engines, such as one chapter's (engine/build.sh's DIST).
const engines = resolve(root, process.env.ENGINE_DIST ?? "engine/dist");
for (const name of ["fa-web", "fa-verify"]) {
  const file = join(engines, `${name}.wasm`);
  if (!existsSync(file)) throw Error(`${file} is missing: run \`bun run wasm\` first.`);
  const bytes = readFileSync(file);
  wasm[name] = `/wasm/${name}.${hash(bytes)}.wasm`;
  emit(wasm[name]!, bytes);
}

/* ---------- The public-ledger bundle the verifier checks ---------- */
const bundleFiles: Record<string, string> = {};
for (const name of ["report.fab.gz", "checkpoint.bin.gz", "report.receipt.gz"]) {
  const bytes = readFileSync(join(bundleDir, name));
  bundleFiles[name] = `/data/university/${hash(bytes)}/${name}`;
  emit(bundleFiles[name]!, bytes);
}

/* ---------- Styles ---------- */
// The shared components, then one file per chapter, so that chapters can be written independently.
const styles = join(root, "src/styles");
const css = [
  readFileSync(join(root, "static/home.css"), "utf8"),
  ...readdirSync(styles)
    .filter((f) => f.endsWith(".css"))
    .sort()
    .map((f) => `/* ---------- ${f} ---------- */\n` + readFileSync(join(styles, f), "utf8")),
].join("\n");
const homeCss = `/home.${hash(css)}.css`;
emit(homeCss, css);

const versions = new Map<string, string>();
/** A static file's address, with its content hash. */
function asset(file: string) {
  if (!versions.has(file)) versions.set(file, `${file}?v=${hash(readFileSync(join(root, "static", file)))}`);
  return versions.get(file)!;
}

/* ---------- Scripts ---------- */
// Every module in src/figures/ draws the figure of the same name, except the shared helpers
// (lib.ts, book.ts, and any file whose name starts with an underscore).
const figureDir = join(root, "src/figures");
const figureNames = readdirSync(figureDir)
  .filter((f) => f.endsWith(".ts") && !f.startsWith("_") && f !== "lib.ts" && f !== "book.ts")
  .map((f) => f.slice(0, -3))
  .sort();
const figuresModule = `export const figures = {\n${figureNames
  .map((n) => `  ${JSON.stringify(n)}: () => import(${JSON.stringify(join(figureDir, `${n}.ts`))}),`)
  .join("\n")}\n};\n`;
const bundle = await Bun.build({
  plugins: [
    {
      name: "figures",
      setup(b) {
        b.onResolve({ filter: /^virtual:figures$/ }, () => ({ path: "virtual:figures", namespace: "figures" }));
        b.onLoad({ filter: /.*/, namespace: "figures" }, () => ({ contents: figuresModule, loader: "js" }));
      },
    },
  ],
  entrypoints: [join(root, "src/client/home.ts")],
  target: "browser",
  format: "esm",
  splitting: true,
  minify: true,
  naming: { entry: "[name]-[hash].[ext]", chunk: "[name]-[hash].[ext]" },
  define: {
    FA_WEB_WASM: JSON.stringify(wasm["fa-web"]),
    FA_VERIFY_WASM: JSON.stringify(wasm["fa-verify"]),
    FA_BUNDLE: JSON.stringify(bundleFiles),
  },
});
if (!bundle.success) throw new AggregateError(bundle.logs, "The figures did not bundle");
let client = "";
for (const file of bundle.outputs) {
  const path = `/assets/${file.path.replace(/^\.?\//, "")}`;
  if (file.kind === "entry-point") client = path;
  emit(path, new Uint8Array(await file.arrayBuffer()));
}

/* ---------- Pages ---------- */
// The overview, and one page per chapter: the same document opened at that chapter, with its own
// title, description and share image (media/share/<id>.jpg and <id>-wide.jpg, from src/share.ts).
function share(name: string, alt: string): Shell["share"] {
  const file = (n: string) => {
    const path = `/media/share/${n}.jpg`;
    const disk = join(root, path);
    return existsSync(disk) ? `${path}?v=${hash(readFileSync(disk))}` : undefined;
  };
  return { src: file(name) ?? file("home") ?? "/media/share/home.jpg", wide: file(`${name}-wide`) ?? file("home-wide"), alt };
}
const js = `<script>document.documentElement.classList.add("js")</script>`;
const head = `${js}<link rel="stylesheet" href="${homeCss}"><link rel="modulepreload" href="${client}"><script type="module" src="${client}" onerror="document.documentElement.classList.remove('js')"></script>`;
const page = (o: Omit<Shell, "version">) => emit(`${o.path}index.html`, shell({ ...o, version: asset }));
const plain = (s: string) => s.replace(/\*|`/g, "").replace(/\[(.+?)\]\(.+?\)/g, "$1");
const body = home();
page({
  path: "/",
  share: share("home", "A T-account drawn as two arcs of accounts, debits in blue and credits in gold, beside the headline: Books that prove themselves."),
  title: "FrankenAccounting · Books that prove themselves",
  body,
  nav: homeNav,
  head,
});
for (const c of chapters) {
  const description = plain(c.blurb ?? c.thesis.split(/(?<=\.)\s/)[0]!);
  page({
    path: `/${c.id}/`,
    share: share(c.id, `${c.number} ${c.label}: ${plain(c.card?.headline ?? c.title)}`),
    title: c.label,
    description,
    body,
    nav: homeNav,
    head,
    start: c.id,
  });
}
emit(
  "404.html",
  shell({
    path: "/404/",
    share: share("home", "FrankenAccounting"),
    title: "Page not found",
    body: `<section class="missing"><div class="wrap"><p class="kick"><span class="joint on" aria-hidden="true"></span>FA-REF-404 · not in the journal</p><h1 class="d2">This page <em class="g">never posted</em>.</h1><p class="lede">Nothing was written, and nothing was changed. The fix is one step back.</p><div class="cta"><a class="btn go" href="/">Go to the overview${icon("right")}</a></div></div></section>`,
    head: `${js}<link rel="stylesheet" href="${homeCss}">`,
    solid: true,
    version: asset,
  }),
);

/* ---------- Files ---------- */
cpSync(join(root, "static"), out, { recursive: true, filter: (from) => !from.endsWith("home.css") });
if (existsSync(join(root, "media"))) cpSync(join(root, "media"), join(out, "media"), { recursive: true });
for (const [font, pkg, file] of [
  ["inter-latin", "inter", "inter-latin-opsz-normal"],
  ["inter-greek", "inter", "inter-greek-opsz-normal"],
  ["mono-latin", "jetbrains-mono", "jetbrains-mono-latin-wght-normal"],
  ["mono-greek", "jetbrains-mono", "jetbrains-mono-greek-wght-normal"],
] as const) {
  const dir = join(root, "node_modules/@fontsource-variable", pkg);
  emit(`fonts/${font}.woff2`, readFileSync(join(dir, "files", `${file}.woff2`)));
  if (!existsSync(join(out, `fonts/${pkg}-license.txt`))) emit(`fonts/${pkg}-license.txt`, readFileSync(join(dir, "LICENSE")));
}
emit(
  "sitemap.xml",
  `<?xml version="1.0" encoding="UTF-8"?><urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">${["/", ...chapters.map((c) => `/${c.id}/`)]
    .map((p) => `<url><loc>${origin}${p}</loc></url>`)
    .join("")}</urlset>`,
);
emit("robots.txt", `User-agent: *\nAllow: /\nSitemap: ${origin}/sitemap.xml\n`);
emit(
  "_headers",
  ["/assets/*", "/fonts/*", "/wasm/*", "/data/*", "/home.*"]
    .map((p) => `${p}\n  Cache-Control: public, max-age=31536000, immutable\n`)
    .join(""),
);
console.log(`Built ${out}: engines ${Object.values(wasm).join(", ")}; client ${client}.`);
