import { icon } from "./parts";

export const origin = "https://frankenaccounting.com";
/** Where this build is served. Link previews are fetched from here; the canonical address is always `origin`. */
export const host = process.env.SITE_ORIGIN?.replace(/\/$/, "") || origin;
export const repo = "https://github.com/Dicklesworthstone/franken_accounting";
export const planUrl = `${repo}/blob/main/COMPREHENSIVE_PLAN_FOR_THE_DESIGN_OF_FRANKENACCOUNTING.md`;
export const readmeUrl = `${repo}#readme`;
export const escape = (s: string) =>
  s.replaceAll("&", "&amp;").replaceAll("<", "&lt;").replaceAll(">", "&gt;").replaceAll('"', "&quot;");

/** The T-account mark: debits on the left in sky, credits on the right in gold. site.js posts lines into it as the page scrolls. */
export const mark = `<svg class="mark" viewBox="0 0 40 32" aria-hidden="true"><path class="t" d="M3 5.5h34M20 5.5V29"/><path class="dr" data-line="0" d="M6 11.5h10"/><path class="dr" data-line="1" d="M6 17h10"/><path class="dr" data-line="2" d="M6 22.5h10"/><path class="cr" data-line="3" d="M24 11.5h10"/><path class="cr" data-line="4" d="M24 17h10"/><path class="cr" data-line="5" d="M24 22.5h10"/></svg>`;

export interface Shell {
  title: string;
  path: string;
  body: string;
  description?: string;
  /** The middle of the header: the chapters of the home page, or the site's sections. */
  nav?: string;
  head?: string;
  solid?: boolean;
  /** The id the page opens at: a chapter's own page is the whole site, scrolled to the chapter. */
  start?: string;
  share: { src: string; wide?: string; alt: string };
  version: (file: string) => string;
}

export const tagline =
  "An accounting system of record in memory-safe Rust where the journal is the database: every balance a fold you can recompute, two clocks on every entry, every correction lineage, every report replayable, every proof checkable offline. Built for controllers, auditors, examiners and forensic accountants, and for the AI agents that work for them.";

const site = (path: string) =>
  [
    ["/", "Overview"],
    [planUrl, "The plan"],
    [readmeUrl, "README"],
  ]
    .map(([to, label]) => `<a href="${to}"${path === to ? ' aria-current="page"' : ""}><span class="joint" aria-hidden="true"></span>${label}</a>`)
    .join("");

export function shell(o: Shell) {
  const description = o.description ?? tagline;
  const full = o.path === "/" ? o.title : `${o.title} · FrankenAccounting`;
  return `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover"><meta name="theme-color" content="#04070d"><title>${escape(full)}</title><meta name="description" content="${escape(description)}">${o.path === "/404/" ? '<meta name="robots" content="noindex">' : `<link rel="canonical" href="${origin + o.path}">`}<meta property="og:type" content="website"><meta property="og:site_name" content="FrankenAccounting"><meta property="og:title" content="${escape(full)}"><meta property="og:description" content="${escape(description)}"><meta property="og:url" content="${host + o.path}"><meta property="og:image" content="${host + o.share.src}"><meta property="og:image:type" content="image/jpeg"><meta property="og:image:width" content="1200"><meta property="og:image:height" content="630"><meta property="og:image:alt" content="${escape(o.share.alt)}"><meta name="twitter:card" content="summary_large_image"><meta name="twitter:title" content="${escape(full)}"><meta name="twitter:description" content="${escape(description)}"><meta name="twitter:image" content="${host + (o.share.wide ?? o.share.src)}"><meta name="twitter:image:alt" content="${escape(o.share.alt)}"><link rel="icon" href="/icon.svg" type="image/svg+xml"><link rel="preload" href="/fonts/inter-latin.woff2" as="font" type="font/woff2" crossorigin><link rel="stylesheet" href="${o.version("/site.css")}">${o.head ?? ""}<script type="module" src="${o.version("/site.js")}"></script></head>
<body class="${o.solid ? "solid" : ""}"${o.start ? ` data-start="${o.start}"` : ""}><a class="skip" href="#${o.start ?? "main"}">Skip to content</a><header class="top"><div class="bar"><a href="/" class="brand">${mark}FrankenAccounting</a><nav class="chapters" aria-label="${o.nav ? "Chapters" : "Site"}">${o.nav ?? site(o.path)}</nav><div class="tools"><a class="btn sm ghost plan" href="${planUrl}">The plan</a><a class="btn go sm" href="${repo}">GitHub${icon("out")}</a><details class="menu"><summary aria-label="Menu">${icon("menu")}</summary><nav aria-label="Menu">${o.nav ? o.nav + site("") : site(o.path)}<a class="btn go" href="${repo}">GitHub${icon("out")}</a></nav></details></div></div><span class="progress" aria-hidden="true"><i></i></span></header>
<main id="main">${o.body}</main><footer class="end"><div class="wrap"><a href="/" class="brand">${mark}FrankenAccounting</a><span>Open source, in development, in the open. MIT with the OpenAI/Anthropic rider.</span><a href="${planUrl}">The plan</a><a href="${readmeUrl}">README</a><a href="${repo}">GitHub</a></div></footer></body></html>`;
}
