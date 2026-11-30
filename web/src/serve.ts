/**
 * Serves the built site locally the way the Worker does: index.html for directories, the 404 page
 * otherwise, and WebAssembly with its own content type. PORT and OUT_DIR choose the port and folder.
 */
import { existsSync, statSync } from "node:fs";
import { join, normalize, resolve } from "node:path";

const out = resolve(import.meta.dir, "..", process.env.OUT_DIR ?? "out");
const port = Number(process.env.PORT ?? 8788);

const file = (path: string) => {
  const target = normalize(join(out, decodeURIComponent(path)));
  if (!target.startsWith(out)) return undefined;
  if (existsSync(target) && statSync(target).isFile()) return target;
  const index = join(target, "index.html");
  return existsSync(index) ? index : undefined;
};

Bun.serve({
  port,
  fetch(request) {
    const path = new URL(request.url).pathname;
    const found = file(path);
    if (!found) return new Response(Bun.file(join(out, "404.html")), { status: 404, headers: { "content-type": "text/html; charset=utf-8" } });
    const headers = found.endsWith(".wasm") ? { "content-type": "application/wasm" } : undefined;
    return new Response(Bun.file(found), { headers });
  },
});
console.log(`serving ${out} at http://localhost:${port}/`);
