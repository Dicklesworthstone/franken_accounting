/**
 * The two engines the page runs, both FrankenAccounting's own Rust compiled to WebAssembly:
 *   fa-web     the reference oracle, fa-money, fa-canon, fa-gen and fa-verify's tree, one JSON op per run
 *   fa-verify  the product's offline verifier, unchanged, run with real command-line arguments
 * Each is fetched and compiled once, when a figure first needs it.
 */
import { run, type Run } from "./wasi";

declare const FA_WEB_WASM: string;
declare const FA_VERIFY_WASM: string;

const modules = new Map<string, Promise<WebAssembly.Module>>();
function load(url: string) {
  if (!modules.has(url)) {
    const p = (async () => {
      const response = fetch(url);
      try {
        return await WebAssembly.compileStreaming(response);
      } catch {
        // A server that sends the wrong type: compile from the bytes instead.
        return WebAssembly.compile(await (await fetch(url)).arrayBuffer());
      }
    })();
    p.catch(() => modules.delete(url));
    modules.set(url, p);
  }
  return modules.get(url)!;
}

/** Starts fetching the engine early, for a figure that is about to need it. */
export const warm = () => void load(FA_WEB_WASM);

export interface Reply {
  ok: boolean;
  error?: string;
  /** Milliseconds the engine ran, measured around its `_start`. */
  ms: number;
  [key: string]: any;
}

/** One request to fa-web. Amounts come back as decimal strings of integer mantissas. */
export async function call(op: string, request: Record<string, unknown> = {}): Promise<Reply> {
  const module = await load(FA_WEB_WASM);
  const r = await run(module, { stdin: JSON.stringify({ op, ...request }) });
  const text = new TextDecoder().decode(r.stdout);
  let reply: Reply;
  try {
    reply = JSON.parse(text);
  } catch {
    reply = { ok: false, error: r.stderr || `engine exited ${r.code}`, ms: 0 };
  }
  reply.ms = r.ms;
  return reply;
}

/** Runs the real fa-verify with these arguments over files mounted at /data. */
export async function verify(args: string[], files: Map<string, Uint8Array>): Promise<Run & { json: any }> {
  const module = await load(FA_VERIFY_WASM);
  const r = await run(module, { args, files });
  let json: any = null;
  try {
    json = JSON.parse(new TextDecoder().decode(r.stdout));
  } catch {
    json = null;
  }
  return { ...r, json };
}

/** Whether fa-verify is already downloaded, so a button can say what pressing it costs. */
export const verifierLoaded = () => modules.has(FA_VERIFY_WASM);
export const verifierUrl = () => FA_VERIFY_WASM;

/* ---------- Exact money in the page ---------- */
/** A mantissa string at a scale, set as text the way the rest of the page sets amounts. */
export function money(mantissa: string | bigint, scale = 2, opts: { sign?: boolean; group?: boolean } = {}) {
  let m = typeof mantissa === "bigint" ? mantissa : BigInt(mantissa);
  const neg = m < 0n;
  if (neg) m = -m;
  const s = m.toString().padStart(scale + 1, "0");
  const int = s.slice(0, s.length - scale);
  const frac = scale ? "." + s.slice(s.length - scale) : "";
  const grouped = opts.group === false ? int : int.replace(/\B(?=(\d{3})+(?!\d))/g, ",");
  return (neg ? "−" : opts.sign ? "+" : "") + grouped + frac;
}
