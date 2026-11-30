/** Shared by the Proof chapter's figures: bytes, hex, fetching the chapter's data files, verifier JSON. */
import { esc } from "./lib";

export const hexOf = (bytes: Uint8Array | ArrayBuffer) =>
  [...(bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes))].map((b) => b.toString(16).padStart(2, "0")).join("");

export const bytesOf = (hex: string) => {
  const out = new Uint8Array(hex.length >> 1);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  return out;
};

export const sha256 = async (bytes: Uint8Array) => hexOf(await crypto.subtle.digest("SHA-256", bytes as BufferSource));

/** A file from the chapter's data directory, decompressed when its name ends in .gz. */
export async function fetchBytes(url: string): Promise<Uint8Array> {
  const response = await fetch(url);
  if (!response.ok) throw Error(`${url}: HTTP ${response.status}`);
  if (url.endsWith(".gz")) {
    return new Uint8Array(await new Response(response.body!.pipeThrough(new DecompressionStream("gzip"))).arrayBuffer());
  }
  return new Uint8Array(await response.arrayBuffer());
}

/** One flipped bit, in a copy. */
export const flipBit = (bytes: Uint8Array, at: number) => {
  const copy = bytes.slice();
  copy[at % copy.length]! ^= 1;
  return copy;
};

export const flipHex = (h: string) => h.slice(0, -1) + (parseInt(h.slice(-1), 16) ^ 1).toString(16);

/** Pretty JSON, colored the way the page colors it. */
export function pretty(value: unknown, depth = 0): string {
  const pad = "  ".repeat(depth);
  if (value === null || value === undefined) return `<span class="b">null</span>`;
  if (typeof value === "string") return `<span class="s">"${esc(value)}"</span>`;
  if (typeof value === "number" || typeof value === "boolean") return `<span class="${typeof value === "number" ? "n" : "b"}">${value}</span>`;
  if (Array.isArray(value)) {
    if (!value.length) return "[]";
    if (value.every((v) => typeof v !== "object")) return `[${value.map((v) => pretty(v)).join(", ")}]`;
    return `[\n${value.map((v) => `${pad}  ${pretty(v, depth + 1)}`).join(",\n")}\n${pad}]`;
  }
  const entries = Object.entries(value as Record<string, unknown>);
  if (!entries.length) return "{}";
  return `{\n${entries.map(([k, v]) => `${pad}  <span class="k">"${esc(k)}"</span>: ${pretty(v, depth + 1)}`).join(",\n")}\n${pad}}`;
}

export const short = (h: string, n = 8) => `${h.slice(0, n)}…`;
export const plural = (n: number, one: string, many = `${one}s`) => `${n.toLocaleString("en-US")} ${n === 1 ? one : many}`;

/** A civil day number (days since 1970-01-01) as an ISO date. */
export const civil = (day: number) => new Date(day * 86400000).toISOString().slice(0, 10);
