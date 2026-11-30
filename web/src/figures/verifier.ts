/**
 * The real fa-verify, unchanged, compiled to WebAssembly, run in this tab over either public-ledger
 * bundle with its example's documented arguments. Then one bit flipped, one input at a time.
 */
import { verify, verifierLoaded, verifierUrl } from "../client/engine";
import { $, $$, embedded, esc, range, reduced, seg, sleep } from "./lib";
import { fetchBytes, flipHex, pretty, sha256 } from "./_proof-util";

declare const FA_BUNDLE: Record<string, string>;

interface Check {
  check: string;
  scope: string;
  result: "pass" | "fail" | string;
  detail: Record<string, unknown>;
  reason: string | null;
}
interface Report {
  v: number;
  tool: string;
  command: string;
  verdict: string;
  checks: Check[];
  error: { message: string; fix?: string } | null;
}
type Files = Record<string, { bytes: number; sha256: string; gzip: string; url: string | null }>;
interface Bundle {
  args: string[];
  key: string;
  expect: string;
  checks: number;
  files: Files;
  what: Record<string, string>;
  line: string;
}

const KIND: Record<string, [string, string]> = {
  checkpoint: ["Checkpoint signature", "the signed tree head verifies under the trusted key"],
  report_bundle: ["Report bundle", "rebuilds every record of the signed prefix and recomputes the report from them"],
  dimension_filter: ["Dimension filter", "the department selection, from authenticated journal legs and the declared hierarchy"],
  trial_balance_row: ["Trial-balance rows", "each row's debits and credits refolded from the bundle's records"],
  canonical_report: ["Canonical report", "the rendered output's bytes match its digest"],
  production_receipt: ["Production receipt", "the producer's signed receipt binds this bundle's digest"],
  // Checks that only appear when something is wrong with the inputs.
  supported_report: ["Supported report", "the bundle decodes as a report kind this verifier recomputes"],
  record_derivation: ["Record derivation", "each record's digests recompute from its contents"],
  recipient_certificate: ["Recipient certificate", "the report carries the certificate the command expected"],
};

const cmdLine = (a: string[]) =>
  `<span class="c">$</span> fa-verify ${a.map((x) => (x.length > 40 ? `<span class="h" title="${x}">${x.slice(0, 12)}…${x.slice(-6)}</span>` : esc(x))).join(" ")}`;

export default async function (root: HTMLElement) {
  const shelf = embedded<Record<string, Bundle>>(root, "shelf");
  const grid = $(root, "[data-grid]");
  const kinds = $(root, "[data-kinds]");
  const verdictEl = $(root, "[data-verdict]");
  const detail = $(root, "[data-detail]");
  const cost = $(root, "[data-cost]");
  const runBtn = $<HTMLButtonElement>(root, "[data-run]");
  const tamperBtn = $<HTMLButtonElement>(root, "[data-tamper]");
  const offsetLabel = $(root, '[data-range="offset"]');
  const offsetInput = $<HTMLInputElement>(offsetLabel, "input");
  const loaded = new Map<string, Map<string, Uint8Array>>();
  let which = Object.keys(shelf)[0]!;
  let b = shelf[which]!;
  let checks: Check[] = [];
  let running = false;
  let target = "report.fab";

  // What pressing Run costs: one download of the verifier, once.
  const size = async () => {
    if (verifierLoaded()) return (cost.textContent = "Already loaded in this tab");
    try {
      const head = await fetch(verifierUrl(), { method: "HEAD" });
      const n = Number(head.headers.get("content-length"));
      cost.textContent = n ? `Downloads ${(n / 1e6).toFixed(1)} MB of WebAssembly once, then runs offline` : "Downloads the verifier once, then runs offline";
    } catch {
      cost.textContent = "";
    }
  };
  void size();

  /** The bundle's three gzip files, decompressed here and checked against its manifest's SHA-256. */
  const load = async () => {
    const have = loaded.get(which);
    if (have) return have;
    const out = new Map<string, Uint8Array>();
    await Promise.all(
      Object.entries(b.files).map(async ([name, f]) => {
        const card = $(root, `[data-file="${name}"]`);
        const raw = await fetchBytes(f.url ?? FA_BUNDLE[f.gzip]!);
        const sha = await sha256(raw);
        const ok = sha === f.sha256 && raw.length === f.bytes;
        card.classList.add(ok ? "ok" : "bad");
        $(card, "[data-sha]").innerHTML = `${ok ? "✓" : "✗"} SHA-256 ${sha.slice(0, 16)}… ${ok ? "matches the manifest" : "does not match the manifest"}`;
        out.set(name, raw);
      }),
    );
    loaded.set(which, out);
    return out;
  };

  const tile = (c: Check, i: number) => {
    const row = c.check === "trial_balance_row";
    const d = c.detail as Record<string, string>;
    const title = row ? `${d.code}: Dr ${d.debits} · Cr ${d.credits} (minor units)` : `${c.check} · ${c.scope}`;
    return `<button type="button" class="vt ${row ? "row" : "named"} ${c.result === "pass" ? "pass" : "fail"}" data-i="${i}" title="${esc(title)}" aria-label="${esc(`${KIND[c.check]?.[0] ?? c.check}: ${c.result}`)}">${row ? "" : `<span>${esc(KIND[c.check]?.[0] ?? c.check)}</span>`}</button>`;
  };
  const drawGrid = (list: Check[], ghost: number) => {
    let html = "";
    let i = 0;
    while (i < list.length) {
      const kind = list[i]!.check;
      let j = i;
      while (j < list.length && list[j]!.check === kind) j++;
      html += kind === "trial_balance_row" ? `<div class="vt-rows"><p class="micro">${KIND[kind]![0]} · ${j - i}</p><div class="vt-sq">${list.slice(i, j).map((c, k) => tile(c, i + k)).join("")}</div></div>` : list.slice(i, j).map((c, k) => tile(c, i + k)).join("");
      i = j;
    }
    if (ghost > 0) html += `<div class="vt ghost"><span>${ghost} check${ghost > 1 ? "s" : ""} not reached</span></div>`;
    grid.innerHTML = html;
  };
  const empty = () => {
    checks = [];
    grid.innerHTML = `<p class="vf-empty">${b.checks} checks will appear here, in the order the verifier runs them.</p>`;
    verdictEl.className = "vf-verdict";
    verdictEl.innerHTML = `<p class="micro">Verdict</p><p class="vf-big">Not run yet</p>`;
    detail.textContent = "Select a check to see what it recomputed.";
    kinds.textContent = "";
  };
  const showCheck = (i: number) => {
    const c = checks[i];
    if (!c) return;
    for (const t of $$(grid, ".vt")) t.classList.toggle("on", t.dataset.i === String(i));
    const head = KIND[c.check] ? `<span class="c">// ${esc(KIND[c.check]![0])}: ${esc(KIND[c.check]![1])}</span>\n` : "";
    detail.innerHTML = head + pretty(c);
  };
  grid.addEventListener("click", (event) => {
    const t = (event.target as Element).closest<HTMLElement>("[data-i]");
    if (t) showCheck(Number(t.dataset.i));
  });

  const go = async (label: string, mutate?: (fs: Map<string, Uint8Array>, a: string[]) => string[]) => {
    if (running) return;
    running = true;
    runBtn.disabled = tamperBtn.disabled = true;
    verdictEl.className = "vf-verdict";
    verdictEl.innerHTML = `<p class="micro">Verdict</p><p class="vf-big">Running…</p>`;
    const expected = b.checks;
    try {
      const fs = new Map(await load());
      const a = mutate ? mutate(fs, [...b.args]) : b.args;
      const r = await verify(a, fs);
      const report = r.json as Report | null;
      checks = report?.checks ?? [];
      void size();
      // The run is already over; the grid replays its checks in order so each can be read.
      const failing = checks.findIndex((c) => c.result !== "pass");
      const ghost = failing >= 0 ? Math.max(0, expected - checks.length) : 0;
      grid.classList.add("replaying");
      drawGrid(checks, ghost);
      const tiles = $$(grid, ".vt:not(.ghost)");
      tiles.forEach((t) => t.classList.add("wait"));
      const per = reduced ? 0 : Math.min(18, 1400 / Math.max(1, tiles.length));
      for (const t of tiles) {
        t.classList.remove("wait");
        if (per) await sleep(per);
      }
      grid.classList.remove("replaying");
      const passed = checks.filter((c) => c.result === "pass").length;
      const fail = failing >= 0 ? checks[failing]! : undefined;
      const verdict = report?.verdict ?? `exit ${r.code}`;
      const good = verdict === "verified" && r.code === 0;
      const cert = checks.find((c) => c.check === "report_bundle")?.detail.certificate_digest as string | undefined;
      const cp = checks.find((c) => c.check === "checkpoint")?.detail as Record<string, unknown> | undefined;
      const rows = checks.filter((c) => c.check === "trial_balance_row").length;
      verdictEl.innerHTML = `<p class="micro">${esc(label)}</p><p class="vf-big ${good ? "ok-text" : "no-text"}">${esc(verdict)}</p>
<div class="vf-reads"><p><b>${passed}</b> of ${good ? checks.length : expected} checks passed</p><p><b>${r.ms.toFixed(0)}</b> ms in this tab</p><p>exit <b>${r.code}</b></p></div>${
        good
          ? `<p class="vf-say">The checkpoint’s signature verifies under the trusted key, over ${cp?.leaf_count ?? "?"} leaves with root <code>${String(cp?.root ?? "").slice(0, 12)}…</code>. All ${rows} trial-balance rows recompute, and the report’s certificate is <code>${(cert ?? "").slice(0, 12)}…</code>, the one the command expected.</p>`
          : fail
            ? `<p class="vf-say"><b>${esc(KIND[fail.check]?.[0] ?? fail.check)}</b> failed, in the verifier’s words: “${esc(fail.reason ?? "")}”. It stopped there.</p>`
            : `<p class="vf-say">${esc(report?.error?.message ?? String(r.stderr).slice(0, 300))}</p>`
      }`;
      verdictEl.className = `vf-verdict ${good ? "good" : "bad"}`;
      showCheck(failing >= 0 ? failing : checks.findIndex((c) => c.check === "report_bundle"));
      kinds.textContent = checks.length ? "Select any check to see what it recomputed. The small squares are trial-balance rows; hover one for its account." : "";
    } catch (error) {
      verdictEl.innerHTML = `<p class="micro">Verdict</p><p class="vf-big no-text">Could not run</p><p class="vf-say">${esc(String(error))}</p>`;
    } finally {
      running = false;
      runBtn.disabled = tamperBtn.disabled = false;
    }
  };

  const offset = range(
    root,
    "offset",
    (v) => v.toLocaleString("en-US"),
    () => undefined,
  );
  const setTarget = (t: string) => {
    target = t;
    const file = b.files[t];
    offsetLabel.classList.toggle("off", !file);
    offsetInput.disabled = !file;
    if (file) {
      offsetInput.max = String(file.bytes - 1);
      offset.set(Math.floor(file.bytes / 2));
    }
    tamperBtn.textContent = t === "key" ? "Trust a different key and verify" : t === "expect" ? "Expect another certificate and verify" : "Flip one bit and verify";
  };
  seg(root, "target", setTarget);

  // Switching bundles swaps the file cards, the command, the scope notes and the expected count.
  const pick = (id: string) => {
    if (running || !shelf[id]) return;
    which = id;
    b = shelf[id]!;
    for (const [name, f] of Object.entries(b.files)) {
      const card = $(root, `[data-file="${name}"]`);
      card.classList.remove("ok", "bad");
      $(card, "[data-bytes]").textContent = `${f.bytes.toLocaleString("en-US")} bytes`;
      $(card, "[data-what]").textContent = b.what[name] ?? "";
      $(card, "[data-sha]").textContent = `SHA-256 ${f.sha256.slice(0, 16)}…`;
      if (loaded.has(id)) card.classList.add("ok");
    }
    $(root, "[data-cmd]").innerHTML = cmdLine(b.args);
    for (const s of $$(root, "[data-scope]")) s.classList.toggle("off", s.dataset.scope !== id);
    $(root, "[data-pickline]").textContent = b.line;
    setTarget(target);
    empty();
  };
  seg(root, "bundle", pick);

  runBtn.addEventListener("click", () => void go("The bundle as published"));
  tamperBtn.addEventListener("click", () => {
    const at = offset.value;
    if (target === "key") {
      void go("Trusting a key one bit away from the book’s", (_fs, a) => a.map((x) => (x === b.key ? flipHex(b.key) : x)));
    } else if (target === "expect") {
      void go("Expecting a certificate one bit away", (_fs, a) => a.map((x) => (x === b.expect ? flipHex(b.expect) : x)));
    } else {
      void go(`Bit 0 of byte ${at.toLocaleString("en-US")} of ${target} flipped`, (fs, a) => {
        const copy = fs.get(target)!.slice();
        copy[at]! ^= 1;
        fs.set(target, copy);
        return a;
      });
    }
  });
  setTarget(target);
  empty();
}
