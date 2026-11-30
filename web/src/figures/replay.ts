/**
 * Determinism you can watch: two fresh engine instances generate a labeled scenario book from a
 * scenario, a seed and a scale, and print fa-gen's BLAKE3 corpus digest. Same inputs, same 64 digits.
 */
import { call, type Reply } from "../client/engine";
import { $, embedded, esc, seg } from "./lib";

interface Corpus extends Reply {
  slug: string;
  title: string;
  fiscal_year: number;
  corpus_digest: string;
  accounts: unknown[];
  parties: unknown[];
  entries: { key: string; date: string; legs: { a: string; s: string; m: string }[] }[];
  planted: { entries: number[] }[];
}
interface Side {
  el: HTMLElement;
  scale: { value: string };
  last?: Corpus;
  token: number;
}

const day = (iso: string) => Date.UTC(Number(iso.slice(0, 4)), Number(iso.slice(5, 7)) - 1, Number(iso.slice(8, 10))) / 86400000;

export default async function (root: HTMLElement) {
  const verdict = $(root, "[data-verdict]");
  const cli = $(root, "[data-cli]");
  const nativeEl = $(root, "[data-native]");
  const native = embedded<Record<string, string>>(root, "native-digests");
  const sides: Record<"a" | "b", Side> = {
    a: { el: $(root, '[data-side="a"]'), scale: { value: "1" }, token: 0 },
    b: { el: $(root, '[data-side="b"]'), scale: { value: "1" }, token: 0 },
  };

  const inputs = (s: Side) => ({
    name: $<HTMLSelectElement>(s.el, "[data-scenario]").value,
    seed: $<HTMLInputElement>(s.el, "[data-seed]").value.trim(),
    scale: Number(s.scale.value),
  });

  const drawSide = (s: Side, c: Corpus) => {
    const strip = $<SVGSVGElement>(s.el, "[data-strip]");
    const days = c.entries.map((e) => day(e.date));
    const lo = Math.min(...days);
    const hi = Math.max(...days, lo + 1);
    const planted = new Set(c.planted.flatMap((p) => p.entries));
    const amount = (e: Corpus["entries"][number]) => e.legs.filter((l) => l.s === "D").reduce((n, l) => n + Number(l.m), 0);
    const top = Math.max(...c.entries.map(amount), 1);
    strip.innerHTML =
      `<line x1="0" y1="90" x2="400" y2="90" class="base"/>` +
      c.entries
        .map((e, i) => {
          const x = 6 + ((day(e.date) - lo) / (hi - lo)) * 388;
          const h = 6 + (Math.log10(1 + amount(e)) / Math.log10(1 + top)) * 76;
          return `<line x1="${x.toFixed(1)}" y1="90" x2="${x.toFixed(1)}" y2="${(90 - h).toFixed(1)}" class="${planted.has(i) ? "planted" : "entry"}"><title>${esc(e.key)} · ${e.date}</title></line>`;
        })
        .join("");
    $(s.el, "[data-facts]").innerHTML = `<p class="rp-title">${esc(c.title)}</p><p><b>${c.entries.length}</b> entries · <b>${c.accounts.length}</b> accounts · <b>${c.parties.length}</b> parties · <b>${c.planted.length}</b> planted facts</p>`;
    $(s.el, "[data-ms]").textContent = `${c.ms.toFixed(1)} ms`;
  };

  const compare = () => {
    const a = sides.a.last;
    const b = sides.b.last;
    for (const side of ["a", "b"] as const) {
      const s = sides[side];
      const mine = s.last?.corpus_digest ?? "";
      const other = (side === "a" ? b : a)?.corpus_digest ?? "";
      $(s.el, "[data-digest]").innerHTML = [...mine]
        .map((ch, i) => `<span class="nb ${other ? (other[i] === ch ? "same" : "diff") : ""}" style="--v:${parseInt(ch, 16)}">${ch}</span>`)
        .join("");
    }
    if (a) {
      const ia = inputs(sides.a);
      const recorded = native[`${ia.name}/${Number(ia.seed)}/${ia.scale}`];
      cli.textContent = `fa-gen book --scenario ${ia.name} --seed ${ia.seed} --scale ${ia.scale} --json`;
      nativeEl.className = `rp-native ${recorded ? (recorded === a.corpus_digest ? "same" : "diff") : ""}`;
      nativeEl.innerHTML = recorded
        ? `<span>printed natively</span><code>${recorded.slice(0, 24)}…</code><b>${recorded === a.corpus_digest ? "✓ the digest Engine A computed in this tab" : "✗ differs from Engine A"}</b>`
        : `<span>No native digest recorded for these inputs: the recorded runs cover seeds 7 and 8.</span>`;
    }
    if (!a || !b) return;
    const ia = inputs(sides.a);
    const ib = inputs(sides.b);
    const same = a.corpus_digest === b.corpus_digest;
    const differing = [...a.corpus_digest].filter((ch, i) => b.corpus_digest[i] !== ch).length;
    const changed = [ia.name !== ib.name ? "scenario" : "", ia.seed !== ib.seed ? "seed" : "", ia.scale !== ib.scale ? "scale" : ""].filter(Boolean);
    verdict.className = `rp-verdict ${same ? "same" : "diff"}`;
    verdict.innerHTML = same
      ? `<b>Identical.</b> All 64 hex digits match: the same ${a.entries.length} entries, to the last digit and label.`
      : `<b>Different.</b> ${differing} of 64 digits differ${changed.length ? `, because the ${changed.join(" and ")} changed` : ""}.`;
  };

  const generate = async (s: Side) => {
    const { name, seed, scale } = inputs(s);
    const token = ++s.token;
    const n = Number(seed);
    const seedInput = $<HTMLInputElement>(s.el, "[data-seed]");
    const valid = /^\d{1,15}$/.test(seed) && Number.isSafeInteger(n);
    seedInput.classList.toggle("bad", !valid);
    seedInput.setAttribute("aria-invalid", String(!valid));
    if (!valid) {
      // Nothing from an earlier seed may stay on screen as if it answered this one.
      s.last = undefined;
      s.el.classList.remove("busy");
      $(s.el, "[data-strip]").innerHTML = "";
      $(s.el, "[data-ms]").textContent = "";
      const label = s === sides.a ? "Engine A" : "Engine B";
      const why = seed === "" ? "has no seed" : `cannot use the seed “${seed.slice(0, 24)}”`;
      $(s.el, "[data-facts]").innerHTML = `<p class="no-text">${label} ${why}. A seed is a whole number of up to 15 digits, such as 7.</p>`;
      compare();
      verdict.className = "rp-verdict diff";
      verdict.innerHTML = `<b>No comparison.</b> ${label} ${why}: enter a whole number of up to 15 digits.`;
      if (s === sides.a) {
        nativeEl.className = "rp-native";
        nativeEl.innerHTML = "";
      }
      return;
    }
    s.el.classList.add("busy");
    const reply = (await call("scenario", { name, seed: n, scale })) as Corpus;
    if (token !== s.token) return;
    s.el.classList.remove("busy");
    if (!reply.ok) {
      $(s.el, "[data-facts]").innerHTML = `<p class="no-text">${esc(reply.error ?? "the engine refused")}</p>`;
      return;
    }
    s.last = reply;
    drawSide(s, reply);
    compare();
  };

  for (const side of ["a", "b"] as const) {
    const s = sides[side];
    s.scale = seg(s.el, `scale-${side}`, () => void generate(s));
    s.el.addEventListener("change", (event) => {
      if ((event.target as Element).matches("select, input")) void generate(s);
    });
    $(s.el, "[data-seed]").addEventListener("input", () => void generate(s));
  }
  $(root, "[data-run]").addEventListener("click", () => {
    for (const s of Object.values(sides)) {
      s.last = undefined;
      $(s.el, "[data-digest]").innerHTML = "";
    }
    verdict.textContent = "";
    void Promise.all([generate(sides.a), generate(sides.b)]);
  });
  await Promise.all([generate(sides.a), generate(sides.b)]);
}
