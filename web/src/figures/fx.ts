/**
 * One conversion under all nine rounding laws: fa-money's `Amount::convert` at an exact rational
 * rate, each row checked against the independent oracle. The exact quotient sits on a number line
 * between the two candidates, so the reader sees which way each law went, and where they disagree.
 */
import { call, money } from "../client/engine";
import { $, $$, embedded, esc } from "./lib";

const SCALE: Record<string, number> = { USD: 2, EUR: 2, GBP: 2, JPY: 0, CHF: 2, KWD: 3, BTC: 8 };
const PRESETS: Record<string, [amount: string, from: string, rate: string, to: string, say: string]> = {
  eurjpy: [
    "1234.57",
    "EUR",
    "162.37",
    "JPY",
    "The yen has no minor unit, so 200,457.1309 yen must become a whole number of yen. Seven laws book 200,457 and two book 200,458.",
  ],
  tie: [
    "15.00",
    "EUR",
    "1.085",
    "USD",
    "Exactly 16.275 dollars: a tie between two cents. Five laws book 16.28 and four book 16.27. The browser’s float cannot see the tie at all.",
  ],
  refund: [
    "-0.25",
    "USD",
    "162",
    "JPY",
    "A refund of −0.25 dollars is exactly −40.5 yen. HalfUp and HalfAwayFromZero agree on positive ties and disagree on negative ones, so the law’s name has to say which it means.",
  ],
  kwd: ["1234.56", "USD", "0.30712", "KWD", "The Kuwaiti dinar has three decimal places, so the result is in fils, thousandths of a dinar."],
  btc: [
    "100.00",
    "USD",
    "1 / 97342.15",
    "BTC",
    "A rate quoted the other way round, as one over a price, stays an exact fraction. Bitcoin is registered at scale 8, in satoshis.",
  ],
};

interface LawRow {
  law: string;
  m?: string;
  oracle?: string | null;
  agree?: boolean;
  error?: string;
}

/** A decimal string such as `162.37` as an exact fraction of integers; undefined if it is not one. */
function decimal(text: string): [bigint, bigint] | undefined {
  const t = text.trim().replaceAll(",", "");
  if (!/^\d+(\.\d+)?$/.test(t)) return undefined;
  const [i, f = ""] = t.split(".");
  return [BigInt(i! + f), 10n ** BigInt(f.length)];
}
const gcd = (a: bigint, b: bigint): bigint => (b === 0n ? a : gcd(b, a % b));
/** `162.37` or `1 / 97342.15`: a rate as written, reduced to num/den exactly. */
function rate(text: string): [bigint, bigint] | undefined {
  const parts = text.split("/");
  if (parts.length > 2) return undefined;
  const a = decimal(parts[0]!);
  const b = parts.length === 2 ? decimal(parts[1]!) : ([1n, 1n] as [bigint, bigint]);
  if (!a || !b || a[0] === 0n || b[0] === 0n) return undefined;
  const n = a[0] * b[1];
  const d = a[1] * b[0];
  const g = gcd(n, d);
  return [n / g, d / g];
}
const group = (s: string) => s.replace(/\B(?=(\d{3})+(?!\d))/g, ",");

export default async function (root: HTMLElement) {
  const defs = embedded<Record<string, string>>(root, "rounding");
  const amountIn = $<HTMLInputElement>(root, "[data-amount]");
  const fromIn = $<HTMLSelectElement>(root, "[data-from]");
  const rateIn = $<HTMLInputElement>(root, "[data-rate]");
  const toIn = $<HTMLSelectElement>(root, "[data-to]");
  const exactEl = $(root, "[data-exact]");
  const lawsEl = $(root, "[data-laws]");
  const floatEl = $(root, "[data-float]");
  const presets = $$<HTMLButtonElement>(root, "[data-preset]");
  let story = PRESETS.eurjpy![4];
  let ticket = 0;

  const fail = (html: string) => {
    exactEl.innerHTML = `<p class="fx-fail">${html}</p>`;
    root.classList.add("stale");
  };

  const update = async () => {
    const mine = ++ticket;
    const from = fromIn.value;
    const to = toIn.value;
    const fs = SCALE[from]!;
    const ts = SCALE[to]!;
    for (const i of [amountIn, rateIn]) i.classList.remove("bad");
    const r = rate(rateIn.value);
    if (!r) {
      rateIn.classList.add("bad");
      return fail(`The rate is a positive decimal, such as <code>162.37</code>, or one over another, such as <code>1 / 97342.15</code>. fa-money takes it as an exact fraction, so there is nothing to approximate.`);
    }
    const parsed = (await call("parse", { texts: [`${amountIn.value.trim().replaceAll(",", "")} ${from}`] })).amounts[0] as { ok: boolean; m?: string; error?: string; text: string };
    if (mine !== ticket) return;
    if (!parsed.ok) {
      amountIn.classList.add("bad");
      return fail(
        `fa-money refuses “${esc(parsed.text)}”: <code>${esc(parsed.error ?? "")}</code>. ${parsed.error?.startsWith("ExceedsScale") ? `${from} is registered with ${fs} decimal place${fs === 1 ? "" : "s"}; a typed amount is never rounded on the way in.` : ""}`,
      );
    }
    const m = BigInt(parsed.m!);
    const [num, den] = r;
    const reply = await call("exact.fx", { m: parsed.m, from, to, rate_num: String(num), rate_den: String(den) });
    if (mine !== ticket) return;
    if (!reply.ok) return fail(`fa-money refused the conversion: <code>${esc(reply.error ?? "")}</code>`);
    const rows = reply.laws as LawRow[];
    // No exact quotient: it does not fit the 128-bit amount, and every law refuses. Clear the last
    // conversion rather than leave it under the new selectors.
    if (reply.q === undefined) {
      const why = rows.find((x) => x.error)?.error;
      lawsEl.innerHTML = "";
      floatEl.innerHTML = "";
      return fail(`fa-money refused the conversion: the exact result in ${esc(to)} does not fit in a 128-bit amount, so no law has a value to round${why ? `. Each law says <code>${esc(why)}</code>` : ""}.`);
    }
    root.classList.remove("stale");

    // The exact quotient in the target's minor units, from the engine: q + rem/D, in lowest terms,
    // and the decimal digits of rem/D by long division.
    const neg = m < 0n;
    const q = BigInt(reply.q);
    const rem = BigInt(reply.r);
    const D = BigInt(reply.d);
    const tie = rem * 2n === D;
    const sign = neg ? "−" : "";
    const fmt = (minor: bigint) => money(neg ? -minor : minor, ts);
    const qs = q.toString().padStart(ts + 1, "0");
    const major = group(qs.slice(0, qs.length - ts));
    const minorDigits = ts ? qs.slice(qs.length - ts) : "";
    const all = reply.digits as string;
    const tail = { digits: all.slice(0, 14), exact: reply.terminates && all.length <= 14 };
    const pos = Number((rem * 10000n) / D) / 100;
    const lo = q;
    const hi = rem === 0n ? q : q + 1n;
    const values = new Set(rows.filter((x) => x.m !== undefined).map((x) => x.m));
    const where = (x: string) => {
      const v = BigInt(x);
      const a = neg ? -v : v;
      return a === lo ? "lo" : a === hi ? "hi" : "off";
    };
    const loCount = rows.filter((x) => x.m !== undefined && where(x.m) === "lo").length;

    exactEl.innerHTML = `<div class="fx-sum"><span class="fx-in">${money(m, fs)} <small>${from}</small></span><span class="op">×</span><span class="fx-rate"><span>${group(String(num))}</span><span>${group(String(den))}</span></span><span class="op">=</span><span class="fx-out">${sign}${major}${ts || tail.digits ? "." : ""}${minorDigits}<span class="beyond">${tail.digits}${tail.exact ? "" : "…"}</span> <small>${to}</small></span></div>
<p class="fx-sub">${tail.digits ? `Exactly ${neg ? "−(" : ""}${group(String(q))} + ${group(String(rem))}/${group(String(D))}${neg ? ")" : ""} ${ts ? `minor units of ${to} (scale ${ts})` : `whole ${to}`}${tie ? ": an exact tie" : ""}. The faded digits are below the smallest unit ${to} has.` : `This lands exactly on a unit of ${to}: no law has anything to decide.`}</p>
${
  rem === 0n
    ? ""
    : `<div class="numline" aria-hidden="true"><span class="end lo"><b>${fmt(lo)}</b><small>${loCount} law${loCount === 1 ? "" : "s"}</small></span><span class="track"><span class="at${tie ? " tie" : ""}" style="left:${pos}%"><i></i><em>${tie ? "tie" : `${sign}0.${all.slice(0, 4)}`}</em></span></span><span class="end hi"><b>${fmt(hi)}</b><small>${rows.length - loCount} law${rows.length - loCount === 1 ? "" : "s"}</small></span></div>`
}
<p class="fx-story">${esc(story)} <span class="ms">${neg ? `fa-money, ${rows.length} laws; the oracle checks magnitudes only` : `fa-money and the oracle, ${rows.length} laws each`}, ${reply.ms.toFixed(1)} ms.</span></p>`;

    const agreeing = rows.filter((x) => x.agree === true).length;
    const checked = rows.filter((x) => typeof x.agree === "boolean").length;
    lawsEl.innerHTML = `<div class="fx-row head"><span>Law</span><span class="lane-h"><span>${fmt(lo)}</span><span>${rem === 0n ? "" : fmt(hi)}</span></span><span class="r">fa-money</span><span class="r">Oracle</span><span class="c">Agree</span></div>${rows
      .map((x) => {
        if (x.m === undefined) return `<div class="fx-row"><span class="lawname"><b>${x.law}</b></span><span class="err">${esc(x.error ?? "refused")}</span></div>`;
        const w = rem === 0n ? "lo" : where(x.m);
        const oracle = x.oracle == null ? `<span class="na" title="The oracle checks magnitudes only">—</span>` : money(x.oracle, ts);
        const agree = typeof x.agree === "boolean" ? (x.agree ? `<span class="yes">✓</span>` : `<span class="nope">✗</span>`) : `<span class="na">—</span>`;
        return `<div class="fx-row ${w}"><span class="lawname"><b>${x.law}</b><small>${esc(defs[x.law] ?? "")}</small></span><span class="lane"><span class="track"><span class="at${tie ? " tie" : ""}" style="left:${rem === 0n ? 0 : pos}%"></span><span class="dot" style="left:${w === "hi" ? 100 : 0}%"></span></span></span><span class="r num v">${money(x.m, ts)}</span><span class="r num">${oracle}</span><span class="c">${agree}</span></div>`;
      })
      .join("")}<p class="fx-foot">${values.size === 1 ? "Every law gives the same answer here." : `${values.size} different answers from ${rows.length} laws.`} ${checked ? `fa-money and the oracle agree on ${agreeing} of ${checked}.` : "The oracle checks magnitudes only, so it does not check a negative amount."}</p>`;

    // The browser's arithmetic, labelled as such.
    const a = Number(amountIn.value.trim().replaceAll(",", ""));
    const [ra, rb = "1"] = rateIn.value.split("/");
    const fr = Number(ra) / Number(rb);
    const x = a * fr;
    const scaled = x * 10 ** ts;
    const rounded = Math.round(scaled);
    const fixed = x.toFixed(ts);
    const seesTie = tie ? scaled === Number(q) + 0.5 : true;
    floatEl.innerHTML = `<p class="micro">The browser’s own float math, for contrast <span>not FrankenAccounting</span></p><p class="xfloat-line"><span class="xlbl">${a} × ${fr}</span> = <code>${x}</code>; × 10<sup>${ts}</sup> = <code class="${seesTie ? "" : "xdrift"}">${scaled}</code></p><p class="xfloat-line"><span class="xlbl">Math.round</span> <code>${rounded}</code> <span class="xlbl">toFixed(${ts})</span> <code>"${fixed}"</code>${
      tie && !seesTie
        ? ` <span class="no-text">The exact value is a tie at ${sign}${q}.5; in binary floating point it is not a tie any more.</span>`
        : tie && Math.round(scaled) !== Number(fixed) * 10 ** ts
          ? ` <span class="no-text">Two built-in roundings, two answers, and neither names its law.</span>`
          : ""
    }</p>`;
  };

  const load = (key: string) => {
    const [amount, from, r, to, say] = PRESETS[key]!;
    amountIn.value = amount;
    fromIn.value = from;
    rateIn.value = r;
    toIn.value = to;
    story = say;
    for (const b of presets) b.classList.toggle("on", b.dataset.preset === key);
    void update();
  };
  const edited = () => {
    story = "";
    for (const b of presets) b.classList.remove("on");
    void update();
  };
  for (const el of [amountIn, rateIn]) el.addEventListener("input", edited);
  for (const el of [fromIn, toIn]) el.addEventListener("change", edited);
  $(root, "[data-presets]").addEventListener("click", (event) => {
    const b = (event.target as Element).closest<HTMLButtonElement>("[data-preset]");
    if (b) load(b.dataset.preset!);
  });
  load("eurjpy");
}
