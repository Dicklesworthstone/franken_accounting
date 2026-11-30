/**
 * One total, six allocation laws, all from fa-money in WebAssembly: each conserves the total and
 * says where the leftover units went. Below them, the shortcut most systems take, rounding each line
 * on its own under every one of the nine rounding laws, with the residual it leaves; and the
 * browser's own float arithmetic for contrast.
 */
import { call, money, type Reply } from "../client/engine";
import { $, $$, esc } from "./lib";

interface Target {
  name: string;
  weight: string;
  value: string;
  cap: string;
}
interface Preset {
  total: string;
  unit: string;
  band: string;
  residual: number;
  targets: Target[];
  say: string;
}

const T = (name: string, weight: string, value: string, cap: string): Target => ({ name, weight, value, cap });
const PRESETS: Record<string, Preset> = {
  three: {
    total: "100.00",
    unit: "USD",
    band: "30.00",
    residual: 0,
    targets: [T("Sydney", "1", "1", "40.00"), T("London", "1", "3", "40.00"), T("Lagos", "1", "2", "40.00")],
    say: "Three equal weights: each exact share is 33.33⅓, so three shares of 33.33 leave one cent. Every law above puts it somewhere. The grid below shows what happens when nothing does.",
  },
  cent: {
    total: "0.01",
    unit: "USD",
    band: "0.00",
    residual: 0,
    targets: [T("Partner A", "1", "1", "0.01"), T("Partner B", "1", "1", "0.01"), T("Partner C", "1", "1", "0.01"), T("Partner D", "1", "1", "0.01")],
    say: "One cent cannot be split four ways. Rounded line by line it vanishes (Floor) or becomes four cents (Ceiling). Named-residual allocation under Ceiling would then give partner A −0.02: the law says so openly rather than balancing silently.",
  },
  rent: {
    total: "12345.67",
    unit: "USD",
    band: "2000.00",
    residual: 0,
    targets: [T("Sales", "1250", "40", "5000.00"), T("R&D", "980", "25", "4000.00"), T("Operations", "770", "18", "3000.00"), T("Legal", "430", "6", "2000.00")],
    say: "Rent split by floor area in square meters, with headcount as the tie-break value. Rounded line by line, the five tie-breaking laws happen to conserve this total; Floor and TowardZero lose two cents, and Ceiling and AwayFromZero invent two.",
  },
  yen: {
    total: "10000",
    unit: "JPY",
    band: "3000",
    residual: 0,
    targets: [T("Tokyo", "1", "1", "4000"), T("Osaka", "1", "1", "4000"), T("Nagoya", "1", "1", "4000")],
    say: "The yen’s registered scale is 0, so the smallest unit to hand out is one yen. The laws are the same; the unit’s scale decides what one unit is.",
  },
  short: {
    total: "100.00",
    unit: "USD",
    band: "30.00",
    residual: 0,
    targets: [T("Sydney", "1", "1", "20.00"), T("London", "1", "3", "20.00"), T("Lagos", "1", "2", "20.00")],
    say: "The caps add up to 60.00 against a total of 100.00. Waterfall refuses the whole allocation. It never fills what it can and leaves the rest unassigned.",
  },
};

const COLOURS = ["#4cc9f0", "#f5c04a", "#2dd4bf", "#a78bfa", "#ff7a59", "#f472b6"];
const SCALE: Record<string, number> = { USD: 2, JPY: 0, KWD: 3, BTC: 8 };
const BIG = "1000000000000000000000000000000";

const LAWS: [key: string, name: string, rule: string][] = [
  ["largest_remainder", "LargestRemainder", "Floor each exact share, then hand out leftover units one at a time by largest remainder. Ties go to the earlier target."],
  ["pro_rata_residual_to_named", "ProRataResidualToNamed", "Round each exact share under a named law (HalfEven here), then add the whole signed residual to the named target."],
  ["by_units_then_value", "ByUnitsThenValue", "Shares by quantity (the weights). On equal remainders, the higher value wins the leftover unit."],
  ["equal_split_residual_first", "EqualSplitResidualFirst", "Ignores the weights: an equal split by truncation, with every leftover unit to the first target."],
  ["waterfall", "Waterfall", "Fill the targets in order, each up to its cap. Too little capacity is refused whole."],
  ["tiered", "Tiered", "Each band allocated on its own by largest remainder: the first band to the first target, the rest by weight."],
];

const big = (s: string) => BigInt(s);
const sum = (xs: bigint[]) => xs.reduce((a, b) => a + b, 0n);
const abs = (x: bigint) => (x < 0n ? -x : x);

export default async function (root: HTMLElement) {
  const tbody = $(root, "[data-targets]");
  const totalIn = $<HTMLInputElement>(root, "[data-total]");
  const unitIn = $<HTMLSelectElement>(root, "[data-unit]");
  const bandIn = $<HTMLInputElement>(root, "[data-band]");
  const targetIn = $<HTMLSelectElement>(root, "[data-target]");
  const lawsEl = $(root, "[data-laws]");
  const naiveEl = $(root, "[data-naive]");
  const floatEl = $(root, "[data-float]");
  const say = $(root, "[data-say]");
  const presets = $$<HTMLButtonElement>(root, "[data-preset]");
  let preset: Preset = PRESETS.three!;
  let targets: Target[] = [];
  let story = preset.say;
  let ticket = 0;

  const drawTargets = () => {
    tbody.innerHTML = targets
      .map(
        (t, i) =>
          `<tr data-row="${i}"><td><span class="xswatch" style="--k:${COLOURS[i]}"></span><input class="nm" data-k="name" value="${esc(t.name)}" aria-label="Target ${i + 1} name" spellcheck="false"></td><td class="r"><input data-k="weight" value="${esc(t.weight)}" inputmode="numeric" aria-label="${esc(t.name)} weight"></td><td class="r"><input data-k="value" value="${esc(t.value)}" inputmode="numeric" aria-label="${esc(t.name)} value"></td><td class="r"><input data-k="cap" value="${esc(t.cap)}" inputmode="decimal" aria-label="${esc(t.name)} cap"></td><td><button type="button" class="x" data-remove="${i}" aria-label="Remove ${esc(t.name)}"${targets.length <= 2 ? " disabled" : ""}>×</button></td></tr>`,
      )
      .join("");
    const keep = Math.min(Number(targetIn.value || preset.residual), targets.length - 1);
    targetIn.innerHTML = targets.map((t, i) => `<option value="${i}"${i === keep ? " selected" : ""}>${esc(t.name)}</option>`).join("");
    $<HTMLButtonElement>(root, "[data-add]").disabled = targets.length >= COLOURS.length;
  };

  const load = (key: string) => {
    preset = PRESETS[key]!;
    targets = preset.targets.map((t) => ({ ...t }));
    totalIn.value = preset.total;
    unitIn.value = preset.unit;
    bandIn.value = preset.band;
    targetIn.value = String(preset.residual);
    story = preset.say;
    for (const b of presets) b.classList.toggle("on", b.dataset.preset === key);
    drawTargets();
    void update();
  };

  const fail = (text: string) => {
    say.innerHTML = `<b class="no-text">${text}</b>`;
    root.classList.add("stale");
  };

  const update = async () => {
    const mine = ++ticket;
    const unit = unitIn.value;
    const scale = SCALE[unit] ?? 2;
    const plain = (s: string) => s.trim().replaceAll(",", "");
    for (const input of $$<HTMLInputElement>(root, "input")) input.classList.remove("bad");
    // Integers for the weights and values: these are ratios, not money, and never floats.
    const intBad = targets.findIndex((t) => !/^\d{1,30}$/.test(t.weight.trim()) || !/^\d{1,30}$/.test(t.value.trim()));
    if (intBad >= 0) {
      $$<HTMLInputElement>(tbody, `[data-row="${intBad}"] [data-k="weight"], [data-row="${intBad}"] [data-k="value"]`).forEach((i) => i.classList.add("bad"));
      return fail(`Weights and values are whole numbers. ${esc(targets[intBad]!.name)} has one that is not.`);
    }
    const weights = targets.map((t) => t.weight.trim());
    if (weights.every((w) => big(w) === 0n)) return fail("Every weight is zero. fa-money refuses an allocation with nothing to share by.");
    const texts = [plain(totalIn.value), plain(bandIn.value), ...targets.map((t) => plain(t.cap))].map((t) => `${t} ${unit}`);
    const parsed = (await call("parse", { texts })).amounts as { text: string; ok: boolean; m?: string; error?: string }[];
    if (mine !== ticket) return;
    const bad = parsed.findIndex((p) => !p.ok || big(p.m!) < 0n);
    if (bad >= 0) {
      const p = parsed[bad]!;
      const which = bad === 0 ? totalIn : bad === 1 ? bandIn : $<HTMLInputElement>(tbody, `[data-row="${bad - 2}"] [data-k="cap"]`);
      which.classList.add("bad");
      const what = bad === 0 ? "The total" : bad === 1 ? "The tiered band" : `${esc(targets[bad - 2]!.name)}’s cap`;
      return fail(
        p.ok
          ? `${what} is negative. ${bad === 0 ? "This figure allocates a positive total; fa-money allocates a negative one by magnitude and restores the sign." : "Caps and bands are magnitudes."}`
          : `${what}, “${esc(p.text)}”: fa-money says <code>${esc(p.error ?? "")}</code>. ${p.error?.startsWith("ExceedsScale") ? `${unit} has ${scale} decimal places, and fa-money will not round a typed amount for you.` : ""}`,
      );
    }
    const total = parsed[0]!.m!;
    const band = parsed[1]!.m!;
    const caps = parsed.slice(2).map((p) => p.m!);
    const target = Number(targetIn.value);
    // Every law goes through fa-money's AllocationRequest::execute, which checks the law against the
    // registry catalog and re-proves conservation before it returns a share.
    const request = {
      total,
      unit,
      weights,
      recipient: target,
      rounding: "HalfEven",
      caps,
      quantities: weights,
      values: targets.map((t) => t.value.trim()),
      // Bounds must be positive and strictly increasing: a zero first band is simply left out.
      brackets: [
        ...(big(band) > 0n ? [{ upper: band, weights: targets.map((_, i) => (i === 0 ? "1" : "0")) }] : []),
        { upper: BIG, weights },
      ],
    };
    const reply = await call("exact.allocate", request);
    if (mine !== ticket) return;
    if (!reply.ok) return fail(`fa-money refused: ${esc(reply.error ?? "")}`);
    root.classList.remove("stale");
    draw(reply, { total, unit, scale, weights, caps, band, target });
  };

  const draw = (reply: Reply, o: { total: string; unit: string; scale: number; weights: string[]; caps: string[]; band: string; target: number }) => {
    const byName = Object.fromEntries((reply.laws as { law: string; shares?: string[]; error?: string; rounded?: string[]; residual?: string; recipient?: number }[]).map((l) => [l.law, l]));
    const total = big(o.total);
    const m = (x: bigint | string) => money(x, o.scale);
    const byLaw = reply.by_law as { law: string; rounded: string[]; shares: string[]; residual: string }[];
    // The floor of each exact share, from fa-money's Floor transcript, so a row can show who received the leftover units.
    const floors = byLaw.find((r) => r.law === "Floor")!.rounded.map((x) => abs(big(x)));
    const pr = byName.ProRataResidualToNamed!;
    const shares = (name: string, refusal: (e: string) => string) => {
      const row = byName[name];
      return row?.shares ? row.shares.map(big) : refusal(row?.error ?? "not computed");
    };
    const rows: Record<string, bigint[] | string> = {
      largest_remainder: shares("LargestRemainder", (e) => `Refused by fa-money: ${e}.`),
      pro_rata_residual_to_named: shares("ProRataResidualToNamed", (e) => `Refused by fa-money: ${e}.`),
      by_units_then_value: shares("ByUnitsThenValue", (e) => `Refused by fa-money: ${e}.`),
      equal_split_residual_first: shares("EqualSplitResidualFirst", (e) => `Refused by fa-money: ${e}.`),
      waterfall: shares(
        "Waterfall",
        (e) => {
          // fa-money reports a waterfall shortfall inside AmountError::Malformed, which reads like a
          // parse error; the page states it as what it is, in the unit's own amounts.
          const short = /waterfall capacity is short by (\d+) native mantissa units/.exec(e)?.[1];
          return short
            ? `Refused by fa-money: the caps hold ${m(sum(o.caps.map(big)))} ${o.unit} against a total of ${m(abs(total))} ${o.unit}, ${m(BigInt(short))} short. Nothing is allocated rather than part of it.`
            : `Refused by fa-money (${e}): the caps hold ${m(sum(o.caps.map(big)))} ${o.unit} and the total is ${m(abs(total))} ${o.unit}. Nothing is allocated rather than part of it.`;
        },
      ),
      tiered: shares("Tiered", (e) => `Refused by fa-money: ${e}.`),
    };
    lawsEl.innerHTML = LAWS.map(([key, name, rule]) => {
      const shares = rows[key]!;
      if (typeof shares === "string")
        return `<div class="xlaw xrefused"><div class="xl-head"><b>${name}</b><span class="xbadge no">refused</span></div><p class="xrule">${esc(rule)}</p><p class="xl-refusal">${esc(shares)}</p></div>`;
      const s = sum(shares);
      const width = (x: bigint) => (total === 0n ? 0 : Number((abs(x) * 10000n) / abs(total)) / 100);
      const bar = shares
        .map((x, i) => (x === 0n ? "" : `<span class="xpart${x < 0n ? " neg" : ""}" style="width:${width(x)}%;--k:${COLOURS[i]}" title="${esc(targets[i]!.name)}: ${m(x)}"></span>`))
        .join("");
      const extra = (i: number, x: bigint) => {
        let e = 0n;
        if (key === "largest_remainder" || key === "by_units_then_value") e = abs(x) - floors[i]!;
        if (key === "pro_rata_residual_to_named" && i === pr?.recipient && pr.residual && big(pr.residual) !== 0n) return `<i class="xplus${big(pr.residual) < 0n ? " xminus" : ""}">${big(pr.residual) > 0n ? "+" : ""}${m(pr.residual)} residual</i>`;
        if (key === "equal_split_residual_first" && i === 0) e = abs(x) - abs(total) / BigInt(shares.length);
        return e > 0n ? `<i class="xplus">+${m(e)}</i>` : "";
      };
      const cells = shares
        .map((x, i) => `<span class="xshare${x < 0n ? " neg" : ""}" style="--k:${COLOURS[i]}"><b>${m(x)}</b>${extra(i, x)}</span>`)
        .join("");
      const ok = s === total;
      return `<div class="xlaw"><div class="xl-head"><b>${name}</b><span class="xbadge ${ok ? "ok" : "no"}">Σ ${m(s)} ${ok ? "✓" : "≠ total"}</span></div><p class="xrule">${esc(rule)}</p><div class="xbar">${bar}</div><div class="xshares">${cells}</div></div>`;
    }).join("");

    // The shortcut: each line rounded on its own, under every law.
    naiveEl.innerHTML = `<thead><tr><th>Rounded line by line under</th>${targets.map((t, i) => `<th class="r"><span class="xswatch" style="--k:${COLOURS[i]}"></span>${esc(t.name)}</th>`).join("")}<th class="r">Lines add to</th><th class="r">Left over</th></tr></thead><tbody>${byLaw
      .map((row) => {
        const r = big(row.residual);
        const kind = r === 0n ? "even" : r > 0n ? "lost" : "made";
        const word = r === 0n ? "none" : r > 0n ? `${m(r)} unallocated` : `${m(-r)} invented`;
        return `<tr class="${kind}"><td>${row.law}</td>${row.rounded.map((x) => `<td class="r num">${m(x)}</td>`).join("")}<td class="r num">${m(sum(row.rounded.map(big)))}</td><td class="r"><span class="xres ${kind}">${word}</span></td></tr>`;
      })
      .join("")}</tbody>`;

    // The browser's own arithmetic, for contrast: not FrankenAccounting, and labelled so.
    const typed = Number(totalIn.value.trim().replaceAll(",", ""));
    const Wf = o.weights.reduce((a, w) => a + Number(w), 0);
    const raw = o.weights.map((w) => (typed * Number(w)) / Wf);
    const p = 10 ** o.scale;
    const rounded = raw.map((x) => Math.round(x * p) / p);
    const added = rounded.reduce((a, b) => a + b, 0);
    const exactSum = added === typed;
    floatEl.innerHTML = `<p class="micro">The browser’s own float math, for contrast <span>not FrankenAccounting</span></p><p class="xfloat-line"><span class="xlbl">total × weight ÷ Σweights</span> ${raw.map((x) => `<code>${x}</code>`).join(" ")}</p><p class="xfloat-line"><span class="xlbl">Math.round each, then +</span> ${rounded.map((x) => `<code>${x}</code>`).join(" + ")} = <code class="${exactSum ? "" : "xdrift"}">${added}</code>${exactSum ? ` <span class="xmuted">equal to the total, this time</span>` : ` <span class="no-text">not ${m(total)}</span>`}</p>`;
    say.innerHTML = `${esc(story)} <span class="ms">fa-money: ${LAWS.length} laws and ${byLaw.length} rounding rows in ${reply.ms.toFixed(1)} ms.</span>`;
  };

  // Typing in the target table edits the model; structure changes redraw it.
  tbody.addEventListener("input", (event) => {
    const input = event.target as HTMLInputElement;
    const row = Number(input.closest<HTMLElement>("[data-row]")?.dataset.row);
    const k = input.dataset.k as keyof Target;
    targets[row]![k] = input.value;
    if (k === "name") {
      const opt = targetIn.options[row];
      if (opt) opt.textContent = input.value;
    }
    story = "";
    for (const b of presets) b.classList.remove("on");
    void update();
  });
  tbody.addEventListener("click", (event) => {
    const x = (event.target as Element).closest<HTMLButtonElement>("[data-remove]");
    if (!x || targets.length <= 2) return;
    targets.splice(Number(x.dataset.remove), 1);
    drawTargets();
    void update();
  });
  $(root, "[data-add]").addEventListener("click", () => {
    if (targets.length >= COLOURS.length) return;
    const zero = SCALE[unitIn.value] ? `0.${"0".repeat(SCALE[unitIn.value]!)}` : "0";
    targets.push(T(`Target ${targets.length + 1}`, "1", "1", zero));
    drawTargets();
    void update();
  });
  for (const el of [totalIn, bandIn]) el.addEventListener("input", () => void update());
  for (const el of [unitIn, targetIn]) el.addEventListener("change", () => void update());
  $(root, "[data-presets]").addEventListener("click", (event) => {
    const b = (event.target as Element).closest<HTMLButtonElement>("[data-preset]");
    if (b) load(b.dataset.preset!);
  });
  load("three");
}
