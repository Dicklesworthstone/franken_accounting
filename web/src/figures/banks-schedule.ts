/**
 * A regulatory schedule as fa-statements derives it: every leaf account of the bank's chart on the
 * left, drawn to scale, flowing into the one schedule line its mapping names; formula lines and the
 * balance check in their places; and a drill panel that opens any line onto its accounts and the
 * entries behind them. Ops: `banks.schedule` (evaluate, edits, presentation rounding) and
 * `banks.drill` (the fold behind one line).
 */
import { $, esc, onWidth, seg, toggle } from "./lib";
import { abs, ask, bare, departure, failed, groupOf, HC_NOTE, nice, short, thousands, usd } from "./_banks-lib";

interface Line {
  code: string;
  label: string;
  amount: string;
  check: boolean;
  kind: "accounts" | "formula" | "other";
  src?: string;
  sign?: "debit" | "credit";
  add?: string[];
  sub?: string[];
}
interface Mapping {
  code: string;
  name: string;
  type: number;
  line: string;
  net: string;
}
interface Rounded {
  code: string;
  label: string;
  amount: string;
  error: string;
  residual: boolean;
}
interface DrillEntry {
  seq: number;
  eff: string;
  rec: string;
  text: string;
  class: string;
  net: string;
  legs: { side: "D" | "C"; code: string; here: boolean; m: string }[];
}
interface DrillAccount {
  code: string;
  name: string;
  line: string;
  debits: string;
  credits: string;
  count: number;
  opening: string;
  weeks: string[];
  entries: DrillEntry[];
}

const KNOWN: Record<string, string> = {
  filed: "the Call Report filed April 28",
  amended: "the amendment filed May 19",
  exam: "June 8, when the examination starts",
  now: "July 15, the scenario’s today",
};

export default async function (root: HTMLElement) {
  const head = $(root, "[data-head]");
  const flow = $(root, "[data-flow]");
  const drillEl = $(root, "[data-drill]");
  const roundEl = $(root, "[data-round]");
  let form = "RC";
  let known = "filed";
  let inK = false;
  let selected = "";
  let hover = "";
  let width = 0;
  let sched: any = null;
  let token = 0;

  const request = () => ({ form, thousands: true, ...(known === "now" ? {} : { known }) });

  /** `= RCON2122 − RCON3123`: a formula line as its operands. */
  const formulaText = (line: Line) =>
    `= ${(line.add ?? []).join(" + ")}${(line.sub ?? []).map((c) => ` − ${c}`).join("")}`;

  /* ---------- Layout ---------- */
  const clip = (text: string, chars: number) => (text.length > chars ? text.slice(0, Math.max(4, chars - 1)) + "…" : text);

  const draw = () => {
    if (!sched || !width) return;
    const lines = sched.lines as Line[];
    const maps = sched.mappings as Mapping[];
    const rounded = new Map((sched.thousands as Rounded[]).map((r) => [r.code, r]));
    const phone = width < 600;
    const labelL = phone ? 38 : Math.min(250, width * 0.3);
    const barW = phone ? 5 : 7;
    const xL = labelL;
    const xR = phone ? width * 0.46 : width * 0.56;
    const textR = xR + barW + (phone ? 6 : 10);
    const rowMin = phone ? 28 : 32;
    const gapGroup = phone ? 6 : 8;
    const formulaH = phone ? 28 : 30;
    const minH = 1.2;
    const fan = 1;
    const head = 22;
    const labelStep = phone ? 11 : 12;
    // Each account's contribution to its line, in the line's own sign.
    const contribution = (m: Mapping, line: Line) => (line.sign === "credit" ? -BigInt(m.net) : BigInt(m.net));
    const byLine = new Map<string, Mapping[]>();
    for (const m of maps) {
      if (BigInt(m.net) === 0n) continue;
      const list = byLine.get(m.line) ?? [];
      list.push(m);
      byLine.set(m.line, list);
    }
    for (const list of byLine.values()) list.sort((a, b) => Number(abs(BigInt(b.net)) - abs(BigInt(a.net))));
    // Find the scale that makes the whole drawing about `target` tall: small lines keep a
    // minimum row, so the proportional part gets what is left.
    const target = phone ? 1150 : 1250;
    const heightAt = (k: number) =>
      lines.reduce((y, line) => {
        const list = byLine.get(line.code);
        if (line.kind !== "accounts" || !list?.length) return y + formulaH + gapGroup;
        const left = list.reduce((n, m) => n + Math.max(minH, Number(abs(BigInt(m.net))) * k), 0) + (list.length - 1) * fan;
        return y + Math.max(left, rowMin) + gapGroup;
      }, head + 8);
    let lo = 0;
    let hi = 1e-6;
    for (let i = 0; i < 40; i++) {
      const mid = (lo + hi) / 2;
      if (heightAt(mid) > target) hi = mid;
      else lo = mid;
    }
    const k = lo;
    const h = (m: Mapping) => Math.max(minH, Number(abs(BigInt(m.net))) * k);
    const sel = lines.find((l) => l.code === selected);
    // Every line under the selected one, through its formulas, so a total lights all it sums.
    const operands = new Set<string>();
    const under = (l?: Line) => {
      for (const c of [...(l?.add ?? []), ...(l?.sub ?? [])]) {
        if (operands.has(c)) continue;
        operands.add(c);
        under(lines.find((x) => x.code === c));
      }
    };
    under(sel);

    let y = head + 8;
    let svg = `<text x="${xL + barW}" y="12" text-anchor="end" class="bk-key">${phone ? "Accounts" : "Leaf accounts, to scale"}</text><text x="${textR}" y="12" class="bk-key">Schedule lines</text>`;
    let ribbons = "";
    let leftText = "";
    let rows = "";
    for (const line of lines) {
      const list = byLine.get(line.code);
      const on = selected === line.code;
      const near = on || operands.has(line.code);
      const dim = selected && !near ? " dim" : "";
      const shown = inK ? rounded.get(line.code)?.amount : undefined;
      const amount = inK ? (shown !== undefined ? thousands(shown) : "") : usd(line.amount);
      const residual = inK ? rounded.get(`${line.code}_rounding`) : undefined;
      if (line.kind === "accounts" && list?.length) {
        const leftH = list.reduce((n, m) => n + h(m), 0) + (list.length - 1) * fan;
        const rightH = list.reduce((n, m) => n + h(m), 0);
        const slot = Math.max(leftH, rowMin);
        let ly = y + (slot - leftH) / 2;
        let ry = y + (slot - rightH) / 2;
        const rTop = ry;
        const centres: { m: Mapping; y: number }[] = [];
        for (const m of list) {
          const hh = h(m);
          const contra = contribution(m, line) < 0n;
          const colour = contra ? "#fb7185" : groupOf(m.code).colour;
          const x1 = xL + barW;
          const mid = (x1 + xR) / 2;
          ribbons += `<path d="M${x1} ${ly.toFixed(2)}C${mid} ${ly.toFixed(2)} ${mid} ${ry.toFixed(2)} ${xR} ${ry.toFixed(2)}V${(ry + hh).toFixed(2)}C${mid} ${(ry + hh).toFixed(2)} ${mid} ${(ly + hh).toFixed(2)} ${x1} ${(ly + hh).toFixed(2)}Z" fill="${colour}" class="bk-rib${contra ? " contra" : ""}${near && selected ? " on" : ""}${hover === m.code ? " hot" : ""}${dim}" data-acct="${m.code}" data-line="${line.code}"/>`;
          svg += `<rect x="${xL}" y="${ly.toFixed(2)}" width="${barW}" height="${hh.toFixed(2)}" fill="${colour}" class="bk-node${dim}" data-acct="${m.code}" data-line="${line.code}"/>`;
          centres.push({ m, y: ly + hh / 2 });
          ly += hh + fan;
          ry += hh;
        }
        // Label as many accounts as fit beside the group, largest first; count the rest.
        const fits = Math.max(1, Math.floor(slot / labelStep));
        const labelled = centres.length <= fits ? centres : centres.slice(0, fits - 1);
        const rest = centres.length - labelled.length;
        const ys = labelled.map((c) => c.y).sort((a, b) => a - b);
        const placed: number[] = [];
        for (const want of ys) placed.push(Math.max(want, (placed.at(-1) ?? -Infinity) + labelStep));
        const overflow = (placed.at(-1) ?? 0) + (rest ? labelStep : 0) - (y + slot - 3);
        const lift = overflow > 0 ? overflow : 0;
        const byY = [...labelled].sort((a, b) => a.y - b.y);
        byY.forEach((c, i) => {
          const ty = Math.max(y + 8, placed[i]! - lift);
          const room = Math.floor((labelL - 44) / 5.6);
          leftText += phone
            ? `<text x="${xL - 4}" y="${(ty + 3.5).toFixed(1)}" text-anchor="end" class="bk-acct c${dim}" data-acct="${c.m.code}">${esc(c.m.code)}</text>`
            : `<text x="${xL - 6}" y="${(ty + 3.5).toFixed(1)}" text-anchor="end" class="bk-acct${dim}" data-acct="${c.m.code}"><tspan class="c">${esc(c.m.code)}</tspan> ${esc(clip(bare(c.m.name), room))}</text>`;
        });
        if (rest) {
          const ty = (placed.at(-1) ?? y) - lift + labelStep;
          leftText += `<text x="${xL - (phone ? 4 : 6)}" y="${(ty + 3.5).toFixed(1)}" text-anchor="end" class="bk-acct more${dim}">${phone ? `+${rest}` : `and ${rest} more`}</text>`;
        }
        const colour = line.sign === "credit" ? "#f5c04a" : "#4cc9f0";
        svg += `<rect x="${xR}" y="${rTop.toFixed(2)}" width="${barW}" height="${rightH.toFixed(2)}" fill="${colour}" class="bk-node${dim}"/>`;
        rows += row(line, y, slot, amount, residual, dim, on, phone);
        y += slot + gapGroup;
      } else {
        rows += row(line, y, formulaH, amount, residual, dim, on, phone);
        y += formulaH + gapGroup;
      }
    }
    const H = Math.ceil(y + 4);
    flow.innerHTML = `<svg viewBox="0 0 ${width} ${H}" width="${width}" height="${H}" class="bk-flow-svg" role="group" aria-label="${esc(`${sched.title}: ${maps.length} leaf accounts flowing into ${lines.length} lines`)}">${ribbons}${svg}${leftText}${rows}</svg>`;

    function row(line: Line, top: number, slot: number, amount: string, residual: Rounded | undefined, dim: string, on: boolean, phone: boolean) {
      const cy = top + Math.min(slot, 40) / 2 + Math.max(0, slot - 40) / 2;
      const formula = line.kind !== "accounts";
      const dep = departure(line.code);
      const label = line.check ? "Balance check" : (dep?.label ?? line.label);
      const amt = inK ? amount : phone ? short(line.amount) : amount;
      const amtW = amt.length * 7 + 10;
      const codeW = 66;
      const labelChars = Math.floor((width - textR - codeW - amtW) / 6.1);
      const subChars = Math.floor((width - textR - (residual ? 90 : 4)) / 6);
      const sub = dep ? `⚑ ${phone ? label : dep.flag}` : formula ? formulaText(line) : phone ? label : line.src ?? "";
      const res = residual ? `<tspan class="bk-resid" dx="6">${BigInt(residual.amount) > 0n ? "+" : "−"}${thousands(abs(BigInt(residual.amount)))} rounding</tspan>` : "";
      return `<g class="bk-row${formula ? " f" : ""}${line.check ? " chk" : ""}${on ? " on" : ""}${dim}" data-line="${line.code}" tabindex="0" role="button" aria-pressed="${on}" aria-label="${esc(`${line.code} ${label}: ${amount}.${dep ? ` Departs from the form: ${dep.flag}.` : ""} Show what makes it.`)}">
<rect x="${textR - 6}" y="${top}" width="${width - textR + 6}" height="${slot}" rx="6" class="bk-row-hit"/>
${formula ? `<path d="M${xR + barW / 2} ${(cy - 7).toFixed(1)}v14" class="bk-fbar"/>` : ""}
<text x="${textR}" y="${(cy - 2).toFixed(1)}" class="bk-code${line.code.startsWith("BHCK") ? " mapped" : ""}">${esc(line.check ? "check" : line.code)}${phone || labelChars < 6 ? "" : `<tspan class="bk-lbl" dx="8">${esc(clip(label, labelChars))}</tspan>`}</text>
<text x="${width - 4}" y="${(cy - 2).toFixed(1)}" text-anchor="end" class="bk-amt${line.check && BigInt(line.amount) !== 0n ? " bad" : ""}">${esc(amt)}</text>
<text x="${textR}" y="${(cy + 11).toFixed(1)}" class="bk-sub${dep ? " flag" : ""}">${esc(clip(sub, subChars))}${res}</text></g>`;
    }
  };

  /* ---------- The drill panel ---------- */
  const spark = (weeks: string[], colour: string) => {
    const v = weeks.map((w) => Number(BigInt(w)));
    const m = Math.max(1, ...v.map(Math.abs));
    const W = 112;
    const H = 26;
    const bw = W / v.length;
    return `<svg viewBox="0 0 ${W} ${H}" width="${W}" height="${H}" class="bk-spark" aria-hidden="true"><path d="M0 ${H / 2}H${W}" class="bk-spark-axis"/>${v
      .map((x, i) => {
        const hh = (Math.abs(x) / m) * (H / 2 - 1);
        return x ? `<rect x="${(i * bw + 0.6).toFixed(1)}" y="${(x > 0 ? H / 2 - hh : H / 2).toFixed(1)}" width="${(bw - 1.2).toFixed(1)}" height="${Math.max(0.6, hh).toFixed(1)}" fill="${colour}"/>` : "";
      })
      .join("")}</svg>`;
  };

  /** An entry's legs; a long entry shows the legs on this line's accounts and counts the rest. */
  const legs = (list: DrillEntry["legs"]) => {
    // Long entries (the opening balances) show their legs on this line, eight at most.
    const shown = list.length > 6 ? list.filter((l) => l.here).slice(0, 8) : list;
    const more = list.length - shown.length;
    return (
      shown.map((l) => `<i class="${l.side === "D" ? "dr" : "cr"}${l.here ? " here" : ""}">${l.side} ${esc(l.code)} ${usd(l.m)}</i>`).join("") +
      (more ? `<i>and ${more} other ${more === 1 ? "leg" : "legs"}</i>` : "")
    );
  };

  const drill = async (code: string) => {
    const mine = ++token;
    const line = (sched.lines as Line[]).find((l) => l.code === code)!;
    drillEl.innerHTML = `<p class="bk-drill-wait">Folding the journal behind ${esc(code)}…</p>`;
    let d;
    try {
      d = await ask("banks.drill", { form, line: code, ...(known === "now" ? {} : { known }) });
    } catch (e) {
      if (mine === token) failed(drillEl, e);
      return;
    }
    if (mine !== token) return;
    const accounts = d.accounts as DrillAccount[];
    // How much of each account reaches the selected line: its own line's sign, then + or −
    // through every formula between that line and the selected one.
    const all = sched.lines as Line[];
    const weight = new Map<string, bigint>();
    const walk = (c: string, w: bigint) => {
      weight.set(c, (weight.get(c) ?? 0n) + w);
      const l = all.find((x) => x.code === c);
      for (const op of l?.add ?? []) walk(op, w);
      for (const op of l?.sub ?? []) walk(op, -w);
    };
    walk(code, 1n);
    const factor = (via: string) => (weight.get(via) ?? 1n) * (all.find((x) => x.code === via)?.sign === "credit" ? -1n : 1n);
    // Debits and credits include the opening entry: their difference is the balance.
    const net = (a: DrillAccount) => factor(a.line) * (BigInt(a.debits) - BigInt(a.credits));
    const via = new Map(accounts.map((a) => [a.code, a.line]));
    accounts.sort((a, b) => Number(abs(net(b)) - abs(net(a))));
    const top = accounts.slice(0, 8);
    const entries = accounts
      .flatMap((a) => a.entries.map((e) => ({ ...e, account: a.code })))
      .filter((e, i, list) => list.findIndex((x) => x.seq === e.seq) === i)
      // What the whole entry does to the line: every leg on an account behind it, weighted.
      .map((e) => ({
        ...e,
        effect: e.legs
          .filter((l) => l.here && via.has(l.code))
          .reduce((n, l) => n + factor(via.get(l.code)!) * (l.side === "D" ? 1n : -1n) * BigInt(l.m), 0n),
      }))
      .sort((a, b) => {
        const late = Number(b.rec > b.eff && b.class !== "Original") - Number(a.rec > a.eff && a.class !== "Original");
        return late || Number(abs(b.effect) - abs(a.effect));
      })
      .slice(0, 8);
    const formula = line.kind !== "accounts" && line.add;
    const through = new Map((d.through as { code: string; amount: string }[]).map((t) => [t.code, t.amount]));
    const operands: [string, string][] = [...(line.add ?? []).map((c): [string, string] => ["+", c]), ...(line.sub ?? []).map((c): [string, string] => ["−", c])];
    const dep = departure(line.code);
    let split = "";
    if (dep && (code === "RCON2122" || code === "RCONB529")) {
      const sum = (prefix: string) => accounts.filter((a) => a.code.startsWith(prefix)).reduce((n, a) => n + factor(a.line) * (BigInt(a.debits) - BigInt(a.credits)), 0n);
      const hfs = sum("141");
      const hfi = sum("142");
      const acl = BigInt(all.find((x) => x.code === "RCON3123")?.amount ?? "0");
      split = `<table class="data bk-form-split"><caption>As the form lays it out, from the same accounts (the page’s arithmetic)</caption><tbody>
<tr><td><b>RCON5369</b> 4.a Held for sale <small>account 1410</small></td><td class="r num">${usd(hfs)}</td></tr>
<tr><td><b>RCONB528</b> 4.b Held for investment <small>accounts 1421 to 1428</small></td><td class="r num">${usd(hfi)}</td></tr>
<tr><td><b>RCON3123</b> 4.c Less the allowance</td><td class="r num">${usd(-acl)}</td></tr>
<tr class="tot"><td><b>RCONB529</b> 4.d Held for investment, net</td><td class="r num">${usd(hfi - acl)}</td></tr>
</tbody></table><p class="bk-depart-gap">The crate’s B529 is ${usd(hfs)} higher: the loans held for sale.</p>`;
    }
    drillEl.innerHTML = `<header class="bk-drill-head"><p class="micro">${esc(line.check ? "Balance check" : line.code)}</p><h4>${esc(dep?.label ?? line.label)}</h4><b class="bk-drill-amt num">${usd(d.amount)}</b>
<p class="bk-drill-meta">As known at commit ${d.known.toLocaleString("en-US")}, ${esc(KNOWN[known]!)}. ${d.entries.toLocaleString("en-US")} ${d.entries === 1 ? "entry" : "entries"} from ${accounts.length} ${accounts.length === 1 ? "account" : "accounts"} make it.</p></header>
${dep ? `<div class="bk-depart"><p><b>⚑ Departs from the form.</b> ${esc(dep.note)}${dep.label ? ` The crate labels this line “${esc(line.label)}”.` : ""}</p>${split}</div>` : ""}
${formula ? `<p class="bk-drill-formula">${operands.map(([sign, c], i) => `${i || sign === "−" ? `${sign} ` : ""}<b>${esc(c)}</b> <span class="num">${usd(through.get(c) ?? "0")}</span>`).join(" ")}</p>` : `<p class="bk-drill-formula">Accounts: ${esc(line.src ?? "")}, ${line.sign === "credit" ? "credits less debits" : "debits less credits"}.</p>`}
<table class="data bk-drill-accts"><thead><tr><th>Account</th><th class="bk-hide-s">Weekly net, Q1</th><th class="r">Into this line</th></tr></thead><tbody>${top
      .map(
        (a) =>
          `<tr><td><b>${esc(a.code)}</b> ${esc(bare(a.name))}<small>${a.count.toLocaleString("en-US")} ${a.count === 1 ? "entry" : "entries"}${BigInt(a.opening) !== 0n ? `, ${short(factor(a.line) * BigInt(a.opening))} of it from the opening entry` : ""}</small></td><td class="bk-hide-s">${spark(a.weeks, net(a) < 0n ? "#fb7185" : groupOf(a.code).colour)}</td><td class="r num">${usd(net(a))}</td></tr>`,
      )
      .join("")}${accounts.length > top.length ? `<tr><td colspan="3" class="bk-more">and ${accounts.length - top.length} smaller accounts, ${usd(accounts.slice(8).reduce((n, a) => n + net(a), 0n))} together</td></tr>` : ""}</tbody></table>
<p class="micro">Largest entries, by what they add to the line${entries.some((e) => e.rec > e.eff && e.class !== "Original") ? ", late ones first" : ""}</p>
<ol class="bk-entries">${entries
      .map((e) => {
        const late = e.rec > e.eff && e.class !== "Original";
        return `<li class="${late ? "late" : ""}"><span class="bk-e-top"><span class="num">#${e.seq.toLocaleString("en-US")}</span> <span>${nice(e.eff)}${late ? ` <em>recorded ${nice(e.rec)}</em>` : ""}</span> <span class="bk-e-class">${esc(e.class)}</span><b class="num">${usd(e.effect, true)}</b></span><span class="bk-e-text">${esc(e.text)}</span><span class="bk-legs">${legs(e.legs)}</span></li>`;
      })
      .join("")}</ol>`;
  };

  /* ---------- Loading and controls ---------- */
  const load = async () => {
    const mine = ++token;
    root.classList.add("bk-busy");
    try {
      sched = await ask("banks.schedule", request());
    } catch (e) {
      failed(flow, e);
      return;
    } finally {
      root.classList.remove("bk-busy");
    }
    if (mine !== token) return;
    const e = sched.edits;
    const failedEdits = (e.validity_failed as number) + (e.quality_failed as number);
    head.innerHTML = `<b>${esc(sched.form === "FRY9C" ? "FR Y-9C" : "FFIEC 041")} Schedule ${esc(sched.schedule)}</b> · instructions ${esc(sched.instruction_version)} · definition <code>${esc(sched.definition_digest.slice(0, 12))}</code> · ${(sched.mappings as Mapping[]).length} leaf accounts, each on one line · edits ${esc(e.form_at_quarter)}: <span class="${failedEdits ? "no-text" : "ok-text"}">${(e.validity_passed as number) + (e.quality_passed as number)} of ${(e.rows as unknown[]).length} pass</span> · certificate <code>${esc(e.certificate.slice(0, 12))}</code>${(() => {
      const n = (sched.lines as Line[]).filter((l) => departure(l.code)).length;
      return n ? ` · <span class="bk-depart-n">⚑ ${n} ${n === 1 ? "line departs" : "lines depart"} from the form</span>` : "";
    })()}${sched.schedule === "HC" ? `<span class="bk-hc-note">${esc(HC_NOTE)}</span>` : ""}`;
    const rounded = sched.thousands as Rounded[];
    const resid = rounded.filter((r) => r.residual);
    const tk = sched.thousands_edits as { id: string; lhs: string; op: string; rhs: string; delta: string; passed: boolean }[];
    const misses = tk.filter((t) => !t.passed);
    roundEl.innerHTML = inK
      ? `In thousands, rounded half up line by line by fa-statements. ${resid.length ? `It adds ${resid.length} explicit rounding ${resid.length === 1 ? "line" : "lines"} (${resid.map((r) => `${esc(r.code.replace("_rounding", ""))} ${BigInt(r.amount) > 0n ? "+" : "−"}${thousands(abs(BigInt(r.amount)))}`).join(", ")}) so that each total still equals the sum of its rounded parts.` : "No total needs a rounding line."} ${misses.length ? `The page re-ran the edits over the rounded lines without those rounding lines: ${misses.map((m) => `${esc(m.id)} misses by ${thousands(m.delta)}`).join(", ")}.` : "The edits still pass over the rounded lines."}`
      : `Hover an account to trace it; select a line to open it. Ribbons in red reduce their line: the allowance under loans, expenses under equity.`;
    if (!selected || !(sched.lines as Line[]).some((l) => l.code === selected)) {
      selected = form === "RI" ? "RIAD4340" : (sched.lines as Line[]).find((l) => /3123$/.test(l.code))?.code ?? (sched.lines as Line[])[0]!.code;
    }
    draw();
    void drill(selected);
  };

  seg(root, "form", (v) => {
    if (form === v) return;
    const old = form;
    form = v;
    // Keep the same line across RC and HC, which share their item numbers.
    if (selected && old !== "RI" && v !== "RI") selected = selected.replace(/^(RCON|BHCK)/, v === "HC" ? "BHCK" : "RCON");
    else selected = "";
    void load();
  });
  seg(root, "known", (v) => {
    known = v;
    void load();
  });
  toggle(root, "k", (on) => {
    inK = on;
    void load();
  });

  const choose = (code: string) => {
    if (!code) return;
    selected = code;
    draw();
    void drill(code);
    flow.querySelector<SVGGElement>(`.bk-row[data-line="${code}"]`)?.focus({ preventScroll: true });
  };
  flow.addEventListener("click", (event) => {
    const g = (event.target as Element).closest<SVGElement>("[data-line]");
    if (g) choose(g.dataset.line!);
  });
  flow.addEventListener("keydown", (event) => {
    const g = (event.target as Element).closest<SVGElement>(".bk-row");
    if (!g) return;
    if (event.key === "Enter" || event.key === " ") {
      event.preventDefault();
      choose(g.dataset.line!);
    } else if (event.key === "ArrowDown" || event.key === "ArrowUp") {
      event.preventDefault();
      const rows = [...flow.querySelectorAll<SVGGElement>(".bk-row")];
      const i = rows.indexOf(g as SVGGElement);
      rows[Math.max(0, Math.min(rows.length - 1, i + (event.key === "ArrowDown" ? 1 : -1)))]?.focus();
    }
  });
  let hoverTimer = 0;
  flow.addEventListener("pointerover", (event) => {
    const el = (event.target as Element).closest<SVGElement>("[data-acct]");
    const next = el?.dataset.acct ?? "";
    if (next === hover) return;
    clearTimeout(hoverTimer);
    hoverTimer = window.setTimeout(() => {
      hover = next;
      draw();
      const m = (sched?.mappings as Mapping[] | undefined)?.find((x) => x.code === hover);
      if (m) roundEl.innerHTML = `<b>${esc(m.code)}</b> ${esc(bare(m.name))} → <b>${esc(m.line)}</b>: <span class="num">${usd(m.net)}</span> (debits less credits).`;
    }, 30);
  });
  onWidth(flow, (w) => {
    width = w;
    draw();
  });
  await load();
}
