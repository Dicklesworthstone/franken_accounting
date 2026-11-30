/**
 * Month-end payroll as one atomic batch on the oracle: 412 employee entries in four legal
 * entities and four currencies, and one intercompany recharge. One bad line refuses the whole
 * batch and names the member; the batch key makes a resend safe. After posting, the oracle's
 * fold by legal entity is compared with the page's own sums of the payroll file.
 */
import { call, money } from "../client/engine";
import { ACCOUNTS, BATCH_KEY, ENTITIES, expected, members, roster, type Fault, type Member } from "./_journal-payroll";
import { $, esc } from "./lib";
import { catalog } from "./book";

interface Step {
  t: string;
  verdict?: string;
  code?: string;
  member?: number | null;
  indices?: number[];
}
interface Cell {
  account: string;
  unit: number;
  entity: string | null;
  debits: string;
  credits: string;
  entries: number;
}
interface Reply {
  ok: boolean;
  error?: string;
  ms: number;
  steps: Step[];
  entries: number;
  by_entity: Cell[];
}

const UNIT = new Map(ENTITIES.map((e) => [e.unit, e]));
const DR = ["6100", "6150", "6900", "1900"];
const CR = ["2100", "2200", "2210", "2900", "4900"];
const SHADE: Record<string, string> = {
  "6100": "#4cc9f0",
  "6150": "#2a9bc4",
  "6900": "#7dd3fc",
  "1900": "#bae6fd",
  "2100": "#f5c04a",
  "2200": "#d99a1e",
  "2210": "#fcd98a",
  "2900": "#fde68a",
  "4900": "#fef3c7",
};

export default async function (root: HTMLElement) {
  const refusals = catalog();
  const people = roster();
  const grid = $(root, "[data-cells]");
  const regs = $(root, "[data-regs]");
  const say = $(root, "[data-say]");
  const detail = $(root, "[data-detail]");
  const fault = $<HTMLSelectElement>(root, "[data-fault]");
  const button = (n: string) => $<HTMLButtonElement>(root, `[data-${n}]`);
  const post = button("post");
  const again = button("again");
  const changed = button("changed");
  const reset = button("reset");
  const facts = $(root, "[data-facts]");

  let current = members(people, "none");
  let accepted: Member[] | null = null;
  let state: "ready" | "posted" | "refused" | "recorded" | "conflict" = "ready";
  let busy = false;

  const book = (steps: unknown[]) =>
    call("journal.book", {
      fy: 2026,
      accounts: ACCOUNTS.map((a) => ({ code: a.code, leaf: a.leaf ?? true })),
      entities: ENTITIES.map((e) => e.code),
      steps: [{ t: "period", period: "FY2026-P03", to: "open" }, ...steps],
      journal: false,
      entity_period: "FY2026-P03",
    }) as Promise<Reply>;

  // The cells: one per member, grouped by entity, in batch order.
  const memberEntity = (m: Member) => m.legs.find((l) => l.entity)?.entity ?? "US";
  const drawCells = (refusedAt = -1) => {
    const list = current.list;
    const groups = ENTITIES.map((e) => ({ e, items: [] as number[] }));
    list.forEach((m, i) => {
      const code = m.key.endsWith("recharge") ? "US" : memberEntity(m);
      groups.find((g) => g.e.code === code)!.items.push(i);
    });
    grid.innerHTML = groups
      .map(
        ({ e, items }) =>
          `<div class="jr-pay-ent" style="--e:${e.colour}"><p><b>${e.code}</b> ${esc(e.name)} <span>${e.cur} · ${items.length} ${items.length === 1 ? "entry" : "entries"}</span></p><div class="jr-cells">${items
            .map((i) => {
              const m = list[i]!;
              const id = m.key.replace("pay-2026-03-", "");
              const cls = i === refusedAt ? "bad" : m.key.endsWith("recharge") ? "ic" : "";
              return `<i class="${cls}" data-i="${i}" style="--d:${Math.min(i, 420) * 2.2}ms" title="Member ${i + 1} · ${esc(id)}"></i>`;
            })
            .join("")}</div></div>`,
      )
      .join("");
    grid.dataset.state = state;
  };

  const showMember = (i: number) => {
    const m = current.list[i];
    if (!m) return;
    const e = ENTITIES.find((x) => x.code === memberEntity(m)) ?? ENTITIES[0]!;
    detail.innerHTML = `<p class="micro">Member ${i + 1} of ${current.list.length} · ${esc(m.key)} · ${esc(m.date)}</p><ul>${m.legs
      .map((l) => {
        const u = UNIT.get(l.unit) ?? e;
        return `<li class="${l.side === "D" ? "dr" : "cr"}"><span>${l.side === "D" ? "Dr" : "Cr"} ${esc(l.account)}</span><span>${esc(ACCOUNTS.find((a) => a.code === l.account)?.name ?? l.account)}</span><span>${l.entity ? esc(l.entity) : '<em class="no-text">none</em>'}</span><span class="num">${u.cur} ${money(l.m, u.scale)}</span></li>`;
      })
      .join("")}</ul><p class="jr-pay-check">${[
      ...[...expected([m])].reduce((by, [k, v]) => {
        const [entity, , unit] = k.split("|");
        const key = `${entity}|${unit}`;
        const t = by.get(key) ?? { dr: 0n, cr: 0n };
        by.set(key, { dr: t.dr + v.dr, cr: t.cr + v.cr });
        return by;
      }, new Map<string, { dr: bigint; cr: bigint }>()),
    ]
      .map(([k, t]) => {
        const [entity, unit] = k.split("|");
        const u = UNIT.get(Number(unit))!;
        const ok = t.dr === t.cr;
        return `<span class="${ok ? "" : "no-text"}">${entity === "-" ? "no entity" : esc(entity!)} ${u.cur}: Dr ${money(t.dr, u.scale)} ${ok ? "=" : "≠"} Cr ${money(t.cr, u.scale)}${ok ? " ✓" : ""}</span>`;
      })
      .join("")}</p>`;
  };

  // The registers: per legal entity and unit, debits against credits, the oracle's fold
  // (solid) over the page's own sums of the file (outline).
  const drawRegs = (fold: Cell[] | null) => {
    const want = expected(current.list);
    const rows = new Map<string, { entity: string; unit: number }>();
    for (const k of want.keys()) {
      const [entity, , unit] = k.split("|");
      rows.set(`${entity}|${unit}`, { entity: entity!, unit: Number(unit) });
    }
    const order = [...rows.values()].sort(
      (a, b) => ENTITIES.findIndex((e) => e.code === a.entity) - ENTITIES.findIndex((e) => e.code === b.entity) || (a.unit === 0 ? 1 : 0) - (b.unit === 0 ? 1 : 0),
    );
    const sumOf = (src: Map<string, { dr: bigint; cr: bigint }>, entity: string, unit: number, side: "dr" | "cr", account?: string) => {
      let n = 0n;
      for (const [k, v] of src) {
        const [e, a, u] = k.split("|");
        if (e === entity && Number(u) === unit && (!account || a === account)) n += v[side];
      }
      return n;
    };
    const folded = new Map<string, { dr: bigint; cr: bigint }>();
    for (const c of fold ?? []) folded.set(`${c.entity ?? "-"}|${c.account}|${c.unit}`, { dr: BigInt(c.debits), cr: BigInt(c.credits) });
    let agree = 0;
    const html = order
      .map(({ entity, unit }) => {
        const e = ENTITIES.find((x) => x.code === entity);
        const u = UNIT.get(unit)!;
        const dr = sumOf(want, entity, unit, "dr");
        const cr = sumOf(want, entity, unit, "cr");
        const top = (dr > cr ? dr : cr) || 1n;
        const pct = (v: bigint) => `${(Number((v * 10000n) / top) / 100).toFixed(2)}%`;
        const bar = (side: "dr" | "cr", accounts: string[]) => {
          let left = 0n;
          const segs = accounts
            .map((a) => {
              const v = sumOf(want, entity, unit, side, a);
              if (!v) return "";
              const f = sumOf(folded, entity, unit, side, a);
              const s = `<span class="${f === v ? "in" : ""}" style="left:${pct(left)};width:${pct(v)};--s:${SHADE[a]}" title="${a} ${esc(ACCOUNTS.find((x) => x.code === a)?.name ?? a)}: ${u.cur} ${money(v, u.scale)}"></span>`;
              left += v;
              return s;
            })
            .join("");
          return `<div class="jr-bar ${side}">${segs}</div>`;
        };
        const fdr = sumOf(folded, entity, unit, "dr");
        const fcr = sumOf(folded, entity, unit, "cr");
        const same = fold !== null && fdr === dr && fcr === cr;
        if (same) agree++;
        const balanced = dr === cr;
        return `<div class="jr-reg ${balanced ? "" : "off"}" style="--e:${e?.colour ?? "#fff"}"><p class="jr-reg-name"><b>${entity === "-" ? "no entity" : esc(entity)}</b> ${u.cur}${unit === 0 && entity !== "US" ? " · recharge" : ""}</p><div class="jr-reg-bars">${bar("dr", DR)}${bar("cr", CR)}</div><p class="jr-reg-sum num"><span>Dr ${money(dr, u.scale)}</span><span>Cr ${money(cr, u.scale)}</span></p><p class="jr-reg-ok">${balanced ? (fold === null ? '<span class="jr-dim">file</span>' : same ? '<span class="ok-text">fold ✓</span>' : '<span class="jr-dim">no entries</span>') : `<span class="no-text">off ${money(dr > cr ? dr - cr : cr - dr, u.scale)}</span>`}</p></div>`;
      })
      .join("");
    regs.innerHTML = `${html}<p class="jr-reg-foot">${
      fold === null
        ? "Outline: the page’s own sums of the payroll file, by legal entity and currency. Nothing is in the journal yet."
        : fold.length === 0
          ? "The journal is still empty: the fold by legal entity has no rows."
          : `Solid: the oracle’s fold of the journal by legal entity. ${agree} of ${order.length} entity-currency registers equal the page’s sums of the file.`
    }</p>`;
  };

  const setButtons = () => {
    post.disabled = busy || state === "posted" || state === "recorded" || state === "conflict";
    again.disabled = busy || accepted === null;
    changed.disabled = busy || accepted === null;
  };

  const legCount = (list: Member[]) => list.reduce((n, m) => n + m.legs.length, 0);
  const describe = () => {
    facts.innerHTML = `<span><b>${people.length}</b> employees</span><span><b>${ENTITIES.length}</b> legal entities</span><span><b>${ENTITIES.length}</b> currencies</span><span><b>${current.list.length}</b> members</span><span><b>${legCount(current.list).toLocaleString("en-US")}</b> legs</span><span><b>1</b> batch key</span>`;
  };

  const run = async (kind: "post" | "again" | "changed") => {
    if (busy) return;
    busy = true;
    setButtons();
    try {
      let steps: unknown[];
      let sent = current.list;
      if (kind === "post") steps = [{ t: "batch", key: BATCH_KEY, members: current.list }];
      else {
        if (kind === "changed") {
          sent = structuredClone(accepted!);
          const raise = sent[6]!;
          for (const l of raise.legs) if (l.account === "6100" || l.account === "2100") l.m = String(BigInt(l.m) + 10000n);
        }
        steps = [
          { t: "batch", key: BATCH_KEY, members: accepted },
          { t: "batch", key: BATCH_KEY, members: sent },
        ];
      }
      const r = await book(steps);
      if (!r.ok) throw Error(r.error);
      const v = r.steps.at(-1)!;
      const legs = legCount(sent).toLocaleString("en-US");
      const time = `${r.ms.toFixed(1)} ms in this browser`;
      if (v.verdict === "posted") {
        state = "posted";
        accepted = current.list;
        const ix = v.indices!;
        say.innerHTML = `<b class="ok-text">Posted.</b> ${ix.length} entries, #${ix[0]! + 1} to #${ix.at(-1)! + 1}, ${legs} legs, in FY2026-P03 under one key, <code>${BATCH_KEY}</code>. Every entry balances in each currency and inside each legal entity. <span class="jr-dim">${time}.</span>`;
        drawCells();
        drawRegs(r.by_entity);
      } else if (v.verdict === "recorded") {
        state = "recorded";
        say.innerHTML = `<b class="ok-text">Recorded.</b> The same request under the same key returns the ${v.indices!.length} entries it already wrote, #${v.indices![0]! + 1} to #${v.indices!.at(-1)! + 1}. The journal still holds ${r.entries} entries, not ${r.entries * 2}. <span class="jr-dim">${time}.</span>`;
        drawCells();
        drawRegs(r.by_entity);
        grid.classList.remove("jr-flash");
        void grid.offsetWidth;
        grid.classList.add("jr-flash");
      } else {
        const row = refusals[v.code ?? ""];
        if (kind === "changed") {
          state = "conflict";
          say.innerHTML = `<b class="no-text">Refused ${esc(v.code ?? "")}</b> ${esc(row?.name ?? "")}. <code>${BATCH_KEY}</code> already names a batch, and this one differs in member 7 (E0007, a 100.00 raise). One key, one content: the resend writes nothing and the first batch stands. <span class="jr-dim">${time}.</span>`;
          drawRegs(r.by_entity);
        } else {
          state = "refused";
          const at = v.member ?? -1;
          const who = current.list[at]?.key.replace("pay-2026-03-", "") ?? "";
          say.innerHTML = `<b class="no-text">Refused ${esc(v.code ?? "")}</b> ${esc(row?.name ?? "")}, at member ${at + 1} of ${current.list.length} (${esc(who)}). ${esc(current.why)} The other ${current.list.length - 1} members were valid; none of them was written. <span class="jr-dim">${time}.</span>`;
          drawCells(at);
          drawRegs(r.by_entity);
          if (at >= 0) showMember(at);
        }
      }
    } catch (error) {
      say.innerHTML = `<b class="no-text">The engine did not answer:</b> ${esc(String(error))}`;
    } finally {
      busy = false;
      setButtons();
    }
  };

  const fresh = () => {
    current = members(people, fault.value as Fault);
    accepted = null;
    state = "ready";
    describe();
    drawCells();
    drawRegs(null);
    showMember(current.at >= 0 ? current.at : 0);
    say.innerHTML =
      fault.value === "none"
        ? `March payroll for ${people.length} people, ready to post as one batch dated 31 March.`
        : `One fault planted: ${esc(current.why)} Post the batch and see what the kernel does with the other ${current.list.length - 1} members.`;
    setButtons();
  };

  fault.addEventListener("change", fresh);
  post.addEventListener("click", () => void run("post"));
  again.addEventListener("click", () => void run("again"));
  changed.addEventListener("click", () => void run("changed"));
  reset.addEventListener("click", () => {
    fault.value = "none";
    fresh();
  });
  grid.addEventListener("pointerover", (event) => {
    const cell = (event.target as Element).closest<HTMLElement>("[data-i]");
    if (cell) showMember(Number(cell.dataset.i));
  });
  fresh();
}
