/**
 * A synthetic month-end payroll for the payroll figure: 412 employees in four legal entities
 * and four currencies, plus one intercompany recharge, posted as one atomic batch.
 *
 * The page computes the payroll itself (TypeScript, integer arithmetic on minor units) with
 * flat illustrative rates; it is not a payroll or tax engine. The oracle decides the batch.
 */
import { rng } from "./lib";

export interface Entity {
  code: "US" | "UK" | "DE" | "JP";
  name: string;
  unit: number;
  cur: string;
  scale: number;
  staff: number;
  /** Annual salary band, in whole currency units. */
  lo: number;
  hi: number;
  /** Employee withholding in basis points, from the bottom of the band to the top. */
  wlo: number;
  whi: number;
  /** Employer payroll taxes in basis points of gross. */
  employer: number;
  colour: string;
}

export const ENTITIES: Entity[] = [
  { code: "US", name: "Parent, Inc.", unit: 0, cur: "USD", scale: 2, staff: 176, lo: 48_000, hi: 260_000, wlo: 1_400, whi: 3_300, employer: 765, colour: "#2dd4bf" },
  { code: "UK", name: "Ltd", unit: 2, cur: "GBP", scale: 2, staff: 94, lo: 26_000, hi: 150_000, wlo: 1_500, whi: 3_600, employer: 1_380, colour: "#a78bfa" },
  { code: "DE", name: "GmbH", unit: 1, cur: "EUR", scale: 2, staff: 88, lo: 36_000, hi: 170_000, wlo: 2_000, whi: 4_000, employer: 2_080, colour: "#f472b6" },
  { code: "JP", name: "KK", unit: 3, cur: "JPY", scale: 0, staff: 54, lo: 3_200_000, hi: 16_000_000, wlo: 1_200, whi: 3_000, employer: 1_550, colour: "#ff7a59" },
];

export const ACCOUNTS = [
  { code: "6000", name: "Payroll expense (summary)", leaf: false },
  { code: "6100", name: "Salaries and wages" },
  { code: "6150", name: "Employer payroll taxes" },
  { code: "6900", name: "Intercompany recharge" },
  { code: "1900", name: "Due from subsidiaries" },
  { code: "2100", name: "Net pay payable" },
  { code: "2200", name: "Employee tax withheld" },
  { code: "2210", name: "Employer taxes payable" },
  { code: "2900", name: "Due to parent" },
  { code: "4900", name: "Recharge income" },
];
export const accountName = (code: string) => ACCOUNTS.find((a) => a.code === code)?.name ?? code;

export interface Leg {
  side: "D" | "C";
  account: string;
  unit: number;
  entity?: string;
  m: string;
}
export interface Member {
  t: "post";
  date: string;
  key: string;
  legs: Leg[];
}
export interface Employee {
  id: string;
  entity: Entity;
  gross: number;
  withheld: number;
  employer: number;
  net: number;
}

export const PAY_DATE = "2026-03-31";
export const BATCH_KEY = "payroll-2026-03";

/** Half-up rounding of `v * bps / 10000` on integers. */
const share = (v: number, bps: number) => Math.floor((v * bps + 5_000) / 10_000);

export function roster(): Employee[] {
  const draw = rng(20260331);
  const people: Employee[] = [];
  let n = 0;
  for (const e of ENTITIES) {
    for (let i = 0; i < e.staff; i++) {
      // Skewed towards the bottom of the band, the way salaries are.
      const t = draw() ** 1.7;
      const annual = e.lo * (e.hi / e.lo) ** t;
      const gross = Math.round((annual * 10 ** e.scale) / 12);
      const withheld = share(gross, Math.round(e.wlo + (e.whi - e.wlo) * t));
      const employer = share(gross, e.employer);
      people.push({ id: `E${String(++n).padStart(4, "0")}`, entity: e, gross, withheld, employer, net: gross - withheld });
    }
  }
  return people;
}

/** The parent's March recharge of shared HR and IT costs, in USD, to each subsidiary. */
export const RECHARGE: [entity: Entity["code"], cents: number][] = [
  ["UK", 1_840_000],
  ["DE", 1_525_000],
  ["JP", 980_000],
];

const L = (side: "D" | "C", account: string, e: Entity, m: number, entity: string | undefined = e.code): Leg => ({
  side,
  account,
  unit: e.unit,
  entity,
  m: String(m),
});

export function memberOf(p: Employee): Member {
  const e = p.entity;
  return {
    t: "post",
    date: PAY_DATE,
    key: `pay-2026-03-${p.id}`,
    legs: [L("D", "6100", e, p.gross), L("D", "6150", e, p.employer), L("C", "2200", e, p.withheld), L("C", "2210", e, p.employer), L("C", "2100", e, p.net)],
  };
}

export function recharge(): Member {
  const usd = ENTITIES[0]!;
  const legs: Leg[] = [];
  for (const [code, cents] of RECHARGE) legs.push(L("D", "6900", usd, cents, code), L("C", "2900", usd, cents, code));
  const total = RECHARGE.reduce((s, [, c]) => s + c, 0);
  legs.push(L("D", "1900", usd, total, "US"), L("C", "4900", usd, total, "US"));
  return { t: "post", date: PAY_DATE, key: "pay-2026-03-recharge", legs };
}

/** The ways one line in a payroll file goes wrong, each found in one member of the batch. */
export const FAULTS = {
  none: { label: "No fault", who: "" },
  cent: { label: "One cent short", who: "E0287" },
  entity: { label: "Recharge to the wrong company", who: "recharge" },
  nocode: { label: "A line without a company code", who: "E0201" },
  summary: { label: "A summary account", who: "E0101" },
  april: { label: "Dated in April", who: "E0398" },
  dupe: { label: "One employee sent twice", who: "E0144" },
} as const;
export type Fault = keyof typeof FAULTS;

/** The batch's members with one fault planted, and the position of the member that carries it. */
export function members(people: Employee[], fault: Fault): { list: Member[]; at: number; why: string } {
  const list = [...people.map(memberOf), recharge()];
  const who = FAULTS[fault].who;
  const at = who === "recharge" ? list.length - 1 : people.findIndex((p) => p.id === who);
  const m = at >= 0 ? (structuredClone(list[at]!) as Member) : undefined;
  let why = "";
  if (m) {
    const p = people[at];
    switch (fault) {
      case "cent": {
        const net = m.legs.find((l) => l.account === "2100")!;
        net.m = String(Number(net.m) - 1);
        why = `${p!.id}'s net pay is ${p!.entity.cur} 0.01 short of gross less withholding.`;
        break;
      }
      case "entity": {
        const de = m.legs.find((l) => l.account === "2900" && l.entity === "DE")!;
        de.entity = "US";
        why = "The GmbH's credit to Due to parent is tagged to the US parent. USD debits still equal USD credits.";
        break;
      }
      case "nocode": {
        delete m.legs.find((l) => l.account === "2210")!.entity;
        why = `${p!.id}'s employer-tax line arrived without its company code.`;
        break;
      }
      case "summary": {
        m.legs.find((l) => l.account === "6150")!.account = "6000";
        why = `${p!.id}'s employer taxes are coded to 6000, a summary account.`;
        break;
      }
      case "april": {
        m.date = "2026-04-01";
        why = `${p!.id}'s line is dated 1 April. April has not been opened.`;
        break;
      }
      case "dupe": {
        why = `${p!.id} appears twice under the same key.`;
        break;
      }
    }
    if (fault === "dupe") list.splice(at + 1, 0, list[at]!);
    else list[at] = m;
  }
  return { list, at: fault === "dupe" ? at + 1 : at, why };
}

/** The page's own per-entity, per-account totals for the batch, to compare with the oracle's fold. */
export function expected(list: Member[]) {
  const t = new Map<string, { dr: bigint; cr: bigint }>();
  for (const m of list)
    for (const l of m.legs) {
      const k = `${l.entity ?? "-"}|${l.account}|${l.unit}`;
      const c = t.get(k) ?? { dr: 0n, cr: 0n };
      if (l.side === "D") c.dr += BigInt(l.m);
      else c.cr += BigInt(l.m);
      t.set(k, c);
    }
  return t;
}
