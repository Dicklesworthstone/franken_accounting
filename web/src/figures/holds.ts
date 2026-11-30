/**
 * Two-phase holds on the oracle: a team travel card with a 25,000.00 limit. An authorization
 * posts a Pending hold that reserves part of the limit; a Resolution captures some or all of
 * it, or releases it; a timed hold falls due when a journaled clock tick reaches its deadline
 * and the expiry sweep releases it. Every step is replayed through the oracle from the start.
 */
import { call, money } from "../client/engine";
import { catalog } from "./book";
import { $, esc, onWidth } from "./lib";

const LIMIT = 2_500_000n;
const DAY = 86_400_000_000_000n;
const START = BigInt(Date.UTC(2026, 2, 5)) * 1_000_000n;
const MAX_TICKS = 6;

interface Step {
  t: string;
  [k: string]: unknown;
}
interface Entry {
  index: number;
  class: string;
  date: string;
  key: string;
  resolves: number | null;
  deadline?: string | null;
  legs: { side: string; account: string; m: string }[];
}
interface Reply {
  ok: boolean;
  error?: string;
  ms: number;
  steps: { t: string; verdict: string; code?: string; index?: number; expired?: { hold: number; resolution: number }[] }[];
  journal: Entry[];
  open_holds: number[];
  due: number[];
  now: string | null;
  availability: { debits_posted: string; credits_posted: string; debits_pending: string; credits_pending: string; generation: number }[];
}

const pend = (key: string, m: bigint, days?: number) => (date: string): Step => ({
  t: "post",
  class: "Pending",
  date,
  key,
  ...(days ? { timeout_ns: String(BigInt(days) * DAY) } : {}),
  legs: [
    { side: "D", account: "6200", m: String(m) },
    { side: "C", account: "2050", m: String(m) },
  ],
});

interface Action {
  label: string;
  /** The hold this action resolves, by its key; absent for an authorization. */
  hold?: string;
  make: (date: string, target: number) => Step;
}
const ACTIONS: Record<string, Action> = {
  hotel: { label: "Hotel holds 600.00 for 7 days", make: pend("auth-hotel", 60_000n, 7) },
  flight: { label: "Airline holds 1,240.00", make: pend("auth-flight", 124_000n) },
  car: { label: "Car rental holds 350.00 for 3 days", make: pend("auth-car", 35_000n, 3) },
  laptops: { label: "Laptop order holds 24,000.00", make: pend("auth-laptops", 2_400_000n) },
  capHotel: {
    label: "Hotel captures 512.40",
    hold: "auth-hotel",
    make: (date, target) => ({ t: "post", class: "Resolution", date, key: "cap-hotel", resolves: { target, posts: [0, 1] }, legs: [{ side: "D", account: "6200", m: "51240" }, { side: "C", account: "2050", m: "51240" }] }),
  },
  capHotel2: {
    label: "Hotel captures 25.00 more",
    hold: "auth-hotel",
    make: (date, target) => ({ t: "post", class: "Resolution", date, key: "cap-hotel-2", resolves: { target, posts: [0, 1] }, legs: [{ side: "D", account: "6200", m: "2500" }, { side: "C", account: "2050", m: "2500" }] }),
  },
  capFlight: {
    label: "Airline captures 1,300.00",
    hold: "auth-flight",
    make: (date, target) => ({ t: "post", class: "Resolution", date, key: "cap-flight", resolves: { target, posts: [0, 1] }, legs: [{ side: "D", account: "6200", m: "130000" }, { side: "C", account: "2050", m: "130000" }] }),
  },
  voidFlight: { label: "Airline voids its hold", hold: "auth-flight", make: (date, target) => ({ t: "post", class: "Resolution", date, key: "void-flight", resolves: { target }, legs: [] }) },
  capCar: {
    label: "Car rental captures 300.00",
    hold: "auth-car",
    make: (date, target) => ({ t: "post", class: "Resolution", date, key: "cap-car", resolves: { target, posts: [0, 1] }, legs: [{ side: "D", account: "6200", m: "30000" }, { side: "C", account: "2050", m: "30000" }] }),
  },
};

/** What each refusal means on this card; the catalog's citation follows it. */
const PLAIN: Record<string, string> = {
  "FA-REF-091": "Held and captured amounts plus this hold would pass the card’s 25,000.00 limit.",
  "FA-REF-061": "A capture may take at most the amount its hold reserved.",
  "FA-REF-062": "That hold is already resolved, and a hold is resolved once.",
  "FA-REF-097": "The journaled clock has passed the hold’s deadline, so a capture is refused. Void it, or let the expiry sweep release it.",
  "FA-REF-032": "That key already names a different request.",
};

const isoOf = (ns: bigint) => new Date(Number(ns / 1_000_000n)).toISOString();
const dayOf = (ns: bigint) => isoOf(ns).slice(0, 10);
const nice = (ns: bigint) => new Date(Number(ns / 1_000_000n)).toLocaleDateString("en-GB", { day: "numeric", month: "short", timeZone: "UTC" });

export default async function (root: HTMLElement) {
  const refusals = catalog();
  const bar = $(root, "[data-avail]");
  const time = $(root, "[data-time]");
  const clock = $(root, "[data-clock]");
  const log = $(root, "[data-log]");
  const say = $(root, "[data-say]");
  const buttons = [...root.querySelectorAll<HTMLButtonElement>("[data-act]")];
  let accepted: Step[] = [];
  let ticks = 0;
  let last: Reply | undefined;
  let busy = false;

  const now = () => START + BigInt(ticks * 4) * DAY;
  const book = (steps: Step[]) =>
    call("journal.book", {
      fy: 2026,
      accounts: [
        { code: "2050", unit: 0, limit: { normal: "C", upper: String(LIMIT) } },
        { code: "6200", unit: 0 },
      ],
      availability: ["2050"],
      steps: [{ t: "period", period: "FY2026-P03", to: "open" }, { t: "tick", ns: String(START) }, ...steps],
    }) as Promise<Reply>;

  const holdOf = (key: string) => last?.journal.find((e) => e.class === "Pending" && e.key === key);

  const draw = (r: Reply) => {
    last = r;
    const a = r.availability[0]!;
    const posted = BigInt(a.credits_posted) - BigInt(a.debits_posted);
    const pending = BigInt(a.credits_pending) - BigInt(a.debits_pending);
    const free = LIMIT - posted - pending;
    const pct = (v: bigint) => `${(Number((v * 10000n) / LIMIT) / 100).toFixed(2)}%`;
    bar.innerHTML = `<div class="jr-avail-track"><span class="posted" style="width:${pct(posted)}"></span><span class="pending" style="left:${pct(posted)};width:${pct(pending)}"></span></div><div class="jr-avail-keys"><span class="posted"><i></i>Captured <b class="num">${money(posted)}</b></span><span class="pending"><i></i>Held <b class="num">${money(pending)}</b></span><span class="free"><i></i>Available <b class="num">${money(free)}</b></span><span class="lim">Limit <b class="num">${money(LIMIT)}</b></span></div>`;

    // The holds on a time axis: authorized at a tick, due at its deadline, resolved or not.
    const holds = r.journal.filter((e) => e.class === "Pending");
    const resolution = (h: Entry) => r.journal.find((e) => e.class === "Resolution" && e.resolves === h.index);
    const t0 = START;
    const t1 = START + BigInt(MAX_TICKS * 4 + 2) * DAY;
    // Drawn at the container's own width, so the labels stay at their CSS size on a phone.
    const W = Math.max(330, Math.round(time.clientWidth || 640));
    const L = W < 480 ? 96 : 128;
    const x = (ns: bigint) => L + (Number(ns - t0) / Number(t1 - t0)) * (W - L - 16);
    const nowNs = BigInt(r.now ?? String(START));
    const rows = holds
      .map((h, i) => {
        const y = 40 + i * 34;
        const res = resolution(h);
        const amount = BigInt(h.legs[0]!.m);
        const authTick = BigInt(Date.parse(h.date + "T00:00:00Z")) * 1_000_000n;
        const start = authTick < t0 ? t0 : authTick;
        const due = h.deadline ? BigInt(h.deadline) : null;
        const status = !res ? (r.due.includes(h.index) ? "due" : "open") : res.legs.length ? "captured" : res.key.startsWith("void-") ? "voided" : "expired";
        // An expiry is posted by the sweep; the hold ran to its deadline.
        const end = status === "expired" ? due! : res ? BigInt(Date.parse(res.date + "T00:00:00Z")) * 1_000_000n : status === "due" ? due! : nowNs > start ? nowNs : start;
        const word = { open: due ? `held, due ${nice(due)}` : "held, no deadline", due: "past due, not swept", captured: `captured ${money(res?.legs[0]?.m ?? "0")}`, voided: "voided", expired: "expired, swept" }[status];
        const x0 = x(start);
        const x1 = Math.max(x0 + 5, x(end > t1 ? t1 : end));
        return `<g class="jr-hold ${status}"><text class="lb" x="0" y="${y + 4}">${esc(h.key.replace("auth-", ""))}</text><text class="amt" x="${L - 10}" y="${y + 4}">${money(amount)}</text><line class="bar" x1="${x0}" x2="${x1}" y1="${y}" y2="${y}"/>${status === "open" && !due ? `<line class="tail" x1="${x1}" x2="${W - 10}" y1="${y}" y2="${y}"/>` : ""}${due && status !== "captured" && status !== "voided" ? `<line class="dl" x1="${x(due)}" x2="${x(due)}" y1="${y - 7}" y2="${y + 7}"/>` : ""}<text class="st" x="${x0}" y="${y - 9}">${esc(word)}</text></g>`;
      })
      .join("");
    const days = Array.from({ length: MAX_TICKS + 1 }, (_, i) => START + BigInt(i * 4) * DAY);
    const h = 50 + Math.max(holds.length, 1) * 34;
    time.innerHTML = `<svg viewBox="0 0 ${W} ${h}" width="${W}" height="${h}" role="img" aria-label="Holds on a time line from 5 March; book time is ${esc(nice(nowNs))}">${days
      .map((d, i) => `<g class="tick"><line x1="${x(d)}" x2="${x(d)}" y1="16" y2="${h - 4}"/>${W < 480 && i % 2 ? "" : `<text x="${x(d)}" y="11">${esc(nice(d))}</text>`}</g>`)
      .join("")}<line class="now" x1="${x(nowNs)}" x2="${x(nowNs)}" y1="14" y2="${h - 2}"/>${rows || `<text class="empty" x="${L}" y="44">No holds yet</text>`}</svg>`;
    clock.innerHTML = `Book time, from the latest journaled tick: <b>${esc(isoOf(nowNs).replace("T00:00:00.000Z", " 00:00 UTC"))}</b>${r.due.length ? ` · <span class="no-text">${r.due.length} hold${r.due.length > 1 ? "s" : ""} due</span>` : ""}`;

    for (const b of buttons) {
      const act = b.dataset.act!;
      const a = ACTIONS[act];
      if (a?.hold) b.disabled = busy || !holdOf(a.hold);
      else if (act === "tick") b.disabled = busy || ticks >= MAX_TICKS;
      else b.disabled = busy;
    }
  };

  const note = (ok: boolean, text: string) => {
    const li = document.createElement("li");
    li.innerHTML = text;
    li.className = ok ? "ok" : "no";
    log.prepend(li);
    while (log.children.length > 7) log.lastElementChild!.remove();
  };

  const attempt = async (act: string) => {
    if (busy) return;
    busy = true;
    try {
      let step: Step;
      let label: string;
      if (act === "reset") {
        accepted = [];
        ticks = 0;
        log.innerHTML = "";
        say.innerHTML = "A fresh card: 25,000.00 of limit, nothing held, nothing captured.";
        draw(await book([]));
        return;
      }
      if (act === "tick") {
        ticks++;
        step = { t: "tick", ns: String(now()) };
        label = `Clock to ${nice(now())}`;
      } else if (act === "sweep") {
        step = { t: "sweep", max: 16 };
        label = "Expiry sweep";
      } else {
        const a = ACTIONS[act]!;
        const target = a.hold ? holdOf(a.hold)!.index : -1;
        step = a.make(dayOf(now()), target);
        label = a.label;
      }
      const r = await book([...accepted, step]);
      if (!r.ok) throw Error(r.error);
      const v = r.steps.at(-1)!;
      if (v.verdict === "refused") {
        if (act === "tick") ticks--;
        const row = refusals[v.code ?? ""];
        note(false, `<b>${esc(v.code ?? "")}</b> ${esc(label)}`);
        // FA-REF-062 covers every resolved hold; say which resolution took it.
        let plain = PLAIN[v.code ?? ""] ?? "";
        const hold = ACTIONS[act]?.hold ? holdOf(ACTIONS[act]!.hold!) : undefined;
        const taken = hold && last?.journal.find((e) => e.class === "Resolution" && e.resolves === hold.index);
        if (v.code === "FA-REF-062" && taken)
          plain = taken.legs.length
            ? `That hold was captured by entry #${taken.index + 1}, and a hold is resolved once.`
            : taken.key.startsWith("void-")
              ? `That hold was voided by entry #${taken.index + 1}, so there is nothing left to capture.`
              : `The expiry sweep released that hold with entry #${taken.index + 1}, so there is nothing left to capture.`;
        say.innerHTML = `<b class="no-text">Refused ${esc(v.code ?? "")}</b> ${esc(row?.name ?? "")}. ${plain} Nothing is written; the card is as it was.<span class="jr-pal">${esc(row?.cite ?? "")}</span>`;
        draw(await book(accepted));
        return;
      }
      accepted.push(step);
      if (v.verdict === "swept") {
        const n = v.expired?.length ?? 0;
        note(true, `<b>swept</b> ${n} expired`);
        say.innerHTML = n
          ? `<b class="ok-text">Swept.</b> ${n} due hold${n > 1 ? "s" : ""} released by a leg-less Resolution the system posts, so the held amount returns to the limit.`
          : "Nothing is due under the latest tick, so the sweep writes nothing.";
      } else if (v.verdict === "nothing_due") {
        accepted.pop();
        note(true, "<b>sweep</b> nothing due");
        say.innerHTML = "Nothing is due under the latest tick, so the sweep writes nothing.";
      } else if (act === "tick") {
        note(true, `<b>tick</b> ${esc(nice(now()))}`);
        say.innerHTML = `Time evidence journaled for ${esc(nice(now()))}. A hold is due once a tick reaches its deadline; a capture on a due hold is refused even before the sweep runs.`;
      } else {
        const recorded = v.verdict === "recorded";
        if (recorded) accepted.pop();
        note(true, `<b>${recorded ? "recorded" : `#${(v.index ?? 0) + 1}`}</b> ${esc(label)}`);
        say.innerHTML = recorded
          ? `<b class="ok-text">Recorded.</b> The same key and content as entry #${(v.index ?? 0) + 1}: the retry returns it and holds nothing more.`
          : `<b class="ok-text">Posted #${(v.index ?? 0) + 1}.</b> ${esc(label)}.`;
      }
      draw(r);
    } catch (error) {
      say.innerHTML = `<b class="no-text">The engine did not answer:</b> ${esc(String(error))}`;
    } finally {
      busy = false;
      if (last) draw(last);
    }
  };

  root.addEventListener("click", (event) => {
    const b = (event.target as Element).closest<HTMLButtonElement>("[data-act]");
    if (b && !b.disabled) void attempt(b.dataset.act!);
  });
  draw(await book([]));
  onWidth(time, () => {
    if (last && !busy) draw(last);
  });
}
