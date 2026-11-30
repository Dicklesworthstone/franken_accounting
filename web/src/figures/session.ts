/**
 * The worked intervention: an agent finds a re-keyed vendor payment and a person promotes the fix.
 *
 * Two sources, side by side on every step. The terminal shows the real `fa` binary's output,
 * recorded when the page was built (web/src/recorded/agents-session.json). The panel beside it
 * recomputes each verdict in this tab: fa-policy decides admission, drafts, promotion and
 * ceilings; the fa-reference oracle replays the same 40 entries and runs the duplicate procedure.
 * Where the two give a refusal code, the panel shows whether they agree.
 */
import { call, money } from "../client/engine";
import { $, $$, embedded, esc, onWidth } from "./lib";

interface Leg {
  side: "debit" | "credit";
  account: string;
  amount: string;
}
interface Row {
  key: string;
  date: string;
  description: string;
  by: string;
  legs: Leg[];
  vid: string;
}
interface Run {
  step: string;
  who: string;
  argv: string[];
  exit: number;
  lines: any[];
  stderr: string;
}
interface Data {
  commit: string;
  version: string;
  book_id: string;
  rows: Row[];
  runs: Run[];
  /** Feb: the closing balance on the disclosed statement. Mar: derived by the page (no March statement). */
  bank: { feb: string; mar: string };
  /** The statement activity agent-7 disclosed, decoded from the recorded disclosure bytes. */
  statement: string;
  company: string;
}
interface Verdict {
  ok: boolean;
  code?: string;
  kind?: string;
  caveat?: string;
  stage?: string;
  message?: string;
  fix?: string;
  cite?: string;
  kernel?: Verdict;
}
type Gate = [key: string, label: string];

interface Beat {
  label: string;
  /** Recorded runs shown in the terminal, by step name. */
  runs: string[];
  /** The live check: what this tab computes, and the recorded code it should match. */
  live?: (l: Live) => { lines: string[]; ours?: string; theirs?: string; gates?: { gates: Gate[]; verdict: Verdict } };
  /** Where the reversal is after this beat. */
  fix: "none" | "rehearsed" | "refused" | "draft" | "trunk";
  pairs?: boolean;
  feb?: boolean;
}

interface Live {
  acts: Map<string, Verdict>;
  principals: Map<string, any>;
  before: { a: number; b: number; days: number }[];
  after: { a: number; b: number; days: number }[];
  ledger: { feb: Verdict; mar: Verdict };
  cash: { febBefore: bigint; marBefore: bigint; marAfter: bigint };
}

const DUP = "pay:INV-4471:rerun";
const AMOUNT = 1842000n;
const usd = (m: bigint | string) => `${money(m, 2)} USD`;
const codeOf = (run: Run | undefined) =>
  run && run.exit !== 0 ? String(run.lines[0]?.data?.refusal?.code ?? run.stderr.match(/FA-REF-\d+/)?.[0] ?? "") : "";

/* ---------------- The recorded terminal ---------------- */

/** A recorded string longer than this shows its head and how much was left out. */
const LONG = 96;
function json(value: unknown, depth = 0): string {
  const pad = "  ".repeat(depth + 1);
  const end = "  ".repeat(depth);
  if (typeof value === "string") {
    const shown = value.length > LONG ? `${value.slice(0, 40)}` : value;
    const cut = value.length > LONG ? `<span class="el">…${value.length - 40} more characters</span>` : "";
    return `<span class="s">"${esc(shown)}${cut}"</span>`;
  }
  if (typeof value === "number") return `<span class="n">${value}</span>`;
  if (typeof value === "boolean" || value === null) return `<span class="b">${value}</span>`;
  if (Array.isArray(value)) {
    if (!value.length) return "[]";
    const inner = value.map((v) => json(v, depth + 1));
    return inner.join("").replace(/<[^>]+>/g, "").length < 56 ? `[${inner.join(", ")}]` : `[\n${inner.map((v) => pad + v).join(",\n")}\n${end}]`;
  }
  const entries = Object.entries(value as Record<string, unknown>);
  if (!entries.length) return "{}";
  const inner = entries.map(([k, v]) => `<span class="k">"${esc(k)}"</span>: ${json(v, depth + 1)}`);
  const flat = inner.join(", ");
  return flat.replace(/<[^>]+>/g, "").length < 60 && depth > 0 ? `{${flat}}` : `{\n${inner.map((v) => pad + v).join(",\n")}\n${end}}`;
}
const shell = (argv: string[]) =>
  argv
    .map((a) => (/[\s"]/.test(a) ? `'${a}'` : a))
    .map((a) => esc(a).replace(/^(--[a-z-]+)$/, '<span class="fl">$1</span>'))
    .join(" ");

function runHtml(run: Run) {
  const first = run.lines[0];
  const rest = run.lines.slice(1);
  const err = run.stderr.trim() ? `<pre class="ag-stderr">${esc(run.stderr.trim())}</pre>` : "";
  const more = rest.length
    ? `<p class="ag-more">${rest.length} more line${rest.length > 1 ? "s" : ""}: ${rest.map((l) => `<code>${esc(String(l.event ?? "text"))}</code>`).join(" ")}</p>`
    : "";
  const disclosed =
    run.step === "bank-feb" && data?.statement
      ? `<p class="ag-more">Chunk 1 of the disclosure, decoded from <code>bytes</code> above:</p><pre class="ag-disclosed">${esc(data.statement)}</pre>`
      : "";
  return `<li class="who-${esc(run.who)} ${run.exit ? "refused" : ""}"><p class="cmd"><span class="pr">${esc(run.who)} $</span> ${shell(run.argv)}</p><p class="ag-exit">exit <b>${run.exit}</b>${first?.event ? ` · event <code>${esc(first.event)}</code>` : ""}</p>${err}<pre class="res">${first ? json(first) : ""}</pre>${disclosed}${more}</li>`;
}

/* ---------------- The timeline ---------------- */

const DAY0 = Date.UTC(2026, 0, 1);
const dayOf = (d: string) => Math.round((Date.parse(`${d}T00:00:00Z`) - DAY0) / 864e5);
const X = (d: string) => 54 + (dayOf(d) / 90) * 930;
const touchesCash = (r: Row) => r.legs.some((l) => l.account === "1010");

/** `width` is the drawn width in pixels: below 900 the drawing grows taller and its type larger, so it stays legible at 390. */
function timeline(rows: Row[], beat: Beat, live: Live | null, width: number) {
  const k = Math.max(1, 900 / Math.max(280, width));
  const Y = (y: number) => (y * k).toFixed(1);
  const H = 176 * k;
  const months = [
    ["FY2026-P01", "2026-01-01", "2026-02-01", "Closed"],
    ["FY2026-P02", "2026-02-01", "2026-03-01", "Closed"],
    ["FY2026-P03", "2026-03-01", "2026-04-01", "Open"],
  ];
  const bands = months
    .map(([code, a, b, state]) => {
      const x0 = X(a!);
      const x1 = X(b!);
      const hit = beat.feb && code === "FY2026-P02";
      return `<g class="ag-band ${state === "Closed" ? "closed" : "open"} ${hit ? "hit" : ""}"><rect x="${x0}" y="${Y(18)}" width="${x1 - x0 - 3}" height="${Y(150)}" rx="6"></rect><text x="${x0 + 6}" y="${Y(33)}" class="ag-band-l">${k > 1.6 ? code!.slice(7) : code}</text><text x="${k > 1.6 ? x0 + 6 : x1 - 9}" y="${Y(k > 1.6 ? 50 : 33)}" text-anchor="${k > 1.6 ? "start" : "end"}" class="ag-band-s">${state}</text></g>`;
    })
    .join("");
  const dupIdx = rows.findIndex((r) => r.key === DUP);
  const pairs = beat.pairs && live ? (beat.fix === "trunk" ? live.after : live.before) : [];
  const flagged = new Set(pairs.flatMap((p) => [p.a, p.b]));
  const laneOf = (r: Row) => (touchesCash(r) ? 84 : 134);
  const arcs = pairs
    .map((p) => {
      const ra = rows[p.a]!;
      const rb = rows[p.b]!;
      const lane = laneOf(ra);
      const x0 = X(ra.date);
      const x1 = X(rb.date);
      const h = Math.min(40, 12 + (x1 - x0) * 0.2);
      const bad = p.b === dupIdx || p.a === dupIdx;
      return `<path class="ag-arc ${bad ? "bad" : "rent"}" d="M${x0} ${Y(lane)} C ${x0} ${Y(lane - h)}, ${x1} ${Y(lane - h)}, ${x1} ${Y(lane)}"></path><text class="ag-arc-l ${bad ? "bad" : ""}" x="${(x0 + x1) / 2}" y="${Y(lane - h * 0.8)}" text-anchor="middle">${p.days} days</text>`;
    })
    .join("");
  const dots = rows
    .map((r, i) => {
      const dup = i === dupIdx && beat.pairs;
      const cls = dup ? "dup" : flagged.has(i) ? "flag" : r.by === "ap-clerk" ? "ap" : r.by === "ar-clerk" ? "ar" : "ctl";
      const struck = i === dupIdx && beat.fix === "trunk" ? " struck" : "";
      return `<circle class="ag-dot ${cls}${struck}" cx="${X(r.date)}" cy="${Y(laneOf(r))}" r="${((dup ? 6 : 4) * k).toFixed(1)}"><title>${esc(`${r.date} · ${r.description} · ${r.legs[0]!.amount} · by ${r.by}`)}</title></circle>`;
    })
    .join("");
  const today = X("2026-03-18");
  const dupX = X(rows[dupIdx]!.date);
  const r7 = (7 * k).toFixed(1);
  const rev =
    beat.fix === "none"
      ? ""
      : beat.fix === "refused"
        ? `<path class="ag-x" d="M${dupX - 9} ${Y(70)} l18 ${Y(28)} M${dupX + 9} ${Y(70)} l-18 ${Y(28)}"></path>`
        : beat.fix === "rehearsed"
          ? `<circle class="ag-rev ghost" cx="${today}" cy="${Y(84)}" r="${r7}"></circle>`
          : beat.fix === "draft"
            ? `<circle class="ag-rev draft" cx="${today}" cy="${Y(158)}" r="${r7}"></circle><text class="ag-draft-l" x="${today - 14}" y="${Y(162)}" text-anchor="end">draft dup-corvid-4471</text>`
            : `<path class="ag-link" d="M${dupX} ${Y(84)} C ${dupX} ${Y(122)}, ${today} ${Y(122)}, ${today} ${Y(91)}"></path><circle class="ag-rev posted" cx="${today}" cy="${Y(84)}" r="${r7}"></circle>`;
  return `<svg class="ag-tl" viewBox="0 0 1000 ${H.toFixed(0)}" style="font-size:${(11 * k).toFixed(1)}px" role="img" aria-label="${esc(data?.company ?? "The company")}'s first quarter: ${rows.length} entries by date, January and February closed, March open.">
${bands}<line class="ag-today" x1="${today}" x2="${today}" y1="${Y(40)}" y2="${Y(168)}"></line><text class="ag-today-l" x="${today + 5}" y="${Y(52)}">Mar 18</text>
${k > 1.6 ? "" : `<text class="ag-lane-l" x="4" y="${Y(88)}">cash</text><text class="ag-lane-l" x="4" y="${Y(138)}">other</text>`}
${arcs}${dots}${rev}</svg>`;
}

/* ---------------- Gates ---------------- */

const GATES: Record<string, Gate[]> = {
  read: [["not_holder", "holder"], ["missing_op", "holds read"], ["books", "book in scope"], ["reach", "head and periods in reach"]],
  plan: [["not_holder", "holder"], ["missing_op", "holds the op"], ["books", "book in scope"], ["ceiling", "leg ≤ ceiling"]],
  post: [["not_holder", "holder"], ["agent_on_trunk", "not an Agent on trunk"], ["missing_op", "holds the op"], ["books", "book in scope"], ["ceiling", "leg ≤ ceiling"], ["reach", "period and class in reach"]],
  draft: [["not_holder", "holder"], ["missing_op", "holds post"], ["requires_dry_run", "no dry-run caveat"], ["books", "book in scope"], ["branch", "a draft, not trunk"], ["reach", "no known-at pin"]],
  promote: [["session", "session: holds approve"], ["promoter", "promoter admitted on trunk"], ["owner", "not the draft’s owner"], ["member", "every leg ≤ promoter’s ceiling"], ["planner", "planner still current"]],
};
function failing(kind: string, v: Verdict): string {
  if (v.ok) return "";
  if (kind === "promote") return v.stage ?? "";
  if (v.kind === "out_of_scope") return ["books", "branch", "requires_dry_run"].includes(v.caveat ?? "") ? v.caveat! : "reach";
  if (v.kind === "unbounded_unit") return "ceiling";
  return v.kind ?? "";
}
function gatesHtml(kind: string, v: Verdict) {
  const gates = GATES[kind]!;
  const bad = failing(kind, v);
  let reached = true;
  return `<ol class="ag-gates">${gates
    .map(([key, label]) => {
      const fail = reached && key === bad;
      const cls = !reached ? "g-later" : fail ? "g-fail" : "g-pass";
      if (fail) reached = false;
      return `<li class="${cls}"><i>${cls === "g-pass" ? "✓" : cls === "g-fail" ? "✗" : "·"}</i><span>${esc(label)}</span></li>`;
    })
    .join("")}</ol>`;
}

/* ---------------- The beats ---------------- */

const vline = (v: Verdict | undefined, what: string) =>
  !v ? `${what}: not computed` : v.ok ? `${what}: admitted` : `${what}: ${v.code} ${v.kind ?? ""}`.trim();

const BEATS: Beat[] = [
  {
    label: "Issue the agent a token",
    runs: ["issue-agent"],
    fix: "none",
    live: (l) => {
      const p = l.principals.get("agent-7");
      const x = l.principals.get("agent-x");
      return {
        lines: [
          `fa-policy builds agent-7’s capability: profile ${p?.profile}, ops ${(p?.ops ?? []).join(", ")}, template check ${p?.template_ok ? "passes" : "fails"}.`,
          `principal vid ${p?.vid}, the holder the recorded run printed.`,
          `The same issuer asking for an Agent token with approve: “${x?.error}”.`,
        ],
      };
    },
  },
  {
    label: "Survey the book",
    runs: ["triage", "next"],
    fix: "none",
    live: (l) => ({ lines: [vline(l.acts.get("read"), "fa-policy admits agent-7’s read")], gates: { gates: GATES.read!, verdict: l.acts.get("read")! } }),
  },
  {
    label: "Run the duplicate procedure",
    runs: ["dup-run"],
    fix: "none",
    pairs: true,
    live: (l) => ({
      lines: [
        `The oracle’s duplicates.same_same_different over the same 40 entries, window 30 days: ${l.before.length} pairs.`,
        ...l.before.map((p) => `${p.days} days apart: #${p.a + 1} and #${p.b + 1}, ${data!.rows[p.a]!.description} and ${data!.rows[p.b]!.description}`),
      ],
      ours: String(l.before.length),
    }),
  },
  {
    label: "Read both entries, the cash and the bank statement",
    runs: ["show-first", "show-dup", "cash-feb", "bank-feb"],
    fix: "none",
    pairs: true,
    live: (l) => ({
      lines: [
        `Cash at Feb 28, per the books (oracle replay): ${usd(l.cash.febBefore)}.`,
        `Closing balance on the February statement agent-7 disclosed: ${usd(BigInt(data!.bank.feb))}.`,
        `Difference: ${usd(BigInt(data!.bank.feb) - l.cash.febBefore)}, one ACH of ${usd(AMOUNT)}; the statement shows a single debit to Corvid Castings.`,
      ],
    }),
  },
  {
    label: "Rehearse the reversal in February",
    runs: ["rehearse-feb"],
    fix: "refused",
    pairs: true,
    feb: true,
    live: (l) => ({
      lines: [vline(l.ledger.feb, "The oracle’s period law, Reversal in a Closed period with read, post, verify, produce"), vline(l.acts.get("plan-closed"), "fa-policy, a plan under post_closed")],
      ours: l.ledger.feb.code,
      gates: { gates: GATES.plan!, verdict: l.acts.get("plan-closed")! },
    }),
  },
  {
    label: "Rehearse it in March instead",
    runs: ["rehearse-mar"],
    fix: "rehearsed",
    pairs: true,
    live: (l) => ({ lines: [vline(l.acts.get("plan"), "fa-policy admits the rehearsal (an Agent may plan on trunk)")], gates: { gates: GATES.plan!, verdict: l.acts.get("plan")! } }),
  },
  {
    label: "Try to post it",
    runs: ["post-trunk"],
    fix: "rehearsed",
    pairs: true,
    live: (l) => ({ lines: [vline(l.acts.get("post"), "fa-policy, admit_base_for_post")], ours: l.acts.get("post")?.code, gates: { gates: GATES.post!, verdict: l.acts.get("post")! } }),
  },
  {
    label: "Open a draft and plan into it",
    runs: ["draft-new", "draft-plan", "draft-show"],
    fix: "draft",
    pairs: true,
    live: (l) => {
      const d = l.acts.get("draft") as any;
      return {
        lines: [vline(d, "fa-policy admits the draft container"), `draft id computed here: ${d?.branch}, the id the recorded run printed.`],
        gates: { gates: GATES.draft!, verdict: d },
      };
    },
  },
  {
    label: "The agent tries to promote",
    runs: ["promote-agent"],
    fix: "draft",
    pairs: true,
    live: (l) => {
      const v = l.acts.get("promote-agent")!;
      return {
        lines: [vline(v, "The session’s gate, fa-policy require(approve)"), vline(v.kernel, "Behind it, the kernel’s promotion admission")],
        ours: v.code,
        gates: { gates: GATES.promote!, verdict: v },
      };
    },
  },
  {
    label: "An approver with a 10,000.00 limit tries",
    runs: ["issue-asst", "promote-asst"],
    fix: "draft",
    pairs: true,
    live: (l) => ({ lines: [vline(l.acts.get("promote-asst"), "fa-policy, the promoter’s ceiling over each member leg")], ours: l.acts.get("promote-asst")?.code, gates: { gates: GATES.promote!, verdict: l.acts.get("promote-asst")! } }),
  },
  {
    label: "The controller promotes",
    runs: ["issue-controller", "promote-unconfirmed", "promote-controller"],
    fix: "trunk",
    pairs: true,
    live: (l) => ({
      lines: [
        vline(l.acts.get("promote-controller"), "fa-policy admits the controller’s promotion, under the issued controller token"),
        vline(l.ledger.mar, "The oracle posts the reversal into FY2026-P03"),
        "FA-REF-007, the promotion without --yes, is the CLI’s confirmation gate; it is shown as recorded and not recomputed here.",
      ],
      gates: { gates: GATES.promote!, verdict: l.acts.get("promote-controller")! },
    }),
  },
  {
    label: "Check the result",
    runs: ["dup-rerun", "cash-mar", "verify"],
    fix: "trunk",
    pairs: true,
    live: (l) => ({
      lines: [
        `The oracle’s duplicate procedure after the reversal: ${l.after.length} pairs, both a month of rent.`,
        `Cash at Mar 31, per the books: ${usd(l.cash.marAfter)}; the bank, derived by this page as the books without the re-keyed payment (there is no March statement): ${usd(BigInt(data!.bank.mar))}.`,
      ],
      ours: String(l.after.length),
    }),
  },
];

let data: Data | null = null;

/* ---------------- Live computation ---------------- */

async function compute(d: Data): Promise<Live> {
  const rows = d.rows;
  const m = (s: string) => s.replace(" USD", "").replace(".", "");
  const accounts = ["1010", "1200", "2010", "2100", "3000", "4000", "5100", "5200", "6100", "6200"].map((code) => ({ code, unit: 0 }));
  const steps: any[] = ["P01", "P02", "P03"].map((p) => ({ t: "period", period: `FY2026-${p}`, to: "open" }));
  const closeAt: [string, string][] = [
    ["FY2026-P01", "2026-02-06"],
    ["FY2026-P02", "2026-03-06"],
  ];
  const closed = new Set<string>();
  for (const r of rows) {
    for (const [p, day] of closeAt)
      if (!closed.has(p) && r.date >= day) {
        steps.push({ t: "period", period: p, to: "close" });
        closed.add(p);
      }
    steps.push({ t: "post", date: r.date, key: r.key, class: "Original", ops: ["post"], legs: r.legs.map((l) => ({ side: l.side === "debit" ? "D" : "C", account: l.account, unit: 0, m: m(l.amount) })) });
  }
  const dupIdx = rows.findIndex((r) => r.key === DUP);
  const reversal = (date: string) => ({
    t: "post",
    date,
    key: `reverse:${rows[dupIdx]!.vid}`,
    class: "Reversal",
    reverses: dupIdx,
    ops: ["read", "post", "verify", "produce"],
    legs: [
      { side: "C", account: "2010", unit: 0, m: String(AMOUNT) },
      { side: "D", account: "1010", unit: 0, m: String(AMOUNT) },
    ],
  });
  steps.push(reversal("2026-02-12"), reversal("2026-03-18"));
  const LEGS = [
    ["USD", String(AMOUNT)],
    ["USD", String(AMOUNT)],
  ];
  const member = [{ class: "Reversal", legs: LEGS }];
  const [ledger, policy] = await Promise.all([
    call("ledger", { fy: 2026, accounts, steps }),
    call("agents.policy", {
      book: d.book_id,
      principals: [
        { name: "agent-7", template: "agent", ops: ["read", "post", "verify", "produce"], ceiling: [["USD", "2500000"]] },
        // As the recorded runs issued them: `--profile human --op read --op approve --ceiling 10000.00 USD`,
        // and `--profile controller --op read --op approve` for the controller.
        { name: "asst-controller", profile: "Human", ops: ["read", "approve"], ceiling: [["USD", "1000000"]] },
        { name: "controller", template: "controller", ops: ["read", "approve"], issuer: "controller" },
        { name: "agent-x", profile: "Agent", ops: ["read", "approve"] },
      ],
      acts: [
        { id: "read", who: "agent-7", act: "read" },
        { id: "plan-closed", who: "agent-7", act: "plan", op: "post_closed", legs: LEGS },
        { id: "plan", who: "agent-7", act: "plan", op: "post", legs: LEGS },
        { id: "post", who: "agent-7", act: "post", op: "post", class: "Reversal", period: "FY2026-P03", legs: LEGS },
        { id: "draft", who: "agent-7", act: "draft", op: "post", draft: "dup-corvid-4471" },
        { id: "promote-agent", who: "agent-7", act: "promote", owner: "agent-7", session: true, members: member, at: 104 },
        { id: "promote-asst", who: "asst-controller", act: "promote", owner: "agent-7", members: member, at: 104 },
        { id: "promote-controller", who: "controller", act: "promote", owner: "agent-7", members: member, at: 104 },
      ],
    }),
  ]);
  if (!ledger.ok) throw new Error(ledger.error);
  if (!policy.ok) throw new Error(policy.error);
  const postSteps = (ledger.steps as any[]).filter((s) => s.t === "post");
  const asVerdict = (s: any): Verdict => (s.verdict === "posted" ? { ok: true } : { ok: false, code: s.code });
  const journal = (ledger.journal as any[]).map((e, i) => ({ ...e, by: rows[i]?.by ?? "agent-7" }));
  const [before, after] = await Promise.all([
    call("agents.lantern", { journal: journal.slice(0, rows.length), window: 30 }),
    call("agents.lantern", { journal, window: 30 }),
  ]);
  const n = rows.length;
  // Cash (1010) on a day, summed over the entries the oracle posted, the first `upto` of them.
  const cash = (day: string, upto: number) =>
    journal.slice(0, upto).reduce((sum, e) => {
      if (e.date > day) return sum;
      for (const l of e.legs) if (l.account === "1010") sum += l.side === "D" ? BigInt(l.m) : -BigInt(l.m);
      return sum;
    }, 0n);
  return {
    acts: new Map((policy.acts as any[]).map((a) => [a.id, a])),
    principals: new Map((policy.principals as any[]).map((p) => [p.name, p])),
    before: before.same_same_different,
    after: after.same_same_different,
    ledger: { feb: asVerdict(postSteps[n]), mar: asVerdict(postSteps[n + 1]) },
    cash: { febBefore: cash("2026-02-28", n), marBefore: cash("2026-03-31", n), marAfter: cash("2026-03-31", journal.length) },
  };
}

/* ---------------- Mount ---------------- */

export default async function (root: HTMLElement) {
  data = embedded<Data>(root, "session");
  const d = data;
  const runs = new Map(d.runs.map((r) => [r.step, r]));
  const term = $(root, "[data-lines]");
  const stateEl = $(root, "[data-state]");
  const tl = $(root, "[data-tl]");
  const panel = $(root, "[data-live]");
  const tally = $(root, "[data-tally]");
  const stepsEl = $(root, "[data-steps]");
  const play = $<HTMLButtonElement>(root, "[data-play]");
  stepsEl.innerHTML = BEATS.map((b, i) => `<li><button type="button" data-go="${i}"><span class="num">${i + 1}</span>${esc(b.label)}</button></li>`).join("");
  const stepButtons = $$<HTMLButtonElement>(stepsEl, "button");
  let live: Live | null = null;
  let width = tl.clientWidth || 900;
  let failed = "";
  let at = 0;

  const render = () => {
    const beat = BEATS[at]!;
    term.innerHTML = beat.runs
      .map((s) => runs.get(s))
      .filter((r): r is Run => !!r)
      .map(runHtml)
      .join("");
    // Open on the beat's last run, the one its label names.
    const last = term.lastElementChild as HTMLElement | null;
    term.scrollTop = last ? Math.max(0, last.offsetTop - 12) : 0;
    tl.innerHTML = timeline(d.rows, beat, live, width);
    const recorded = beat.runs.map((s) => runs.get(s)).filter((r): r is Run => !!r);
    const lastRefusal = [...recorded].reverse().find((r) => r.exit !== 0 && codeOf(r));
    const theirs = beat.label.startsWith("Run the duplicate")
      ? String(runs.get("dup-run")?.lines[0]?.data?.finding_count ?? "")
      : beat.label.startsWith("Check")
        ? String(runs.get("dup-rerun")?.lines[0]?.data?.finding_count ?? "")
        : lastRefusal
          ? codeOf(lastRefusal)
          : "";
    if (!live) {
      panel.innerHTML = `<p class="ag-wait">${failed ? `The engine did not answer: ${esc(failed)}` : "Computing in this tab…"}</p>`;
    } else {
      const out = beat.live?.(live);
      const agree =
        out?.ours !== undefined && theirs
          ? `<p class="ag-agree ${out.ours === theirs ? "yes" : "no"}"><span>recorded <b>${esc(theirs)}</b></span><span>this tab <b>${esc(out.ours ?? "")}</b></span><span>${out.ours === theirs ? "agree" : "differ"}</span></p>`
          : "";
      panel.innerHTML = `${out?.gates ? gatesHtml(Object.keys(GATES).find((k) => GATES[k] === out.gates!.gates)!, out.gates.verdict) : ""}<ul class="ag-live-lines">${(out?.lines ?? []).map((t) => `<li>${esc(t)}</li>`).join("")}</ul>${agree}`;
    }
    const refusals = BEATS.slice(0, at + 1).flatMap((b) => b.runs.map((s) => runs.get(s))).filter((r) => r && r.exit !== 0).length;
    const pairs = live ? (beat.fix === "trunk" ? live.after.length : live.before.length) : 0;
    const gap = live ? (beat.fix === "trunk" ? BigInt(d.bank.mar) - live.cash.marAfter : BigInt(d.bank.feb) - live.cash.febBefore) : 0n;
    tally.innerHTML = `<p><b class="num">0</b><span>entries written by agent-7 directly to trunk</span></p><p><b class="num ${refusals ? "no" : ""}">${refusals}</b><span>refusals so far, each naming its fix</span></p><p><b class="num ${beat.pairs ? (pairs > 2 ? "no" : "ok") : ""}">${beat.pairs ? pairs : "–"}</b><span>same-legs pairs open (2 are monthly rent)</span></p><p><b class="num ${gap ? "no" : "ok"}">${live ? usd(gap) : "…"}</b><span>${beat.fix === "trunk" ? "bank (derived) minus books, Mar 31" : "statement minus books, Feb 28"}</span></p>`;
    stepButtons.forEach((b, i) => {
      b.classList.toggle("done", i < at);
      b.classList.toggle("on", i === at);
      b.setAttribute("aria-current", i === at ? "step" : "false");
    });
    stateEl.textContent = `step ${at + 1} of ${BEATS.length}`;
  };
  const go = (i: number) => {
    at = Math.max(0, Math.min(BEATS.length - 1, i));
    render();
  };

  let timer = 0;
  let playing = false;
  const label = play.querySelector("[data-label]")!;
  const stop = () => {
    playing = false;
    clearTimeout(timer);
    label.textContent = at >= BEATS.length - 1 ? "Replay" : "Play";
    play.classList.remove("on");
  };
  const tick = () => {
    if (!playing) return;
    if (at >= BEATS.length - 1) return stop();
    go(at + 1);
    timer = window.setTimeout(tick, 3400);
  };
  play.addEventListener("click", () => {
    if (playing) return stop();
    if (at >= BEATS.length - 1) go(0);
    playing = true;
    label.textContent = "Pause";
    play.classList.add("on");
    timer = window.setTimeout(tick, 2200);
  });
  $(root, "[data-next]").addEventListener("click", () => {
    stop();
    go(at + 1);
  });
  $(root, "[data-prev]").addEventListener("click", () => {
    stop();
    go(at - 1);
  });
  stepsEl.addEventListener("click", (event) => {
    const b = (event.target as Element).closest<HTMLButtonElement>("[data-go]");
    if (!b) return;
    stop();
    go(Number(b.dataset.go));
  });
  root.addEventListener("keydown", (event) => {
    if ((event.target as Element).closest("input, textarea")) return;
    if (event.key === "ArrowRight") {
      stop();
      go(at + 1);
    } else if (event.key === "ArrowLeft") {
      stop();
      go(at - 1);
    }
  });
  onWidth(tl, (w) => {
    if (Math.abs(w - width) < 8) return;
    width = w;
    render();
  });
  const startAt = Number(root.dataset.start ?? NaN);
  go(Number.isFinite(startAt) ? startAt : 0);
  try {
    live = await compute(d);
  } catch (e) {
    failed = e instanceof Error ? e.message : String(e);
  }
  render();
}
