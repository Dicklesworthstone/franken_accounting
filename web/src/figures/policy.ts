/**
 * Who may post: one adjusting entry judged by the production authority laws compiled to
 * WebAssembly. fa-policy admits the preparer's capability, fa-registry's matrix decides the
 * period cell, each approval is recorded over fa-model's BLAKE3 digest of the proposal and
 * must still bind at commit, and the sod_policy.toml rule judges the approvers.
 */
import { call, money } from "../client/engine";
import { catalog } from "./book";
import { $, $$, esc } from "./lib";

interface Who {
  name: string;
  label: string;
  profile: "Human" | "Agent" | "System";
  operator?: "Agent";
  ops: string[];
}
const PREPARERS: Record<string, Who> = {
  priya: { name: "priya", label: "Priya, controller", profile: "Human", ops: ["read", "post", "post_softclosed", "post_closed", "approve"] },
  sam: { name: "sam", label: "Sam, staff accountant", profile: "Human", ops: ["read", "post", "post_softclosed", "verify"] },
  assistant: { name: "close-assistant", label: "close-assistant, an AI over MCP", profile: "Human", operator: "Agent", ops: ["read", "post", "post_softclosed", "post_closed"] },
  agent: { name: "recon-agent", label: "recon-agent, Agent profile", profile: "Agent", ops: ["read", "post"] },
};
const APPROVERS: Record<string, Who> = {
  priya: { name: "priya", label: "Priya", profile: "Human", ops: ["approve"] },
  marcus: { name: "marcus", label: "Marcus, CFO", profile: "Human", ops: ["approve"] },
  marcus2: { name: "marcus", label: "Marcus again", profile: "Human", ops: ["approve"] },
  dana: { name: "dana", label: "Dana, AP lead", profile: "Human", ops: ["read", "post"] },
  reviewer: { name: "review-agent", label: "review-agent", profile: "Agent", ops: ["approve"] },
  bot: { name: "audit-bot", label: "audit-bot (System)", profile: "System", ops: ["approve"] },
};

const AMOUNT = 4_825_000n;
const EDITED = 4_852_000n;
const CEILING = 2_500_000n;

interface Preset {
  label: string;
  cls: string;
  state: string;
  preparer: string;
  approvers: string[];
  edited?: boolean;
  ceiling?: boolean;
}
const PRESETS: Record<string, Preset> = {
  clean: { label: "A clean approval", cls: "Adjusting", state: "Closed", preparer: "priya", approvers: ["marcus"] },
  self: { label: "Self-approval", cls: "Adjusting", state: "Closed", preparer: "priya", approvers: ["priya"] },
  none: { label: "No approval", cls: "Adjusting", state: "Closed", preparer: "priya", approvers: [] },
  twice: { label: "One approver, twice", cls: "Adjusting", state: "Closed", preparer: "priya", approvers: ["marcus", "marcus2"] },
  staff: { label: "Staff, closed month", cls: "Adjusting", state: "Closed", preparer: "sam", approvers: ["marcus"] },
  agent: { label: "An agent on trunk", cls: "Adjusting", state: "Open", preparer: "agent", approvers: [] },
  human: { label: "An AI needs a human", cls: "Reversal", state: "Closed", preparer: "assistant", approvers: [] },
  edited: { label: "Edited after approval", cls: "Adjusting", state: "Closed", preparer: "priya", approvers: ["marcus"], edited: true },
  ceiling: { label: "Over the token’s ceiling", cls: "Adjusting", state: "Closed", preparer: "priya", approvers: ["marcus"], ceiling: true },
};

interface Gate {
  gate: string;
  by: string;
  ok: boolean;
  code?: string;
  kind?: string;
  message?: string;
  fix?: string;
  cell?: string;
  op?: string;
  needs?: number;
  approvals?: { name: string; status: string; record?: string; approved?: string; code?: string; message?: string }[];
  rule?: string;
  required?: number;
  approver_op?: string;
  profiles?: string[];
  agent_human?: number;
  exclusions?: string[];
  bound?: number;
  /** Whose words the message is: fa-policy's own, or fa-journal's period-law wording rebuilt by the page's engine. */
  text_by?: string;
}
interface Reply {
  ok: boolean;
  error?: string;
  ms: number;
  digest: string;
  digest_approved: string;
  preparer: { name: string; profile: string; sod_profile: string; ops: string[] };
  gates: Gate[];
  refused_at: string | null;
  policy_oid: string;
}

const TITLES: Record<string, [string, string]> = {
  admission: ["Admission", "fa-policy · admit_base_for_post"],
  period: ["Period law", "admissibility.toml"],
  binding: ["Approvals bind", "fa-policy · Approval::check_binding"],
  sod: ["Segregation of duties", "sod_policy.toml · Steward::segregate"],
};

/** Policy and catalog text marks commands and ops with backticks. */
const codeish = (s: string) => esc(s).replace(/`([^`]+)`/g, "<code>$1</code>");

/** 32 bytes as 32 cells, so a changed digest is visible at a glance. */
function strip(hexed: string, other?: string) {
  const bytes = hexed.match(/../g) ?? [];
  const theirs = other?.match(/../g) ?? [];
  return bytes
    .map((b, i) => {
      const v = parseInt(b, 16);
      const differs = other !== undefined && theirs[i] !== b;
      return `<i class="${differs ? "x" : ""}" style="--h:${Math.round((v / 255) * 300 + 180) % 360};--l:${38 + (v % 7) * 4}%" title="${b}"></i>`;
    })
    .join("");
}

export default async function (root: HTMLElement) {
  const refusals = catalog();
  const gatesEl = $(root, "[data-gates]");
  const digestEl = $(root, "[data-digest]");
  const verdictEl = $(root, "[data-verdict]");
  const entryEl = $(root, "[data-entry]");
  const prepSel = $<HTMLSelectElement>(root, "[data-preparer]");
  const chips = $$<HTMLButtonElement>(root, "[data-approver]");
  const segs = { cls: $(root, '[data-seg="pclass"]'), state: $(root, '[data-seg="pstate"]') };
  const edited = $<HTMLButtonElement>(root, '[data-toggle="edited"]');
  const ceiling = $<HTMLButtonElement>(root, '[data-toggle="ceiling"]');
  const presets = $$<HTMLButtonElement>(root, "[data-preset]");
  let seq = 0;

  const pick = (seg: HTMLElement) => seg.querySelector<HTMLButtonElement>('[aria-pressed="true"]')?.dataset.v ?? "";
  const setSeg = (seg: HTMLElement, v: string) => {
    for (const b of $$<HTMLButtonElement>(seg, "button")) b.setAttribute("aria-pressed", String(b.dataset.v === v));
  };
  const pressed = (b: HTMLElement) => b.getAttribute("aria-pressed") === "true";

  const run = async () => {
    const mine = ++seq;
    const cls = pick(segs.cls);
    const state = pick(segs.state);
    const prep = PREPARERS[prepSel.value]!;
    const chosen = chips.filter(pressed).map((c) => APPROVERS[c.dataset.approver!]!);
    const amount = pressed(edited) ? EDITED : AMOUNT;
    const legs = (m: bigint) => [
      { side: "D", account: "6000", m: String(m) },
      { side: "C", account: "2100", m: String(m) },
    ];
    entryEl.innerHTML = `<p class="micro">The proposal${pressed(edited) ? ' · <span class="no-text">edited after approval</span>' : ""}</p><p class="jr-pol-line"><b>${esc(cls)}</b> dated 31 Mar 2026 · March is <b>${esc(state)}</b></p><p class="jr-pol-legs"><span class="dr">Dr 6000 Utilities</span><span class="num">${money(amount)}</span><span class="cr">Cr 2100 Accrued liabilities</span><span class="num">${money(amount)}</span></p><p class="jr-pol-by">Prepared by <b>${esc(prep.label)}</b> · ${prep.ops.map((o) => `<code>${o}</code>`).join(" ")}${pressed(ceiling) ? ` · ceiling ${money(CEILING)} a leg` : ""}</p>`;
    const r = (await call("journal.policy", {
      class: cls,
      state,
      date: "2026-03-31",
      key: "adj-2026-03-utilities",
      description: "Unrecorded March utilities",
      legs: legs(AMOUNT),
      legs_now: legs(amount),
      preparer: { name: prep.name, profile: prep.profile, operator: prep.operator, ops: prep.ops, ceiling: pressed(ceiling) ? String(CEILING) : undefined },
      approvers: chosen.map((a) => ({ name: a.name, profile: a.profile, ops: a.ops })),
    })) as Reply;
    if (mine !== seq) return;
    if (!r.ok) {
      verdictEl.innerHTML = `<p class="no-text">The engine did not answer: ${esc(r.error ?? "")}</p>`;
      return;
    }
    const first = r.refused_at;
    gatesEl.innerHTML = r.gates
      .map((g, i) => {
        const [title, by] = TITLES[g.gate] ?? [g.gate, g.by];
        const status = g.ok ? "pass" : g.gate === first ? "stop" : "fail";
        let body = "";
        if (g.gate === "admission")
          body = `<li>holder <b>${esc(r.preparer.name)}</b> · profile <b>${esc(r.preparer.profile)}</b>${r.preparer.sod_profile !== r.preparer.profile ? ` · judged as <b>${esc(r.preparer.sod_profile)}</b> for SoD` : ""}</li><li>needs <code>post</code> on trunk${pressed(ceiling) ? ` · each leg ≤ ${money(CEILING)}` : ""}</li>`;
        if (g.gate === "period")
          body = `<li>cell (${esc(cls)}, ${esc(state)}) = <code>${esc(g.cell ?? "")}</code></li><li>${g.op ? `needs <code>${esc(g.op)}</code>${g.needs ? ` and ${g.needs} approval${g.needs > 1 ? "s" : ""}` : ""}` : g.cell === "refuse" ? "no posting of this class in this state" : "admitted with <code>post</code>"}</li>`;
        if (g.gate === "binding")
          body = g.approvals?.length
            ? g.approvals
                .map(
                  (a) =>
                    `<li class="${a.status}"><b>${esc(a.name)}</b> ${
                      a.status === "binds"
                        ? `binds <code>${a.approved!.slice(0, 10)}…</code>`
                        : a.status === "stale"
                          ? `signed <code>${a.approved!.slice(0, 10)}…</code>, not this proposal`
                          : a.status === "unissuable"
                            ? "cannot be granted <code>approve</code>"
                            : `refused: ${esc(a.message ?? "")}`
                    }</li>`,
                )
                .join("")
            : "<li>no approvals cited</li>";
        if (g.gate === "sod") {
          const n = g.required ?? 0;
          const who = (g.profiles ?? []).join(" or ");
          const excl: Record<string, string> = { preparer: "the preparer", duplicate: "a repeat approver" };
          // The rule reads differently for this preparer: fa-policy judges an AI over MCP as an Agent.
          const agentPrepared = r.preparer.sod_profile === "Agent";
          const k = g.agent_human ?? 0;
          const base = n
            ? `<li>${n} ${esc(who)} approver${n > 1 ? "s" : ""} holding <code>${esc(g.approver_op ?? "")}</code></li>`
            : agentPrepared
              ? ""
              : "<li>no approver needed: a human prepared it</li>";
          const agent = k
            ? agentPrepared
              ? `<li><b>${k} Human approver${k > 1 ? "s" : ""}</b>: an agent prepared it</li>`
              : `<li>${k} Human approver${k > 1 ? "s" : ""} if an agent prepares it</li>`
            : "";
          body = `<li>rule <code>${esc(g.rule ?? "")}</code></li>${base}${agent}<li>never ${(g.exclusions ?? []).map((e) => esc(excl[e] ?? e)).join(" or ")} · ${g.bound} cited</li>`;
        }
        const code = g.ok ? "" : `<p class="jr-gate-code">${status === "fail" ? "also " : ""}<b>${esc(g.code ?? "")}</b> ${esc(g.kind ?? "")}</p>`;
        return `<div class="jr-gate ${status}" style="--i:${i}"><p class="jr-gate-n">${i + 1}</p><p class="jr-gate-t">${title}</p><p class="jr-gate-by">${esc(by)}</p><ul>${body}</ul>${code}</div>`;
      })
      .join("");

    const approved = chosen.length > 0;
    digestEl.innerHTML = `<div class="jr-dig"><p class="micro">Proposal digest at commit · BLAKE3, fa-model</p><div class="jr-cells32">${strip(r.digest, approved ? r.digest_approved : undefined)}</div><code>${r.digest.slice(0, 16)}…</code></div>${
      approved
        ? `<div class="jr-dig"><p class="micro">Digest the approvers signed</p><div class="jr-cells32">${strip(r.digest_approved, r.digest)}</div><code>${r.digest_approved.slice(0, 16)}…</code></div><p class="jr-dig-say">${r.digest === r.digest_approved ? "Same 32 bytes: the approvals are about exactly this entry." : `A 270.00 change moved ${(r.digest.match(/../g) ?? []).filter((b, i) => b !== r.digest_approved.slice(i * 2, i * 2 + 2)).length} of 32 bytes. The approvals no longer name this entry.`}</p>`
        : `<p class="jr-dig-say">No approvals cited. An approval, when there is one, binds these 32 bytes and nothing else.</p>`
    }`;

    const stop = r.gates.find((g) => g.gate === first);
    if (!stop) {
      verdictEl.className = "jr-pol-verdict ok";
      verdictEl.innerHTML = `<p><b class="ok-text">Admitted.</b> All four authority checks pass. To commit, the entry still has to meet the posting laws: balance, leaf accounts, idempotency. <span class="jr-dim">${r.ms.toFixed(1)} ms in this browser.</span></p>`;
    } else {
      const row = refusals[stop.code ?? ""];
      verdictEl.className = "jr-pol-verdict no";
      verdictEl.innerHTML = `<p><b class="no-text">Refused ${esc(stop.code ?? "")}</b> ${esc(row?.name ?? stop.kind ?? "")} at gate ${r.gates.indexOf(stop) + 1}. Nothing is written.</p><p class="jr-msg"><span>${stop.text_by === "fa-journal" ? "fa-journal’s wording" : "fa-policy"}</span>${codeish(stop.message ?? "")}</p><p class="jr-msg"><span>Fix</span>${codeish(stop.fix ?? "")}</p>`;
    }
  };

  const apply = (key: string) => {
    const p = PRESETS[key]!;
    setSeg(segs.cls, p.cls);
    setSeg(segs.state, p.state);
    prepSel.value = p.preparer;
    for (const c of chips) c.setAttribute("aria-pressed", String(p.approvers.includes(c.dataset.approver!)));
    edited.setAttribute("aria-pressed", String(!!p.edited));
    ceiling.setAttribute("aria-pressed", String(!!p.ceiling));
    for (const b of presets) b.setAttribute("aria-pressed", String(b.dataset.preset === key));
    void run();
  };

  const manual = () => {
    for (const b of presets) b.setAttribute("aria-pressed", "false");
    void run();
  };
  root.addEventListener("click", (event) => {
    const t = event.target as Element;
    const preset = t.closest<HTMLButtonElement>("[data-preset]");
    if (preset) return apply(preset.dataset.preset!);
    const chip = t.closest<HTMLButtonElement>("[data-approver]");
    if (chip) {
      chip.setAttribute("aria-pressed", String(!pressed(chip)));
      return manual();
    }
    const tog = t.closest<HTMLButtonElement>("[data-toggle]");
    if (tog && root.contains(tog)) {
      tog.setAttribute("aria-pressed", String(!pressed(tog)));
      return manual();
    }
    const seg = t.closest<HTMLButtonElement>("[data-seg] button");
    if (seg) {
      setSeg(seg.parentElement!, seg.dataset.v!);
      return manual();
    }
  });
  prepSel.addEventListener("change", manual);
  apply("clean");
}
