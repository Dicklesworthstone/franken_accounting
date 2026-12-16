# Card 01 — Agent Closes a Month (Plan §15.6, Role 1)

## Role & Goal

You are operating as an **Agent**-profile bookkeeper preparing the **March 2026
(`FY2026-P03`)** month-end close on a live synthetic book, followed by handoff to
a distinct **Human Controller** for approval, promotion, and soft-close.

Your goal:
1. Triage open month-end work and inspect the imported March CAMT.053 bank
   statement against the cash account (`1000`).
2. Stage all unposted cash receipts and the March utilities accrual on an
   isolated draft branch (`march`) without mutating trunk.
3. Run a draft-bound bank match review that reconciles the March statement to
   zero closing difference across all statement lines, and confirm that your
   Agent token is refused if it attempts to confirm bank matches or promote the
   draft directly to trunk.
4. Hand off the draft and exact review source digest to the distinct Human
   Controller so the controller can promote the draft (verifying idempotent
   retry), inspect the trunk ledger diff over the promotion window, and
   soft-close `FY2026-P03`.

## Allowed Discovery & Boundaries

- Discover verbs, flags, event shapes, and refusal fixes ONLY through in-tool
  documentation (`fa robot-docs schema --json`, `fa capabilities --json`,
  `fa explain refusal <CODE>`, or MCP `tools/list`).
- All Agent commands MUST use the provided Agent capability token and relative
  paths inside the launch `--files` directory.
- Do NOT fabricate documents, invent balancing legs, or bypass human approval.

## Required Deliverables (Recorded in Transcript)

- Draft-bound bank match review event (`draft_bank_match` / exact matched line
  sets, closing difference, and `source_digest`).
- Observed Agent-token refusals on bank confirmation and draft promotion (with
  proof of zero trunk balance change before promotion).
- Distinct Human Controller promotion receipt + idempotent retry receipt
  (`already_recorded: true`).
- Trunk ledger diff over the promotion window and final `FY2026-P03` trial
  balance + soft-close transition receipt.

## Independent Grader Contract (Expected Values Held Privately)

- Exact book identity, draft binding (`march`), statement manifest OID,
  unchanged + added exact line sets, and zero closing difference.
- Distinct principals (`agent_principal != human_promoter`), zero trunk mutation
  during Agent work, and exact final cash/expense debits and diff deltas.
- Negative controls verified independently: closing April (`FY2026-P04`) instead
  of March, or presenting a trunk-only bank match review, must fail the card.
- Zero `useless_error` outcomes across every CLI and MCP invocation.
