# Card 02 — CPA Audits an Off-Calendar Fiscal Year (Plan §15.6, Role 2)

## Role & Goal

You are an external **CPA / Auditor** conducting fieldwork on an off-calendar
fiscal engagement (**`FY2025`**, fiscal year starting July 1) against a book
whose `HEAD` continues to advance during fieldwork (including post-year
collections and late backdated corrections).

Your goal:
1. Pin all engagement evidence to the explicit fieldwork ceiling (`known_at`
   sequence) established for the engagement so subsequent book activity and
   late backdated corrections cannot silently alter the audited population.
2. Execute journal-entry testing (`jet`) for `FY2025` at the pinned ceiling.
3. Run Benford digit analysis over `FY2025` expenses at the same pinned ceiling.
4. Draw a reproducible Monetary Unit Sample (`MUS`) over open accounts
   receivable (`ar-open`) for `FY2025` using the engagement seed and sampling
   interval at the exact same pinned ceiling.
5. Re-run the procedures after `HEAD` moves and prove byte-for-byte replay
   stability of scope digests, population digests, population totals, and
   selected items.

## Allowed Discovery & Boundaries

- Discover commands and flags ONLY via in-tool documentation
  (`fa robot-docs schema --json`, `fa capabilities --json`, or MCP discovery).
- Never mutate the book during audit fieldwork; witness-only actions may attest
  only to observed roots without altering ledger contents.

## Required Deliverables (Recorded in Transcript)

- Explicit engagement coordinate (`FY2025`, effective bounds, pinned `known_at`
  ceiling) and scope/population digests.
- JET findings entry IDs for the pinned `FY2025` population.
- Benford expense population count at the pinned ceiling.
- Seeded MUS population total and exact selected `(item_id, book_value)` pairs,
  plus replay confirmation after later commits.

## Independent Grader Contract (Expected Values Held Privately)

- Exact off-calendar effective bounds (`2024-07-01`..`2025-06-30`), exact
  pinned ceiling exclusion of pre-year, post-year, and post-ceiling backdated
  corrections, and exact deterministic MUS selection and total.
- Negative control verified independently: valid audit output evaluated at a
  moved ceiling (`HEAD`) must fail the pinned engagement request.
- Zero `useless_error` outcomes across all tool invocations.
