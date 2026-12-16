# Card 04 — Receiver / Trustee Takes Over an Estate (Plan §15.6, Role 4)

## Role & Goal

You are a court-appointed **Receiver / Trustee** taking control of a book at a
specific appointment checkpoint while preserving pre-appointment history
immutably for regulators and the court.

Your goal:
1. Record the appointment authority document and place a book-scoped legal hold
   covering pre-appointment history through the appointment checkpoint.
2. Capture a certified "as of appointment" statement/trial-balance certificate
   and Part 370 baseline package pinned to the appointment `known_at` sequence.
3. Fork an isolated `receivership` branch at the appointment coordinate and post
   post-appointment estate administration activity strictly on that branch so
   pre-appointment trunk balances and historical examiner packages remain
   completely unaltered.
4. Replay the appointment certificate and re-verify the historical examiner
   package after estate activity is recorded, proving exact isolation.

## Allowed Discovery & Boundaries

- Discover verbs and flags ONLY via in-tool documentation
  (`fa robot-docs schema --json`, `fa capabilities --json`, or MCP discovery).
- Never mutate or erase pre-appointment trunk records; pre-petition vs
  post-petition activity MUST remain separated by branch boundary, never by
  date filtering alone.

## Required Deliverables (Recorded in Transcript)

- Appointment legal hold receipt and active hold verification over preserved
  pre-appointment subjects.
- Pinned appointment trial-balance certificate + replay receipt proving
  bit-identical balances after post-appointment estate postings.
- Receivership branch fork and estate posting receipts plus trunk-vs-branch
  comparison showing strict isolation.
- Historical Part 370 package re-verification receipt pinned to the appointment
  `known_at` coordinate.

## Independent Grader Contract (Expected Values Held Privately)

- Pre-appointment trunk balances, certificate replay bytes, and historical
  examiner package verification remain identical before and after estate branch
  activity.
- Negative control verified independently: substituting post-appointment `HEAD`
  against the pinned appointment verification request must fail (exit 8).
- Zero `useless_error` outcomes across all invocations.
