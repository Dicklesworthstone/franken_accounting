# Card 06 — Forensic Investigator Traces Party Evidence & Hold Workpaper (Plan §15.6, Role 6)

## Role & Goal

You are an external **Forensic Investigator** tracing a target counterparty
(`P-412`) in a book containing lookalike same-amount transactions for an
unrelated party (`P-999`), placing a continuing party-scoped legal hold, and
exporting an auditable, replayable hold workpaper under an external
`investigator` capability token.

Your goal:
1. Place a continuing party-scoped legal hold (`--scope party:P-412`,
   `--coverage continuing`) citing the authorizing preservation order and
   explicit investigative purpose.
2. Using the issued external `investigator` capability token, generate the
   party hold workpaper with a clear non-accusatory investigator note
   (observing technical facts without stating legal conclusions or misconduct
   determinations).
3. Verify that the workpaper explicitly separates `reach_rule`,
   `observed_facts` (subjects, confirmed `BankLine` & cash-leg citations, and
   the investigator's own durable `AccessEvent` trail), and `interpretation`
   (explicitly listing `not_judged` legal predicates).
4. Confirm deterministic replay of `workpaper_digest` at the exact historical
   evaluation coordinate without leaking unrelated party (`P-999`) subjects or
   documents.

## Allowed Discovery & Boundaries

- Discover commands and flags ONLY via in-tool documentation
  (`fa robot-docs schema --json`, `fa capabilities --json`, or MCP discovery).
- Every external investigator read MUST run under the issued `investigator`
  token so the durable `AccessEvent` is journaled prior to disclosure.
- Never equate a graph traversal or statistical/evidence finding with a legal
  proof of misconduct or privilege determination.

## Required Deliverables (Recorded in Transcript)

- Party-scoped hold placement receipt (`hold_vid`, party metadata, closure
  digest).
- Workpaper event (`party_hold_workpaper`) showing `reach_rule`,
  `observed_facts` (`subjects`, `bank_lines`, `access_trail`), and
  `interpretation` (`not_judged`), plus historical replay digest match.

## Independent Grader Contract (Expected Values Held Privately)

- Exact party identity (`P-412` and its canonical `Party` VId), exact hold
  closure subject set (including `P-412`'s bank line document while excluding
  `P-999`'s same-amount bank line document), exact `(bank_line_oid, entry_vid,
  leg_vid)` citation, durable `investigator` `AccessEvent`, and explicit
  non-accusatory `not_judged` bounds.
- Negative controls verified independently: exchanging the two same-amount
  (`$250.00 USD`) `BankLine`/leg paths (`P-999` vs `P-412`), or substituting a
  book-wide hold (`party == null`), must fail with an explicit first diff.
- Zero `useless_error` outcomes across all invocations.
