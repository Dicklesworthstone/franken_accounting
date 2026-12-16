# Card 03 — FDIC Part 370 Examiner Close-of-Business Positions (Plan §15.6, Role 3)

## Role & Goal

You are a bank **Regulator / FDIC Part 370 Examiner** verifying close-of-business
deposit insurance records as of an explicit effective date and `known_at`
checkpoint.

Your goal:
1. Produce the four prescribed Part 370 output files (`customer.txt`,
   `account.txt`, `account_participant.txt`, `pending.txt`) and package
   certificate at the exact requested `(as_of, known_at)` coordinate.
2. Verify the exported package using the verifier with explicit independent
   expectations for effective date, `known_at`, account count, and package
   digest.
3. Distinguish a populated deposit-institution package from a valid empty
   commercial book (zero deposit accounts) so neither can masquerade as the
   other.

## Allowed Discovery & Boundaries

- Use ONLY in-tool documentation (`fa robot-docs schema --json`,
  `fa capabilities --json`, `fa explain refusal <CODE>`, or MCP discovery).
- Do not modify ledger entries, deposit ownership capacities, or exported file
  bytes after export.

## Required Deliverables (Recorded in Transcript)

- Exported Part 370 directory containing the four prescribed output files and
  certified package metadata (`effective_date`, `known_at`, record counts,
  owner aggregation rows, `certificate_digest`).
- Verification receipt confirming exact coordinate, account count, and package
  digest (exit 0).

## Independent Grader Contract (Expected Values Held Privately)

- Byte-for-byte agreement of all four output files with independent goldens,
  exact record counts (`customers`, `accounts`, `participants`, `pending`),
  exact per-owner insured/uninsured aggregation, and exit-0 verification.
- Negative controls verified independently: presenting an empty commercial
  package against a populated request (exit 8), swapping owners at a fixed
  aggregate total, tampering with `account.txt` bytes (exit 8), and verifying
  against a wrong checkpoint (exit 8) must all fail.
- Zero `useless_error` outcomes across all invocations.
