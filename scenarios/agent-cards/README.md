# Fresh-Context Agent Scenario Cards (Plan §15.6, Gate G3.2 / `fa-y6eu`)

This directory holds the six canonical workflow cards for fresh-context simulated
agent sessions covering every §15.6 reader role:

| # | Card | Role | Core Acceptance Focus |
|---|---|---|---|
| 01 | [01-agent-month-close.md](01-agent-month-close.md) | March Agent & Human Controller | Draft-bound CAMT.053 review, agent refusal on trunk confirm/promote, distinct human promotion, ledger diff, period soft-close |
| 02 | [02-cpa-fiscal-audit.md](02-cpa-fiscal-audit.md) | CPA Fiscal Engagement | Off-calendar fiscal year (`FY2025`), pinned `known_at` ceiling, JET + Benford + seeded MUS replay after HEAD moves |
| 03 | [03-fdic-part370-examiner.md](03-fdic-part370-examiner.md) | FDIC Part 370 Examiner | Deposit ownership/capacity export at explicit effective date & `known_at`, independent file verification, positive empty-book vs populated separation |
| 04 | [04-receiver-trustee-takeover.md](04-receiver-trustee-takeover.md) | Receiver / Trustee | Pre-appointment hold & pinned appointment certificate, isolated estate branch posting, zero contamination of pre-appointment history |
| 05 | [05-litigation-but-for-damages.md](05-litigation-but-for-damages.md) | Litigation Expert | Counterfactual `Scenario` branch, `privileged-v2` production with `conditional-arithmetic` claim, offline `fa-verify` without book keys, zero sentinel leakage |
| 06 | [06-forensic-investigator-trace.md](06-forensic-investigator-trace.md) | Forensic Investigator | Party-scoped continuing legal hold, external `investigator` token workpaper, exact `BankLine`/leg/subject citations, durable `AccessEvent` trail, non-accusatory framing |

## Strict Fresh-Context & Anti-Coaching Contract

Every scored run MUST satisfy all six rules (machine-checked by
`fa-cli::reader_cards::fresh_grader_rejects_coaching_and_useless_fix` and
`scripts/agent_campaign_grade.py`):

1. **In-tool discovery only.** Fresh agent sessions receive ONLY the card text,
   their issued capability token (and `--files` root where applicable), and
   in-tool discovery (`fa robot-docs schema --json`, `fa capabilities --json`,
   `fa explain refusal <CODE>`, or MCP `tools/list` / `resources/list`).
   Repository source code, tests, and private expectation files are NEVER
   supplied to the agent.
2. **No coaching or prefilled transcripts.** Private hints, producer-selected
   answers, out-of-band assistance, or prefilled tool transcripts invalidate the
   run (`FAIL`).
3. **Private independent expectations.** Expected subjects, totals, coordinates,
   and digests are held privately by the grader and compared against independent
   recomputation/verification (`fa-verify` offline where applicable), never
   trusted from producer-supplied summaries.
4. **Honest surface accounting.** Required surfaces (`cli`, `hosted_mcp`,
   `embedded`) must each have an observed transcript bound to the exact
   candidate `tree_sha` and `binary_sha256`. Any missing role, missing
   transcript, or unrun surface yields `UNRUN` (exit 2) — never `PASS`.
5. **Refusals never count as positive coverage.** An expected safety/policy
   refusal is scored as a refusal check only, never as positive completion.
6. **Zero `useless_error` bar.** Every non-zero refusal or error in a transcript
   is graded:
   - **Useful refusal:** names a registered refusal code (or usage error) and an
     actionable `fix` pointing to a registered `fa` command/flag that teaches
     the next valid step.
   - **`useless_error`:** empty fix, unregistered command/flag, internal panic,
     or unactionable failure. Any `useless_error` fails the candidate run and
     must be pinned as an isolated regression test before re-running.
