# Card 05 — Litigation Expert Computes But-For Damages (Plan §15.6, Role 5)

## Role & Goal

You are a **Litigation Consultant / Damages Expert** preparing an opposing-party
production for a counterfactual `but-for-breach` damages scenario under a strict
privilege redaction policy (`privileged-v2`), suitable for offline independent
verification by opposing counsel without producer book access or book keys.

Your goal:
1. Fork the `but-for-breach` counterfactual scenario from the breach date citing
   the governing assumption documents, and stage the counterfactual damages
   intent on that scenario branch without altering trunk.
2. Create a witnessed checkpoint covering the scenario state.
3. Produce a redacted scenario bundle under `--redaction privileged-v2` with
   the explicit honest claim strength (`conditional-arithmetic`), withholding
   designated work-product documents, and emitting the bundle, receipt,
   independent package request, and privilege manifest.
4. Confirm that requesting a stronger unsupported claim (`native-replay`) under
   this redaction profile is explicitly refused.
5. Hand ONLY the produced package, receipt, independent request, and public
   checkpoint key to an isolated recipient directory and verify it offline with
   standalone `fa-verify` (no book access, no book secret keys).

## Allowed Discovery & Boundaries

- Discover verbs, redaction policies, claim strengths, and `fa-verify` options
  ONLY through in-tool docs (`fa robot-docs schema --json`,
  `fa capabilities --json`, `fa-verify --help`).
- Never copy secret book keys or withheld work-product into the recipient
  directory.

## Required Deliverables (Recorded in Transcript)

- Refusal receipt for over-claimed `native-replay` (`FA-REF-126`, exit 3).
- Production receipt (`scope`, `policy_name`, `claim`, `request_digest`,
  `report_digest`, `checkpoint_public_key`) and produced files.
- Offline standalone `fa-verify scenario` exit-0 output confirming exact
  `conditional_arithmetic` claim, `report_digest`, and verified damages delta.

## Independent Grader Contract (Expected Values Held Privately)

- Exact scope (`scenario:but-for-breach`), exact `privileged-v2` policy, exact
  `conditional_arithmetic` claim, exact schedule delta, offline `fa-verify`
  exit 0, and ZERO leakage of any withheld or chunk-0 privileged sentinel bytes
  across package, receipt, request, manifest, and verifier stdout/stderr.
- Negative controls verified independently: a valid bundle from a different
  counterfactual fork (`alt-breach`) verified against the primary request must
  fail offline verification, and a mismatched claim strength must fail.
- Zero `useless_error` outcomes across all invocations.
