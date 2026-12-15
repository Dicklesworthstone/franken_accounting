# What an agent can establish per call

## Discovery and recovery

The [same 15 probes](regression_tests/discovery.py) ran twice per case without
a book or credentials. Each checks exit, event, payload size, useful next step
and stable output. The [earlier build](agent_simulations/pre_pass_1/discovery.jsonl)
already included a selector guard. It met 1 of 15 new criteria. The
[candidate](agent_simulations/post_pass_1/discovery.jsonl) met 15 of 15.
These probes target specific failure modes. They are neither a random sample
nor a product-wide success rate.

| Request | Earlier stdout bytes | Candidate stdout bytes |
|---|---:|---:|
| `fa --help --json` | 299,393 | 6,128 |
| `fa help explain entry --json` | 3,935 | 358 |
| `fa explain entry --help --json` | 3,935 | 358 |

The [inventory](surface_inventory.jsonl) groups the global interface, 89 verbs,
151 MCP tool mappings and two local workflows. The verb registry resolves the
workspace discovery script's false negatives and duplicate help-text guesses.
Five selected surfaces received two rubric reviews. Each reviewer had implemented
a portion of the pass. Treat the scores as engineering judgment. The CLI probes,
native tests and public evidence carry the observable results.

| Surface | Before / 1,000 | After / 1,000 | Change |
|---|---:|---:|---:|
| Help | 627 | 874 | +247 |
| Robot docs | 650 | 870 | +220 |
| Explain | 627 | 820 | +193 |
| Intake and rehearsal | — | 768 | New |
| Case driver | — | 737 | New |

The median increase was 220 across three comparable surfaces. Scores use
floored dimension medians and an unweighted mean. The two initial views of
historical explain determinism differed by 320. A third reviewer confirmed
the old `entry` path ignored the selector on incoming corrections. The three
scores of 850, 530 and 500 yield 530. Initial safety also had a 225-point
disagreement. No weighted surface score fell. Remaining limitations include
prose inside the robot docs payload and historical evidence custody. Pagination
bounds returned legs, while the kernel still computes the complete explanation.

## Reproducing two trustee exhibits

| Measure | Glantz | Square One |
|---|---:|---:|
| Dated observations | 379 | 1,050 |
| Journal entries / legs | 372 / 744 | 340 / 680 |
| Issuer native calls | 1,305 | 986 |
| Issuer wall seconds | 693.927 | 467.545 |
| Native recipient checks | 3,330 | 3,240 |
| Compact verify wall milliseconds, single sample | 719 | 602 |
| Full → compact stdout bytes | 6,536 → 2,001 | 17,339 → 1,223 |
| Full → compact output tokens | 2,466 → 658 | 6,576 → 427 |

One compact verify invocation per case retained all seven account closing
differences at the same ADS bundle, selection, checkpoint and source hashes.
Combined results cost 1,085 output tokens versus 9,042 for the full detail,
or 6.45 versus 0.77 closing comparisons per thousand output tokens.
These counts cover stdout including its newline, measured with
`tiktoken 0.12.0` and `o200k_base` outside the project. They exclude input,
reasoning, follow-up details and setup. Verification work still runs. Concurrent
issuer timings include fixture preparation, retries and checks. They supply
no incumbent comparison or estimate of reviewer labor saved.

Glantz retained a +$9 closing difference and an intermediate $1 discrepancy
that cleared. Square One retained −$3. An independently issued second Square
One book gave the same account results under another checkpoint. Each case
rejected a one-cent alteration, changed party, wrong checkpoint and foreign
signing key. Each compact output repeated byte-for-byte. These are differences
between computed and printed principal under the stated transfer assumptions.

[Case measurements](case_measurements.jsonl) record source, package, checkpoint
and response hashes. Issuers used frozen macOS debug binaries with unknown
source revisions. SHA-256 for `fa` was
`a3a9b4ad139b7b2740f6115fdf4fd3a1d5de906043b716e1c065e9e30f824b28`,
and `fa-verify` was
`f95d456d156d75dd9aada39cc64622d343af5edfc6021b420e3b76ec5747c4ac`.
The separate recipient consumed pins from outside each package under local
fixture authority. An external signer, a completed client engagement and
latest-source qualification remain unproven.

## From a public PDF to an Agent draft

The [draft receipts](agent_simulations/post_pass_1/public_draft.jsonl) came
from the same frozen native build. These exercises used fresh local analysis
books with fixture reviewers and issued Agent tokens. The retained posting
document is the normalized analysis CSV. The exhibit, source row references,
extraction commitments and normalization remain available separately.

- Glantz Exhibit B-2 supplied 75 observations and 74 monetary entries. One
  atomic append needed 74,264 bytes against a 65,536-byte extension limit.
  A 32-entry append needed 36,938 stored bytes against a 16,384-byte row
  limit. Both refusals left zero intents. Explicit groups of up to eight
  complete entries fit. Ten separately rehearsed groups matched all three
  closing balances with zero gross activity on trunk. Setup took 23.171 s.
  Inventory, rehearsal, append and balance checks took another 14.155 s.
- Magnify supplied 2,364 observations. Poppler 26.04.0 differed on pages
  121–138. The 24.02.0 alternate reproduced those 18 pages. Every reviewed
  page and the combined layout, rows and metadata commitments matched.
  A single 268.21 s rehearsal of 1,586 monetary entries produced
  $167,291,192 in each column. Only the first eight were appended in a
  draft. The draft matched $3,133,699 of cash with the opposite principal
  movement. Trunk remained empty. This was a draft exercise, separate from
  the two signed recipient runs above.

## Regression scope and remaining work

The focused CLI and MCP run passed 313 tests across nine targets. All 26
initial forensic tests ran locally and with the Linux candidate. The final
local run passed 27, adding explicit entry boundaries and a crossed-proposal
check. The workspace gate encountered remote admission refusals. The separate
dependency closure check failed with four advisories and three yanked crates
at the existing pins. See the [checklist](HANDOFF.md)
for pending qualification and the [playbook](../README.md) to reproduce the calls.

The first discovery changes left the cost of exploring long ledgers unresolved.
A second round added pinned contribution pages, source inventory cursors, exact
file selection, analysis draft rehearsal and consistent failure events. The
real data exercise prompted explicit, independently selectable entry groups.
Three substantive commits group the changes by shared contracts. The audit covers the
five workflows above. The full repository verdict remains open.
