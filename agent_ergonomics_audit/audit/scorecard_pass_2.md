# Finding the next command and its evidence

The compact inventory returned **3,032 bytes**. The full inventory returned
**61,950 bytes** on the same build. The compact call lists names and exits
and leaves operation details for the next lookup. A direct lookup of
`fa_read_explain_balance` returned the CLI route and MCP metadata in 1,772 bytes.

## Native checks

The [earlier build](agent_simulations/pre_pass_2/orientation.jsonl) satisfied
0 of the [18 targeted criteria](regression_tests/R-004__orientation.test.py).
The [new build](agent_simulations/post_pass_2/orientation.jsonl) satisfied all 18,
including repeated stdout, exit, shape and size checks. Some earlier commands
already succeeded but lacked the new fields. The [original 15 probes](agent_simulations/post_pass_2/discovery.jsonl)
also passed. This is targeted regression coverage. There is no CLI-wide success
rate or throughput claim.

The focused Rust invocation passed 301 tests in nine suites including the event
inventory, robot schema and parity across 151 registered MCP tools. Its source
was overlay tree `8eb4511a5fc7783d239c726702e54e925b532f38` on `5daa0727`.
The later discovery probes used the workspace build identified by SHA-256
in each receipt. The 43 Python tests included a draft rehearsal, append and
trunk comparison against an existing local debug binary. This local test
does not establish the revision of that binary. No workspace verdict is implied.

## Retained exhibit navigation

The [measurement](agent_simulations/post_pass_2/retained_pages.jsonl) starts
from each original repository CSV at `ef57429f`, runs the returned scan,
follows every account page with changes and expands the first changed row in
each affected account. The flat Glantz account also gets one page. Each row
expansion matched the cited ID and difference. Every change ID was unique
within its exhibit. Durations sum elapsed whole milliseconds per subprocess
in one run, including Python startup. Bytes count stdout including newlines.

| Retained scope | Observations | Affected accounts | Unique changes | Pages | CLI calls | Bytes | ms |
|---|---:|---:|---:|---:|---:|---:|---:|
| Glantz B-2 only | 75 | 0/1 | 0 | 1 | 3 | 3,309 | 340 |
| Square One | 1,050 | 1/1 | 75 | 10 | 13 | 25,448 | 1,481 |
| Magnify | 2,364 | 3/6 | 335 | 43 | 48 | 106,690 | 7,886 |

Changes measure movement in computed principal minus printed balance.
They include returns to zero. They establish neither misconduct nor the cause
of a difference. No original PDF, signed book or external trust was verified
by this CSV run. The [playbook](../README.md) separates these workflows.

## Fresh agents

The [first agent](agent_simulations/post_pass_2/fresh_operator.jsonl)
completed five discovery and recovery tasks in eight calls. Each of three
errors took one follow-up. That run exposed an unresolved 75-row CSV.
After connecting the pinned readers, a [second agent](agent_simulations/post_pass_2/fresh_exhibits.jsonl)
completed five exhibit tasks in nine calls. The second agent summed the
per-account changes manually. The final pass added and tested aggregate
counts. The tasks differ and the call totals are not comparable. Transcripts
substitute `<checkout>` and `<python3>` for local paths.

## Review scores

| Surface | Earlier | Reviewed | Change |
|---|---:|---:|---:|
| Capabilities | 691 | 826 | +135 |
| Robot docs | 821 | 876 | +55 |
| Help | 818 | 850 | +32 |
| Triage | 721 | 816 | +95 |
| Intake and drafts | 694 | 789 | +95 |
| Cases | 666 | 772 | +106 |

Median change was +95 across six selected surfaces. These are judgments
on a 1,000-point rubric, separate from the executable probes. Two reviewers
scored eleven dimensions. One contributed intake code. A third reviewed
the high-spread cells for safety and intent. Each dimension takes the
integer median, rounded down, then each surface takes the rounded mean.
The scores predate the additional retained-CSV work. See the
[heatmap](heatmap_pass_2.svg) and the pass 2 rows in
[before](agent_surfaces_pre.jsonl) and [after](agent_surfaces.jsonl).

## Remaining work

The additional review round connected the exhibit readers, opened whole-entry
navigation from inventory and fixed native envelope and action-order errors.
Eight recommendations share two implementation commits so the registry and its
consumers, and the cooperating file drivers, each change together.
See the [open checks](HANDOFF.md) before using these results for qualification.
