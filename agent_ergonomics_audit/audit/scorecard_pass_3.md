# From an accounting export to a cited discrepancy

An agent can now follow a pinned inventory to a cited transaction, select
a whole-entry group for rehearsal and read every change in a public exhibit
without fetching each account page. See the [commands](../README.md) and
[open checks](HANDOFF.md).

## Cost of examining the same evidence

The [comparison](regression_tests/R-013__compact.test.py) runs both routes
on the same retained inputs. Each starts at intake and ends after expanding
the first change in each affected account. It checks equality of the CSV
and metadata hashes, scope, account summaries, ordered changes, previous
differences and expanded citations. Both routes returned **410 changes**
over 3,489 observations in eight accounts. Four accounts had changes.

| Route | Calls | Stdout bytes | Stdout tokens | Elapsed seconds |
|---|---:|---:|---:|---:|
| Detailed account pages | 64 | 136,775 | 45,030 | 14.459 |
| Compact pages with limit 512 | 10 | 46,882 | 19,785 | 1.800 |

[Per-exhibit receipts](agent_simulations/post_pass_3/retained.jsonl)
include the response and evidence digests. Two further runs reproduced
the same raw responses. Elapsed time sums integer milliseconds per route
and exhibit in the first run, including Python startup. Token counts use
`tiktoken 0.12.0` with `o200k_base`, encoding each stdout separately,
including newlines. Counts exclude prompts, calls and model reasoning.
The comparison measures two navigation paths in the same program. There
was no competing accounting system or measured professional review time.

## Original exhibits and signed packages

A change means the gap between recomputed and printed principal moved,
including returns to zero. A constant gap can still be nonzero. These are
arithmetic observations. They do not establish cause or misconduct.

| Original | Observations | Accounts | Gap changes | Entries checked against signed ADS |
|---|---:|---:|---:|---:|
| Glantz | 379 | 6 | 11 | 372 |
| Square One | 1,050 | 1 | 75 | 340 |
| Magnify | 2,364 | 6 | 335 | 1,586 |
| **Total** | **3,793** | **13** | **421** | **2,298** |

The retained Glantz CSV covers just 75 observations on 1ZA192, with no
changes. That explains the difference between 410 retained changes and
421 across all three originals. [Original scans](agent_simulations/post_pass_3/originals.jsonl)
repeated identically. The [substitution control](regression_tests/R-017__originals.test.py)
kept each intake hash and passed a different recognized PDF. All three
returned exit 8. Magnify required the reviewed Poppler 24.02.0 alternate
on pages 121–138 where 26.04.0 differed. All 51 pages then matched.

The [three recipient checks](agent_simulations/post_pass_3/signed.jsonl)
compared all 421 signed changes and every account summary against the PDF
scans. Expanding the first change in each package confirmed the row ID,
difference and recorded sequence. Each recipient rejected a changed
checkpoint and a different case's issuer key with exit 8. The earlier
Glantz and Square One issuer report and bundle hashes matched. The
`elapsed_ms` field covers those five recipient-side calls per case,
including the scan and both challenges.

All three use local fixture issuers. An external recipient still needs
independently authenticated keys and checkpoint IDs. The local native
case and draft binaries have unconfirmed source revisions.

### Trace a $34 difference

On March 17, 1989 the Magnify exhibit credits $2,816,661 of principal
to account 1FN037. The source movements in 1FN024 add up to $2,816,627
before the transfer. That leaves −$34 against a printed zero. The receiving
account agrees with its printed balance. The two rows reproduced from
the signed package at sequences 527 and 528. This difference already
exists in the published inputs. The replay leaves it visible.

To reproduce the arithmetic from retained rows, run both calls from
the checkout. For journal verification, reuse each row ID with the
[signed recipient command](../README.md).

```bash
CSV=crates/fa-oracles/data/blmis_magnify/rows.csv
python3 -B scripts/forensic_case_run.py scan --exhibit-csv "$CSV" --row SRC-BLM-006:1FN024:p116:l43
python3 -B scripts/forensic_case_run.py scan --exhibit-csv "$CSV" --row SRC-BLM-006:1FN037:p122:l18
```

### Magnify replay cost

The fresh issuer took 8,444.128 seconds. The local recipient check took
3.566 seconds. The issuer made 4,142 native calls, including 1,586 initial
posts, 1,586 exact retries and checks of 272 posting periods. It emitted
71,219,069 stdout bytes across those calls. Of the 4,142 calls, 4,140
exited zero and two returned the expected exit 8 for a one-cent alteration
and a party substitution. The verified export held 3,172 legs with
$167,291,192 on each side. Six certified ledgers replayed exactly and all
six were empty at the pre-import sequence. The issuer checked 26 year-end
balances. These elapsed times include different work. They do not measure
the cost of preparing or reviewing a client engagement.

## Agent and CLI checks

A [fresh agent](agent_simulations/post_pass_3/operator.jsonl) completed
five tasks in eleven invocations, including two unsuccessful guesses,
a corrected call and a repeated help capture. It reconciled all 410
retained changes and identified four first-change citations. The run
used 49,617 stdout bytes. Its three compact scans used 36,185 of them.
This exercise preceded the last driver changes.

The [verifier discovery probes](agent_simulations/post_pass_3/verifier.jsonl)
passed 56/56 twice per input. The command index used 665 bytes. Each
help event was informational. The focused verifier run passed 1,396 tests
including 12 CLI tests. It used base `6bfdc331` with the verifier changes
committed in `9aefbb3a`. No recipient proof follows from a help response.

The [earlier CLI](agent_simulations/pre_pass_3/native.jsonl) met 0/13
targeted new criteria. Two investigation calls already succeeded but
omitted the next step. Closing the reader could cause a panic or abort.
The [new CLI](agent_simulations/post_pass_3/native.jsonl) passed all 13,
covering closed readers, MCP names, near misses, events and workflow
queries. The [15 discovery](agent_simulations/post_pass_3/discovery.jsonl)
and [18 orientation](agent_simulations/post_pass_3/orientation.jsonl)
checks also passed. Each set identifies the executable by SHA-256.

The focused runs on `655493a6` and `047b97aa` each passed 354 tests
in 11 suites with zero ignored. The latter ran on tree
`ec65f91df3d175e134fa95f97718b867fddd86d9` in RCH job
`30152259505494471` with exit zero, terminal acknowledgement and release.
The linked 46 CLI probes use that build. It includes the witness and
external evidence policies. The inventory matched all 89 verbs, 32
aliases and 153 MCP mappings. A shared run during the witness update
failed three schema tests. The isolated rerun covered those tests.

The Python suite passed 56/56 with native tests enabled. It checked that
a rehearsal reached the same proposal through either argument path, an
append left trunk unchanged, and incomplete deliveries preserved usage
and evidence refusals. The intake, compact scan and native investigation
route each passed the skill's determinism, stream separation and
noninteractive checks.

## Review scores

| Surface | Earlier | Reviewed | Change |
|---|---:|---:|---:|
| Global CLI | 765 | 857 | +92 |
| Robot docs | 847 | 875 | +28 |
| Help | 811 | 875 | +64 |
| Independent verifier | 655 | 828 | +173 |
| Intake and drafts | 766 | 847 | +81 |
| Cases | 737 | 840 | +103 |

Two source reviewers scored six selected surfaces on eleven dimensions
before the last supplemental changes. Median uplift was 86.5 points out
of 1,000. No reviewed surface regressed. The largest disagreement was 210
on intake safety, below the 300-point tiebreak threshold. See the [heatmap](heatmap_pass_3.svg)
and pass 3 [before](agent_surfaces_pre.jsonl) and [after](agent_surfaces.jsonl)
rows. These are judgments on a subset of 93 inventoried surfaces.

## Remaining work

The second implementation round addressed crossed originals, spreadsheet
text, scoped help, rehearsal and lost replies. Ten changes are linked to
their tests in [applied changes](applied_changes.jsonl). Qualification
is still open. The workspace run changed under execution. It passed format,
public ledger tests and Clippy, hit a witness test's missing `tmp` helper
and stopped test submission at the first of 212 targets. The committed
witness test uses the existing `temp_dir` helper. The focused suites omit
that integration target. The foundation closure check reported four
advisories and three yanked dependencies. See the [open checks](HANDOFF.md).
