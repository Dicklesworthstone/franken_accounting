# What the accounting tests catch

Recorded on 2026-12-15 at `2d1c4887`. The [purpose map](../purpose-map.json)
covers 13 agent workflows. **Five have a demonstrated offline guard, up
from zero** under the same two-fault standard. Four of eleven critical
flows qualify offline. Supplying a signed case raises these counts to six
and five respectively. The starting score means the earlier suite lacked
this evidence. Several existing tests detected the same errors.

The critical gaps are real bank reconciliation, source-to-draft handoff,
posting into governed periods, historical corrections, CLI/MCP parity
and comparison with a completed engagement. Independent recipient
verification also needs external inputs. The web verifier has a separate
parity suite. None of those gaps can be closed by a high test count.

## Run and inspect

```sh
python3 -B scripts/python_tests.py --list
python3 -B scripts/python_tests.py --junit /path/to/new-report.xml
python3 -B -m unittest discover -s scripts/tests -p test_forensic_public_case.py -v
```

The `public-ledger-unit` step in `scripts/check.sh` runs the first-party
Python runner. It produces `public-ledger-unit.xml` in the gate log
directory. Use a fresh path. The runner discovers `test_*.py` in five
roots, starts up to four workers and collects the remaining results after
a failure. A missing suite root, empty module, import error, or incomplete
set of method outcomes fails the step. Use `--jobs 1` to reproduce an
ordering issue. Prefer this command over directory-wide discovery from
`scripts/tests`. Several modules prepend `scripts` to the import path,
where the planner shares a name with its test. The runner puts each test
directory first and the test imports the qualified product module.

| Python selection | Selected | Passed | Failed | Skipped | Wall time |
|---|---:|---:|---:|---:|---:|
| Previous nine groups, serial | 571 | 545 | 0 | 26 | 93.1 s |
| Expanded gate, offline | 842 | 803 | 0 | 39 | 57 s |
| Same selection with local case inputs | 842 | 831 | 0 | 11 | 54.4 s |

These are separate local runs. The serial baseline uses the original
selectors and a timing observer, with the two class skips expanded to
method names. Previously unittest reported 560 outcomes including 17
skips because two class setup skips stood for 11 methods. Summed method
time rose from 89.1 to 170.0 seconds. An offline run during other work
took 81.7 seconds. Machine load and concurrency preclude a speedup claim.
The three most expensive modules exercise Git candidate composition,
release dependencies and release checks. They consumed 110.9 seconds
of summed method time. Running these first in separate workers keeps
their negative controls in the gate. The five offline public case tests
consumed 3.6 seconds together.

Of 833 existing Python tests, 262 were outside the previous step.
Discovery now includes 76 dashboard contract tests, 72 case-fetch
tests, 65 additional public-data checks, 18 Oklahoma checks and 31
additional script tests. Nine checks were added. Independent qualified
module loading agreed with the runner on all 842 IDs. The skill's tier
check accounted for all 571 previous default IDs and all 833 original
IDs. [Ledger](../suite-ledger.json) records zero demotions and removals.
No removal is proposed. Input-dependent checks stay in the default
selection. The ledger schedules review of their prerequisites for
2027-01-15.

## Defects demonstrated

[Fault results](../evidence/python_workflows.json) retain the named
test, source hashes, repetitions and restoration checks. Each of the
twelve changes was made alone in an isolated copy of the Python
drivers. Each named test passed three clean runs, failed three runs
with the changed code reached, and passed again after restoration.
The receipt includes the exact before and after text for replay with
`sabotage_check.py`. Extract its input with
`jq '.breaks | map({id,file,claim,old,new,tests:(.tests|keys)})' evidence/python_workflows.json`.
Use disposable copies of the tested inputs outside the checkout.
The per-test command is `python3 -B -m unittest -v scripts.tests.test_forensic_public_case.PublicCase.METHOD`.
For the full Python step use `python3 -B scripts/python_tests.py --junit {junit}`.

| Flow | Faults detected |
|---|---|
| Intake | Remove paths from the manifest, drop the final observation |
| Oklahoma preparation | Reverse balanced amounts, shift source citations by one record |
| Source custody | Substitute another known exhibit, accept an unknown digest |
| Investigation | Reset the previous gap on a page boundary, reverse the sign of a negative gap |
| Recovery | Lose action-specific help, recommend the original misspelling |
| Signed recipient | Report the next sequence, substitute the citation for the entry ID |

We replayed each of the ten offline faults across all 842 selected
Python tests in an archive of the test inputs. Each fault reached the
changed code. The same tests failed as in an earlier run of the 79
tests in the five affected modules. Only the new tests detected the
missing file names and the lost sign. Both clean runs and the final
restored run passed 803 and skipped 39. Archives omit Git history,
so the conditional historical check in `test_release_work_graph.py`
runs only in the checkout. Native Rust tests were outside these trials.

The signed-package trials used the same 842 tests with originals and
the verifier enabled, leaving the two native book checks off. The two
clean runs and restored run each passed 829 with 13 skips. Two tests
caught the changed sequence. Only the new recipient test caught the
wrong entry ID. All twelve trials kept the same test IDs.

The Magnify control recomputes all 335 changes from 2,364 retained
observations and follows both sides of the March 1989 transfer. The
source account stays $34 below the printed balance. A transfer can
preserve an existing gap without appearing in a changes-only page.
Oklahoma covers 312 monthly agency records, including six zero rows.
The test reads all 306 nonzero legs and their source identities back
from 104 balanced groups.

## Input-dependent checks

Set the applicable variables before running the same gate. Keep
unpublished originals, books and trust inputs outside the checkout.
Use only a disposable test book.

- `FA_BLMIS_GLANTZ_PDF`, `FA_BLMIS_MAGNIFY_PDF` and
  `FA_BLMIS_MAGNIFY_ALT_PDFTOTEXT` enable the original-document checks
  with Poppler and the alternate extractor.
- `FA_FORENSIC_NATIVE=1` uses a built debug CLI. The snapshot test
  uses `FA_DASHBOARD_NATIVE_BOOK` and `FA_DASHBOARD_FA`.
- `FA_BLMIS_MAGNIFY_ADS` selects the signed export. Supply the original
  Magnify PDF, `FA_BLMIS_MAGNIFY_KEY` and
  `FA_BLMIS_MAGNIFY_CHECKPOINT` separately. The test uses
  `target/debug/fa-verify`. This run used the local fixture issuer's
  report for both pins. It demonstrates technical verification and
  refusal of changed inputs. Real reliance requires independent trust.
- The eleven remaining skips need all three tools described in the
  [external-oracle instructions](conformance/plaintext-external-oracle.md).
  No installation was performed.

## Other evidence and limits

The static scan found 9,458 test definitions before the changes,
including 8,578 Rust definitions. It flagged 255 for possible mock use.
The sole mocks-only label calls the actual import-preparation function
and checks that the native call omits an unrequested switch. Both
placeholder findings are deliberate bad inputs. A history scan over
3,639 commits flagged two frequently maintained files. None of these
signals established a safe removal.

The workspace planner identified 228 candidate Rust targets in 35
packages. All 403 test-bearing integration sources in six crates with
automatic discovery disabled were reachable from explicit targets.
The new check detects missing module declarations even when Cargo
listing and execution both omit the same source. In an isolated copy,
removing the kiting module declaration and setting `test = false` on
the bank target each failed twice. The check passed before and after
both changes. It cannot prove conditional compilation or test execution.
The two extremal cases, timing harness and high-volume bank benchmark
remain explicitly ignored in ordinary Rust runs.

The web command `cd web && bun run test` passed four checks with the
existing WASM and native artifacts. Separate regression scripts checked
all 410 retained changes, all three original PDFs and 56 verifier
discovery inputs. The Glantz draft exercise rehearsed 74 entries in
ten groups with unchanged trunk totals. These scripts require specific
binaries or originals, or collect comparative navigation measurements.
Their results are separate from the default Python totals.

### Native executable identity

The pre-existing Mac `target/debug/fa` (SHA-256 prefix `a3a9b4ad139b`)
failed all 18 orientation and 13 pipe probes. The input-enabled Python
run and separate Glantz exercise used this older build. The four web
checks used pre-existing artifacts as well.

The RCH build at `2d1c4887` produced Linux CLI SHA-256
`15eb9387094cb8272d30469976a1bc76b306fb74522a934a8f95f410083823ed`.
The compiler exited 0. The wrapper exited 102 on cross-platform
artifact transfer (RCH-E327), leaving the Mac executable unchanged.
Running on the build worker passed 18/18 orientation, 13/13 pipe and
15/15 discovery probes. The ten forensic book tests passed there with
`FA_FORENSIC_NATIVE=1`, including the issued-token draft round trip.
That test uses a constructed journal. The current Mac build remains
unverified.
