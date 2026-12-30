# franken_accounting

<div align="center">

[![License: MIT + Rider](https://img.shields.io/badge/License-MIT_+_OpenAI/Anthropic_Rider-blue.svg)](./LICENSE)
[![Rust Edition](https://img.shields.io/badge/Rust-2024_Edition-orange.svg)](https://doc.rust-lang.org/edition-guide/rust-2024/)
[![toolchain: nightly](https://img.shields.io/badge/toolchain-nightly-purple.svg)](./rust-toolchain.toml)
[![unsafe: forbidden](https://img.shields.io/badge/unsafe-forbidden-success.svg)](https://github.com/rust-secure-code/safety-dance/)
[![substrate: FrankenGraphDB](https://img.shields.io/badge/substrate-FrankenGraphDB-teal.svg)](https://github.com/Dicklesworthstone/frankengraphdb)
[![deps: closed universe](https://img.shields.io/badge/deps-closed_universe-black.svg)](./COMPREHENSIVE_PLAN_FOR_THE_DESIGN_OF_FRANKENACCOUNTING.md)

**A universal, evidence-native, double-entry accounting system of record in memory-safe Rust, built on FrankenGraphDB. The journal is the database: every balance is a certified fold over an immutable, bitemporal entry stream; every entry carries its evidence; every correction is lineage, never an edit; every report replays byte-for-byte; every proof verifies offline (FA-INV-14). Built for CPAs, regulators, litigators, forensic investigators — and for AI agents as the operators.**

</div>

> <!-- fa-verified-status -->Verified at 46e48c36102d (2026-11-23): RED

> Formatting and all-target compilation passed Tier 0 on this tree. The full gate
> passed formatting and the public-ledger tests before its run was stopped during
> remote compilation to qualify the combined changes. With the public FastMCP 0.12
> backport pinned, the dependency audit and all 128 MCP tests passed at `68bae145`.
> On the FrankenGraphDB `1f854205` backport, the forensic procedure used one
> registered read at both 1,000 and 10,000 entries. The vertex scan still grew
> from 4,174 to 40,473 rows. [Operation counts and reproducible assertion](docs/NEGATIVE_EVIDENCE.md#2026-11-23--warm-checkpoint-reads-grew-with-the-number-of-predecessors).

> **Status (2026-11-23): implementation in progress.**
> The Rust workspace includes the embedded library, persistent CLI, book writer-lease daemon and registered MCP tools, exact money and calendar primitives, G0 constitutional registries and `tools/registry-check`, chart installation (with embedded chart templates), period transitions, posting and reasoned reversal, register folds and their verify targets (`fa verify book` runs every one of them), and an independent arithmetic and state-machine oracle. Trial balances support stock balances, period activity, civil-date cutoffs, and historical commit-sequence or retained-instant snapshots. Trial balances, balance explanations, statements and open-items reports retain certificates that replay their exact results; statements are issued as journaled StatementIssuances, and reads select AS ORIGINALLY REPORTED, AS ISSUED TO an audience or AS REPORTED IN a certificate. `fa explain` covers `balance`, `entry`, `evidence`, `refusal`, `period`, `register` and `lineage`. `fa query` runs GQL over the book's graph in the FrankenAccounting profile (`AS KNOWN AT`, `FOR PERIOD` for one period or a range, `EFFECTIVE AT|BETWEEN`, `AT BRANCH`, the restatement views, and `CALL fa.trial_balance|explain_balance|statement|open_items|access_log` or any registered Lantern procedure as `CALL fa.<family>('<name>', {...})`), with the amount law checked before anything runs, and ordinary native queries support `--certify` with byte-for-byte replay. A bounded per-row `CALL fa.open_amount(l) YIELD open, age_days` combines historical open-item residuals with native filtering and exact aggregation: it requires `EFFECTIVE AT`, preserves units and NULL non-items, and supports v2 certificates that replay both native stages and regenerate their journal-derived parameters. A token pinned to a recorded frontier can run a native trunk read at an explicit permitted sequence (`AS KNOWN AT <seq>`). Retaining a certificate also requires authority at HEAD. Additional per-row procedures and broader pipeline shapes remain open (`fa-5c1`). Every published checkpoint is signed by the book's key; `fa proof` exports signed checkpoints and portable inclusion, consistency, prefix and balance proofs, and `fa bundle produce` writes `.fab` evidence bundles with signed production receipts, all checked offline by the standalone, std-only `fa-verify`. Lantern forensic procedures run as `fa procedure`, and `fa doctor`, `fa triage` and `fa next` diagnose a book and name the next command. Drafts promote to trunk in one batch; scenarios fork, run and certify a trial-balance diff over a scratch replay; restatement cases are journaled from open through determination, rehearsal, dual-control approval, posting, disclosure and close, and PriorPeriodAdjustment, Revision, Restatement and PolicyChangeRetrospective cases post their entries (a PolicyChangeRetrospective case's entries are Restatement entries). Year-end close and closing routes run as `fa close`. Reviewed CloseRuns now bind a bounded task DAG, execute unchanged draft promotions, verify an intrinsic year-end close and perform an optional final period transition, with each task and its completion receipt published atomically; `close status` survives restart and exact retries do not repeat effects. `close run` executes and resumes ready tasks, and `close dry-run --run` certifies their combined monetary effects in one scratch history. Statement packages generate issuance checks for both built-ins and optionally every active company layout. Broader automatic task generation and a global execution-certificate gate remain open (`fa-4o0`). Capabilities are issued, listed and revoked with `fa capability` and bind an MCP session (`fa-mcp --token`); every command a bound session runs (an issued token or a fixed MCP launch authority, Agent and writing sessions included) is recorded as an AccessEvent before it reads the book, listed by `fa access log` (the token-less embedded owner is not recorded yet, `fa-7dw`); ordinary CLI and daemon calls can bind issued Human operator tokens for controller, approval and witness workflows; calls without a token retain the embedded-owner posture, where the host operator asserts the principal. The full Genesis acceptance criteria and the broader target-state workflows below remain open. Accrue and Defer now also invoke explicitly selected Canon rules in the Adjusting family, with portable review of the exact derived entry and optional reversal. This is the first rule-backed business-intent family; broader business-intent dispatch remains open (`fa-c34`).

> **A note on tense.** The sections above `## TL;DR` document **what runs today** (and [`crates/fa-cli/tests/readme.rs`](./crates/fa-cli/tests/readme.rs) executes `### Try it today` and validates every present-tense `fa` command above `## TL;DR`). Starting at `## TL;DR`, the README describes the **1.0 target state** from [`COMPREHENSIVE_PLAN_FOR_THE_DESIGN_OF_FRANKENACCOUNTING.md`](./COMPREHENSIVE_PLAN_FOR_THE_DESIGN_OF_FRANKENACCOUNTING.md), with target-only capabilities annotated with the bead (`fa-…`) that delivers them.

### Try it today

<!-- try-it-today: crates/fa-cli/tests/readme.rs runs this section against the real `fa` binary.
It writes each `file:` block below verbatim, runs every `fa` line of the commands block in order
in a fresh directory, fills `<document-oid>` from the `oid` the line before printed, and requires
exit 0 from every line; the replay must reproduce the trial balance's data. Edit a line and the
test fails. The same test checks every `fa` line above `## TL;DR` against the verb registry. -->

Write an invoice and the entry it supports next to the book:

<!-- file: invoice.txt -->
```text
Invoice 10442 to ACME-CUST-17: 10 widgets at 125.00 USD, total 1,250.00 USD.
```

<!-- file: sale.json -->
```json
{"effective_date":"2026-03-14","idempotency_key":"inv-10442","legs":[{"side":"debit","account":"1200","amount":"1250.00 USD"},{"side":"credit","account":"4000","amount":"1250.00 USD"}]}
```

Then create a book with a template chart, open March, and record the invoice. Rehearse the entry it supports as a sealed plan (replace `<document-oid>` with the `oid` that `fa document add` printed), commit exactly that plan, and get a certified trial balance that `fa replay` reproduces:

<!-- commands -->
```bash
fa book create --book acme --name "Acme Co" --base-unit USD --time-zone UTC
fa chart import --template us-gaap-smb --book acme
fa period create --fiscal-year 2026 --book acme
fa period open FY2026-P03 --book acme
fa document add invoice.txt --kind Invoice --grade HumanUpload --book acme --json
fa post --intent sale.json --evidence <document-oid> --dry-run --plan-out sale.plan --book acme --json
fa commit --plan sale.plan --book acme --json
fa tb --period FY2026-P03 --certificate-out march.cert --book acme --json
fa replay march.cert --book acme --json
fa certificate status march.cert --book acme --json
fa statement income-statement --for FY2026-P03 --book acme --json
fa statement balance-sheet --for FY2026-P03 --book acme --json
fa explain balance 1200 --period FY2026-P03 --book acme --json
fa registers materialize --period FY2026-P03 --book acme --json
fa verify registers --period FY2026-P03 --book acme --json
fa verify projections --book acme --json
fa checkpoint create --grant witness --book acme --json
fa verify accumulator --book acme --json
# Every book-level verify target (entities and registers over every period), then one verdict.
fa verify book --book acme --json
# The registered rounding, allocation, proportional-post, FX, conversion, lot and tracing laws, and the unit versions.
fa law list --json
fa unit list --json
```

`fa chart templates` lists the charts (`us-gaap-smb`, `ifrs-sme`, `us-bank-call-report`); they are starting points, not GAAP, IFRS or regulatory advice. `--grade HumanUpload` declares that a human supplied the document; an agent's own upload is `AgentUpload`. The evidence minimum checks that each entry cites documents of an admitted kind (or, where its class allows, a ManualAssertion); it checks presence and kind, not content. An exchange rate alone is not enough for a sale in foreign money. Bare `fa`, `fa --help` and `fa robot-docs guide` orient an agent. `fa robot-docs bookkeeping month` keeps one small company's month from an empty folder to its close, `fa robot-docs bookkeeping correct` shows how to correct a closed month and how many people each way needs, `fa robot-docs bookkeeping move` brings the books of another program here, with their unpaid invoices and half-used assets, and `fa robot-docs bookkeeping year` closes a year and begins the next. A test runs every command on the four pages. Bare `fa` also names the book it would use (`--book`, `FA_BOOK`, or the working directory when it is a book) and whether a `fad` serves it, without opening the book. `fa triage` reports periods, pending cells, register watermark lag, drafts awaiting promotion and open findings by severity. `fa next` ranks the next steps for the caller's capability, and an Agent token is never offered a step that writes the book.

### Reporting available now

For a book with posted entries, the current CLI supports:

```bash
# Includes opening history and all postings through the period's last day.
fa tb --book ./books/acme --period FY2026-P03 --json
# Movement in exactly this period; repeated period selectors count once.
fa tb --book ./books/acme --period FY2026-P03 --activity --json
# Effective dates through March 15, using the journal as it stood at sequence 42.
fa tb --book ./books/acme --as-of 2026-03-15 --as-known-at 42 --json
fa verify registers --book ./books/acme --period FY2026-P03 --json
# A multi-entity book: each legal entity's register refolds against the journal.
fa verify entities --book ./books/acme --period FY2026-P03 --json
# Consolidate that book's entities: eliminations from the OWNS edges and account roles, the NCI, and consolidated statements (nothing is posted).
fa consolidate --period FY2026-P03 --book ./books/acme --json
# Certify it: fa replay C:<oid> re-executes the run byte for byte, and fa certificate status names what supersedes it.
fa consolidate --period FY2026-P03 --certify --book ./books/acme --json
# The group's year beside the year before (FY2026-Q1 or FY2026-P01..FY2026-P06 work too): each column its own run, the minority's share rounded once for it.
fa consolidate --for FY2026 --compare FY2025 --book ./books/acme --json
# Find entries by their description or leg memos, documents by their (extracted) text, and recorded findings by their narrative: one index rebuilt from the journal per query.
fa search "office rent" --book ./books/acme --json
# What changed since sequence 40: March balances then and now, and every entry recorded since, whatever date it carries.
fa diff --from 40 --period FY2026-P03 --book ./books/acme --json
# GQL over the book's graph: March's legs summed per unit and side, as known at sequence 42.
# --certify retains the result's certificate; fa replay C:<oid> reproduces the rows byte for byte.
fa query "MATCH (l:Leg)-[:IN_UNIT]->(u:Unit) RETURN u.code, l.side, SUM(l.amount) AS total FOR PERIOD 'FY2026-P03' AS KNOWN AT 42" --certify --book ./books/acme --json
fa registers materialize --book ./books/acme --period FY2026-P03 --json
# General-ledger lines, lead schedules, open-item aging and cash flow at one recorded snapshot.
fa gl detail --account 1000 --period FY2026-P03 --book ./books/acme --json
fa gl roll-forward --account 1000,1200 --from 2026-03-01 --to 2026-03-31 --book ./books/acme --json
# The statement of changes in equity: opening + net income + issuances + distributions + other = closing.
fa statement equity-roll-forward --from 2026-01-01 --to 2026-12-31 --issuance 3100 --distribution 3200 --book ./books/acme --json
# Tie open items to the control balance: one leaf, a list, or every posting leaf.
fa gl aging --account 1200 --as-of 2026-03-31 --reconcile --book ./books/acme --json
fa gl aging --all-posting --as-of 2026-03-31 --reconcile --book ./books/acme --json
# Reconcile exactly the aging and as-of trial balance certificates already handed out.
fa gl aging --reconcile --account 1200 --as-of 2026-03-31 --as-known-at 42 \
  --aging-certificate C:<aging-oid> --control-certificate C:<tb-oid> --certify --book ./books/acme --json
# Cash flow under an explicit policy: per-leg assignments, or account_rules plus overrides.
fa gl cash-flow --account 1000 --from 2026-03-01 --to 2026-03-31 --policy cash-policy.json --book ./books/acme --json
```

**Reading with a restricted token.** A reader limited to Cash can use
`fa tb --period FY2026-P03 --activity` to see the March cash movement from a
sale. The response says `mode: scoped_activity`. Its debits and credits can
differ because the revenue leg is outside the reader's accounts. Cumulative
and functional balances require broader authority. For that same reader,
`fa entry show <vid>` returns `found: false` for the sale, just as it does
for a missing entry. The reader needs visibility of every leg and the entry's
period to see the whole sale. Entry lookup by ID reads HEAD and refuses a
token pinned to a historical sequence.

Omitting `--as-known-at` selects the current head; the response records the resolved sequence. A later backdated entry appears at head but cannot change a report at an earlier sequence. `--as-known-at` also accepts an RFC 3339 instant when the book contains retained TimeEvidence ticks. It resolves the latest recorded sequence in the matching tick bucket, reports the original frontier and both brackets under `coordinate.time_evidence`, and refuses an instant before the first tick. Numeric UTC offsets and up to nine fractional digits are exact. `--as-of` remains a civil-date selector. These reports are exact payload folds; `tb` can retain a replay certificate as described below. The [persistent CLI tests](./crates/fa-cli/tests/cli.rs) exercise book creation, chart installation, posting, reporting, retained replay, refusals and recovery with the actual binary.

Functional-currency trial balances also review existing drafts and scenarios:

```bash
# Rehearse the draft's entries together with current trunk history.
fa tb --functional --period FY2026-P03 --branch draft:accruals-march --book ./books/acme --json
# Read a scenario's fixed fork plus its hypothetical entries.
fa tb --functional --activity --period FY2026-P03 --branch scenario:forecast --book ./books/acme --json
```

Both preserve each posting's original base amounts, including its recorded FX
valuation, and keep posted and pending cells separate. Stock reads accept
periods, a fiscal year or `--as-of`; `--activity` selects period movement.
The reader needs current whole-book Read authority before the branch is looked
up or replayed. A token issued after a scenario's fork can read it, while its
current expiry and revocation still apply. The response identifies the branch's
scratch coordinate; these head reads publish no hypothetical entries to trunk.
Branch reads cannot combine with certification, a trunk known-at selector or a
reported view. Functional summaries remain unsupported.

Reports show posted and pending amounts separately. A hold reserves its original period; a later partial posting releases the entire hold and posts only the explicitly selected sub-vector in the resolution's period. A void releases the hold without posting. Earlier recorded snapshots still show the unresolved reservation. Limited accounts reserve pending outflows; pending inflows cannot fund spending. `fa verify availability` compares each limited account's expected cell, including its account binding, with a journal fold. Timed holds expire through the configured daemon's committed, corroborated ticks, as described below.

Migration runs can stage opening balances for limited accounts without making those balances spendable. Finalize activates only the chunks counted by the run's migration policy, checks their combined effect against the live posted and pending limits, and updates availability atomically with the run's state. A limit breach leaves the run open and every availability cell unchanged. Abandoning a run creates no funds, and retrying a successful Finalize cannot activate its balances twice. The independent `fa verify availability` fold reconstructs those movements at the finalization sequence, including limits scoped to the chunks' original periods.

An account's limit can change after the account exists: a bank raises a credit line, or a board revises a budget. Someone other than the author has to approve the change, and an earlier recorded sequence still shows the limit in force then:

```bash
fa chart limit set 2100 --upper 250000.00 --reason "bank raised the line" --review-out raise.review --book acme.fabook
fa approve --review raise.review --digest <review_digest> --sign-key controller.key --as controller --book acme.fabook
fa chart limit set --review raise.review --digest <review_digest> --approval <vid> --book acme.fabook
fa chart limit show 2100 --book acme.fabook
```

The first command judges the change against the current balance and holds. A limit the balance already breaks is refused there, before anyone signs, unless `--allow-existing-breach` records it; postings that make the breach worse stay refused. A limit per period applies from `--from-period` on and never changes a closed period.

Register verification compares both amount columns, counts, identity, period membership, watermark and fold checksum against the journal payloads. Rebuilding repairs derived rows and retires phantom cells without changing journal entries. Existing register caches from before the pending-column format must be rebuilt; their missing columns are reported as drift rather than assumed to be zero.

`fa verify book --require-materialized` also requires every period's native
cache to be initialized and current.
`fa verify registers --period FY2026-P03 --require-materialized` applies that
requirement to the selected periods.
These checks exit 8 for missing or stale caches and name the maintenance needed;
without the switch, an absent or verified stale cache remains maintenance lag.
`fa registers advance --fiscal-year 2026` initializes the complete year's caches,
including empty periods whose ordinary materialization is a no-op.

Whole-book verification also checks every retained functional-currency cache
against its literal journal prefix. A damaged functional cache fails
`fa verify book`; an absent or intact but lagging cache remains optional
maintenance state. To require current functional caches explicitly, run:

```bash
fa verify registers --functional --fiscal-year 2026 --require-materialized --book ./books/acme --json
fa registers advance --functional --fiscal-year 2026 --book ./books/acme --json
```

Functional verification reports `available`, `through`, `stale` and
`lag_entries` for each selected period. Lag counts unread Entry births across
the book, including control entries and cross-period hold resolutions, because
each maintained period follows that journal stream. Cache publications and
document-only commits do not create lag. Historical selections measure
currentness at their selected observation. The strict check exits 8 for an
absent or lagging cache and supplies the advancement command; drift supplies
an explicit materialization command. Verification never repairs a cache.

The embedded API's `Book::advance_registers(period)` consumes new committed entry payloads through `delta_since` for native posted/pending period cells. It publishes cells and the consumed cursor atomically; `Book::rebuild_registers(period)` replaces them from a fresh journal fold. Reopening rehydrates the delta window, and an actually retired cursor falls back to a full rebuild. Staged migration chunks stay invisible; finalizing a run triggers a full fold to include newly activated chunks older than the cursor. Pending-sum overflow also falls back to the final fold, so holds released later in the same suffix do not prevent advancement; a genuinely oversized final sum still fails. `verify_registers` also checks the maintenance state against its journal prefix. Advancement still scans projection metadata and writes the period's cells. Historical reads pin the chart, periods, maintenance state and cells to the selected snapshot, so later postings and cache repairs cannot enter the result.

Authorized embedded readers use `Book::read_scope` before reading. Its
`trial_balance_served`, `period_activity_served` and `balance_as_of_served`
methods return the report and its actual maintenance cursor and tail, or the
reason it folded the journal. Each supports a selected recorded frontier.
The global delta window requires whole-book authority. Narrower admitted reports fold
literally without exposing that window's metadata. The existing scope methods
also use maintained cells for HEAD or an explicit known-at sequence when
authority and resident history permit. Historical authority is admitted at the
selected sequence before its cache or tail is inspected, including when a
known-at caveat excludes HEAD. These reads load no history, repair no cache and
preserve the same capability caveats.

Uncertified `fa tb` reports disclose their serving basis in `served`.
A civil-date stock read can use checked register cells or a complete
checkpoint plus an exact tail when the date includes whole periods.
A midperiod cutoff folds the journal at the requested day. An unavailable
checkpoint or delta window also selects the journal fold when the live
register cannot serve the report.

The daemon can maintain period caches on the same book writer that serves
requests. For native currency, select exact periods:

```bash
fad serve --book ./books/acme --register-period FY2026-P03
```

Or maintain native and functional currency for a complete fiscal year:

```bash
fad serve --book ./books/acme --register-fiscal-year 2026 --register-measure both
```

The year comes from the book's fiscal calendar, including Opening, Adjustment
and Closing periods. This fixed cohort includes periods created later in that
year; missing periods remain visible as task errors until creation. Other years
are outside the selection. Custom calendars accept only their declared years,
and the existing 64-period scheduling bound still applies.

`--register-measure native|functional|both` selects the maintained projections.
The default remains native, and a measure requires explicit periods or a fiscal
year. One timer cycle attempts one period and measure in fair rotation. Each
task has its own status, consumed frontier and error. Missing base valuations
can refuse a functional task while native tasks and other periods continue.
Restart resumes from each projection's persisted cursor.

A served write also queues one coalesced maintenance wake; reads and idempotent
retries that change nothing do not wake it. This early attempt does not record
clock evidence, run sweeps or postpone the regular timer. Maintenance needs no
`--bootstrap-system`; that separate option enables timed accounting effects.
See [daemon register maintenance](docs/daemon-register-maintenance.md) for
launch, authority and status details.

Repeated ordinary functional trial balances on one open `AsyncBook` authenticate
new Entry history against the already verified native commit prefix. Warm
reads do not rescan historical Entry rows. New handles and selections older
than the handle's verified prefix run the complete integrity fold. Entry or
fragment changes fall back to that fold, which detects rewrites even after
the original bytes are restored. The `functional_history_read_work()` counters
expose this verifier's actual work, excluding remaining report and substrate
work. Current authorization still precedes retained-history loading.
Certificates and explicit audits retain their independent full verification.
If storage compaction has retired the required native history, the read refuses;
maintained cells cannot substitute for that missing integrity evidence.

Native register checkpoints remain disposable cache objects. Journaled
fiscal-year checkpoints, other register families and the remaining cached
report reads are unfinished.

### Approved company statement layouts

Company balance sheets and income statements can use an editable TOML layout.
Generate a template, give it a company-specific name and version, and edit its
account mappings and formula lines. A mapping selects accounts by type, by
code, by code prefix or by the roles `fa chart role` gave them; start from
`us_gaap_small_company_balance_sheet` or
`us_gaap_small_company_income_statement` for a layout by role. Lint reports
missing or multiply mapped accounts. A saved review binds the exact layout, its effective date and the
accounting schema; activation requires two independent Human approvers, neither
of whom is the preparer.

Every approval is signed. An approver makes a key with `fa principal key new`,
registers it with `fa principal key add`, and then approves with
`--sign-key <key file>`. The kernel refuses an approval by a principal with no
registered key, and an unsigned approval, with `FA-REF-205`, both when it is
recorded and when a commit cites it. Two approvals under one key count as one
person. The book can tell keys apart, not people: someone who registers a key
under each of two names passes this check. Work that needs no approval needs no
key.

```bash
fa statement template --definition income-statement --out company-income.toml --json
# Edit the template's name to company-income and configure its mappings.
fa statement lint --file company-income.toml --book ./books/acme --json
fa statement define --file company-income.toml --from 2026-01-01 --key company-income-v1 \
  --plan-out company-income.plan --book ./books/acme --json
# Each reviewer registers a signing key once, then approves the emitted proposal_digest
# with their own issued Human token and that key.
fa principal key new --out reviewer-a.key
fa principal key add --sign-key reviewer-a.key --token reviewer-a.token --book ./books/acme --json
fa approve --proposal <proposal-digest> --token reviewer-a.token --sign-key reviewer-a.key \
  --book ./books/acme --json
fa approve --proposal <proposal-digest> --token reviewer-b.token --sign-key reviewer-b.key \
  --book ./books/acme --json
fa statement activate --plan company-income.plan --approval <approval-a-vid> \
  --approval <approval-b-vid> --book ./books/acme --json
fa statement custom --definition company-income --for FY2026-P03 --compare FY2026-P02 \
  --functional --certify --book ./books/acme --json
```

Without `--functional`, amounts remain separated by native unit. With it, both
columns use the book's historical functional currency and exact retained base
amounts, verified against their original Rate documents and valuation laws.
Unvalued foreign entries are refused; the report never chooses a current rate
or posts a new valuation. Hours, shares and other quantities have no value in a
currency, so they are left out of the amounts, and the report names each such
unit with its number of posting lines per column. Add `--scale-digits 2 --rounding HalfEven
--residual-line rounding --residual-label "Presentation rounding"` to divide the
functional mantissas by 100 with explicit residual rows. The scale is a mantissa
divisor, so choose it according to the registered currency scale.

Certification retains both exact and rounded output. Native custom reports use
v11 certificates; functional custom reports use v12. Replay keeps the original
approved layout, reporting basis and historical Rate evidence after later
postings or layout activations. Certificate status reports relevant later
activity. Both certificate families export through `fa bundle produce
--certificate C:<oid>` and verify with the standalone `fa-verify report` command.
Native v11 bundles retain the five required registries; functional v12 bundles
also retain the FX laws, historical Book parameters and complete original Rate
evidence. The recipient must supply trusted checkpoint keys and either the
independently selected certificate digest or a signed production receipt.

Offline recomputation binds the exact layout to its authenticated activation
control and reviewed chart. It checks the complete mapping partition, including
zero-balance accounts, then reproduces every exact current/comparative row,
formula, check line and rounded presentation byte. Rounded rows expose their
exact amounts, presented amounts, signed errors and explicit residuals. Functional
rows use the independently checked original valuation evidence; later quotes
cannot revalue an earlier certificate. Retaining a custom or ordinary functional
certificate also archives its exact registry sources. Replay and export can use
older foundation provenance only when the accounting and valuation meanings
remain supported and the native source reads and output still reproduce.

Functional bundles also support source-bound open-item revaluation under
`PeriodEndItemRevaluation`. Offline replay reconstructs the complete remaining
native and historical-cost population, checks the retained closing Rate and
route, and independently applies LargestRemainder with the original item order
for ties. Every recorded item balance and generated valuation/unrealized pair
must match, including offsetting adjustments whose net change is zero. Both
the reviewed observation and the prefix immediately before publication must
reproduce the source commitment. Omitting an open item or substituting a
balanced but incorrect allocation is refused. Earlier source-bound payments
and their exact undos feed the remaining-item calculation.

Functional bundles also replay `SettlementAllocatedCarrying` against the
independently checked item history. Each payment must reproduce its retained
source digest, historical-cost relief, total carrying relief and signed
valuation release. Partial payments round historical and total relief
independently with HalfEven; the final payment consumes the exact remaining
amounts. The verifier checks the current settlement Rate, every core settlement
leg, and the explicit valuation/unrealized release through the original route.
An exact reversal restores its recorded components without rewinding the
source history. Later revaluation reads these checked remaining balances.
Forged relief, omitted release legs, stale item histories and substituted
routes are refused, even when the supplied totals balance.

This item-carrying profile currently binds sources through their current
intrinsic entry identities. Older replacement entries retained under legacy
key-derived identities are refused; those histories need consistent identity
resolution across the allocation, source commitment and settlement chain.

This verifies computation and journal bindings. It does not independently prove
historical Approval-row birth, Human profiles, separation of duties, policy
admission or the definition object's atomic publication; the verifier exposes
those limits explicitly. Native activation continues to enforce its dual-control
checks. Custom statement comparisons and publication traces retain this same
verification scope, including the original activation and presentation in every
historical source.

The MCP statement tool accepts the same `functional`, comparative and
presentation options and transports review source inline. Embedded callers use
`Book::functional_custom_statement` or `Book::certify_functional_custom_statement`
to prepare historical reads under current authority, then the existing report
bundle APIs to produce complete report bundles.

### Proportional posting of held entries

Post a specified proportion of a multi-leg or multi-unit hold under a named
law, with the same dry-run and retained-plan workflow as ordinary postings:

```bash
fa law show BalancedLargestRemainder --family proportional-post --json
fa post-reserve <hold-vid> --date 2026-03-20 \
  --proportion "0.37" --law BalancedLargestRemainder \
  --dry-run --plan-out proportional.plan --book ./books/acme --json
fa commit --plan proportional.plan --book ./books/acme --json
```

The rate is an exact decimal or ratio string, such as `0.37` or `37/100`,
in the interval `[0,1]`. The law rounds one common debit/credit target per
native unit and legal entity using HalfEven, then independently allocates
that target across each side by largest remainder. Ties use the original
leg ordinal. For a hold of Dr 60.01 USD, Dr 39.99 USD and Cr 100.00 USD,
37% posts Dr 22.20 USD, Dr 14.80 USD and Cr 37.00 USD. Every unposted
remainder is released, and every original leg stays within its held amount.

The immutable resolution records the law, version and canonical exact rate.
The posting kernel recomputes the sub-vector from the authenticated hold:
balanced but incorrectly allocated legs are refused. Zero-rounded legs are
omitted with their original source mapping preserved. If all legs round to
zero, the request is refused; use `fa void-reserve` to release a hold.
Period, expiry, account, entity and other balancing laws still apply.
Holds with existing base valuations require an explicit valued resolution.

The existing `--amount "60.00 USD"` form remains available for two-leg,
single-unit holds. Generic Resolution intents accept
`"proportion":{"law":"BalancedLargestRemainder","rate":"0.37"}`;
choose exactly one of `proportion`, `amount` or explicit `legs`. The MCP
`fa_adjust_post_reserve` tool accepts the same `proportion` and `law` strings.

### Rule-backed accruals and deferrals

`fa accrue` and `fa defer` accept an explicit `--rule <ir_digest>` and
recorded `--event`, with each declared value supplied through `--input`.
The selected activated version must declare `produces Adjusting`; its name
or event kind cannot make an Original-producing rule eligible. The rule owns
the accounts, exact amounts, dimensions, effective date and optional
`reverses` date, and the recorded event supplies the evidence. Current native
admission reproduces those effects and enforces the rule's output authority,
period law and caller capability.

These examples assume activated Adjusting policies with declared `charge`,
`as_of` and `back` inputs, where `back` supplies the rule's reversal date,
and recorded events of the policies' event kind. Inspect the selected version
with `fa rule show <ir_digest>` before supplying its inputs.

```bash
fa accrue --rule <accrual_ir_digest> --event EV-RENT --input "charge=1500.00 USD" --input as_of=2026-03-31 --input back=2026-04-01 --dry-run --plan-out accrual.plan --book ./books/acme --json
fa commit --plan accrual.plan --grant read --book ./books/acme --json
fa defer --rule <deferral_ir_digest> --event EV-DEFER --input "charge=1200.00 USD" --input as_of=2026-03-31 --input back=2026-04-01 --dry-run --plan-out deferral.plan --book ./books/acme --json
fa commit --plan deferral.plan --grant read --book ./books/acme --json
```

A dry run publishes nothing and returns the existing portable `RuleDerived`
plan. The preview shows the rule version, recorded event, input digest and
scheduled `reverse_on` date, alongside the exact legs and native effects.
The reversal date is null when the policy schedules none. Human previews name
the same coordinates and date. Commit the reviewed bytes through the ordinary
`fa commit --plan` path; the first commit requires the reviewed snapshot and
an exact saved-plan retry returns its recorded outcome.

The default request key is shared with explicit `fa rule derive` for the same
rule version, event and inputs. Switching between these frontends does not
create another posting. Keep any custom `--key` unchanged when retrying.

Rule-backed mode cannot combine `--rule` with `--intent`, `--date`,
`--debit`, `--credit`, `--amount`, `--reverse-on`, `--evidence`,
`--description`, `--period`, `--draft` or `--scenario`. Supply the policy's
declared inputs instead. Without `--rule`, the existing manual two-leg and
entry-intent forms remain available.

Both read and post authority are required for rule-backed mode; manual
accruals and deferrals keep their post-only admission. The MCP
`fa_adjust_accrue` and `fa_adjust_defer` tools expose the same rule, event and
input arguments and return complete inline plan bytes on `dry_run`; they do
not accept host `plan-out` paths. A bound Human can review those bytes and use
`fa_post_commit_plan` with the same authority. Agent-profile plans remain
rehearsals, and a Human must independently prepare and review a plan before
trunk publication. Accrue and Defer are the first rule-backed Adjusting family;
broader business-intent dispatch remains open on `fa-c34`.

### Recognizing prepaid service revenue

Start with a live, wholly unapplied credit on a deferred revenue liability.
Select its funding entry and zero-based leg. The inclusive dates define the service
term. The forecast allocates by actual service days using cumulative rounding,
so that all periods together release exactly the original credit.

```bash
fa schedule recognize --account DEFERRED --source <funding-vid> --leg 1 \
  --start 2026-01-15 --end 2026-03-14 --book ./books/myco --json
fa schedule recognize --account DEFERRED --source <funding-vid> --leg 1 \
  --start 2026-01-15 --end 2026-03-14 --revenue SERVICE --key contract-42 \
  --dry-run --plan-out contract-42.plan --book ./books/myco --json
fa commit --plan contract-42.plan --grant read --book ./books/myco --json
```

The second command prepares one atomic batch at the current book head. For
each nonzero release it debits the liability against the original funding leg
and credits the revenue leaf on the last covered day of the fiscal period.
Both legs keep the funding dimensions. The entry cites the funding evidence.
Only commit publishes the batch. All releases must fit the native batch limits
and satisfy the posting rules for every affected period. Each release binds
the book sequence and authority used to inspect the liability. If either
changes before commit, run `schedule recognize` again. This checks for
refunds even when a debit has no link to the funding entry. A retry after a
successful commit still returns the original receipt. Historical forecasts
remain read-only.

To recognize revenue as each period closes, add `--through-period`. Keep
the original service dates, revenue account, funding leg and rounding law.
Choose a new batch key and plan file for each close. For example, a service
term from February 28 through March 1, 2024 covers three days.

```bash
fa schedule recognize --account DEFERRED --source "$FUNDING" --leg 1 \
  --start 2024-02-28 --end 2024-03-01 --revenue SERVICE \
  --through-period FY2024-P02 --key service-feb --dry-run \
  --plan-out feb.plan --book ./books/myco --json
fa commit --plan feb.plan --grant read --book ./books/myco --json
```

With USD 1.00 of funding, February earns USD 0.67 while March can remain
unopened. Once March opens, select `FY2024-P03` with a fresh key and file.
The planner checks February's actual posted entry and offers only the
remaining USD 0.33. It calculates each target from the original funding.
It refuses duplicate releases, missing earlier installments, changed terms
and unrelated applications such as a refund of exactly USD 0.67. A cutoff
with no new earnings produces no plan.

To reconcile the deferred balance without preparing a posting, supply the
same service terms with `--progress --revenue SERVICE`. Add
`--as-known-at <sequence>` to inspect an earlier close. The summary shows
actual funding, revenue recognized and the remaining liability at that
sequence. Each period shows the projected balance after its scheduled
charge. Posted rows link to the exact entry, digest and recorded sequence.
Outstanding and rounded-zero rows have no entry. A fully earned contract
remains available for review after the last release.

### Timed holds and scheduled reversals

The CLI and MCP accept the kernel's timed accounting inputs. A Pending intent
may carry an unsigned integer `timeout_ns`, or the caller may supply
`--timeout-ns`. An Adjusting intent may carry a civil-date `reverse_on`, or
the caller may supply `--reverse-on`. Supplying a value twice, using a float
or a negative timeout, or attaching either field to the wrong entry class
refuses before opening the book.

A timeout counts from the book's latest corroborated clock record (plan
§5.4). A daemon with timed work records its clock every `tick_ns` (one
second by default) while its timed loop runs, and a hold posted through it
counts from its latest record.
Run directly on the book, `fa reserve` and `fa post` first record this
host's clock, so the hold's deadline counts from the moment it is posted,
not from the last `fa sweep now`, which may be weeks old. That record needs
the `witness` and `read` ops; a capability without them is refused before
anything is written, and so is a hold the kernel would refuse. `--no-tick`
counts from the latest record instead, whatever its age; without a daemon
the result warns which record that is. The result shows the deadline as an instant
(`deadline`, `deadline_utc_ns`) and names the clock record it made
(`clock_entry`). A saved plan (`--dry-run --plan-out`) shows the deadline it
commits, counted from the record it was planned on. A fresh record would
invalidate the plan, so on a host that records no clock `fa commit --plan`
commits it only with `--no-tick`. Whichever record a hold posted by these
commands counts from, a clock stopped for more than 366 days refuses it
with `FA-REF-217`, as it refuses the sweep, and so does a latest record that
is not corroborated (`FA-REF-144`), because the hold would then count from
an older one. These checks read the book's clock records: a capability that
may not read the whole book posts its hold unchecked, with a warning that
says so. A timed hold promoted from a draft (`fa draft promote`) records no
clock and is not checked; it counts from the latest record.

Scheduled reversals require an explicit book civil-day policy. Set the
currently supported UTC policy when creating a book:

```bash
fa book create --name Acme --time-zone UTC --book ./books/acme --json
# After preparing the chart and fiscal periods, run this in its own terminal.
fad serve --book ./books/acme --bootstrap-system --json
```

The explicit `--bootstrap-system` option authorizes the local book-key holder
to run timed effects. Merely holding the writer lease does not enable them.
The daemon journals UTC clock observations and compares their progress with
its monotonic timer. Its first observation, each restart's first observation,
and observations inconsistent with the configured drift allowance do not
authorize automatic effects. Rejected jumps retain the original comparison
baseline; repeated bad samples cannot gradually establish trust in a jump.
Monotonic agreement is corroboration, not proof of UTC accuracy.

In timed mode, admitted checkpoint creation, period close/lock, year-end close,
statement issuance and explicit sweep requests obtain a fresh observation before their final
publication. The command uses the corroboration grade actually committed by
the kernel. An uncorroborated startup or jump is retained as evidence and
refuses the requested operation with `FA-REF-144`; retry after a corroborated
observation. A jump of more than 366 days refuses with `FA-REF-217` until a
person confirms it (`fa schedule confirm-clock`). Help and read-only previews do not request an extra observation.
The command observation does not run unrelated sweeps or postpone the periodic
timer. Checkpoint creation requires an issued Human Witness token on the daemon
route; command arguments cannot add a witness grant.

After the daemon has recorded an anchor, submit ordinary evidence-backed
intent files through the same CLI:

```bash
# A Pending intent: reserve for 60 seconds from the daemon's latest clock record.
fa reserve --book ./books/acme --intent hold.json --timeout-ns 60000000000 --json
# An Adjusting intent: journal a reversal schedule for the declared civil day.
fa post --book ./books/acme --intent adjustment.json --reverse-on 2026-11-01 --json
fad status --book ./books/acme --json
fad stop --book ./books/acme --json
```

The registered defaults are one observation per second, a 250 ms clock-drift
allowance, and up to 64 expiries plus 64 reversals per cycle. A cycle must use
the latest committed, corroborated tick. The daemon keeps request reads alive
across timer wakes, so idle clients and partial frames do not stop timed work
or lose request bytes. Status reports whether timing is enabled, its authority,
cycle count, latest tick, corroboration and the last cycle error. Cancellation
and Stop end timed work through the server's structured lifetime.

These bounds limit published effects per cycle. Candidate discovery reads the
disposable paged sweep index, which `fa sweep now` and every corroborated daemon
cycle advance. Failed maintenance can leave a servable index plus an exact
delta tail; discovery uses the full scan when that indexed path is unavailable.
Daemon status distinguishes `rebuilt`, `verified` and `fallback` and exposes
the kernel's `expiry_reads` counters for a completed expiry sweep. The counters
exclude index maintenance, reversal and recurring discovery. In the bounded
three-hold lab case, both zero and 10,000 unrelated admitted entries required
one candidate page and 29 instrumented substrate reads. This establishes the
expiry discovery/validation result for that case, not total cycle work or latency.
The full timing simulation campaign remains unfinished.

A book that you use without the daemon needs `fa sweep now` (also `fa schedule
sweep`) to reverse its accruals and post its recurring entries. Run it at the
start of each month, and before you close one:

```bash
fa schedule list --book ./books/acme --json   # what is scheduled, and what it waits for
fa schedule sweep --book ./books/acme --json  # record the clock, then post what is due
```

It reads this host's clock twice, a fifth of a second apart, records the time
in the journal as a clock observation made by a command, and then sweeps. If
the two readings disagree with the host's timer by more than 50 ms, it refuses
(`FA-REF-144`) and records nothing. `--no-tick` sweeps under the latest
recorded time and records none. When `fad` serves the book, the daemon records
the time instead.

After more than 366 days without a confirmed clock record, a reading no longer
proves itself: a wrong clock looks the same as a long pause. Sweeps, and other
effects that need the book's time, then refuse with `FA-REF-217`. If the host's
clock was wrong, correct it and run `fa sweep now`. If the time really passed, a
person who holds `witness` confirms it, and then sweeps:

```bash
fa schedule confirm-clock --reason "The company was dormant" --yes --book ./books/acme --json
```

The person and the reason stay in the journal. The daemon's own ticks, MCP
sessions and capabilities operated by an agent cannot confirm a gap. An agent
that runs `fa` directly on a book with the book key is not stopped, because that
route acts as the book's owner: give agents a token instead. `fad status`
reports a gap as `clock_gap_days`.

`fa period open` and `fa triage` name every scheduled reversal that is still
missing. `fa period soft-close` and `fa period close` refuse the month until it
is in the journal (`FA-REF-216`); `--accept-waiting <reason>` closes without it
and records why.
MCP exposes the same intent fields as `timeout_ns` and `reverse_on`, subject
to its fixed launch capability; it cannot grant itself System authority.

### Fixed assets, from purchase to sale

A schedule binds straight-line depreciation or amortization to the entry that
bought the asset. The kernel derives every later amount from that entry and the
charges already recorded, so nobody types a cost, a charge or a gain:

```bash
fa schedule asset create VAN --kind depreciation --acquisition <vid> --leg 0 \
  --first-period FY2026-P01 --periods 12 --salvage '0.00 USD' --expense 6700 \
  --accumulated 1590 --rounding-law HalfEven --date 2026-01-05 --key van \
  --book ./books/acme --json
fa depreciate --schedule VAN --period FY2026-P02 --key van-feb \
  --evidence D:<oid> --book ./books/acme --json
fa asset dispose --schedule VAN --date 2026-03-15 --final-period half \
  --proceeds '1100.00 USD' --proceeds-account 1000 --gain-loss 4900 \
  --key van-sale --evidence D:<oid> --dry-run --book ./books/acme --json
fa verify assets --book ./books/acme --json
```

A van bought for 1,200.00 USD and depreciated over twelve months has a carrying
amount of 950.00 USD after two and a half months, so this sale records a gain of
150.00 USD. `--final-period` has no default, because the accounting policy
decides how much depreciation the month of sale bears. Without `--dry-run` the
command posts the disposal. `--fraction 1/2` retires part of an asset, and
`--new-asset <account>` records a trade-in.

An asset that other books had already depreciated in part comes in with one
entry: a debit for its cost, a credit to accumulated depreciation, and whatever
balances the two. Name the credit with `--accumulated-leg 1` and give
`--periods` the life that is left. The register then starts at the carrying
amount of the old books, and a sale takes back their depreciation as well. If
the flag is missing, the refusal names the leg and its amount, because the terms
of a schedule cannot be changed later.

`fa asset impair` writes an asset down to the amount that a memo document
supports. `--reversal` restores value under `--framework ifrs`; under `us-gaap`
it is refused. `fa reverse <vid>` undoes a disposal or an impairment, and
depreciation then continues where it stopped.

`fa verify assets` compares the register with the ledger, account by account,
and exits 8 if they differ. It lists asset accounts without a schedule, such as
land, separately. Accounts whose role names another use, such as cash or
inventory, are left out.

### Stored unit identity

New books retain a versioned canonical definition for every unit: its numeric
identifier, code, version, scale, kind, currency ISO number where applicable,
and default rounding-law identifier. The book also commits to the complete
unit table. Reopening reconstructs the runtime table from those stored
definitions and checks them against the executable's supported registry.
Changed definitions, missing members, corrupt payloads and unsupported unit
identifiers fail with exit 5 before amounts are interpreted. Extra units in a
newer executable are not silently installed into an older book.

Financial CLI output checks every amount's unit and returns exit 5 for an
unknown identity. Unit checks for trial balances, explanations and open-items
reports also run before retaining certificate metadata in the book or creating
a requested certificate file.
Library callers can use `Amount::try_render` to
propagate the same typed error; the compatibility `render` method labels an
unknown value as a raw mantissa without guessing its scale.

**Compatibility:** books created before canonical unit payloads and the table
commitment were recorded are refused. Keep the creating executable for those
books. An explicit, authorized backfill that journals the adopted definitions
and their provenance is still pending; reopening never fills missing facts from
the current binary. This does not implement unit evolution or redenomination.

### Native receivable and payable subledgers

Designate an existing Asset leaf as a receivables control or a Liability leaf as
a payables control. Registration retains an immutable definition and requires
every existing control-account leg to name a valid party, including staged
migration history. Subsequent control postings require that party dimension too.
Invoices, bills, receipts and payments use their existing party-qualified legs;
registration creates no additional posting or balance.

Typed invoice and bill lines can include a separately declared tax amount and
account. `amount`, or `qty` times `unit_price`, is the line's net amount;
`tax_amount` is the total tax for that line, in the same currency. Supply
`tax_account` with it. The resulting receivable or payable includes both amounts,
while the ordinary line and tax are separate legs. The caller selects the tax
account and amount from the source document; no rate or tax treatment is inferred.

```bash
fa invoice --party ACME-CUST-17 --number TAX-10442 --date 2026-03-14 \
  --receivable 1200 --revenue 4000 \
  --line 'amount="100.00 USD" tax_amount="8.25 USD" tax_account=2300' \
  --evidence <document-oid> --dry-run --book ./books/acme --json
```

On the `us-gaap-smb` chart this previews a 108.25 USD receivable, 100.00 USD
revenue and 8.25 USD sales-tax payable. Bills use the same line fields, with
the caller choosing the appropriate purchase-tax account. Omit both tax fields
for an untaxed line. The ordinary saved-plan, draft, evidence and retry checks
apply to the complete gross document.

```bash
fa subledger add AR --control 1200 --kind receivables --name "Trade receivables" \
  --book ./books/acme --json
fa subledger add AP --control 2000 --kind payables --name "Trade payables" \
  --book ./books/acme --json
fa subledger list --book ./books/acme --json
fa subledger show AR --book ./books/acme --json
fa subledger verify AR --as-of 2026-03-31 --book ./books/acme --json
fa subledger verify AR --as-of 2026-03-31 --as-known-at 42 \
  --book ./books/acme --json
```

Verification folds party detail from the retained journal and compares it with
an independent control-account trial balance at the same recorded sequence and
effective date. Each currency keeps separate posted debit/credit and pending
debit/credit totals. A party's `net` is debit minus credit, so an ordinary payable
credit balance is negative. Partial settlements, reversals and reservation
releases retain their party attribution. A mismatch produces verification exit 8.

Creation requires whole-book read and schema-change authority; inspection and
verification require whole-book read authority. The same commands are registered
in the on-demand `fa.subledger` MCP cluster, with launch authority enforced.
Use `fa subledger verify --certify` with the selected subledger and cutoff to
retain its native reconciliation certificate.

External summary feeds have two read-only checks. `fa subledger verify-feed <entry>`
recomputes one posted feed entry from its retained, independently reviewed detail
Workpaper. `fa subledger reconcile-feed <feed> --control <account> --as-of YYYY-MM-DD`
compares every reviewed batch of the feed with the complete control account, and
`--certify` retains that reconciliation. Neither shows that the source system
delivered every batch. For that, recipients can check a certified reconciliation
against an independently retained source extract, including its batch keys, detail
Workpapers, row count and gross debit and credit totals. See the
[external-feed population manifest](docs/external_feed_manifest.md).

### Checking a Part 370 delivery

Two packages for April 10 can both replay correctly if a backdated deposit
arrived between exports. With read and verify authority on the source book,
check the delivery against the date, recorded sequence and deposit count
from the request. If you retained the original export receipt independently,
you can also require its package digest.

```sh
fa verify export part370 ./delivery --book ./bank --json \
  --expect-as-of 2026-04-10 --expect-known-at "$appointment_seq" \
  --expect-accounts 5 --expect-package "$package_digest"
```

Set `appointment_seq` from the order's `recorded_at` and `package_digest`
from `part370_exported.data.certificate_digest`. The digest on
`export_verified` identifies the journal. Copying expectations from the
submitted directory defeats this check. Each flag is optional. A mismatch
exits 8, and `--expect-accounts 0` requires an empty deposit population.
With no expectations, verification replays the four files, owner rows and
certificate at the package's own date and sequence.

### ADS export columns and text versions

`fa export ads` writes the FrankenAccounting GL profile. Its GL detail uses
`Journal_Entry_Line_Number` and `Debit_Credit_Indicator`. The AICPA July 2015
standard calls those fields `Journal_ID_Line_Number` and
`Amount_Credit_Debit_Indicator` and also calls for the functional-currency
amount, fiscal period and entry metadata. A recipient requiring that layout
needs a field and currency mapping. [AICPA General Ledger Standard](https://www.aicpa-cima.com/resources/download/general-ledger-standard-audit-data-standards)

The writer retains literal `aicpa_ads_gl_v2` bytes for representable ordinary
text. Text containing pipes, backslashes, quotes or control characters selects
`aicpa_ads_gl_v3`, named explicitly in the coordinate certificate. Both versions
remain readable. This is this repository's ADS-shaped profile, not a claim about
an external AICPA escaping standard.

In v3 every table text field uses `\\` for a backslash, `\p` for a pipe,
`\n` and `\r` for line endings, and `\u` followed by four lowercase hex digits
for other Unicode control characters. Every other character remains literal.
Noncanonical and unknown escapes are refused. In GL_Detail's two optional text
columns, the whole field `\N` means absent; an empty field means present but
empty. Literal `\N` text therefore starts with an escaped backslash. Coordinate
names use `book_name_utf8_hex` and `base_unit_code_utf8_hex`, preserving UTF-8
without depending on the small TOML parser's supported escape subset.

The same text law applies to identifiers in the chart, GL and trial balance.
The std-only offline verifier has its own decoder and checks the authenticated
selection (FA-INV-07), accounts, units, amounts and trial-balance refold
(FA-INV-04). A full-chart
proof also checks chart names against the signed checkpoint. With an
account-index proof, chart names are informational. Description and memo
text fall outside both checks. The regression tests are recorded in
[the conformance matrix](docs/conformance/ads_saft_xbrl.md).
Current-source execution status must be taken from the corresponding gate,
not from this format description.

The SAF-T export uses a FrankenAccounting XML profile. On all seven demo
books, `fa verify export saft` reproduced the exported journal at its original
coordinate. Across those files, all 81 transactions appeared directly under
`GeneralLedgerEntries`. OECD SAF-T 2.00 places them inside `Journal`, so those
files need conversion before use with a recipient that requires the OECD
schema. The offline `fa-verify saft` result reports the signed ledger checks
and whether OECD XSD validation took place. [OECD schema, Appendix B](https://web-archive-storage.oecd.org/aemint-web-archive-prod/web-archive/cc/ccd3b76ffdaf3c1f3e185a390dba41be2876b0e826925278bbb3e62ad37442bf.pdf)

An examiner can also require the whole chart at a specific cutoff and signed
checkpoint. For March 31, 2026, use `fa-verify saft <dir> --key <trusted-key>
--through 20543 --expect-checkpoint <checkpoint-oid> --json`. Supply the OID
retained when the checkpoint was issued. A genuine extract from a different
checkpoint or cutoff fails the recipient selection with exit 8.

### Exact XBRL calculation values

Calculation-linkbase checks compare monetary facts at a common decimal scale,
using checked integer arithmetic. For example, `100.00 - 25.0000 = 75` passes,
while `1.0000 = 100.00` fails even though the two stored mantissas are both
`10000`. Each calculation report and inconsistency names the scale of its
reported, computed and difference amounts. An unrepresentable rescaling or
weighted sum is an explicit overflow error; it is never rounded to make a
calculation agree.

Facts are keyed by concept, context and unit. Repeated facts with exactly equal
numeric values count once, including equal values expressed at different
scales. Conflicting duplicates are refused before calculation, regardless of
their order or whether that concept participates in a calculation arc. The
reader and validator implement this repository's exact-value XBRL profile;
they do not select among different values merely because their XBRL accuracy
intervals overlap. General filing accuracy and duplicate-resolution semantics
remain outside this profile. The executable controls are in
[formats_conformance.rs](crates/fa-formats/tests/formats_conformance.rs).

For an independent calculation check, supply the original FASB US-GAAP 2026
ZIP and the instance written by `fa export xbrl`. The command below requires
the income attributable to the parent to reconcile in the exported instance.
The archive is read locally and checked against its SHA-256. [FASB 2026 taxonomy](https://xbrl.fasb.org/us-gaap/2026/us-gaap-2026.zip)

```bash
python3 scripts/xbrl_fasb_oracle.py --taxonomy us-gaap-2026.zip \
  --require NetIncomeLoss instance.xbrl
```

The JSON lists each exact sum and its contributing amounts in the published
classified balance sheet and income statement roles. It checks monetary
concept declarations and period types and compares amounts within the same
context and unit. A family with omitted contributors is listed as incomplete.
Repeat `--require` for each parent the recipient expects in every input.
An incorrect sum or missing required parent exits 1. A missing taxonomy or a
file with no eligible sums and no required parent exits 4.

Seven demo instances from `f5579754` supplied 70 concept values, seven
complete income calculations and 63 incomplete families. In a separate
year-close instance, USD 60 group income less USD 12 attributable to
noncontrolling interests gave USD 48 attributable to the parent. USD 48 parent
equity plus USD 12 minority interest gave USD 60 total equity. A historical
read at the same recorded coordinate reproduced the closed instance byte for
byte after a role change. Whole-filing validation remains open.

### Comparing a filed report with the books

`fa procedure run tieout.filing` compares every number in a filed report with
certified statements of the book. Keep the filing as a document, certify the
statements it reports, and write down which filed fact states which line:

```bash
fa document add 10-K.xhtml --kind Disclosure --json                  # field oid
fa statement balance-sheet --for FY2025 --certify --json             # field oid of report_certificate
fa statement income-statement --for FY2025 --certify --json
fa procedure run tieout.filing --document <oid> --map mapping.json \
  --against C:<oid> --against C:<oid> --certificate-out tieout.cert --json
fa-verify filing-tieout tieout.cert                                  # recomputes it without the book
```

```json
{"facts": [
  {"concept": "us-gaap:Assets", "row": "balance-sheet/assets"},
  {"concept": "us-gaap:OperatingIncomeLoss", "sum": [
    {"row": "income-statement/revenue"},
    {"row": "income-statement/expense", "negate": true}]}
]}
```

It reads XBRL 2.1 instances, Inline XBRL pages, and CSV tables whose columns the
mapping declares; for a PDF, ask for the table as CSV. A fact agrees exactly, or
after the rounding its own `decimals` attribute states. There is no tolerance to
set. The result names every fact that differs with both numbers, every fact
without a mapping or a certified line, every fact that could not be read, and
every certified line the filing leaves out. A difference is a result, not an
error: the command exits 0, and `compared_facts_agree` says whether to look
further. If a period was restated, name the certificates from before and after
it, and the filing is compared with each version of the books.

### Dimension-preserving accounting extracts

Native journal exports retain each leg's exact dimension kind and value
identities. Canonical CSV, ADS, SAF-T, NDJSON, Beancount and hledger carry an
additive, versioned representation; exports without dimensions retain their
existing bytes and content digests. A dimension-only change changes the
extended journal digest even when every monetary amount is unchanged.

ADS and SAF-T proof verification compares these tags with the authenticated
native proposals (FA-INV-14). The verifier reports `dimension_rows` when that comparison
is available. Historical exports without the extension remain readable and
report `null` for this coverage; a successful monetary check alone does not
establish departmental attribution. The public-ledger driver requires the
stronger check and independently compares the export with original source
rows, including a negative case that changes only a dimension value.

An auditor can also check the identifiers used to trace transactions back to
the journal. Pass `--require-entry-ids` to `fa-verify ads` or `fa-verify saft`
to bind each printed transaction ID to its authenticated proposal. A successful
report gives the count in `authenticated_entry_ids`. A historical replacement
with two possible native IDs fails this check. To check the units and decimal
places printed on each line, supply a `--unit-definition ID:CODE:SCALE` for
each unit in the extract.

The exported values are book-local native identities. Human-readable names
and codes remain separate metadata; importing into another book requires an
explicit mapping, and native legacy preparation refuses transplanted IDs.
These representations are FrankenAccounting extensions, not a claim that
external accounting tools or the underlying audit standards interpret them.
Their exact wire and digest rules are recorded in
[`registries/formats.toml`](registries/formats.toml).

### Authentic public-ledger replay

The [public-ledger workflow](docs/public_ledger.md) adds checksum-pinned
acquisition of Oklahoma OMES's FY2024 Q4 general-ledger publication and complete
agency fixtures for a pension system, a university, and a museum. It preserves
the original source fields and exact amounts, refuses unbalanced or subcent
selections, and provides a native migration-to-report-to-proof replay driver.

Generic CSV mappings can project registered native dimensions through an
optional `[dimension_columns]` section. The public replay driver preserves
original department, fund, product and project codes, checks every native leg's
complete dimension set, and compares monthly and cumulative net and gross
balances for every populated dimension. Blank values remain untagged; leading
zeros remain significant. Product `01` stays distinct from `1`, and the selected
university's nine published product codes are retained.

The full university dimension vector exposed a 157-leg Entry larger than the
substrate's 16 KiB row limit. Large monetary Entries now use authenticated 4 KiB fragments
in the same posting transaction while retaining one accounting identity and
unchanged canonical digests. Historical reads, same-batch resolution, register
maintenance, native certificates and portable proofs resolve the complete
original bytes. The [storage and validation section](docs/public_ledger.md#preserve-large-entries-without-losing-source-detail)
explains compatibility, corruption controls and the real source that exposed
the defect. Fresh complete-chartfield replays now pass for all three original
agency fixtures, including the intact 157-leg university Entry. The execution
record retains the earlier refusal and the separate hosted test failure.

The [source-bound replay helper](scripts/public_ledger_source_bound_replay.py)
adds the native `--bind-source` preparation switch to the same complete-agency
workflow. It preserves every source and accounting assertion while requiring
the kernel's immutable prepared population, so an omitted offsetting pair
cannot pass merely because account totals still match. Its
[reproduction command](docs/public_ledger.md#exercise-native-source-population-completeness)
uses a fresh book and retains the actual native command arguments.

The [portable-report companion](docs/public_ledger_portable_proof.md) exports a
retained departmental certificate, pins its signed checkpoint and runs the
separate `fa-verify report` command with an expected certificate, trusted fixture
key and detached receipt. The full university workflow exercises both ordinary
and source-bound bundles, including the real Entry and migration-run fragments.
Both university report modes have passed actual independent verification: the
ordinary bundle contains 10 native inputs, and the source-bound bundle contains
12 with all nine source witnesses. The [public offline verification example](examples/public_ledger/university_source_bound/README.md)
contains the real signed checkpoint, report bundle and receipt in 85,694
compressed bytes; its decompressed files pass all 91 verifier checks without
the native book or a private key. Exact source, helper and binary pins retain
the scope of those results.

An explicit [agency-period balance boundary](docs/public_ledger.md#whole-agency-activity-across-fund-and-class-boundaries)
also supports complete monthly activity whose individual fund/class slices do
not balance. The Health Care Authority fixture preserves all 1,440 published
rows, including 1,405 monetary legs and 35 zero rows. Its two offsetting April
class balances remain visible; the adapter neither invents a balancing leg nor
nets those source rows away. The default fund/class boundary remains strict.
The complete source-bound health-care replay passed 666 native commands and
all 39 driver checks, followed by an independently verified portable report
with the full fragment closure and one source witness. Its
[execution record](evidence/public_ledger/health-authority-agency-period-validation-2026-11-03.json)
preserves the strict-profile refusal, exact source and executable pins, and
the distinct accounting scope of this activity-only import.

The entire 373,357-row publication has been profiled. **The original three complete agency
fixtures passed the native account-level workflow:** 1,317 original rows
produce 1,303 exact monetary legs across 48
migration entries, with every monthly/cumulative/gross account cell reconciled,
independently verified ADS proofs, and one-cent tamper rejection. The
[execution record](evidence/public_ledger/validation-2026-11-03.json) preserves
source/binary hashes, checks, and reproduction commands. These published records
are monthly activity aggregates with all original detail retained; they do not
contain the agencies' original transaction-level journals or opening balances.
Automatic uploads retain native `AgentUpload` custody; explicit review and
approval principals are same-harness fixture roles, not independent human audits.
The subsequent [department-aware campaign](evidence/public_ledger/validation-2026-11-03-93714f77.json)
also passed all three agencies with grouped staging, dimension-aware exports
and controlled pension-import recovery. The current driver extends that scope
to every populated department, fund, product and project value. Its 84 Python
checks pass; native museum and pension runs also pass with the earlier pinned
engine. The university run with all dimensions exposed the large-Entry limit
described above. The [current execution record](evidence/public_ledger/validation-2026-11-03-entry-fragments.json)
separates those completed results and the preserved failure from acceptance of
the repaired engine. Constructed export fixtures do not establish native execution.

A complementary [complete Development Finance Authority regression](docs/public_ledger_workload.md)
retains all 312 source records with original byte-offset lineage and prepares
306 exact legs in 104 balanced groups for one native migration run. Its 18
Python checks pass, including the native column-map contract, and full-resource
versus retained-slice byte parity was verified. Its native Rust regression
passed, covering staging, distinct approval principals, activation,
source-derived balances, known-at visibility and certified report replay.
The [hosted execution at `5a8f078`](https://github.com/Dicklesworthstone/franken_accounting/actions/runs/41654052154)
passed both Oklahoma tests, both department tests and all three party/entity
tests. That workflow's separate XBRL fixture failures are recorded separately;
the workflow as a whole was not a pass.

### Real bankruptcy account histories

The published BLMIS workloads cover **all 3,793 dated observations across
thirteen account tables** in three original filings. Every source driver pins
the complete original PDF, freshly extracts its account-table pages, preserves
the printed literals and page/line provenance, and refuses extraction drift.
The resulting books use declared analysis counterparts; the public tables do
not supply the firm's original double-entry general ledger.

| Complete published tables | Source accounts | Observations | Monetary entries | Balanced legs |
|---|---:|---:|---:|---:|
| [Glantz Exhibits B-1 through B-6](docs/blmis_glantz_workload.md#complete-six-account-ingestion-and-native-replay) | 6 | 379 | 372 | 744 |
| [Square One Exhibit B](docs/blmis_square_one_workload.md) | 1 | 1,050 | 340 | 680 |
| [Magnify Exhibit B](docs/blmis_magnify_workload.md) | 6 | 2,364 | 1,586 | 3,172 |
| **Total** | **13** | **3,793** | **2,298** | **4,596** |

All three complete replays have passed actual native execution with the same
verified `fa` and `fa-verify` binaries. The checked
[Glantz](evidence/blmis/glantz-six-current-native-2026-11-03.json),
[Square One](evidence/blmis/square-one-native-2026-11-03.json), and
[Magnify](evidence/blmis/magnify-native-2026-11-03.json) records retain exact
source and executable identities, complete export comparisons, certificate
replays, register checks and actual amount-only and party-only tamper refusals.
The executions cover every monetary row in the table, including accounts with
published discrepancies; a matching printed balance is never a precondition
for admission to these replay workloads.

With matching `fa` and `fa-verify` binaries built in `target/debug`, run the
complete native workflows from the repository root:

```bash
python3 -B scripts/blmis_replay.py run --account all --out artifacts/glantz-native
python3 -B scripts/blmis_square_one_replay.py run --out artifacts/square-one-native
python3 -B scripts/blmis_magnify_replay.py run --out artifacts/magnify-native
```

Each destination must be new. `--pdf` accepts an already acquired pinned
original; otherwise the driver downloads it. `--fa` and `--fa-verify` select
explicit executable paths. PDF extraction requires `pdftotext`.

These replay helpers exercise native original-document custody, postings,
exact retries, historical reads, certified ledger replay, source controls,
maintained registers, principal analysis and full CSV/ADS export. They run
the standalone, std-only verifier on the exported bundles (FA-INV-14).
Zero-principal observations remain in the comparison census. The helpers
preserve 1,426 footnote-governed tax exclusions,
positive withdrawal cancellations, detached annotations, different table
layouts and published balance discrepancies. Every native cent must equal the
independent source-movement fold; a published discrepancy never becomes a
tolerance or balancing entry. Magnify additionally reads back its complete
28.9 MB original through a fresh native process and checks both recovered-file
and robot-response bytes.

All three drivers also run seven source-checked forensic procedures: round
amounts, weekends, same-day duplicates, nearby-date duplicates, relative-size
factors, round-amount density and Benford first digits. A separate integer
oracle derives each complete expected finding set from the original amount
literals and dates. The runner checks the exact native findings, statistics,
parameters and source citations, retains their certificates, and replays the
same historical results after later history. Benford keeps its registered
500-observation minimum; smaller populations receive an explicit information
notice. These are statistical observations under declared source assumptions,
not labelled fraud outcomes or independent audit assurance. The
[procedure documentation](docs/blmis_glantz_workload.md#source-checked-forensic-observations-on-real-records)
and [retained execution record](evidence/blmis/record_silent_validation_2026-11-03.json)
state the actual run coverage and distinguish native analytics replay from
standalone accounting-proof verification.

The latest seven-procedure campaign completed fresh Glantz and Square One
workflows. Magnify completed through a separately pinned continuation after a
disk-full interruption: it revalidated the original source, postings and
certificates, completed every remaining retry, verified all 272 monthly
registers, matched every exported leg and passed independent offline verification
with both amount-only and party-only tamper refusals. The original interrupted
attempt remains recorded as incomplete; the
[recovery guide](docs/blmis_magnify_workload.md#continue-the-preserved-exact-retry-interruption)
explains that execution boundary and the helper's strict source/book checks.

The [source-bound migration workload](docs/blmis_migration.md) exercises a second
native admission path. `--include-magnify` combines all **seven exact-footing
accounts** from the Glantz and Magnify sources into one FullDetail import:
**393 observations, 371 entries, 742 legs and 217 monthly controls**.

```bash
python3 -B scripts/blmis_migrate.py run --include-magnify \
  --out artifacts/blmis-seven-migration
```

Its controls select independently printed month-end principal cells. The
driver deliberately omits a real cancelling $25,000 check/stop-payment pair:
every monthly balance still agrees, but native source completeness must refuse
finalization. It then restores the two original observations, finalizes the
same run atomically, and independently verifies every monthly report bundle.
The default without `--include-magnify` preserves the four-account Glantz scope.

The [native monetary control](docs/blmis_migration_negative.md) also checks a
balanced $1 error after approved chunks have been staged. Two matched books
contain all 371 monetary entries; finalization planning accepts the
unaltered amount and refuses the changed amount with exactly 388 monetary
mismatches. Both control books remain Open without activating their entries.

```bash
python3 -B scripts/blmis_migration_negative.py \
  --out artifacts/blmis-monetary-control
```

`ponzi.net_investment` version 5 keeps cash and declared principal transfers
separate under `posted_principal_transfer_v1`; ambiguous marked transfers are
refused. The workload documentation identifies source-credit assumptions,
published discrepancies, executed validation records and exact helper/binary
revisions. Reproducing a trustee's published inputs does not establish an
independent legal net-equity determination.

Generic legacy CSV imports also support explicit `party` and `legal_entity`
column mappings. They resolve existing native dimension identities, preserve
exact source codes, and retain native reference and per-entity balance checks.
Imports never create counterparties or subsidiaries implicitly. The
[attribution mapping guide](docs/public_ledger.md) explains the declaration,
source-bound replay checks, and current test boundary.

### Bank CSV downloads

Bank downloads can use an explicit column, date and amount declaration:

```bash
fa bank import download.csv --bank-format csv --account 1000 \
  --layout layout.json --book ./books/acme --json
```

The import retains the original CSV bytes and the canonical layout, checks the
exact header and opening-to-closing balance, and uses that same mapping for
later matching and reconciliation. Layouts support signed amounts or separate
debit/credit columns, explicit date formats, and dot or comma decimals. See
[declared CSV layouts](docs/bank_csv_layouts.md) for a complete example and the
inline MCP form. Omitting `--layout` keeps the canonical twelve-column parser.

### CAMT counterparty attribution

CAMT052 and CAMT053 bank imports select the transaction's scoped debtor for an
ordinary incoming credit and creditor for an ordinary outgoing debit. Both
direct party names and modern `Pty/Nm` names retain decoded Unicode and XML
entities. Agent-bank, account-holder and ultimate-party names cannot replace
that selected role. Batches require complete, agreeing counterparty names and
consistent direction/counts; ambiguous batches, reversals and returns are
explicitly refused until an appropriate attribution profile is supplied.
The [CAMT guide](docs/camt_bank_counterparties.md) explains the supported profile,
native source/retry checks and historical-interpretation compatibility.

### Lossless normalized bank feeds

Saved `plaid-sync` responses and supervised `fwc` intake use structural JSON
decoding for the normalized `fwc.robot.v1` envelope. Escaped quotes, Unicode and
braces in counterparties or payment references retain their exact decoded
meaning. Every transaction-array member must be a complete declared row;
duplicate decoded keys, duplicate transaction IDs, trailing data and unsupported
fields are refused. An offsetting payment pair remains two observations even
when its amounts cancel. Exact decimal-string money, original source bytes and
bank-line source links are preserved. Warehouse receipts use the same decoder.
The [bank-feed guide](docs/fwc_bank_feed.md) gives the supported schema, saved-feed
import command and current runtime-validation boundary. Raw Plaid change streams
and live external receipt authentication are outside that normalized profile.

### Reviewed close runs

An existing draft can become a durable close task after its complete rehearsal
has been certified. The run retains the exact source and effects, checks its
dependency graph, and publishes a task's native effect and completion receipt
in the same transaction. Restarting the process resumes from those journaled
receipts. An exact retry returns its original receipt without posting again.

Use `fa close dry-run --period FY2026-P03 --json` to discover the depreciation
and amortization still due through that period. Each result names the schedule,
the exact amount and the charge command to review with evidence. Add
`--as-known-at <seq>` to inspect the same checklist at a retained prefix.
For a normal period, the MCP `fa_macro_prepare_close` call without a run
includes the period list, trial balance and asset checklist at one recorded
snapshot. The transition proposal and register verification inspect current state.

To preview approved recurring entries followed by staged drafts, select a
recorded sequence that contains the draft plans. When recurring entries are
due, that sequence must also include a corroborated clock tick covering the
period's last day. The forecast posts the due occurrences in one scratch
transaction before applying the drafts. Repeat `--staged-draft` in execution order.

```sh
fa close dry-run --include-recurring --period FY2026-P03 --as-known-at "$SEQ" \
  --staged-draft depreciation-march --staged-draft fx-march --json
```

The `close_recurring_rehearsal` result lists the original schedule, clock and
draft references, hypothetical entries, and exact closing balances. Use
`fa_close_dry_run` over MCP with `include_recurring` and a `staged_draft` array.
Set the same options on `fa_macro_prepare_close` to include the forecast at
the macro's period inventory and trial-balance sequence. Omit `run` for this
standalone forecast.

To stage the checklist, open an owned draft. Pass the checklist's `known_at`
and an explicit `--evidence <schedule-entry>=D:<oid>` binding for every due
schedule. Use the `schedule_entry` value from the checklist. Every cited
document must already exist at that sequence. `fa close stage-assets`
rehearses and retains the charges in one atomic draft update under native
posting and evidence rules. When schedules share an acquisition, stage each
in a separate draft with `--schedule-entry <vid>` and the selected schedule's
evidence binding. Use the same checklist sequence for both. Repeat the same
draft, key, sequence, selection and bindings under the original planner
capability to recover the original result. Use `fa_close_stage_assets` with
`schedule_entry` over MCP.

Run `fa close fx-rates --period FY2026-P03 --as-known-at <seq> --json` to
list the routed accounts and legal entities with accounting activity at that
prefix. Use each row's account and entity IDs to supply one
`--rate-binding <account-vid>[/<entity-vid>]=D:<oid>` per row on a second
call. The command verifies the entire selection and returns each native source
digest, delta and no-op status. It also runs over MCP as
`fa_draft_close_fx_rates`. Set `include_fx_rates: true` on
`fa_macro_prepare_close` without `run` to list the required bindings at its
trial-balance sequence. Use the selected Rate documents to evaluate or stage
those scopes.

Pass the complete set of `--rate-binding` values to `fa close stage-fx` with
the same period and recorded sequence, a batch `--key`, and an owned
`--draft`. All nonzero adjustments share one draft Plan, including
different legal entities on the same source account. Each `draft_planned`
event names that Plan, and a missing, duplicate, or extra scope refuses the
request. An unchanged all-zero inventory returns `close_fx_rates` without
creating a Plan. Over MCP pass the same binding array as `rate_binding` to
`fa_draft_stage_fx`.

For a foreign-currency source with a registered revaluation route, use
`fa close stage-fx` with `--period`, `--account`, `--rate D:<oid>`, a `--key`,
the same `--as-known-at` sequence, and an owned `--draft` for the FX adjustment.
The Rate and any extra evidence must already be retained at that sequence.
Use `fa fx revalue` with `--review-only` and the same sequence to inspect the calculation. Staging
rechecks current exposure before retaining the proposal. If the unchanged
calculation has zero adjustment, staging reports `fx_revaluation_noop`.
MCP offers `fa_draft_stage_fx` for staging and `fa_fx_revalue` for review.

Prepare an explicit-total or balance-derived allocation review with
`fa allocate --intent <intent.json> --review-out <review> --workpaper-out <driver>`.
An authorized human uploader can record a new Workpaper with
`fa document add <driver> --kind Workpaper --mime application/x-fa-allocation-basis --grade HumanUpload`.
An AgentUpload needs its independent Reviewed attestation before it can meet the allocation evidence minimum.
Then use `fa allocate --review <review>
--digest <review-digest> --draft <owned-draft>` to stage the reviewed entry in an
otherwise empty draft. MCP accepts the same review bytes, digest and draft
through `fa_post_allocate`. Include the draft in the close rehearsal and use
an independent reviewer for promotion. A balance-derived Plan retains
the original source period and digest. The journal refolds the selected
posted balance before staging, rehearsal and promotion, and refuses a
changed source even when its net amount is identical.

Once the drafts are staged, a controller can use their names directly in
`close-tasks.json`:

```json
[
  {"id":"asset","draft":"asset-march"},
  {"id":"fx","depends_on":["asset"],"draft":"fx-march"},
  {"id":"finish","depends_on":["fx"],"transition":"close"}
]
```

Use `fa close bank-coverage --period FY2026-P03 --as-known-at <seq> --json`
to discover the retained period-end bank reconciliations at the same source
prefix. It requires Read and Reconcile. Copy `manifest_oids` into a task's
`verify_bank_instrument_coverage` action, or set that action to `true` and
give `close start` the source sequence through `--as-known-at`. The run
retains the exact selected OIDs. Discovery refuses missing, competing, or
drifted reconciliations. The MCP tool is `fa_bank_close_coverage`.
Set `include_bank_coverage: true` on `fa_macro_prepare_close` without `run`
to check the same coverage at the macro's trial-balance sequence. The step
returns the selected `manifest_oids` for the close task.

Run `fa close start --run march --period FY2026-P03 --tasks close-tasks.json`
with `--as-known-at <seq>` set to a recorded sequence after the drafts were
staged. This requires Read, Close, and Produce. It derives every named draft
review at that sequence, retains them, and binds their exact certificates in
the immutable run. Retry with the same sequence, task definition and authority
to recover the original run. `fa close dry-run --run march --certify` retains
the combined rehearsal for review.

You can also retain draft reviews separately and supply their certificate IDs:

```bash
fa close dry-run --period FY2026-P03 --draft accruals-march --certify --json
fa close dry-run --period FY2026-P03 --draft reclasses-march --certify --json
```

A single-draft review accepts a recorded sequence through `--as-known-at`
or the MCP `as_known_at` argument. If a bound HEAD certification loses its
response, find the original `close dry-run` access receipt for that producer.
Its `recorded_at` is the review's source sequence. Retry the same draft and
period with that sequence and the original producer capability. The retry
records its access and returns the same certificate bytes and publication
sequence if the certificate was already retained.

Use each returned certificate's full `oid` in `close-tasks.json`:

```json
[
  {"id":"accruals","certificate":"C:<accrual-review-digest>"},
  {"id":"reclasses","depends_on":["accruals"],"certificate":"C:<reclassification-review-digest>"},
  {"id":"finish","depends_on":["reclasses"],"transition":"close"}
]
```

For a statement close, let the book build the checklist from the statements
delivered to one audience. For example, this creates two issuance checks and
a terminal task named `finish` that depends on both.

```bash
fa close start --run march-auditor --period FY2026-P03 \
  --tasks '{"statement_package":"auditor","transition":"close"}' --as controller --json
```

The checklist selects the latest issued built-in balance sheet and income
statement for that period and audience. Both must use the same valuation basis
and comparative periods. The run pins their issuance ordinals at opening.
Rehearsal replays both reports and the terminal transition rechecks their
accounting sources. Use the same retained-review and period-plan steps below
with the generated run name.

Add `include_active_definitions: true` to require every approved company
statement layout active on the selected period's final day, alongside both
built-in statements:

```bash
fa close start --run march-company --period FY2026-P03 \
  --tasks '{"statement_package":"auditor","transition":"close","include_active_definitions":true}' \
  --as controller --json
```

Each exact active version must have an issuance to the selected audience with
the same primary period, comparative columns and valuation basis as the other
statements. Missing or incompatible issuances refuse before a run is created.
The complete package may include up to 13 company layouts within the existing
16-task bound; a larger inventory refuses without omitting any layout. The
generated graph pins those activation versions and issuance ordinals at opening.
Retries preserve that inventory after later activations or reissuances, while
execution still checks that every selected statement's accounting source is
current. Omitting the option retains the built-in-only package.

The controller must hold current Read and Close authority, and each draft
promotion additionally requires Approve and a principal distinct from its
preparer. Every original planner's authority, evidence and approvals are
checked again by the native posting kernel.

```bash
fa close start --run march --period FY2026-P03 --tasks close-tasks.json --as controller --json
fa close status --run march --json
fa close dry-run --run march --certify --json
fa close run --run march --rehearsal C:<combined-review-digest> --as controller --yes --json
fa close dry-run --run march --certify --json
fa close step --run march --task finish --key march-close --reason Scheduled \
  --as controller --dry-run --plan-out march-close.plan --json
fa close run --run march --rehearsal C:<remaining-review-digest> \
  --task finish --plan march-close.plan --as controller --yes --json
```

Every `close run` first rehearses all unfinished monetary tasks together.
Passing `--rehearsal C:<digest>` additionally binds the invocation to the exact
retained combined certificate the operator reviewed. It fully replays that
certificate, checks that its monetary baseline is still current, and compares
the current graph, completed receipts, ordered tasks and exact balance rows
before publishing a task. A retention or approval commit alone is allowed;
later contributing entries invalidate the review even when offsetting entries
restore the same net balances.

To post recurring entries as part of a durable close, use the forecast's
`source_known_at` in a task such as `{"id":"recurring","post_recurring":123}`
when the forecast lists due occurrences.
Make the other tasks depend on it, directly or through their prerequisites.
The combined review binds the complete set due through period end, including
overdue occurrences, to that prefix's approved schedules and corroborated
TimeEvidence.

After retaining the combined review, the embedded owner can run the recurring
task under the book's System authority:

```bash
fa close step --run march --task recurring --rehearsal C:<combined-review-digest> \
  --via direct --as system --yes --json
```

The occurrences, their schedule progress, and the task's completion publish
together. Retry the same step and review to recover that receipt. A changed
schedule inventory requires a new run from a current discovery. Rehearse the
remaining graph before continuing with its controller. `fa_close_dry_run`
previews the same ordered effects for an existing run.

The selected digest is returned in the `rehearsal` field of
`close_run_progress`. After any partial or completed execution, this strict
mode needs a new combined review of the remaining state, as shown before the
period task above. Existing completion receipts remain the baseline and their
effects are never applied again. The old certificate remains available for
historical replay. This selection is checked for the current invocation;
durable run-level attachment of the combined certificate remains a separate
lifecycle feature.

`close run` chooses ready tasks in task-ID order and refreshes the native basis
after every publication. It skips tasks with durable completion receipts, so
the same command resumes after a process interruption. A refusal returns a
nonzero error with the successful task receipts and the remaining run in its
structured detail; earlier effects remain committed. Without a final period
plan it returns `transition-required`, with that task still incomplete.
`close step` remains available to execute one specifically selected ready task.

To execute the posting tasks and prepare their final transition in one call,
use `close run --run march --task finish --key march-close --reason Scheduled
--plan-out march-close.plan --as controller --yes`. It returns the native plan
for independent review after the preceding effects; `--plan-out` on `close run`
does not make the command read-only. Execute the unchanged plan in a later
invocation with any required approvals.

Period tasks use the ordinary period law. Open-to-Closed requires no separate
approver in the current registry; Closed-to-Locked requires an independent
approval of the exact returned `proposal_digest`. Supply that approval with
`--approval <vid>` when executing its unchanged plan. A run supports at most
128 tasks and 12 KiB of canonical graph bytes. These bounds apply independently:
long task IDs, retained draft bindings and dense dependency lists consume the
byte budget and can reduce the number of tasks that fit. Both limits refuse
the complete declaration before it is published. The optional statement
questions in a combined rehearsal retain their separate limit of 16.
At most one terminal period transition is allowed, and it must depend on every
other declared task. Agent readers can inspect readiness through the registered
`fa_close_status` MCP tool.

Year-end runs can also declare a native verification task before their final
transition:

```json
[
  {"id":"verify-year-end","verify_year_end_close":2026},
  {"id":"lock","depends_on":["verify-year-end"],"transition":"lock"}
]
```

The fiscal year must match the run's selected period. A run may contain one
year-end verification task, and it must depend on every declared monetary
task, directly or through the dependency graph. The task reproduces the latest
intrinsic Closing, requires zero remaining native and functional nominal
balances, and records its completion together with the authenticated closing
entry and fiscal-year source commitment. It does not post a Closing or reclose.
Exact retries return the original completion; a restart reconstructs its
verification from the original recorded prefix.

Before planning and committing the terminal period transition, the kernel
rechecks that same fiscal-year basis. Later nominal activity invalidates it
even when offsetting entries restore the same net balance. A changed basis
requires a new run with a fresh verification task, after any necessary reviewed
reclose. Retaining a certificate or approval does not invalidate the accounting
basis. A completed transition remains a historical fact: recovery validates
the checkpoint at the transition's original prefix, so later activity cannot
rewrite that result. Combined rehearsal performs the verification after its
preceding hypothetical monetary tasks and binds the result into the retained
certificate without publishing a completion on trunk.

The supported tasks execute already reviewed drafts, verify an intrinsic
year-end close, and perform a final SoftClose, Close or Lock. The system does
not yet generate the complete bank, accrual,
depreciation, revaluation, allocation or statement-package checklist. The combined
`close dry-run --run march` replays all original retained reviews, then applies
unfinished drafts in the same dependency order as live execution to one native
scratch history. Its exact trial-balance difference includes cumulative posted
and pending amounts by unit, and catches interactions such as two individually
valid drafts jointly exceeding an account's available balance. Plain rehearsal
publishes nothing; `--certify` retains its complete graph, reviews, native
baseline and hypothetical outcomes for `fa replay C:<oid>` after restart or
later real execution. Completed tasks are included in the baseline and never
applied twice. The `fa_close_dry_run` MCP tool accepts `run` for this same review.

The same combined close can preview financial statements before any task is
posted. Select the built-in balance sheet or income statement, or an approved
company layout such as the `company-income` definition above. This example
shows the functional-currency result and a prior-period comparative, then
retains the exact financial review for execution:

```bash
fa close dry-run --run march \
  --statement balance-sheet --statement definition:company-income \
  --functional --comparative FY2026-P02 --certify --json
fa close run --run march --rehearsal C:<financial-review-digest> \
  --as controller --yes --json
fa replay C:<financial-review-digest> --json
```

Each statement shows exact before, after and change amounts from the same
combined scratch history. Omitting `--functional` keeps native currencies
separate. Functional previews verify the entries' retained base valuations and
original rate evidence; a later exchange rate does not reprice the close.
`definition:<name>` resolves the approved layout active on the close period's
last day at the captured source prefix and binds its complete definition,
activation and original activation sequence. Historical replay keeps that
activation after a newer layout is approved. Current authority is always
checked on the source book, so a reader issued after the historical prefix may
replay when authorized, while revocation and scope restrictions still apply.

Functional and company previews use the v3 combined output. Native-only
built-in selections retain v2 certificate bytes, and requests without
statements retain v1. Up to 16 distinct statement questions may be combined;
`--functional` requires at least one `--statement`. The MCP equivalent uses
`statement: ["balance-sheet", "definition:company-income"]`, `functional: true`
and `comparative: ["FY2026-P02"]` on `fa_close_dry_run`. Reviewed execution
checks all selected statement sources, including comparative changes whose
offsetting entries leave the displayed totals unchanged. These previews issue
no statement and publish no monetary entry.

The final period transition remains explicitly pending its separate native
review and approvals. A combined certificate records historical monetary
review; execution still revalidates current authority and posting laws for each
task and is not yet gated on a global rehearsal certificate. If an earlier live
task invalidates a later task's reviewed source or effects, the later task
remains incomplete and refuses execution. Completion covers exactly the declared tasks. It does not
assert that all possible close work or financial-statement attestations are
complete.

### Certified reports and replay

Retain the exact selector, known-at sequence, accounting journal prefix, registry
versions and native read closure behind a trial balance, leaf-account balance
explanation, or open-items report:

```bash
# Retains the certificate in the book and saves a new external copy.
fa tb --book ./books/acme --period FY2026-P03 --certificate-out march.cert --json
# Verifies the retained inputs and reproduces the original trial_balance line.
fa replay march.cert --book ./books/acme --json
# Reports Current or SupersededBy, with the later relevant entry identities.
fa certificate status march.cert --book ./books/acme --json

# Explain one leaf account, retaining its cells, contributions and history.
fa explain balance 1000 --period FY2026-P03 --as-known-at 42 \
  --certify --book ./books/acme --json
# Retain item balances, their applications and account metadata at that snapshot.
fa open-items --account 1000 --as-known-at 42 \
  --certificate-out cash-items.cert --book ./books/acme --json
fa replay cash-items.cert --book ./books/acme --json
```

An open-items certificate can also be verified outside the book. Publish a
checkpoint covering its recorded sequence, export the retained certificate or
its saved file, and give the recipient the bundle, signed receipt and trusted
checkpoint public key:

```bash
fa checkpoint create --grant witness --book ./books/acme --json
fa bundle produce --certificate cash-items.cert --book ./books/acme \
  --out cash-items.fab --receipt-out cash-items.receipt --json
fa-verify report cash-items.fab --key <trusted-checkpoint-public-key> \
  --receipt cash-items.receipt
```

The independent verifier reconstructs each live item's original amount, incoming
and outgoing applications, remaining open amount and complete application history,
including undone applications and item liveness through reversal chains. It reproduces
zero-open items and historical account metadata as well. An account filter limits
the output; the complete authenticated journal prefix is still supplied and
checked. Version-2 open-item bundles bind all four canonical registry documents
and require a valid receipt or an independently retained certificate digest
(`--expect`). They never fall back to unauthenticated unit definitions.

The current portable format cannot authenticate implicit legal-entity defaults
from BookSpec or resolve legacy key-derived replacement identities. Export refuses
settlements whose source and target rely on different implicit/explicit dimension
representations, and reports that need an ambiguous legacy replacement identity.
Identical dimension representations and current target-derived replacements are
supported; native replay of the original certificate remains available.

Effective-date aging certificates now use the same portable workflow:

```bash
fa gl aging --account 1200 --as-of 2026-03-31 --as-known-at 42 \
  --certificate-out march-aging.cert --book ./books/acme --json
fa checkpoint create --grant witness --book ./books/acme --json
fa bundle produce --certificate march-aging.cert --book ./books/acme \
  --out march-aging.fab --receipt-out march-aging.receipt --json
fa-verify report march-aging.fab --key <trusted-checkpoint-public-key> \
  --receipt march-aging.receipt --json
```

The verifier first checks the complete native open-item source, then selects
entries at the aging's inclusive effective cutoff before applying settlements
and reversal lineage. A February payment therefore does not reduce January's
aging even when both are known at the selected recorded sequence. It recomputes
every open item, application, age band and per-account/unit debit and credit
total, omitting fully settled items. A cutoff splitting a relevant backdated
settlement or reversal is refused rather than silently losing a balance.

Default ages count civil days from posting effective dates; they do not establish
contractual due dates or overdue status. Aging certificates retain sequence
coordinates and the selected bucket bounds. The receipt and `--expect` pin the
**outer aging certificate**, including its cutoff, buckets and output; a digest
of the nested open-item source is insufficient. The complete-prefix authority,
registry and historical-identity requirements above also apply. MCP accepts the
retained `C:<oid>` or complete aging certificate hex through `fa_notary_bundle`.

Contractual due-date aging has its own certificate and independent verifier:

```bash
fa gl aging --account 2000 --as-of 2026-03-31 --basis due-date \
  --certify --certificate-out payables-due.cert --book ./books/acme --json
fa replay payables-due.cert --book ./books/acme --json
fa checkpoint create --grant witness --book ./books/acme --json
fa bundle produce --certificate payables-due.cert --book ./books/acme \
  --out payables-due.fab --receipt-out payables-due.receipt --json
fa-verify report payables-due.fab --key <trusted-checkpoint-public-key> \
  --receipt payables-due.receipt --json
```

Each installment is aged from the maturity terms journaled with its entry,
with partial payments relieving the earliest installment first. Both payable
credit legs and receivable debit legs declare `obligation_maturity` on their
posting intent. Credit-only declarations retain the original extension 33 v1
bytes; a declaration naming a debit leg selects v2. Installment amounts are exact
and use the named leg's unit, totaling that leg's amount.
The explicit `receivable_maturity` spelling always selects v2 and requires
debit legs; supply only one of the two fields. Typed `fa invoice` and `fa bill`
accept `--due-date YYYY-MM-DD` for one installment covering the complete invoice
or bill total. Omitting it leaves the item unscheduled rather than inferring
terms from its posting date.
For example, an invoice intent whose first leg debits receivables by 100.00 USD
can carry:

```json
"obligation_maturity": [
  {"ordinal": 0, "status": "contractual", "installments": [
    {"due_date": "2026-03-31", "amount": "60.00 USD"},
    {"due_date": "2026-04-30", "amount": "40.00 USD"}
  ]}
]
```

After a 25.00 USD receipt applies to that leg, aging at April 1 reports
35.00 USD one day past due and 40.00 USD not yet due. Receivable terms do not
enter the liability schedule used by `solvency.cash_flow_test`.
Items without contractual terms, including disputed or missing maturity, remain
in explicit `unscheduled` detail and totals. The certificate
binds the due-date basis, cutoff, bucket bounds, installment detail and complete
application history. It replays at its original recorded prefix after later
postings, and `--from-source C:<open-items-certificate>` reuses a saved prefix.
The `report_certificate` event supplies a replay command with independently
retainable `--expect` JSON of kind `due-date-aging`. MCP accepts `basis: "due-date"`
with `certify: true` through `fa_proof_gl`. Add `--reconcile` to bind the scheduled
and unscheduled amounts to their native control balance; its retained
certificate also replays and verifies offline.

To deliver the due-date aging as a JSONL workpaper, append
`--workpaper-out <new-file>` to its independently retained replay command, or
`--workpaper` to receive the same text inline. The recipient must supply the
complete `due-date-aging` expectation, including its fixed recorded prefix;
current whole-book `read` and `produce` authority are required. The workpaper
lists each original obligation and application once, followed by its remaining
installments with due dates and days past due. Unscheduled items retain their
explicit reasons and separate totals. All amounts and counters are exact decimal
strings, with historical account and currency metadata. MCP `fa_read_replay`
accepts the same independent `expect` JSON and `workpaper: true`.

The due-date reconciliation certificate also exports a workpaper through its
retained replay command, with kind `due-date-aging-reconciliation` in `--expect`.
It includes the complete due-date schedule followed by each native unit's exact
posted, pending and open balances, original open-item count and net difference.
The conclusion identifies both source certificates at the same recorded prefix;
fully paid control units remain visible even when the aging has no open items.
This is a native accounting tie-out, with no external subledger attestation.

For plain effective-date or due-date aging, `bundle produce --expect '<request
JSON>'` checks the independently retained request before exporting. A different
basis, account, cutoff, recorded prefix or set of buckets is refused before
output files are created. The exported verifier command pins the complete outer
certificate, including the aging basis and terms.

Roll-forward lead schedules can also be delivered as independently verifiable
bundles. For example, a cash lead schedule at one fixed recorded frontier:

```bash
fa gl roll-forward --account 1000 --unit USD \
  --from 2026-01-01 --to 2026-03-31 --label "Cash lead schedule" \
  --certify --certificate-out cash-lead.cert --book ./books/acme --json
fa checkpoint create --grant witness --book ./books/acme --json
fa bundle produce --certificate cash-lead.cert --book ./books/acme \
  --out cash-lead.fab --receipt-out cash-lead.receipt --json
fa-verify report cash-lead.fab --key <trusted-checkpoint-public-key> \
  --receipt cash-lead.receipt --json
```

The recipient reconstructs opening stock strictly before `--from`, closing stock
through `--to`, and every posted movement inside the inclusive interval. Each
movement retains its entry digest, leg index, original recorded sequence, class,
supersession reasons and Rule-origin version. Pending reservations stay outside
the schedule; posted resolutions, reversals and Closing entries remain real
movements. Omitting an offsetting debit/credit pair fails verification even when
the closing balance still agrees. Selected zero-valued leaves and units remain
explicit, and amounts use debit minus credit separately for each account/unit.

The receipt or recipient `--expect` must bind the outer roll-forward certificate,
including accounts, units, label and dates. Its nested closing trial-balance
digest alone cannot authenticate the lead schedule. Roll-forward bundles require
the complete four-document registry closure and sequence-selected trunk history.
The complete roll-forward source retained by `fa gl detail --certify` is also
exportable; its portable result is the lead schedule with all movement citations.
MCP uses `fa_proof_gl` with `view: "roll-forward"`, then `fa_notary_bundle` with
the retained `C:<oid>` or complete certificate bytes.

Direct cash-flow and account-rule cash-flow certificates use that same portable
path. A policy states the selected cash accounts and the treatment of non-cash
counterparts. For example, `cash-policy.json` can assign account `4000` to
operating cash flow:

```json
{"name":"operating-cash-v1","cash_accounts":["1000"],"account_rules":[{"account":"4000","activity":"operating"}],"overrides":[]}
```

```bash
fa gl cash-flow --account 1000 --unit USD \
  --from 2026-01-01 --to 2026-03-31 --policy cash-policy.json \
  --certify --certificate-out cash-flow.cert --book ./books/acme --json
fa checkpoint create --grant witness --book ./books/acme --json
fa bundle produce --certificate cash-flow.cert --book ./books/acme \
  --out cash-flow.fab --receipt-out cash-flow.receipt --json
fa-verify report cash-flow.fab --key <trusted-checkpoint-public-key> \
  --receipt cash-flow.receipt --json
```

The recipient reconstructs the complete general ledger, including running
balances, then classifies every selected cash leg exactly once. Gross inflows
and outflows net opposing legs within one entry, unit and activity; a refund or
reversal in a separate entry retains its actual direction. Internal transfers
must cancel inside one entry and unit across distinct selected cash accounts.
Each unit independently reconciles opening cash plus activity to closing cash,
including explicitly selected zero units.

For account-rule policies, the verifier reads all original same-unit counterpart
legs, validates every rule against the historical chart, and reproduces each
classification and its decision basis. When one cash leg stands opposite
counterparts of several activities, as in a loan payment that covers principal
and interest, their own amounts divide it. Any other mixed counterparts, and
counterparts without a rule, require an explicit override. The exact policy,
including unused rules and overrides,
is bound by the **outer policy certificate**; its nested direct cash report or
roll-forward digest cannot replace that pin. Explicit direct assignments also
export, with their own outer cash certificate. These are checks of the declared
classification and arithmetic, without a policy-approval or accounting-treatment
judgment. Split and indirect cash-flow certificates also support portable
export and independent replay. Supply the independently selected request
with `--expect` when exporting. The recipient can pin the outer certificate
digest with `fa-verify report --expect`.

MCP passes the policy object inline to `fa_proof_gl` with `view: "cash-flow"` and
`certify: true`, then exports its retained ID or complete bytes through
`fa_notary_bundle`. Both cash profiles use sequence-selected trunk history and
the complete four-document historical registry closure under whole-book read
and produce authority.

Indirect cash-flow reports accept the same three native cash bases: explicit
`assignments`, `account_rules` with optional whole-leg `overrides`, or exact
`splits`. Choose one classification family, add `cash_policy` for the underlying
cash definition's name, and retain `name` and `adjustments` for the indirect
workpaper. For example, this February policy separates one loan payment into
principal and interest, and cites a depreciation expense leg for its non-cash
addback:

```json
{
  "name": "february-indirect",
  "cash_policy": "loan-cash-v1",
  "cash_accounts": ["1000"],
  "splits": [
    {
      "entry_digest": "<64-hex receipt entry digest>",
      "leg_index": 0,
      "reason": "Customer cash receipt",
      "portions": [{"activity": "operating", "amount": "200.00 USD"}]
    },
    {
      "entry_digest": "<64-hex repayment entry digest>",
      "leg_index": 2,
      "reason": "Loan principal and interest in one bank payment",
      "portions": [
        {"activity": "financing", "amount": "100.00 USD"},
        {"activity": "operating", "amount": "10.00 USD"}
      ]
    }
  ],
  "adjustments": [{
    "entry_digest": "<64-hex depreciation entry digest>",
    "leg_index": 0,
    "category": "non_cash",
    "sign": "debit_minus_credit",
    "reason": "Depreciation expense addback"
  }]
}
```

Replace the example citations with the actual entry digests and original leg
indices from `fa gl detail`. Every selected cash leg must be covered, all split
portions must use that leg's native currency, and their positive exact amounts
must sum to the original leg. Non-cash adjustments still cite whole original
non-cash legs with an explicit category, sign and reason.

```bash
fa gl cash-flow --indirect --income-period FY2026-P02 \
  --account 1000 --unit USD --from 2026-02-01 --to 2026-02-28 \
  --policy february-indirect.json --certify \
  --certificate-out february-indirect.cert --book ./books/acme --json
```

With opening cash 1,000.00 USD, revenue 200.00 USD, the single 110.00 USD loan
payment above, and depreciation expense 20.00 USD, net income is 170.00 USD.
Adding back depreciation gives operating cash 190.00 USD; financing cash is
-100.00 USD, net cash change is 90.00 USD, and closing cash is 1,090.00 USD.
The original payment remains one journal leg with two classified portions.

The income periods must cover the complete cash interval, including overlapping
special periods. Cash, income and adjustments use one fixed recorded prefix.
An explicit basis preserves the existing v1 report and certificate bytes;
policy and split bases use v2, retaining their complete native source certificate
and classification provenance. Replay still takes `kind: "indirect-cash-flow"`
with independently retained account/date/unit selectors, numeric `known_at`,
`income_periods`, and the full original policy. Changing a split reason, an
unused account rule, an override or the classification family is a different
request even when section totals agree. The retained artifact supports native
replay and freshness checks after reopening the book. MCP uses `fa_proof_gl`
with `view: "cash-flow"`, `indirect: true`, `income_period`, the inline policy,
and `certify: true`; `fa_read_replay` takes its retained ID and the independent
expectation. These indirect artifacts remain outside the portable bundle profile.

An aging-to-control reconciliation can be exported as one independently verifiable
workpaper. Choose the account, effective cutoff, recorded sequence and bucket bounds
before receiving the artifact, then supply that same request when exporting it:

```bash
fa gl aging --reconcile --account 1200 --as-of 2026-03-31 --as-known-at 42 \
  --bucket 0 --bucket 30 --bucket 60 --bucket 90 \
  --certificate-out march-reconciliation.cert --book ./books/acme --json
fa checkpoint create --grant witness --book ./books/acme --json
fa bundle produce --certificate march-reconciliation.cert \
  --expect '{"kind":"aging-reconciliation","account":"1200","through":"2026-03-31","known_at":42,"buckets":[0,30,60,90]}' \
  --book ./books/acme --out march-reconciliation.fab \
  --receipt-out march-reconciliation.receipt --json
fa-verify report march-reconciliation.fab --key <trusted-checkpoint-public-key> \
  --receipt march-reconciliation.receipt --json
```

The bundle keeps the original outer certificate and both source certificates. The
independent verifier reconstructs the effective-date aging and the control account's
as-of trial balance from the same authenticated journal prefix and canonical registry
documents. It then checks each native unit's posted net, open net and difference;
pending debits and credits remain separate. The result includes the item drilldown,
control-account cells, historical account metadata and both source digests. A bundle
that verifies can still report a nonzero difference: `reconciled: false` is an accounting result.

Export's `--expect` is the independent JSON request, with a fixed integer
`known_at`; it is required for this family. The recipient's
`fa-verify report --expect <digest>` instead pins the **outer reconciliation
certificate**. A nested aging or trial-balance digest does not authenticate the
complete workpaper. A valid signed production receipt can supply the recipient
binding instead. MCP exposes the same request as a separate `expect` string on
`fa_notary_bundle`, alongside a retained `C:<oid>` or full certificate hex.
Export remains read-only and requires whole-book read and produce authority.

A portfolio reconciliation uses that same portable workflow for either every
posting leaf or an explicitly selected account list. Its export request uses
`kind: "aging-portfolio"`, `scope: "all-posting"` or `scope: "selected"`, and the
original `through`, fixed integer `known_at` and `buckets`; a selected scope also
includes `accounts`. For example, after certifying the all-posting reconciliation
and recording a checkpoint:

```bash
fa bundle produce --certificate march-portfolio.cert \
  --expect '{"kind":"aging-portfolio","scope":"all-posting","through":"2026-03-31","known_at":42,"buckets":[0,30,60,90]}' \
  --book ./books/acme --out march-portfolio.fab \
  --receipt-out march-portfolio.receipt --json
fa-verify report march-portfolio.fab --key <trusted-checkpoint-public-key> \
  --receipt march-portfolio.receipt --json
```

Independent verification reconstructs the complete historical posting chart and
both original sources at one prefix. It checks each selected account in each
native unit, preserves zero-activity leaves and lists uncovered accounts explicitly.
Equal and opposite account differences cannot cancel into a passing result, and
pending reservations remain separate from posted and open amounts. `complete` and
`reconciled` are distinct verdicts; the verification does not establish agreement
with an external subledger. The recipient pins the outer portfolio certificate or
keeps the signed receipt. Embedded recipients can additionally use
`fa_verify::report::verify_aging_portfolio_report_expected` with their independently
chosen `AgingPortfolioRequest`, including the exact all-posting versus selected
scope even when both happen to cover the same leaves. The existing major-2 bundle
and native portfolio certificate formats are unchanged.

Instant-selected certificates also retain their requested instant, observed frontier,
and tick identities. Replay uses those saved brackets even after later ticks or
postings arrive. An open upper bracket is explicit; this is a clock-observation
bucket, without a claim about the physical instant of each commit. The same
instant selector is available on `open-items` and `explain balance`. Ticks are
journaled through the library API and by `fad serve --bootstrap-system`.

Native trial-balance, dimension-filtered trial-balance, statement and open-item
certificates selected by an instant can
also be exported with `fa bundle produce --certificate C:<oid>`. The selected
checkpoint must cover the certificate's retained time frontier, which can be
later than its accounting sequence. `fa-verify report` reconstructs the exact
bucket from the authenticated history and reports the requested instant,
frontier, resolved sequence, bracket identities and source grade. Later ticks
do not reinterpret the original selection. The complete-prefix bundle exposes
every covered record and requires whole-book read and produce authority.

Instant report production currently refuses books with an opening-date policy
or migration history because the checkpoint format does not authenticate the
book's genesis policy. Use a sequence-selected certificate for those books.
The verifier explicitly leaves genesis-policy admission, physical commit time
and external UTC accuracy unjudged; functional-currency reports remain outside
this native report format.

Certified dimension trial balances use the same portable workflow. For example,
certify `fa tb --period FY2026-P03 --dimension cost_center=OPS --certify`, then
produce its `C:<oid>` with `fa bundle produce --certificate C:<oid>` against a
covering checkpoint. The standalone verifier reconstructs the selected value
and its complete descendant hierarchy from authenticated schema controls at
the report's original accounting sequence. It filters each leg's authenticated
dimension tags and recomputes posted and unresolved pending amounts. Later
descendants and later closures do not change an earlier report.

A dimension trial balance can legitimately have unequal debit and credit
totals: only selected tagged legs contribute. The verifier preserves this
dimension-specific behavior while continuing to require ordinary trial
balances to balance. Its JSON result identifies the selected dimension, root
value and complete included value-code set. These bundles still disclose the
complete covered journal prefix and require whole-book read and produce
authority; the dimension filter is not a redaction boundary.

The original call emits two robot lines: `trial_balance`, `balance_explained`,
or `open_items`, followed by `report_certificate`, with the certificate digest
in both envelopes. The certificate records the report's canonical output format
and digest. `--certificate-out` implies
certification. `--certify` retains an immutable, content-addressed certificate in
the book; repeated retention of the same certificate reuses its recorded sequence.
The second line's `bytes` field is its complete canonical encoding as hex.
`fa replay -` and `fa certificate status -` accept those hex bytes, or canonical
binary bytes, on stdin. Replay and status also accept the retained `oid`, either
as 64 hex digits or with a `C:` prefix, from the original book: `fa replay C:<oid>`
and `fa certificate status C:<oid>`. The optional file
or complete bytes remains useful as an external copy. MCP exposes the same flow through
`fa_read_trial_balance`, `fa_read_explain_balance`, or `fa_read_open_items` with
`certify: true`, followed by `fa_read_replay` or `fa_read_certificate_status` with
the returned `oid` or `bytes` as `certificate`.

Certification writes a metadata object and advances the book frontier; it posts
no accounting entry and does not change balances. Uncertified reports, replay and
status do not publish anything.

First retention of a native trial-balance, statement or open-item certificate archives its
producing registry sources when the executable holds that closure and its unit
definitions cover the book's exact units. The immutable `RegistryEpoch` is written
in the same transaction as the certificate. Replay can resolve that saved closure
after a compatible foundation-pin or provenance change. It still verifies every
native read certificate and recomputes the complete historical output byte for byte.
Account-type and entry-class semantics must remain supported, every book unit
must retain its exact meaning, and unknown schema majors refuse. Portable native
statement and open-item bundles carry the archived canonical registry documents. An idempotent
retry of an already retained certificate does not backfill a missing epoch.
Reports with unmatched custom unit tables and historical FX/consolidation laws
keep their existing replay requirements.

The certificate fixes the original `--as-known-at` sequence, including a resolved
HEAD, so later backdated entries can supersede its current status while its
historical report still replays exactly. Before returning `Current`, status also
compares the current report's content with the original. Changes without a later
contributing entry, such as newly created earlier fiscal periods in an as-of
report, refuse with `FA-REF-150`; the original historical report remains replayable.
Stock, `--as-of` and `--activity`
trial balances are supported. The declared scope is `fa-fold-over-prefix` with
`embedded-owner` authority: unsigned replay against retained native history.
Balance explanations bind historical account metadata, evidence references,
reversal lineage, cell history, and the whole-period fold. Open-items certificates
bind the optional account filter, historical account metadata, and application
and reversal lineage. An account absent at the selected snapshot refuses instead
of producing an empty result. All three report families support commit-sequence
and RFC3339 instant selectors; replay preserves the original coordinate even
after later postings or ticks arrive. Signed witness claims, independent offline
bundles, and certificates for additional report families remain unfinished.

### Certified forensic procedures

`fa procedure run <id> --certify` retains a replayable procedure certificate
without publishing a FindingRun into the review journal. `--certificate-out`
also writes a new file and implies certification. Both forms need current
whole-book Read and Produce authority; bank statement drift also needs
Reconcile. Native certification accepts procedures whose complete input
closures have been audited, and refuses unsupported profiles.

```bash
fa procedure run jet.round_amounts --effective-through 2026-03-31 \
  --certificate-out round-amounts.cert --book acme.fabook --json
fa replay round-amounts.cert --book acme.fabook --json
fa bundle produce --certificate C:<oid> --book acme.fabook --json
```

The standalone verifier recomputes `jet.round_amounts` and
`jet.period_end_timing` v1 and v2 from their authenticated source records.
Current v2 accepts an inclusive effective cutoff and selects dated postings
before resolving reversal liveness and replacement supersession. The input
commitment still includes the complete population at the chosen recorded
sequence, including controls and entries beyond the cutoff. Explicit `@1`
reproduces the original algorithm, which takes no effective cutoff.

Corrections export like any other entry. The verifier names a Replacement
by its signed target, the identity `fa replace` gives it, so no later entry
has to refer to it. A signed reference that names a replacement by its
caller's key, as books did before 2026-10-17, is refused, and the producer
will not export a book that stored a replacement that way. What stays
unproven: if such a book holds a replacement that no reversal,
replacement or settlement names (traces also check resolutions; a lot
disposal, revaluation, asset schedule or document claim that names it is
not checked), and its
producer hides how it was stored, the report names that entry by today's
rule. Its
amounts, digests, dates and lineage are authenticated either way. Statement
traces follow the same rule.

`jet.weekend` v1 exports the Saturday/Sunday screen for standalone replay.
The verifier uses each live entry's original document date when present,
otherwise its effective date, including document years outside the declared
fiscal calendar. It reconstructs reversal and replacement liveness at the
saved recorded frontier. This profile takes no parameters or effective cutoff.

`jet.suspense_aging` v3 independently reconstructs settlement residuals on
accounts holding the historical `suspense` role. Fully cleared items do not
contribute age or citations; opposing unapplied items remain open even when
their net balance is zero. Its inclusive `--effective-through` date is optional:
omitting it uses the latest live posting date. `max_age_days` defaults to 7.
The verifier reproduces findings, citations and the work charged for the full
source and residual fold, including payments and reversals outside the cutoff.

`expense.capitalization` v2 exports entries that debit a historical `fixed_asset`
account and credit an Expense account or an account with the `accrued_expense`
role. It reproduces the selected asset amount, unit, scale and account citations
from authenticated original legs and chart controls. It requires an assigned
`fixed_asset` role and takes no parameters or effective cutoff. Both role-based
screens replay assignments at the original recorded frontier, so a later role
change cannot reinterpret a retained result; suspense aging refuses when no
account held its required role.

```bash
fa procedure run jet.weekend@1 --certificate-out weekend.cert \
  --book acme.fabook --json
fa procedure run jet.suspense_aging@3 --param max_age_days=7 \
  --effective-through 2026-03-31 --certificate-out suspense-aging.cert \
  --book acme.fabook --json
fa procedure run expense.capitalization@2 --certificate-out capitalization.cert \
  --book acme.fabook --json
```

`solvency.cash_flow_test` v7 exports both its unscheduled as-of liquidity screen
and its inline contractual-maturity calculation for independent replay.
The verifier rebuilds each currency and legal entity's cash
and liabilities from authenticated postings and historical account roles. Cash
overdrafts reduce that entity's liquid cash; another entity's cash cannot cover
its shortfall, and debit balances in other liability accounts cannot cancel
its obligations. The optional inclusive cutoff applies before reversal and
replacement netting. Findings preserve exact amounts, populations, account and
entry citations, and deterministic work counts.

```bash
fa procedure run solvency.cash_flow_test@7 --param horizon_days=30 \
  --param same_day_order=1 \
  --effective-through 2026-03-31 --certificate-out liquidity.cert \
  --book acme.fabook --json
fa checkpoint create --grant witness --book acme.fabook --json
fa bundle produce --certificate liquidity.cert --book acme.fabook \
  --out liquidity.fab --receipt-out liquidity.receipt --json
fa-verify report liquidity.fab --key <trusted-checkpoint-public-key> \
  --receipt liquidity.receipt --json
```

To find the first unfunded installment, read `data.liquidity_envelopes` on
`procedure_run` or `detail.liquidity_envelopes` on the verifier's procedure
check. Each unit and legal entity has its own row, including funded scopes.
`same_day_order=1` checks payments before receipts on the same day (the default).
`same_day_order=2` checks net cash at the end of each day. The signed inline
schedule assumes no future receipts, so the two orders give identical amounts
but distinct calculation digests. Version 6 retains its original outflows-first
rule and accepts only `horizon_days`.

With a separately authenticated schedule in Rust, `SolvencyCashFlowTest::with_schedule`
can also include expected receipts and commitments. A payment of 100 followed by
a receipt of 120 the next day produces a peak shortfall of 100 from zero opening
cash, even though the horizon ends with 20 left. If both occur on the same day,
only the outflows-first rule flags that shortfall.

`first_breach_date` is the first day cash falls below zero. For arrears this
can be the as-of date. `triggering_entry`, `triggering_ordinal` and
`triggering_due_date` identify the original journal leg and installment.
`triggering_amount_mantissa` gives its unpaid amount after settlement relief.
`peak_deficit_mantissa` measures the largest shortfall through the horizon,
which can occur later. Mantissas are exact decimal strings in the unit's
minor units.

A funded schedule has a null breach date and zero peak deficit. An unscheduled
book screen has a null list. The verifier recomputes the path from the signed
report's disclosed journal inputs. Each row's `certificate_digest` identifies
the liquidity calculation. Use the outer report certificate to authenticate
the book, scope and evidence. Neither result determines legal insolvency.

On a signed cash-flow report, add `--pin-maturity OID:DAY` to `fa-verify report`
for each unpaid installment you want to check. Use the obligation OID and a
contractual due day (days since 1970-01-01) from independently retained records.
Every pin must identify exactly one installment inside the selected schedule.
The obligation OID includes the original due day, so moving a payment can make
the old OID disappear. An absent OID fails verification without guessing a
replacement. A date mismatch on a matched OID reports the daily headroom
difference using the amount still unpaid after settlement.

If your records identify the original journal leg, use
`fa-verify report` with `--pin-installment ENTRY:ORDINAL:DAY:UNIT:ENTITY:UNPAID`.
For example, `--pin-installment 00000000000000000000000000000003:1:40:1:-:200`
checks leg 1 of entry 3, due on civil day 40 in unit 1, with no legal entity
and 200 minor units outstanding. Use 32 hex digits for the entry and entity
IDs, or `-` for an unassigned entity. The day is the original contractual
day, even for arrears. Use the positive amount left after settlement.

You can check funded installments as well as the first payment that caused
a shortfall. Each pin must match one unpaid installment within the report
horizon. Pin each installment once across both flags. A wrong scope or
amount exits 8. Within a matching scope, the verifier reports how much
the difference changes daily headroom from the payment day through the
horizon. For arrears the effect starts on the report's as-of day.

In a standalone liquidity envelope, each installment and receipt must have a
unique ID within its schedule. Availability windows for a single facility
cannot overlap, including their endpoints. A facility can resume the day
after it expires. If expiry or a covenant puts headroom below zero before
any payment, the report gives the breach date without blaming an obligation.

For a standalone liquidity envelope, `fa-verify solvency envelope.bin`
accepts independent `--pin-maturity OID:DAY` and `--pin-credit OID:CEILING`
checks. Use civil days since 1970-01-01 and exact minor units. A changed
value exits 8 and names the affected obligation or facility. The reported
`headroom_delta` is observed daily headroom minus the pinned alternative,
holding other inputs fixed. Its day range is inclusive. Two different
overdue dates can produce a zero delta and still fail the pin.

This portable profile requires a historical `cash` role and a positive checked
`horizon_days` value. Live original entries carrying `obligation_maturity`
select contractual replay: every open liability must have complete declared
terms, explicit settlements relieve the earliest installments first, and the
inclusive horizon includes overdue unpaid amounts. Later installments remain
deferred, disputed obligations remain separately identified, and missing
maturity refuses while the liability remains open. Receivable terms select the
same method but supply no assumed future cash inflow. Fully settled obligations
still require their original evidence references.

The recipient reconstructs the schedule from authenticated entry bytes and
checks each referenced document's book-scoped locator and exact commitment
against its recorded ImportReceipt in the certificate's original prefix. Findings
include the supporting document citations. The receipt proves recorded intake;
this calculation does not establish source-document contents, external terms'
truth, or legal insolvency. Off-ledger commitments and externally supplied
schedules remain outside this portable profile.

Without live maturity terms the existing unscheduled book-balance screen remains
available. Future-effective or reversed declarations do not change that method,
and later receipts, rates, roles or maturity declarations cannot reinterpret a
certificate's original recorded frontier.

`jet.unusual_accounts` v2 also exports for standalone replay. The verifier
reconstructs rare debit/credit account pairs from the authenticated chart and
live postings, counting a pair once per entry even when legs are split or the
same pair appears in both directions. It reproduces the selected pair,
frequency, population, citations and work counts, including historical
reversals. This profile accepts `max_pair_count` and `min_population`; it
refuses the older v1 algorithm and effective-date cutoffs.

The standalone verifier also replays `jet.unusual_preparers`,
`jet.manual_vs_rule`, and `jet.large_round_reversals` v1. Preparer analysis
counts each live entry once per account from its authenticated author, even
when that entry splits an account across multiple legs. Manual-versus-rule
analysis reconstructs the exact rule-origin share in basis points and flags
manual entries on qualifying accounts. These two procedures apply complete
reversal and replacement history before counting. Large-round reversal
analysis instead retains canceled entries and reversals of reversals, checks
roundness in each unit's whole-value scale, and reproduces cross-period
reversal distances within the inclusive `window_days` limit. The observations
do not establish that a principal was authorized or a rule was properly admitted.

`reversal.patterns` v2 and `events.subsequent` v3 export with the same complete
historical journal closure. Reversal patterns reproduce correction chains,
cross-period severity, ordered citations, and deterministic successor selection.
Subsequent events reconstruct the latest period close or reopening from
authenticated control records, then apply the materiality threshold and exact
period-end window, including its first day. Supersession findings retain their
original period relationship even if that period is later reopened. All five
profiles reproduce findings, populations, narratives and work counts at the
certificate's original recorded frontier and require an all-date population;
they accept no effective cutoff or external input handles.

`numbers.relative_size_factor` v1 and `numbers.threshold_splitting` v1 also
export for independent replay. Relative-size analysis preserves separate party
or account groups and units, exact largest-to-second-largest ratios, and
stable ties. Threshold analysis recomputes currency selection, party or account
pair grouping, and complete inclusive date windows from authenticated postings.
Both profiles reproduce every finding, citation, population and work count at
the original recorded frontier, including reversal history. Their v1 contracts
take no effective cutoff; the threshold and floor are declared integer mantissas
in the selected currency. These are statistical observations, not determinations
of a reporting obligation or wrongdoing.

`aging.open_items` v1 exports for standalone replay with a required inclusive
`--effective-through` date and three strictly ascending `bucket_1`, `bucket_2`
and `bucket_3` day limits (defaults: 30, 60 and 90). The verifier independently
reconstructs open amounts from the complete historical application and reversal
history before aging them. Debit and credit balances remain separate for every
account and unit. It reproduces all bucket amounts, oldest-item citations,
severity and work counts; JSON carries monetary mantissas as decimal strings.
Payments and reversals effective after the selected date cannot change its
earlier result.

`ponzi.net_investment` v5 exports investor principal schedules for independent
offline replay. The recipient reconstructs registered party identities,
historical cash and investor-capital roles, exact cash attribution and declared
principal transfers from the authenticated journal. Cash attribution and
transfers respect each currency and legal-entity partition. Ambiguous cash
attribution stays explicitly unresolved; vendor payments and unmarked fees cannot become investor principal
by inference. The verifier reproduces every claim or net-winner amount,
cohort observation, citation and work count, with monetary mantissas represented
as decimal strings. The optional inclusive cutoff applies before reversal and
replacement netting; later postings or role changes cannot reinterpret the
retained result. This verifies the declared mechanical schedule, without a
conclusion about fraud or legal entitlement.

```bash
fa procedure run ponzi.net_investment@5 --param cohort_window_days=90 \
  --effective-through 2026-03-31 --certificate-out net-investment.cert \
  --book acme.fabook --json
fa checkpoint create --grant witness --book acme.fabook --json
fa bundle produce --certificate net-investment.cert --book acme.fabook \
  --out net-investment.fab --receipt-out net-investment.receipt --json
fa-verify report net-investment.fab --key <trusted-checkpoint-public-key> \
  --receipt net-investment.receipt --json
```

`graph.round_trips` v2 exports both two-account returns and cycles through
up to eight asset accounts (`max_hops=2..=8`).
The verifier reconstructs capacity-conserving credit-to-debit allocations from
original legs. At two hops it pairs the earliest eligible unused return; above
two it independently searches chronological alternatives for the first complete
simple cycle, consuming each transfer at most once. All hops have the same
exact amount, unit and entity within the inclusive date window, and each comes
from a distinct entry. The verifier checks authenticated asset-account types,
period-end severity, ordered path citations and exact work counts. Exhausting
the declared search budget refuses the entire result, including findings found
before the limit. JSON lists the cycle's entries and accounts in path order
and carries its monetary mantissa as a decimal string. These are reproducible
motifs, not tracing-law allocations or conclusions about wrongdoing.
The portable profile requires all four parameters (`max_hops`,
`max_search_steps`, `period_end_days`, `window_days`) and takes no effective
cutoff.

`graph.circular_flows` v2 and `graph.layering` v3 also export for independent
offline replay. Circular flows find chronological cycles within strongly
connected account groups and retain the smallest amount along each path.
Layering finds chronological pass-through chains with a minimum share
forwarded at each hop. The verifier reconstructs the transfers from original
posting legs, keeps units and legal entities separate, and checks the complete
findings, ordered citations, exact retained amounts, work counts and graph
decision witnesses. It uses its own graph traversal and refuses the whole
report if its resource bound is exhausted.

The circular-flow profile accepts `max_hops` (2 through 8),
`min_retention_bps` and `window_days`; layering accepts `min_hops` (2 through
8), `min_passthrough_bps` and `window_days`. Their defaults are retained in
the certificate. Both profiles use the complete population at the saved
recorded frontier, including reversal and replacement liveness, and take no
effective-date cutoff or external input handles. Earlier algorithm versions
remain outside these portable profiles.

`graph.party_circular_flows` v2 and `graph.party_layering` v3 export the
corresponding counterparty analyses with the same parameter inventories and
resource bounds. These can reveal party cycles and pass-through chains whose
legs all use a shared clearing account. The independent verifier reconstructs
the PAID projection from each original leg's party dimensions and the
historical Party declarations. Exactly one raw party tag identifies a node;
missing or multiple tags identify the book. Known dimension identities map
to their declared parties; undeclared identities remain literal nodes.

Projection occurs before exact transfer allocation, and self-transfers are
removed only after consuming their original capacity. Replay checks the
historical party labels, ordered entry citations, retained amounts, complete
population and work counts. Units and legal entities remain separate. These
profiles likewise require the complete authenticated population at the saved
frontier, accept no effective-date cutoff or external handles, and refuse the
whole result on exhausted traversal bounds. A reproduced party motif is an
analytical finding; it does not establish beneficial ownership or wrongdoing.

```bash
fa procedure run graph.circular_flows@2 --certificate-out circular-flows.cert \
  --book acme.fabook --json
fa procedure run graph.layering@3 --certificate-out layering.cert \
  --book acme.fabook --json
```

Corrected books can be exported. The verifier names every Replacement by
the identity its signed target gives it, and checks the paired reversal and
target lineage before applying the date cutoff. A future-effective reference
may resolve an identity without changing the earlier dated result; a
reference recorded after the certificate's frontier cannot. The producer
exports no procedure of a book that stored a Replacement under its caller's
key (books before 2026-10-17). Legacy identity aliases and migration-only
identity witnesses remain outside this portable profile and are refused.
These restrictions leave native replay
available in the original book. Statistical findings remain observations with
citations, without establishing fraud or the validity of approval admission.

### Typed posting plans

The library, CLI and MCP can rehearse an entry through the actual posting
kernel, export its bounded canonical bytes, and commit that same intent later.
The embedded API uses a typed `PostIntent`:

```rust
let intent = fa::PostIntent::new(request.proposal, request.approvals)?;
let plan = book.plan(intent, &request.capability)??;
let saved_bytes = plan.canonical_bytes()?;
let restored = fa::PostPlan::decode(&saved_bytes)?;
let posted = book.commit_plan(restored, &request.capability)??;
```

For an existing book and an entry intent file:

```bash
# Run the posting laws, review the exact result, and save a new binary plan.
fa post --book ./books/acme --intent entry.json \
  --dry-run --plan-out entry.plan --json
# Commit the reviewed artifact with the same caller and grants.
fa commit --book ./books/acme --plan entry.plan --json
```

`reverse`, `reserve` and `resolve` also accept `--dry-run` and optional
`--plan-out`. Rehearsing a hold acquires no reservation, and rehearsing a void
releases nothing. On the ordinary owner CLI, the explicit `commit --plan`
confirms the authenticated artifact; use the same `--as` and `--grant` values
on both calls.

The robot `plan` event includes the exact legs, effective date, lineage,
evidence references, snapshot, effects digest and complete canonical `bytes`
as hex. `--plan-out` creates a private binary file and refuses an existing
path. Without a file, forward `data.bytes` on stdin to `fa commit --plan -`.
Commit emits `plan_committed`; an exact retry sets `already_recorded: true`.

An MCP server launched with the bounded Preparer profile below can use
`dry_run: true` on its posting tools, then pass the returned `data.bytes`
as `plan` to `fa_post_commit_plan`. Both calls use the exact fixed launch
capability. Per-call identity or grant overrides remain forbidden; the
default Agent profile still refuses trunk posting and planning. A void can
be previewed, but its MCP commit remains refused with `FA-REF-007` until the
separate confirmation exchange exists. A plan cannot replace that exchange.
Plan output identifies the actual `embedded-owner` or `mcp-launch-config`
authority. A CLI dry run accepts `--balancing`: the plan binds both the
requested and the admitted amount (`requested` and `moved`). Dry runs do not
collect new approvals.

For a single direct posting, `fa post --intent entry.json --record-refusal`
asks the book to retain an eligible accounting refusal **and the original
prepared request**, including its legs, sealed fields, evidence references
and ordered approvals, under the caller's idempotency key. Use this when
recovery after a lost response matters and retaining the request is appropriate.
A retained refusal advances the book sequence once without posting an entry.
The command keeps the refusal exit code. With `--json`, `data.detail` carries
`outcome_vid`, `recorded_at` and `already_recorded`. Retry unchanged to
recover the receipt. The book can compare freshly sealed fields while the
keys are available. Older digest-only receipts require exact prepared bytes.
**Use a fresh key for corrected content.** Authorization
failures and conflicts do not create refusal records. The MCP `post` tool
uses `record_refusal`. Omit the option for dry runs, reviews, drafts,
scenarios, batches and balancing.

Planning runs the same balance, period, evidence, capability, approval,
settlement, reservation and balance-limit checks as posting, then aborts the
prepared transaction. It publishes nothing and consumes no idempotency key.
The artifact preserves the original sealed proposal, supplied approvals and
resolved entry preview. Its authenticated certificate binds the book,
principal, capability commitment, proposal, native staged effects, snapshot,
security-policy epoch and capability expiry. No capability is created from
the artifact; the caller supplies current authority again at commit.

A plan requires the same accounting state. A new posting, period transition,
policy change or approval requires a fresh plan; metadata-only commits
(retained report certificates, register and accumulator checkpoints) do not
invalidate it. Neither does a clock record, which fad's timed work makes
every second, unless the posting reads the clock: a timed hold's deadline,
the due check of a resolution that posts a hold, and a capability's daily
spending limit all do, so a newer record invalidates such a plan. A batch
plan, and a plan whose amounts depend on an aggregate (such as closing,
revaluation, elimination and prior-period adjustments), needs its exact
basis: any publication invalidates it. A mismatched plan refuses with
`FA-REF-034` (exit 6), and current authorization is checked before protected
book observations. Commit repeats the posting checks and compares the actual
staged effects before publishing. An exact retry of a successfully committed
plan returns the original entry and sequence without another write.

The committed transaction also retains the complete plan in an immutable
graph `Certificate` with a `CITES` edge from the entry. Its public digest is
a graph locator. The pinned substrate has no public generic application
object store, so this slice leaves the native `Entry.plan_certificate` field
absent instead of treating that digest as a substrate object ID. Planning
requires any needed approvals to exist already. Planning before approval
collection and rebasing through portable read witnesses remain unfinished
under `fa-we7`; atomic batches (`fa batch`), draft promotion
(`fa draft promote`) and issued session tokens (`fa capability issue`) exist.

The library's `PostBatch` and portable `BatchPlan` also accept several
foreign settlements atomically when every member is an Original or Adjusting
settlement of a distinct existing target leg. Prepare each member with
`prepare_fx_settlement`, then use the ordinary batch or batch-plan methods.
Every member retains its own rate evidence, exact carrying relief and explicit
realized-FX effects. One publication records them all, and an exact retry
returns that original outcome. A portable plan requires its exact recorded
prefix; an intervening publication requires a fresh plan. Mixed mutation
batches, two applications to the same target leg, staged foreign targets and
FX case promotion remain unsupported (`fa-pvt7`). Native drafts can retain
independent settlements under the same source and distinct-target checks,
then rehearse and promote their reviewed effects with independent approval.

For one accounting entry, `prepare_fx_settlement_group` accepts distinct
existing target legs under one explicitly shared Settlement Rate document.
Each item keeps its own ordered conversion, cash and realized-FX effects;
every carrying amount is derived at the same prefix and checked again by
posting. One ordinary PostPlan records the complete group, and one reasoned
reversal restores every item's exact recorded native and base relief. Group
entries can join supported independent settlement batches and native drafts;
replacement pairs and case promotion remain unsupported. Mixed mutation,
multiple rates, multi-target applying legs and typed payment differences
remain unfinished on `fa-pvt7`.

The existing `post --intent` path accepts this same group: put consecutive
cash/application pairs in the intent's `legs`, with one target per application,
and use the `fx` declaration below. Each cash amount must equal its retained
rate conversion. Preview and commit the single entry with:

```bash
fa post --book ./books/acme --intent fx-group.json --dry-run \
  --plan-out fx-group.plan --grant read --grant post --json
fa commit --book ./books/acme --plan fx-group.plan \
  --grant read --grant post --json
```

For the existing group review workflow, use those cash/control pairs with
empty `settles` lists and add
`"payments":[{"payment_leg":1,"targets":[{"entry":"<invoice-vid>","ordinal":0}]}, ...]`.
Keep the same `fx` declaration. `fa settle --intent fx-group-review.json
--review-out fx-group.review --grant read --grant post --json` allocates the
targets before deriving the complete FX entry. Each pair must allocate its
full foreign amount to one target; additional eligible but unused targets
remain in the review and are validated. The applying ordinals in the exported
review refer to the expanded entry. Use the existing `settle approve --review`
workflow with an independent Read/Approve principal, then `settle --review
--approval ... --dry-run --plan-out ...` to save the ordinary PostPlan before
commit. Approval publications may advance the review's basis while its full
effects and allocation observations stay identical. After an uncertain
commit, retry the saved PostPlan; a consumed review requires fresh review.

The CLI uses the same construction for each member of a batch intent. Declare
functional-currency cash and the fully applied foreign control leg, plus
`"fx":{"law":"SettlementCarryingBasis","rates":["D:<rate-oid>"],"conversion_account":"2990","realized_fx_account":"4900"}`.
Each target must already exist. Base amounts come from retained history and
the selected Settlement Rate; caller-supplied base amounts remain refused.

For same-unit foreign cash, a mixed native/foreign `fa settle` group can instead
declare `"fx":{"law":"SettlementSpotCarrying","rates":["D:<rate-oid>"]}`.
Keep its complete native legs and `payments` selections; each foreign applying
leg names one original SpotClose/PeriodAverage target. Retained Settlement
quotes must be dated exactly at the payment's effective date. The kernel values
all complete legs independently and checks that the applied portion's quoted
base amount equals its journal-derived RemainingCarryingValue relief. An
unapplied remainder stays visible separately. No residual is absorbed and no
FX difference leg is inferred: changed carrying rates or allocated revaluations
require the explicit conversion/release path. Reviews, approvals, saved plans,
retries and independent functional-report verification use the same law.
This v1 profile cannot use a payment leg with outgoing applications as a new
foreign carrying source.

An exact foreign-payment undo or redo can now be the sole monetary entry in
a dedicated native draft. Open the draft, then use
`fa reverse <entry-vid> --reason WrongAmount --effective <day> --draft <name>`
with the required evidence and authority. Reversing the published undo
reapplies its recorded payment. The draft preserves the original native and
functional relief, including each allocated valuation component; it never
reprices the payment. Scratch rehearsal leaves trunk unchanged, and independent
Human promotion checks current capacity, source liveness and reversal lineage
before publishing once. Exact retries return the retained outcome. Companion
entries and multiple reversal intents in that draft remain refused.

A Post-only Agent must be explicitly confined to that draft's branch. Its
source, every predecessor and applied-to target, and all generated effects
must fit its capability before the CLI loads the source payload. This grants
no general Read access. An unconfined planner needs Read and Post; promotion
also rechecks the retained planner's current authority before loading source
history, so a Human approver cannot substitute for a revoked planner.

For an embedded owner, retain the same Read and Post grants on both calls:

```bash
fa batch --book ./books/acme --intent fx-batch.json --dry-run --plan-out fx-batch.plan --grant read --grant post --json
fa commit --book ./books/acme --plan fx-batch.plan --grant read --grant post --json
```

### Issued Human operator tokens

The ordinary CLI and daemon accept issued Human operator tokens for authorized
period transitions, approvals and checkpoints. The token must have both a
Human profile and Human operator kind, with an explicit `approve`, `close`,
`reopen` or `witness` operation. Every command still requires its own operations;
holding `witness` never grants `close`, and opening a period with due scheduled
reversals still needs `post`.

```bash
fa --token controller.token --book ./books/acme \
  period close FY2026-P03 --reason Scheduled --yes --json
fa --token witness.token --book ./books/acme --via fad \
  checkpoint create --json
```

`--yes` or a reviewed `--plan` confirms an otherwise admitted operation. Token
identity, grants, scope, expiry and revocation remain fixed, and independent
approvals still apply. Plan output shows how to commit with the same token;
single-entry and batch void plans retain their exact capability binding and
idempotent retry behavior. File reads and writes remain confined to the caller's
working directory or the daemon's configured file root. A working directory
inside a book directory confines them to nothing: commands that name no host
file still run, and one that names a host file is refused. A principal's own
`--sign-key` or `--endorse-key` file is read as given, by the client; a
command that fad answers refuses it.

MCP retains its Agent/Preparer ceiling and rejects these operator tokens. Tokens
whose operations fit that ceiling retain the restricted confirmation behavior
on both CLI and daemon routes, including Human Preparer tokens. Timed daemon
commands check current token admission before requesting a fresh observation and
again before publication; a token that expires at the intervening tick cannot
publish the requested checkpoint.

### MCP launch authority

The stdio server uses MCP `2026-07-28`. Clients discover it with
`server/discover` and send `io.modelcontextprotocol/protocolVersion` and
`io.modelcontextprotocol/clientCapabilities` in each request's `params._meta`.
Legacy `initialize` negotiation is refused. Resource refusals retain their
structured `error.data`, including the launch authority.
Resource reads have private, zero-lifetime cache hints because their URIs
resolve the current book state.

Start the stdio server against a book the operator has already prepared:

```bash
# The default Agent session: read reports and verify the journal.
fa-mcp --book ./books/acme --principal accounting-agent
# A trusted operator can explicitly allow ordinary accounting posting.
fa-mcp --book ./books/acme --principal rent-preparer --profile preparer
# An explicit grant list is the entire selected set, not an addition to defaults.
fa-mcp --book ./books/acme --principal report-reader --profile agent --grant read
```

The default principal is `mcp-agent`; the default profile is `agent`.
Both profiles default to `read`, `post`, and `verify`. An explicit, nonempty
`--grant` list selects only the named operations within the profile's ceiling.
Agent permits `read`, `post`, `verify`, `reconcile`, `produce`, and `partial_view`;
Preparer also permits `post_softclosed` and `maintain`. A grant outside that ceiling refuses
startup. Preparer is a bounded Human template, not an unrestricted owner.

Register maintenance (`registers advance` and `registers materialize`) requires
`read`, `verify`, and `maintain`; read/verify authority alone cannot publish
cache cells or a cursor. The embedded methods also require the caller's principal
and current capability. A Preparer session needs an explicit grant list containing
all required operations; the Agent launch template excludes `maintain`. An MCP
Preparer retains AI-operator provenance when maintaining derived state, and an
Agent-profile capability still cannot write trunk. Verification continues to
require only `read` and `verify`.

An Agent's accounting posts to trunk reach the kernel and refuse with
`FA-REF-013`. Instead it plans them into a draft (`fa draft new <name>`, then
the same post with `--draft <name>`; over MCP, launch with `--cluster fa.draft`).
A Human holding `approve` who is not the draft's owner runs `fa draft promote`:
every planned intent is admitted again against current trunk and posts in one
batch, with the Agent still the entries' principal. An explicitly
launched Preparer can make ordinary, evidence-backed posts under its own fixed
principal. Book creation, chart/period preparation, document intake and approvals
remain operator work. Both profiles can use the certified report and retained
replay tools above when they hold `read`; certification retains metadata without
posting an accounting entry. Register maintenance additionally requires `verify`.

The server resolves `--book` or `FA_BOOK`, optional `--keys`, principal, profile,
and operations once at launch. Tool calls cannot supply `as`, `grant`, `yes`,
`keys`, `book`, `principal`, `profile`, or `via`, including null or false values.
Resource reads use the same book. Successful responses and structured refusals
identify the actual launch authority; report data remains in the first content
block. A separate operator-controlled session is required to change identity
or authority. Dangerous commits refuse with `FA-REF-007`; a plan or approval
file cannot substitute for the separate confirmation exchange that remains
unfinished.

Each book operation takes the configured writer lease. It waits up to 30
seconds while another command holds it. If a running `fad` or another writer
keeps it, the server refuses instead of forwarding authority
through the daemon's unauthenticated protocol. This is a trusted launch binding.
An issued capability token (`fa capability issue`, `fa-mcp --token`) binds a
session to an issued identity. In the hosted workflow, `fad serve --mcp stdio
--token` admits a scoped Agent to its draft and refuses a different branch,
account or period. The allowed proposal reaches trunk only when an
independent approver promotes it over the same daemon's socket. Host file
arguments use the server process's filesystem access. Over the daemon socket
they must lie under `fad serve --files-root`, which may not lie inside any
book directory. A path inside a book directory (one whose `store/` holds the
store's `manifest.root`) is refused. So is a file in a key file's format: a
book key file's three lines of 64 hex characters, or a signing key's one such
line in a file only its owner may read. A key file with other text added,
or padded past 64 KiB, still passes, so keep key files outside the root. A
further check compares device and inode numbers, to catch other spellings of
the served book's directory and its `book.keys`; an explicit `--keys` file
is kept out of the root when fad starts. That check does not exist off unix,
and a network or FUSE mount that reports other device numbers for the same
file escapes it. The directory and format checks apply on every platform.

### Embedded execution

`AsyncBook<V>` accepts the caller's `PurposeContexts` for each operation and
uses the supplied filesystem for both the journal and external document bytes.
It owns no runtime. The `Book` convenience API creates a production runtime
for its synchronous operations and delegates to the same implementation. This lets a host application or the
lab runtime supply cancellation, budgets, scheduling and filesystem faults
without a second accounting implementation.

After reopening a directory, call
`book.certify_report_with_history(principal, &capability, selection, Some(seq))`
on a mutable `Book` with whole-book Read and Produce authority. On
`AsyncBook`, pass the purpose contexts first and await the result. The call
loads retained history as needed without advancing the journal. Even a
functional report at HEAD must authenticate the original entries behind its
valuations. Use `certify_report` when that history is already resident.
To replay supplied bytes, use `replay_report_artifact_for_with_history` with
the expected report and independently obtained digest.

Tick recording, bounded expiry and reversal sweeps, and their backlog reads
also use this async core. The `Book` timing adapters accept the caller's
context. The kernel takes automatic effects only from a corroborated committed
tick; a failed description seal aborts the current batch without advancing
its cursor. These are committed-tick semantics, not a guarantee of clock accuracy.

The lab smoke tests cover a posted entry, exact expected register cells,
external evidence, virtual sync latency, crash/reopen, idempotency, caller
cancellation, tick-driven expiry and reversal, and an injected write failure.
Additional daemon lab tests exercise bounded expiry and reversal cycles,
clock uncertainty, stale ticks, cancellation and partial request frames
across virtual timer wakes. These test sources require the normal Rust gates;
source inspection alone does not establish a passing simulation campaign.
The full registered crash-point
matrix, concurrency exploration and 1,000-seed Genesis campaign remain open
under `fa-0fl`; these smoke tests do not establish that broader claim.

The posting and period kernels also expose owned prepared transactions.
Their ordinary entrypoints prepare and commit through the same code.
Preparation retains the substrate's original witnesses; commit rechecks the
acting capability's expiry at the current frontier and validates those
witnesses without refreshing them. This permits controlled interleavings
between preparation and publication while preserving the accounting laws.
Period opening also witnesses the population of reversal schedules, including
an empty population, so a newly due schedule invalidates a prepared opening.
The filesystem fault tests currently cover consistently anchored paths;
relative-path alias handling in the substrate simulator is tracked by `fa-n4m`.

### Leg projection verification

`fa verify projections` compares stored leg mirrors and graph edges with the
canonical entry payloads at one committed snapshot:

```bash
fa verify projections --book ./books/acme --json
```

The check derives leg identities from each entry, so a missing `HAS_LEG`
edge cannot conceal a missing projection. It checks exact scalar mirrors,
wide-amount fallback bytes, labels, and all `HAS_LEG`, `POSTS_TO`, `IN_UNIT`
and dimension `FOR` edges. Pending and staged migration entries are included.
The command returns deterministic counts on success or exit 8 with drift
details, and never writes. The same target is available through
`fa_book_verify` in MCP; `Book::verify_projections` and
`AsyncBook::verify_projections` also accept an explicit historical sequence.

Ordinary postings and scheduled reversals now publish unit and dimension
edges together with the entry. Prefixes created by older versions can report
those previously omitted edges as missing. Verification reports that
condition without repairing it. Recovery is explicit, never automatic on
open:

```bash
fa recover projections --dry-run --book ./books/acme --json
fa recover projections --yes --book ./books/acme --json
```

The dry run loads the complete native history, checks every source entry
against its creation, and previews the mirror and edge changes at that head
without writing. Publishing needs `--yes` and read, verify and schema_change
authority (never an Agent profile on trunk, and host-only over MCP). It
rechecks the exact head, publishes every change in one commit, and then runs
both the projection and the open-item checkers again. A clean book publishes
nothing. Orphan legs, occupied identities and deleted edges, whose spent
identities the substrate cannot re-create, are refused with nothing written.
Applied counters and settlement edges retain their separate
`fa verify open-items` check.

### Entry accumulator checkpoints

The CLI can publish a checkpoint over the book's entry prefix and
recompute the stored chain from the journal:

```bash
fa checkpoint create --grant witness --book ./books/acme --json
fa verify accumulator --book ./books/acme --json
```

Publication requires witness authority; an Agent profile cannot publish on
trunk. Verification reports `verified_through`, the newest checked prefix,
so later postings are covered only after another checkpoint. With no stored
checkpoints it returns `status: "no_checkpoints"` and a null
`verified_through`. A corrupt state or broken chain produces exit 8 and a
finding; checkpoint creation refuses a corrupt predecessor. Verification
and proof generation also reject later rewrites or retirements of checkpointed
entries, even when the original historical snapshot is still readable.
These states cover entries, including control entries, and every journaled
attestation, import receipt, custody transfer and supplemental-evidence record
after the state's recorded evidence boundary. A state from before this boundary
existed covers entries alone and stays valid; the next state extends it. A
rewrite of any covered record fails `fa verify accumulator`. The library also signs
each published checkpoint with the book's Ed25519 key
(`Book::checkpoint_public_key`) as a `TransparencyCheckpoint` and produces
evidence bundles with detached production receipts (`Book::produce_bundle`);
`fa-verify checkpoint|scope|bundle` check them. The CLI exports both (see
below); witness cosignatures exist (`fa checkpoint witness`), while journaled
witness policies and key rotation remain unfinished (`fa-qtfd`). The
[CLI tests](./crates/fa-cli/tests/notary.rs) exercise persistence, later
postings, authorization and real storage corruption.

New signed checkpoints bind the complete Entry digest of the latest
TimeEvidence in their covered prefix, including an observation whose payload
says it is uncorroborated. Bundle and report receipts copy the selected
checkpoint's binding, so a later clock observation cannot change the evidence
for an older export. Books with no tick and historical checkpoints originally
published without a binding retain `None`. Accumulator verification rejects
later checkpoint rewrites, including a re-signed removal of an existing time
binding. These references identify recorded evidence; they do not assert an
exact physical production time.

### Portable proofs and the offline verifier

Export one of the existing recorded states without creating a new checkpoint
or changing the book. Omit `--state`, or use `latest`, to select the newest
recorded checkpoint. A full 64-hex state digest selects a historical one.
The exporter verifies the retained chain first and refuses damaged history.

```bash
# Publish a checkpoint separately, using witness authority.
fa checkpoint create --grant witness --book ./books/acme --json
# Save its raw 80-byte statement and a complete prefix proof.
fa proof checkpoint --state latest --out acme.checkpoint --book ./books/acme --json
fa proof prefix --state latest --out acme.prefix --book ./books/acme --json
# Export an exact account/unit recomputation through an inclusive civil date.
fa proof balance --account 1000 --unit USD --as-of 2026-09-30 \
  --state latest --out cash.balance --book ./books/acme --json
```

Select the same explicit state digest for separate exports if another writer
may publish checkpoints between commands. `proof inclusion --entry <vid>`
proves one entry's inclusion; `--with-record` also supplies its payload for
recomputation. `proof consistency --state <old-oid> --next-state <new-oid>`
proves extension between two recorded states.

After independently establishing trust in the checkpoint, an outsider can
check the raw files with no book, keys, accounting dependencies or network:

```bash
fa-verify prefix --proof acme.prefix --checkpoint acme.checkpoint --unsigned-checkpoint --json
fa-verify balance --proof cash.balance --checkpoint acme.checkpoint --unsigned-checkpoint --json
# A consistency check additionally names the producer's claimed new statement.
fa-verify consistency --proof extension.proof --checkpoint old.checkpoint \
  --next-checkpoint next.checkpoint --unsigned-checkpoint --json
```

These checkpoints are unsigned, and `--unsigned-checkpoint` says so: you trust
the 80-byte statement through some other channel. The signed alternative needs
no side channel beyond the book's public key, which every export names as
`checkpoint_public_key`:

```bash
fa proof signed-checkpoint --state latest --out acme.ckpt --book ./books/acme --json
fa-verify prefix --proof acme.prefix --checkpoint acme.ckpt --key <checkpoint_public_key> --json
# An evidence bundle: one account's month, a recomputed balance, a signed receipt.
fa bundle produce --account 1000 --from 2026-03-01 --to 2026-03-31 \
  --balance 1000:USD:2026-03-31 --out cash.fab --receipt-out cash.receipt --book ./books/acme --json
fa-verify bundle cash.fab --key <checkpoint_public_key> --receipt cash.receipt \
  --account <cash_account_vertex_id> --from 20513 --to 20543 --json
```

Obtain the book's trusted public key and the account vertex ID independently.
On a trusted copy of the book, run
`fa explain register 1000 --period FY2026-P03 --book ./books/acme --json`.
Prefix the hexadecimal digits in `data.account_vid` with `0x` for the verifier.
Supply all three scope arguments to require that account and date interval.
The inclusive day numbers 20513 and 20543 mean March 1 and March 31, 2026.
A valid bundle for another account or interval returns exit 8. Omitting the
three arguments verifies the bundle and reports the scope it actually covers.
To require a particular signed checkpoint, add
`--expect-checkpoint <checkpoint_oid>` using an OID you retained independently.
A different signed checkpoint returns exit 8 even when the account and dates match.
The checkpoint, completeness, receipt and requested scope each have their own
result in the JSON. The verifier reports exact amounts as integer mantissa strings.

The account and dates select the bundle's entries. Adding `--balance` also
discloses every journal record payload in the checkpoint prefix, including
records outside that selection. Omit `--balance` for scoped entry disclosure
without the full-prefix balance proof.

`--out` creates a private raw binary file and refuses to overwrite an existing
path. Without it, the `proof_exported` event includes complete hex bytes and
checkpoint metadata. Binary proofs are bounded to 64 MiB; inline JSON has the
smaller daemon frame bound. The standalone verifier returns exit 2 for usage,
5 for I/O failure, and 8 for failed verification.

The embedded entrypoints are `Book::export_proof` and
`AsyncBook::export_proof`, using `ProofRequest` and `ProofKind`. They check
the holder, book scope, current expiry and journaled revocation, and require
both Read and Produce before scanning protected history. MCP exposes
`fa_notary_export` with a `kind` selector and inline results in the on-demand
`fa.notary` cluster (launch `fa-mcp --cluster fa.notary`). Its fixed launch
capability must include `--grant read --grant produce`; per-call authority
and host output paths are refused. Complete-prefix and balance proofs disclose
every journal envelope, so they require whole-book read authority.

### Documents an enrolled connector signed

A document an agent uploads is self-sourced: it needs a review before an entry
may cite it as evidence, and `jet.self_sourced_evidence` reports entries that
cite only such documents. A transcript the uploader writes itself proves nothing
more, so `fa document add --connector ... --transcript ...` alone is refused
(`FA-REF-084`). What turns a retrieval into outside evidence is the
connector's own Ed25519 signature, under a key the book enrolled for that
connector, document kind, party and account. The private key belongs to the
connector's own process or principal, never to the agent that posts entries:
an agent that can read it can give any bytes the grade. `fa --token <file>
doctor` warns (`connector_keys`) when a file in that token's folder holds the
private key of a connector the witness policy in force enrols. It looks only
there, at files of the key-file form (one line of 64 hex characters), and a
command fad answers does not make the check: the caller's files are not
visible to the daemon.

Enrol the key with `fa checkpoint policy-set`. Like any witness policy change
it is planned, approved with `fa approve --proposal <proposal_digest>`, and
committed with `--plan policy.plan --approval <approval_vid>...`:

```bash
fa checkpoint policy-set \
  --witness '<64-hex>:bank-feed|purposes=connector|connector=fa-import|kinds=BankStatement|party=first-national-bank|accounts=1000' \
  --quorum 0 --reason "enrol the bank feed" --dry-run --plan-out policy.plan \
  --grant rule_change --book ./books/acme --json
```

A connector key needs `connector=`, `kinds=`, one or more `party=` and
`accounts=`, and vouches for nothing outside them; a proposal without them is
refused, because the key would be recorded and every transcript it signs
refused. The plan shows the approvers the key's `connector_scope`.

Then add the document with what the connector signs:

```bash
fa document add march.csv --kind BankStatement --mime text/csv \
  --connector fa-import:1 --transcript "GET /statements/2026-03 200" \
  --signer-key <64-hex>@first-national-bank --account 1000 --sequence 1 \
  --retrieved-at 2026-03-31T18:00:00Z --book ./books/acme --json
```

Without `--signature` nothing is written: the refusal gives the document's
`doc_commit`, the transcript digest and the exact message bytes
(`fa:connector-transcript-signature:v1`) for the connector to sign. Repeated
with `--signature <128-hex>`, the document is graded `Connector`, counts as
outside evidence and is citable without a review; the same command repeated
finds it recorded and writes nothing. A key not enrolled as a connector, a
kind, party or account outside its scope, a signature made for another book or
a transcript changed after signing is refused (`FA-REF-084`, exit 3), and so is
a second document under a sequence number already used; none of them leaves
anything behind. `--retrieved-at` must be a whole second.

`fa explain evidence <entry>` shows each such document's
`connector_attestation`: the connector, its version, the key, party, account,
sequence, retrieval time, transcript digest, and what that proves and does
not. An evidence bundle leaves the attestations out unless asked, because
they name the document's party and account, and the witness policy they are
checked against names those of every enrolled connector. A bundle of the whole
journal prefix carries that policy anyway, as it carries every record; one
scoped to an account or to entries carries it only with the switch. Without
the switch, `fa bundle produce` warns how many cited documents carry a
connector's signature it left out. With `--with-connector-proofs` (bundle
format 1.4),
`fa-verify bundle` checks each signature offline, under the policy in the
bundle, as its `connector_provenance` check.

### Documents their issuer signed

A bank that signs its own statements makes them outside evidence as well.
Enrol its key as a document signer for one kind and one party (`fa checkpoint
policy-set --witness '<64-hex>:bank|purposes=document_signer|kinds=BankStatement|party=first-national-bank'`,
planned, approved and committed like any witness policy change), then add the
statement with the bank's signature over its commitment
(`fa:document-signature:v1`): `fa document add march.csv --kind
BankStatement --mime text/csv --signer-key
<64-hex>@first-national-bank --signature <128-hex>`. The document is graded
`ThirdPartySigned` and needs no review. A key enrolled only to witness
checkpoints, or for another kind or party, is refused (`FA-REF-084`), and so
is a signature that does not verify; nothing is written.

The book keeps the signature it checked. With `fa bundle produce
--with-signer-proofs` (bundle format 1.5) the bundle carries it for each cited
document, with the witness policy, and `fa-verify bundle` checks it offline as
`signer_provenance`: the key must have been a document signer for that kind
and party under the policy in force at the entry that cites the document.
Without the switch the bundle warns how many signatures it left out. A
document graded before the book kept signatures has none to carry: its grade
is the book's record only.

What the check does not prove yet:
- **Which grade the book gave.** The bundle carries no grade, so a document
  whose signature was left out looks like one never signed.
- **The key's authority at intake.** The book judged the key under the policy
  in force when the document was added. The bundle can authenticate only the
  citing entry's sequence. So a key rotated out before the citation fails
  offline although the book accepted it, and a key enrolled after intake can
  pass offline for a document the book graded lower.
- **The signer's party.** It is checked against the policy but is not part of
  what the bank signed.

### Litigation productions

A matter's Bates numbering is journaled, so it never restarts and never
reuses a number. `fa production open` records the matter's profile once: its
Bates prefix, its first number and an optional protective order the book
holds. `fa produce` gives each document the matter has not produced the next
numbers, journaled by one `ProductionControl` record, and writes the volume
into a new directory: a Concordance `.dat`, an Opticon `.opt` and each
document's native. A document the matter already produced keeps its range.
The same document produced in another matter gets that matter's range, and
its `doc_commit` never changes.

```bash
fa production open SEC-v-Acme --bates-prefix ACME-SEC --protective-order <order_oid> --book ./books/acme --json
fa produce --matter SEC-v-Acme --document <oid>:12:confidential --document <oid> --out ./prod-001 --book ./books/acme --json
fa production show SEC-v-Acme --json       # every range, with the record that assigned it
fa production document <oid> --json        # the document's range in every matter
```

Both writes need `produce`, and an Agent-profile capability can prepare
neither. Every document's read is judged before any number is journaled.
A governed document (a bank statement) that the producer can see only through
its redacted view is listed as `REDACTED`, with its contract, and ships no
bytes. The default key is the request itself: running the identical command
again returns the recorded production, and it can write the same volume into
another new directory.

The volume's `PRIVILEGE_LOG.md` has two kinds of row. The first is each
produced document whose redacted view withholds bytes. The second is each
document withheld in full with `--withhold <oid>`; that document is never
produced and takes no Bates number. `--privilege <claims.json>` states each
claim's date, author, recipients, description and basis. A withheld document
must have a claim. A redacted row without a claim states no date. Claims are
checked before anything is journaled.

`fa produce --bundle` is the plan's `Produce`. It makes an evidence bundle
over a scope against a recorded checkpoint, exactly as `fa bundle produce`
does, and numbers the documents its in-scope entries cite, in journal order.
On top of the load files, privilege log and natives above, the volume then
adds three things. First, `<VOLUME>.fab` and its signed `<VOLUME>.receipt`,
which `fa-verify bundle` checks offline. Second, EDRM XML (`<VOLUME>.xml`)
when the matter was opened with `--load-file edrm|both`; it binds the
bundle's digest. Third, the FRE 902(13)/(14) declaration, verification
procedure and notice templates over the journaled ranges. With
`--with-recording-facts` it also adds `FRE902_11_CERTIFICATION.md`, described
below.

```bash
fa checkpoint create --grant witness --book ./books/acme --json
fa production open Doe-v-Acme --bates-prefix DOE --load-file both --book ./books/acme --json
fa produce --matter Doe-v-Acme --bundle --account 1000 --from 2026-03-01 --to 2026-03-31 --with-recording-facts --out ./prod-002 --book ./books/acme --json
```

`FRE902_11_CERTIFICATION.md` is the business-records certification of FRE
902(11), unsigned. For each accounting entry in scope it states when the entry
was recorded and between which clock records, how long after its effective
date, by which kind of principal, from which documents, and with which custody
events. It counts the entries that are late, agent-made, asserted without a
document, migrated, or without clock evidence, and lists the weak ones. The
three statements the rule asks of a records custodian are left blank: the tool
makes none of them and signs nothing. An entry that cites a `--withhold`
document is counted, not described.

The page comes only with a bundle that carries the journal records behind it.
`--with-recording-facts` puts them into the bundle (format 1.6), and a recipient
recomputes the facts without the book:

```bash
fa-verify bundle VOL001.fab --key <checkpoint_public_key> --receipt VOL001.receipt \
  --certification FRE902_11_CERTIFICATION.md
```

Those records name principals and the devices and e-mail messages the
documents came from, so a production includes them only when asked. For a
withheld document the bundle carries none of them, and names the document as
withheld.

Withholding covers the document's text, not its existence. Like every bundle,
this one still holds each in-scope entry, with its accounts and amounts, and the
kind, length and commitment of each document an entry cites. A bundle over the
whole journal, made without `--account` or `--entry`, also holds the entry of
each import run, which names the source the run's documents came from.

`fa-verify` fails when a count, schedule row, custody event or listed weakness
differs from what the records give. It does not judge the matter, the wording,
the documents' grades, a privilege claim, or the ID of an entry whose own record
does not determine it. The bundle proves that every record
it carries is in the journal. It cannot prove that the journal holds no nearer
clock record, newer registration, further assertion or further custody event;
that rests on the producer's signed receipt.

Until a lawyer has reviewed the wording, the page says "wording not reviewed by
counsel". `--counsel <name> --reviewed-on <date>` states who reviewed it and
when.

The FRE 902 files state technical predicates and recorded facts; admissibility
is counsel's call. `fa exhibit mark <document> --label <label> --matter <matter>` journals
an `ExhibitMarked` attestation binding an exhibit label to a document in the
open matter.

### Audit engagements

An audit's mechanics are journaled; the judgments stay the auditor's.

- **Open.** `fa engagement open` records the engagement once, with its kind,
  scope periods and the materiality parameters the auditor states: overall,
  performance and clearly trivial, in the book's base unit.
- **Propose.** `fa adjustment propose` journals a draft correcting entry. It
  must balance in every unit, use posting leaves, and be dated inside a scope
  period. It never posts.
- **Book or pass, once.**
  - `fa adjustment book` names the committed entry that makes the correction.
    That entry must post exactly the proposal's legs, be recorded after the
    proposal, be effective in the proposal's period, and stand (not be
    reversed or replaced); one entry books one proposal. Booking reads the
    entry, so it needs `read` as well as `produce`.
  - `fa adjustment pass` records why the proposal was left uncorrected, from
    the registered `adjustment_pass` reasons.
- **Summarize.** `fa engagement sud` is the summary of uncorrected
  misstatements. For each passed proposal, and each booked one whose entry
  was later reversed or replaced, it gives the effect on income, assets,
  liabilities and equity had the correction been booked and stood. It
  totals them under rollover and iron curtain, and compares them with the
  stated parameters. Per statement line, it attributes the same items to an
  income statement's lines (rollover) and a balance sheet's (iron curtain):
  the registered definitions by default, or the classified presets with
  `--definition us_gaap_small_company_income_statement` and
  `--definition us_gaap_small_company_balance_sheet`.
- **Out-of-period corrections.** An immaterial prior-period error fixed in
  the current period without a case is an `Adjusting` entry posted with
  `"prior_period_error": "FY2025-P12"` (or `--prior-period-error`); the
  kernel refuses the marker on any other class or on a period that does not
  end before the entry's date. While it stands, the summary lists it under
  `out_of_period` and counts it under rollover: it misstates this period's
  income. The iron curtain does not count it, because the period-end
  balance sheet is already corrected (SAB 108).
- **Carry forward.** `fa engagement carry-forward <id> --from <prior>`
  brings an earlier engagement's uncorrected misstatements into this one.
  The auditor states which turned around through this period's income
  (`--turned-around N`) and which an out-of-period correction here
  corrected (`--corrected N`); the rest are still uncorrected at this
  period's end. The summary counts them under the iron curtain (still
  uncorrected) or the rollover (turned around), and reports
  `prior_period_carry_forward: true`. A later carry-forward governs.
- **File and complete.** `fa engagement file` puts a document the book holds,
  a finding, or a certified procedure run in the engagement's index, once.
  A run that had nothing to test is filed as `not_tested`, as its
  certificate says, and the documentation is completed on it only with a
  registered reason (`--reason`). `fa engagement complete`
  journals the documentation completion once, at most 45 days after the
  report release date (AS 1215.15). Nothing is withdrawn afterwards: every
  workpaper, proposal and decision journaled after it is marked
  `added_after_completion` in `fa engagement show`.
- **Confirm and represent.** `fa document attest confirmed` records what a
  party confirmed (a balance as of a date) over a Confirmation document,
  under `produce`. `fa document attest represented` records management's
  representations over a Representation letter, under `approve`, each claim
  sealed. In the workpaper index a confirmation is audit-grade only when the
  engagement's firm principal received the document (AS 2310).

```bash
fa engagement open FY26-audit --kind audit --period FY2026-P12 --overall "50000.00 USD" --performance "37500.00 USD" --clearly-trivial "2500.00 USD" --book ./books/acme --json
fa adjustment propose --engagement FY26-audit --intent accrual.json --book ./books/acme --json
fa adjustment book --engagement FY26-audit --proposal 1 --entry E:<vid> --json
fa adjustment pass --engagement FY26-audit --proposal 2 --reason ClearlyTrivial --json
fa engagement sud FY26-audit --json
fa engagement sud FY26-audit --definition us_gaap_small_company_balance_sheet --json
fa engagement file FY26-audit --document <oid> --json
fa engagement file FY26-audit --certificate C:<oid> --reason NotApplicable --json
fa engagement complete FY26-audit --report-release 2027-02-15 --completion-date 2027-03-20 --json
fa engagement carry-forward FY27-audit --from FY26-audit --turned-around 2 --corrected 3 --json
fa document attest confirmed <oid> --party C-1 --balance "1200.00 USD" --as-of 2026-12-31 --json
fa document attest represented <oid> --claim "All transactions are recorded" --as-of 2027-02-15 --json
```

Writes need `produce`, which the Auditor profile holds, and an
Agent-profile capability makes none of them. The summary's comparisons are
mechanical; whether a misstatement is material is the auditor's call.

Two details affect how to read the summary.

- **Carried items need closing routes for their lines.** Per statement
  line, a turned-around item is reversed on the income statement, and a
  still-uncorrected item is on the balance sheet with its income legs on
  the equity account the book's closing routes (`fa close map`) send them
  to. That income is in opening retained earnings by now. Without a route
  for such an account the lines are refused, naming it. Unresolved items
  carry through successive engagements with their original proposal identities.
  For an inherited item, use `--turned-around-source <engagement>:<n>` or
  `--corrected-source <engagement>:<n>`. A later change to an ancestor's
  disposition can require the descendant engagement to review its carry-forward.
- **No foreign-currency conversion.** Legs in other units are listed, never
  converted.

### Exact arithmetic available now

`ByUnitsThenValue` (allocation law 6) is available through the money API,
native allocation postings, retained reviews, CLI/MCP and the independent
allocation verifier. It apportions the total by each target's explicit
quantity using Hamilton floors. Residual units go to descending fractional
remainders, then descending secondary values, then declared target order.
The value is only a tie-breaker: it never changes the underlying proportions
or gives a zero-quantity target a share. For example, 100 minor units with
quantities `[1, 1, 1]` and values `[10, 30, 20]` produce `[33, 34, 33]`.

Select `"method": "by_units_then_value"` in an allocation intent and give
each target `"basis"` (quantity) and `"value"`. Both are required non-negative
integers; decimal strings admit the full unsigned 128-bit range. At least one
quantity must be positive. It works with explicit totals or journal-derived
period balances and with account/dimension destination cells. The
`allocation_reviewed` event exposes both keys in `two_key_basis`; the retained
review and driver bind them in target order. Changing either key changes the
authenticated request, even when the rounded shares happen to remain equal.
Independent replay checks the law and all shares. Existing laws retain their
original request and receipt encodings.

`fa-money` supports the full signed `i128` amount range, including parsing,
rendering, identity conversion and allocation of `i128::MIN`. Posting legs
remain nonnegative. Conversion uses exact arbitrary-precision intermediates;
allocation uses a bounded wide sum of weights. Rates have private, reduced
arbitrary-size integer coefficients supplied by FrankenSymPy. Parsing,
composition, conversion and canonical rate encoding take a caller-owned
`ArithmeticBudget`, which checks `Cx` cancellation and deterministic resource
limits before work. Only the final, law-rounded amount must fit `i128`.
Unit registration rejects unsupported scales and conflicting definitions of
an existing version; historical amounts retain their original scale.
Valuation checks native balance before absorbing a law-bounded rounding
residual. Tests compare conversions under all nine rounding laws against
`fgdb-bigint`; the reference engine retains its own arithmetic and imports
only registry data and calendar primitives. Every `LegalEntity` in a `Book`
must share `functional_unit == book.base_unit` (plan §0.4 decision 1, `fa-viui`);
genesis (`create_book` / `fa book create --entity`) and schema evolution
(`create_legal_entity`) refuse a mismatched entity functional currency with
`FA-REF-003` (exit 3), whose fix keeps that entity in its own book
(`fa book create --base-unit <its unit>`). Native member-book consolidation
is available through `fa consolidate --input`, including current-rate
translation with retained Rate documents and CTA (see below).

**FrankenSymPy assessment (2026-10-10, corrected after the owner's clarification).**
The owner's own Rust projects — Franken-named or not — are eligible dependencies,
including their recorded transitive dependencies. [`frankensympy`](https://github.com/Dicklesworthstone/frankensympy/tree/9fd3a317ab1ca9225559e130a4ef7bd907fbe3be)
supplies the arbitrary-precision exact rationals used by `Rate`.
Its [`fsym-rational`](https://github.com/Dicklesworthstone/frankensympy/blob/9fd3a317ab1ca9225559e130a4ef7bd907fbe3be/crates/fsym-rational/src/lib.rs)
and `fsym-bigint` APIs provide normalized rationals, cross-cancelled composition
and metered arithmetic. The integration (`fa-pri`) uses those APIs for large
rate coefficients and exact conversion intermediates, with registered rounding
back to fixed-scale `i128` amounts. It includes a `Cx`-backed budget meter,
bounded input decoding, exact dependency pins and recorded wrapper paths.
`fgdb-bigint` remains an independent test oracle; a production `fsym-rational`
calculation cannot also serve as its own independent oracle. The versioned
rate codec rejects nonminimal and unreduced encodings and admits coefficient
storage before allocation. Symbolic rule analysis has no current consumer.
No performance improvement is claimed; verification results and the exact
foundation revision are recorded with the implementation landing.

---

## TL;DR

**The problem.** Every system that holds books today fossilized around a decision made decades ago. ERP general ledgers (SAP's Universal Journal, Oracle, NetSuite) keep posted journals immutable but store balances in mutable summary tables, model periods as flags, re-key reversals, and keep the audit trail in a separate change-document table with no "as known at" selector; small-business tools edit entries in place; TigerBeetle got the primitive exactly right — immutable transfers, 128-bit integers, two-phase holds, deterministic simulation — and is, by design, a two-leg balance engine with no journal entry, no periods, no close, no restatements, no documents, no "the books as of", no relationships; fintech ledger APIs stop at balances and transactions and hold your system of record in their SaaS; plain-text accounting got immutability and reproducibility right and is single-user with filename-grade evidence; audit and forensic tooling begins with "export the GL to CSV". The field solved every hard subproblem in isolation — REA, bitemporal time, event sourcing, Fowler's reversal/replacement adjustments, the AICPA Audit Data Standards, AS 2401's journal-entry tests, Certificate Transparency — and **no shipping system ever composed them.**

**The solution.** `franken_accounting` composes them, on a substrate that already has the hard parts: FrankenGraphDB's immutable content-addressed commit stream (our system time), bitemporal property graph (our REA model and effective dates), git-style branches (our drafts and but-for scenarios), incremental views (our registers), capability security (our segregation of duties), and deterministic replay (our certificates). One codebase, three postures: an embedded library (`fa`), a CLI (`fa`) whose robot mode is the agent contract, and an MCP server (`fa-mcp`) hosted by the `fad` daemon.

| | `franken_accounting` |
|---|---|
| Truth | The journal. There are no balance rows; registers, trial balances, statements, agings, and findings are derived folds, never authoritative, always verifiable by recomputation (`fa verify registers` — available now). |
| Immutability | Append-only. Corrections are `Reverse` and one-step `Replace` (`fa reverse --replace-with`) entries with `SUPERSEDES` lineage (available now); `fa reclass` moves an amount between accounts as a Reclassification citing its target, and restatement cases run from open through determination, rehearsal, dual-control approval, posting and disclosure with `fa case` (available now). Period close, reopen, and lock are journaled, approved control entries — never a flag (available now). |
| Time | Bitemporal by construction: period-scoped entries have a validated **effective date**; all entries have a commit-assigned **recorded sequence**, never user-supplied (available now). Undated Book controls follow registered applicability rules. Instant selectors resolve through retained TimeEvidence (available now). GQL selectors `FOR PERIOD FY2024 AS KNOWN AT 2025-03-03` (`fa-5c1`), `AS ORIGINALLY REPORTED`, `AS ISSUED TO <audience>`, `AS REPORTED IN <certificate>` and `AS CURRENTLY STATED` (`fa-wrrw`) are available now in `fa query`. On `fa tb`, `fa statement` and `fa explain balance` the first three are available now as flags reading one period: `--as-originally-reported` at the certificate its first journaled `StatementIssuance` (`fa statement issue`) issued, else at its first Lock; `--as-issued-to <audience>` at its first issuance to that audience; `--as-reported-in C:<oid>` at that retained statement certificate's known-at. |
| Exactness | `Amount { unit, mantissa: i128 }` at the unit's registered scale; every rounding, allocation, and FX conversion names a registered law and exact error bound (available now). Native residual postings are explicit where the law requires them; base-valuation residuals are recorded and absorbed under plan §5.2 (`fa-s3c`). No float ever touches an amount. No tolerance. No auto-balancing. |
| Evidence | Nothing posts without a why: documents, attestations, supplements, REA events (`fa event record`), and `fa explain evidence <entry-vid>` are available now; posting-rule versions (`fa-c34`) complete the target content-addressed provenance closure. |
| Proofs | A journal-level Merkle accumulator with signed `TransparencyCheckpoint`s, `.fab` evidence bundles with signed production receipts, and `fa-verify`, a dependency-free static verifier a regulator runs on an air-gapped laptop (available now; an external witness quorum is target, `fa-qtfd`). |
| Graph | Accounts, entities, parties, instruments, documents, periods, findings are vertices; legs, approvals, ownership, settlement, intercompany pairs, supersession are edges. Journal-entry tests, Benford, duplicates, sequence gaps, cutoff, aging, round-trips, structuring, circular flows, layering, communities, related-party exposure, shell signatures, concentration, identity resolution, LIBR/FIFO/LIFO/pro-rata tracing of tainted value (single-account and network), court-ordered restitution schedules, Ponzi net investment, balance-sheet and cash-flow solvency, preference and fraudulent-transfer lookback, rising-tide and pro-rata distribution, check kiting (`graph.kiting`), and but-for damages run via `fa procedure run` today. |
| Determinism | Same closure ⇒ byte-identical output, with a certificate (`fa tb|statement|explain|open-items --certify`, `fa replay` — available now; cross-registry-version certificate survival `fa-vdc`). |
| Agents | Dry-run plans (`fa post --dry-run --plan-out` / `fa commit --plan`), refusals that name the law and the exact fix (each catalog refusal also carries the Appendix D refusal object: an instance id, `where`, `why`, a `fix.argv` that parses against the verb registry, and the values the offending field admits, the same on CLI and MCP), `fa triage` in one call, robot-mode NDJSON, `fa-mcp` with the same verbs, drafts with authorized promotion (`fa draft new|plan|promote`), and every typed posting verb of plan §15.3, `fa invoice|bill|receipt|payment|accrue|defer|reclass|reverse|replace|allocate|reserve|post-reserve|void-reserve` and `fa batch`, with `fa revalue` for `fa fx revalue` (available now); plan certificates (`fa-we7`) and the rest of the draft life cycle (`fa-s7x`) are target. |
| Safety | `unsafe_code = "forbid"` everywhere, zero unsafe islands. Dependencies are `std`, the pinned nightly and suitable Franken-suite foundations with exact pins and recorded transitive paths. Unrelated third-party crates are not imported directly by accounting code. FrankenGraphDB is the sole book storage engine. |

---

## Start an investigation as an agent

Start with `fa --robot-triage` for next actions or `fa capabilities --summary --json`
for the compact command list. Look up a wire name directly with
`fa robot-docs commands fa_read_explain_balance --json`. The result names the
CLI verb, MCP cluster, selectors, events and possible exits.
Use `fa help fa_read_explain_balance --json` for its CLI syntax.
For an offline recipient, `fa-verify help --json` lists verification commands and
`fa-verify help report --json` describes the expected inputs. A help event
establishes no verification result.

Use `fa robot-docs investigate --json` or call `fa_orient_robot_docs` with
`{"topic":"investigate"}`. Its seven routes cover intake, reconciliation, tracing,
history, resuming work, verification and public cases. For a smaller lookup use
`fa robot-docs commands balance_page --json` or `fa help explain entry --json`.
`fa robot-docs schema` names the events of each command, and
`fa robot-docs schema posted` prints the fields of one.

From this checkout, scan an evidence directory with Python 3.11 or later.
The scanner reads local files and emits proposals. It has no book access.
For machine-readable options, use `--help --json` on any of the three
forensic scripts or `python3 -B scripts/forensic_case_run.py scan --help --json`
for one action.

```bash
python3 -B scripts/forensic_intake.py "$SOURCES" --json
python3 -B scripts/forensic_intake.py "$SOURCES" --triage --cash-account="$ACCOUNT"
python3 -B scripts/forensic_intake.py "$SOURCES" --account="$ACCOUNT"
python3 -B scripts/forensic_intake.py "$SOURCES" --invoices unresolved
python3 -B scripts/forensic_intake.py "$SOURCES" --invoice="$INVOICE_NUMBER"
python3 -B scripts/forensic_intake.py "$SOURCES" --expect-manifest "$MANIFEST" --expect-units "$UNITS_SHA256" --entry="$ENTRY_ID"
fa --book "$BOOK" --token "$TOKEN" explain balance "$ACCOUNT" --period "$PERIOD" --summary --json
```

For a compact first pass use `--triage`. Append one array from `selector_argv`
to `read_argv` for a focused read, or use `files[].selector_argv.file` to
expand one source and its actions. Follow `next_argv` for more files.
Issue counts cover all files. Each table shows at most three sample codes.

For unfamiliar headers, follow the file selector and inspect `columns`,
`unmapped` and the issues. Copy the table's `columns_template`, fill in
`fields` with exact source headings and append `--columns` and the JSON
object to the inventory's `read_argv`. For example, a ledger might need
`{"entry_id":"Vchr","account":"Nominal","date":"Posting Date"}` in
`fields`. Keep the file SHA-256 and table name. Repeat once per affected
table. The response records declared choices separately from inferred
roles, and the returned actions carry the choices through draft review.
Omit the declarations to restore the automatic interpretation.

For a report with a title above its column names, look for
`header_review` in `--triage`. Append `selector_argv.headers` to `read_argv`
to inspect the proposed `header` and each untrusted `preamble` cell by
physical row and column without loading the transactions. Follow
`next_argv` until null. Intake looks past at most eight single-cell text
or empty padding rows for the first structured row with recognizable
date and amount columns. A journal ID and account can also identify a
table with one of those two roles missing. Compare `columns` with
`unmapped` and supply the missing role in `columns_template.fields`.
Approving the header alone leaves that table excluded.
Intake keeps the original line numbers,
including quoted line breaks and spreadsheet gaps. If every preceding
cell belongs to the title, pass the complete `columns_template` with its
proposed `header_row` to `--columns`. The choice applies only to that file
digest and table. Omit it to withhold the table from account totals,
matching and drafts. A reviewed ledger can offer a table-level `group_argv`
for a draft backed by the original file. Native CSV migration and bank
preview require a supported layout without a title.

For a ledger with unsigned amounts, review the proposed `columns_template.side`.
Confirm the exact indicator column and both markers, for example
`{"column":"Dr/Cr","debit":"Dr","credit":"Cr"}`. Set `fields.amount` to
the magnitude column and pass the complete template to `--columns`. This
requires positive magnitudes. Any separate debit and credit amounts must
agree. Unconfirmed indicators block a proposal.

For a clean CSV, `files[].import_fields_argv` returns the proposed migration
fields without expanding all rows. Exact QuickBooks CSV, Xero, NetSuite,
Sage Intacct and Sage 50 layouts can also offer `native_fields_argv`.
That action names the corresponding source system for a separate read.
Check it against the actual source before choosing a reader. Custom columns
and day-first slash dates keep their explicit generic mapping. Verify the
leaf account map and trial balances independently. Neither action opens
a book, uploads evidence or stages entries.

For delimited monthly totals, review `monthly_template`. Confirm the
signed amount column (debit positive), account, grouping dimensions and
the fiscal calendar. Supply `monthly.year_end_month` as an integer from
1 to 12. The fiscal year names the year in which it ends, so period 1 of
FY2024 ending in June maps to July 31, 2023. Pass the completed template
to `--columns` and supply `--unit USD` only if independent records support
that currency for missing values. Follow `group_argv` and `accounts_argv`
to inspect the reconstruction. Zero rows remain visible in `--file`.
If a group is out of balance, follow `issues_argv` to see the period,
grouping values and signed difference. Debit and credit totals sum the
positive and negative activity rows separately. Monthly net activity
cannot establish gross transaction volume. Amounts are strings in minor
units at the supplied scale. Each issue shows up to
three source rows and the total row count. Append its `selector_argv` to
the issue page's `read_argv` for the complete entry. Equal and opposite
differences can cancel when regrouped. Check both groups before concluding
that a source row is missing.
These groups are provisional. They cannot be posted, used to infer cash
matches or substituted for a pinned public source.

Use a PDF's `text_argv` to run Poppler's `pdftotext` locally on the
selected bytes. Append `--find=TEXT` for a literal, case-sensitive search
or `--page=N` to narrow the review. The response pins the layout for
subsequent searches and pages. An invoice group's `pdf_search.selectors`
can be appended individually to `read_argv` to search for its reference.
Inventory alone never invokes the renderer. Check the cited page against
the original document. Extracted lines are untrusted data and can miss
images, handwriting or content spread across lines.

To trace an amount before import, run the inventory's `accounts_argv` or
append `--account=CODE` to `read_argv`. Each cell reports gross debits, gross
credits and net movement in minor units for one account, source table,
entity and currency. Append one `cells[].selector_argv` to `read_argv` for
its contributing legs, then one `legs[].selector_argv` to `read_argv` for a
complete entry. Follow `next_argv` for more cells or legs. Check `coverage`
and `counts.issues` for exclusions. Exports can overlap. These movements
alone cannot establish a book balance.

Add `--dates=2025-01-26..2025-02-22` to `--accounts` or `--account=CODE`
to inspect an inclusive date range. The selector preserves the dates across
leg pages. Monthly aggregates use their derived month end. Intake checks
the entire source for errors before selecting rows.

To compare against independent gross activity, append
`--controls PATH --expect-controls SHA256` to the inventory’s `read_argv`.
Use the retained digest of a separate UTF-8 CSV outside the evidence directory.
For example, a two-leg sale has these controls.

```csv
path,table,start,end,account,legal_entity,legal_entity_vid,unit,postings,debit_minor,credit_minor
journal.csv,csv,2025-01-26,2025-02-22,1000,,,USD,1,1946,0
journal.csv,csv,2025-01-26,2025-02-22,4000,,,USD,1,0,1946
```

Use the relative source path and table name from intake. Supply one row
per nonempty cell, including cells with zero net activity. Use the source
entity code or native entity VID when present. Amounts are unsigned integers
at the pinned currency scale. Use disjoint inclusive periods within each
source table and whole calendar months for monthly exports.

`forensic_controls` compares all eligible ledger tables. Exit 8 means a
failed pin, incomplete coverage or a difference. Inspect `status`, `totals`
and `counts.issues`. Follow `next_argv` until null even on exit 8. Deltas
are observed minus expected. Append a difference’s `selector_argv` to
`read_argv` for its source legs. Missing activity points to the control
record’s final line. A match establishes agreement on these cells only.
The reviewer still needs to establish the source population, control
authority and any findings.

For invoices, run `invoices_argv` for exceptions first or append
`--invoice=NUMBER` to `read_argv` for an exact reference. Follow a row's
`invoice_review.group_selector_argv` with `read_argv` to see competing
invoices and journal legs. Use `next_argv` until null. Check
`invoice_review.excluded` before interpreting missing rows. A matching
leg is a lead and cannot establish payment. Complete balanced ledgers
above the migration limit still support cash and invoice review.

The manual entry call uses `manifest_sha256`, `units_sha256` and one
`sample_entry_ids` value from the inventory. For automatic navigation, append
one `files[].tables[].selector_argv.entries[]` array to `read_argv` to preserve
the declared date, currency and sign conventions. Each entry returns selectors
for its original sources, including matched statements and invoices.
For an eligible CSV, run its `group_argv` as an argument array without a shell.
Follow `next_argv` to page by whole entries. A group's `rehearsal.argv_prefix`
pins the source SHA-256, range, inventory and unit registry. Supply an
independently selected book, Agent token file and the retained document ID.
After reviewing the dry run, `append.argv_prefix` preserves the document
selection and proposal digest. It requires the book, token file and an
existing draft. Supply `--fa` separately if the binary is outside `PATH`.

For a literal XLSX worksheet or a delimited ledger such as UTF-16 TSV, use
`files[].tables[].group_argv` on the selected table and retain the original
file as evidence. Check the worksheet name, physical row numbers and
`excluded_tables`. Only a visible, internally linked ledger sheet can offer
draft review. Formula caches and over-precision amounts cannot supply postings.
The table's `requires_export` warning refers to native CSV migration.

To inspect just one entry, run `groups[].group_argv` from an `--entry` result
when present. For smaller batches, follow `smaller_argv` before appending.
Continue from the accepted batch's `next_argv` so no group is counted twice.

Rehearsal checks each posting's source document ID, commitment and role
against the original bytes read from the book. Before writing, the helper
checks that `fa robot-docs schema draft_detail --json` exposes
`draft_intent.evidence` and that `fa draft show NAME --json` reports
`evidence_visible: true` for this token, even on an empty draft. It checks
the same draft ID and retained citations on append and retry. A null
evidence list means access is restricted. An empty list means the intent
has no citations.

If an append gets `FA-REF-213`, inspect the cited postings and the
named draft under the same token. Stop if the event is the same or still
uncertain. For a distinct event, add `--allow-duplicate "reason"` to that
pinned append command. Keep the original keys and dates. A refused batch
lists every member that looks like another entry, counted from 0 in the
order of the selection. If one reason holds for all of them, add that list
as well, such as `--duplicate-members 0-3,7`; each named entry stores the
reason. Otherwise append the entries one at a time with `--entry-limit 1`.
The helper checks the native acknowledgment and returns
`duplicate_reason_sha256` for the trimmed UTF-8 reason. Keep the reason
with the review. The helper never carries it into the next command.

When the accepted batch has no next group, run
`readback.source_ledger.compare.argv_prefix` with the same `--book`,
`--token` and, if needed, `--fa`. This read-only action rechecks the
retained bytes and covers **all groups** of the selected tables. It joins
each source journal ID to its draft intent and verifies that the sole
citation is the selected document with the Source role. It uses
`close dry-run` at the trunk ledger's prefix to find the entry digest. The first source
date selects a reporting period for the rehearsal, which returns entry
references for the entire draft. After subtracting unchanged trunk lines,
the command checks each ID's ordered dates, accounts, currencies and
exact amounts. Swapping amounts between two IDs fails even if all the
totals agree. It checks draft history again before returning. Book access
can still be recorded.

An `analysis_comparison` with `matched: true` covers the selected accounts,
currencies and date range. Trunk and draft replay have separate coordinates.
The comparison doesn't check memo text, dimensions, document authenticity
or snapshot certification. A discrepancy exits 8. Inspect `entry_sample`
for the first differing leg or citation. `evidence_mismatches` counts entries
with a different citation even if their amounts match. For these entries,
compare `oid` and `doc_commit` with `draft_evidence` (up to three citations).
Use `fa draft show NAME --all --json` for all `draft_evidence_count` citations.
`missing_entries` and `extra_entries` count monetary differences separately
from journal identity and citation checks. Both can be zero on a failed comparison.

Append a `pages[].selector_argv` to the comparison command to inspect
`entries`, `differences` or `other` draft activity in scope. Continue with
`page.next_selector_argv` on the original command. Changed inputs or ledger
lines invalidate the selector. Append a source item's `selector_argv` to
`read_argv` to recover the original legs and group. For local processing,
add `--ledger-all` to the original comparison instead of paging. It returns
`detail.entries` and `detail.other` in one review. Filter on each entry's
`matched` field and retain the exit status.

For full current lines run `readback.source_ledger.trunk_argv` and
`draft_argv` separately with `fa`, the same book and token. Use
`readback.inspect_argv` for draft history. If a selector would change an
account code or exceed the size bound, the receipt returns a `fix`.
For a single period use `fa tb --period PERIOD --branch draft:NAME --json`.

For cash review, supply `--cash-account CODE` and declare the sign of signed
statement amounts with `--bank-positive credit` (inflow) or `debit` (outflow).
When conventions differ across files, use one `--columns` declaration per
file digest and table. Keep the returned `columns_template` and set its
`options`, for example `{"unit":"EUR","date_order":"DMY","bank_positive":"debit","bank_decimal":"comma"}`.
Use `"fields":{}` to retain automatic headers. Local choices override global
defaults. An explicit source currency always wins. Fill or omit each null
option. Replace an earlier declaration for that table when replaying `read_argv`.

For grouped amounts in a ledger, invoice or bank download, inspect `--triage`
and `--issues=invalid_amount`. The table lists `number_formats` that fit every
monetary column, including the running balance. Confirm `options.number_format`
as `"1,234.56"` or `"1.234,56"` in the returned `columns_template`. Each accepts
ungrouped digits, groups of three, and parentheses for negatives. For example,
`(1.234,56)` means `-123456` minor units at scale two under the second format.
If both fit, the choice stays null. When the readings differ, `number_example`
shows both minor amounts and the source row. Check the original before passing
`--columns`. A balancing statement alone can agree with both readings.

Use this option only for CSV or delimited text. Omit `bank_decimal` from that
declaration. Plain bank decimals still support `--bank-decimal`. Grouped amounts
support investigation and matching. For a balanced ledger follow the table’s
`group_argv` to rehearse a draft against the original bytes. Native CSV import
and bank layout previews require plain amounts.

To investigate an unknown sign, omit `bank_positive` and `--bank-positive`.
After dates and units are clear, `direction_check` can propose a sign from
running balances in a delimited download. It cites the first chronological
transition by physical row and requires every chronological transition to match
that sign. Verify the proposal against the original statement before resubmitting the
template. No matches from that table are proposed until you confirm the sign.

`reconciliation` counts movements on each side, lists excluded inputs and
reports the bank minus ledger difference per currency in minor units.
Run `reconcile_argv` to inspect exceptions first, or append `--reconcile all`
to `read_argv` for every movement. Follow `next_argv` to the last page.
Repeated amounts on one day need a complete one-to-one reference mapping.
Proposals never alter entries or establish statement completeness.
For twelve-column bank CSVs, the explicit side determines the sign. Intake
checks opening and closing balances and the sequence across statements.
Multiple instrument IDs under a single cash account block those proposals.

For split deposits, reversals or settlement delays, append
`--reconcile references` to `read_argv` or use `selector_argv.references` from
triage. Each group summarizes one reference in first-seen order. Append
`groups[].reference_selector_argv` to `read_argv` for its source rows. Blank
references stay separate. Check `unreferenced` and follow
`unreferenced_selector_argv` to inspect those rows.

To start from one movement, append its
`cash_review.reference_selector_argv` to `read_argv`. Bank issues and local
CSV preview rows also expose `reference_selector_argv` on the issue or
under `local_cash_review`. The result follows one exact, nonblank reference
across eligible statement lines and cash legs. `group.by_unit` compares
gross inflows, outflows, nets and date ranges across all pages. Inspect
`group.distinct_identities` for reused labels and check
`reconciliation.excluded` for omissions. A zero difference can hide
reversals or unrelated parties. No match decision changes.

Follow `next_argv` for the remaining rows. Append `group.invoice_selector_argv`
when present to `read_argv` for the bills, or use one of the
`pdf_search.selectors` to look for the reference in a source PDF. An invoice
group links back to cash through `group.reference_selector_argv` when available.

Append one selector to the inventory's `read_argv` to investigate a discrepancy.

* `--issues=balance_gap` returns `balance_check` with the previous balance and
  signed movement, or the opening balance and gross inflows and outflows
  for a whole statement. `difference_minor` is observed minus expected at
  the cited currency scale. Running balances cite physical source rows.
  An explicit signed zero with a running balance remains an observation.
  The `balance_observations` issue excludes the whole table from cash
  matching and native previews. Blank amounts still prevent a complete check.
* `--issues=statement_discontinuity` cites both files and the failed controls.
  Follow `next_argv` for every break. Counts cover excluded statements.
  Group by `previous_path` and `next_path` to count broken pairs. A statement
  marked `affected_only` belongs to the blocked instrument outside that pair.
  Only consecutive, unambiguous statements in one currency yield an opening
  balance difference.
* `--issues=conflicting_match` and `--issues=unresolved_identity` show the
  disputed fields. Append the issue's `selector_argv` to `read_argv` for the
  cited journal entry. A bank label alone cannot establish a native party ID.

You can also inspect an existing `fa` CSV GL export directly. Entry and group
reads carry the declared book coordinate and each leg's recorded sequence
and ordinal. These reads check the export structure. They leave certificate
verification to the verifier and never offer the postings for re-import.

For an offline ledger example, scan `crates/fa-oracles/data/oklahoma/source.csv`.
The 312 published monthly activity records yield 104 balanced groups and six
zero records. Use `group_argv` to trace each leg to its original record and hash.
To create a separate analysis package, supply a new `--output` directory to
`prepare.argv_prefix` and run the returned `intake_argv`. Both the original
and the verified derived CSV stay outside bank matching because their dates
are reconstructed month ends.

For a reproducible offline case, set
`SOURCES=crates/fa-oracles/data/blmis_square_one/rows.csv` and run the returned
`scan_argv` with `--compact --limit 512`. Pair `columns` with each array in
`changes`. Append `selector_argv.row` to the original scan to cite the first change.
This checks retained rows only. Original-PDF verification requires separate evidence.

On a case row, `difference_cents` is cumulative computed principal minus the
printed balance. `difference_change_cents` isolates this observation’s
contribution. A zero change can carry an earlier difference forward. Follow
`selector_argv.previous_row` for the preceding observation in the same account,
or `previous_change` and `next_change` to jump between changes. Replace the
row selector and keep the original source and verification arguments.

Source IDs and native journal VIDs are distinct. Preserve the original options.
On the native balance, keep the book, account, period, `known_at` and `fold_digest`.
Follow `next_offset` until null. Each page repeats whole cells. Append only
`legs`. Expand an entry at the same sequence and compare its digest.

The [agent playbook](agent_ergonomics_audit/README.md) gives the exact rehearsal,
draft, CLI/MCP continuation and independent case verification calls. The
[measurements](agent_ergonomics_audit/audit/scorecard_pass_3.md) distinguish
public exhibit replays from client engagements.

## Quick example

> Note: see [`### Try it today`](#try-it-today) above for the runnable walkthrough executed in CI today. The snippet below shows the 1.0 target surface; commands not yet live carry their delivering bead (`fa-…`).

```bash
# Available today (`--name` required; `--gaap` is target fa-9ae):
fa book create --book acme.fabook --name "Acme" --keys fa.keys --base-unit USD --calendar monthly --time-zone UTC
fa chart import --template us-gaap-smb --book acme.fabook

# Bare `fa` is triage, never a TUI. Agents start here (available today).
fa triage --book acme.fabook --json

# A typed invoice, rehearsed: the plan shows the legs its lines derive (available today, as are `fa bill` and `--draft`; the caller names the accounts and may supply explicit tax_amount and tax_account fields).
fa invoice --party ACME-CUST-17 --number 10442 --date 2026-03-14 --due-date 2026-04-13 --receivable 1200 --revenue 4000 \
   --line 'qty=10 unit_price="125.00 USD" item=SKU-9 product=Widgets' \
   --evidence <document-oid> --dry-run --plan-out inv-10442.plan --book acme.fabook --json
#  → plan: legs (1200-AR 1,250.00 D for ACME-CUST-17 / 4000-Revenue 1,250.00 C), period FY2026-P03 Open → Admit,
#     evidence heads, certificate digest
fa commit --plan inv-10442.plan --book acme.fabook --json   # commits the reviewed plan; returns the entry vid
# The customer pays: the receipt applies itself to the invoice's open item; its number becomes the cash leg's memo, which fa bank match compares with the statement line's reference (available today; also fa payment).
fa receipt --party ACME-CUST-17 --number WIRE-IN-1 --date 2026-03-20 --cash 1010 --receivable 1200 --amount "1250.00 USD" --applies <invoice-vid> --book acme.fabook --json

# Why is this balance what it is? The register, its fold proof, and every contributing entry with evidence (available today with `--period`).
fa explain balance 1200 --period FY2026-P03 --as-known-at '2026-04-02T00:00:00Z' --book acme.fabook --json

# The books as they stood on a date, for a period — a selector, not a restore (available today with `--period` / `--fiscal-year`).
fa tb --fiscal-year 2025 --as-known-at '2026-02-01T00:00:00Z' --book acme.fabook --json
# As originally reported: one period at the certificate its first StatementIssuance issued, else at its first Lock, on tb, statements and balance explanations (available today).
fa tb --period FY2025-P12 --as-originally-reported --book acme.fabook --json
fa statement balance-sheet --for FY2025-P12 --compare FY2024-P12 --as-originally-reported --certify --book acme.fabook --json

# Corrections are lineage. The original stays (`fa reverse <vid> --reason <name|code>` available today).
fa reverse <vid> --reason WrongAccount --book acme.fabook --json
# Accruals and deferrals: an Adjusting entry with its scheduled reversal, from two legs or from an intent; fa batch
# commits several entries atomically (available today).
fa accrue --date 2026-03-31 --debit 6100 --credit 2100 --amount "1500.00 USD" --reverse-on 2026-04-01 --evidence <oid> --book acme.fabook --json
# One-step correction: the reversal and the corrected entry commit together, both or neither (available today).
fa reverse <vid> --reason WrongAmount --replace-with corrected.json --book acme.fabook --json
# Restatement cases: open one over the periods a correction affects, journal its determination, then
# rehearse, approve (dual control), post and disclose it with fa case rehearse|approve|post|disclose (available
# today; a Restatement case's two approvers may share no session lineage: neither's capability was issued,
# directly or further up the chain, by the other or by a preparer of the case; each signs with their own
# registered key, fa approve --sign-key).
fa case open --kind Restatement --periods FY2024-P12 --narrative <memo-oid> --book acme.fabook --json
fa case determine 1 --on 2025-03-03 --authority <minutes-oid> --book acme.fabook --json
# A Closed or Locked month reopens only under a case that affects it and is Approved, so rehearse and approve the case
# first (available today). The case is named when the reopen is planned. Two people approve that plan, and neither of
# them planned one of the case's entries. Post what was missing, close the month again, then post the case's own
# corrections with fa case post.
fa period reopen FY2024-P12 --to open --reason LateTransactions --case 1 --plan-out reopen.plan --book acme.fabook --json
fa period reopen FY2024-P12 --to open --plan reopen.plan --approval <vid> --approval <vid> --yes --book acme.fabook --json

# Rehearse the close on a draft, diff it, let a human promote it (available today: close dry-run posts the draft's
# plans as one scratch batch and shows the stock trial-balance change; --branch draft:<name> reads that rehearsal in
# tb, statement, explain and gl; fa diff compares two recorded frontiers of trunk today, and comparing a branch is
# target fa-s7x).
fa draft new close-2026-03 --as preparer --book acme.fabook --json
# After staging entries, the owner can recheck every member against the current book.
# Omit --intent to validate without appending. An empty draft returns zero members
# and a null plan_digest. A bound session still records access.
fa draft plan close-2026-03 --as preparer --book acme.fabook --json
# An independent controller reviews the effects before promotion.
fa close dry-run --period FY2026-P03 --draft close-2026-03 --book acme.fabook --as controller --json
# After reviewing the entries, paste data.source_digest from this review.
# A bank match --draft review of the same plans at the same prefix also works.
# An opening comparison with no planned entries cannot authorize promotion.
read -r source_digest
fa draft promote close-2026-03 --expect-source "$source_digest" --as controller --yes --book acme.fabook --json
# This requires whole-book read and approve. Any intervening commit requires a fresh
# review. A retry after promotion checks the original prefix and returns the same receipt.
# The digest binds the draft and book prefix. Bank confirmations still require separate review.
# Target (fa-s7x):
fa diff --from draft:close-2026-03 --to trunk --json

# Forensics, in the database, certified (available today; `fa procedure list` names every registered procedure and its parameters).
# The 12 procedures fa-gen's labeled scenarios exercise list their measured recall and precision (95% Wilson, 30 seeds x 7 scenarios) in `fa procedure list`. It is a regression pin on synthetic corpora whose background avoids every planted pattern, not a field estimate of false positives.
fa procedure run jet.weekend --book acme.fabook --json
fa procedure run trace.libr --effective-through 2025-12-31 --account 1010 --source <deposit entry vid> --book acme.fabook --json
fa procedure run graph.related_party_exposure --param max_depth=4 --book acme.fabook --json
# Retain an independently replayable run without recording a FindingRun in the journal.
# --certificate-out implies --certify; both require current whole-book Read and Produce.
fa procedure run jet.round_amounts --effective-through 2025-12-31 --certificate-out round-amounts.cert --book acme.fabook --json
fa replay round-amounts.cert --book acme.fabook --json
# Round amounts and period-end timing default to v2, which accepts an optional effective cutoff.
# Explicit @1 retains the original no-cutoff algorithm for reproducing historical runs.
fa procedure run jet.period_end_timing@1 --certify --book acme.fabook --json
# A procedure runs under a work meter with no clock, entropy, network or filesystem: --budget refuses it mid-run (exit 3, no finding) at the first unit past the cap.
fa procedure run graph.layering --budget 5000000 --book acme.fabook --json
# Every procedure that selects accounts (suspense and inventory aging, intercompany, lapping, capitalization, confirmation coverage, payroll, cash-flow solvency, preferences, Ponzi and distribution) tests the accounts holding a journaled role, never accounts guessed from their codes or names (a chart's accounts may carry "roles" too, and the three templates' do). While no account holds its role a procedure refuses with this fix (exit 3), rather than report an empty population as nothing found.
fa chart role 1950 suspense --book acme.fabook --json
fa chart roles --book acme.fabook --json
fa procedure run jet.suspense_aging --effective-through 2025-12-31 --book acme.fabook --json

# Replace 812 with the recorded sequence under review. FY2025 follows the book's calendar.
# For a witnessed audit, verify the checkpoint with fa-verify checkpoint first.
# Use its through_seq for 812 and pass its substrate_chain_commitment via --expect-chain.
# Add --engagement <code> to all three for the opening firm and its full-year engagement.
fa jet --period FY2025 --known-at 812 --book acme.fabook --json
fa benford --scope expenses --period FY2025 --known-at 812 --book acme.fabook --json
fa sample mus --population ar-open --period FY2025 --as-known-at 812 --seed 20260115 --interval "50000.00 USD" --book acme.fabook --json
# Compare audit_scope.scope_digest across the three. JET counts whole posted entries.
# Benford counts live expense legs before each test's currency, side and magnitude filters.
# Open AR includes earlier invoices less relief through the last fiscal day.
# For replay, pass --expect-population with that command's audit_scope.population_digest.
# These are advisory analyses. ADS extraction, checkpoint signatures and approval are separate.

# Audit samples reproducible from a declared seed, over an account's open items at one recorded coordinate, and the Stringer bound over the audited values (available today).
fa sample mus --account 1200 --seed 20260115 --interval "5000.00 USD" --as-of 2025-12-31 --book acme.fabook --json
# Stratified over book-value bands the auditor declares; allocation is proportional (the decision card's pinned fallback) until a sampling policy is activated.
fa sample stratified --account 1200 --seed 20260115 --size 40 --band "1000.00 USD" --band "10000.00 USD" --book acme.fabook --json
fa sample evaluate --account 1200 --seed 20260115 --interval "5000.00 USD" --as-of 2025-12-31 --as-known-at <seq> --audited audited.json --confidence 95 --book acme.fabook --json

# Proofs an outsider can check without the book (`fa bundle produce` and `fa-verify bundle` available today).
fa bundle produce --account 1000 --from 2025-01-01 --to 2025-12-31 --inline-documents --out fy2025-cash.fab --receipt-out fy2025-cash.receipt --book acme.fabook --json
fa-verify bundle fy2025-cash.fab --key <checkpoint_public_key> --receipt fy2025-cash.receipt --json

# Witnesses (the CPA's year-end signature, plan §13.5): each witness cosigns a recorded checkpoint with its own key, only after the book proves its history extends what that witness signed last; a second witness adds its signature --onto the first's file, and fa-verify checks a quorum. Detection, not prevention: a rewritten history is refused a cosignature, and cosigned checkpoints that disagree expose it (available today; witness policies and key rotation journaled in the book are not yet, fa-qtfd).
fa checkpoint witness-key --out cpa-witness.key --json
fa checkpoint witness --key cpa-witness.key --previous fy2024-cpa.cp --out fy2025-cpa.cp --grant witness --book acme.fabook --json
fa-verify checkpoint fy2025-cpa.cp --key <checkpoint_public_key> --witness <cpa witness public key> --json

# A certified GL detail for the file; `fa replay C:<oid>` reproduces it after later postings (available today; also roll-forward and aging).
fa gl detail --account 1000 --from 2025-01-01 --to 2025-12-31 --certify --book acme.fabook --json

# Export the journal and trial balance in the FrankenAccounting ADS profile with its coordinate certificate.
fa export ads --period FY2025-P12 --out ads-fy2025-12 --book acme.fabook --json
# The full-chart proof checks the journal rows, their trial balance, and the chart declarations at the signed checkpoint.
fa export ads --period FY2025-P12 --out ads-fy2025-12-proved --with-proofs --book acme.fabook --json
# Use the checkpoint OID retained at issuance. Day 20453 is December 31, 2025.
fa-verify ads ads-fy2025-12-proved --key <checkpoint_public_key> --through 20453 --expect-checkpoint <checkpoint_oid> --json
# For Cash alone, the account index proves every entry with a Cash leg through the period end and the resulting Cash balance.
# Chart labels in this package are informational. The verifier reports chart_coverage = not_authenticated.
fa export ads --account 1000 --period FY2025-P12 --out ads-cash-fy2025-12 --with-proofs --book acme.fabook --json
fa-verify ads ads-cash-fy2025-12 --key <checkpoint_public_key> --through 20453 --expect-checkpoint <checkpoint_oid> --account 1000 --json

# Reconcile the bank: retain the statement (camt.053/052, a bank's standard BAI2 file, OFX, SWIFT MT940, CSV) for its cash account, propose matches against cash-leg memos, confirm them one line at a time with `fa bank confirm`, and attest the statement close with `fa bank reconcile`; matching replays the complete statement, so the owner opts in with --grant privileged (available today).
fa bank import stmt-2026-03.camt053.xml --bank-format camt053 --account 1010 --book acme.fabook --json
# If a BankAccount is registered, replace --account 1010 with --instrument OPERATING.
# Import and fetch resolve its unique ledger mapping before opening the source.
# The statement must use the instrument currency, even on a multicurrency account.
# The external account identifier remains a separate field in the source.
fa bank match --import <manifest_oid> --grant privileged --book acme.fabook --json
# A line whose words, date or number of items differ from the books stays unmatched.
# Its suggestions list the cash that adds up to it. One person names that cash and says why,
# and a second person confirms it. Every sum is exact, so post a fee the bank kept first
# and then name both legs. For a cheque that cleared weeks later, match_command repeats the
# match with the --date-window that admits it.
fa bank propose --import <manifest_oid> --line 2 --entry <entry-vid>:<leg-ordinal> --reason "the bank prints its own text for this payment" --grant privileged --book acme.fabook --json
fa bank confirm --proposal <proposal-vid> --grant privileged --as controller --book acme.fabook --json
# An agent proposes in its own open draft instead, without --grant privileged. fa draft show lists
# what the draft proposes, and a person confirms it with the same command. In MCP use
# fa_draft_propose_bank_match. Discarding the draft withdraws what nobody has confirmed.
fa bank propose --draft close-03 --import <manifest_oid> --line 2 --entry <entry-vid>:<leg-ordinal> --reason "the bank prints its own text for this payment" --book acme.fabook --json
# A deposit of several receipts takes one --entry for each receipt. A receipt that arrived
# in parts takes one --line for each part. <entry-vid>:<leg-ordinal>=<amount> names part of a leg.
# A book that one person keeps records that fact. Its statement closes then count the matches
# that person confirmed alone (self_confirmed_matches) among the selected ones (selected_matches).
fa bank self-confirmation --allow true --reason "one person keeps this book" --book acme.fabook --json
# A match says what the bank did, so reversing an entry later leaves its match in place. A deposit
# that the bank returned is matched twice: the entry to the line that brought the money in, and
# its reversal to the line that took it out. Suggestions mark a reversed entry with reversed_by.
# Undoing a match needs a reason. The history keeps the match and its release, and the line
# and its cash legs can be matched again.
fa bank unmatch --match <match_vid> --digest <match_digest> --reason "the receipt belongs to another line" --yes --book acme.fabook --json

# Before intake, compare the statement with an open draft, even before planning the first entry.
fa bank match - --bank-format camt053 --draft close-03 --instrument OPERATING --book acme.fabook --json < stmt-2026-03.camt053.xml
# In MCP use fa_bank_match with text, bank_format, draft and instrument.
# For a custom CSV, pass --bank-format csv and --layout with inline JSON.
# The MCP layout property takes the same JSON as a string.
# CLI import also accepts a layout file. Through fad the file must be under --files-root.
# This needs whole-book read and reconcile. Existing claims still require full evidence access.
# With continuity=unretained_preview the IDs describe an in-memory interpretation.
# Text tagged preview:<line_oid> came from the supplied bytes. D:<line_oid> refers to retained evidence.
# A bound session records access. Preview creates no import receipt, statement or confirmation.
# With no plans, draft_entries is empty and rehearsal_known_at equals known_at.
# The opening source_digest identifies the draft at that prefix and cannot promote a later plan.
# Review unmatched lines, plan supported entries, then rerun the same comparison.
# unchanged_exact_lines lists statement ordinals with the same unique cash leg in both views.
# added_exact_lines lists lines that gain a unique match. Check lost_exact_lines for matches
# that lose uniqueness, even when the draft brings the closing difference to zero.
# These lists exclude active claims. A proposed match still needs independent confirmation.
# To revisit a preview after the draft changes, resupply the exact bytes and options.
# Copy known_at and manifest_oid from the earlier result. Keep the same actor and date window.
fa bank match - --bank-format camt053 --draft close-03 --instrument OPERATING --as-known-at <known_at> --expect-manifest <manifest_oid> --book acme.fabook --json < stmt-2026-03.camt053.xml
# Use HEAD in place of the sequence to compare later plans with the same statement.
# In MCP supply as_known_at as a string and expect_manifest together.
# The manifest pins the interpretation. Check source_digest for the draft and each
# proposal_digest for the match. Current permissions and policy still apply.
# A policy change can invalidate the review. Resupplying bytes cannot prove when they arrived.
# A supplied preview leaves no statement in the draft. To keep the original bytes
# for another reviewer, the draft owner can seal an unlinked UTF-8 CAMT.053 file
# of at most 65,340 bytes. Use the same actor that opened the draft.
fa bank import stmt-2026-03.camt053.xml --draft close-03 --instrument OPERATING --bank-format camt053 --expect-manifest <manifest_oid> --book acme.fabook --json
# An authorized reviewer can reopen the only sealed statement by draft name.
fa bank match --draft close-03 --grant privileged --book acme.fabook --json
# If several banks are present, narrow the selection with --instrument.
# If the selection is ambiguous, exit 2 returns data.refusal.fix.or_field_change.
# Choose an instrument from one_of and retry at --as-known-at data.refusal.where.known_at.
# If that bank has several statements, one_of now lists its exact draft: selectors
# in receipt order. Pass one unchanged as --import or use the original receipt.
fa bank match --draft close-03 --instrument OPERATING --grant privileged --book acme.fabook --json
fa bank match --draft close-03 --instrument OPERATING --import draft:<manifest_oid> --grant privileged --book acme.fabook --json
# This review needs no file. Add --as-known-at <known_at> for historical replay.
# For draft_only, compare draft_source.entry_ref.vid and draft_source.recorded_at
# with control_entry and recorded_at on the original draft import. A supplied
# preview or book-level statement has draft_source=null, even with the same bytes.
# A draft_only statement contributes no posting. Its control joins the review
# witness when the draft has monetary plans. MCP can supply text and draft to
# fa_bank_import, but current launch profiles cannot disclose sealed statements.
# For native confirmation, import the original file separately with the same pin.
# In the JSON response, date_suggestions lists a cash leg only when it is
# strictly closest to the booking date among several eligible legs and no
# other statement line competes for them. Each suggestion has its own replayable
# decision card. The line stays ambiguous and cannot be confirmed from this review.
# An authorized importer can pin the interpretation to the preview's manifest_oid.
fa bank import stmt-2026-03.camt053.xml --bank-format camt053 --instrument OPERATING --expect-manifest <manifest_oid> --book acme.fabook --json
# In MCP pass expect_manifest to fa_bank_import. Changed bytes, ledger mapping, parser,
# layout or predecessor conflict even on retry. This does not approve the draft or a match.

# To continue a retained statement chain, use the same previous manifest for
# preview, replay and import. Full access to every previous source is required.
fa bank match - --bank-format camt053 --draft close-03 --instrument OPERATING --previous-import <february_manifest_oid> --grant privileged --book acme.fabook --json < stmt-2026-03.camt053.xml
# Check predecessor.receipt_hash and verified_predecessors. March still has
# continuity=unretained_preview until a separate import records its evidence.
fa bank import stmt-2026-03.camt053.xml --bank-format camt053 --instrument OPERATING --previous-import <february_manifest_oid> --expect-manifest <march_manifest_oid> --grant privileged --book acme.fabook --json
# MCP uses previous_import. Current launch profiles lack privileged access,
# so a chain requiring full bank statement disclosure needs the authorized CLI.

# Compare the same retained statement against every planned entry in an open March draft.
fa bank match --import <manifest_oid> --draft close-03 --grant privileged --book acme.fabook --json
# Add --instrument <code> to check the registered BankAccount before opening
# the statement. The account and unit must match the manifest and identify
# one instrument. This checks the ledger mapping, not external ownership.
# To repeat the review, add --as-known-at with the returned known_at on trunk.
# With plans, rehearsal_known_at and draft_entries describe the in-memory replay.
# Before the first plan both views use the original prefix and draft_entries is empty.
# Compare trunk_closing_difference with closing_difference to see the effect of the draft.
# A zero difference can still hide unmatched lines. Review the individual proposals.
# Draft proposal digests cannot confirm matches. After authorized promotion,
# rerun bank match without --draft and review the fresh confirmation commands.
# Book-level evidence still requires a separate authorized import. MCP launch
# profiles cannot grant themselves access to a governed statement.

# A reviewer with Read and Reconcile can check one book-level statement at
# a recorded sequence within the token's --known-at-most limit. Use the
# manifest from the native import. The token still needs whole-book scope.
# A time-limited token cannot list all bank history or select HEAD.
fa --token reviewer.token bank history --import <manifest_oid> --as-known-at <seq> --book acme.fabook --json
fa --token reviewer.token bank reconciliation --import <manifest_oid> --as-known-at <seq> --book acme.fabook --json

# But for the breach: fork a scenario at the current trunk, run the receipts the contract would have produced in it (never on trunk), and diff it against trunk per account (available today; the scenario is a scratch replay of the trunk prefix plus its intents; reads take --branch scenario:<name>). By then July is closed: --periods open-for-scenario lets this scenario post into closed months, changes nothing on trunk, and every report of it says which months the books had closed. --certify retains the diff as a certificate: trunk certified natively at the fork, the scenario bound to exactly the intents it held, so fa replay reproduces the damages schedule byte for byte later, and fa certificate status names the intents run since.
fa scenario fork but-for-breach --from 2025-07-01 --periods open-for-scenario --evidence <contract_oid> --book acme.fabook --json
fa scenario run but-for-breach --intent but-for-receipts.json --book acme.fabook --json
fa scenario diff but-for-breach --period FY2025-P12 --certify --book acme.fabook --json
fa replay C:<oid> --book acme.fabook --json
fa certificate status C:<oid> --book acme.fabook --json
fa statement income-statement --for FY2025-P12 --branch scenario:but-for-breach --book acme.fabook --json

# The receiver takes over: on the appointing order, a book-scope legal hold pins everything the book recorded through the appointment, and the estate's branch forks there (available today; the branch is the `receivership` scenario until substrate branches land, so the estate posts with --scenario receivership and reads take --branch scenario:receivership). fa document hold place --through <seq> places a book-scope hold on its own.
fa book fork receivership --authority <order_oid> --at <appointment_seq> --book acme.fabook --json
fa post --intent estate-rent.json --scenario receivership --book acme.fabook --json

# Who and what the events name: parties, a relationship, an instrument mirrored by a GL leaf, and a new account (available today).
fa party add vendor.json --book acme.fabook --json
fa party relate O-1 ACME --kind owns --basis equity_voting --valid-from 2025-01-01 --pct 51/100 --book acme.fabook --json
fa instrument add operating-account.json --book acme.fabook --json
fa entity add acme-de.json --book acme.fabook --json
fa party bind V-17 --external-id qbo:55 --book acme.fabook --json
fa party identifiers V-17 --identifier bank_routing=<routing> --identifier bank_account=<account> --key chg-2026-03-17 --book acme.fabook --json
fa chart open office-supplies.json --opened 2026-03-01 --book acme.fabook --json
# An account opened or imported with the wrong normal side is corrected while nothing rests on it; once an entry posts to it the refusal (FA-REF-223) names the way to a new account.
fa chart side 1590 credit --book acme.fabook --json

# Dimensions beside the legal entity and the party: a cost center (also department, project, product, region, fund, grant, segment) with a parent and valid time, which a leg tags with "dimensions": {"cost_center": "CC10"}; the kernel refuses a value the book does not hold, or one outside its window (FA-REF-195). An account may require a dimension on every leg: a leg that names none is refused (FA-REF-005); reversals, closings and settlements carry the values their source dictates, and a cost center closes with its account at year end. fa tb --dimension folds only the legs tagged with a value or one under it; --certify retains a replayable v8 certificate, which fa bundle produce exports for independent fa-verify report recomputation (fa-ficc). In a book of several companies, --dimension legal_entity=WEST (or entity=WEST) folds one company's legs, which balance because every entry balances within each company. With --functional --certify, fa bundle produce exports it and fa-verify rebuilds the companies from the bundle's Book parameters; the native certificate replays in the book but does not export, since its bundle has no Book parameters.
fa dimension add cost_center CC --name "All operations" --book acme.fabook --json
fa dimension add cost_center CC10 --name Warehouse --parent CC --from 2026-01-01 --book acme.fabook --json
fa dimension require cost_center 6100 --book acme.fabook --json
fa dimension close cost_center CC10 --on 2026-07-01 --book acme.fabook --json
fa dimension list cost_center --book acme.fabook --json
# invoice, bill, receipt, payment, accrue and defer take --dimension, once for each dimension, and put it on every leg they build; a line's own dimensions="cost_center=CC20" replaces it for that line and its tax. An open item is settled only with the values it was opened with (FA-REF-071 names the dimension that differs).
fa bill --party V-17 --number B-88 --date 2026-03-14 --payable 2000 --line 'amount="300.00 USD" account=6100 item=racking' --dimension cost_center=CC10 --evidence <oid> --book acme.fabook --json
fa tb --period FY2026-P03 --dimension cost_center=CC --book acme.fabook --json

# A Canon posting rule (plan §10.3): a small, total, typed language from an REA event and declared inputs to legs. fa rule check compiles it against the book's units, resolves every rounding law and dimension, and refuses it unless its debits provably equal its credits in every unit; it reports the content address of its IR. fa rule propose journals it as a RuleVersion addressed by that digest under rule_change (the kernel compiles the source itself; the same IR again writes nothing), fa rule list|show read the versions, fa rule eval shows the legs a file or a journaled version derives from a recorded event, fa rule activate binds the rule's name to a version from a date under dual control (two independent Human approvers), and fa rule derive posts the entry the version in force derives from an event, which the kernel re-derives inside the commit and refuses unless it reproduces exactly (FA-INV-05 rule-reproduction); without --rule, the complete active matching set derives in rule-name order and publishes atomically. A rule names the class it produces: Original by default, or `produces Adjusting` for accruals, deferrals and depreciation, which a soft-closed period admits. fa rule backtest reports every recorded event whose entry a candidate version would change against the version in force (or --compare), and fa rule test runs a rule over its golden corpus of TOML cases, exiting 8 unless every case holds (available today; explicit derivations have portable single-entry plans, automatic event derivations have portable complete-batch plans, Accrue and Defer dispatch to the Adjusting rule family, and broader business-intent dispatch remains in fa-c34).
#   rule sale_with_tax v1 for event Sale {
#     inputs { as_of: date }
#     authority {
#       debit "1200" upto "10700.00 USD" dims { cost_center = "CC10" }
#       credit "4000" upto "10000.00 USD"
#       credit "2300" upto "700.00 USD"
#     }
#     let net = event.resource("net", "USD")
#     let tax = net * 7 / 100 round HalfEven
#     debit "1200" net + tax dims { cost_center = "CC10" }
#     credit "4000" net
#     credit "2300" tax
#     effective as_of
#   }
fa rule check sale_with_tax.rule --book acme.fabook --json
fa rule propose sale_with_tax.rule --book acme.fabook --json
fa rule eval --rule <ir_digest> --event EV-1001 --input as_of=2026-03-31 --book acme.fabook --json
fa rule activate <ir_digest> --from 2026-04-01 --dry-run --book acme.fabook --json   # then two approvers: fa approve --proposal <digest> --sign-key <key file>
fa rule activate --plan <plan-bytes-file> --approval <vid> --approval <vid> --book acme.fabook --json
# A date typed wrong is corrected by planning the activation again: the plan lists the later-dated changes it takes back (`displaces`), and an activation that has already derived a standing entry can be cut short but is never erased.
fa verify rules --book acme.fabook --json   # rebuilds every rule's timeline from its recorded activations and withdrawals
fa rule derive --rule <ir_digest> --event EV-1001 --input as_of=2026-04-30 --book acme.fabook --json
# In a book created with several legal entities, fa event record --entity <code> says which one the event happened to; the derived entry posts for it, so one rule serves them all.
# Or rehearse one derivation, review its exact native plan, then commit it:
fa rule derive --rule <ir_digest> --event EV-1001 --input as_of=2026-04-30 --dry-run --plan-out sale.plan --book acme.fabook --json
fa commit --plan sale.plan --grant read --book acme.fabook --json
# For an event whose matching rules need no declared inputs:
fa rule derive --event EV-1002 --book acme.fabook --json   # the complete matching set in one atomic transaction
# Matching rules can receive their own exact inputs in the same atomic group:
fa rule derive --event EV-1002 --input 'sale_tax.tax=4.00 USD' --input 'sale_fee.fee=1.00 USD' --book acme.fabook --json
# Or review the complete automatic batch before publishing it:
fa rule derive --event EV-1002 --dry-run --plan-out event.plan --book acme.fabook --json
fa commit --plan event.plan --grant read --book acme.fabook --json
fa rule backtest sale_with_tax_v2.rule --from 2026-01-01 --to 2026-03-31 --input as_of=2026-03-31 --book acme.fabook --json
fa rule test sale_with_tax.rule --golden rules/sale_with_tax/golden --book acme.fabook --json   # exit 8 names each failing case
```

A Canon `authority` block declares the exact output cells and their maximum
amounts. Each ceiling applies to the sum of all legs on the same side, account,
unit and complete dimension set within one derivation; splitting a leg cannot
increase that limit. Evaluation and native posting both enforce the declaration
alongside the caller's current capability. Changing a grant changes the rule's
IR digest and requires a new dual-controlled activation. `rule check` and
`rule show` report the grants. Existing sources without the block retain their
original IR bytes and report `authority: "legacy_unbounded"`; their caller's
capability checks still apply.

A single-rule `derive --rule <ir_digest> --dry-run` runs the same native admission
as posting and aborts the staged transaction. Its portable `RuleDerived` plan
retains the sealed proposal, rule version, event, inputs, evidence, admitted
effects, snapshot and caller capability. Its `derivation` object previews the rule's
`ir_digest`, recorded `event` vid and `inputs_digest`; ordinary PostEntry plans
report `derivation: null`. Single-entry and batch-member previews also expose
`reverse_on`, the exact scheduled civil date or null, without changing the
native plan formats or their scopes. Human previews show the same provenance
and reversal schedule. The rule-backed `accrue` and `defer` modes use this same
single-entry plan and retry identity.

Without `--rule`, `derive --event` selects every activated rule whose version in
force on the event's date matches its kind, in rule-name order. The complete set
publishes in one native transaction, so a later member's refusal cannot leave an
earlier entry posted. Supply declared inputs with
`--input '<rule-name>.<input>=<value>'` for each active rule that needs them.
Missing inputs, unselected rule names, unknown or duplicate input names, wrong
types or units, an empty matching set, or any refused member refuse the complete
request. The retained native derivations bind each member's exact inputs, and
changing an input changes the group's default request identity. Successful
`rule_derivations` output lists every member at the same recorded sequence and
keeps `skipped: []`. This input syntax also works with `--dry-run` and `--draft`.
With one explicit `--rule`, keep the unqualified `--input <input>=<value>` syntax.
`--key` requires an explicit `--rule`; repeating `--rule` refuses.

Automatic `derive --dry-run` rehearses and aborts that same complete transaction.
Its portable `batch_plan` reports `intent_kind: "AutomaticRules"` and
`scope: "same-snapshot-automatic-rules"`. Every member previews its exact
accounting effects and a `derivation` object naming the rule's `ir_digest`,
recorded `event` vid and `inputs_digest`; ordinary batch members report
`derivation: null`. Save the complete artifact with `--plan-out`, review every
member, then pass it unchanged to `fa commit --plan`. A dry run posts nothing,
including when `--yes` is present.

The kernel independently checks the complete matching set at the actual native
transaction basis and guards that source prefix through publication. It also
reproduces every rule, enforces its declared output ceilings and the caller's
current authority, and applies the ordinary posting laws. The first plan commit
requires the reviewed snapshot; an intervening publication requires another dry
run. Once a plan has committed, retrying its exact saved bytes returns the
original recorded outcome without new entries, even after later rule activations.
The embedded-owner examples use `--grant read` at commit because derivation plans
bind both read and post authority. Agent-profile plans remain rehearsals; a
Human must independently prepare and review a plan before trunk publication.

The dedicated `AutomaticRules` profile admits only the complete same-event set
of Rule-origin Original or Adjusting entries. To retain the complete group
in an owned draft, run `fa rule derive --event <event> --draft <name> --json`.
For a post-only Agent, use the 32-hex `data.draft` from its `draft new` receipt
as the `--branch` when issuing a token to that same holder. Pass that token
with `--token` when deriving. A retry returns the original entries and control
receipt. Rehearsal and independent promotion both refuse if another matching
rule has been activated since preparation.
Ordinary user-authored batches, replacement reviews and scenario containers
retain their Intent-origin restrictions. Unsupported
dry-run and plan options refuse before a rule handler can write.

An account-subtree extract needs authenticated hierarchy and complete account/range coverage, or the complete-prefix fallback. Membership alone does not prove scope completeness. A stock balance also needs its contributing opening history or an explicitly labeled baseline plus complete delta; the verifier reports these predicates separately.

Exact distinct counts can include every native leg amount, including values
outside the graph's decimal range:

```gql
MATCH (l:Leg)-[:IN_UNIT]->(u:Unit)
RETURN u.code AS unit, COUNT(DISTINCT l.amount) AS amounts
ORDER BY amounts DESC, unit
```

The query retains each leg's decimal, byte fallback and unit identity, then
normalizes either representation to the same exact signed mantissa using the
registered unit scale. Equal logical amounts count once; full-width amounts
are included. A unit pin or grouping is required, and runtime validation also
rejects mixed units, missing or ambiguous representations, and malformed
fallbacks. Counts use checked arithmetic and work with certified replay and
supported procedure continuations. Ordinary `COUNT(l.amount)` continues to
count decimal mirror presence; monetary scalar aliases and other amount
properties do not supply the complete provenance required for exact distinct
counting and remain refused.

The profile also runs a bounded per-row open-item procedure. It reads the
matched values, folds the journal at the same recorded prefix and explicit
civil-date cutoff, then resumes native GQL filtering and projection:

```gql
MATCH (l:Leg)-[:POSTS_TO]->(a:Account {code:'1200'}),
      (l)-[:IN_UNIT]->(u:Unit)
CALL fa.open_amount(l) YIELD open, age_days
WHERE age_days > 90
RETURN a.code AS account, u.code AS unit, SUM(open) AS exposure
ORDER BY account, unit
EFFECTIVE AT '2026-03-31' AS KNOWN AT 120
```

`open` is the live posted residual after settlements and reversals at that
coordinate; `age_days` counts from the item's effective date. Pending holds,
reversed entries and unfinalized migration chunks yield `NULL` for both
fields. An age predicate excludes those non-items, as does `WHERE open IS NOT
NULL`. An unfiltered amount aggregate refuses a null instead of silently
dropping it. Amounts remain exact and retain their leg's native unit; group
by unit or pin one unit before aggregation.

This form accepts one call after `MATCH`/`WHERE`, followed by `WHERE`,
`RETURN`, `ORDER BY`, `SKIP` and `LIMIT`. It requires `EFFECTIVE AT` and admits
at most 10,000 source rows and one 64 KiB continuation parameter. Narrow the
pre-call pattern or filter when either bound is exceeded; a later `LIMIT`
cannot reduce the source work. Values outside the exact native decimal
range refuse. `--certify`, `--certificate-out` and `EXPLAIN (CERTIFICATE)`
produce a v2 query certificate binding both native stages, the complete
named parameter transcript and the whole-prefix source certificate. Replay
checks the source, repeats the historical open-item fold at the explicit
cutoff, regenerates the parameters and replays the continuation before
comparing the exact output. Retention and certificate status use the same
query workflow as ordinary v1 queries, whose bytes remain unchanged.
Certification requires current whole-book read and produce authority and a
recorded sequence on trunk; scenario and draft queries remain uncertified.

The same native pipeline supports complete correction-lineage positions:

```gql
MATCH (e:Entry)-[:SUPERSEDES]->(t:Entry)
CALL fa.lineage_net(t) YIELD net_legs
RETURN t AS target, e AS correction, net_legs
FOR PERIOD 'FY2026-P03' AS KNOWN AT 120
```

The period and effective-date selectors choose the call's target Entry,
even when the pattern binds other Entries or Legs. The fold then includes
its complete connected lineage at the recorded prefix, including corrections
dated into later periods. Reversals, revivals, paired replacements and delta
corrections follow the same laws as `fa explain lineage`. Pending holds do
not contribute posted amounts. A staged or abandoned migration chunk yields
`NULL`; activation is determined by its run's state at the selected prefix.

`net_legs` is an ordered list of position maps. Each map carries `account`
(vertex), `unit_id`, `dimensions` (a list of `{dimension, value}` identities),
and `debits`, `credits`, `net` as exact tagged amount text such as `100.00 USD`
or `-0.07 EUR`. Positions remain separate by account, native unit and complete
dimension set. Positive net is a debit; zero-net positions retain their gross
debits and credits. Every admitted i128 amount is represented exactly, including
amounts outside the native decimal range. No functional-currency conversion
is inferred.

The vector is opaque to GQL: project `net_legs` directly, optionally with an
alias. Predicates, ordering, indexing, property access, functions, aggregates
and container expressions over it refuse at rewrite time. Other carried
properties keep normal native row semantics and the amount law. One Entry
call is allowed after `MATCH`/`WHERE`; its continuation uses the same clause
set and 10,000-source-row/64 KiB-parameter bounds as `open_amount`. A shared
lineage index and component cache avoid folding the same component for every
matched row.

Certification uses v2 with a lineage-specific parameter commitment. Replay
re-reads the source and regenerates its positions from the historical journal
before accepting the continuation. Existing ordinary v1 and open-amount v2
certificate encodings remain unchanged.

Named `SUPERSEDES` edges between explicitly bound Entries also expose the
journal's correction kind and reason in this pipeline (plan §15.5):

```gql
MATCH (e:Entry)-[s:SUPERSEDES {kind:'Restates'}]->(t:Entry)
CALL fa.lineage_net(t) YIELD net_legs
RETURN t AS target, e AS correction, s.reason_code AS reason, net_legs
FOR PERIOD 'FY2026-P03' AS KNOWN AT 120
```

`s.kind` is the exact registered kind name, such as `Reverses`, `Replaces`,
`Reclassifies`, `Revises` or `Restates`; `s.reason_code` is the integer recorded
in that target's supersession payload. These values are derived from immutable
Entries, including older books whose edges have no metadata properties. The
edge identity, both endpoints and the target Entry digest must agree. Each
named edge in a multi-edge query receives its own authenticated metadata.

An inline metadata map accepts a literal `kind`, `reason_code`, or both.
Metadata expressions also work in `WHERE` before or after the call, for example
`WHERE s.kind = 'Reverses' AND s.reason_code = 4`. A pre-call predicate using
metadata moves as a complete expression to the native continuation, preserving
its `OR` and `AND` grouping and carrying ordinary properties from the original
snapshot. Ordinary pre-call predicates stay in the source. Deferred predicates
cannot contain nested graph reads or local iterator bindings. Continuation
iterators must use names distinct from MATCH bindings and `net_legs`. The
metadata scalars support native projection, filtering, ordering and pagination.
The 10,000-row source bound
applies before metadata filtering, including inline maps; narrow the native
pattern or its ordinary pre-call predicates when needed. The 64 KiB parameter
bound includes the derived metadata. Certificate
replay regenerates both properties at the recorded prefix and checks a
separate metadata commitment. Existing metadata-free lineage certificates retain their
original source, continuation and parameter commitment.

```gql
-- Target: correlated valid-time graph selection still needs later fa-5c1 slices.
-- The bounded open_amount form above is available with an explicit civil-date cutoff.
MATCH (l:Leg)-[:POSTS_TO]->(a:Account {code:'1200'}), (l)-[:FOR]->(:DimensionValue)<-[:IS]-(p:Party)
WHERE EXISTS { MATCH (p)-[:RELATED_TO|OWNS|CONTROLS*1..3]-(:LegalEntity {code:'ACME'}) EFFECTIVE AT l.effective_date }
FOR PERIOD 'FY2025' AS KNOWN AT '2026-02-01T00:00:00Z'
CALL fa.open_amount(l) YIELD open, age_days WHERE age_days > 90
RETURN p.name, sum(open) AS exposure ORDER BY exposure DESC;
```

---

## Financial statements

The first statement definitions are `balance-sheet` and `income-statement`.
They calculate exact amounts from the journal and check that their mappings
cover every relevant leaf account exactly once. Each native unit has its own
rows. Computed totals use checked integer arithmetic; no exchange rate or
rounding adjustment is inferred.

```bash
fa statement balance-sheet --for FY2026-P03 --compare FY2026-P02 \
  --book ./books/myco --json
fa statement income-statement --for FY2026-P03 --compare FY2026-P02 \
  --known-at HEAD --certify --book ./books/myco --json
fa statement income-statement --for FY2026 --compare FY2025 --certify --book ./books/myco --json
fa replay C:<oid-from-report_certificate> --book ./books/myco --json
fa statement diff --before-certificate C:<oid-as-reported> \
  --after-certificate C:<oid-as-restated> --for FY2026-P03 --book ./books/myco --json
```

Balance sheets include opening history through the selected period and show
unclosed earnings explicitly, so the statement can balance before a fiscal
close. Income statements show selected-period activity. Comparatives use the
same known-at snapshot as the current column; `--known-at` also accepts a
commit sequence or a retained TimeEvidence instant, and `--as-known-at` is an
alias. The statement event includes the definition version and digest, the
column coordinates, exact amounts, and the account-to-line mapping.

`--for` and `--compare` also take a fiscal year (`FY2026`), a quarter
(`FY2026-Q1`) or an inclusive range (`FY2026-P01..FY2026-P06`), resolved by
the book's calendar. An income statement then adds up the activity of every
period and leaves Closing entries out, so closing the year does not change it.
A balance sheet stands at the last day and includes them. A year includes its
adjustment periods, and the statement names them. A calendar whose periods do
not divide into quarters, such as thirteen four-week periods, refuses
`FY2026-Q1` and names the range to use. One certificate pins every period.
`units_shown` lists the units printed and `units_omitted` counts the registered
units left out because they are zero everywhere. For a range,
`incomplete_periods` names the periods that were not closed at the statement's
coordinate.

An ordinary statement read writes nothing. `--certify` retains its immutable
certificate and returns the complete bytes inline; `--certificate-out <new-file>`
also writes a binary copy without replacing an existing file. Replay uses the
same checked presentation and preserves both columns after subsequent postings.
MCP exposes this as `fa_read_statement`, under the fixed launch authority, with
inline certification and no caller-selected output paths.

Two retained certificates of the same statement compare directly. The
`--before-certificate` and `--after-certificate` form replays both and bridges
them, so the statement as reported (the certificate that was handed out) and as
restated (a later certificate) are compared without selecting anything from
HEAD. A stated `--for`, `--compare` or `--definition` is checked against the
certificates. With `--certify` the comparison keeps those exact source
certificates. This also works for approved custom layouts in native or
functional currency: both sources must preserve the complete definition,
activation, periods, comparative columns and presentation settings. Every
delta uses exact amounts, even when presentation rounding makes the displayed
totals identical. Changing a layout is a different question and is refused.

Custom comparisons export through `fa bundle produce --certificate C:<oid>`.
The independent verifier reconstructs both historical statements, their
activation and chart bindings, presentations and original functional Rate
sources before checking every delta and mapping change. It does not claim to
prove historical Human approval admission or the economic truth of a
restatement. `fa statement trace --from-diff C:<oid> --certify` attributes a
built-in or custom comparison to every intermediate publication. It preserves
both original endpoint certificates and certifies every intervening source,
including zero-effect publications and changes that cancel before the end.
Each line delta belongs to the whole atomic publication; associated entry
links do not invent individual causal allocations.

Custom traces can also start from explicit sequence bounds. This resolves the
company layout once at `--before`; every later source retains that definition,
activation, comparative and presentation, even if another layout becomes
active during the interval. A layout absent or ineffective at the first
frontier is refused. The same arguments are available through `fa_read_statement`.

```bash
fa statement trace --definition management-income --for FY2026-P03 \
  --before 120 --after 145 --max-publications 32 --certify --book ./books/myco --json
fa statement trace --from-diff C:<comparison-oid> --certify --book ./books/myco --json
fa replay C:<trace-oid> --workpaper --book ./books/myco --json
```

`--functional` selects retained functional amounts for direct traces; a saved
comparison supplies its own basis. Explicit custom presentation options use
the same `--scale-digits`, rounding law and residual-line contract as the
source reports, while attribution always compares exact unrounded amounts.
Traces cover at most 256 publications and retain at most 64 MiB of certificate
data; an insufficient limit refuses the whole request. Portable custom traces
independently reconstruct every original layout, historical chart, presentation
and valuation source before checking the complete publication chain. Migration
publications within the traced interval remain unsupported by offline
attribution. Corrections follow the rule given for certified procedures: a
Replacement is named by its signed target.

### Comparing equity statements

Two original v2 equity roll-forward certificates compare through the same
saved-certificate command. The caller supplies the common date range, label,
native units and explicit issuance/distribution account roles, together with
both fixed recorded frontiers. Only recorded time may differ. The
`equity_roll_forward_diff` result includes all fifteen equity fields before,
after and as exact deltas, both original certificate digests, and both complete
movement citation arrays. Prior-period adjustments, their exact reversals,
case and source-period citations, and closing transfers retain each source's
original classification.

```bash
equity_request='{"kind":"equity-roll-forward-diff","units":["USD"],"label":"Annual equity","from":"2026-01-01","through":"2026-12-31","known_at":120,"after_known_at":145,"issuance_accounts":["3100"],"distribution_accounts":["3200"]}'
fa statement diff --before-certificate original-equity.cert \
  --after-certificate revised-equity.cert --expect "$equity_request" \
  --certify --request-out equity-request.bin --book ./books/myco --json
fa replay C:<comparison-oid> --expect "$equity_request" --book ./books/myco --json
```

Omitting `--certify` computes the comparison under read authority without
retaining a certificate. Missing roles, `HEAD` in either expected frontier,
mixed report families and conflicting statement selectors refuse. The existing
built-in and custom comparison paths keep their original selection contracts.

Retain the canonical request when making or agreeing the comparison.
`--request-out` creates a new file; MCP returns the same bytes inline in
`verification_request_hex` and accepts the expectation through its `expect`
argument. Once a checkpoint covers both sources, portable export and
independent verification use that separately retained request:

```bash
fa bundle produce --certificate C:<comparison-oid> --expect "$equity_request" \
  --out equity-diff.fab --receipt-out equity-diff.receipt --book ./books/myco --json
fa-verify report equity-diff.fab --receipt equity-diff.receipt \
  --key <trusted-checkpoint-public-key> --expect <comparison-oid> \
  --equity-diff-request equity-request.bin --json
```

The recipient selects their own expected request and outer comparison digest.
The verifier reconstructs both complete historical equity statements and every
delta; the delivered bundle cannot choose the recipient's units or owner-account
roles. Certificate status uses the same independent JSON expectation. Equity
comparison does not issue a statement, create a publication trace, or complete
automatic restatement-case disclosure coverage.

### Rendered documents

`fa tb` and `fa statement <definition>` also render the report as a document
with `--render md|html|svg|pdf|pdfa`:

```bash
fa tb --period FY2026-P03 --render md --book ./books/myco --json
fa statement balance-sheet --for FY2026-P03 --render pdfa \
  --out balance-sheet-2026-03.pdf --book ./books/myco --json
```

Markdown travels inline in the `rendered` event unless `--out <new-file>`
names a file. HTML, SVG, PDF and PDF/A-2b are written to a new `--out` file,
never over an existing one. Every format is built from one deterministic
Markdown IR, whose digest the `rendered` event reports with the file's own
digest. Amounts come from exact integers at the unit's scale; no float is
involved.

A document's date is the latest corroborated TimeEvidence tick known at the
report's own frontier, never the machine's clock. The same report at the
same `--as-known-at` therefore renders to the same bytes whenever it is
rendered, and a historical read is never dated by a later tick. A book whose
frontier has no such tick (one that never ran `fad` with timed work) renders
Markdown only; the other formats are refused with exit 4. PDF/A output must
pass the built-in PDF/A-2b validator before it is written. The document is
written before a `--certify` certificate is retained, so a refused render
leaves nothing behind. Summary trial balances, functional-currency views,
scenario branches, statement diffs and traces are not rendered yet. Over MCP,
`render: md` returns the Markdown inline; file formats are host-only.

Document rendering covers one book and native units. Company layouts,
presentation rounding, cash flow and the equity roll-forward are described
above. A certificate establishes replay and arithmetic over the journal;
it does not establish GAAP conformity.

### Native member-book consolidation

`fa consolidate` reads a multi-entity book, or independently pinned native
member books through a strict JSON manifest:

```bash
fa consolidate --period FY2026-P03 --input members.json \
  --as-known-at <group-sequence> --book ./books/group --json
```

Each `members` row selects a group `entity`, a source `book` directory,
`period`, `known_at` (a positive sequence or RFC3339 instant), positive
`mapping_version`, and an
`accounts` object mapping local codes to group codes. Member sequences are
independent; the group chart, account roles and period-end `OWNS` edges come
from the selected group prefix. All gross member activity must be mapped.

For a common reporting cutoff, pass `--as-known-at 2026-03-31T23:59:59Z`
and omit `known_at` from each member that should inherit it. Each book resolves
the instant against its own journaled time observations. The report lists the
resolved sequence and time evidence for each time-selected member. A missing
observation needed to resolve the instant causes the run to refuse. Until a
later tick brackets the cutoff, resolution extends to the observed head. Save
the disclosed numeric sequences to replay that exact snapshot vector. Explicit
member pins keep their own coordinates. A prior period in `history` can also
select an RFC3339 group `known_at` for its members to inherit.

A parent with separate investment accounts for its subsidiaries supplies a
top-level `ownership` array, for example this addition to the manifest:

```json
"ownership": [
  {"parent": "P", "subsidiary": "S", "investment_account": "1500"},
  {"parent": "P", "subsidiary": "T", "investment_account": "1600"}
]
```

These account codes select group Asset leaves with the historical
`investment_in_subsidiary` role. An explicit array must cover every active
in-group ownership edge exactly once; percentages come from the journal.
Several subsidiaries can select one pooled parent investment account, whose
balance must reconcile to their combined controlling capital. Omission keeps
the existing unambiguous account inference. Resolved `ownership_bindings`
appear in human and robot output and contribute to the input/run commitments.
Ownership chains use the same shared elimination and NCI engine.

Foreign-functional members name retained closing, average and historical
Rate OIDs in `translation`; the report includes current-rate translations,
retained earnings and a CTA roll-forward before NCI allocation. An optional
chronological `history` array replays prior group periods to derive opening
carries. Each historical manifest can select its own `ownership` bindings
against its pinned group prefix. No manifest accepts asserted rates, opening
balances or ownership percentages.

A range of months reads the sum of their runs. Every month of the range but
the last comes from `history`; the last is the manifest's own period:

```bash
fa consolidate --for FY2026-P01..FY2026-P12 --compare FY2025-P01..FY2025-P12 \
  --input members.json --as-known-at <group-sequence> --book ./books/group --json
```

Each month is translated at its own rates, never again at one average. The
income statement and its eliminations are the months' sums, so the minority's
share is the sum of the monthly rounded shares; the balance sheet, equity and
member details are the last month's, and `month_runs` names each month's run.
A comparative's months come from `history` too. A fiscal year includes its
adjustment period, which no member-book run selects, so name its months. A
range is read-only: export, review, retention and certification each take one
month.

To keep the exact translated computation, add `--output translated.bin` to
the host `fa consolidate --input` command. Export requires read and produce
authority and at least one foreign-functional member. It creates a new file
(mode 0600 on Unix, up to 64 MiB) and leaves the books unchanged. Keep the
three translation digests from the robot response separately from the file.

```bash
fa-verify multi-book translated.bin \
  --expect-run-digest "$translation_run_digest" \
  --expect-input-digest "$translation_source_input_digest" \
  --expect-plan-digest "$translation_plan_digest"
```

For a reviewer authorized to see **rate terms and sources, currency scales,
opening balances, intercompany carry and equity layers**, add `--include-plan`
to that same export. This packages the exact plan with the run in one file.
Add `--require-plan` to the verifier command above to reject a stripped file.
The same three digest pins work with every export. The native `run_digest`
also binds source evidence and cannot replace `translation_run_digest`. Add
`--include-group` to carry what else `run_digest` commits to (the group
specification, the group and the evidence digest), so that
`fa-verify multi-book --expect-group-run "$run_digest"` recomputes it.

All formats check line totals, the CTA roll-forward, group statement
formulas and equity reconciliation. With the plan, the verifier also
recalculates each translated amount with the selected Rate and rounding
law, checks opening earnings and CTA against the plan, and recomputes the
income, equity and dividend spreads. Even an inactive period supplies its
closing and average rates. Look for `plan_checked` and each member's
`repriced_line_count` in `--json` output.

For a reviewer who can also see **member charts, gross account balances,
activity, intercompany contributions, direct stakes and group adjustments**,
use `--output translated.bin --include-sources`. This includes the plan.
Use `--require-sources` with the three independent pins above. The verifier
recomputes the input digest, including any group adjustment and Closing
allocations, checks member snapshots and mappings, and reconciles each
foreign member's functional amounts to the translation lines. Contributions
that round separately stay separate. Look for `sources_checked: true`.

The verifier then rebuilds the consolidated accounts from those mapped
balances, repriced lines and reporting-currency adjustments. It recalculates
intercompany reversals, investment and capital eliminations, and the monetary
noncontrolling interest (NCI) using half-even rounding. It compares the
entire financial section, including both statements, byte for byte.
Look for `group_financials_recomputed: true`. A bare run or a plan alone
cannot detect every change that preserves the accounting equations.

With sources, `--ownership ENTITY_HEX32:8000` checks an 80% direct stake
against the included input. The verifier reports the complementary 20%
noncontrolling interest. Without sources it checks only the arithmetic
of caller-supplied percentages. Even with sources, the verifier relies on
the disclosed member folds and stakes. It does not replay the original
journals or authenticate ownership history.
Keep the pins separately. A consistent replacement of the complete file
could otherwise pass.

Group-book Adjusting and Reclassification entries contribute in the reporting
currency after translation and before NCI. Every such entry and reversal needs
evidence and independent Human approval. The `group_adjustments` field binds
the reporting-book prefix and source digest. Pending activity, unsupported
classes and adjustments to reserved elimination or CTA accounts refuse.
Reviewed group adjustments stay in the reporting currency.

The default host CLI review leaves the books unchanged. Cross-book
certification requires a replayed review with an attested Workpaper.
Adjustment-layer members remain unsupported.
The export grants no posting authority and carries no report certificate.
Clients cannot supply member paths to the daemon or a launch-bound session.

#### Read a group through the daemon

By default, a group token can read only the group book. To let one issued
reader consolidate named members, issue a separate token in each book with
the same holder, profile and operator kind. Use `--book-scope --op read` for
each member. The token must allow a whole-book read and grant no other
operation. Keep each token file private. The group reader needs whole-book
Read on the group.

On the daemon host, prepare a private JSON file (up to 1 MiB). Replace the
placeholders with the group token's `commitment` from `fa capability issue`
and the lowercase `book_id` values from `fa book info --json`.

```json
{
  "group_capability": "<64 hex digits>",
  "members": [
    {"entity":"P","book_id":"<parent ID>","directory":"/books/parent","token":"/keys/parent.token"},
    {"entity":"S","book_id":"<subsidiary ID>","directory":"/books/sub","token":"/keys/sub.token"}
  ]
}
```

Use absolute canonical paths outside `--files-root` for the file, directories
and tokens. The 2 to 1,024 members need distinct entities, books and
directories. The daemon loads the mapping at startup. Restart it to change
the mapping or rotate tokens. Revocation takes effect on the next read.

```bash
fad serve --book /books/group --member-access /keys/members.json

# From another terminal, send a report manifest, not the launch file.
fa consolidate --via fad --book /books/group --token /keys/group.token \
  --period FY2026-P03 --input - --json < march-by-id.json
```

Use the same report manifest as on the host, replacing every member's
`book` path with its 32-digit lowercase hex book ID, including in `history`.
For hosted MCP, add `--mcp stdio --token /keys/group.token --cluster fa.close`
to the server command and pass the manifest object to
`fa_close_consolidate` as `manifest` alongside `period`.

This route reads trunk. It cannot export files, retain eliminations, replay
saved reviews or certify reports. Each member must be available for its
ordinary lease. The group and each member record attempted reads, including
one receipt per member per period. These advance the recorded sequence
without posting entries. Pin the group and members to reproduce a report.

To verify a previous native report, save its `run_digest` and `input_digest`
independently. Repeat the same manifest and group sequence with
`--expect-run "$RUN_DIGEST" --expect-input "$INPUT_DIGEST"`. The same check
works on the host CLI or through MCP with `expect_run` and `expect_input`.
A mismatch returns exit 8 with the supplied and recomputed digests before
any file export, Workpaper retention or certification. These native pins
differ from the three translation artifact pins used by `fa-verify`.

#### Reopen a multi-book consolidation

Export the completed report to a new file and keep the returned
`review_digest` separately. The review includes all prior periods in
`history`, the resolved investment assignments, account mappings, selected
rate documents, reciprocal legs, group adjustments and the financial results.
It contains sensitive accounting data and omits local book paths.

```bash
fa consolidate --period FY2026-P03 --input members.json \
  --review-out march.review --book ./books/group --json

fa consolidate --period FY2026-P03 --input locations.json \
  --review march.review --digest "$REVIEW_DIGEST" --book ./books/group --json
```

Set `REVIEW_DIGEST` to the saved digest. In `locations.json`, map each
distinct member book ID from all reviewed periods to its current directory.
Use the exact lowercase IDs shown in `member_sources`. For example,

```json
{
  "11111111111111111111111111111111": "./books/parent",
  "22222222222222222222222222222222": "./books/subsidiary"
}
```

Replay checks the file digest before opening member directories. It checks
each book identity and current read authority, rederives the original time
evidence using only observations available at each saved cutoff, then
recomputes every period. Only an exact match returns `review_verified: true`.
An export reports `false` until you perform that separate check. Both review
fields are null for ordinary reads. Reviews are limited to 16 MiB.

To include elimination changes, add `--eliminations preview` or
`--eliminations D:<oid>` at export. A same-period correction includes both
the original and revised runs. Replay derives both against the same prior
history and rechecks any Workpaper review. Omit `--eliminations` on replay.
These operations need the original source history and leave the journals
unchanged. Keep `--eliminations retain` separate from review export and
replay. A review grants no posting authority.

### Cross-book elimination journals

Add `--eliminations preview` to see the balanced changes needed to move
from the last run in `history` to this period's cumulative eliminations.
With no preceding run, the opening is zero. An unchanged position generates
no movement. A disappeared position reverses. The income statement already
reflects the period's activity, so the journal uses only the stock eliminations.

To correct a run within the same period, add a `supersedes` object to the
current manifest. Give it the earlier group's numeric `known_at`, original
`members`, original `ownership` if specified, and the original `run_digest`.
Both versions use the same preceding history for translation. The engine
checks the original digest and rejects regressing member prefixes or changed
member identities. For example, a late USD 25 sale by an 80%-owned subsidiary
adds USD 5 to the outside interest while leaving the capital elimination alone.

To preserve the journal for independent review, pin the numeric group
sequence and each member sequence. The following example uses group sequence
120. Replace it with the original sequence for your group.

```bash
fa consolidate --period FY2026-P03 --as-known-at 120 --input members.json \
  --eliminations retain --book ./books/group --json
fa attest review "$DOCUMENT" --as reviewer --book ./books/group --json
fa consolidate --period FY2026-P03 --as-known-at 120 --input members.json \
  --eliminations "D:$DOCUMENT" --book ./books/group --json
```

Set `DOCUMENT` to the `elimination_journal.document` OID from the first response.
Retention requires read and post and adds a Workpaper to the group book.
Retrying identical inputs returns the original receipt. A different Human
with approve authority reviews that document. Verification regenerates the
exact journal at the original accounting prefixes and checks its receipt and
review at the current group head. A new mapping version invalidates the match
even if balances stay equal.

The same command returns a separate `reporting_journal`. Each foreign
member has one balanced movement for the change in its translated balances.
For example, if its cumulative translation adjustment (CTA) rises from
USD 560 to USD 1,172, the CTA credit in the new journal is USD 612. If a
correction changes that ending balance to USD 1,232, the revision credits
only USD 60. Each movement includes the corresponding changes to the mapped
accounts. Top-side adjustments and ownership eliminations remain separate.

### Approve and verify a cross-book statement set

Export the original selection with the reviewed Workpaper. Keep the review
digest separately and create the book location map described above. The
following commands use `DOCUMENT` and the same group sequence as the
retention example.

```bash
fa consolidate --period FY2026-P03 --as-known-at 120 --input members.json \
  --eliminations "D:$DOCUMENT" --review-out group.review --book ./books/group --json

fa consolidate --period FY2026-P03 --input locations.json --book ./books/group \
  --review group.review --digest "$REVIEW_DIGEST" --certify --dry-run --json
```

Set `REVIEW_DIGEST` from the export and `PROPOSAL_DIGEST` from
`group_certificate.proposal_digest` in the dry run. After checking the
statements and movements, a Human with approve authority other than the
Workpaper uploader approves this proposal in the group book, signing with
the key they registered there. Use the returned `approval_vid` as `APPROVAL`.

```bash
fa approve --proposal "$PROPOSAL_DIGEST" --sign-key controller.key --as controller \
  --book ./books/group --json

fa consolidate --period FY2026-P03 --input locations.json --book ./books/group \
  --review group.review --digest "$REVIEW_DIGEST" --certify \
  --approval "$APPROVAL" --certificate-out group.cert --json

fa consolidate --period FY2026-P03 --input locations.json --book ./books/group \
  --review group.review --digest "$REVIEW_DIGEST" --certificate group.cert --json
```

Planning, production and verification require whole-book read and produce
authority on every book. The proposal binds the review, group statements,
both journals, the original upload, the independent review and the security
policy epoch. A policy change requires fresh approval. Verification rebuilds
the certificate from those sources and compares all bytes before setting
`group_certificate.verified` to true.

Keep the review, its digest, the certificate and access to the original book
histories. This detached certificate does not create a single-book report
certificate, record statement issuance or post monetary Elimination or CTA
entries.

A range of member-book months is certified from its months' group
certificates. `months.json` lists one `{"period": "FY2026-P03", "certificate":
"march.cert"}` object for each month of the range. The range runs over the
same manifest and group sequence as its report. Set `RANGE_PROPOSAL` from
`range_certificate.proposal_digest` in the dry run.

```bash
fa consolidate --for FY2026-P03..FY2026-P04 --as-known-at 140 --input members.json \
  --month-certificates months.json --certify --dry-run --book ./books/group --json

fa approve --proposal "$RANGE_PROPOSAL" --sign-key controller.key --as controller \
  --book ./books/group --json

fa consolidate --for FY2026-P03..FY2026-P04 --as-known-at 140 --input members.json \
  --month-certificates months.json --certify --approval "$APPROVAL" \
  --certificate-out range.cert --book ./books/group --json

fa consolidate --for FY2026-P03..FY2026-P04 --as-known-at 140 --input members.json \
  --month-certificates months.json --certificate range.cert --book ./books/group --json
```

The range replays every month and refuses a month file that is not the
certificate of the run it replays. Its proposal binds each month's period,
certificate digest and approval sequence, in order. The approver must be a
Human who uploaded none of the months' Workpapers. The range certificate
embeds the month certificates.

`fa-verify group-certificate` and `fa-verify group-range-certificate` check
either certificate without the books. They read the group book's complete
prefix with its records and that prefix's signed checkpoint, exported after
the last approval. Obtain the group book's `checkpoint_public_key` from its
owner, not from the exported files.

```bash
fa checkpoint create --grant witness --book ./books/group --json      # field oid: STATE
fa proof prefix --with-record --state "$STATE" --out group.prefix --book ./books/group --json
fa proof signed-checkpoint --state "$STATE" --out group.checkpoint --book ./books/group --json
fa-verify group-range-certificate range.cert --prefix group.prefix \
  --checkpoint group.checkpoint --key "$CHECKPOINT_PUBLIC_KEY" --json
fa-verify group-certificate march.cert --prefix group.prefix --checkpoint group.checkpoint \
  --key "$CHECKPOINT_PUBLIC_KEY" --expect-run "$RUN_DIGEST" --json
```

Each certificate decodes strictly and its proposal digest is recomputed. Each
embedded approval must approve exactly that digest under the proposal's book
and policy epoch. It must record a Human Approve by someone other than the
Workpaper's uploader. It must be signed by a key generation its approver
registered in the group book; that key chain is read from the prefix under
the signed checkpoint. A range's rows must be its embedded months in order,
and its approver must have uploaded no month's Workpaper. `--expect-run` pins
a month's group run digest, the `run_digest` that `fa consolidate` prints.

To tie a month's exported run to its certificate, export it with
`--include-group` at the month's `--as-known-at`. The file then also carries
the group specification, the group and the evidence digest that the run
digest commits to besides the translated run. `fa-verify multi-book`
recomputes the group run digest from them and from the run it verifies, and
`--expect-group-run` pins it to the digest `group-certificate --expect-run`
accepted.

```bash
fa consolidate --period FY2026-P03 --as-known-at 140 --input members.json \
  --output march.bin --include-group --book ./books/group --json     # field run_digest: RUN_DIGEST
fa-verify multi-book march.bin --expect-group-run "$RUN_DIGEST" --json
```

With each month's `--include-group` file, `fa-verify group-range-certificate`
also recomputes the range's figures. Give one `--month-run` per month, in the
range's order. Each file must verify and be the run its month certificate
approved, for that month's period. A translated member in two consecutive
months must open the later month with the reporting retained earnings and
cumulative CTA it closed the earlier month with. The check then sums the
income statement and its eliminations as `fa consolidate --for` does, so the
minority's share is the sum of the months' rounded shares. The range's equity
is its last month's.

```bash
fa-verify group-range-certificate range.cert --prefix group.prefix \
  --checkpoint group.checkpoint --key "$CHECKPOINT_PUBLIC_KEY" \
  --month-run march.bin --month-run april.bin --json
```

A signature proves possession of a key, not who used it. Approval sequences,
profile, op and uploader are read as the certificate records them; the host
judged them at commit. Approvals are not journal leaves, so the prefix does
not show that an approval was recorded in the group book or which key
generation was current when it was given: a generation the approver later
rotated out or retired still verifies. The certificate checks recompute no
figure. The
specification, group and evidence digest an `--include-group` file carries
are hashed as given, not checked against the run. So the tie shows that the
certified run consolidated exactly this translated run, not that the file's
members or ownership are right. A range certificate states no figure, so
compare the sums in its `group_range_figures` check with the host's
`fa consolidate --for` report. Only translated members' equity is followed
from month to month. A member's opening in the range's first month, or in the
month it joins, is its run's own.

### Statement issuance

When certified statements leave the entity, `fa statement issue` journals a
`StatementIssuance` (plan §12.5): the retained statement certificate, the
period it reports, its known-at coordinate, the audience (`board`, `auditor`,
`lender`, `regulator`, `sec`, `tax-authority` or `other`) and an optional
transmittal document. It takes two principals. The preparer, holding `close`,
plans the issuance; an approver who is not the preparer approves the plan's
digest, signing with their own registered key; the preparer commits exactly
that plan.

```bash
fa statement income-statement --for FY2026-P03 --certify --book ./books/myco --json
fa statement issue --certificate C:<oid> --issued-to auditor --dry-run --book ./books/myco --json
fa approve --proposal <proposal_digest> --sign-key reviewer.key --as reviewer --book ./books/myco --json
fa statement issue --plan <plan-bytes-file> --approval <approval_vid> --book ./books/myco --json
fa statement issuances --for FY2026-P03 --book ./books/myco --json
```

A period's issuances are numbered in commit order, and the approved plan
names its number. The first issuance is what `--as-originally-reported` reads
from then on: the known-at of the certificate it issued, ahead of the period's
Lock. A later issuance of restated statements is recorded beside it and never
moves that coordinate. An issuance is never withdrawn.

A statement of a quarter, a year or a range is issued under one of its periods,
for example `--for FY2026-P12`. Reading that range with
`--as-originally-reported` uses the first issuance that covers exactly those
periods and, without one, the first Lock of the last period. Issuing December
alone never stands for the year. `--as-issued-to` and `--as-reported-in` follow
the same rule and refuse when no such issuance or certificate exists.

Issuance accepts native and functional custom statements as well as the
built-in layouts. For a custom historical view, the issued certificate fixes
the original definition, activation, valuation basis, comparative columns and
presentation. Omitted options inherit those selections; explicitly conflicting
options refuse. Adding `--certify` returns the original retained certificate.
A later layout activation cannot replace the statement that was issued.

```bash
fa statement custom --definition management-income --for FY2026-P03 \
  --as-originally-reported --certify --book ./books/myco --json
```

Restatement-case comparisons include the exact issued question and every
applicable custom layout at the original reporting frontier. Opening-balance
questions resolve layouts at the opening cutoff; posting-period comparisons
use the layouts applicable immediately before the case Post. A missing
required historical layout or an account that the original layout cannot map
causes a refusal. New disclosures bind the exact original issued source when
it is sequence-selected, the complete expected question set and the fixed
Post frontier. Broader case-specific cash-flow and equity coverage remains
separate work.

Two more restatement views read a period at a reported coordinate. On `fa tb`,
`fa statement` and `fa explain balance`:

- `--as-issued-to <audience>` reads the period as issued to that audience: at
  the certificate of its first issuance to it (FA-REF-173 when it never was);
- `--as-reported-in C:<oid>` reads it as reported in that retained trunk
  statement certificate, which must report the period in a current or
  comparative column (FA-REF-174 otherwise).

Only one restatement view applies at a time, and none combines with a known-at
selector. `--as-currently-stated` reads the period at the head with every correction
recorded since it was reported; corrections are legs, so the fold nets them.

## The six bets

| Bet | One-line statement |
|---|---|
| **A1 · One Posting Universe** | The journal is the database. Balances are deterministic, certified folds at a `(book, branch, known-at, effective)` coordinate, materialized incrementally, verified by recomputation. |
| **A2 · Bitemporal by Construction, Period Law Mechanized** | Effective × recorded time are orthogonal selectors; close, reopen, and restate are journaled, authorized events enforced at commit; restatements have first-class lineage and diff certificates. |
| **A3 · Evidence-Native and Outsider-Verifiable** | Every entry carries a content-addressed provenance closure; bundles with inclusion proofs; a dependency-free verifier. |
| **A4 · The Ledger Is a Graph (REA)** | Relationships are first-class; forensic questions are graph procedures over the time-travelable graph with determinism witnesses. |
| **A5 · Exact and Deterministic** | Exact fixed-scale integers, named rounding/allocation/FX laws, certified replayable reports. |
| **A6 · Agent-Native with Counterfactual Branches** | Typed intents, dry-run plans, teaching refusals, branch-per-task, what-if/but-for scenarios with ledger diffs, one verb registry across CLI/daemon/MCP. |

---

## How it works

```
┌──────────────────────────────────────────────────────────────────────────┐
│  TELLER     fa (CLI, robot mode) · fad (daemon, writer lease, local RPC) │
│             fa-mcp (MCP tool clusters, resources, macros) · fa (library) │
│             one verb registry; GQL + the FrankenAccounting profile       │
└──────────────────────────────────────────────────────────────────────────┘
                                     ▼
┌──────────────────────────────┐  ┌───────────────────────────────────────┐
│  CANON   typed intents ·     │  │  STEWARD   capability caveats · SoD   │
│  deterministic posting rules │  │  profiles (Agent/Auditor/Regulator/…) │
│  dry-run plans · backtests   │  │  access audit · holds · erasure law   │
└──────────────────────────────┘  └───────────────────────────────────────┘
                                     ▼
┌──────────────────────────────────────────────────────────────────────────┐
│  FOLIO     admit → resolve → canon → abacus → laws → plan → commit → ack │
│            balance law · leaf-only · dimensions · idempotency · batches  │
│            two-phase holds · escrow balance limits · subledger control   │
│  ABACUS    Amount{unit,i128} · rounding/allocation/FX laws · exact wide  │
│  ALMANAC   calendars · periods · state machine · selectors · close DAG   │
│  PALIMPSEST supersession lineage · restatement cases · diff certificates │
└──────────────────────────────────────────────────────────────────────────┘
                  ▼                                       ▼
┌──────────────────────────────────┐    ┌──────────────────────────────────┐
│  DOCKET   documents · custody ·  │    │  LANTERN   JET · Benford · dupes │
│  attestations · bank lines       │    │  graph tracing · kiting · Ponzi  │
│  NOTARY   accumulator · bundles  │    │  solvency · sampling · findings  │
│  checkpoints · fa-verify         │    │  STATEMENTS/CONCORDAT  reports · │
│                                  │    │  multi-book · FX · consolidation │
└──────────────────────────────────┘    └──────────────────────────────────┘
                                     ▼
┌──────────────────────────────────────────────────────────────────────────┐
│  FRANKENGRAPHDB   Chronicle (immutable commit stream = system time) ·    │
│  optimistic WriteTxn + point-read witnesses (SSI planned) · certificates │
│  Prism/fnx · lab runtime (asupersync) · valid time / branches / Ripple / │
│  Beacon / Warden as they land (plan Appendix H interim postures)         │
└──────────────────────────────────────────────────────────────────────────┘
```

- **Folio** is the only writer. Every proposal passes admit → resolve → canon → abacus → laws → plan → commit → ack; a dry run is the same pipeline without the commit, and its certificate names the snapshot, so the plan an agent reviewed is the plan that commits — or a typed `PlanInvalidated` with a fresh one. A post racing a close is an SSI conflict, not a nightly finding.
- **Registers are folds.** The posting transaction never touches a register; a supervised maintainer folds the committed delta stream in commit order and publishes a watermark; reads are O(1) at the watermark plus an exact tail fold. `fa verify registers` recomputes every cell from the journal and compares digests.
- **Palimpsest** keeps "as originally posted" and "as currently stated" both first-class. A `RestatementCase` is rehearsed on a branch, approved under dual control, posted as one batch, and disclosed with a certified as-reported-vs-as-restated diff.
- **Notary** maintains a journal-level Merkle accumulator in commit order (never on the write path), signs transparency checkpoints — the auditor's signature on the year-end root is the modern successor of initials on the ledger page — and produces deterministic evidence bundles that `fa-verify` checks with its own BLAKE3 and nothing else.
- **Lantern** registers every procedure as a deterministic, certified computation with a typed evidence row: a Benford statistic is `statistical` evidence, never an invariant, and a finding is a reproducible observation with cited entries, never an accusation.
- **Teller** is built under one rule: the first command an agent instinctively tries must work or be redirected with a copy-pasteable fix, and nothing an agent can type by accident may damage the books.

The full design — every subsystem, the normative object schemas, the intent catalog, the admissibility matrix, the CLI/MCP contract, the sixteen invariants, the operation-cost registry, and the foundation dependency ledger — is in [`COMPREHENSIVE_PLAN_FOR_THE_DESIGN_OF_FRANKENACCOUNTING.md`](./COMPREHENSIVE_PLAN_FOR_THE_DESIGN_OF_FRANKENACCOUNTING.md).

---

## Who it is for

| Reader | What they get |
|---|---|
| **CPA auditor** | A GL extract in the AICPA Audit Data Standards layout whose completeness is *proven*; journal-entry tests, Benford, duplicates, seeded reproducible sampling; evidence pulls to the document; a snapshot pinned at engagement start; a witness signature on the year-end checkpoint. |
| **Regulator / examiner** | Point-in-time positions (`--as-known-at`) and schedules (call report lines, FR Y-9C) derived from the ledger with certificates; a scoped, time-boxed, fully logged read-only capability. |
| **Litigation consultant / expert** | But-for scenarios on a branch with a certified damages schedule; hash-certified productions with chain of custody; a methodology that replays years later. |
| **Forensic accountant / investigator** | Follow-the-money across accounts, entities, and banks; related-party closure; layering, kiting, structuring, Ponzi detectors; legal tracing rules as code; legal holds; workpapers with verifiable references. |
| **AI agent** | `fa triage`; typed intents with plans; refusals that teach; stable self-verifying handles; `fa explain`; drafts and scenarios; a sandbox (`fa demo init`); an MCP server with the same verbs. |

What it is **not**: an ERP, a payments processor, a UI, a tax engine or GAAP interpreter, a blockchain, or a SaaS. Judgment — materiality, treatment, recognition — belongs to professionals and the agent skills that act on this system; the system makes every mechanical fact exact and every judgment attributable and reversible with lineage.

---

## Design philosophy

1. **Reuse the Franken suite.** `std`, the pinned nightly and suitable owner-maintained Franken projects are eligible dependencies. Pin and record their transitive paths; own the accounting laws and contracts here.
2. **Memory safety is structural**, with zero unsafe islands.
3. **`Cx` everywhere.** Rules and procedures run under a context with no clock, entropy, network, or filesystem.
4. **Exactness is constitutional.** No float in any amount path; every rounding is a named law.
5. **The journal is the source of truth, and it is append-only.** Derived structures are never authoritative.
6. **Recorded time is never user-supplied.**
7. **Period law and segregation of duties are enforced at commit.**
8. **Authorization precedes observation.**
9. **Deterministic by default**, with certificates and replay.
10. **Claims have types; costs are registered.**
11. **FrankenGraphDB is consumed, never forked.** Capabilities it has not shipped yet have registered interim postures (plan Appendix H).

---

## How it compares

| | `franken_accounting` | TigerBeetle | ERP GL (SAP/Oracle/NetSuite) | Fintech ledger APIs | Plain-text accounting |
|---|---|---|---|---|---|
| Primitive | N-leg immutable entry, balanced per unit | 2-leg immutable transfer | Immutable posted journal; mutable balance tables | 2-leg or N-leg postings | Text transactions |
| Balances | Certified folds, never authoritative | Four balance fields per account | Mutable balance tables | Balances per account | Recomputed from text |
| Journal entry as object | ✓ | ✗ (encode in `user_data`) | ✓ | partial | ✓ |
| Periods / close / lock | ✓ journaled, enforced at commit | ✗ | flags | ✗ | ✗ |
| Restatements with lineage | ✓ cases + diff certificates | ✗ | manual | ✗ | git history |
| Bitemporal ("as known at") | ✓ by construction | ✗ | ✗ | ✗ | git history |
| Evidence model | content-addressed closure | ✗ | attachments | ✗ | filenames |
| Outsider-verifiable proofs | ✓ accumulator + `fa-verify` | ✗ | ✗ | ✗ | ✗ |
| Forensic graph analytics in-DB | ✓ | ✗ | ✗ | ✗ | ✗ |
| Branches / what-if | ✓ | ✗ | ✗ | ✗ | git branches |
| Exact arithmetic | i128 + laws | u128 | decimal columns | decimal/int | decimal |
| Deterministic simulation testing | ✓ (lab runtime) | ✓ (VOPR) | ✗ | ✗ | ✗ |
| Agent-native surface | CLI robot mode + MCP | client libraries | ✗ | REST/GraphQL | ✗ |
| System of record custody | yours (a directory) | yours | vendor/on-prem | SaaS | yours |

> **Target state.** The `franken_accounting` column is the complete design target, beyond the implemented subset described above. Several substrate capabilities it relies on (valid-time contracts, branch fork/merge, Ripple views, escrow, the MMR, the UDF VM) are planned in FrankenGraphDB and have registered interim postures in the plan's Appendix H.

---

## Installation

The repository includes an installer for `fa`, `fad`, `fa-mcp` and
`fa-verify`. Binary release archives are pending. To build and install
from a checkout with the pinned Rust toolchain, run:

```bash
git clone https://github.com/Dicklesworthstone/franken_accounting
cd franken_accounting
bash install.sh --from-source --verify
fa demo init --scenario retail --seed 7 --book ./books/retail
```

Run Cargo from the checkout so it loads the pinned nightly's binary-artifact
configuration. From outside the checkout, pass `-Z bindeps` when invoking
Cargo with this workspace's `--manifest-path`.

The installer stages all four replacements on the destination filesystem and
locks that destination during publication. If a replacement or installed
probe fails, it restores the previous executable set and reports any
restoration errors. It prints the retained recovery directory. If an
interruption leaves `.fa-install-lock` in place, inspect that directory and
confirm the installer has stopped before moving the lock and retrying.

Releases will ship through the suite's self-releaser (`dsr`), never GitHub Actions.

### Qualifying G1 on a release revision

From a clean, committed checkout, retain a full-gate verification bundle and then evaluate
the G1 release criteria against that exact commit:

```bash
bash scripts/local_proof.sh --output /tmp/fa-g1-proof
python3 -B scripts/g1_release_check.py --proof /tmp/fa-g1-proof --json
```

The output directory must be new and outside the checkout. The G1 qualifier
requires a verified format-v3 full-gate PASS, the crash/reopen acceptance
tests, the fixed 50-seed differential campaign (including 2,000 serial races),
and its mutation and invalid-history negative controls. The campaign's seed
cohort cannot be reduced with diagnostic environment variables. Missing,
ignored, duplicated, altered, or UNRUN evidence cannot qualify a release.
Use `--revision <commit>` only when evaluating an explicitly selected archived
revision; the default requires clean `HEAD` and a matching bundle for that revision.

The manual **Tier 0 (format and type-check every target)** Actions workflow also offers G1 acceptance
tests for focused execution. That run is useful feedback, but the release
qualification above requires the complete retained verification bundle. Its verdict does
not change the generated scoreboard's static declarations or close the broader
G2 work tracked by `fa-nl7` and `fa-2ihd`.

---

## Complete public transaction datasets

The [public-data helper](tools/public-data/README.md) downloads and verifies
complete, pinned official expenditure releases: HMRC March 2025 (1,430 source
rows) and DWP January 2025 (13,099 source rows). It retains the original bytes,
every source field, repeated records, credit amounts, zero-value dispositions,
and explicit row-to-leg provenance. Source controls use exact integer pence and
an independent decimal calculation over the original CSV.

```bash
python3 tools/public-data/public_spend.py prepare \
  --dataset hmrc-2025-03 --out /tmp/fa-public-hmrc --native-attribution
python3 tools/public-data/run_live.py \
  --prepared /tmp/fa-public-hmrc --dataset hmrc-2025-03 \
  --out /tmp/fa-public-hmrc-live \
  --fa target/debug/fa --fa-verify target/debug/fa-verify \
  --native-attribution --batch-approvals --batch-evidence --bind-source
```

The live runner requires the real binaries and exercises approved FullDetail
migration, staging invisibility, finalization, restart/retry, exact account
folds, every exported dated leg, certificate replay and independent report
bundle verification, including a tampered-bundle refusal. It retains command
transcripts and writes `PASS` only after all required observations succeed;
successful source preparation alone is not a native execution result.

The complete attributed HMRC run passed with **127 entries and 2,860 legs**,
retaining all **42 expense areas and 160 suppliers** as native identities.
All 42 area reports and the whole-book report passed **601 independent
verification checks**. Changing only a supplier or expense-area value in an
otherwise unchanged export was refused. The
[execution record](evidence/public_spend/hmrc-2025-03-attribution-native-2026-11-03.json)
includes the original source comparison and the real identity-key integration
failure that this workload exposed and repaired.

The [external plaintext oracle](docs/conformance/plaintext-external-oracle.md)
also runs the actual Beancount and hledger tools on untouched, same-coordinate
native exports. A fresh complete HMRC run agreed on all **2,860 postings and
135 account/currency cells**, including separate gross debits, gross credits,
net balances and posting counts. Balanced corruption and cancellation that
preserves net balances are explicit negative controls. The helper retains
tool versions, input hashes and every external command; missing tools are
`UNRUN`, never substituted with FrankenAccounting's own reader.

The [House disbursement workload](docs/HOUSE_DISBURSEMENTS.md) adds a complete
April–June 2026 CAO office population: **3,855 original transactions**, 47
credits, 54 repeated records, 49 active programs and 1,056 original blank
transaction dates. It pins both full House publications and reconciles all
**174 separately published category/program/office controls** before native
writes. All **352 journals and 7,710 legs** passed 118 native calls, dated and
historical balance checks, original-source readback, source-bound report
verification and independent Beancount/hledger comparison. Blank dates retain
their original evidence and receive an explicit quarter-end analysis date.
A balanced one-cent alteration is refused against the publisher controls.
The guide includes acquisition, whole-publication profiling, preparation,
native execution and external verification commands with exact source and
tested-binary identities.

These are whole published expenditure extracts, **not original complete
double-entry ledgers**. The fixture uses declared modeled Expense accounts and
an explicitly labeled Equity offset, preserves all source dimensions as
evidence, and makes no claim to reconstruct bank balances, missing activities,
historical approvals, audited statements or fraud. The
[source and mapping documentation](tools/public-data/README.md) explains the
precision, VAT, scope, provenance, test-role and licensing boundaries. The
[forensic case-study plan](docs/FORENSIC_CASE_STUDIES_PLAN.md) separately governs
sourced reconstructions of WorldCom, Enron, Lehman and other cases.

## Repository layout (target)

```
COMPREHENSIVE_PLAN_FOR_THE_DESIGN_OF_FRANKENACCOUNTING.md   the single source of truth
AGENTS.md                                                   operating rules for agents
registries/        constitution, invariants, evidence, slo, units, laws, entry classes,
                   admissibility, intents, procedures, caveats, SoD, verbs, exit codes,
                   refusal catalog, formats, robot schemas, operation costs, foundation deps
crates/            fa-types fa-money fa-time fa-registry fa-claim fa-sim-harness fa-model
                   fa-canon fa-policy fa-intents fa-journal fa-registers fa-escrow fa-palimpsest
                   fa-docket fa-notary fa-statements fa-concordat fa-lantern fa-query fa-steward
                   fa-formats fa-verbs fa fa-demo fa-cli fad fa-mcp fa-reference fa-sim
                   fa-oracles fa-gen fa-bench fa-conformance fa-fuzz fa-verify
tools/registry-check   std-only validator of the registries (G0)
scripts/check.sh       the one gate (verdict contract: exit code is the verdict)
docs/                  negative evidence, ADRs, threat & trust model
templates/             chart-of-accounts and statement-definition templates (data)
```

For developers, `bash scripts/install-hooks.sh` installs the push checks and
configures Git to fetch published verification notes into separate refs.
Run `bash scripts/install-hooks.sh --sync-notes` to fetch and merge
published notes. Conflicting judgments on the same object require a Git notes
merge decision.

To check the five bounded TLA+ specifications, set `TLA2TOOLS_JAR` to a
local copy of `tla2tools.jar` and run `bash scripts/check.sh --tlc-models`
with Java on your path. The command retains each TLC transcript, state counts,
search depth and a counterexample for each planted fault. The merge-train
specification describes the legacy workflow. These checks cover the models
at their declared bounds. The Rust implementation has separate tests.

---

## License

MIT License with the OpenAI/Anthropic rider — see [`LICENSE`](./LICENSE). The rider is a condition of the license and must accompany every copy and derivative work.
