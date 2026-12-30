# COMPREHENSIVE PLAN FOR THE DESIGN OF FRANKENACCOUNTING

*A universal, evidence-native, double-entry accounting system of record in memory-safe Rust, built on FrankenGraphDB and the Franken/asupersync ecosystem, designed so that the books of any entity can be posted, closed, restated, audited, litigated, and investigated from one immutable journal — by accountants, regulators, forensic examiners, courts, and AI agents — without ever trusting a mutable balance.*

---

## 0. The Thesis: What "Solving the Field" Actually Means Here

Double-entry bookkeeping is 530 years old and has not had a single structural upgrade in that time. Every system that holds books today is a compromise fossilized around a decision made long ago, and the fossils are the same across the whole market:

- **The ERP general ledger** (SAP S/4HANA's Universal Journal, Oracle Fusion GL, NetSuite, Workday, Dynamics) fossilized around *mutable state around an immutable journal*. The serious ones do not let you edit a posted journal — Oracle's documentation says so explicitly and routes corrections through reversal — but everything that gives a journal meaning is mutable: balances live in summary tables that are `UPDATE`d, period status is a flag column, the "audit trail" is a separate change-document table that can disagree with the journal, a restatement is a human re-keying prior-period entries with a memo, and "what did the books say on March 3rd" has no selector. SAP's `ACDOCA` is the apex of this lineage — one 400-column denormalized line-item table whose own entry-date fields (`BKPF-CPUDT`) are the closest thing to recorded time — and "what did the books say on March 3rd about February" is at best an approximation from entry-date fields (`BKPF-CPUDT`) and change documents that are themselves mutable rows — never a first-class, immutable selector over balances.
- **Small-business accounting** (QuickBooks, Xero, Odoo, GnuCash) fossilized around *edit-in-place*. Entries are rows with an edit button. The "audit log" (where one exists) records that a field changed, not why, not under whose authority, and not what the statements said before. Evidence is an attachment icon.
- **Payments-grade ledger kernels** got the *primitive* right and stopped there. TigerBeetle is the most rigorous shipping ledger in the world: immutable transfers, 128-bit integer amounts, two-phase holds, linked atomic batches, deterministic simulation testing of every line. It is also, by design, a narrow OLTP balance engine: two-leg transfers only, three opaque `user_data` integers for everything else, no journal entry as an object, no periods, no close, no restatement semantics, no documents, no "the books as of", no relationships, no analytics, no multi-book, no branches. It is the engine block of a ledger, not a ledger.
- **Fintech ledger APIs** (Formance, Modern Treasury Ledgers, Fragment, Blnk, the Postgres-function ledgers) fossilized around *money movement inside one product*. They are double-entry, often immutable, often idempotent, and uniformly stop at "balances and transactions": no fiscal calendar, no close, no consolidation, no restatement, no audit evidence model, no forensic surface, and nearly all are SaaS whose system of record you do not hold.
- **Plain-text accounting** (Ledger, hledger, Beancount) got *immutability and reproducibility* right — the journal is text in git, every balance is recomputed from source, a balance assertion is a first-class statement — and is single-user, in-memory, unauthenticated, has no evidence model beyond a filename, no concurrency, no proofs, and no way to let an auditor in without giving them everything.
- **Audit and forensic tooling** (IDEA, ACL/Diligent, Excel, the AI-anomaly vendors; i2 and Palantir for tracing) fossilized around *the extract*. The books are dumped to CSV, loaded into a separate tool, and analyzed there; nothing proves the extract equals the system; nothing links a finding back to an immutable entry; the tracing graph is built by hand from the extract and dies with the engagement.
- **"Triple-entry" and blockchain ledgers** got *tamper evidence* and paid for it with the wrong trust model (public consensus for a private entity's books), the wrong cost model, and no accounting semantics above the token transfer.
- The **academic and standards frontier** has solved, *in isolation*, every hard subproblem: the REA ontology makes accounting a graph of resources, events, and agents (McCarthy 1982; ISO/IEC 15944-4); bitemporal databases make "as known at" and "effective at" orthogonal axes (Snodgrass; SQL:2011); immutability and event sourcing make the journal the only truth (Helland's "accountants don't use erasers"); Fowler's accounting patterns make reversal and replacement adjustments a lineage rather than an edit; the AICPA Audit Data Standards and SAF-T fix the vocabulary of an audit extract; AS 2401 fixes the journal-entry tests every auditor runs; Certificate Transparency and Merkle Mountain Ranges make an append-only log verifiable by an outsider; TigerBeetle made deterministic simulation of a ledger table stakes. **No shipping system has ever composed them.**

FrankenAccounting's leapfrog is not one trick. It is the *composition* of six bets, each at or beyond the current frontier, made feasible only because FrankenGraphDB and asupersync already exist and already absorbed the hard systems problems (immutable content-addressed commit stream, bitemporal property graph, git-style branches, incremental views, capability security, deterministic replay, lab-runtime simulation):

| # | Bet | One-line statement | Why nobody else can do it |
|---|-----|--------------------|---------------------------|
| **A1** | **One Posting Universe** | There are no balance rows. The journal is the database; every balance, register, trial balance, statement, and aging is a deterministic fold over the immutable entry stream at a `(book, branch, known-at, effective)` coordinate, materialized incrementally and verifiable by recomputation. Every change to accounting state — including the chart, the calendar, the policies, and the posting rules — is an appended, content-addressed journal object. | Requires an append-only, content-addressed, time-travelable commit stream (FrankenGraphDB Chronicle) plus an incremental view engine (Ripple) designed in from byte zero, so that "balance = fold" is cheap rather than a nightly batch. |
| **A2** | **Bitemporal by Construction, Period Law Mechanized** | Every period-scoped entry has a validated effective civil date; every entry has an immutable recorded CommitSeq assigned by the commit stream. Book-scoped controls have no posting effective date and follow their registered applicability rules. Instant information has the TimeEvidence precision of §7.1a. "The books for FY2024 as they stood on 2025-03-03" and "FY2024 as currently restated" are selectors, not backups. Period close is a valid-time lock enforced at the posting kernel; reopening and restating are journaled, authorized events with lineage, never flag flips. | Requires a substrate whose system time is immutable by construction and whose valid-time axis is a typed interval algebra with constraints (FrankenGraphDB §4.6), so ASC 250 / IAS 8 restatement mechanics become constraints rather than procedures. |
| **A3** | **Evidence-Native and Outsider-Verifiable** | Nothing posts without a *why*: every entry carries a content-addressed provenance closure — source documents, the business event, the posting rule version that generated it, the principal or agent and session, approvals, and every computation input (FX rate documents, allocation bases). The audit trail is not a log beside the data; it is part of the entry's identity. Any balance can be verified from documents through rules to the trial balance with inclusion proofs an outsider checks offline with a dependency-free verifier. | Requires content addressing, a transparency accumulator, and capability-scoped redaction in the storage engine (Chronicle §5.8, Warden §12.6), so proofs are a product feature rather than a bolt-on hash column. |
| **A4** | **The Ledger Is a Graph (REA, not rows)** | Accounts, legal entities, counterparties, instruments, documents, people, periods, policies, and findings are vertices; legs, approvals, ownership, control, settlement, intercompany pairing, and supersession are edges. "Follow the money", related-party exposure, circular flows, kiting, Ponzi motifs, structuring, and constructive-trust tracing are graph queries and `fnx` algorithms over the time-travelable graph, executed in the database under capabilities — not an extract rebuilt by hand in i2. | Requires a property-graph engine with in-database analytics, snapshot isolation for analytics, and determinism witnesses (FrankenGraphDB Prism + franken_networkx CGSE). |
| **A5** | **Exact and Deterministic as a Product Feature** | Amounts are exact fixed-scale integers in a registered unit; every rounding, allocation, and FX conversion names a registered law. Native residual postings occur only where that law requires them; base-valuation residuals are recorded and absorbed under §5.2. Each law conserves its declared totals and enforces its exact error bound. Every report is a certified, replayable computation: same closure ⇒ byte-identical output, with a certificate an expert witness can replay years later. | Requires the determinism doctrine (plan certificates, CGSE tie-breaks, replay manifests) and exact integer foundations (`fgdb-bigint`, `CanonicalDecimal`) already present in the substrate. |
| **A6** | **Agent-Native with Counterfactual Branches** | AI agents are the primary users. Every write is a typed intent with a dry-run plan; every error teaches the exact next command; every agent works on a draft that cannot touch trunk without authorized promotion; what-if, but-for, pro-forma, and pre-restatement scenarios are branches of the whole book with ledger-level diffs. One contract drives the CLI (robot mode) and the MCP server. | Requires git-style branches with semantic merge (Chronicle §5.6, the merge ladder §7.4), macaroon capabilities with graph caveats (Warden), a deterministic intent language, and the asupersync-native MCP framework (fastmcp_rust). |

The 2026 context makes the timing exact. Agents now prepare, review, and reconcile books in production; every regulator and audit firm is asking how to trust work an agent did; the SEC's amendments to Rule 17a-4 (adopted October 2022, effective January 2023) made a complete time-stamped audit trail an accepted alternative to WORM media; FRE 902(13) and 902(14) let hash-certified electronic records self-authenticate; FDIC Part 370 requires large banks to reconstruct insured-deposit positions at a point in time within 24 hours of failure; and the forensic profession's tools still begin with "export the GL to CSV". What the market lacks is a system of record whose every statement is reproducible, whose every number is evidenced, whose history cannot be rewritten, and which an agent can operate safely at machine speed. FrankenAccounting is that system.

### 0.1 The five readers

The plan is written for five audiences who will use the same artifact in very different ways. Each gets a worked workflow in §15.6.

1. **The CPA auditor** (financial-statement audit, SOX 404 attestation): wants to pull a complete GL extract whose completeness is *proven*, run journal-entry tests, sample with reproducible seeds, tie subledgers to control accounts, and export workpapers with stable references — without the client being able to alter history between fieldwork visits.
2. **The regulator and examiner** (FDIC, Federal Reserve, OCC, SEC, CFTC, state): wants point-in-time positions (the balance sheet "as of the close of business on the day before failure"), schedule lines derived deterministically from the ledger (call reports, FR Y-9C), proof that reported figures were produced from the books and not typed into a form, and a read-only, scoped, logged way in.
3. **The litigation consultant and expert witness** (damages, solvency, preference and fraudulent-transfer analysis, tracing): wants but-for scenarios that are reproducible, a chain of custody for every exhibit, hash-certified productions that satisfy FRE 902(14), and a methodology a court can examine under Daubert — including replaying the exact computation three years later.
4. **The forensic accountant and investigator** (FBI, Treasury/IRS-CI, FinCEN, FDIC OIG, internal investigations, receivers and trustees): wants to follow funds across accounts, entities, and banks; find related parties, layering, kiting, structuring, Ponzi flows, and top-side entries; apply the legal tracing rules (lowest intermediate balance, FIFO, pro rata) as code; and produce findings that cite immutable evidence.
5. **The AI agent** (the day-to-day operator of the books): wants one command that says what needs attention, typed intents with dry-run plans, errors that name the fix, stable IDs it can cite, explanations of any balance down to the entries and documents, a draft that cannot hurt trunk, and a query language it already knows.

### 0.2 The boundary with judgment

FrankenAccounting is the *mechanical* layer: exact arithmetic, immutable posting, time, evidence, proofs, analytics, and the surfaces that expose them. Questions that require professional judgment — materiality, which GAAP treatment applies, the five-step revenue-recognition analysis, whether a reserve is adequate, going-concern doubt, the tax position of a transaction — are the province of agent skills and human professionals that *act on* this system. The boundary is a design rule: FrankenAccounting never silently applies a judgment (it never auto-balances, never picks an account, never rounds without a law, never decides a period is "probably open"); it makes every mechanical fact exact, every policy explicit and versioned, and every judgment someone else made attributable and reversible with lineage. Skills such as tax preparation, audit planning, or revenue-recognition analysis plug in through Canon posting rules (§10), typed intents, and the MCP surface (§15), and the system records *which* rule version and *which* principal made each call.

### 0.3 Anti-goals

There is no "MVP", no "v1 simplification", no "phase where balances are a mutable table temporarily." §19 sequences *integration*, not ambition. FrankenAccounting is also deliberately **not**: an ERP (no procurement, inventory, payroll, or HR workflow — though their subledgers can be modeled as books that post into it); a payments processor or bank core (it records money movement, it does not move money); a user-interface product (surfaces are a CLI, an MCP server, and a Rust API; web UIs are downstream); a tax engine or a GAAP interpreter (see §0.2); a blockchain (tamper evidence comes from content addressing and transparency checkpoints, not consensus among strangers); a SaaS (the system of record is a directory you hold). It never uses floating-point for an amount, never stores a balance as authoritative, never edits an entry in place, never deletes, and never closes a period by setting a flag.

### 0.4 Decisions recorded in review round 1 (2026-10-09)

Ten questions were open after the first domain and systems reviews; the decisions are recorded here so no workstream reopens them locally.

1. **One functional currency per book.** `Book.base_unit` is the functional currency of every `LegalEntity` posting into it; an entity with a different functional currency has its own book; reporting-currency amounts exist only as `Translation` outputs in a consolidation book (§4.1, §12.4).
2. **`Closed` stays adjustable** under the `post_closed` capability; `Locked` is the hard state; reopen is reserved for `Original` work and requires a case (§7.3, Appendix C).
3. **Engagement objects are in-core** (§11.12): materiality *parameters*, proposed adjustments with booked/passed status, the summary of uncorrected misstatements, the documentation-completion lock, representations, and auditor-controlled confirmations are mechanical; the judgments stay outside (§0.2).
4. **Litigation production tooling ships in 1.0** (§13.2): Bates ranges, protective-order designations, the privilege log, load files, exhibit marking.
5. **US GAAP law and registry sets are the 1.0 deliverable**; the IFRS registry *shape* is proven and the specific IFRS rows this plan cites (IAS 29 remeasurement variant, IAS 2.25 LIFO refusal, IAS 1.40A third balance sheet, IAS 21 translation) are populated; the remainder of the IFRS set is progressive.
6. **Recorded time is the `CommitSeq`; instants are journaled `TimeEvidence` ticks** (§7.1a) — a permanent corroboration design, not a stopgap; an upstream bead asks the substrate for a wall-clock field on `CommitMarker`, which becomes primary when it lands and the ticks remain as corroboration.
7. **Balance limits before escrow use a per-limited-account `LimitCell`** — a registered, scoped exception to the "no hot object on the write path" law, retired when escrow lands (§5.5).
8. **The `fa` exit-code dictionary is a strict superset of `fgdb`'s** (§15.3, Appendix D): an agent that knows one tool's codes knows both.
9. **`fa-mcp` shares one `Cx` with the substrate** via `[patch.crates-io] asupersync = { git, rev }` (§18.4); an out-of-process MCP adapter over `fad`'s local RPC is the registered fallback if the patch becomes untenable.
10. **Only the native read path is used.** FrankenAccounting calls `Database::query` and `execute_certified`/`replay`; the legacy `execute_gql*`/`BoundPlan` surface is never called and its removal upstream is not a FrankenAccounting event (§15.5).

---

## 1. Constraints and Non-Negotiables

1. **The dependency universe is closed to unrelated third-party additions, not to the owner's Franken projects.** The owner's clarification of 2026-10-10 explicitly admits other suite projects on technical merit. Current foundations are `core`/`alloc`/`std`, the pinned Rust nightly (`nightly-2026-08-31`), `asupersync`, **`frankengraphdb`**, `fnx-*` and `fastmcp-rust` (in `fa-mcp` only); this is not a four-project admission cap. Reuse suitable suite implementations, including FrankenSymPy's exact rational arithmetic (§2.6), beneath the accounting contracts owned here. Adopted foundations have exact pins and recorded transitive paths in `franken-stack.lock` and `deny.toml`; their implementation dependencies are permitted behind those boundaries and do not disqualify the foundation. First-party accounting code does not directly import unrelated serde, tokio, chrono, rust_decimal, bigdecimal, arrow or SQLite bindings. Rounding and FX laws, period law, evidence and format contracts remain this project's responsibility (§18). FrankenGraphDB remains the sole book storage engine; §2.5's choice is architectural, not an exclusion of owner-maintained projects.
2. **Memory safety is structural, with zero unsafe islands.** Every crate root carries `#![forbid(unsafe_code)]` and the workspace sets `unsafe_code = "forbid"`. FrankenAccounting adds **no** `fa-unsafe-*` crates: every raw-pointer need (SIMD, arenas, mmap, I/O) is already satisfied by the foundation's ledgered boundary crates, and accounting logic has no legitimate claim to one. A proposed unsafe island is a design defect to be routed upstream, not a ledger row to be added here.
3. **`Cx` everywhere.** Every function that performs I/O, takes a lock, allocates from a shared arena, or can block accepts `&Cx` (asupersync's capability context), or one of FrankenGraphDB's purpose-typed wrappers (`QueryCx` for reads, `TxnCx` for a bounded write transaction, `CommitCx` for publication, `MaintCx` for maintenance) — these are obligation/purpose contexts, not graph scopes. This is what makes A5 possible: swap the `Cx`, and the entire accounting system — posting, close, restatement, forensic procedures, the MCP server — runs under the lab runtime with virtual time, deterministic scheduling, and fault injection. **The sharpest instance:** Canon posting rules and every Lantern procedure execute under a `Cx` with **no clock, entropy, network, or filesystem capability** (asupersync's `CapSet` with `TIME = false`, `RANDOM = false`, `IO = false` — `IO` covers both network and filesystem — the same profile the substrate's merge evaluator uses); a rule that wants "today's date" must receive it as a declared input, so the effective date of an entry can never depend on when an agent happened to run.
4. **Exactness is constitutional.** An amount is `Amount { unit: UnitId, mantissa: i128 }` at the unit's registered scale; intermediate products and quotients use the checked exact wide arithmetic of §6.1; every rounding is an explicit, registered `RoundingLaw`; every allocation and FX conversion conserves its declared totals under a registered law. Native residual postings require the law's named account; base residuals are recorded and absorbed under §5.2. Every residual satisfies its law-specific domain and exact bound. A floating-point value may appear only in analytics outputs clearly typed as approximate (a Benford statistic), never in a leg, register, or statement line. There is no "tolerance" that silently absorbs an imbalance.
5. **The journal is the source of truth, and it is append-only.** A committed entry, document, attestation, rule version, chart object, period, or policy is immutable. Correction is a new object that supersedes with lineage (§8). There is no update, no delete, no "void" bit; a void is an entry. Registers, trial balances, statements, indexes, aging, and findings are derived and **never more authoritative than the journal** (FG-INV-18 inherited as FA-INV-04); recovery discards and rebuilds them, and every one of them is verifiable by recomputation.
6. **Recorded time is never user-supplied.** An entry's `recorded_at` is the commit stream's assignment — the `CommitSeq` of its creating `MarkerRef` — full stop; wall-clock instants enter the book only as journaled `TimeEvidence` ticks (§7.1a), never as a field a caller sets. Migrations from legacy systems carry the legacy system's timestamps as *provenance properties* (`migrated_from { source_system, source_recorded_at, source_id }`), not as recorded time. This single rule is what makes "the books as known at *t*" defensible as evidence: no actor, including an administrator, can backdate what the system knew.
7. **Period law is enforced at commit, not reported after.** The posting kernel resolves every period-scoped entry's effective date to exactly one period per fiscal calendar and checks the Appendix C admissibility matrix (period state × entry class × capability) inside the same bounded write transaction that reads the period's state as a retained point-read witness, so a post racing a close is resolved by the substrate's commit-time witness validation (first-committer-wins today, SSI when `fgdb-txn` lands), not by a cron job. Reopen, close, lock, and restate are journaled control entries with approvals and lineage.
8. **Authorization precedes observation, and duties are segregated structurally.** Capabilities (macaroons with accounting caveats, §14) scope books, entities, account subtrees, periods, dimensions, operations, amount ceilings, and known-at horizons; they compile to planner predicates in the substrate (FG-INV-20), so an auditor's token cannot observe a privileged document's bytes even by accident, and an agent's token cannot express a trunk post. Segregation-of-duties policies (preparer ≠ approver; dual control for restatement, close, reopen, rule change) are commit-time constraints.
9. **Single artifact, three postures.** One codebase produces (a) an embedded library (`fa`) usable from Rust; (b) a CLI (`fa`) with a robot mode that is the agent contract; (c) an MCP server (`fa-mcp`, hosted by the long-running `fad` daemon that also owns the book's single writer lease and serves the CLI over a local socket). A networked multi-tenant posture over `fgdbd` is a registered post-1.0 workstream (§19), not a 1.0 claim.
10. **Deterministic by default, with an explicit domain.** Same evidence closure (book root and branch head, normalized query or report definition and parameters, calendar/unit/law registries at their epochs, rule versions, capability, numeric profile, and recorded external inputs) ⇒ byte-identical canonical result encoding, including order. Every report, finding, dry-run plan, and bundle carries a certificate naming that closure. Nondeterminism (a sampled procedure, a learned score) is opt-in, seeded, and declared in the certificate.
11. **Claims have types.** Every load-bearing statement is registered as exactly one of `invariant`, `proof`, `bounded_model`, `statistical`, `slo`, or `benchmark`, under FrankenGraphDB's claim-class lattice (§1 constraint 11 there; `registries/constitution.toml` here). A weaker class may inform policy but may not enforce or justify a stronger one. `invariants.toml` contains only exact safety/liveness obligations (FA-INV-01…); `evidence.toml` carries `FA-EVID-*`/`FA-CAL-*` (every forensic detector's score is one of these, never an invariant); `slo.toml` carries `FA-CFG-*`, performance, and benchmark rows.
12. **Costs are registered claims.** Every posting and reporting operation class has a row in the operation-cost registry (Appendix G) mapping it onto FrankenGraphDB's Appendix G rows: how many substrate transactions, which barrier chain, which external authorities, which derived objects. Every §17 gate must be derivable from that mapping; a latency gate below the substrate's barrier floor is a registry error that fails CI, never an ambitious target. A change that adds a substrate transaction, a synchronous external lookup (a rate service, a KMS), or a per-entry derived object updates the registry in the same change.
13. **Prohibited shortcuts (constitutional).** No mutable balance column presented as a register; no float in any amount path; no "soft delete" flag; no edit-in-place of any journaled object; no period flag flip; no separate audit-log table that could diverge from the journal; no silent auto-balancing or "rounding tolerance"; no posting rule that reads the wall clock; no user-supplied recorded time; no detached background thread; no serde-derived enum as a durable format; no "interim" single-writer global lock. Early code may implement a *subset* of each final abstraction — never a substitute for it. A slice that stubs the period law or writes a register directly is a prototype, and prototypes are prohibited.
14. **FrankenGraphDB is consumed, never forked.** When a substrate capability FrankenAccounting needs is not yet live (branches, materialized views, valid-time contracts, the MMR accumulator — the exact ledger is Appendix H), the interim posture is one of: a deterministic FrankenAccounting-level mechanism that remains correct and useful after the capability lands (an intent-log draft that *is* the semantic merge, a journal-level accumulator the outsider verifier needs anyway), or a feature-flagged absence. Never a copy of substrate code into this repository, never a second storage engine.

---

## 2. Foundation Audit: Exactly What We Stand On

This section is the result of a full review of the foundation repositories as they exist on 2026-10-09. It maps *specific existing assets* to *specific FrankenAccounting subsystems*, because the leapfrog claim is only credible if the reuse plan is concrete and the gaps are named.

### 2.1 frankengraphdb (31 crates, ~8,000 `#[test]` functions, unreleased, HEAD `b323bd17` on 2026-10-09): the substrate

FrankenAccounting is, in a precise sense, *an application written in the FrankenGraphDB programming model*: its data is a property graph in a book directory, its transactions are the substrate's bounded optimistic transactions (serializable once `fgdb-txn` lands), its history is the commit stream, its proofs are the commit stream's proofs, its security is the substrate's capability model. The table lists what is consumed, what it gives, and which FrankenAccounting subsystem uses it. Appendix H is the normative status ledger (live today / interim posture / tracking bead) for each row; the status column here is a summary checked on 2026-10-09 against `crates/fgdb/src/lib.rs`, `README.md`, and `IMPLEMENTATION_STATUS.md`.

| Asset | What it gives us | Used by | Status 2026-10-09 |
|---|---|---|---|
| `fgdb::Database` embedded API (single-writer handle, `&mut self`): `create/open/open_memory/open_read_view` (async, `&CommitCx`), `write(&CommitCx, WriteBatch)`, `begin(&TxnCx) -> WriteTxn` with `vertex_property`/`vertex_has_label` point reads, `write_ordered`, `refresh_snapshot`, `commit`; `prepare_write/commit_prepared`; `Database::query(&QueryCx, text, &GqlParameters, GraphSymbolResolver, GqlQueryPolicy)`; `execute_certified` → `NativeResultCertificate`; `replay`; `read_session`; `subscribe_native`; `pinned_read_view`; `delta_since` / `ensure_delta_window`; `bulk_load`; `WriteBatch::{create_vertex, add_edge, set_*_property, compare_and_set_*}`; `DatabaseKeys` | The only way bytes reach disk. Bounded optimistic write transactions validated by first-committer-wins over explicit point-read witnesses; native GQL reads; certified, replayable native results; the commit-ordered change feed Folio's register maintainer consumes | Folio (§5), every reader | **Live.** `delta_since` is the interim feed for registers (§5.3); the legacy `execute_gql*`/`BoundPlan` path is never called (§0.4 decision 10) |
| Chronicle: content-addressed, RaptorQ-coded commit stream; `MarkerRef`/`CommitSeq`; two-fsync commit; `manifest.root` as the only mutable file; checkpoints and retention tiers; `FOR SYSTEM_TIME AS OF SEQ` | Immutable system time (constraint 6), durability without double-write journaling, time travel as a corollary of MVCC | Almanac's known-at axis (§7.1), Notary (§13), recovery | **Live** for the retained sequence range; retention policy is per book |
| Bounded optimistic `WriteTxn` validated by first-committer-wins over an explicit read-witness set (point reads; label/relation scan witnesses) against the complete intervening history; Graph-SSI with predicate/range witnesses (§7 of the substrate plan, `fgdb-txn`); escrow and conserved-rights algebra (§4.7 there) | Correct post-versus-close races by construction (a point read of `Period.state` is a retained witness); balance limits (overdraft, budget caps) without hot-register locks | Folio §5.4–5.5, Almanac §7.3 | FCW over explicit witnesses **live** ("deliberately not SSI"; includes admitted bounded single-vertex predicate-selection prefixes, not arbitrary predicate SSI; `fgdb-txn` **planned**); escrow domains **planned** — interim in §5.5 |
| Valid-time contracts (`ValidTimeContract`, slice sets, `FOR VALID_TIME` selectors, temporal non-overlap constraints) | The effective-date axis as a typed interval algebra: period membership, account effectivity, ownership intervals, policy versions | Almanac §7, Palimpsest §8, Steward §14 | **Planned** — interim in §7.8 |
| Branches (`BranchForkSpec`, squash merge, `DIFF` operator family, merge ladder) | Draft-per-agent isolation, what-if/but-for scenarios, pre-restatement rehearsal, consolidation on a branch, ledger diffs | A6 (§15), Concordat §12.3 | Read selectors **live** (`AT BRANCH` over a pinned snapshot); fork/merge **planned** — interim in §15.2 (drafts are intent logs) |
| Ripple: DBSP-style Z-set circuits, `CREATE MATERIALIZED VIEW … REFRESH INCREMENTAL`, `SUBSCRIBE TO`, watermarks | Registers, trial balances, agings, and findings maintained incrementally at a published watermark, with "watermark + tail fold" exactness | Folio §5.3, Statements §12.1, Lantern §11 | Subscriptions **live**; materialized views **planned** — interim maintainer actor in §5.3 |
| Beacon: property B-tree/hash, FTS/BM25, HNSW, path indexes with shadow-build/transactional activation | Account/date/party indexes; full-text over documents and memos; similarity over descriptions for duplicate detection | Docket §9, Lantern §11 | An in-memory property *equality* index per published snapshot **live**; no durable, range, or commit-maintained index and no index-range witnesses (`fgdb-btree` not yet in the workspace); FTS/HNSW per-call — all treated as accelerators, never semantics |
| Prism + `fnx-*` (`CALL fnx.*` over an authorized projection; CGSE tie-break policies and complexity witnesses; the 550+-algorithm catalog lives upstream in `fnx-algorithms`) | Cycle detection, SCC, shortest/widest paths, max-flow/min-cost flow, community detection, centrality, exact-integer `network_simplex_int`, all with determinism witnesses | Lantern §11.4–11.6 | **Live** for the 14 registered `fnx.*` procedures (`fgdb-prism/src/call.rs`); FrankenAccounting links `fnx-classes`/`fnx-algorithms` directly, at the substrate's pinned git rev, for projection-local forensic graphs |
| Warden: macaroon capability tokens with graph caveats compiled to planner predicates; redaction contracts; differential-privacy budgets; the audit pipeline and `AuditDomainId` | Books/entities/accounts/periods/dimensions/ops caveats; auditor and regulator profiles; privileged-document redaction with proof; who-read-what | Steward §14, Docket §9.6–9.7 | Policy/permit types **live** in `fgdb-warden`/`fgdb-policy`; full caveat compilation **in progress** |
| Determinism doctrine: plan certificates, `ReplayManifest`, `ReplayCompleteness` grades, decision cards, `Redacted` replay arm | Certified reports and findings; expert-witness replay; attributable degradation under erasure | A5, Notary §13.6, Lantern §11.8 | `Database::execute_certified` (→ `NativeResultCertificate { plan, values_digest, result_digest, statement, snapshot_identity (chain commitment at seq), database_identity, procedures }`) and `Database::replay` **live** for native reads including `fnx` procedure evidence; writes and subscriptions are not replayable |
| §5.8 accumulator and transparency layer: MMR over markers, inclusion/consistency proofs, `TransparencyCheckpoint`, `WitnessPolicy`, the post-1.0 dependency-free verifier SDK | Storage-level proof that an entry's commit is in the retained history and that history is append-only | Notary §13.1, §13.5 | **Planned** — FrankenAccounting's journal-level accumulator (§13.2) is a permanent design, not a stopgap, and cross-anchors when this lands |
| Foundation value crates: `fgdb-types` (storable `CanonicalScalar = Null | Bool | Int(i64) | Decimal | Float | Text | Timestamp | Bytes(≤ 64 MiB)`; `CanonicalPropertyValue = Scalar | List | Map` where `List`/`Map` are query-side only and **not storable through `WriteBatch`**; no `Date`, `Duration`, `Struct`, or 128-bit `Int` scalar; `CanonicalDecimal` — i128 coefficient, fixed scale 18, 34 digits, checked add/sub/neg, half-even rescale, 16-byte canonical encoding; purpose contexts `QueryCx/TxnCx/CommitCx/MaintCx`), `fgdb-bigint` (`BigInt` with `LimbLimit`-checked add/sub/mul/div_rem, canonical bytes), `fgdb-claim` (the claim-class lattice as types), `fgdb-evidence`, `fgdb-crypto` (BLAKE3 profiles, AEAD) | The exact arithmetic floor; canonical scalar encodings; claim typing as a compile-time guarantee; the storage form of every FrankenAccounting object (§4.2) | Abacus §6, every registry | **Live**, `publish = false` — consumed at git rev |
| `fgdb-sim`, `fgdb-reference` patterns (`fgdb-oracles` is planned upstream) | The verification house style; the lab VFS, `CrashPoint`s, and crash matrices FrankenAccounting's own sim extends | §16 | **Live** for bounded scenarios |
| `fgdb-udf-vm` (deterministic UDF bytecode VM, §13.8 of the substrate plan) | The compile target for Canon rules | Canon §10.3 | **Planned** — interim in-house typed-IR evaluator under a stripped `Cx` |
| Durable label/property/relation catalog; `GraphSymbolResolver` | Symbol identity for every GQL statement | `fa-model` | **Absent** ("no implicit catalog": `LabelId`/`PropertyKeyId`/`RelationId` are host-interned `u64`s and the host supplies the resolver) — FrankenAccounting owns and journals its symbol table (Appendix H R-SYM) |
| Schema constraints (existence, key, cardinality, check) via `fgdb-constraints`/`fgdb-secure-view` | Uniqueness of codes, external ids, idempotency keys | §4.9 | **Planned** — uniqueness is enforced by identity-derived VIds today (§4.9, Appendix H R-CON) |
| Wall-clock instant on `CommitMarker` (HLC) | `AS KNOWN AT <instant>` | Almanac §7.1a | **Planned** (`commit_hlc` currently carries the sequence number; `VertexRow` has `created_at: CommitSeq` only) — interim journaled `TimeEvidence` ticks (Appendix H R-HLC) |
| Group commit on the embedded handle | Posting throughput | §17 | **Planned** — one publication (capsule-first, marker-last, two fsyncs) per `write`/`commit` today (Appendix H R-GC) |
| `fgdb-cli` robot mode conventions (`--robot` as the first argument; NDJSON events `invocation, columns, row, result, error, …` discriminated by `event`; `robot schema`; exit-code dictionary `success 0, usage 2, query 3, open 4, io 5`; key file of three 64-hex lines, mode 0600) | The in-family precedent the `fa` CLI matches so an agent that knows one knows both | Teller §15.3 | **Live** (`doctor` and `--json` are the substrate's W10 target state, not live) |

**The deep synergy.** An accounting system is a temporal, evidence-bearing, multi-party graph with a few exact algebraic laws on top. FrankenGraphDB is a temporal, evidence-bearing, capability-governed graph engine with determinism and proofs; its merge ladder is exactly "replay the intents and revalidate"; its escrow algebra is exactly "an account may not go negative"; its valid-time contracts are exactly "this entry belongs to February"; its branch model is exactly "rehearse the restatement before committing it"; its commit stream is exactly "the books as known at *t*". FrankenAccounting does not add a storage engine, a transaction model, a time model, a proof system, or a security model. It adds the accounting *laws*, the accounting *vocabulary*, the accounting *surfaces*, and the accounting *verification corpus* — and that is the entire codebase.

### 2.2 asupersync (~580 KLOC, 0.5.0 at rev `df38967b`): the operating system

| Asset | What it gives us | Used by |
|---|---|---|
| Region tree, obligations, `Outcome` lattice, three-lane scheduler, structured cancellation | Every background service (register maintainer, index feeder, bundle builder, forensic batch) is a supervised region; a cancelled close drains deterministically | §5.3, §16.4 |
| `Cx` capability contexts + narrowing | Constraint 3; the stripped `Cx` for Canon rules and Lantern procedures | §10, §11 |
| Lab runtime: virtual time, seeded scheduling, DPOR, chaos, crashpacks, lab VFS | `fa-sim`: the whole system — including the MCP server — under seed-replayable fault injection | §16.4 |
| RaptorQ (RFC 6330), per-symbol authentication | Consumed indirectly through Chronicle; bundles may optionally carry FEC for lossy courier transfer | §13.2 |
| Networking (TCP/HTTP/1.1/2/WebSocket/TLS), channels, combinators | `fad`'s local socket and HTTP transports; MCP transports via fastmcp_rust | §15 |
| Spork/OTP supervision | `fad` process tree | §16 |
| Macaroons, authenticated types | Capability tokens (through Warden) | §14 |
| Metrics/OTel | Telemetry | §16 |
| Statistical governance (e-processes, conformal, sequential tests) | Lantern's detectors carry calibrated evidence rather than magic thresholds; FA-CAL rows | §11.9 |

### 2.3 franken_networkx (`fnx-*` 0.3.0): the forensic algorithm brain

Consumed primarily through Prism over the book graph, and directly (`fnx-classes::DiGraph`, `fnx-algorithms`, pinned at the **substrate's** git rev `9d710b1c…` — never a registry version, or two `fnx_classes::Graph` types would link) over *projection graphs* Lantern builds from legs — the money-flow graph `(Party)-[:PAID]->(Party)` — where the projection is small enough to materialize and the algorithm family (max-flow, min-cost flow, SCC, simple cycles, community detection, betweenness) is what tracing and layering detection need. CGSE's tie-break policies and complexity witnesses are folded into every Lantern finding certificate so a ranking of suspicious parties is reproducible by an opposing expert.

### 2.4 fastmcp_rust (0.12.0): the MCP framework

`#[tool]`/`#[resource]`/`#[prompt]` handlers over `McpContext` (cancellation and budget via `Cx`), `ServerBuilder`, stdio and HTTP/SSE/WebSocket transports, the 2026-07-28 protocol facade with the official conformance suite at 110/115 SUCCESS and 0 FAILURE at `99a3b4e8`. `fa-mcp` is a thin adapter from the Teller verb registry (§15.1) to fastmcp tools; it defines no accounting semantics of its own. Risk rows: fastmcp pins `nightly-2026-08-25` (one week older than ours) and carries serde and ring transitively; both are confined to the `fa-mcp` posture closure by `deny.toml` (§18.4). One hazard is structural: fastmcp pins `asupersync = "=0.5.0"` from the registry while the substrate pins a git rev, which would link two `Cx` types; §18.4 resolves it with `[patch.crates-io] asupersync = { git, rev = "df38967b…" }` so both share one runtime (§0.4 decision 9).

### 2.5 frankensqlite: why it is not the substrate (decision record)

The question was asked directly and deserves a direct answer. frankensqlite (0.4.10, ~26,500 tests, released) is more mature today than FrankenGraphDB, SQL is the lingua franca of accountants, and its page-level MVCC with `BEGIN CONCURRENT` is real. It was evaluated as the substrate and rejected, for recorded reasons:

| Dimension | frankensqlite as substrate | FrankenGraphDB as substrate |
|---|---|---|
| Data model | Relational; REA relationships become foreign keys; tracing is recursive CTE joins; the "ledger is a graph" bet (A4) becomes an ETL to a graph library | Property graph; REA is native; tracing and related-party closure are pattern queries and `fnx` calls over the live snapshot |
| System time | Snapshot ring today; the time-travel `VersionStore` is design-only; "as known at" would be built by FrankenAccounting | Immutable commit stream with retained history and `FOR SYSTEM_TIME AS OF` live |
| Valid time | None; FrankenAccounting would implement interval algebra and constraints in application code | Typed `ValidTimeContract` with non-overlap constraints and temporal path semantics (planned, normative) |
| Branches / scenarios | None; a scenario is a copy of the database file | Fork/merge with semantic difference engine (planned); read selectors live |
| Proofs | None; FrankenAccounting would build the accumulator | Content-addressed objects live; MMR/transparency planned; FrankenAccounting's journal-level accumulator cross-anchors |
| Capabilities | Connection-level; row security would be application code | Macaroon caveats compiled to planner predicates before expansion (FG-INV-20) |
| Determinism | SQL results are deterministic but uncertified | Plan certificates, replay manifests, CGSE witnesses |
| Incremental views | None | Ripple (planned) |
| Maturity today | Released, data-integrity advisory open on 0.4.10 (per its README; not re-verified here) | Unreleased, ~8,000 `#[test]` functions, several load-bearing surfaces planned |

The decision: **FrankenGraphDB is the substrate**, because five of the six bets are properties the substrate must have at byte zero and frankensqlite has none of them; choosing it would mean rebuilding Chronicle, valid time, branches, Ripple, Warden, and the proof layer inside FrankenAccounting — the "application grows a database" fossil. The maturity gap is managed, not ignored: Appendix H names every substrate capability relied on, its status, and the interim posture; FrankenAccounting's semantic core (`fa-journal`, `fa-money`, `fa-time`, `fa-reference`) is written against the substrate's *normative* contracts and is tested first against the reference oracle, so it does not block on the substrate's schedule. frankensqlite is not linked at all (its `fsqlite-*` crates are forbidden in FrankenGraphDB's closure, and two storage engines in one book is a smell with no upside). Its *designs* are already inside FrankenGraphDB. If the substrate's schedule slips catastrophically, the registered response is to pin a known-good revision and contribute upstream — never to swap engines.

### 2.6 Other suite assets considered

- **frankensympy:** supplies the arbitrary-size `Rate` coefficients and exact rational operations required by §6.1 through `fsym-rational::BigRational`, `fsym-bigint` and `fsym-budget`. The precise adopted revision is recorded in `franken-stack.lock` and `Cargo.lock`. The `fa-pri` integration uses positive denominators, exact composition, a Cx-backed meter and canonical bytes, with independent accounting differentials. Its `num-*` and serde implementation dependencies are permitted through registered foundation wrapper paths. No symbolic-algebra consumer or performance claim is required to justify reusing the rational crates.
- **frankenpandas / franken_numpy / frankenscipy:** eligible suite projects. Their analytical representations do not replace the exact posting model. A post-1.0 `fa-frames` adapter may expose certified report rows as a dataframe; `fsci_stats` is a candidate differential oracle for Lantern's statistical procedures in tests. Adoption follows a concrete consumer and recorded dependency paths.
- **frankensearch:** eligible, but not currently linked; Beacon supplies the current document/memo search integration. A future adoption must preserve FrankenGraphDB as the sole authoritative book store and keep search indexes derived.
- **frankentui (`ftui` 0.9.0):** eligible for an inline progress view. The 1.0 CLI remains plain-text tables with no bare-invocation TUI by product choice; an `ftui`-backed `--watch` view is a post-1.0 scope decision (§15.7), not a dependency-policy exclusion.
- **frankengit:** its `constellation.lock` (per-crate checksum and unsafe digest) and `registries/dependency_policy.tsv` are the house pattern for pinning foundations; FrankenAccounting adopts a `franken-stack.lock` recording each foundation's git commit and checksum (as `eidetic_engine_cli` does).
- **frankenfs:** confirms that RaptorQ is consumed from asupersync, never reimplemented.
- **eidetic_engine_cli:** the reference consumer of the stack — exact `=` pins, no path deps, a `deny.toml` that bans tokio/rusqlite/petgraph/hyper/reqwest/axum, and `scripts/check-forbidden-deps.sh` in CI. FrankenAccounting follows the same convention, with FrankenGraphDB (unpublished) as the one git-rev dependency.

### 2.7 What the foundations do *not* provide (and we therefore build)

The accounting vocabulary and object schemas; the posting kernel and its laws; exact decimal multiply/divide, rounding, allocation, and FX laws (`CanonicalDecimal` has add/sub/neg only); civil-date and fiscal-calendar arithmetic; the period state machine and admissibility matrix; supersession and restatement cases; the evidence model, chain of custody, attestations, and the journal-level accumulator; the posting-rule language and its evaluator; statement definitions and the report engine; multi-book, FX translation, intercompany and consolidation; the forensic procedure catalog and tracing laws; the evidence-bundle format and the dependency-free verifier; the capability caveat vocabulary and SoD policy engine; the Teller verb registry, CLI, daemon, and MCP adapter; every format reader/writer; the reference oracle, simulator scenarios, synthetic-book and fraud-scenario generators, benchmark harness, and conformance corpora. Estimated 120–200 KLOC of new Rust — small, because the substrate absorbed the hard systems problems — on a foundation that already proved them. The complete build-it-ourselves inventory is §18.

---

## 3. SOTA Distillation: The Field, and Where It Falls Short

A condensed map of the review (systems, standards, law, and literature), organized as *adopt / adapt / reject* decisions. Full bibliography in Appendix E.

### 3.1 Ledger kernels

| Source | Core idea | Verdict for FrankenAccounting |
|---|---|---|
| **TigerBeetle** (Zig, Apache-2.0; `Account {debits_pending, debits_posted, credits_pending, credits_posted, ledger, code, flags}`, `Transfer {debit_account_id, credit_account_id, amount: u128, pending_id, timeout, ledger, code, flags}`; flags `linked`, `pending`, `post_pending_transfer`, `void_pending_transfer`, `balancing_debit/credit`, `closing_debit/credit`, `imported`, `history`, `debits_must_not_exceed_credits`; cluster-assigned nanosecond timestamps; VOPR deterministic simulation; Viewstamped Replication; static allocation; "Tiger Style") | The debit/credit transfer as the only mutation; immutable transfers; 128-bit integer amounts; two-phase holds whose resolution is a new transfer pointing back through `pending_id`; linked chains as atomic batches; accounts never deleted, only closed; `imported` events carrying historical timestamps that must be past and strictly increasing; account-level balance limits checked at reservation time; four balance fields separating pending from posted | **Adopt the discipline, generalize the object.** FrankenAccounting's primitive is the *N-leg journal entry* (an atomic, immutable, content-addressed object whose legs balance per unit), of which a TigerBeetle transfer is the two-leg case; linked chains become multi-entry atomic batches; two-phase holds, closing flags, balance limits (via FrankenGraphDB escrow), pending/posted register separation, and the "resolution is a new object" rule are adopted verbatim (§5.4–5.5); `imported` is **adapted** — effective dates are always user-supplied, recorded time never is, and legacy timestamps are provenance (constraint 6); `user_data_{128,64,32}` is **rejected** in favor of typed provenance edges (§9); the single-core batched execution model is **not** adopted (FrankenAccounting is a system of record, not a payments core; its throughput gate is derived from the substrate's barrier chain, §17); VOPR's "every line of the system runs under deterministic simulation" is **adopted** by inheritance from the asupersync lab; a post-1.0 TigerBeetle-compatible transfer API profile is **registered** so TigerBeetle clients can target a FrankenAccounting book (§19) |
| **Stripe Ledger** (five billion events/day; money movement modeled as balance transfers between discrete states; a transaction-level system of record that proves multistage pipelines reconcile) | The ledger as an observable state machine over money states; reconciliation as a first-class, continuous property; "99.99% of dollar volume verified within four days" | **Adopt** "every movement is a state transition between named balances" (holds, clearing, settlement are states, not memos) and continuous reconciliation as registered constraints with lag SLOs (§5.7); **reject** the proprietary ingestion layer |
| **Uber LedgerStore** (immutable records in sealed, signed batches; indexes rebuildable from the ledger) | Sealing and signing time-bounded batches makes tampering detectable; indexes are never authoritative | **Adopt**; FrankenAccounting's journal accumulator (§13.2) is the generalization, and FG-INV-18 is the index rule |
| **Formance Ledger** (open source; Numscript, a declarative money-movement language with `send`/`source`/`destination` and overdraft bounds), **Modern Treasury Ledgers**, **Fragment** (GraphQL ledger), **Blnk**, Postgres-function ledgers (e.g., pgledger), Medici, the Rails `double_entry` gem | Double-entry as an API; idempotent postings; a small DSL for routing amounts across accounts; balance constraints at posting time | **Adapt** the idea of a typed money-movement language into Canon (§10), with totality, determinism, content-addressed versions, and no I/O; **adopt** idempotency keys as first-class; **reject** their scope ceiling (no periods, close, restatement, evidence, forensics, multi-book) and SaaS custody |
| **Plain-text accounting** — Ledger-cli, hledger, Beancount (v3) | The journal is the only truth; every balance is recomputed; `balance` assertions are first-class statements that fail the build; `pad` as an explicit plug; directives for prices and commodities; `bean-check` as a validator; git as history | **Adopt** balance = fold (A1), balance assertions as `Attestation`s of a register value at a date with evidence (§9.4), explicit prices/rates as documents, and the whole category as an **external differential oracle** (§16.3: export the journal to Beancount/hledger text and compare computed balances); **reject** single-user, in-memory, unauthenticated operation and filename-grade evidence |

### 3.2 General ledgers and ERP

| Source | Core idea | Verdict |
|---|---|---|
| **SAP S/4HANA Universal Journal (`ACDOCA`)** | One line-item table for FI, CO, asset, material, and profitability with a wide dimension set ("one truth"); ledgers (0L, 2L…) for parallel GAAP; extension ledgers for adjustments; posted documents are not editable, corrections are reversals | **Adopt** the *goal* (one journal for every view; parallel books; adjustment layers; posted = immutable) via books (§12.2) and supersession classes (§8); **reject** the mutable balance/summary tables, period-status flags, and the separate change-document audit trail that sit around the journal |
| **Oracle Fusion GL / Workday "worktags" / NetSuite / Dynamics** | Chart-of-accounts segments and tag dimensions; period status by ledger; subledger accounting rules that generate GL entries from events | **Adopt** dimension sets on legs (§4.3) and *subledger accounting rules* as the ancestor of Canon (§10); **reject** period-status flags and journal "approval" as workflow state outside the ledger |
| **QuickBooks / Xero / Odoo / GnuCash** | Audit log of field edits; "void" and "delete"; reconciliation status bits; attachment links | **Reject** edit-in-place, void bits, and attachment-as-link; **adopt** the usability lesson that reconciliation and matching must be first-class (§5.7) |
| **Martin Fowler, *Analysis Patterns* ch. 6 and the online "Accounting Patterns"** (Account, Entry, Transaction, Posting Rules, Accounting Event, Reversal Adjustment, Replacement Adjustment, Difference Adjustment, Summary Account, Memo Account) and **"Temporal Patterns"** (Audit Log, Effectivity, Temporal Property, Temporal Object, Bitemporal) | Corrections are reversal + replacement entries that preserve the original; posting rules turn events into entries; bitemporal models separate actual time from record time | **Adopt** nearly verbatim as the vocabulary of §8 and §10, upgraded with content addressing, lineage edges, and commit-time enforcement |

### 3.3 Accounting theory and time

| Source | Core idea | Verdict |
|---|---|---|
| **Pacioli, *Particularis de computis et scripturis* (1494)** | Memoriale → journal → ledger; every debit has a credit; the trial balance proves arithmetic consistency | **Adopt**; the balance law is FA-INV-01, the trial balance is a certified fold, and the three books are the event log, the journal, and the registers |
| **McCarthy's REA model (1982); ISO/IEC 15944-4** | Accounting as a graph of economic Resources, Events, and Agents with duality (give/take) and stock-flow relationships; accounts and debits/credits are *derived views* over the event graph | **Adopt** as the data model's spine (§4): business events and parties are vertices; journal entries are the derived, immutable projection of events through posting rules; the graph retains *both* the event and the entry with `DERIVED_FROM` lineage, so an auditor can test the derivation |
| **Ijiri's momentum/triple-entry (1986, 1989); Grigg's "Triple Entry Accounting" (2005)** | A third entry recording the rate of change (Ijiri) or a signed receipt shared by both parties (Grigg) makes the ledger self-evidencing | **Adapt** Grigg's signed receipt as `Attestation` and counterparty-shared evidence (§9.4); **reject** momentum accounting as a product feature (it is a registered analytic, not a posting law) |
| **Helland, "Immutability Changes Everything" (CIDR 2015)** | Accountants do not use erasers; append-only logs with derived views are the natural model for systems that must be audited | **Adopt** as A1's philosophical statement |
| **Snodgrass; SQL:2011 system/application time; Jensen & Snodgrass bitemporal semantics** | Transaction time and valid time are orthogonal; queries select on both; "now" is a query input | **Adopt** through the substrate's bitemporal axes (§7.1); omitted valid-time syntax means *all*, never wall-clock now (the substrate's rule, inherited) |
| **Event sourcing (Fowler 2005; Young)** | State is a fold over events; projections are rebuildable | **Adopt** (A1) with the substrate's determinism so projections are *certified* folds |

### 3.4 Audit, forensic, and regulatory practice

| Source | Core idea | Verdict |
|---|---|---|
| **AICPA Audit Data Standards — General Ledger Standard** (`GL_Detail_YYYYMMDD_YYYYMMDD`, `Chart_Of_Accounts`, `Source_Listing`, `Business_Unit_Listing`, journal fields such as `Journal_ID`, `Journal_ID_Line_Number`, `Effective_Date`, `Entered_Date`, `Entered_By`, `Approved_By`, `GL_Account_Number`, `Amount`, `Amount_Currency`, `Debit_Credit_Indicator`, `Source`, `Fiscal_Year`, `Period`, `Reversal_Indicator`, `JE_Header_Description`) | A uniform extract vocabulary auditors' tools already consume | **Adopt** as a native export whose completeness is proven *to its labeled scope* (the export carries the journal accumulator root and sequence-range proofs, §13.1), and as a field-name vocabulary checked against the data model (§4) so every ADS column has a defined source |
| **OECD SAF-T**, **XBRL GL** and the **US-GAAP/IFRS XBRL taxonomies**, **ISO 20022** (`camt.053` statements, `pain.001` payments), **BAI2**, **OFX** | Standard audit files for tax authorities; machine-readable statements; bank data formats | **Adopt** as readers/writers in `fa-formats` (§18); taxonomies and mappings are versioned *data* in the book, not code |
| **PCAOB AS 2401 (fraud) ¶.58–.62 journal-entry testing; AU-C/ISA 240; AS 1215/ISA 230 (documentation); AS 2201 (ICFR); AS 2315/ISA 530 (sampling); AS 2310/ISA 505 (confirmations); COSO** | The characteristics of suspect entries (unrelated/unusual/seldom-used accounts; unusual preparers; end-of-period or post-closing timing; little or no description; round numbers; top-side consolidation entries); the sufficiency of documentation; monetary-unit and attribute sampling; external confirmation as evidence | **Adopt** JET as registered Lantern procedures (§11.2), seeded reproducible sampling (§11.7), confirmations as external attestations (§9.4), and the "audit assertion → mechanism" mapping (§13.4) so each assertion names the FrankenAccounting feature that supports it |
| **Nigrini's Benford analyses; Relative Size Factor; duplicate and round-number tests** | Digit-distribution conformity (MAD ranges), largest-to-second-largest ratios, same-same-same/same-same-different duplicate tests | **Adopt** as procedures with calibrated evidence (FA-EVID rows), never as invariants (§11.3, §11.9) |
| **SOX §302/§404/§802; 18 U.S.C. §1519; SEC Rule 17a-4(f) (2022 amendments: the time-stamped audit-trail alternative to WORM); FINRA 4511; CFTC 1.31** | Management certifies controls; altering records in an investigation is a crime; broker-dealer records must be non-rewritable or carry a complete audit trail | **Adopt** as design targets, not legal claims: append-only journal + immutable recorded time + supersession lineage *is* a complete time-stamped audit trail; the plan states which technical properties exist and leaves regulatory sufficiency to counsel (§13.4) |
| **FRE 902(13)/902(14) (2017), FRE 1006, FRE 702/Daubert (2023 amendment); chain of custody** | Hash-certified electronic records self-authenticate; summaries of voluminous records are admissible; expert methodology must be reliable and reproducible | **Adopt**: evidence bundles carry canonical hashes and a certifier statement template (§13.2); certified reports are the summary with replayable methodology (§13.6); custody edges (§9.3) |
| **FDIC Part 370; FFIEC Call Reports; FR Y-9C; BSA/AML (CTR/SAR, 31 U.S.C. §5324 structuring); OFAC** | Point-in-time deposit positions within 24 hours of failure; regulatory schedules derived from the GL; structuring under reporting thresholds | **Adopt**: as-of positions are selectors (§7.4); schedules are statement definitions (§12.6); structuring is a registered procedure (§11.3) |
| **Bankruptcy and fraud litigation: 11 U.S.C. §547 preferences (90-day/1-year lookback), §548 and UVTA fraudulent transfers, solvency tests (balance-sheet, cash-flow, capital adequacy), tracing rules (lowest intermediate balance rule, FIFO, LIFO, pro rata; *Cunningham v. Brown* pro-rata distribution in Ponzi cases)** | Point-in-time solvency; lookback windows; constructive-trust tracing through commingled accounts | **Adopt** as registered Lantern procedures and but-for branches (§11.5–11.6) |
| **i2 Analyst's Notebook / Palantir / Linkurious-style link analysis; MindBridge-style GL anomaly scoring; IDEA/ACL** | Graph visualization of flows; ML risk scores; scripted analytics over extracts | **Adapt** the graph *questions* (not the extract); treat ML scores as advisory features on decision cards with a deterministic fallback (§11.9); **reject** the extract as the unit of work |

### 3.5 Verifiability and cryptography

| Source | Core idea | Verdict |
|---|---|---|
| **Certificate Transparency (RFC 6962), Merkle Mountain Ranges, authenticated data structures** | Append-only logs with inclusion and consistency proofs; gossip/witnesses against split views | **Adopt** through the substrate's §5.8 and the journal-level accumulator (§13); proof scopes labeled exactly (`membership_only`, detection vs prevention) |
| **WORM media; content-addressed storage; signed sealed batches** | Non-rewritable history | **Adopt** by construction (Chronicle) |
| **Blockchains and "triple-entry on chain"** | Tamper evidence by public consensus | **Reject**; a company's books need a transparency log with named witnesses (the auditor, the regulator), not anonymous consensus |

### 3.6 What we deliberately reject

Floats in any amount path; mutable balance rows; soft deletes and void bits; edit-in-place; period flags; an audit-log table beside the journal; implicit rounding tolerances and auto-balancing; posting rules with I/O or clock access; user-supplied recorded time; OLAP cubes as the reporting substrate (Ripple views are the cube); stored procedures as the rules language; blockchain consensus; SaaS custody of the system of record; ERP workflow scope; a second storage engine; a web UI in the core.

Four seductive alternatives were evaluated in depth and rejected with recorded reasons: (a) **legs as independently mutable rows** (rejected: an entry's identity must cover all its legs so partial visibility is impossible by construction and the entry digest is tamper-evident; §4.2); (b) **registers updated synchronously in the posting transaction** (rejected as the *primary* design: it turns every hot account into a serialization point exactly as TigerBeetle's authors warn; registers are watermark-maintained derived views with tail folds, and balance *limits* use escrow rights, §5.3–5.5); (c) **a single "posting date" column** (rejected: effective, recorded, document, and approval times are distinct facts with distinct legal meaning; §4.7); (d) **storing proofs only at the storage layer** (rejected: an outsider's verifier must verify *accounting* objects without understanding the engine's formats; the journal-level accumulator is permanent, §13.2).

---

## 4. Data Model: REA on a Bitemporal Property Graph

### 4.1 The FrankenAccounting model

A book is a FrankenGraphDB database (one directory, one `manifest.root`, one security namespace) holding one or more **graphs**: `ledger` (the journal and everything derived from it), `evidence` (documents, attestations, custody), and `system` (the book's own runtime: sessions, capabilities, access audit, findings). Until the substrate ships a graph catalog, the three are label-partitioned regions of one graph with the partition recorded in the `_graph` system property; nothing in this plan depends on the distinction being physical.

All element kinds are declared in **Strict** schema posture (the substrate's §4.2) with existence, key, cardinality, and check constraints active; free-form annotations live in a declared overflow map (`Shaped` posture) on `Party`, `Document`, and `Finding` only.

**Vertices (ledger graph).**

| Label | Identity / key | Load-bearing properties | Notes |
|---|---|---|---|
| `Book` | `book_id` (ULID-shaped, allocated once) | `name`, `base_unit: UnitId` (**the book's one functional currency**), `calendar_ref`, `gaap: {USGAAP, IFRS, Tax, Statutory, Management, Custom(id)}`, `mode: Full | AdjustmentLayer(of: BookRef)` (§12.2), `numeric_profile_oid`, `registry_epochs: Map`, `opening_date: Option<DateDay>` (the first day of the book's first live `Normal` period; every `Normal` period ending on or before it is born `Historical`, §7.2) | Exactly one trunk `Book` per database; parallel books (§12.2) are additional `Book` vertices sharing entities and parties. Every `LegalEntity` posting into a book shares its functional currency; an entity with another functional currency has its own book; reporting-currency amounts exist only as `Translation` outputs in a consolidation book (§12.4, §0.4 decision 1) |
| `LegalEntity` | `entity_id`; `code` (key per book) | `code`, `name`, `jurisdiction`, `tax_ids: Map`, `functional_unit: UnitId` (must equal the book's `base_unit` for every book it posts into), valid-time `[formed, dissolved)` | Consolidation scope via `OWNS`/`CONTROLS` edges. A `Book` declares its `entities: [LegalEntityRef]`; when it declares more than one, `legal_entity` is a **mandatory balancing dimension**: every leg carries it, FA-INV-01 holds per `(unit, legal_entity)` (clause `per-entity`), and cross-entity entries balance each entity through registered due-to/due-from accounts paired by `INTERCOMPANY_WITH` — the Oracle balancing-segment rule, made a law |
| `Account` | `(book_id, code)` — identity-derived `vid` (§4.9) | `name`, `type: {Asset, Liability, Equity(sub: Contributed | RetainedEarnings | AOCI | NCI | FundBalance(restriction)), Revenue(stmt: PL | OCI), Expense(stmt: PL | OCI), Contra(of: type), OffBalance, Memo, Statistical}`, `normal_balance: {Debit, Credit}`, `posting: {Leaf, Summary}`, `unit_policy: {Single(UnitId), AnyCurrency, AnyUnit}`, `closes_to: Option<AccountRef | DimensionMap>` (nominal accounts; §7.5), `clearing_policy: Option<{must_clear_within_days}>` (suspense/clearing accounts; feeds `jet.suspense_aging`), `control_of: Option<SubledgerId>`, `dimension_requirements: List<DimensionId>`, `balance_limit: Option<EscrowDomainRef>`, valid-time `[opened, closed)` | Hierarchy via `CHILD_OF`; only `Leaf` accounts receive legs (FA-INV-01 clause `leaf-only`); the chart's registered `fx_conversion_account` (`AnyCurrency`) and `fx_residual_account` are two such leaves (§5.2) |
| `Dimension` / `DimensionValue` | `(book_id, dimension_code)` / `(dimension_id, value_code)` | `name`, `kind: {LegalEntity, CostCenter, Department, Project, Product, Region, Fund, Grant, Segment, Party, Custom}`, `balancing: bool` (true for `LegalEntity`; a balancing dimension is required on every leg and the balance law holds per value), hierarchy via `CHILD_OF`, valid-time effectivity | A leg's `DimensionSet` references values by id; required dimensions are enforced per account; `Party`-kind values are bound to `Party` vertices by `REPRESENTS` edges |
| `Unit` | `unit_code` | `kind: {Currency(iso4217), Commodity, Share(class), Time, Count, Custom}`, `scale: u8` (minor-unit digits; `USD` 2, `JPY` 0, `BTC` 8, `ETH` 18, shares 6 by default), `rounding_default: RoundingLawId`, `symbol`, `display_scale` | The registry row is also a vertex so unit changes are journaled |
| `FiscalCalendar` / `Period` | `calendar_id` (shared across books) / `(book_id, calendar_id, period_code)` (period *state* is per book; the calendar only generates definitions) | Calendar: `kind: {Monthly12, Weeks445, Weeks454, Weeks544, Week5253(end_rule), Custom}`, `year_start`, `adjustment_periods: u8`; Period: `fiscal_year`, `ordinal`, valid-time `[start, end)` on the `DateDay` domain, `kind: {Normal, Adjustment, Opening, Closing, Historical}` (`Historical` periods precede the book's `opening_date` and are born `Locked`, §7.2), `state: {Future, Open, SoftClosed, Closed, Locked}` as a versioned property whose every change is a control entry | §7 |
| `Entry` | `entry_ref` = substrate VId; `entry_digest` (BLAKE3 over canonical bytes) | See §4.2 | The atom of the journal |
| `Leg` (derived projection) | `(entry_ref, ordinal)` | `side: {Debit, Credit}`, `amount: Amount`, `base_amount: Option<Amount>`, `dimension_set_ref`, `memo` | Derived from the entry's inline legs in the same transaction; never authoritative (§4.2) |
| `Register` (derived view) | `(book, branch, account, unit, period, dimension_subset_key)` | `debits_posted`, `credits_posted`, `debits_pending`, `credits_pending`, `entry_count`, `watermark: CommitSeq`, `fold_digest` | §5.3; TigerBeetle's four balance fields, per key |
| `Party` | `party_id`; external ids via `ExternalId` vertices | `kind: {Customer, Vendor, Employee, Bank, Investor, RelatedParty, Government, Other}`, `name`, `identifiers: Map` (overflow), KYC/beneficial-ownership links via edges | Counterparties for tracing and related-party analysis |
| `Instrument` | `instrument_id` | `kind: {BankAccount, Loan, Security, FixedAsset, Lease, Derivative, Wallet, Custom}`, `unit`, `held_at: Party`, `account_ref` (the GL account that mirrors it) | Bank accounts are instruments; their statements are documents; their lines are `BankLine`s |
| `Event` (REA economic event) | `event_id`; idempotency key | `kind` (registered: `Sale`, `Purchase`, `Receipt`, `Payment`, `Shipment`, `Return`, `Accrual`, `Depreciation`, `Custom(id)`), `occurred_on`, `resources: List<{unit, quantity, instrument?}>`, agents via edges | The thing that happened; entries are derived from it by Canon rules |
| `Subledger` | `subledger_id` | `kind: {AR, AP, FixedAssets, Inventory, Payroll, Cash, Investments, Custom}`, `control_account_ref` | A subledger's detail balances must equal its control account (FA-INV-12) |
| `RestatementCase`, `DraftSet`, `CloseRun`, `Scenario`, `StatementIssuance`, `MigrationRun`, `Engagement`, `ProposedAdjustment`, `ProductionProfile`, `TimeEvidence` | ids | §8.3, §15.2, §7.5, §15.2, §12.5, §8.6, §11.12, §11.12, §13.2, §7.1a | Control objects, journaled like everything else |
| `StatementDefinition`, `RegisterDefinition`, `RuleVersion`, `Policy` | content-addressed `oid` | §12.1, §5.3, §10.3, §14 | Versioned data, never code paths |

**Vertices (evidence graph).** `Document` (§9.1), `Attestation` (§9.4), `BankLine` (§9.5), `ImportReceipt` (§9.3), `Principal` (a human, a service, or an agent: `kind`, `program`, `model`, `session` lineage), `Approval`.

**Vertices (system graph).** `Capability` (issued token metadata, never the secret), `AccessEvent` (who read what, under which capability, at which snapshot), `Finding` (§11.8), `Certificate` (§13.6), `Bundle` (§13.2), `DecisionCard`.

**Edges.**

| Edge | Endpoints | Properties | Meaning |
|---|---|---|---|
| `HAS_LEG {ordinal}` | `Entry → Leg` | — | Derived projection of inline legs |
| `POSTS_TO` | `Leg → Account` | — | The GL posting |
| `FOR` | `Leg → DimensionValue` | `dimension_id` | Dimension tagging |
| `IN_UNIT` | `Leg → Unit` | — | |
| `CHILD_OF` | `Account → Account`, `DimensionValue → DimensionValue`, `Period → FiscalCalendar` | valid-time | Hierarchies |
| `CONTROLS` | `Subledger → Account` | — | The control leaf of a subledger (mirrored by `Account.control_of`) |
| `REPRESENTS` | `Party → DimensionValue`, `LegalEntity → DimensionValue` | — | Binds a party or entity to its dimension value so legs can be grouped by party/entity |
| `SUPERSEDES {kind, reason_code, case_ref?}` | `Entry → Entry` | `kind: {Reverses, Replaces, Reclassifies, Restates, Revises, Corrects, Resolves(Pending)}` | §8.2 lineage |
| `RESOLVES {disposition}` | `Entry → Entry` | `{Posts(amount), Voids, Expires}` | Two-phase resolution (§5.4) |
| `DERIVED_FROM` | `Entry → Event` | `rule_version_oid` | REA duality: the entry is the rule's projection of the event |
| `GENERATED_BY` | `Entry → RuleVersion` | `inputs_digest` | Canon provenance |
| `EVIDENCED_BY {role}` | `Entry|Event|Attestation → Document` | `role: {Source, Support, Rate, Contract, Statement, Approval, Other}` | §9.2 |
| `PREPARED_BY`, `APPROVED_BY {at, approval_ref}`, `REVIEWED_BY` | `Entry|CloseRun|RestatementCase → Principal` | — | SoD evidence |
| `ATTESTS {claim}` | `Attestation → Register|Entry|Document|Period` | — | A signed statement about an object |
| `SETTLES {amount}` / `MATCHES {method, confidence}` | `Leg → Leg`, `BankLine → Leg` | — | Application and reconciliation (§5.7) |
| `UNSETTLES` | reversal lineage → application target | exact native/base relief | Derived from authenticated reversal target and netting law (§5.7) |
| `OWNS {pct}` / `CONTROLS {basis}` / `RELATED_TO {basis}` | `LegalEntity|Party → LegalEntity|Party` | valid-time | Consolidation scope and related-party closure |
| `HELD_AT` | `Instrument → Party` | — | Bank/custodian |
| `MIRRORS` | `Instrument → Account` | — | The GL account for the instrument |
| `INTERCOMPANY_WITH {pair_key}` | `Entry → Entry` | — | Matched intercompany pair (§12.3) |
| `PAID {amount, unit, effective, entry_ref}` (derived view) | `Party → Party` | — | The money-flow projection Lantern traces (§11.4) |
| `CITES` | `Finding → Entry|Leg|Party|Document|Register` | `role` | Evidence links on findings |
| `IN_CASE` | `Entry → RestatementCase`, `Entry → DraftSet`, `Entry → CloseRun` | — | Grouping |
| `READ {snapshot_seq, fields}` | `AccessEvent → any` | — | Who-read-what |

**System time** is universal and automatic (every version carries its creating `MarkerRef`). **Valid time** is enabled on `Account`, `DimensionValue`, `Period`, `Party` relationships (`OWNS`/`CONTROLS`/`RELATED_TO`), `Policy`, and `Unit` (for scale changes), on the `DateDay` domain. **Provenance** is first-class on every element: principal, session, and rule version live in the payload and the `PREPARED_BY`/`GENERATED_BY`/`DERIVED_FROM` edges carry them into the graph (the substrate has no `_provenance` system property today; §4.11).

**Symbols.** The substrate has no implicit catalog: labels, property keys, and relation ids are host-interned `u64`s and every statement needs a `GraphSymbolResolver`. `registries/symbols.toml` therefore freezes every `LabelId`/`PropertyKeyId`/`RelationId` at G0 (additive-only); `fa-model` generates the constants and the resolver; the table's digest is journaled at book creation. A later release may append symbols. It must still know every published table: `fa-model` lists the last table before each new relation or property (labels need no entry), and a test fails when one is missing. `fa doctor` fails, and no report can be certified or replayed, if the binary does not know the book's table (Appendix H R-SYM).

**Immutability model (three kinds of object, normative).** (1) **Payload objects** — `Entry` (posting and control classes alike), `Document`, `ImportReceipt`, `Attestation`, `Approval`, `Certificate`, `AccumulatorState`, `TransparencyCheckpoint`, `SupplementalEvidence`, `IntentOutcome` — are immutable after commit in every field (FA-INV-02 clause `payload-immutable`). (2) **Lifecycle objects** — `Period`, `RestatementCase`, `CloseRun`, `DraftSet`, `MigrationRun`, `Engagement`, `Finding`, `Capability` metadata, `Scenario` — have an immutable *body* (payload object rules apply to the body) and an authoritative history that is exactly the sequence of `LifecycleTransition` control entries naming them (`{object_ref, from, to, proof_refs, reason}`); their current `status` is a **projection** written in the same transaction as the transition (the substrate retains every version, so `AS KNOWN AT` reads the then-current projection) and is rebuildable from the transitions (clause `lifecycle-by-transition`). A case's approvals are `Approval` payload objects that bind the case body's `proposal_digest` (§4.6), never fields inside the case. (3) **Projections** — `Leg` mirrors, registers and checkpoints, open-amount and lot cells, `LimitCell`/`UsageCell` reservation cells, membership counters, scope indexes — are rebuildable from (1) and (2) and are never authoritative (FA-INV-04); a reservation cell's CAS is a concurrency device, not a source of truth, and `fa verify registers` refolds it. A **control record** is an `Entry` of a control class with `legs = []` and a typed `control: ControlPayload` body (Appendix A): opening a period, installing the chart, activating a rule, or recording a time tick never fabricates a pair of zero legs.

### 4.2 Entries and legs: the canonical immutable entry

An `Entry` is one vertex whose canonical payload contains its ordered legs inline:

```text
Entry {
  schema_major: u16, schema_minor: u16,
  book_id, branch_id,
  class: EntryClass,                       // registry entry_classes.toml (§8.1)
  effective_date: Option<DateDay>,         // Some for period-scoped entries; None for book-scoped controls
  effective_period: Option<PeriodRef>,     // discriminator when the date lies in a range shared with a special period (§7.3)
  document_date: Option<DateDay>,
  description: Erasable<String (bounded)>, // field-level erasable (§8.5)
  legs: List<LegPayload>,                  // registered arity ≤ max_legs_per_entry; Resolution is disposition-sensitive (§5.4); ordinal = position
  control: Option<ControlPayload>,         // present iff legs is empty (Appendix A)
  unit_totals: Map<UnitId, {debits, credits}>,   // redundant, verified, for O(1) balance-law checks
  base_totals: Option<{unit, debits, credits, fx_law_oid, rate_doc_oids[], residual: Option<{leg_ordinal: u16, amount: Amount}>}>,   // valuation residual absorbed by one designated leg (§5.2)
  idempotency_key: Bytes(≤64),
  origin: EntryOrigin,                     // Intent{intent_oid} | Rule{rule_version_oid, event_ref} | Migration{..} | System{control_kind}
  principal_ref, session_ref,
  proposal_digest: [u8;32],                // BLAKE3("fa:entry-proposal:v1" ‖ canonical(every field except plan_certificate_oid, approvals, proposal_digest, entry_digest)); approvals bind this
  approvals: List<ApprovalRef>,            // the approval transcript; part of the committed envelope
  evidence: List<{document_oid, role}>,    // the provenance closure heads
  supersession: List<{target_entry_ref, kind, reason_code}>,
  pending: Option<{timeout_ns: Option<u64>, resolution_of: Option<EntryRef>, disposition: Option<Disposition>}>,
  external_ids: List<{system, id}>,
  tags: Map<String, CanonicalPropertyValue> (bounded),
  plan_certificate_oid: Option<Oid>,       // envelope field, outside the proposal: the dry-run certificate is computed over proposal_digest (§4.6)
  entry_digest: [u8;32]                    // BLAKE3("fa:entry:v1" ‖ proposal_digest ‖ canonical(plan_certificate_oid) ‖ canonical(approvals)) — the committed envelope; acyclic (§4.6)
}
LegPayload {
  side: Debit | Credit,
  account_ref: VId,                        // must be a posting Leaf at effective_date
  amount: Amount,                          // exact; unit-scaled mantissa
  base_amount: Option<Amount>,             // under the entry's FX law
  dimension_set: List<(DimensionId, DimensionValueRef)>,  // sorted canonical
  memo: Option<Erasable<String>>,
  settles: List<{target_leg: (EntryTarget, ordinal: u16), amount: Amount}>,        // application targets, validated against open items
}
```

**Why one vertex with inline legs.** The entry's identity covers every leg, so (a) partial visibility is impossible by construction — there is no interleaving in which a reader sees three of four legs; (b) `entry_digest` is a tamper-evident identity for the whole accounting fact, which is what a bundle proves and what an external ID should bind to; (c) the balance law is checkable from the vertex alone; (d) immutability is a property of one object rather than of a cluster. The `Leg` vertices and `HAS_LEG`/`POSTS_TO`/`FOR` edges are **derived projections written in the same substrate transaction** by Folio (the only writer, through the secure view), so GQL pattern queries and indexes work over legs without the projection ever becoming authoritative; a reference oracle (§16.2) asserts projection-equals-payload after every commit, and recovery rebuilds projections from payloads. `recorded_at` is **not** a payload field: it is the commit stream's assignment, read as the creating vertex's `created_at: CommitSeq`, linked to its creating `MarkerRef`, which is precisely why it cannot be forged (constraint 6).

Posting entries require their registered positive-leg arity; control entries have no legs. `Resolution(Posts)` uses posting arity; `Resolution(Voids|Expires)` is the release-only control described in §5.4. Multi-currency entries balance per unit (FA-INV-01 clause `per-unit`) and, when `base_totals` is present, in the book's functional currency under the named FX law with a valuation residual absorbed by the designated leg's `base_amount` and recorded in `base_totals.residual` (clauses `base`, `base-residual`, §5.2). This does not add a native-unit posting leg. Native-amount residuals appear as explicit law-named posting legs only when that separate law requires them. A `Memo`/`OffBalance` account's legs balance among themselves in their unit and never against monetary legs; a `Statistical` account admits **single-sided** legs when its unit's `balance_policy = SingleSided` (headcount, square footage — Oracle's STAT journals do not balance, by design), excluded from the balance law, from monetary registers, and from statement footing unless a definition names them (clause `memo`).

**Storage form (normative).** The substrate stores scalar properties only (`Int(i64)`, `Decimal`, `Text`, `Timestamp`, `Bytes`, `Bool`, `Null`; no structured values). An `Entry` vertex therefore carries exactly: `_fa_payload: Bytes` — the canonical `fa:entry:v1` encoding of every field above, bounded by the `max_entry_bytes` registry row and hard-bounded by the substrate's 64 MiB scalar — plus scalar **mirrors** for predicates and indexes: `_fa_digest: Bytes[32]`, `book_id: Bytes[16]`, `class: Int`, `effective_day: Int` (DateDay) only when `effective_date = Some(day)` (omit it for None), `idempotency_key: Bytes`; `recorded_at` is the vertex's `created_at: CommitSeq`. `legs`, `unit_totals`, `evidence`, `tags`, and `supersession` live only inside the payload. Derived `Leg` vertices mirror `side: Int`, `account_ref`, `unit_id: Int`, `effective_day: Int`, and `amount: Decimal` when `|mantissa| · 10^(18 − scale) ≤ 10^34 − 1` (a per-unit registry check; otherwise `amount_bytes: Bytes` and no `amount`). GQL predicates and sums run over mirrors; FA-INV-16 compares the decoded payload to every mirror after each commit, and recovery rebuilds mirrors from payloads.

### 4.3 Accounts and the chart

The chart is a forest of `Account` vertices under `CHILD_OF`, versioned in valid time: an account is `Leaf` or `Summary`, and only leaves accept legs; promoting a leaf to summary (because children were added) is a journaled schema effect that is legal only when the leaf has no legs effective after the promotion date, else the kernel refuses with the exact entries that block it. A promoted account keeps the entries it has. Nobody can choose it for a new leg; only legs that an earlier entry dictates still reach it: the exact reversal of one of its entries, the resolution of a hold on it, and the year-end close of its own income or expense. An amount it holds moves to a child only when the entry behind it is replaced. Reports show the account, marked as a summary, while it has an amount of its own. An account may have a first day and an end, declared when it is opened or, at a zero balance, later; no leg is dated outside them. One leg may come after the end: the year-end close of the account's own income or expense, which is what brings it to zero. `type` is fixed at creation. So is `normal_balance` once something recorded rests on it: an entry with a leg on the account, a lot policy, an asset schedule or a bank statement that names it, or a balance limit, whose bounds are stated in the normal side. Until then a journaled schema effect may give an account that was opened or imported with the wrong side the other one; it changes no amount, and a balance limit approved before it must be approved again. Any other change is a new account plus a reclassification plan. `unit_policy` fixes whether an account holds one unit (most GL accounts), any currency (an FX clearing account), or any unit (an inventory or securities account). `dimension_requirements` lists the dimensions every leg must carry (cost center on every expense leg, for example); the kernel rejects a leg missing a required dimension with the list of allowed values. `control_of` ties the account to a `Subledger` whose detail must reconcile (FA-INV-12). `balance_limit` names an escrow domain (§5.5) such as "may not go negative" or "may not exceed budget". Chart templates (a US GAAP small-business chart, a bank chart aligned to call-report lines, an IFRS chart) are data under `templates/` and are imported as ordinary journaled schema effects.

### 4.4 Units and amounts

`Amount { unit: UnitId, mantissa: i128 }`, interpreted as `mantissa × 10^-scale(unit)`. The unit registry fixes the scale; the mantissa is always at that scale (no per-amount exponent), so equality, ordering, hashing, and summation are integer operations. `Amount` values of one unit form a **bounded** ordered abelian group: the group laws hold for every representable value, every sum is a left fold in canonical order with checked operations, any intermediate overflow is a refusal (never a wrap, never a silent saturation), and the proof lanes state a representability hypothesis — the reference domain for the Lean lanes and for `fa-reference` is unbounded integers, and `fa-reference` carries its own independent limb arithmetic rather than `fgdb-bigint`, so a shared arithmetic bug cannot make the differential green. **A `UnitId` is immutable, scale included.** A precision change creates a *new unit version* (`USD@2` → `USD@4`) with a registered exact `ScaleConversion` law (× 10^k, lossless by construction) and a `Redenomination` control record; historical payloads are never rewritten or reinterpreted — a mantissa of 100 means 1.00 under `USD@2` forever — and folds across versions apply the law at read time, recording it in the certificate. An economic redenomination (a new currency replacing an old one) is a different unit with a conversion *rate* document, never a scale change. **Legs carry a side and a non-negative mantissa** (`mantissa > 0` for monetary legs; zero only on registered memo legs): a negative amount is refused with the side-swapped form suggested, so every posting has exactly one representation, per-side limits are meaningful, and `i128::MIN` is unreachable; a reversal is a side swap with the same mantissa, never a signed storno. Register accumulators (`debits_posted` and the rest) are non-negative monotone sums bounded by the registry's `max_register_mantissa`; a post that would overflow a register is refused. The full algebra is §6.

### 4.5 Parties, instruments, entities, and ownership

`LegalEntity`, `Party`, and `Instrument` form the "who and what" of REA. Ownership (`OWNS {pct}`), control (`CONTROLS {basis}`), and relatedness (`RELATED_TO {basis}`) are valid-time edges, so "related parties as of the transaction date" is a temporal closure query, not a spreadsheet. Beneficial ownership, officers, and family relationships use the same edge kinds with a `basis` vocabulary registered in `relationship_bases.toml`. Every bank account is an `Instrument` `HELD_AT` a `Party` of kind `Bank` and `MIRRORS` a GL account; statements for it are documents whose parsed `BankLine`s match legs (§9.5).

### 4.6 Documents, events, rules, principals, approvals, attestations

The evidence graph records *why*. A `Document` is a content-addressed object (§9.1). An `Event` is the REA economic event (an invoice was issued, a payment was received) that a Canon rule turns into one or more entries; the event and the entry are both retained with `DERIVED_FROM`/`GENERATED_BY` lineage so the derivation itself is testable (re-run rule version *v* over event *e* and compare digests). A `Principal` is a human, a service, or an agent (`program`, `model`, `session_id`, parent session lineage) — agent attribution is as first-class as human attribution. An `Approval` is a journaled object binding a principal, a capability, a recorded sequence, and the **proposal digest** of what was approved — never the committed object's own digest, which would be a fixed point. The identity graph is acyclic by construction (normative order in Appendix A): an `EntryProposal` (every entry field except `plan_certificate_oid`, `approvals`, `proposal_digest`, and `entry_digest`) is hashed to `proposal_digest`; the dry-run plan certificate covers the plan including `proposal_digest`; each `Approval` binds `proposal_digest` together with the book, target coordinate, security-policy epoch, and the complete effect set (`effects_digest`); the committed `Entry` envelope adds the plan certificate reference and the ordered approval transcript, hashed by Appendix A's explicit recipe to `entry_digest`; the accumulator leaf, findings, and report certificates hash outputs that already exist. Changing one leg after approval changes `proposal_digest`, so the approval no longer binds and the commit is refused (FA-INV-10 clause `approval-binds-proposal`); adding the first valid approval requires no fixed point; and promotion that replays materially different effects produces a different `proposal_digest` and therefore demands re-approval. Attestations and checkpoints sign transcripts that explicitly exclude their own `signature`/`signed_digest`/`signatures` fields (Appendix A). An `Attestation` is a signed statement about an object (§9.4).

Equal proposal digests are necessary but not sufficient for approval reuse. Commit also validates the complete ordered effects, intended target coordinate, bound security-policy epoch, and current authority and segregation-of-duties requirements. A fresh certificate may describe unchanged proposal bytes without silently authorizing a changed branch, coordinate, policy, or execution principal.

**Applicability is distinct from identity.** Reuse checks the proposal digest, complete effects commitment, intended book and target coordinate, security-policy epoch, current SoD, and execution authority. Equal legs or equal proposal digests alone are insufficient. Draft promotion names its intended trunk target in the approved semantic proposal; execution transport is not part of semantic identity. Historical validity of an approval survives later revocation as evidence; it does not grant a scheduler fresh execution authority. Scheduled reversals bind the target proposal, rule/date/amount policy, and approving authority without a reference cycle, and recheck current execution policy when emitted. Acceptance vectors change each bound field independently.

The policy registry must choose whether an epoch change requires reapproval or re-evaluation of historical approvals under the current policy. It cannot decide that from equal proposal bytes alone. The chosen current-time source/type, strict or inclusive expiry comparison, and charged daily epoch are recorded at the specified admission/publication point.

### 4.7 Time attributes on an entry

| Attribute | Who sets it | Axis | Meaning |
|---|---|---|---|
| `effective_date` | The intent or rule (user-supplied, validated) | Valid time | Some(day) for period-scoped entries; None for book-scoped controls; payload applicability and extract selection follow §7.1 |
| `recorded_at` (= vertex `created_at: CommitSeq`, linked to its creating `MarkerRef`) | The commit stream — **never user-supplied** | System time | When the books learned of the entry; drives "as known at" and all evidentiary claims |
| `document_date` | The source document | Attribute | The date on the invoice/statement; drives cutoff tests |
| `approved_at` (per approval) | The commit stream, at approval commit | System time | SoD evidence |
| `migrated_from.source_recorded_at` | Migration provenance | Attribute | What the legacy system claimed; never promoted to `recorded_at` |

Effective dates are civil dates (`DateDay`) in the book's calendar; the posting kernel does not accept instants for `effective_date` (a time zone is a policy of the book, not a property of a leg). Recorded membership is the creating CommitSeq. UTC information enters via §7.1a's TimeEvidence with its declared precision; HLC-bearing markers are a future source, never assumed live.

### 4.8 Books, branches, and coordinates

Every read and write names a **coordinate**: `BookCoordinate { book, branch, known_at: SystemSelector, effective: EffectiveSelector }` where `SystemSelector = Head | AsOfSeq(CommitSeq) | AsOfTime(Instant)` and `EffectiveSelector = All | Period(period_ref) | Range[start,end) | AsOf(DateDay) | YearToDate(DateDay) | InceptionToDate(DateDay)` (the last two serve fund, grant, and project accounting). The default is `trunk@head, All`. Branches (drafts, scenarios, consolidation runs, restatement rehearsals) are substrate branches when available and intent-log drafts otherwise (§15.2); in both cases the coordinate vocabulary is identical, which is what makes the interim posture honest rather than a fork in the API.

### 4.9 Identity and stable handles

Every object an agent might cite has a stable handle: `EntryRef { vid, entry_digest }` (the digest makes the handle self-verifying), `AccountRef { book, code }`, `PeriodRef { calendar, code }`, `DocumentRef { oid }`, `FindingRef { vid, digest }`, `CertificateRef { oid }`, `BundleRef { oid }`. **Identities are derived, never allocated.** Because the substrate has no key constraints yet (Appendix H R-CON), uniqueness is enforced by identity: `vid(Entry) = H("fa:vid:entry:v1" ‖ book_id ‖ principal_scope ‖ idempotency_key)`, `vid(ExternalId) = H("fa:vid:extid:v1" ‖ book_id ‖ system ‖ id)`, `vid(Account) = H(book_id ‖ code)`, `vid(Period) = H(calendar_id ‖ code)`, `vid(Unit) = H(book_id ‖ unit_code)`. The substrate's `create_vertex` refuses `AlreadyLive`/`IdentitySpent`, so a duplicate idempotency key or a duplicate legacy journal number is a point conflict on one vertex — no label scan, no serialization point — and a retry reads the key-derived `IntentOutcome` with one point read (§5.9). Target-derived reversal/replacement/resolution identities enforce separate target-uniqueness laws, not the book/principal/key outcome namespace. `EntryRef { vid, entry_digest }` is identical across machines only for the same scoped identity and canonical committed envelope, including its certificate and approval transcript. Proposal identity is separate (§4.6); the envelope digest makes the handle self-verifying. When the substrate's key constraints land they become a second, redundant guard, never a replacement for derived identity (FA-INV-09).

### 4.10 Schema posture

`Entry`, `Leg`, `Account`, `Period`, `Unit`, `Register`, `Attestation`, `Approval`, and every control object are **Strict**; `Party`, `Document`, `Finding` are **Shaped** with a bounded overflow map; nothing is **Open**. Schema objects are versioned in the commit stream like data, so a chart change is time-travelable and branchable and a prepared report invalidates precisely when its schema epoch moves.

### 4.11 Reserved system surface

The substrate exposes `vid`, `labels`, `created_at: CommitSeq`, and `retired_at` today (its `_valid_from`/`_valid_to` arrive with valid-time contracts, Appendix H R-VT; there is no `_commit_time` or `_provenance` system property — provenance is `principal_ref`/`session_ref` in the payload plus `PREPARED_BY` edges). FrankenAccounting's own system properties are prefixed `_fa_`: `_fa_payload`, `_fa_digest`, `_fa_graph`, `_fa_effective_day` (on elements that carry an effective date), `_fa_fold_digest` (on registers), `_fa_certificate` (on report rows), `_fa_redaction` (on documents under a redaction contract). System edge types `DERIVED_FROM` and `SAME_AS` are the substrate's; FrankenAccounting reserves `SUPERSEDES`, `RESOLVES`, `GENERATED_BY`, `EVIDENCED_BY`, `ATTESTS`, `CITES`, and `READ`.

---

## 5. Folio: The Posting Kernel (Bet A1)

Folio is the only writer of the ledger graph. Every path that creates accounting state — an agent's typed intent, a Canon rule firing on an event, a bulk migration, a close run, a restatement case, a two-phase resolution, an expiry sweep — enters Folio as a **posting proposal** and leaves as either a committed entry (with its derived projections) or a typed refusal naming exactly what to change. There is no second door.

### 5.1 The posting pipeline

```text
Intent | Event+Rule | Batch | Control            (§10, §5.8, §7.5, §8.3)
        │
        ▼
 1. ADMIT     capability check (books/entities/accounts/periods/ops/amount ceiling) — before any observation (FA-INV-10)
 2. RESOLVE   accounts by code→VId at effective_date; dimensions; units; period(s) via Almanac; open items for `settles`
 3. CANON     if rule-driven: evaluate rule_version over event under stripped Cx → candidate legs (§10)
 4. ABACUS    exact totals per unit; base conversion under FX law; law-named native allocation legs and recorded base-valuation residual; allocation conservation (§6)
 5. LAWS      balance law (per unit, per entity, base); leaf-only; unit policy; required dimensions; entry-class
              admissibility for the resolved period state (Appendix C); supersession target validity; pending/
              resolution rules; SoD (preparer ≠ approver; dual control where the matrix demands); idempotency key
              lookup; POST-EVALUATION AUTHORIZATION of every generated leg (account, dimensions, amount) against
              the caller's current caveats ∩ the rule's RuleAuthority grant — step 1 admitted only the verb and
              the explicit inputs, because a rule's effects do not exist until step 3
 6. PLAN      build the dry-run plan: resulting legs, register deltas at head, period decision, SoD decision,
              escrow rights required, evidence closure heads, certificate of the plan (this is what `--dry-run` returns)
 7. COMMIT    one bounded substrate transaction: create Entry vertex (payload + mirrors) + derived Leg vertices/edges +
              supersession/resolution/evidence/approval edges + ExternalId vertices + limit-cell CAS + DraftSet/Case
              membership; point-read witnesses on Period state, Account effectivity, open items; identity-derived
              vids make duplicate keys a point conflict (§4.9)
 8. ACK       return EntryRef{vid, entry_digest}, MarkerRef, the plan certificate, and next_actions
 9. DERIVE    (asynchronous, supervised) register maintainer advances watermark; indexes; findings; subscriptions
```

Steps 1–6 are pure given a pinned snapshot; the dry run *is* steps 1–6 with no step 7, and its certificate names the snapshot, so a plan an agent reviewed is exactly the plan that commits if the snapshot's witnesses and applicable aggregate-basis guard (§5.10) still hold (the substrate's commit-time witness validation — first-committer-wins over the point reads the plan recorded — makes "the period closed between my dry run and my commit" a typed conflict, not a silent post into a closed period).

### 5.2 The balance law

For every committed entry and every unit `u` appearing in its legs: `Σ amount(leg) over debit legs in u = Σ amount(leg) over credit legs in u`, exactly, in `u`'s scale (FA-INV-01 `per-unit`), and, in a multi-entity book, per `(u, legal_entity)` (`per-entity`). When the book requires functional-currency equivalents (every book does for monetary units other than its base), each monetary leg carries a **valuation** `base_amount` computed under the entry's `fx_law_oid` from the rate documents named in `base_totals.rate_doc_oids`, and `Σ base debits = Σ base credits` exactly (`base` clause). A leg in a quantity (shares, hours, goods, every unit that is not a currency) is not money: in a valued entry it carries no `base_amount` and is refused if it carries one, no rate document may quote a quantity, and the base totals, the per-entity base balance and the residual cover the money legs alone (fa-grdf). The laws that value an entry from its rates (`SpotClose`, `PeriodAverage`, `SettlementSpotCarrying`) take quantity legs, and so does the exact reversal of such an entry; the laws that carry recorded money refuse them, and so does an entry with intercompany pairs. Shares bought for euros are therefore one entry on an account without a lot policy, and the lot register (`fa gl lots`) reads its cost. A lot's cost stays a leg in the book's own currency beside the quantity, on the same lot account and side; the value of a foreign leg is never a lot's cost. The euros move through the conversion account in the same entry, `Dr Shares 10 SHARE / Cr Shares received 10 SHARE; Dr Shares USD 1,100 / Cr Conversion USD 1,100; Dr Conversion EUR 1,000 / Cr Cash EUR 1,000` under `SpotClose` at 1.10, so the lot holds USD 1,100 and the conversion account's functional balance is zero. **Planned (fa-nr9h):** a governed lot account, its disposals, certified lots and fa-verify's lot report still refuse a valued entry. The refusal names the two entries that work there: the quantity and its cost as one native entry, then the currency paid through the conversion account as a valued one. The rounding residual between the two base sums is **not a leg**: it is absorbed into the valuation of one designated converted leg — `base_totals.residual { leg_ordinal, amount }`, chosen by the FX law's deterministic rule (the converted leg with the largest base amount on the deficient side; ties by lowest original leg ordinal) — so no unit's per-unit balance is touched and the permitted residual is derived from the selected rounding law's bound and the exact pre-rounding base-balance equation (`base-residual`). A new entry with a monetary leg in another currency and no valuation is refused when it is posted (`FA-REF-222`), because no functional report and no year-end close can read it later (fa-r8zg.32). Three kinds of entry are exempt: a `Reversal`, which repeats its target's legs exactly and cancels it whatever the rate was; a `Migration` chunk, whose rates the old system may not have kept; and the `Resolution` of a hold that was itself recorded without a value. A repeat of an entry already recorded returns it. A functional report, a group and a certificate that cover such an entry are refused with the same code and name it. An entry and its exact reversal come to zero at any rate, so a report that covers both leaves both out, each entry once; a report that covers only one of the two is refused and names the other. `fa triage` and `fa verify fx-conversion` (and so `fa verify book`) count the unvalued entries a book still holds, by the same rule, and name the first. An entry built by a rule, a recurring schedule, an allocation, a subledger summary, a lot disposal or an asset charge has no declared rate source yet and takes no foreign money until it has one. A `Replacement` is valued like the entry it replaces, from the rate of its own effective date. A `Restatement`, a `Revision` and a `PriorPeriodAdjustment` take no foreign money yet either: they state the difference to an earlier entry and may post in another period than the one they correct, and no law says whose rate that difference takes; such an entry is corrected by a `Replacement` from an open period. Base-unit legs retain their at-par valuations and never absorb a residual; if the deficient side has no converted leg, refuse with the law named. For independently rounded half-family conversions of an exactly balanced rational base vector, `|residual| ≤ Σ ½ ulp_i`; directed unit-rounding laws use `|residual| < Σ ulp_i`, and coarser quanta use their registered bounds. An exact pre-rounding difference is an economic/valuation difference requiring declared FX treatment, never a rounding residual. Unsupported laws and invalid adjusted valuations are refused. The counterexample that fixes the rule: EUR legs `Dr 0.01, Dr 0.01 / Cr 0.02` at a rate of ½ under `HalfUp` value to `Dr 0.01, Dr 0.01 / Cr 0.01` in USD; the credit leg's valuation becomes `0.02` with `residual {ordinal 2, +0.01}` recorded, EUR still balances `0.02 = 0.02`, USD valuations balance `0.02 = 0.02`, and no USD leg exists. Period-end revaluation (§6.4, §12.4) never edits a valuation: it posts an ordinary functional-currency entry between the revalued account's registered `Valuation` contra leaf and the unrealized-FX account, balanced per unit trivially; historical-cost release on settlement is the application rule reversing the accumulated valuation adjustment for the settled item as part of its realized-FX computation. Memo and statistical units balance among themselves (`memo` clause). There is no tolerance. **Cross-unit settlement** — a USD receipt applied to a EUR invoice, the most common multi-currency entry — does not balance per unit and is expressed only through the chart's registered `AnyCurrency` **conversion account** (`fx_conversion_account`, the role hledger's `equity:conversion` plays): the application rule family plans one pair of legs per unit on that account so every unit balances, plus a `RealizedFx` leg under the entry's FX law for the difference between the open item's historical `base_amount` (net of released valuation adjustments) and the settlement's base amount, **paired with an equal and opposite functional-currency leg on the conversion account** so the functional currency also balances per unit (clause `realized-fx`): `Dr Cash USD 1,100 / Cr Conversion USD 1,100; Dr Conversion EUR 1,000 / Cr AR EUR 1,000; Dr Conversion USD 50 / Cr RealizedFxGain USD 50` when the invoice was valued at USD 1,050 — every unit balances, the conversion account's functional balance is zero, and the gain is a real leg. Those legs appear in the dry-run plan and are never inserted silently; the conversion account's functional-currency balance must be zero after each period-end revaluation (`fa verify fx-conversion`), and `ApplyPayment`/`ApplyReceipt` carry typed `differences` (discount, short-pay, write-off, bank charge, realized FX — Appendix B) so no difference between cash and the open amount ever becomes a plug. A proposal that is unbalanced is refused with the per-unit imbalance and, when a registered rounding account exists and the imbalance is within the unit's minor unit, the *suggested* residual leg — suggested in the error, never applied silently.

In the advertised multi-entity balancing scope, base debit and credit totals must also equal separately per legal entity. Select a residual within the entity with the rounding difference; derive its entity from the designated leg's authenticated dimensions. Opposite entity differences cannot cancel at book level. The residual Amount uses the base unit, with signed mantissa denoting the adjustment, not a separate posting. The current singular residual Option admits only representable cases: every entity must pass its base equality, and proposals requiring additional residual adjustments are refused as unsupported. A bounded versioned residual list, at most one adjustment per affected entity, is the selected deferred extension; its schema, codec, checker, fold and cost rows must be active before admission. No duplicate entity field is required when leg dimensions supply it.

The EUR AR relief and its paired EUR conversion leg in this example use the same carried USD 1,050 basis. Valuing the conversion leg independently at the current USD 1,100 spot amount would make the stated six-leg entry unbalanced. A same-unit foreign-currency settlement at a changed rate likewise declares its carrying-value and cash valuation policy; a conversion route or a registered historical-cash policy must be explicit in the plan. A supplied `base_amount` is a checked assertion of the declared basis, never permission to type a balancing value.

### 5.3 Registers are folds

A native-unit register does not determine its functional-currency carrying amount. Every statement or procedure that consumes functional amounts names a registered **functional fold** over the visible legs' `base_amount` values, with identity valuation for legs already in the book's base unit. Its definition fixes canonical contribution encoding, base unit, coordinate, dimension grouping, class/disposition treatment, watermark plus tail, and checkpoint/rebuild behavior. FA-INV-04 applies to these numerical measures as well as to native measures. The contribution digest commits the valuation fields and basis references actually used. Co-located base measures and a separate derived functional register are equivalent storage choices; neither changes the authoritative journal or puts register writes on the posting path.

Functional folds preserve the per-entity base equality required by §5.2; their contribution encoding includes the selected leg's entity and any recorded residual adjustment.

A `Register` is the derived cell `(book, branch, account, unit, period, dimension_subset_key) → {debits_posted, credits_posted, debits_pending, credits_pending, entry_count, watermark, fold_digest}`. `RegisterDefinition`s (versioned data) declare which dimension subsets are materialized per account family — "cash by legal entity", "expenses by cost center and project" — exactly as a data warehouse declares aggregates, except the definition is journaled and the cells are *certified folds*.

**Materialization doctrine.** The posting transaction writes the entry and its projections only; it never touches a register (rejected alternative (b) in §3.6). Registers are maintained by the **register maintainer**, a supervised asupersync region that consumes the book's committed delta stream in commit order and advances a published `watermark: CommitSeq` per register definition. A balance read at the head is `register(cell) ⊕ fold(legs of cell in (watermark, head])` — the substrate's "watermark + tail" exactness pattern — so reads are O(1) at the watermark plus a bounded tail scan, and the register is never stale in the answer, only in the cache. A balance read `AS KNOWN AT s` with `s ≤ watermark` folds forward from the nearest retained register checkpoint; registers keep periodic `RegisterCheckpoint`s (a journaled, content-addressed snapshot of all cells at a `CommitSeq`) so historical folds are bounded. `fold_digest` is the BLAKE3 of the canonical leg contributions sorted by `(commit_seq, entry_vid, ordinal)`, so it is also a commitment to commit order (it matches the accumulator's leaf order, §13.2), two registers that claim the same value from different histories cannot collide, and a recomputation can be compared by digest. In 1.0 persisted registers exist only for `trunk`; draft and scenario registers are computed in the scratch book (§15.2) and never persisted to trunk, while the key keeps `branch_id` so no schema change is needed when substrate branches land.

**Verification by recomputation** is a first-class operation (`fa verify registers`): fold every cell from the journal at the register's watermark and compare digests; a mismatch is a correctness defect (FA-INV-04), and the register is discarded and rebuilt from the journal. Registers are never authoritative; statements are computed from registers but *certified* against the fold.

**Interim posture (Appendix H row R-REG).** Until Ripple's `CREATE MATERIALIZED VIEW … REFRESH INCREMENTAL` is live, the register maintainer is FrankenAccounting's own actor over `Database::delta_since` (live today: a pull iterator over a pinned snapshot returning `LogicalDeltaBatch { coordinate_entries, commit_seq, commit_marker_identity }` strictly after a cursor, gap-free, in commit order, with typed refusals `BeyondFrontier` and `DeltaCursorRetired`). Its contract: call `ensure_delta_window(&commit_cx, watermark)` after every open (a checkpoint-opened book has an empty window below the frontier until then); consume in commit order; apply idempotently keyed by `(commit_seq, entry_vid, cell)`; decode legs from the `CreateVertex` payload bytes, never from `Leg` mirrors; publish the watermark only after the cells it covers are durable; checkpoint at a cadence no longer than the retention floor (`checkpoint_cadence ≤ retention_floor` is an `slo.toml` row under FA-CFG-01), so that on `DeltaCursorRetired` it discards cells and rebuilds from the last `RegisterCheckpoint`; and run as a supervised region woken by `fad` after each commit, because the feed is pull-only. It is the same contract a Ripple circuit will satisfy, so the switch is a replacement of the maintainer's body, not of any reader. The maintainer's correctness is proved against the reference oracle (§16.2) under the lab runtime with crash points between delta consumption and watermark publication.

### 5.4 Two-phase entries

TigerBeetle's two-phase transfer is adopted as the two-phase **entry**: an entry of class `Pending` reserves its amounts in the `*_pending` register fields without posting; it is later resolved by exactly one entry carrying `pending.resolution_of = EntryRef` and a `RESOLVES {disposition}` edge: `Posts { source_ordinals }`, whose posted sub-vector is `Entry.legs`, posts a **per-leg balanced sub-vector** of the pending legs (same account, unit, side, and dimensions per leg; each posted mantissa ≤ its pending mantissa; balanced per unit) and releases the remainder leg by leg, `Voids` releases everything, `Expires` is the system's void at timeout. A scalar `Posts { amount }` is accepted only as sugar for a two-leg single-unit hold; for N-leg or multi-unit holds the resolution either names the sub-vector explicitly or names a registered proportional law (`ProportionalPost { law, rate }`): the registered law must produce a balanced sub-vector satisfying each native `(unit, legal_entity)` equality and original-leg capacity bound. One candidate law, for exact rate in [0,1], computes one law-rounded target from each such partition's common pending debit/credit total, then allocates that same target independently over debit legs and credit legs by largest remainder; ties use the lowest original leg ordinal. This construction is conditional on the law's rate and rounding domain, not the uniquely necessary algorithm. The law defines omission of zero-rounded monetary legs with source-ordinal mapping; an empty result or invalid posting arity is a typed refusal naming `VoidReserve` when release is intended. No zero-amount posting or silent disposition change is invented. The resulting entry still passes every other registered balancing dimension, base, account and lifecycle law; per-side native conservation alone does not certify those predicates, so the hold `Dr A 60, Dr B 40 / Cr Cash 100` posted "for 60" is unambiguous: `{Dr A 60 / Cr Cash 60}` and `{Dr A 20, Dr B 40 / Cr Cash 60}` are different sub-vectors and the caller must say which. Resolution is unique by identity: `vid(Resolution) = H("fa:vid:resolution:v1" ‖ pending_vid)`, so a manual void racing the sweep is an `AlreadyLive` point conflict, never a double release. A pending entry may carry `timeout_ns: u64` measured from the latest TimeEvidence tick in a strictly preceding commit (§7.1a), derived from its journal position, never from an unrecorded wall clock; expiry is a visibility predicate plus a deterministic sweep (the substrate's `ExpiryEpochAdvance` pattern): the `fa` daemon orders one `ExpirySweep` control entry per configured tick carrying rollback-resistant time evidence, which emits `Expires` resolutions for every pending entry that is due at that tick (`observed_utc_ns ≥ deadline`, as defined below) — so expiry is journaled, replayable, and never "best effort". Resolution is a new object; the pending entry is immutable; resolving twice is a typed refusal citing the prior resolution (`pending_already_posted|voided|expired`). Holds, authorizations, escrow deposits, grant encumbrances, and purchase commitments are the accounting uses; the pending/posted split is visible in every register and in the trial balance as a declared column. Pending register cells are keyed on the **pending entry's** period and unit; every resolution adjusts the `*_pending` fields of *that* cell regardless of the resolution's own effective date, while a `Posts` resolution's posted legs land in the resolution's own period — so a March hold expired in April releases March's reservation rather than leaving it reserved forever. The sweep runs as the `System` principal with an intrinsic `post_closed` for `Expires` only; `Expires` and `Voids` are admissible in every period state except `Future` (Appendix C), so a hold never becomes unreleasable because its period closed. **Reserved availability is defined by equations, not by a head read.** For a limited account with `net = debits_posted − credits_posted` in debit-normal sign and reservations `pending_out` (pending legs that would move value out) and `pending_in`: a proposed outflow `x` is admissible iff `net − pending_out − x ≥ lower_bound`, and a proposed inflow against an upper bound iff `net + pending_in + x ≤ upper_bound` — pending outflows reserve, pending inflows never finance, posted flows are final; so with cash 100 a pending outflow of 80 blocks a second 80 and an unrelated posted 30, exactly TigerBeetle's `debits_pending + debits_posted + amount > credits_posted` rule generalized to N legs. The sweep processes due holds in `commit_seq` order of the pending entries, at most `max_batch_entries` per transaction, continuing in further transactions under the same tick's evidence with a journaled `SweepCursor` control record (last processed pending vid), so a backlog larger than one batch neither stalls nor violates the batch bound; a due-but-unswept hold is still `pending` in every register and is reported as `due` by `fa triage` (`FA-CFG-02`). Scheduled reversals use the same cursor discipline.

A `Resolution(Posts)` has its positive posting sub-vector only in `Entry.legs`, with `source_ordinals` mapping each leg to its original pending leg. A `Resolution(Voids|Expires)` has empty legs and `control = ReservationRelease`; its original pending amounts are obtained from the immutable `pending.resolution_of` target. `Resolution` is disposition-sensitive for arity, rather than uniformly a posting or control class. Other control classes remain empty-legged.

Every resolution removes the **full original pending amount** from each original pending cell exactly once. For `Posts`, that decrement consists of the consumed posted part plus the unused remainder released; only the selected sub-vector increments posted measures in the resolution's own period. For `Voids` and `Expires`, the full decrement creates no posted amount. A hold of 80 posted for 60 therefore changes pending by −80 and posted by +60, not pending by −20. Limit/reservation cells use the same conserved effects. This clarifies the existing intended release law; it is not evidence that the frozen plan committed the erroneous −20 operation.

A timed Pending's anchor is the latest TimeEvidence tick in a strictly preceding committed prefix. The anchor is derived from the Pending entry's committed position and retained journal evidence, not stored inside its proposal. A timed Pending without an admissible preceding TimeEvidence tick is refused; checked deadline-addition overflow is also refused. Initially a tick and a timed Pending entry cannot share a commit; required ticks are separate preceding control publications. A command that posts a timed hold supplies that publication when no daemon has recorded the time for it (fa-o9b7): `fa reserve` and `fa post` run directly on a book first journal a command clock record under the caller's `witness` authority, so the deadline counts from the posting and not from a record that may be weeks old. They rehearse the posting before the record, so a refused hold leaves none; a capability without `witness` is refused before any write; `--no-tick` explicitly keeps the latest record as the anchor, the result shows the deadline instant, and without a daemon a warning names the record it counts from. A saved plan witnesses the latest record, so a fresh one would invalidate it: it commits under `--no-tick` with the deadline it shows. Through a daemon with timed work the anchor is the daemon's latest periodic record. Wherever these commands record no clock of their own, and after the record they make, they refuse the hold before posting it in a clock gap (`FA-REF-217`) and when the latest record is not corroborated (`FA-REF-144`), since the kernel would then anchor on an older corroborated record. Those checks read the clock records under the caller's whole-book `read`; a caller without it posts unchecked, with a warning. Draft promotion records no clock and is not checked (fa-o9b7 item 1, open). The kernel rule is unchanged, and committed holds keep their deadlines. Deadline is checked addition of the derived tick's instant and timeout; due means certified tick >= deadline. A manual Posts resolution is admissible only while the committed prefix contains no certified TimeEvidence tick with `observed_utc_ns ≥ deadline`: planning refuses a hold already due, and publication atomically rechecks under existing writer ownership that no such tick has committed, including since the plan's basis; otherwise it refuses under the registered refusal contract. Acceptance includes a Posts planned after a committed due tick, a due tick committed between plan and publication, and equality at the deadline. VoidReserve and Expires retain the existing unique-resolution race. The full hold stays reserved until a resolution commits. This is committed-tick expiry, not exact physical expiry. Any physical-duration estimate is conditional on the stated tick/source accuracy and sweep scheduling assumptions; downtime or unbounded backlog supplies no finite expiry-resolution bound. Capability expiry separately uses its declared current-time policy.

Both Pending schema renderings use `timeout_ns`, `resolution_of` and `disposition`. No stored proposal anchor is required; the committed journal position derives it, avoiding certificate/approval churn on intervening ticks. Replay retains the necessary tick closure.

### 5.5 Balance limits and escrow

An account's `balance_limit` names a FrankenGraphDB **escrow domain** (substrate §4.7) whose value is the account's net balance in its unit and whose bounds encode the limit: `credits_must_not_exceed_debits` ≡ lower bound 0 on a debit-normal account; a budget cap ≡ upper bound on an expense account's period cell; a loan facility ≡ upper bound on drawn principal. Posting consumes escrow *rights* reserved at step 6 and consumed at step 7, so a limit is enforced without locking the hot register: concurrent posts to a cash account proceed in parallel until rights are depleted, at which point the kernel escalates to the ordered path exactly as the substrate specifies — depletion is `NeedsRights`, never a silent overdraft. TigerBeetle's `balancing_debit/credit` flag ("transfer up to the limit") is adopted as the `Balancing` leg option: the leg's amount is `min(requested, available rights)` and the recorded amount is what moved.

**Interim posture (Appendix H row R-ESC; §0.4 decision 7).** Until escrow domains land, each account with a `balance_limit` owns one `LimitCell` vertex `{reserved_debits, reserved_credits: Decimal, generation: Int}` updated inside the posting transaction by a point read followed by `compare_and_set_vertex_property(generation, Some(g), g + 1, AbortWrite)`. It is a *reservation* cell, not a register (FA-INV-04 is untouched; `fa verify registers` also folds it), and it is the limited-account registered, scoped exception to Appendix G's "no hot object on the write path" law — limited accounts only, retired when escrow lands. A head-balance read over `Leg` vertices was rejected for this role: it would require a label-wide scan witness, which under the substrate's witness model makes every post in the book conflict with every other post in flight. Because the embedded posture has a single writer, contention is reported as the abort rate of interleaved write transactions, not as lock wait, and the §17 row is derived accordingly.

**Changing a limit (`fa-r8zg.26`).** A limit changes only through a journaled `AccountLimitChange` schema control. It names the account, the old and the new bounds, the scope, the first period a period-scoped change applies to and the reason, and its payload does not depend on the `LimitCell` encoding, so the same control can set an escrow domain's bounds later. Loosening a limit is how a limit is defeated, so the change needs an approval from a principal other than its author. The control commits in one transaction with the cell and refuses if its stated old bounds are not the ones in force, if it would change a closed period, or if the balance plus holds already breaks the new bounds; `allow_existing_breach` records that breach and leaves further movement in the breaching direction refused. Reads at an earlier `known_at` return the limit in force then. The surface is `fa chart limit set|clear|show`: `set` and `clear` first produce a review the kernel has already judged, and record it once approved.

**Limits at year-end.** The close moves each account's whole balance or nothing, so its accounts' limits judge it like any other entry, and already while it is prepared, before anyone signs. A budget cap on an expense account and a lifetime bound that admits zero close as they stand. A covenant on retained earnings that a loss would break, or a lower bound on the closing period's cell, refuses and names the limit change that has to come first. Verifying a closed year never depends on a limit. A bound taken off an account is the only property ever removed from an accounting object, and a scratch replay (§15.2) reproduces that removal.

### 5.6 Subledgers and control accounts

A `Subledger` groups the detail accounts (every customer's receivable) under a control account. FA-INV-12 is a *synchronous* constraint: at every committed coordinate, the fold of subledger detail legs equals the control account's register. The kernel enforces it by construction for FrankenAccounting-native subledgers (a leg on a detail account *is* a leg on the control account's register cell by definition of the register key — the control account is the summary of its subledger subtree) and by matched-pair validation for externally fed subledgers (an external AR system posts a summary entry that must name the detail batch digest it summarizes; a batch whose detail does not fold to the summary is refused). Native subledgers are **one control leaf with a required `party` dimension plus the open-item graph** — never an account per customer; FA-INV-12's non-trivial form is the external-feed form. Only leaves own register cells; a `Summary` account's balance is the fold over its leaf subtree, materialized when a `RegisterDefinition` declares a rollup cell keyed by the summary's ref with `rollup: true` — never a second posting; an externally fed subledger's *detail* is not in the book at all (it is an attested document whose digest the summary entry names), so there is no second posting universe to double count.

### 5.7 Application, matching, and reconciliation

Each open item has both `open_native` and `open_base`, derived from its original valuation, valuation-adjustment postings and exact application/undo contributions at the selected coordinate. The application law names the carrying-value basis used for relief. One admissible law is `RemainingCarryingValue`: for a nonclosing application of native amount `x`, relief is the law-rounded exact ratio `open_base × x / open_native` at that prefix; the application that reduces `open_native` to zero relieves **all remaining** `open_base`. The other admissible basis, original carrying value plus a final remainder, produces a different per-application FX schedule and therefore requires a distinct law ID. The selected law is recorded; implicit switching between the two is forbidden. Reversing an application restores exactly the native and base relief that application recorded, rather than recomputing a proportion at the reversal's date.

`SettlementSpotCarrying` v1 (FX law 11) is the bounded same-unit foreign-cash profile: every complete leg is valued independently with HalfEven from retained `Settlement` quotes dated exactly at the entry's effective date; base-unit legs remain at par and no residual is absorbed. Each foreign applying leg names one distinct original SpotClose/PeriodAverage target, with matching account, opposite side and identical dimensions. Its applied amount may be smaller than its complete native amount. The immutable quote and applied amount must reproduce exactly the target's `RemainingCarryingValue` relief at the commit prefix; the complete leg's base amount is not mistaken for partial application relief. Source allocations, retroactive applications and quote/carrying mismatches require the explicit conversion/release profile. A reversal restores that recorded relief without repricing. Unapplied native remainders remain visible, but a payment leg with outgoing applications is not an eligible fresh foreign carrying source under v1. Mixed native/foreign groups retain the ordinary whole-entry admission and atomic publication rules.

Application (a receipt applied to an invoice; a credit memo applied to a bill) is the `settles` list on a leg, validated at step 5 against the target leg's open amount, creating `SETTLES {amount}` edges; over-application is refused with the open amount. **Application effects are versioned with lineage**: the open amount of a leg is the bitemporal fold `original − Σ SETTLES + Σ UNSETTLES`, where application undo is a deterministic projection of the reversal's authenticated target and netting law: the kernel emits the exact opposite of the target's native and base application effects, including when the permitted target is itself a reversal; `UNSETTLES` is a derived edge, not an independently entered payload so reversing a receipt reopens the invoice, and a `Replacement` must declare its own `settles` — application is **re-declared, never copied**, so it can never be applied twice. Target-side and unit validation (a receipt settles a debit-side open item in the same unit) and the net over-application check run over that fold. Bank reconciliation is matching `BankLine`s (parsed from statement documents, §9.5) to legs with `MATCHES {method, confidence}` edges: exact matches (amount, date window, reference) are deterministic; heuristic matches are *proposals* on a decision card that a principal with the `reconcile` capability confirms, so the confirmed match carries its approver; an unmatched line after the statement's close date is a finding. Reconciliation state is derived (`Instrument.reconciled_through: DateDay` is a fold over confirmed matches) and attested by a balance assertion (§9.4) that the statement's closing balance equals the mirrored account's register at that date.

### 5.8 Batches, bulk, and migration

A **batch** is a list of proposals committed atomically (TigerBeetle's linked chain): all commit or none, in order, each visible to the next (an invoice and its application in one batch). Batches are bounded (`max_batch_entries`, registry row) and one substrate transaction. **Bulk load** (opening a book from a legacy GL, a 50-million-line migration) uses the substrate's bulk protocol (§7.5 there): chunked, gap-free, source-row-digested manifests, staged and finalized through an ordinary transaction, with `Migration`-class entries carrying `migrated_from` provenance and the opening balances posted as an `Opening`-period entry whose evidence is the legacy trial balance document. A migration never forges `recorded_at` (constraint 6); the first fact the new book knows is "on this date we imported this history", which is exactly what an auditor wants to see.

The complete effect set has a canonical manifest whose `execution_order` lists `ProposalRef { vid, proposal_digest }` members in execution order, together with the intended book/target coordinate and any case or schedule authorization being exercised. `effects_digest` commits this ordered manifest; sorting the members as an unordered set is insufficient. A member's approval binds both its proposal digest and this manifest. Commit checks exact membership, order, current authority and SoD for every member; an approval of a case body alone does not approve an unspecified future set of entries.

References between co-approved members use the earlier member's immutable `ProposalRef`, not its final `EntryRef`: the final envelope includes approvals that themselves bind the set. The stored reference remains a `ProposalRef` after commit. A resolver may return the corresponding `EntryRef` only after checking both the stored vid and proposal digest against the committed object; it never rewrites the approved payload. Forward or cyclic member references are refused. Existing committed targets may continue to use `EntryRef`.

The manifest's authorization references name existing immutable case or schedule bodies, never a later transition, final Entry envelope or the manifest itself. The certificate and approvals retain the manifest preimage. Other same-batch source fields use EntryTarget only where their catalog permits an earlier member; no blanket weakening of existing-target constraints is implied. This manifest is a selected design option; its full protocol and canonical codec require independent construction/closure evidence before activation.

### 5.9 Idempotency and outcomes

Every proposal carries an `idempotency_key` (client-chosen, ≤ 64 bytes, scoped to the book and principal). A retry with the same key and byte-identical canonical semantic request (the Appendix B identity recipe, excluding transport-only dry_run/confirm_plan controls) returns the recorded outcome (`EntryRef` or the original refusal); the same key with different canonical semantic request bytes is refused as `IdempotencyConflict` with the digest of what was recorded (FA-INV-09, inheriting FG-INV-01). Outcomes are durable before acknowledgement; a client that times out and retries is the normal case, not an edge case.

Every admitted intent uses `vid(IntentOutcome) = H("fa:vid:intent-outcome:v1" ‖ book_id ‖ principal_scope ‖ idempotency_key)`. The immutable outcome binds the canonical intent digest and either its ordered committed EntryRefs or its durable refusal. Creating a successful outcome is atomic with all its entries, including target-derived reversal, replacement and resolution entries. Distinct intent classes cannot reuse one scoped key merely because their Entry vids differ. The retry path validates the request digest before returning the recorded outcome; a failed competing transaction never overwrites a winner. Recording a refusal is a separate authorized publication when no posting transaction commits, and its cost is explicit. Authorization still precedes the outcome lookup and any disclosure.

The refusal registry distinguishes admitted durable refusals from unauthenticated, unopened-book or environmental failures that cannot be published by this path. It must not claim a durable original refusal for those cases without an authorized recording mechanism.

### 5.10 The write path as substrate choreography

Folio holds the book's `Database` (a single-writer handle, `&mut self`) and the writer lease inside the `fad` daemon (or the embedding process). Each commit is one bounded substrate transaction: `db.begin(&txn_cx)` pins basis `b`; the reads at steps 2 and 5 are `WriteTxn::vertex_property` / `vertex_has_label` **point reads** — each a retained witness — on the `Period` vertex's `state`, the `Account`'s effectivity and posting flags, the `DimensionValue`s, the target `Entry` of a supersession or resolution, the open-item cell, and the identity-derived `vid`s of §4.9 (never a `vertices()` or label scan, which would widen the witness to the whole table and make every post conflict with every other); staging is `WriteTxn::write_ordered(db, batches)` with one `WriteBatch` per relation (the substrate's batches are single-relation) and the `Entry`/`Leg`/`ExternalId` vertex creates in the leading prefix; if staging returns `SnapshotAdvanced` because the frontier moved, `refresh_snapshot(db, &txn_cx)` revalidates every witness and the plan either continues or fails `PlanInvalidated` with a fresh plan; `WriteTxn::commit(db, &commit_cx)` validates the witnesses by first-committer-wins against the complete intervening history and publishes one capsule and one marker (two fsyncs). A single-leg-pair post with no supersession may instead be a plain `prepare_write`/`commit_prepared` batch whose period and account guards are no-op `compare_and_set_vertex_property(vid, key, Some(v), v, AbortWrite)` rows, which the substrate retains as dependencies; both forms are one publication. The dry run is the same transaction finished as `ReadClosed`. Covered point-dependency races—including period-state transitions, applications that write their witnessed open-item cells and duplicate key identities—produce typed conflicts (`exit 6`) with retry hints. Fold-derived mutations additionally require the aggregate guard below. There is no group commit on the embedded handle today (Appendix H R-GC), so Folio batches at the intent level (`PostBatch`, draft promotion) rather than pretending the substrate amortizes barriers it does not. The operation-cost registry (Appendix G) maps a single-entry post and a batch to one publication each today and to the substrate's fused autocommit-write arm when that protocol lands; every §17 posting gate is derived from those rows.

**Aggregate dependencies.** The intent registry's per-intent `dependency_class` column classifies dependencies: point-witnessed families keep their existing path; mutating plans whose effect amounts depend on a fold not fully covered by those witnesses record the target book/branch prefix and selector. The initial construction requires `current_head == aggregate_basis_seq` under the existing exclusive `&mut Database` immediately before publication, with no rebase policy; mismatch refuses PlanInvalidated and requires a fresh plan. This adds no lock and does not retain writer ownership across fold computation. Its atomicity is source-supported but UNRUN: a pinned-foundation conformance test must establish that no internal path publishes between comparison and the marker. Scratch-book sequences are never target bases; promotion replans on trunk and later members fold earlier staged effects in execution order. Required independent publications—including TimeEvidence, authorization evidence, maintenance or prior close-task commits—precede basis acquisition; any later publication invalidates it. Approvals may be obtained against an earlier plan or rehearsal, then the committing plan acquires a fresh basis after those publications. Reuse is permitted only when the complete canonical proposal, ordered effects, intended coordinate and policy applicability still satisfy §4.6, including current SoD and execution authority; an unchanged proposal digest alone is insufficient, and changed bindings require fresh approval. Any required plan-delivery AccessEvent also precedes the committing basis; a later delivery publication invalidates it. Each close task obtains a new basis. Per-intent policy bounds retries and either returns a typed conflict or requires an admissible soft-close/quiescent workflow; continuous ticks or maintenance cannot cause silent unbounded replanning. Acceptance covers both publication orders, approval publication between plan and commit, approval reuse after a fresh basis with each applicability binding checked, plan-delivery AccessEvents for writing principals, cache-plus-tail at the exact basis, retroactive legs, refresh, scratch-to-target replay, prior task commits, steady maintenance, and visibility-only changes such as MigrationRun Finalize. A Leg-label witness alone misses that last dependency. A narrower complete guard can replace head equality only under equivalent tests. Price invalidations in Appendix G; ordinary point-only posts acquire neither scan witnesses nor shared hot objects.

---

## 6. Abacus: Exact Money Algebra (Bet A5, part 1)

### 6.1 Representation and arithmetic

`Amount { unit, mantissa: i128 }` at the unit's registered scale (§4.4). Addition, subtraction, negation, comparison, and summation are checked `i128` operations; a unit mismatch is a type error at the API boundary (`Amount` arithmetic is only defined between equal units; conversion is always explicit under a law). Multiplication by a rational factor and conversion use **arbitrary-precision exact intermediates** from `fsym-bigint`, with common decimal scales cancelled first. The quotient, denominator and remainder remain wide through all nine rounding laws; only the final rounded magnitude is narrowed, then its sign is restored so `i128::MIN` remains representable. Allocation uses `fa-money`'s bounded `wide::U256` implementation to sum weights and divide exact products. Results are rounded under a named law back to the target scale — never a floating-point step or an intermediate at the wrong scale. `fgdb-bigint` is the independent test oracle for conversion; both it and FrankenSymPy check the separate U256 implementation.

`CanonicalDecimal` (scale 18, add/sub/neg only) serves the bounded substrate interchange domain. `Rate` stores a private reduced nonnegative `fsym-rational::BigRational` with a positive denominator; decimal and integer-ratio inputs preserve all admitted digits, including coefficients beyond 128 bits. Multiplication and division cross-cancel exact factors and return typed errors for zero divisors, exhausted budgets or cancellation. A rate document (§6.4) retains its source digits; a format limited to scale 18 must refuse values it cannot represent instead of silently narrowing a Rate. Percentages, basis points and per-mille use declared denominators. Nothing in `fa-money` imports a float.

**FrankenSymPy integration (`fa-pri`, within `fa-p7r`).** Parsing, composition, conversion and rate codecs require a caller-owned `ArithmeticBudget`, backed by `fsym-budget` and a borrowed `Cx`. It checks cancellation without reading a clock and charges deterministic work, cumulative buffer bytes and allocations; source/frame length is admitted before coefficient construction. It calls fallible metered APIs, never ordinary unchecked rational division. The caller carries inputs and budget policy into its computation certificate; these primitives do not themselves issue a certificate. Tests retain the 11,520-case conversion corpus and extend it with 1,728 cases using coefficients beyond 128 bits, all nine laws, signs, scale extremes and final representability boundaries, plus malformed codecs and resource refusals. The reference engine depends on registry data and calendar primitives only; the dependency gate rejects any path from it to production arithmetic. Foundation pins and actual wrapper-path allowlists change together. Journaled unit evolution and complete FX-law posting remain open in `fa-p7r`; this arithmetic integration does not close them.

### 6.2 Rounding laws

`rounding_laws.toml` registers every admissible rounding: `HalfUp`, `HalfDown`, `HalfEven` (banker's), `HalfAwayFromZero`, `HalfTowardZero`, `Ceiling`, `Floor`, `TowardZero`, `AwayFromZero`, and *regime* laws such as `SwissFiveRappen` (cash rounding to 0.05) and `TaxAuthority(jurisdiction, rule)` (a jurisdiction's statutory rounding for VAT lines). Each law row carries its exact definition over `(quotient, remainder, denominator)`, golden vectors at every scale, and its proof-lane row (the Lean lane proves `|rounded − exact| ≤ ½ ulp` for the half-* family and `< 1 ulp` for the directed family). Every computed amount in an entry, report, or finding records the law under which it was rounded; a report certificate lists the laws used; a change of a unit's default law is a journaled registry change that does not rewrite history.

### 6.3 Allocation laws

Allocation distributes an amount across *n* targets by weights and must conserve the total exactly. `allocation_laws.toml` registers `LargestRemainder` (Hamilton: floor each share, distribute the residual units to the largest fractional remainders in deterministic tie order), `ProRataResidualToNamed(target)` (round each share under a rounding law, post the residual to the named target leg), `Waterfall(tiers)` (fill tiers in order with caps), `Tiered(brackets)` (progressive bands, for tax and commission schedules), `EqualSplitResidualFirst`, and `ByUnitsThenValue` (two-key allocations). Each law carries the conservation theorem `Σ shares = total` (Lean lane), determinism of tie-breaking (CGSE policy id), and golden vectors; Canon rules invoke allocations by law id, and the resulting legs record the law and basis digest so an auditor can recompute a cost-center allocation from its driver table.

`Tiered` v1 (allocation law 4) binds an ordered marginal schedule: positive, strictly increasing cumulative native-mantissa upper bounds, and one nonnegative weight per declared destination in every band. Each occupied band is allocated by Hamilton independently, with ties resolved in the declared destination order; destination shares are then summed. Later weights never reprice earlier bands. Every target's outer basis is exactly one; all weights belong to their bands. The final upper bound must cover the entire magnitude; `u128::MAX` explicitly denotes an unbounded final band. Signed arithmetic restores the original sign, including `i128::MIN`; native posting still requires a positive total and an explicit source side. The whole schedule, including unoccupied bands, is validated and retained in law-4 request bytes, driver commitments and receipts, bounded to 64 bands and 4096 band-weight cells. Existing law encodings remain unchanged. `fa allocate` accepts `method: "tiered"` and `brackets: [{upper_bound: "100.00 USD", weights: [9,1]}, {upper_bound: "unbounded", weights: [8,2]}]`; destination bases may be omitted for this law. These are explicit relative shares over a gross source, not a jurisdiction's tax policy or an inferred commission rate. Independent offline allocation verification recomputes every marginal band from the retained driver.

### 6.4 FX laws and rate documents

Each FX/application law identifies which legs use a rate-document valuation and which relieve or mirror a carrying value. Where the existing settled-leg reference and rule inputs determine the basis uniquely, retain that derivation. Where they do not—particularly a conversion-pair leg or imported legacy valuation—the canonical proposal must carry the missing basis reference and amount provenance. Register this field before admitting that form; do not infer the basis from the amount that happens to balance. Imported carrying values retain their migration evidence grade.

The FX law explicitly declares the conversion account's treatment for each supported entry class and revaluation procedure. The invoice-routing fixture must not count its technical balancing foreign-unit leg as a second economic exposure. This fixture does not establish a universal exclusion for every conversion-account position. The existing `fa verify fx-conversion` predicate remains scoped to its declared period-end policy. A broader exclusion or per-entry neutrality rule requires passing settlement, reclassification, close, reversal and revaluation fixtures; it is not established by the single six-leg example.

A rate is evidence, not configuration: an `FxRateDocument` is a `Document` of kind `Rate` with `{source, base_unit, quote_unit, rate: CanonicalDecimal, digits, as_of: DateDay|Instant, retrieved_at, retrieval_proof?}`. An `FxLaw` row fixes: which rate document class a book accepts for which purpose (`transaction`, `period_end`, `average`), the inverse convention (whether `EUR/USD` may be inverted and at what precision), the triangulation rule through the base unit when no direct rate exists, the rounding law for base-amount computation, the deterministic base-valuation residual assignment and its error bound, and any residual account used by a separately declared native allocation or difference-posting law. The base residual is absorbed under §5.2; naming an account does not authorize an extra native leg. Transaction conversion at step 4 records `fx_law_oid` and the rate document oids on the entry; period-end **revaluation** (monetary balances remeasured at the closing rate) and **translation** (a foreign-functional-currency entity's statements translated into the reporting currency with the cumulative translation adjustment in equity — ASC 830 / IAS 21 mechanics) are Canon rules under laws of kind `Revaluation` and `Translation` whose entries are `Revaluation`-class and carry the rate documents and the computation basis (§12.4).

A `Restatement` or `Revision` (§8.3) states a delta to an earlier period, so its foreign legs are valued as if they had been entered then: at the rate of the day the entry takes, under the same `SpotClose` or `PeriodAverage` law as an `Original`. That day is the corrected entry's unless the intent names another, and no rate of the day the error was found enters the earlier period. The rate document must be on record before the case's scenario is forked, because a scenario reads the book as of its fork. A restated monetary balance is not revalued again at the ends of the closed periods it passes through; the next revaluation of an open period is cumulative and takes the difference up. A `PriorPeriodAdjustment` posts in an open period to opening balances. The rate of its own day is wrong for it, so no registered law admits it in a foreign currency yet; its law needs a date selector for the day before the adjustment's fiscal year.

### 6.5 Quantities beyond currency

Shares, units of inventory, hours, tokens, and commodities are units with their own scale; a securities or inventory account holds `AnyUnit` legs. A **`Lot`** is a derived open item `(acquiring leg, open quantity, open cost)` exactly as an invoice is an open item: relief creates `RELIEVES {quantity, cost}` edges, over-relief is refused with the open quantity. A disposal draws on the lots on hand on its effective date, in whatever order purchases and sales were recorded: an acquisition dated later never supplies it, and it is refused, naming the entry in the way, when a standing relief dated later already took from those lots, because accepting it would change the cost that relief recorded. `lot_laws.toml` registers `FIFO`, `LIFO` (admitted in US tax books only; refused by the IFRS registry per IAS 2.25), `SpecificId`, and `WeightedAverage` (with its exact rational and rounding law). Lot relief runs in Canon as `fold over open_lots(…) ordered by law`, whose bound is the input's length — total by construction without a static constant (§10.3). Unit conversion (ounces to grams, hours to days) is never implicit; a `ConversionLaw` row with exact factors exists or the conversion is refused.

### 6.6 Canonical encoding and cross-crate determinism

Amounts encode as `(unit_id: u32, mantissa: i128 LE)`. Rate format v1 is `FAR` followed by byte `1`, numerator and denominator byte lengths as two `u32 LE` fields, then minimal unsigned little-endian magnitudes. Zero has an empty numerator and denominator `1`; denominators are nonzero, coefficients coprime. Unknown versions, trailing/truncated bytes, high zero magnitude bytes and unreduced fractions are refused. Encoder and decoder share the caller's frame-size policy; decoding charges rounded coefficient storage before materialization. Laws use registry id and epoch. Arithmetic values and canonical bytes have no float or hash-iteration dependence. Cross-target budget equivalence and the full determinism harness remain verification work: a native test pass does not establish them. The target harness runs identical allocation/FX vectors on each supported target and compares digests.

### 6.7 Formal anchors

Lean lanes: group laws for `Amount`; rounding error bounds per law; allocation conservation per law; FX round-trip bounds (`convert(convert(a, L), L⁻¹)` differs from `a` by at most the registered bound under the inverse convention); balance-law preservation under reversal and replacement (a reversal's legs are the exact negation; a replacement chain's net equals the replacement). Each theorem has a proof-lane manifest naming scope and what remains unproved (bigint limb limits are assumptions, not theorems).

---

## 7. Almanac: Time, Periods, and the Close (Bet A2, part 1)

### 7.1 Two axes and a third coordinate

**Known-at** (system time) is the commit stream's `CommitSeq`: immutable, total, assigned by the substrate. **Effective** (valid time) is the civil-date axis period-scoped entries are anchored to and every period, account, dimension value, policy, and relationship is sliced on. **Branch** is the third coordinate. They are orthogonal: `FOR PERIOD FY2024-Q4 AS KNOWN AT 2025-03-03` answers "what did the books say on March 3rd about Q4", `… AS KNOWN AT HEAD` answers "what do they say now", and the difference between the two is the set of entries recorded after March 3rd with effective dates in Q4 — a restatement, an adjustment, or a late posting, each distinguishable by class. Omitted known-at means head; omitted effective means all time; neither ever means an ambient wall clock.

**Scope-aware control visibility.** The known-at prefix bounds the historical control facts available to interpret a coordinate: a Book-scoped control cannot contribute before its creating CommitSeq. Resolve its state from the committed control history in that prefix using the registered class/discriminant applicability rule, including any typed payload interval and lineage; do not invent a posting date or period. This historical selection is separate from the current-authority checks of §14.2. All monetary postings remain Period-scoped and satisfy period law.

Control-state/evidence closure and extract rows are separate selections. An All-time extract may list known Book controls when its declared kind/class scope includes them. A posting date/period filter does not by itself select an undated control as a posting row; an explicitly requested control extract uses its registered class-specific selection rule. A report still retains every admissible control/metadata dependency needed to interpret its selected postings, even if that control is not an output row. Neither absence from those rows nor `effective_date = None` removes required evidence, and no rule automatically includes every control in every extract.

Each supported control row must register its state-applicability and extract-selection rules alongside scope, authority and SoD; the registry/visibility checker must distinguish unsupported rows from completed rules. A missing rule or checker leaves that behavior unsupported and refused. A gate needing it cannot pass merely because an Option field or enum arm exists.

### 7.1a Time evidence: how instants enter the book

The substrate's markers carry no wall-clock instant today (`commit_hlc` is populated with the sequence number; Appendix H R-HLC), and even when they do, an accounting system must not depend on one process's clock for evidentiary claims. So instants enter the book only as **`TimeEvidence` control entries**: `fad` journals one per configured tick, and one immediately before every close, checkpoint, sweep, and statement issuance, carrying `{observed_utc_ns, source: DaemonClock | AuthorityDocument(oid) | SubstrateMarker | CommandClock | ConfirmedClock, monotonic_ok}` under the `Cx` time capability, refusing a tick that is not strictly increasing. A book without the daemon gets its ticks from `fa sweep now`, the one command that records any (`CommandClock`, `fa-r8zg.33`): it reads the host's clock twice, 200 ms apart, and records a tick only when the two readings agree with the host's timer; otherwise it refuses and records nothing. Agreement shows that the clock did not jump between the readings, not that it is right; the daemon's ticks show no more. No flag accepts a time. **A clock gap ends only when a person confirms it** (`fa-r8zg.56`). A tick corroborates itself over at most `max_clock_skew_ns` (366 days) after the last corroborated tick; a later one is recorded with `monotonic_ok = false`. While the latest tick lies beyond that limit the book has a *clock gap*: a wrong clock and a dormant company look the same, so no number of further readings ends it, and every effect that needs the book's time refuses with `FA-REF-217`. A book with no corroborated tick yet has nothing to compare a reading with: its first corroborated reading is taken as it is, so a clock that is wrong from the start is not detected. The gap ends in one of two ways. The host's clock was wrong and is corrected: the next reading, back within the limit of the last corroborated tick, counts at once. Or the time really passed: a person (a Human profile operated by a human, holding `witness`; never the System principal, the daemon or an agent) runs `fa schedule confirm-clock --reason <why> --yes`, which reads the host's clock twice like `fa sweep now` and records a `ConfirmedClock` tick under that person, with the reason as its description. It is a registered dangerous operation: without `--yes` it refuses and names the command that shows the reading to check. The kernel judges the capability, not who is typing: the embedded owner route always carries a human-operated Human profile, so an agent that runs `fa` with the book key is stopped only by not being given that key. The kernel admits that tick only over a standing gap, and only when it follows the gap's latest tick by at most `max_clock_skew_ns` (`FA-REF-218` otherwise, and nothing is written); it is corroborated and is the baseline for the ticks after it. `fa-verify` checks independently that every `ConfirmedClock` tick closes such a gap, and a report whose instant rests on one is graded `corroborated_confirmed_clock`: a person's word, not a measurement. `AS KNOWN AT <instant>` resolves at the observed frontier to the greatest `CommitSeq` whose latest TimeEvidence tick at or before that sequence has `observed_utc_ns ≤ instant`; a tick entry is its own latest tick for this comparison; the certificate records the resolved seq and the bracketing ticks, and the robot envelope always shows the seq beside any instant. The strongest outsider-verifiable timestamp claim for an entry is therefore "recorded no later than the first witnessed checkpoint containing it", optionally strengthened by a registered `ExternalAnchor` (an RFC 3161 timestamp token over a checkpoint root). When the substrate adds an HLC field to `CommitMarker`, it becomes the primary source and the ticks remain as corroboration (§0.4 decision 6).

**Resolution contract.** Instant selection is a tick-bucket interpretation, not proof of an exact physical commit instant. Resolution records the book frontier used, lower tick, optional upper tick, resolved sequence, and precision/source grade. The upper bracket is explicitly open until a later tick exists. Repeating an instant selector against a later frontier may resolve differently; replay uses the saved sequence and closure. Golden vectors include ticks `(seq10,time100)` and `(seq13,time110)`: instant105 at heads11,12,13 resolves11,12,12. A stronger instant-history guarantee requires stronger evidence and a prospective policy change; it is not retroactively inferred from sparse ticks.

### 7.2 Fiscal calendars

A `FiscalCalendar` generates `Period`s deterministically from its kind: `Monthly12(year_start_month)`, `Weeks445|454|544(year_start_rule)`, `Week5253(end_rule: {LastWeekdayOfMonth(wd, m), WeekdayNearestEnd(wd, m)})`, and `Custom(explicit period list)`. Generation is a pure function with golden vectors through 2100 (including 53-week years and leap days). A book has exactly one calendar; a legal entity may declare a different statutory calendar used by its statutory book (§12.2). Adjustment periods (a 13th period for audit adjustments; an `Opening`/`Closing` period) are ordinary `Period` vertices with `kind` set. `Normal` periods ending on or before the book's `opening_date` are generated with `kind: Historical`, born `Locked` (by the generation rule, with no transition entry), excluded from `AS ORIGINALLY REPORTED` and from JET lookbacks by default; they admit only `Migration` entries and never transition (§8.6, Appendix C "Period kinds"). Special periods (`Opening`, `Adjustment`, `Closing`) ending on or before the `opening_date` keep their kind, are born `Locked`, admit only `Migration` entries and never transition (`[[pre_opening]]` in `admissibility.toml`), so a legacy year-end close is imported into its own `Closing` period, never re-dated. Civil-date arithmetic (proleptic Gregorian, day-of-week, month-end, ISO weeks, business-day calendars with holiday tables as data) is built in `fa-time` with no external crate, checked against a brute-force reference and the substrate's `Date` canonical type.

### 7.3 The period state machine and the period law

`state ∈ {Future, Open, SoftClosed, Closed, Locked}`. Transitions are control entries (class `PeriodControl`) with approvals: `Open` (from `Future`), `SoftClose`, `Close`, `Lock`, `Reopen(to: Open|SoftClosed, case_ref)`. Every transition is journaled with its principal and reason, so "who reopened March and why" is a query. The period it transitions dates the control entry, never the caller: an `Open` is dated on the period's first day, and every later transition (soft close, close, lock, reopen) on its last day, so the control always resolves to the period it names. The **period law** (FA-INV-03): a period-scoped entry's required `effective_date` resolves to exactly one `Normal` `Period` of the book's calendar, and an entry whose date lies in a range shared with an `Adjustment`, `Closing`, `Opening`, or `Historical` period must name its target explicitly in `effective_period` (a discriminator carried on the entry and on every intent; only `Adjusting`, `Closing`, `Elimination`, `Revision`, `Restatement`, and `Migration` classes may target a special period, and a `Normal` target is the default) so December 31 in period 12, adjustment period 13, and the closing period are three different periods with one civil date; the entry's class must be admissible for that period's state under Appendix C's matrix *and* the principal's capability must carry the required operation; `Locked` admits only case-bound restatement classes, case-bound `Closing` recloses, and reservation releases (`Voids`/`Expires`); `Closed` admits `Adjusting`, `Reclassification`, `Reversal`, and `Elimination` under the `post_closed` capability; `SoftClosed` admits everything `Open` admits except `Original` from non-controller principals (the soft close is "the accountants are closing; agents stop posting ordinary entries"). The read of `Period.state` at step 2 is a point-read witness (`WriteTxn::vertex_property`) validated by the substrate's first-committer-wins certifier at commit; a `PeriodControl` entry that commits between the plan's basis and the post's commit conflicts on that vertex, the post is refused, Folio re-reads the state, and the caller receives `PeriodStateChanged {was, now, closing_entry}` (`exit 6`). The plan certificate records the basis `CommitSeq` and the witness set, so "the plan that commits is the plan that was reviewed" is a checkable predicate, not a property of an isolation level. FA-INV-03 clause `nominal-zero` additionally requires that after the latest `Closing` entry of a fiscal year the nominal accounts' balances for that year fold to zero (§7.5).

This period-resolution law applies to entries whose registered scope is `Period`, including all monetary postings. They require an effective date and the applicable normal/special-period discriminator. A book-scoped control has no posting effective date or posting period; any policy applicability interval remains its own typed payload field. Its control-class authority and SoD law still apply at commit. Installing the first calendar and period definitions is book-scoped, so genesis neither fabricates a period nor exempts a monetary entry from period law. The scalar `effective_day` mirror is absent for book-scoped controls, matching `LeafEnvelope.effective_day: None`.

**One declared exception, outside the journal** (`fa-r8zg.39`). A scenario replays on scratch storage. Forked with `--periods open-for-scenario`, it takes entries in every period with a day on or after its start date that was soft-closed, closed or locked at the fork, as if that period were open. A `Future` period stays shut, and the rule changes nothing about what a kind of period admits: special periods keep their classes, and a month before the book's opening date takes migration entries only. The fork must name its start date and a document stating the assumption. The rule stands in the scenario's journaled body and in every listing. `fa scenario show`, every report read from the scenario, its diff and its certificate state it together with each period's recorded state, and `fa-verify` replays those states from the signed journal instead of trusting the producer. The journal's own periods do not change, and no restatement case can be rehearsed from such a scenario, so none of its entries can reach the journal. The default, `as-recorded`, keeps the period states of the fork.

### 7.4 Selectors

Native selectors in FrankenAccounting's GQL extension and in every CLI/MCP read: `AS KNOWN AT <instant|seq|HEAD>`, `FOR PERIOD <code>[..<code>]`, `EFFECTIVE AT <date>` / `EFFECTIVE BETWEEN <date> AND <date>`, `AT BRANCH <name>`, and the two restatement views `AS ORIGINALLY REPORTED` and `AS CURRENTLY STATED` (head). `AS ORIGINALLY REPORTED` pins known-at to the closure of the period's first **`StatementIssuance`** (§12.5) — the journaled fact that statements left the entity — and, absent any issuance, to the first `Lock` transition, never the first `Close`, because `Closed` admits audit adjustments by design and a diff against pre-audit numbers would compare to figures nobody ever issued. For a quarter, a year or another range of periods the coordinate is the first issuance that covers exactly those periods and, absent one, the first `Lock` of the last period; the issuance of one month never stands for the range (`fa-r8zg.35`). `AS ISSUED TO <audience>` selects a specific issuance. A fifth, `AS REPORTED IN <statement_certificate>`, pins exactly the closure a published statement used, so a regulator can reproduce a filed schedule byte-for-byte years later.

### 7.5 The close as a graph

A `CloseRun` is a control object for `(book, period)` with a checklist of `CloseTask`s (vertices) and `DEPENDS_ON` edges: reconcile every bank instrument, post accruals, run depreciation, revalue monetary balances, run allocations, match intercompany, generate eliminations, roll forward, produce statements, obtain attestations, lock. Each task names the Canon rule or procedure that performs it, its evidence requirement, its approver role, and its completion attestation; the run is itself a DAG whose readiness is computed by the substrate's cycle/topological procedures. **Every close is first rehearsed on a branch** (`fa close dry-run --period 2026-03` forks a draft, executes every automated task, produces the statements, and reports the diff against the prior period and against the live book) and then executed on trunk with the same certified plan; the rehearsal's certificate is attached to the live run. Year-end `Closing`-class entries are real, immutable entries generated by the `YearEndClose` rule and they are **incremental**: each run closes the *not-yet-closed* net of every nominal account for the fiscal year (the fold of nominal legs effective in the year minus prior `Closing` legs) to the account named by the chart's `closes_to` map — retained earnings for P&L accounts, AOCI for `OCI`-class accounts, fund balance per fund dimension — so an audit adjustment, revision, or restatement posted after a close is followed by a `reclose` task that emits only the delta (`Closing` is admissible in `Closed` under `close` and in `Locked` only inside an approved case; Appendix C). A close moves money: shares, hours and other quantities on income and expense accounts have no value in the book's currency, so they stay on their accounts, and the close names each such unit with its number of legs (`excluded_quantity_units`). Foreign money without a value is passed over only where the year also holds the entry's exact reversal, and is refused by name otherwise (`FA-REF-222`, §5.2). A close that leaves anything out is recorded with version 5 of its basis, which binds what was left out and which `fa-verify` recomputes; a year without such legs keeps the earlier versions (`fa-r8zg.32`). FA-INV-03 clause `nominal-zero`: after the latest `Closing` entry, Σ nominal balances in money for the year = 0 at that known-at (`fa verify close FY2026`). **No opening-balance entries are ever posted** except `Migration` (§8.6): a real account's opening balance is the fold `EFFECTIVE < FY.start`, bounded by a `RegisterCheckpoint` at each fiscal-year boundary, so there is nothing to double count. `rollforward.retained_earnings` is a certified computation **Stock versus flow is a property of the statement line, not of the selector**: `FOR PERIOD P` restricts *flow* lines (income statement, cash flow, activity buckets) to legs effective in `P`, while *stock* lines (balance sheet, trial-balance balances, agings) fold every leg effective on or before `P.end` (`EFFECTIVE ≤ end`), which is why no opening entries exist; and income-statement definitions carry `exclude_classes: [Closing]` so the close never erases the activity it closes while the balance-sheet fold includes the closing legs so retained earnings reflects the close (§12.1). — opening retained earnings + closing entries − distributions ± `PriorPeriodAdjustment` = closing retained earnings — tied to the `EquityRollForward` statement.

### 7.6 Accruals, reversals, recurring entries, cutoff

An `Adjusting` entry may declare `auto_reverse_on: DateDay`; the kernel then posts the paired `Reversal`-class entry as a *scheduled* control effect at the later of (a) the first `ExpirySweep` tick on or after that date and (b) the `OpenPeriod` transition of the period containing `auto_reverse_on` — in case (b) the reversal is minted inside the `OpenPeriod` control batch, so a scheduled reversal never meets a `Future` period and `fa period open --dry-run` lists what it will mint — under a schedule authorization bound by the original approved plan. The schedule records the original ProposalRef, deterministic reversal rule and date, authorized effect limits and execution-authority requirement; it does not embed a future reversal envelope in the original proposal. Execution resolves the committed original, rechecks current authority, period admissibility and cancellation lineage, then creates the exact reversal under that schedule. The original approval supplies historical authorization only for its bound effects. A scheduled reversal whose target is later reversed or replaced is cancelled by lineage via a journaled `ScheduleCancelled` control effect, so an accrual can never be reversed twice. A scheduled reversal that the journal does not hold is always visible with its reason: its period is not open, the book has no clock record that reaches its date, or the scheduler may not post it (`fa schedule list`, `fa triage`, `fa period open`). A soft close or close refuses while its period lacks one (FA-REF-216); `--accept-waiting <reason>` closes without them and seals the reason, their number and a digest of the set into the period control, so approvers of a planned close bind it, and a reversal that joins the set afterwards invalidates the plan. Recurring entries are a `RecurringSchedule` control object that mints proposals on schedule under a stripped `Cx` whose "today" is the tick's time evidence. Cutoff tests compare `document_date`, `effective_date`, and `recorded_at` per period boundary (Lantern §11.7).

### 7.7 Calendar arithmetic and time zones

`fa-time` implements civil dates, durations in days/months with explicit end-of-month policy (`PreserveDay`, `ClampToMonthEnd`, `LastDayStaysLast`), business-day calendars, and period generation; instants are UTC inputs admitted through TimeEvidence (§7.1a), with SubstrateMarker used only once live. The book's `time_zone_policy` governs how an instant on a document is converted to an effective civil date when a rule needs one (always explicit, always recorded on the entry as `effective_date_basis`).

### 7.8 Interim posture before valid-time contracts

Until the substrate's `ValidTimeContract` is live (Appendix H row R-VT), `effective_day` is an ordinary `Int` property; period membership, account and dimension effectivity, and relationship intervals are enforced by `fa-time`'s interval algebra in the posting kernel (same laws, same oracle). The substrate has no range indexes or range witnesses today (Appendix H R-IDX), so the posting transaction never scans — every validation is a point read on `Period`, `Account`, `DimensionValue`, a target `Entry`, or an identity-derived `vid` — and readers use the per-snapshot in-memory equality index on `effective_day`/`account_ref` where it exists; the §17 "balance read at watermark" gate assumes the tail is read through `delta_since` bounded by `max_tail_legs`, not through an index. The selectors of §7.4 are implemented by FrankenAccounting over those properties. When the contract lands, the same elements are migrated under the substrate's shadow-build/validate/activate pattern with a differential run of every §16 temporal test on both representations before the switch; the decision is a registered row, not a silent change.

---

## 8. Palimpsest: Amendments, Restatements, and Supersession (Bet A2, part 2)

A palimpsest is a manuscript scraped and written over, with the original still legible beneath. That is the exact property an accounting system needs and almost none has: the books as currently stated *and* the books as originally posted, both first-class, with the lineage between them a queryable object.

### 8.1 Entry classes

`entry_classes.toml` is the closed registry; every entry carries exactly one class, and the class determines admissibility (Appendix C), required supersession targets, required approvals, and which registers it touches.

| Class | Meaning | Supersession | Typical origin |
|---|---|---|---|
| `Original` | An ordinary posting of a new fact | none | Intent, rule |
| `Pending` | Two-phase reservation (§5.4) | none | Intent, rule |
| `Resolution` | Posts/voids/expires a pending entry | `RESOLVES` exactly one `Pending` | Intent, sweep |
| `Reversal` | Exact negation of one target entry, same or later period | `SUPERSEDES {Reverses}` one target | Intent, auto-reverse schedule |
| `Replacement` | The corrected entry in a reversal+replacement pair | `SUPERSEDES {Replaces}` one target, must be paired with its `Reversal` in the same batch | Intent |
| `Reclassification` | Moves amounts between accounts/dimensions with no P&L effect beyond classification | `SUPERSEDES {Reclassifies}` ≥ 1 target legs | Intent, rule |
| `Adjusting` | Accruals, deferrals, estimates, period-end adjustments | optional | Rule, close |
| `Closing` | Year-end close of nominal accounts | none | `YearEndClose` rule |
| `Allocation` | Distribution under an allocation law | none; records law and basis | Rule |
| `Revaluation` | FX remeasurement/translation under an FX law | none; records law and rate documents | Rule |
| `Elimination` | Intercompany/consolidation elimination in a consolidation book | references the `INTERCOMPANY_WITH` pair | Rule |
| `Migration` | Opening balances and legacy history import | none; `migrated_from` provenance | Bulk load |
| `Revision` | Immaterial prior-period correction ("little r") | `SUPERSEDES {Revises}`; inside a `RestatementCase` of kind `Revision` | Case |
| `Restatement` | Material prior-period correction ("Big R", ASC 250 / IAS 8) | `SUPERSEDES {Restates}`; inside an approved `RestatementCase` | Case, dual control |
| `PriorPeriodAdjustment` | Adjustment to opening retained earnings for a prior-period error, posted in the current open period with `relates_to` naming the error period | inside a case | Case |
| `PeriodControl` / `SchemaControl` / `PolicyControl` | State-machine transitions, chart and registry changes | none | Controller |

`entry_classes.toml` and `admissibility.toml` jointly declare each supported `ControlPayload` discriminant's permitted entry class, arity, scope (`Book` or named `Period`), required capability and SoD row. `PeriodTransition → PeriodControl` is period-scoped; `SchemaChange → SchemaControl` and `PolicyActivation → PolicyControl` are book-scoped; `ReservationRelease → Resolution` follows the pending-release rules. Lifecycle, time, sweep-cursor, schedule-cancellation, capability, hold, erasure and migration controls each require their own explicit registered mapping and authority row. Until a row and its checker exist, that control behavior is an explicitly unsupported capability and is refused. G0 checks complete supported/unsupported classification; a gate requiring one of these behaviors cannot pass while its row/checker is absent. A generic control tag never bypasses authorization or inherits an unrelated schema-change permission.

### 8.2 Supersession lineage and netting

`SUPERSEDES` edges form a DAG rooted at original entries (FA-INV-08: acyclic; every target exists; a `Reversal` negates exactly; a `Replacement` is paired, and changes the date, the period, a leg or a settled item of its target). Two derived views are maintained as registers: **as currently stated** (every entry, with superseded entries still present because their reversals net them out — the ledger never hides anything) and **as originally posted at known-at *t*** (the fold of entries recorded ≤ *t*). The **net effect** of a lineage chain is a computed object (`fa explain lineage <entry>`) listing original, reversals, replacements, and the net legs; a chain whose net is zero is a "fully reversed" fact and is reported as such. Reason codes are a registered vocabulary (`reason_codes.toml`: `DataEntryError`, `WrongAccount`, `WrongPeriod`, `WrongAmount`, `Duplicate`, `EstimateChange`, `PolicyChange`, `Fraud`, `AuditAdjustment`, `RegulatoryDirective`, `Other(text)`), so the reasons for corrections are themselves analyzable (Lantern §11.7 reports reversal-pattern anomalies by preparer and reason). `supersession_kinds.toml` fixes each kind's **netting law** (FA-INV-08 clause `net-law`): `Reverses` = exact negation of every target leg (side swap preserving native mantissas, original base valuations, law/rate/basis provenance and recorded residual assignment; never revaluation at the reversal date); `Replaces` = paired with its reversal, net = the replacement; `Reclassifies` = partial negation of the named target legs by amount plus new legs; `Restates` / `Revises` / `Corrects` = **delta** (the target stays in force; net = target + delta); `Resolves` = §5.4. An entry is the target of at most one full `Reverses` (clause `reversed-once`). Uniqueness is by identity, not by review: `vid(Reversal) = H("fa:vid:reversal:v1" ‖ target_vid)` and `vid(Replacement) = H("fa:vid:replacement:v1" ‖ target_vid)`, so two independently keyed reversals of one original collide as an `AlreadyLive` point conflict (exit `6`, citing the existing reversal) regardless of idempotency keys; reversing a reversal is explicit (`Reverses` whose target is the reversal; its own derived vid), nets to the original, and is flagged in `fa explain lineage`. Immaterial errors corrected in the current period without a case are `Adjusting` entries with `reason_code: PriorPeriodError { relates_to: PeriodRef }` so the summary of uncorrected and corrected misstatements (§11.12) can aggregate them.

`Reverse` admits only target classes with a registered exact posted-leg and application-effect negation law. A `Pending` target is refused with `VoidReserve`; an already resolved hold is handled according to its resolution outcome. Reversing `Resolution(Posts)` reverses its posted and application effects only and does not recreate the original pending reservation. `Resolution(Voids|Expires)` and zero-leg lifecycle/schema/policy/time controls are not side-swapped; the refusal names their registered corrective transition where one exists. The exhaustive target-class table must explicitly admit or refuse every class, including reversal-of-reversal; a catch-all side-swap is prohibited. A `Migration` target is admitted where its run makes it count (§8.6).

### 8.3 Restatement cases

The `Approved` case transition names the exact ordered effect manifest and the approvals validating it, but is not itself a member of the manifest it approves. Its manifest binds the existing immutable case body; the later `Posted` transition names the resulting committed EntryRefs. `IN_CASE` edges are projections of this authenticated membership, not independent assertions. A bundle asserting case-based admissibility includes the case body, approval transition, ordered manifest, member proposals and approvals needed to verify membership and the applicable SoD row. It cannot infer case approval solely from a graph edge or a case's current status.

A `RestatementCase {kind: Revision|Restatement|PriorPeriodAdjustment|PolicyChangeRetrospective, periods_affected[], disclosure: Document, authority: approvals[], status}` is the control object that makes a material correction legal in a `Locked` period. Its life cycle is `Proposed → Determined (for `Restatement`: the non-reliance determination, its date and authority — the Item 4.02 Form 8-K clock starts here, so the date is a journaled fact rather than a later reconstruction) → Rehearsed (on a branch or scratch book, with the as-reported-vs-as-restated diff certificate attached) → Approved (dual control, by principals with `restate` capability, neither of whom prepared any entry in the case) → Posted (the case's entries commit in one batch) → Disclosed (the disclosure document is attested) → Closed`. The **restatement diff certificate** is a certified computation of every affected statement line as originally reported, as restated, and the delta, with the lineage of every contributing entry — the document a company's audit committee, its auditor, and the SEC comment-letter process all need, generated rather than assembled; it also emits the opening statement of financial position at the start of the earliest comparative (IAS 1.40A's third balance sheet) and the ASC 250-10-50-7 line-item table. Retrospective application of a policy change (new revenue-recognition policy applied to comparatives) is the same machinery with `kind: PolicyChangeRetrospective` and the policy versions named.

### 8.4 Admissibility

Appendix C is the normative matrix of `Period.state × EntryClass → {Admit, AdmitWith(capability, approvals), Refuse}`. Two rules are universal: an `Original` entry is never admissible in `Closed` or `Locked`; a `Restatement` is only admissible inside an `Approved` case. The matrix is a registry (`admissibility.toml`) with a generated exhaustive test, so a new class or state cannot be added without a decision for every cell.

### 8.5 Erasure, legal holds, and retention

Amounts, accounts, dates, units, and lineage are never erased. Personal data can appear in `Party` overflow maps, `Document` bytes, and the free-text and identifier fields of entries — descriptions, leg memos, tags, external ids, `migrated_from.source_entered_by/approved_by`, `Event.attributes` — so those fields are typed **`Erasable<T>`** in Appendix A. The selected parent-digest contract covers the complete canonical encrypted field wire, including public context, nonce and ciphertext. Key destruction preserves that parent identity only while the exact immutable wire remains retained; resealing or content-key rotation produces a different representation and cannot silently replace a committed field. If a later retention or erasure policy removes ciphertext, the registered tombstone/commitment and `ReplayCompleteness` rules must state what remains verifiable: a surviving digest does not permit byte replay of missing bytes. A field that concerns no party is stored under the book key and is not erasable. Subject keys are per `Party`; erasing a party therefore requires reaching every copy of its data and every recoverable key path. A legal hold and an erasure are both control records whose plans read each other's state as a witness, so the race is a typed conflict, never a silent loss; a lawful erasure request is an `ErasureCut` control entry under the substrate's erasure-tombstone mechanism, with attributable downgrade to `Redacted` for certificates whose plaintext closure is no longer available. That mechanism is not live (Appendix H R-ERASE): until it lands, `ErasureCut` is a feature-flagged absence refused with the row cited — an append-only store cannot crypto-erase without the engine's GC cooperation, and a FrankenAccounting-level "tombstone" that left the protected plaintext reachable would be a prohibited shortcut. A `LegalHold {scope, authority, issued_by}` control entry pins every object in scope against erasure, GC, and retention expiry until released by an authorized principal; holds are visible to the auditor profile and their release is journaled. Retention floors are registered `Policy` objects subject to the applicable authority and hold; the substrate's retention tiers enforce them.

**Sealing, retry, and surviving commitments.** Idempotency is a protocol requirement, not a reason to invent a deterministic encryption mode. The initial admitted direction uses the foundation's registered randomized AEAD profile and retains one canonical prepared proposal for exact retry, with preparation durability and authorization explicitly specified. A newly supplied plaintext request may be compared with the recorded logical request only while the necessary secrets exist and the caller is authorized; after erasure, authorized outcome lookup and exact prepared-request replay remain distinct from a new semantic comparison, which must refuse if it requires destroyed secrets. A matching idempotency key never makes different content equivalent. These requirements do not admit an unfinished preparation protocol or make key rotation/erasure live before Appendix H allows them.

After authorization and identity lookup, exact equality of the validated canonical prepared request is checked before any key-requiring semantic comparison. If the requests differ, an admitted semantic retry path compares fallible, typed plaintext transcripts only within the authorized secret-handling boundary. It must propagate encoding errors and must not manufacture comparison ciphertext by resealing multiple values under a fixed nonce, emit reusable plaintext-derived fingerprints, or accept changed content solely on key identity. Equality responses can themselves test guesses; the comparison authority and observable results belong in the threat model even with randomized sealing.

Before admitting any erasable field, its versioned profile must define and authenticate the subject, type, field role, and key-epoch context on which the consumer relies, and reconcile the field commitment with the exact parent-digest transcript. A parent that authenticates ciphertext does not by itself supply every standalone-field context guarantee. The threat model inventories all surviving public values derived from private input, including intent identifiers and provenance digests: an unkeyed hash of a low-entropy private request can preserve a guessing oracle after encryption keys are destroyed. Deterministic tags additionally expose equality and permit candidate matching when the observer has a sealing oracle under the same key; secret salt alone does not remove that condition. No custom KDF-plus-AEAD composition inherits a SIV security claim by its name, and finite-width nonce derivation is not a guarantee of impossible collisions. Admission requires explicit threat boundaries and replay, changed-content, context-substitution, rotation, and post-erasure vectors; those checks do not substitute for review of a new cryptographic construction. Until that contract and its checker exist, the corresponding privacy/retry capability is refused rather than advertised as enforced.

### 8.6 Migration from legacy systems

A migration is a `Migration`-class batch with: the legacy trial balance as a `Document`, opening balances posted into the `Opening` period, optional legacy journal detail imported as `Migration` entries whose `effective_date` is the legacy effective date and whose `migrated_from` carries the legacy journal id, entered-by, entered-at, and approved-by fields (the AICPA ADS columns map one-to-one), and a `MigrationAttestation` by the principal responsible that the imported detail folds to the legacy trial balance (the kernel computes and the attestation signs the digest). Legacy "as known at" is lost by definition and the book says so: `AS KNOWN AT` any instant before the migration returns `BeforeBookGenesis`, never a reconstruction. **No double counting** (FA-INV-07 clause `migration-disjoint`): the opening-balance entry is effective on `opening_date`, the first day of a fiscal year, in that year's `Opening` period (`[FY start, FY start + 1)`); imported detail is admitted only into `Historical` periods inside an open `MigrationRun` and only in one of three declared modes — `OpeningOnly`, `PeriodBalances(periods[])` (one entry per elapsed period tied to that period's legacy trial balance; the mid-year go-live case), or `FullDetail` (legacy journal entries as detail, each in a `Historical` period at its legacy date; the run declares a contiguous run of `Historical` periods ending at the book's opening date with each period's trial balance as of its end, plus `detail_base`, the trial balance at the start of the first declared period, empty for an import from legacy inception). Fold inclusion is decided once by the migration predicate that every fold applies. A finalized `PeriodBalances` run's entries, opening and per-period alike, count in trunk folds, and its `Finalize` ties out cumulatively: the opening entries to the opening trial balance, and the opening plus every elapsed period through `p` to `p`'s trial balance. A `FullDetail` run's `Finalize` ties one cumulative chain, `detail_base` plus the detail through `p` to each `p`'s trial balance. The chain walks the fiscal calendar's period order (each year's `Opening`, `P01`…`P12`, adjustment periods, then `Closing`), so detail in the special periods between declared periods, such as a legacy year-end close, is folded without those periods being declared. A declared `Normal` period's trial balance is pre-closing. Unless the run declares its detail the sole source of the opening balances, its opening entries tie to the opening trial balance, which must equal the chain at the run's opening date (the fiscal-year start). Its opening entries count, and a detail entry counts iff it is dated on or after the run's opening date: earlier detail is summarized by the opening entry and stays journaled for drill-down and lineage, so it is never counted twice. With `sole_opening_source`, the run holds no opening-balance entry, no opening trial balance and no `detail_base`, and every detail entry counts. The book's opening date only bounds the declared periods. The `MigrationAttestation` names the mode and the per-period tie-out digests. **Staging is in the same engine and invisible until activation**: a `MigrationRun` in state `Open` makes its `Historical` periods — and every entry committed into them — invisible to ordinary coordinates and excluded from registers through the same visibility conjunct expiry uses (visible iff the run is `Finalized`); chunks commit durably as they arrive, a failed or invalid final chunk moves the run to `Abandoned` (its entries stay journaled and permanently invisible; nothing is deleted), a retry is a new run whose entry vids include the run id, and `Finalize` is one control record that atomically activates the whole run after the tie-out attestation verifies. **Open items** (ruling 3733): a migrated leg is an open item exactly when the migration predicate selects its entry (its run `Finalized`, the entry counting), so a settlement against a staged or abandoned run's leg, or against legacy detail the opening entry summarizes, is refused `SETTLE_TARGET` with the run's state read as a point witness; an opening receivable meant to be cleared invoice by invoice is imported as one opening leg per open invoice, which is the importer's shape and needs nothing more of the kernel. **Interim posture (Appendix H R-BR):** a `Migration` chunk carries no `settles`; legacy applications inside a run are refused `SETTLE_SHAPE`, and each legacy open item is imported net of its legacy applications until a staged branch (or fa-omi's staged applications) can carry them with open amounts proven equal to the fold.

**Values in the book's own currency (fa-r8zg.32).** A chunk in another currency takes its value like any entry, under `SpotClose` from a retained rate of its own effective date: a hand-written chunk names it in its intent's `fx`, a package import names one rate per currency and date in the import's `fx`, and every later reading of the package computes the values again. A chunk that also moves shares or another quantity takes the rate for its money in the same way, and the quantity carries no value (§5.2, fa-grdf). An import may also state no rate, because old systems often keep none and the history must not be lost for it. The person is warned while the run is open; once it is finalized, every report in the book's own currency that covers such an entry is refused (`FA-REF-222`), `fa triage` and `fa verify fx-conversion` name it, and reports in its own currency stand. An entry of a finalized import gets its value as a correction: `fa replace` records it again on a day of an open month, with the rate of that day. An income or expense entry of an imported year that ended before the opening date has no open month in its own year, and an entry in a `Closing` period is not reversed at all; there the remedy is an import into a new book.

**Correcting an imported entry (fa-ir9f).** Once its run is `Finalized`, an imported entry is corrected like any posted entry (§8.2): by its exact `Reversal`, by a `Replacement` paired with that reversal, or by a `Reclassification`. Its own period is `Locked`, so the correction is dated in a later open period, and the refusal of any other day names the first open one. The kernel reads the run's state inside the transaction that corrects the entry. An imported entry that counts nowhere leaves nothing to correct, and the refusal says why: its run is still open, its run was abandoned, or it is legacy detail from before the run's opening date, whose amounts the opening entries carry. One entry that counts is not reversed: an entry imported into a `Closing` period. An import keeps no class of the old books, so nobody can say whether that entry closed the year or adjusted it, and an income statement, which leaves out the one and counts the other, could not place its reversal; the difference is posted as an entry of its own. A correction of income or expense in foreign money without its value stays in the fiscal year of the entry it corrects, because the close of a year reads such an entry only together with its exact opposite (`FA-REF-222`): the refusal names no day of another year.

---

## 9. Docket: Evidence, Provenance, and Custody (Bet A3, part 1)

### 9.1 Documents

A `Document` is a content-addressed object: `{oid (BLAKE3 of canonical bytes through the substrate's keyed ObjectId), kind: {Invoice, Bill, Receipt, Contract, BankStatement, Check(image), WireConfirmation, Remittance, PurchaseOrder, ReceivingReport, Rate, Confirmation, Representation, BoardMinutes, CourtOrder, Memo, Email, Spreadsheet, Image, Disclosure, Workpaper, Other}, mime, size, storage: Inline{object} | External{locator, fetch_proof}, parsed: Option<ParsedProjection>, redaction: Option<RedactionContractRef>, retrieved_by, retrieved_at (recorded), custody: ImportReceiptRef}`. Inline storage puts the bytes in the book's commit stream (erasure-coded, encrypted, deduplicated by digest); every document also carries a **public commitment** `doc_commit = BLAKE3("fa:doc:v1" ‖ kind ‖ length ‖ chunk_root)` where `chunk_root` is the root of a Merkle tree over fixed 4 KiB chunks of the canonical bytes — the substrate's keyed `ObjectId` needs `K_oid` and is only a locator, so every evidence list, bundle, receipt (`ImportReceipt.digest_at_receipt = doc_commit`), and certificate references `doc_commit`, which a verifier recomputes from the bytes alone, and a redacted production discloses a subset of chunks with their proofs (sub-chunk redaction is labeled `disclosure_only`, never `proven`); external storage records a locator and a `fetch_proof` (the digest observed at import plus the import receipt), and a later fetch that does not match the digest is a finding, not a silent substitution. Parsing (a `camt.053` statement into `BankLine`s; an invoice PDF's extracted fields) is a derived projection with its parser version recorded; the bytes are the evidence, the projection is a convenience. Bulk evidence (a year of statements) is bounded per document and per book by registry rows and reported in the byte-economy metrics.

### 9.2 The provenance closure of an entry

The closure is the set an outsider needs to verify "why": the entry's evidence documents (`EVIDENCED_BY`), its REA event and the rule version that derived it (`DERIVED_FROM`, `GENERATED_BY`, with the rule's inputs digest), its principal and session, its approvals, every rate or basis document its arithmetic consumed, the allocation driver tables, and — for a resolution, reversal, or restatement — the target entries. FA-INV-05: every committed entry's closure is strongly retained for the retention floor and is enumerable by `fa explain evidence <entry>`; an entry whose `origin` names an unregistered source is unencodable. **Evidence minimums are a registry, not a vacuous check** (`evidence_policy.toml`; FA-INV-05 clause `evidence-minimum`): an `Intent`-origin `Original`, `Adjusting`, or `Reclassification` entry requires at least one document of an admissible kind for its rule family *or* an explicit `ManualAssertion` attestation by the preparer carrying a registered reason code ("no document exists because …"); an exchange rate is no such document, because it shows what money was worth and not that anything happened, so it meets only the minimum of a class that names it (`Revaluation`); a `Rule`-origin entry inherits its event's evidence, and an event with no document is refused; control classes require their control record and nothing else; a draft may hold intents with missing evidence in state `NeedsEvidence`, but promotion refuses them. **External documents retain bytes by default**: `External` storage keeps a canonical inline copy at the retention floor and the locator is a convenience; a book may declare `external_evidence_policy = ByReferenceOnly(accepted_by: principal)` as an explicit, attested weakening that downgrades every dependent certificate's completeness grade to `VerifiableIfArtifactsSupplied`, and a fetch whose bytes no longer match `doc_commit` is a finding. **Evidence attached after commit is a new object**: `AttachEvidence` creates an immutable `SupplementalEvidence { entry_ref, documents, role, attached_by, recorded_seq }`; the entry's original list is unchanged, `fa explain evidence` shows both with their sequences, and a certificate names which closure it used (original-only or original-plus-supplements as of its known-at). The closure's digest is part of the entry's certificate, so an agent can hand a reviewer one hash that covers the entry and everything it rests on.

### 9.3 Chain of custody

An `ImportReceipt {source: {Upload(principal), Connector(name, version), Email(message_id), Scan(device)}, received_at (recorded), digest_at_receipt, transformations[]}` is created for every document the book ingests, before any parsing; the chain from receipt through every derived projection is edges with versions. Every document carries a **provenance grade** derived from its receipt chain — `ThirdPartySigned`, `Connector(transcript)`, `HumanUpload`, `AgentUpload`, `Generated` — shown by `fa explain evidence`, in bundles, and to Lantern. An entry whose only evidence is `AgentUpload` or `Generated` is **self-sourced**: the Agent profile may commit it only on a draft, promotion requires an approver's `Reviewed { against }` attestation on each such document, and `jet.self_sourced_evidence` runs on every draft before promotion. Parsed text projections served to agents are marked `untrusted_content` so an instruction embedded in an invoice cannot pass as a command. Productions to third parties (a litigation production, a regulator's request) are `Bundle`s (§13.2) whose manifest records what was produced, under which capability, with which redactions, and the recipient's acknowledgment attestation if returned.

### 9.4 Attestations

An `Attestation {claim, subject_refs[], principal_ref, signature: {scheme, key_id, bytes}, signed_digest, evidence_refs[], recorded_at}` is a signed statement about objects: a preparer's "I prepared this", a reviewer's "I reviewed this against the invoice", a controller's "this reconciliation is complete", an external auditor's "we have examined these bundles", a bank's confirmation. The **balance assertion** (from plain-text accounting, upgraded) is an attestation whose claim is `ClosingBalance { account, entity, balance, as_of_effective, evaluated_known_at, fold_digest }` with the evidence (a bank statement) attached: the account's debits minus credits through the end of a day, over every period, which is the net `fa tb --period` shows for the period's last day and the figure a bank statement prints. `RegisterEquals { cell_key, amount, as_of_effective, evaluated_known_at, fold_digest }` is the narrower claim about what one period moved one register cell by (`fa assert-balance --activity`). Either binds its coordinate and the fold digest at the sequence where it was evaluated, so the attestation itself is immutable and can never become false. Drift is a separate, head-following **reconciliation monitor**: the kernel re-evaluates every live assertion's cell at head after each commit touching it and emits a `BalanceAssertionDrift` finding citing the attestation and the entries recorded since — a later entry into an attested period is admissible (the books are the books) but never silent. `Instrument.reconciled_through` is additionally a **soft lock**: a leg on the mirrored account with `effective_date ≤ reconciled_through` requires the `reconcile` capability and emits a finding citing the attestation, so an agent cannot wander into a reconciled month by accident. Signature schemes are the substrate's authenticated-type profiles; external signatures (an auditor's PKI certificate) are stored as documents with the verification record.

### 9.5 Bank statements and external records

`fa-formats` parses ISO 20022 `camt.053`/`camt.052`, BAI2, OFX/QFX, MT940, and declared CSV layouts into `BankLine {instrument_ref, booking_date, value_date, amount, counterparty, reference, statement_oid, line_ordinal, line_digest}` vertices under `PARSED_FROM` edges to the statement document. Statement sequence continuity (opening balance equals prior closing; statement numbers contiguous) is checked at import and gaps are findings. Lines match legs (§5.7); unmatched lines are the raw material of the bank-reconciliation procedure and of the kiting and lapping detectors.

### 9.6 Redaction contracts, retention, holds

A `RedactionContract` on a document class declares which fields or byte ranges are privileged and under which capability they are visible; the substrate's redaction (§12.6 there) hides the bytes while the document's digest, size, kind, and its evidentiary edges remain visible, and the proof that a redacted document is the one an entry cites still verifies (the digest is over the unredacted canonical bytes; the redacted projection carries a redaction proof). Until that lands (Appendix H R-RED), privileged document *bytes* are stored in a separate `PrivilegedDocument` vertex class whose reads require the `privileged` caveat, evaluated by Steward before query construction — never as a result filter. Amounts, dates, and accounts are never redactable. Retention and legal holds are §8.5.

### 9.7 Who read what

Every read under an `Auditor`, `Regulator`, `Investigator`, or `Production` capability (§14.4) records an `AccessEvent {capability_ref, principal_ref, snapshot_seq, query_digest, objects_touched_digest, recorded_at}` in the system graph — durably, as one maintenance-class publication committed *before* the first protected byte leaves the daemon (a crash before that commit means nothing escaped; a crash after it over-records, which is labeled and acceptable; a cancelled stream is recorded as `partial`), priced as its own Appendix G row rather than hidden inside a "zero-write" read class, with reads of the access log itself recorded once per query rather than per row — complete for the external profiles, for every read of a `Document` under a redaction contract or of a `Finding`, and for every read by a principal who writes in the same session; sampled only for register and statement reads by internal profiles, because "who looked at this before it changed" must always be answerable. The access log is itself an append-only, queryable graph (`MATCH (a:AccessEvent)-[:READ]->(d:Document {kind: 'Contract'}) WHERE a.recorded_at > $t RETURN a.principal`), which is what a privilege-log or a regulator's own audit of the examination needs.

---

## 10. Canon: Posting Rules and Typed Intents (Bet A6, part 1)

### 10.1 Why a rules language

Every serious ledger has one: SAP's account determination, Oracle's subledger accounting rules, Formance's Numscript, Beancount's plugins, the thousand-line stored procedures that generate entries in a bank's core. They are where the accounting policy actually lives, and they are uniformly unversioned, side-effecting, untestable in isolation, and invisible to the auditor. Canon makes the rule a first-class, content-addressed, deterministic, *total* object: a rule version is a `RuleVersion` vertex; an entry records which version derived it from which event; re-evaluating the version over the event reproduces the entry byte-for-byte; and a rule that could not be evaluated (a missing rate, an unknown account) fails closed with a typed error instead of posting a guess.

### 10.2 Typed intents

An **intent** is the agent-facing unit of work: a typed, validated request whose dry-run plan is deterministic and whose commit is idempotent. `intents.toml` registers each intent's schema, required capability, admissible entry classes, and which Canon rule family it invokes. The 1.0 catalog (normative fields in Appendix B):

| Intent | What it does | Rule family |
|---|---|---|
| `PostEntry` | Post explicit legs (the escape hatch; everything below could be expressed as it) | none |
| `PostBatch` | Atomic list of intents | none |
| `RecordEvent` | Record an REA event and let the book's rules derive entries | event → entries |
| `RecordInvoice` / `RecordBill` | AR/AP originals with tax and dimension handling | sales/purchase |
| `ApplyPayment` / `ApplyReceipt` | Settlement against open items (`settles`) | application |
| `Reserve` / `PostReserve` / `VoidReserve` | Two-phase (§5.4) | two-phase |
| `Accrue` / `Defer` (with `auto_reverse_on`) | Adjusting entries | adjusting |
| `Reclass` | Move amounts between accounts/dimensions | reclassification |
| `Reverse` / `Replace` | Reversal; reversal+replacement pair | supersession |
| `Allocate` | Distribute under an allocation law with a driver table | allocation |
| `Revalue` / `Translate` | FX period-end (§12.4) | revaluation |
| `Depreciate` / `Amortize` | Fixed-asset and intangible schedules; an asset from other books names the credit of its own entry that holds what they had recognized, and only the rest is recognized here | schedules |
| `MatchBank` / `ConfirmMatch` / `AssertBalance` | Reconciliation (§5.7, §9.4) | reconciliation |
| `OpenAccount` / `CloseAccount` / `PromoteToSummary` / `ImportChart` | Chart control | schema control |
| `OpenPeriod` / `SoftClose` / `ClosePeriod` / `LockPeriod` / `ReopenPeriod` | Period control (§7.3) | period control |
| `RunClose` (dry-run / execute) | Close orchestration (§7.5) | close |
| `OpenRestatementCase` / `RehearseCase` / `ApproveCase` / `PostCase` / `DiscloseCase` | §8.3 | case |
| `AttachEvidence` / `Attest` / `ImportDocument` | Docket | evidence |
| `Migrate` | §8.6 | migration |
| `IssueCapability` / `Revoke` / `LegalHold` / `ReleaseHold` / `ErasureCut` | Steward (§14) | governance |
| `ForkDraft` / `PromoteDraft` / `DiscardDraft` / `ForkScenario` / `DiffBranches` | A6 (§15.2) | branches |

Every intent returns the same envelope: `{outcome, entry_refs[], plan_certificate, register_deltas[], warnings[], next_actions[]}`. Every intent accepts `dry_run: true` and returns the plan without committing; intents whose class is irreversible-in-practice (`LockPeriod`, `PostCase`, `ErasureCut`, `Migrate`) *require* a prior dry-run certificate to be presented (`confirm_plan: <certificate_id>`) so an agent cannot lock a period with one call it never previewed.

### 10.3 The rule language

Canon is a small, statically typed, total, pure language whose programs map a typed event (plus explicitly declared inputs: rates, tables, the effective date, the chart at that date) to a list of candidate legs. Its design rules: no loops except folds over declared inputs whose bound is the input's length (so lot relief and allocation over *n* targets are total without a static constant); no recursion; no I/O; no clock; no entropy; no string-to-number parsing at runtime (parsing is a declared input transformation with a parser version); every arithmetic operation names its rounding law or inherits the unit's default; every account reference is by code resolved at the entry's effective date; pattern-matching over event kinds is exhaustive. A sketch:

```text
rule sales_invoice v7 for event Sale {
  inputs { tax_table: TaxTable@oid, revenue_map: AccountMap@oid }
  let gross = event.lines.sum(l => l.quantity * l.unit_price round HalfEven)
  let tax   = tax_table.apply(event.jurisdiction, event.lines) round TaxAuthority(US-CA)
  debit  "1200-AR"                      gross + tax   dims { customer = event.party }
  credit revenue_map[event.product_class] gross        dims { product = event.product }
  credit "2300-SalesTaxPayable"          tax           dims { jurisdiction = event.jurisdiction }
  effective event.invoice_date
  evidence event.documents
}
```

The compiler produces a content-addressed typed IR (`RuleVersion.ir_oid`), type-checks units (a `USD` amount cannot be added to a `JPY` amount; a quantity times a price yields the price's unit), proves totality by construction, and records the rule's static dependency set (which accounts, tables, laws, and units it may reference) so a chart change that removes an account a live rule references is refused with the rule's name. The IR's compile target is the substrate's deterministic UDF VM (Appendix H row R-VM); the interim evaluator is a tree-walking interpreter over the same IR under a stripped `Cx`, with the IR frozen so compiled and interpreted execution are differentially tested on every rule's golden corpus. Rules are versioned by content and *activated* by a `PolicyControl` entry naming the version and its effective date range; the same event evaluated under two active books (US GAAP and tax) may bind different rule versions (§12.2).

A rule is taken out of force the same way, by a withdrawal from a date. On any day, the change recorded last among those effective by then decides. A change from day F therefore takes back the name's changes from F on that were recorded before it, which is how a date typed wrong is corrected; the entries stay in the journal, and only the derived timeline follows. The plan of such a change lists what it takes back, and its two approvals bind that list. An activation that produced something is cut short by a later-dated change and never erased: the timeline goes on saying when the version began, and the timeline known when the entry was recorded says that it covered the entry's day. An entry rests on the activations that covered its day at any time since it was recorded. A change is refused when it would take back the last of them while the entry still stands, unless the change itself keeps the version in force on that day; a recorded run that produced no entry counts like one. The refusal names the entry or event and, where there is one, the first day the change can take effect from. The reversal of an entry is undone as long as one of those activations is on the timeline; when all have been taken back, the entry stays reversed and its event is derived again. An activation must find its accounts open and its unit versions in use on every day it covers, because an account closes, and a unit gets a new version, once no rule names it from then on. `fa verify rules` rebuilds every timeline from the recorded changes (FA-INV-04).

A rule's text names no legal entity. In a book that declares several, the entry posts for the one its event names, on every leg, and the kernel's reproduction check reads that entity from the recorded event too; an event that names none, or more than one, is refused before anything posts. One rule therefore serves every company of the book. An event between two of its companies is not a rule's work: it is posted as an entry whose legs name their entities (§12.3).

### 10.4 Dry-run semantics

A dry run executes steps 1–6 of §5.1 on a pinned snapshot and returns the plan: candidate legs with resolved accounts and dimensions, per-unit and base totals, the period decision with the matrix cell cited, the SoD decision, escrow rights required and available, the evidence closure heads, register deltas at head, warnings (a round amount, an unusual account for this rule, an effective date in a soft-closed period, `PossibleDuplicate` when an entry with equal legs, amount, party, and date within *k* days exists — cited, and a refusal under the Agent profile unless `--allow-duplicate <reason>`; a person's direct post prints the same warning and goes on, except that it needs the reason too when the entries name a party and only one of them has a document number or came from an external feed, or one declares that its document has none; the reason is stored in the entry, sealed like its description (§8.5); a batch is checked member by member, also against its own earlier members and the draft it joins, one refusal names every member that needs a reason, and each of them states its own; a review is checked when it is sealed and again when it is posted; a manual assertion is journaled, so whoever records one gives the reason first, as the posting that it supports would ask; an entry that its source determines whole, such as a batch of an external feed or what a posting rule derives, has no room for a reason and is only pointed out; the charge, impairment or disposal of an asset is not compared when it is posted, because its schedule admits it once; an entry that the same batch or draft reverses is not compared; a dry run warns, but it refuses an Agent that may commit its plans itself, such as an MCP Preparer, because the plan is fixed once it is made; committing a saved plan repeats the warning; when a posting has overtaken that Agent's plan and looks like it, `PlanInvalidated` carries this refusal in place of the fresh plan; and a poster who may not read the whole book is told that nothing was compared — and `CutoffDrift` when `effective_date` and `document_date` straddle a period boundary or differ by more than `cutoff_tolerance_days`), and a plan certificate pinning the snapshot, rule versions, laws, and registry epochs. Committing with `confirm_plan` re-validates the witnesses; if anything the plan depended on changed, the commit is refused with `PlanInvalidated {changed: [...]}` and a fresh plan, never silently re-planned.

### 10.5 Rule testing

Every rule version ships a golden corpus (`rules/<name>/golden/*.toml`: event → expected legs) and property tests the compiler generates for free: every output of every rule satisfies the balance law (it must, by construction — the compiler refuses a rule whose debit and credit expressions cannot be proven equal per unit, and emits a native residual leg only where the rule names its account and law and proves the exact pre-rounding balance premise and the bound derived from the law's relevant rounding operations. Half-family operations use the sum of half-ulp bounds; directed and coarser-quantum operations use their registered bounds (§6.2). Base-valuation residuals use §5.2's recorded absorption. No residual may absorb a difference in exact pre-rounding values), every output is in the rule's declared account set, and evaluation is byte-deterministic across platforms. Rule changes are reviewed as diffs of IR and of golden outputs.

### 10.6 Agents authoring rules

Rules are data an agent may propose (`fa rule propose --file`), test on a draft against historical events (`fa rule backtest --rule x@v8 --events 2025-Q1 --compare x@v7`, which reports every entry that would differ), and submit for activation under the `rule_change` capability with dual control. An activated rule's provenance names the proposing agent's program, model, and session, so "which model wrote the revenue rule that caused the restatement" is a query the system answers.

---

## 11. Lantern: Forensic and Audit Analytics (Bet A4)

### 11.1 Procedures are registered, deterministic, certified computations

`procedures.toml` registers every analytic: its id, inputs (coordinate, scope predicate, parameters with defaults), the claim class of its output (`statistical` for every score and threshold test; `invariant`-derived only for exact reconciliations), its assumptions, its CGSE tie-break policy for rankings, its complexity bound (witness-locked in CI), and its evidence row (`FA-EVID-*`). A procedure runs under a stripped `Cx` over a pinned snapshot and emits `Finding`s (§11.8) plus a certificate; the same inputs produce the same findings bit-for-bit, so an opposing expert can rerun the exact procedure. Thresholds are decision cards with pinned deterministic defaults (Nigrini's conformity ranges, the AS 2401 heuristics' parameters) and may be tuned per engagement with the tuning recorded.

### 11.2 Journal-entry testing (AS 2401 / ISA 240 mechanized)

`jet.unusual_accounts` (entries to seldom-used accounts, measured by the account's posting frequency distribution over the lookback), `jet.unusual_preparers` (principals who rarely post, or post outside their role's account set), `jet.period_end_timing` (entries recorded in the last *k* days of a period or after `SoftClose`), `jet.post_closing` (entries recorded after `SoftClose` with effective dates in the period, plus `Intent`-origin `Original`/`Adjusting` entries in a consolidation book with no `DERIVED_FROM` event — the top-side population), `jet.thin_descriptions` (empty, short, or templated descriptions; near-duplicate descriptions by edit distance), `jet.round_amounts` (round-number and consistent-ending-digit entries), `jet.manual_vs_rule` (`origin: Intent` entries in account families normally fed by rules), `jet.weekend_holiday` (recorded on non-business days per the book's calendar; parameterized by `Principal.kind`, human by default — agents post around the clock), `jet.self_approved` (preparer = approver; impossible for the classes `sod_policy.toml` covers, where a hit proves a capability misconfiguration, and a control finding for uncovered classes), `jet.large_round_reversals`, `jet.suspense_aging` (balances in clearing/suspense accounts by age), `jet.intercompany_unmatched`. Each emits findings with the exact entries, the statistic, and the population baseline.

### 11.3 Digit and number analytics

`benford.first_digit|second_digit|first_two_digits` (chi-square, MAD against the conformity ranges, Z per digit; population and scope stated), `numbers.round_amount_density`, `numbers.threshold_splitting` (clusters of amounts just below an approval or reporting threshold, grouped by party and window — the structuring detector; thresholds come from the book's approval policy and from a registered table including the CTR rule as applied — cash transactions aggregated per conductor per business day across instruments exceeding $10,000 (31 CFR 1010.311/.313) — and the SAR thresholds; `BankLine`/`Event` therefore carry `cash: bool` and a `CONDUCTED_BY` party edge), `numbers.relative_size_factor` (largest-to-second-largest ratio per party), `duplicates.same_same_same|same_same_different` (amount/party/date and amount/party/different-date), `duplicates.near` (amount within a tolerance and description similarity), `numbers.sequence_gaps` (gaps in external invoice/check sequences — the completeness assertion's mechanical half).

### 11.4 Graph procedures

Over the ledger graph and the `PAID` money-flow projection: `graph.related_party_exposure` (temporal closure of `OWNS`/`CONTROLS`/`RELATED_TO` as of each entry's effective date, intersected with counterparties; total exposure per related party), `graph.circular_flows` (simple cycles in the money-flow graph within a window, weighted by amount — round-tripping), `graph.layering` (paths of length ≥ 3 through intermediaries with ≥ 90% pass-through within *d* days), `graph.concentration` (betweenness and flow centrality of parties and instruments), `graph.communities` (Louvain/Leiden over flows to surface clusters of apparently unrelated parties that transact only with each other), `graph.kiting` (temporal cycles across bank instruments where a deposit's funding check clears after the deposit is drawn — modeled on `BankLine` value dates and the float), `graph.ponzi_motif` (inflows from new investors in window *w* funding outflows to earlier investors, with the new-money-to-redemptions ratio by period; investor cohorts by first-inflow date), `graph.shell_signature` (parties with no documents, no employees, address or bank shared with another party, and pass-through flows), `graph.ultimate_beneficiary` (max-flow decomposition of where money finally rests). Every graph procedure names the `fnx` algorithm and its CGSE policy in its certificate.

### 11.5 Tracing laws

Constructive-trust tracing through commingled accounts is a registered algorithm family, not an analyst's spreadsheet: `trace.libr` (lowest intermediate balance rule: the claimant's traceable amount in an account never exceeds the lowest balance between deposit and claim), `trace.fifo`, `trace.lifo`, `trace.pro_rata` (the *Cunningham v. Brown* pro-rata sharing used in Ponzi distributions), `trace.restitution_order` (a parameterized law set by the court's order). `trace.fifo` is Clayton's rule (*Devaynes v Noble, Clayton's Case* (1816)); `trace.libr` names the two parameters experts actually dispute — `intraday_order ∈ {StatementOrdinal, ValueDate, WithdrawalsFirst, DepositsFirst}` and `replenishment ∈ {Never, OnEvidence(docs)}` (Restatement (Third) of Restitution §59). Distribution methods are registered beside tracing, because the receiver's work product is the investor-level schedule: `ponzi.net_investment` (per investor, cash in − cash out; net winners and net losers; fictitious profits — the net-equity method of *In re Bernard L. Madoff Investment Securities LLC*, 654 F.3d 229 (2d Cir. 2011)), `distribution.rising_tide` (*SEC v. Huber*, 702 F.3d 903 (7th Cir. 2012)), and `distribution.pro_rata` (*Cunningham v. Brown*), each with investor cohorts by first-inflow date and the resulting clawback schedule. Each takes a source set (tainted inflows), a window, and an instrument set, and emits a traced-amount schedule per instrument and per period with the full path evidence — every `BankLine` and leg along the way — and a certificate. Two experts applying `trace.libr` to the same book with the same parameters get the same schedule; a dispute is then about the parameters, which the certificate names.

### 11.6 Solvency and lookback analysis

`solvency.balance_sheet_test` (assets vs liabilities at fair-value adjustments supplied as documents, at a point in time, `AS KNOWN AT` optionally pinned to what management knew), `solvency.cash_flow_test` (ability to pay debts as they come due over a horizon, from the aging and commitments), `lookback.preferences` (11 U.S.C. §547(b): transfers within 90 days, or 1 year for insiders under the §101(31) closure via `RELATED_TO`; insolvency presumed in the 90 days under §547(f) and testable with `solvency.*`; **defenses computed, not assumed** — subsequent-new-value netting (§547(c)(4)), ordinary-course statistics (§547(c)(2): days-to-pay and payment-method distributions in the preference window versus a parameterized baseline window), contemporaneous exchange (§547(c)(1)); output is net exposure per creditor), `lookback.fraudulent_transfer` (§548: two-year window; UVTA §9: four years, or one year from discovery for actual fraud; reasonably-equivalent-value documents; the badges of fraud as findings), `damages.but_for` (a `Scenario` branch with the counterfactual intents applied; the delta of statements between the branch and trunk is the damages schedule, certified).

### 11.7 Reconciliation, cutoff, aging, matching, sampling

`recon.bank` (unmatched lines and legs, timing differences, outstanding items by age), `recon.subledger_control` (FA-INV-12 as a report, with the detail that differs when the invariant is violated by an external feed), `recon.intercompany` (unmatched pairs and FX differences), `cutoff.period_boundary` (document date vs effective date vs recorded time around each boundary), `aging.ar|ap|inventory` (buckets by effective date and open amount), `match.three_way` (PO, receipt, invoice documents and legs), `reversal.patterns` (reversal rates by preparer, reason, account, and month), `sample.mus` (monetary-unit sampling with a declared seed, interval, and expected misstatement; the sample is reproducible from the certificate), `sample.random|stratified` (seeded), `confirm.coverage` (which balances have external confirmation attestations). Further registered procedures: `recon.lapping` (receipts whose remitter ≠ the settled invoice's party; application-lag distributions by preparer), `completeness.unrecorded_liabilities` (disbursements recorded after period end with `document_date` ≤ period end and no accrual effective in the period), `events.subsequent` (`FOR PERIOD P AS KNOWN AT period_end` versus `AS KNOWN AT report_date`, by class and reason — the bitemporal model's most direct audit use), `party.master_changes` (bank-identifier or address changes on a `Party` followed by payments within *d* days — the business-email-compromise vector), `payroll.ghost` (employees sharing a bank instrument or address, lacking HR documents), `expense.capitalization` (capital-asset legs whose evidence and vendor class are operating in nature; round top-side capitalizations), and `graph.identity_resolution` (shared tax ids, bank accounts, addresses, and phones across parties, emitted as `SAME_AS` *candidate* findings, never auto-merged).

### 11.8 Findings

A `Finding {procedure_id, version, parameters_digest, coordinate, severity: {Info, Low, Medium, High, Critical}, statistic, population, cites[], narrative_template, status: {Open, Reviewed, Dismissed(reason, principal), Escalated(case_ref)}, certificate_ref}` is a journaled vertex with `CITES` edges to every entry, leg, party, document, register, or attestation it rests on. Findings are immutable; review and dismissal are new control effects with lineage, so "which findings did the prior auditor dismiss and why" survives. Workpaper export (`fa workpaper export --finding F --format md|json|csv`) produces a stable-numbered document (`FA-<book>-WP-<seq>`) whose every reference is a verifiable handle.

### 11.9 Claim typing and calibration

A detector's output is `statistical` evidence. Its `FA-EVID-*` row names the population, the selection rule, the assumptions (Benford applies to naturally occurring, multi-order-of-magnitude, non-assigned numbers — invoice numbers are excluded by rule), the false-positive expectation, and the deterministic fallback. Learned scores (an anomaly model) are admissible only as advisory features on a decision card with the analytic procedure as the pinned fallback, and never as a finding's sole basis (A5; the substrate's §1 constraint 10 inherited). A finding is never an accusation; it is a reproducible observation with evidence.

### 11.10 Synthetic corpora and ground truth

`fa-gen` generates synthetic books with labeled scenarios — a clean retailer; a retailer with channel stuffing and bill-and-hold; a bank with kiting across three instruments; an investment vehicle running a Ponzi scheme with cohorts; a shell network with layering and structuring; a company with a WorldCom-style capitalization of expenses and top-side entries; a payroll with ghost employees — each with the planted facts recorded, so every Lantern procedure has precision/recall measured on known truth, reported as `FA-EVID` rows beside the published thresholds. The generator is deterministic by seed and is also the benchmark fixture generator (§17).

### 11.11 Audit assertions → mechanisms

| Assertion | Mechanism |
|---|---|
| Existence / occurrence | Every leg's entry carries evidence (FA-INV-05); confirmations as attestations; `sample.mus` with evidence pull |
| Completeness | Sequence-gap procedures; statement continuity at import; the ADS export's inclusion proofs for the full range; cutoff tests |
| Accuracy / valuation | Exact arithmetic under named laws (A5); rate documents; allocation driver tables; FX laws; certified recomputation |
| Cutoff | `cutoff.period_boundary`; effective vs document vs recorded time |
| Classification / presentation | Strict chart types; statement definitions as data; reclassification lineage |
| Rights and obligations | Instruments `HELD_AT`; contract documents; related-party closure |
| Authorization (controls) | SoD at commit; approvals bound to digests; capability log; `jet.self_approved` must be empty |

### 11.12 Engagement objects (mechanical, in-core; judgments outside)

The §0.2 boundary excludes *materiality judgment*; it does not exclude the mechanics an auditor needs, which are absent from every GL and therefore end in a spreadsheet. An `Engagement { firm_principal, kind: {Audit, Review, Examination, Investigation, Litigation}, scope_periods, materiality: {overall, performance, clearly_trivial} (parameters, never judgments), report_release_date?, documentation_completion_date?, capability_ref, workpaper_index }` lives in the system graph. A `ProposedAdjustment` is a draft entry authored under the Auditor capability with `status: Proposed | Booked(entry_ref) | Passed(reason, principal)`; `audit.sud` aggregates `Passed` items and reason-coded out-of-period corrections (`PriorPeriodError`, §8.2) per statement line under both SAB 108 methods (rollover and iron curtain) against the engagement's materiality parameters, with prior-year carry-forward — the summary of uncorrected misstatements, generated. Engagement workpapers and findings are append-only after `documentation_completion_date` (AS 1215.15: within 45 days of the report release date); later additions carry `added_after_completion`. The index holds procedure runs by their certificates, so a run that found nothing leaves its trace; whether a run had anything to test is read from the certificate, and documentation is completed on a run that had nothing to test only once a registered reason (`untested_procedure`) is recorded. `AttestationClaim` gains `Represented { claims[], as_of }` for management representations; `Confirmed` is audit-grade only when the confirmation document's `ImportReceipt.source` principal holds the engagement's capability (AS 2310: the auditor controls the confirmation). `sample.mus` names its inputs (population book value, tolerable misstatement, expected misstatement, risk of incorrect acceptance) and gains `evaluate` (projected misstatement and upper misstatement limit under the AICPA sampling-guide factors). The `Engagement` is the unit a firm's independence, scope, and documentation rules attach to; none of its objects alters a committed amount.

---

## 12. Statements and Concordat: Reports, Multi-Book, FX, and Consolidation

### 12.1 Statement definitions as data; reports as certified computations

A `StatementDefinition {kind: {TrialBalance, BalanceSheet, IncomeStatement, CashFlowIndirect, CashFlowDirect, EquityRollForward, Aging, GLDetail, Custom}, lines[{code, label, mapping: AccountSetExpr | Formula(lines), sign, subtotal_of}], comparatives, presentation_unit, rounding_law, version}` is a journaled, content-addressed object; a company's balance-sheet layout under US GAAP, the same under IFRS, and a bank's call-report schedule are three definitions. A report run is `(definition@oid, coordinate, parameters) → rows + certificate`; rows are computed from registers (verified against the fold at the register's watermark, with the tail folded exactly) and the certificate pins definition, coordinate, registry epochs, laws, rate documents, and the register checkpoints used. Reports are pure: the same certificate replays to the same bytes (FA-INV-11). The indirect cash-flow statement is a definition over account *movements* with declared non-cash adjustments; the direct method uses the money-flow projection; both are certified. Presentation rounding (thousands, millions) is a law and a declared residual line, so a presented statement foots exactly. **Mapping partition (FA-INV-04 clause `mapping-partition`).** A `BalanceSheet`, `IncomeStatement`, or trial-balance-derived definition is refused at definition time unless its line mappings *partition* the leaf accounts of the types it covers — no unmapped leaf, none mapped twice — at every effective date in its comparatives; `fa statement lint` lists offenders, because a leaf missing from a mapping is the most common reporting error in practice. Two further kinds: `RollForward { opening = fold EFFECTIVE < start, activity buckets by EntryClass × reason_code × rule family, closing }` — the lead schedule every auditor requests first (fixed assets, debt, allowances, equity) — and `CashFlowClassification`: every cash leg is classed Operating/Investing/Financing from its counter-legs' accounts under the definition's map; an entry whose one cash leg stands opposite counter-legs of several activities is divided by their own amounts, and any other mixed entry is refused until the definition classes it by an override or gives its portions, so the direct and indirect statements reconcile to the cash register by construction. `tieout.filing(<xbrl instance | document>)` compares every reported fact to a certified row and emits exceptions. The filing is a retained document (XBRL 2.1, Inline XBRL, or CSV with a declared layout), the certified rows are lines of statement certificates that replay first, and a person's mapping says which fact states which row or sum of rows; none is inferred. A fact may agree only exactly or after the rounding its own `decimals` states, never within a tolerance a user picks. Certified rows the filing leaves out are listed too, and after a restatement the filing is compared with each version of the books. The result is a certificate holding the filing, the rows and the mapping, which `fa-verify filing-tieout` recomputes offline.

### 12.2 Multi-book

A `Book` per basis (US GAAP, IFRS, tax, statutory, management) shares entities, parties, instruments, units, and calendars (statutory may differ) and has its own chart or a mapped chart, its own rule activations, its own periods, and its own registers. An `Event` posts to every book whose rules bind it; the entries carry the book id and are independent facts with shared provenance. Cross-book reconciliation (`recon.book_to_book`) explains every difference by rule version (depreciation method, lease treatment) as a certified bridge — the GAAP-to-tax reconciliation an auditor asks for, generated. A `Book` is `mode: Full` or `mode: AdjustmentLayer(of: BookRef)`: a layer book's registers are the parent's ⊕ the layer's own entries, so a tax or statutory basis is kept as book-to-basis *differences* only (the pattern of SAP extension ledgers and Oracle adjustment-only secondary ledgers), each reason-coded (Schedule M-1/M-3 category; temporary versus permanent), and `recon.book_to_book` is the layer's fold by reason — the basis-difference schedule ASC 740 starts from. A layer's periods and closes are its own; a parent restatement propagates to the layer's `AS CURRENTLY STATED` view automatically and appears on the layer's close checklist.

### 12.3 Intercompany and consolidation

Intercompany entries declare `pair_key`; the kernel matches pairs across entities' books (`INTERCOMPANY_WITH`) at commit when both sides exist and reports unmatched pairs continuously (FA-INV-13 is a synchronous constraint on *declared* pairs: amounts match under the FX law or the difference is posted to the registered intercompany-difference account by the matching rule). Consolidation is a `ConsolidationRun` on a branch of the consolidation book: aggregate the entities' statements under the ownership graph as of the period end (valid-time `OWNS {pct}`), generate `Elimination`-class entries by rule (intercompany balances and transactions, investment-in-subsidiary vs equity, unrealized profit in inventory), compute non-controlling interest and the cumulative translation adjustment, produce the consolidated statements with a certificate naming every entity's statement certificate, and promote to trunk under the controller's approval. Every consolidation is reproducible from the entities' books and the ownership graph.

### 12.4 FX translation and remeasurement

Two distinct law kinds, never one rule set. **`Remeasurement`** (the temporal method, ASC 830-10-45-17/18 and 55-10; from the currency of record into the functional currency, used when an entity keeps records in a currency other than its functional currency and for highly inflationary economies under ASC 830-10-45-11, with an `IAS29` restatement variant in the IFRS registry): monetary items at the closing rate; non-monetary items and their related expense (depreciation, cost of sales, amortization) at the historical rates on the originating legs; other income-statement items at the registered average-rate document; the difference to P&L. **`Translation`** (the current-rate method, ASC 830-30 / IAS 21; from the functional currency into the reporting currency, performed only in a consolidation book): *all* assets and liabilities at the closing rate, equity at historical rates, income at the average rate, the difference to the registered CTA account in AOCI; CTA is recycled to P&L by the `Deconsolidate` rule on disposal. Both are delta-cumulative (each run posts only the change from the prior cumulative amount), and both record every rate document consumed, so the CTA roll-forward is explainable to the leg.

### 12.5 Comparatives and the originally-reported view

Every statement run may request comparatives (`FOR PERIOD FY2025 WITH COMPARATIVE FY2024`) and the restatement views (§7.4); a run `AS ORIGINALLY REPORTED` pins known-at to the first `StatementIssuance` of the period (§7.4), and `AS REPORTED IN <certificate>` pins the exact closure a filed statement used. A **`StatementIssuance { definition_oid, period, certificate_oid, issued_to: {Board, Auditor, Lender, Regulator, SEC(form), TaxAuthority, Other}, document_oid }`** is the journaled control object recorded by the `IssueStatements` intent when statements leave the entity; it is what "previously issued" means for ASC 250 and for every later diff. The restatement diff certificate (§8.3) is a statement run over both views with the delta per line and the contributing lineage.

### 12.6 Regulatory schedules and XBRL

Call-report and FR Y-9C schedules are `StatementDefinition`s whose lines map to the bank's chart with the regulatory instructions' version recorded; XBRL export maps definitions to taxonomy concepts (US GAAP / IFRS taxonomies by version) with contexts derived from the coordinate and units from the unit registry, validated against the taxonomy's calculation linkbase (foots by construction because the definition's subtotals are exact). The mapping is data; the export is certified; the filed instance's digest is recorded as a `Document` of kind `Disclosure` attested by the filer. FFIEC validity and quality edits are a versioned data registry run as `regulatory.edits(<form>@<quarter>)`; schedule lines that need instrument attributes the GL does not hold (RC-K, RC-N, RC-R) declare them as inputs from the `Instrument` graph, never from the GL alone.

---

## 13. Notary: Proofs, Bundles, Attestations, and Outsider Verification (Bet A3, part 2)

### 13.1 What is provable, and what is not

Provable to an outsider holding only a bundle and a trusted root: that an entry with digest *d* was recorded in the book's journal at position *i* (inclusion); that the journal at root *r₂* extends the journal at root *r₁* without rewriting (consistency); that a register cell's value is the fold of exactly the listed legs (recomputation, with the legs' inclusion proofs); that a statement's rows are the certified computation of the named definition over the named registers (replay). **Not** provable by these means: that the entry reflects what actually happened (that is what evidence, attestations, and professional judgment are for), that a filtered extract is complete without a range proof over the accumulator, or that a party did not keep a second set of books elsewhere. Proof scopes are labeled verbatim in every bundle (`inclusion`, `consistency`, `recomputation`, `replay`, `membership_only`), inheriting the substrate's discipline. **Completeness scope.** An accumulator proves inclusion and consistency of *sequence* ranges; it cannot prove that a filter by period or entity is complete unless the verifier sees every leaf in the range. Every extract and bundle therefore carries `completeness_scope ∈ {SeqRangeComplete(from, to) — every leaf digest in the range is listed and the verifier recomputes the root; ScopeIndexComplete — admissible only as defined below; FilterAttested — the producer attests the filter and the verifier checks membership only}`. Every TransparencyCheckpoint also commits scope_index_root over sorted `(book_id, branch_id, account_vid, effective_day, leaf_index)` tuples for its journal prefix, as a derived rebuildable index. `ScopeIndexComplete` is admissible only when the verifier derives every required index interval from authenticated scope inputs and proves each interval including empty intervals and boundaries. With `(book, branch, account_vid, effective_day, leaf_index)` ordering, an exact-account date interval is contiguous; a whole-book date interval or arbitrary account subtree is not generally one interval. Multi-range membership without authenticated complete account enumeration does not prove global coverage. For unsupported predicates, export supplies every leaf envelope in the selected authenticated checkpoint prefix and applies the predicate locally (`SeqRangeComplete`), or explicitly returns `FilterAttested/membership_only`. Predicate fields absent from LeafEnvelope, including entity dimensions, require the corresponding authenticated payload and metadata closure; payloads must match their record digests and referenced metadata must match the selected coordinate. Omitted or unauthorized predicate inputs preclude a completeness claim. The prefix boundary comes from the coordinate/checkpoint, never from the first and last matching records returned by the producer, and the bundle cannot claim a known-at frontier beyond that authenticated prefix without a verified extension. Do not discard period-scope support: the complete-prefix fallback is correct but has linear envelope cost. An additional period-major index is an optional measured optimization; it does not make arbitrary entity or subtree scopes contiguous. `O(k log n)` claims apply only to the named supported scope, witness construction, and trust assumptions, not to every bundle check.

`fa export ads --with-proofs` uses ScopeIndexComplete only for a supported authenticated scope; full-chart period scopes use the authenticated complete-prefix fallback unless an exact multi-range proof is available. Capability restrictions may require refusal or an explicit membership_only result rather than disclosing out-of-scope envelopes.

**One balance without the rest of the book (fa-r8zg.55).** A scoped bundle with a balance discloses its whole prefix, because a sum can be trusted only when nothing was left out. So beside the scope index, every TransparencyCheckpoint of body minor 1 commits `totals_index_root`. It has one leaf for each account, unit code and interval between two days on which the account moved, holding the balance on every day of that interval. The first interval starts at the smallest day and the last ends at the largest, so an account that never moved has a leaf, and its zero is proved like any other balance. Leaves exist for every account that was ever a posting account up to the checkpoint, closed ones included, in each unit code its policy names. An `AnyCurrency` or `AnyUnit` account gets leaves for a unit only once it has a counted leg in it; before that its zero cannot be proved, and an account created after the checkpoint is not in it. The amounts of all versions of a unit are lifted to its finest registered scale and counted under the unit code. Each leaf hashes four parts: the account tag (account id, code, unit code and scale), the interval, the net amount, and the debits and credits since the beginning. Each part has its own salt, derived from a key `K_c` for that checkpoint, which in turn is derived from the book key `K_book` (from the book's key file, domain-separated from the signing key) and the checkpoint's book, branch, sequence, journal root and fold version. So opening one part does not expose the others to guessing, and two checkpoints share no salt, part or leaf. Leaves are ordered by their hash, so a position says nothing about the account. The index counts exactly the legs the balance fold counts, under the same visibility rules for migrated entries and holds. It is rebuilt from the prefix and never stored; a running book carries the counts from one checkpoint to the next. `K_c` is handed out only with the complete prefix, to someone who recomputes the index; `K_book` never leaves the book.

A proof of the balance on day D opens the tag, the interval and the net part of the one leaf whose interval holds D. The debits and credits are opened only on request, because they are the account's whole turnover. Besides the answer, the recipient learns the last day on or before D on which the account moved and the next such day, the number of leaves in the book, the checkpoint's clock record, and what every checkpoint shows (its sequence and record count). It learns no other amount, account or entry. **What this proves:** that the signed index holds this balance for this account, unit and day. **What it does not prove:** that nothing was dropped, or that this is the only answer. A dishonest signer can leave out an entry, or put two leaves for one account under one root and give two people two balances, and both proofs pass. Only recomputation from the complete prefix excludes that. The verifier prints the root and the leaf's position, so two different proofs under one root are evidence against the signer. A totals proof is therefore labeled `Signed { by }`, never `Recomputed`. A witness who holds the complete prefix, recomputes the index and signs that it did gives a separate attestation, which the verifier names as that witness's premise when it trusts the witness key; a plain checkpoint signature never gives this. Units registered at genesis are not journal leaves, so the root also binds the digest of the unit table, and such a witness receives that table. **Planned:** the witness attestation is not built; today every totals proof is `Signed { by }`. A sum over several accounts is offered only as a list of single proofs, labeled as those accounts and never as a total such as "all cash". Nothing proves that the list is complete. Today `fa bundle produce --totals-only` takes exactly one `--balance`, so no sum is offered at all; the list form is **planned** (fa-r8zg.55).

### 13.2 The journal accumulator and the bundle format

An authenticated index root is not by itself proof that the index was derived correctly from the journal. FA-INV-14's index-to-journal recomputation remains mandatory for a recomputation claim. A verifier either reconstructs from the selected journal prefix or extends previously verified state with a complete verified delta. Any distinct construction attestation and its trusted signer are labeled explicitly as a weaker premise; that attestation does not satisfy FA-INV-14's recomputation checker or authorize an unqualified independently recomputed ScopeIndexComplete result. A root/time witness signature does not attest correct indexing or ledger contents. A small membership proof cannot silently replace this derivation obligation. Negative vectors omit a whole account, omit an empty interval, change a hierarchy, insert a late-effective entry within the selected prefix, and authenticate a deliberately inconsistent index root. Golden negative fixtures for `fa-verify` also include one omitted in-scope leaf within a returned account, a retroactive entry recorded after the checkpoint, and a scope straddling two checkpoints. The after-checkpoint fixture rejects a claimed later known-at frontier without a verified extension; it does not claim completeness beyond the authenticated prefix. The totals index of §13.1 is held to the same rule: `fa verify accumulator` recomputes `totals_index_root` from the journal and the book key for every minor-1 checkpoint on the chain, and still verifies minor-0 checkpoints byte for byte.

The **journal accumulator** is a Merkle Mountain Range over canonical entry encodings (every `Entry` payload, control entry, attestation, and document receipt in commit order), maintained by Notary **in commit order as a derived, rebuildable structure** — never written inside the posting transaction, so there is no shared hot object on the write path — whose root at any `CommitSeq` is a pure function of the journal prefix (anyone can recompute it), with `AccumulatorState` objects journaled at a configured cadence so the root at a checkpoint is itself content-addressed and inclusion proofs for any entry are computed on demand from the maintained peaks. Leaf *i* is the domain-separated **leaf envelope** `BLAKE3("fa:acc-leaf:v1" ‖ canonical(LeafEnvelope { kind, book_id, branch_id, commit_seq, within_commit_ordinal, record_digest, class, effective_day, account_vids: sorted[], unit_ids: sorted[] }))` — so the envelope, not the checkpoint, binds each record's commit sequence and within-commit ordinal, leaf order is `(commit_seq, ordinal)`, the verifier checks monotonicity, a checkpoint's `leaf_count` fixes the sequence-to-prefix boundary that `AS KNOWN AT seq` selects (binary search over envelopes), and the selection fields let a verifier apply a scope predicate without payloads; `AccumulatorState` is a vertex whose `prev_state_oid` is written under a CAS guard; and every `TransparencyCheckpoint` additionally records the substrate's chain commitment at that sequence (available today as `NativeResultCertificate.snapshot_identity`), giving two independent chains now — the MMR cross-anchor (R-MMR) later replaces the commitment with an inclusion proof. It is deliberately at the *accounting* layer rather than only at the storage layer: an outsider's verifier must verify accounting facts without understanding the substrate's object formats, and the FrankenAccounting accumulator cross-anchors into the substrate's MMR when §5.8 lands (each `AccumulatorState` is then itself an object in the substrate's history, giving two independent chains). `TransparencyCheckpoint {book, commit_seq, root, signers[], timestamp_evidence}` objects are signed by the book owner and optionally by **witnesses** — the external auditor, a regulator, a trustee — under a registered `WitnessPolicy`, so a company cannot later present a different history to the same witness (detection) or to anyone, if the witness quorum rule is met (prevention), with the claims labeled exactly as the substrate labels them.

An **evidence bundle** (`.fab`, canonical, versioned) contains: the bundle manifest (book identity, coordinate, capability under which it was produced, redaction markings, producer principal and recorded time, scope label); the entries in scope with their payloads; their provenance closures (documents inline or by digest with size and kind when redacted or external); inclusion proofs against a named checkpoint; the checkpoint with its signatures; register cells and their fold proofs when balances are in scope; statement rows and certificates when reports are in scope; findings and their citations when procedures are in scope; and a human-readable `MANIFEST.md` generated from the manifest. Bundles are deterministic (same scope + same checkpoint ⇒ same bytes), so two productions of the same material are byte-identical and a court can compare them — the deterministic body excludes who produced it and when: those live in a detached `ProductionReceipt { bundle_digest, producer_principal, produced_at_seq, capability_commitment, time_evidence_oid, signature }` that signs the body's digest, while the scope, checkpoint, and redaction contract (which change content) stay inside the body.

A **totals-only bundle** (`fa:totals-bundle:v1`, scope `totals_only`) proves one balance as §13.1 describes. `fa bundle produce --totals-only --balance <account>:<unit>:<YYYY-MM-DD> [--with-movements]` makes it. It carries the signed checkpoint, the opened parts of the one leaf with their path to the root, the checkpoint's clock record with its inclusion proof, and a manifest. The manifest names the account, unit, day and interval, whether the movements are shown, the number of leaves, the checkpoint's sequence and record count, and whether a clock record is present. The bundle contains no other entry, and `fa-verify` decodes it with its own decoder; the complete bundle stays as it is, for a verifier who wants to recompute. A checkpoint of body minor 0 has no totals root and is refused, with the advice to make a new checkpoint (FA-REF-147). If one account's debits or credits in one unit code do not fit 128 bits once lifted to the finest scale, the checkpoint is made without a totals root and warns, naming the account and unit; the producer then refuses with FA-REF-148 and points to the complete bundle.

A **`ProductionProfile`** governs productions (§0.4 decision 4): a Bates prefix and next number, journaled per matter (a document produced in two matters carries both ranges and `fa doc show` lists them); confidentiality designations under the protective order (`CONFIDENTIAL`, `ATTORNEYS' EYES ONLY`) per document; a **privilege log** generated from redaction contracts and withheld documents (date, author, recipients, description, basis); load-file export (DAT/OPT or EDRM XML) in `fa-formats`; and `fa exhibit mark <ref> --label "Px-12"`, which records deposition and trial exhibit labels as attestations. The FRE 902(13)/(14) package in a bundle includes the qualified person's statement template, the hash-verification procedure, and the written-notice text the rules require to be served on adverse parties. Beside it stands an unsigned FRE 902(11) business-records certification: per entry its effective date, recorded sequence, bounding clock records, delay, principal and kind, session, source documents and custody events; counts of the entries recorded late, by an agent, on a manual assertion, by migration or without clock evidence; and the three custodian statements left blank. It is written only with a bundle that carries the records behind it: `--with-recording-facts` makes a format 1.6 bundle that carries the clock, principal, assertion and custody records these facts rest on, each with its inclusion proof, and `fa-verify bundle --certification` recomputes the counts, the schedule, the custody events and the list of weaknesses and fails on any difference. Only a clock record that its source's monotonic clock corroborated counts. The bundle names each cited document withheld in full and carries no such record on its account; an entry that cites one is counted and not described on the page. Withholding covers the document's text: as in every bundle, the entry itself and the document's kind, length and commitment remain, and a bundle over the whole journal also holds each import run's control entry, which names the run's source. The check covers neither the matter, the wording and other text around those sections, the documents' grades, a privilege claim, nor the VID of an entry whose own record does not determine it. Text around the sections may hold no angle bracket, code block or bare carriage return, which could hide them on display. The bundle proves the records it carries, not that the journal holds no nearer clock record, newer registration, further assertion or further custody event; that rests on the signed production receipt. Signatures are `Ed25519` (RFC 8032) over domain-separated transcripts that exclude the signature fields; public trust anchors are a `TrustAnchorSet` document (signer keys with validity intervals) signed by the book's root key and rotated by `KeyRotation` control records; `fa-verify` therefore carries its own Ed25519 and BLAKE3 implementations with golden vectors inside its std-only budget.

### 13.3 `fa-verify`: the dependency-free verifier

**Balance proof closure.** A bundle that reports a stock balance includes the authenticated fold inputs for the in-scope stock cells from inception through the stock cutoff, or an explicitly justified starting state plus the complete intervening fold. Current-period flow entries alone cannot recompute a stock balance. An internal RegisterCheckpoint is a rebuildable cache, not proof of its value. If an opening balance is supplied only by an attestation, the report labels that premise and separately verifies the delta; it cannot describe the resulting stock amount as independently recomputed from inception. Existing inclusion, consistency, recomputation and attestation grades remain per predicate rather than one misleading bundle-wide success bit. The totals index of §13.1 is the one second index, part of the checkpoint body (minor 1) under the existing checkpoint signature, so no new signature regime is implied. Baselines must match scope, known-at, unit/valuation and accounting semantics; the delta is independently complete. A bundle with no stock claim needs no opening history. A stock claim without authenticated prior inputs or baseline is refused, with one exception: a totals proof states a stock balance labeled `Signed { by }`, whose premise is the signer's honesty about the index (§13.1). A claim labeled as recomputed still needs its inputs.

**When a totals proof speaks.** The producer chooses the checkpoint, and a checkpoint made on 1 December would also "prove" a balance for 31 December. Day D is over everywhere at 12:00 UTC on D+1. The checkpoint's clock record is the last tick of the book's own clock before the checkpoint, so it is only a lower bound. The verifier prints "by the book's own clock, D was over" only when that record is at or after the cutoff. Otherwise it prints "not shown that D was over" and does not exit with success. `fa bundle produce` refuses such a day first (FA-REF-220) and names the way there: record the clock (`fa sweep now`), make a new checkpoint, and produce against it. The verifier always prints that entries recorded after the checkpoint's sequence are not included. All of this stops mistakes, not a dishonest producer.

`fa-verify` is a separate crate with a registered dependency allowlist of exactly `std`: BLAKE3 (the substrate's implementation vendored by construction through `fgdb-crypto` is *not* linked — the verifier carries its own several-hundred-line BLAKE3 with golden vectors, so it is auditable in isolation), canonical decoders for the bundle schemas, MMR inclusion/consistency verification, signature verification for the registered schemes, exact-integer fold recomputation, and the statement replay for the definition kinds. Budget: several KLOC. It ships as a static binary and as a library, it is the differential oracle for the producer (§16.3), and its output is a verification report with every check's result and scope label. A regulator, an opposing expert, or a court-appointed neutral can run it on an air-gapped machine.

### 13.4 Legal and regulatory mapping (qualified)

FrankenAccounting states technical properties and lets counsel map them to law: the append-only journal with immutable recorded time and supersession lineage *is* a complete, time-stamped audit trail of every change (the shape SEC Rule 17a-4(f)'s 2022 audit-trail alternative describes); bundles carry canonical hashes and a certification template a qualified person can sign for FRE 902(13)/(14) — authentication only; the business-records foundation (FRE 803(6): made at or near the time by a person with knowledge, kept in the regular course of a regularly conducted activity) is *supported* by `recorded_at`, `Principal`, `TimeEvidence`, and custody receipts, and the FRE 902(11) certification template names those fields; certified statements are summaries of voluminous records whose underlying entries are producible (FRE 1006); procedure certificates name the method, parameters, and data so an expert's methodology is reproducible and testable (FRE 702); custody receipts and access logs support chain-of-custody testimony; retention floors and legal holds support document-preservation obligations; the transparency log with witnesses supports a showing that records were not altered after a trigger event (18 U.S.C. §1519 defenses are counsel's domain, the hashes are ours). None of this is a claim of admissibility or compliance; the plan's claim is that the technical predicates those rules name are present, enumerable, and testable.

### 13.5 Transparency checkpoints and witnesses

Checkpoint cadence is a policy (every close, every *n* commits, on demand before a production). A witness is a principal with the `witness` capability who signs checkpoints under the policy; the auditor's signature on the year-end checkpoint is the modern successor of the auditor's initials on the ledger page. Witness policies, quorum rules, and the exact detection-versus-prevention claims are inherited from the substrate's §5.8 vocabulary.

### 13.6 Replay certificates

Every report, finding, plan, and bundle carries a `Certificate {closure: {book root, branch head, known-at, effective selector, definition/procedure oid and version, parameters digest, registry epochs, rule versions, laws, rate and basis documents, capability}, output_digest, replay_command, completeness_grade}`. `fa replay <certificate>` reproduces the output and compares digests; every substrate read inside a certificate's closure is executed with `Database::execute_certified`, the FrankenAccounting `Certificate.inputs` carries each `NativeResultCertificate` (whose `snapshot_identity` is the chain commitment — this *is* the "book root" field), and replay calls `Database::replay` per input before recomputing the fold, so replay coverage is stated exactly: native reads and `fnx` procedure evidence, never writes or subscriptions; a retention policy or erasure that removed part of the closure downgrades the grade attributably (`Redacted`, `VerifiableIfArtifactsSupplied`) rather than failing silently. This is the expert-witness guarantee: a damages schedule computed in 2026 replays in 2029. `fa certificate status <oid>` returns `Current | SupersededBy(case_ref, later entries)` by checking for entries recorded after the certificate's known-at with effective dates inside its selector, so a 2026 schedule and a 2028 re-run after a restatement are never mistaken for each other.

---

## 14. Steward: Governance, Capabilities, and Segregation of Duties

### 14.1 Threat model

Registered in `threat_model.toml` with mitigations per threat: an insider with administrative access who wants to alter history (immutability and transparency checkpoints with external witnesses make alteration detectable; there is no "fix the row" path); collusion between preparer and approver (dual control for the dangerous classes; access logs; JET procedures on self-approval and timing); a compromised or confused agent (branch-per-task, dry-run defaults, amount ceilings and account scopes on its capability, promotion requires a human or a separately scoped approver agent); a stolen capability token (short TTLs, caveats, revocation journaled, every use logged); a rollback attack restoring an old book directory (the substrate's incarnation continuity and the witnessed checkpoints; the book's accumulator root is published to witnesses); a regulator or litigant who must read but must not see privileged material (redaction contracts with proofs; production profiles); a subpoenaed administrator who must prove non-alteration (checkpoint chain and witness signatures); erasure obligations in tension with retention (typed tombstones, attributable downgrade, legal holds).

### 14.2 Capability caveats

`capability_caveats.toml` registers the caveat vocabulary compiled into substrate predicates: `books ⊆ {…}`, `entities ⊆ {…}`, `accounts ⊆ subtree(code)`, `periods ⊆ {…}` or `effective ≤ date`, `dimensions ⊆ {…}`, `ops ⊆ {read, post, post_closed, approve, reconcile, close, reopen, restate, rule_change, issue_capability, witness, verify, produce, hold, erase}`, `classes ⊆ EntryClass`, `amount ≤ Amount` (per entry, per unit), `daily_total ≤ Amount`, `known_at ≤ seq` (an auditor pinned to fieldwork's snapshot), `branch = <draft>` (an agent confined to its draft), `redaction = <contract>`, `expires_at`, `requires_dry_run`. Caveats are conjunctive and attenuable only (a holder can narrow, never widen); issuance and revocation are journaled control entries. The `ops` vocabulary is closed and complete: `read, post, post_softclosed, post_closed, approve, reconcile, close, reopen, restate, migrate, schema_change, rule_change, issue_capability, witness, verify, produce, hold, erase, privileged, receivership, partial_view` — every capability name the admissibility matrix, the profiles, or any verb cites resolves to this list (a parity test enumerates them). **Authority is evaluated against current policy at commit, not at plan time**: the commit re-reads the `Capability` metadata vertex (revocation, expiry) and the book's `security_policy_epoch` as point-read witnesses, so a token revoked between dry run and commit yields `PlanInvalidated { CapabilityRevoked }`; historical selectors never resurrect authority — a token is valid or not *now*, whatever known-at the read selects; an approval's capability must be valid when the approval is recorded, and revocation afterwards does not unwind the recorded approval but is visible in its lineage. **Ceilings have one measure**: `amount ≤ A` bounds the mantissa of every leg in its unit; `daily_total ≤ A` bounds the sum of gross debit mantissas per unit per *root issuance* across every attenuated token derived from it (attenuation never resets a ceiling), over the book's calendar day under its `time_zone_policy` with the day boundary taken from `TimeEvidence` ticks, debited serially on the single writer through a per-issuance `UsageCell` reservation vertex updated by CAS in the posting transaction — the second registered, scoped exception to Appendix G's hot-object law, rebuildable from the journal and priced in Appendix G. **Scope and whole entries**: an entry is observable under a capability iff every leg's account and dimensions are in scope; otherwise the entry is invisible and a fold over in-scope accounts still includes its in-scope legs (a balance cannot exclude legs that exist), with `fa explain balance` listing only in-scope legs and marking the rest `partially_visible` only when the token carries `partial_view` — a partial fold is never described as whole-book, and the certificate names the capability commitment.

**Expiry admission.** The security policy defines the time source, freshness bound, rollback refusal, and admission/publication linearization point used for `expires_at`. Re-reading unchanged expiry metadata is insufficient: the clock-capable admission boundary obtains an admissible fresh time observation and passes it as an explicit input to pure `fa-policy` evaluation. Its source, uncertainty and acceptance point are retained as TimeEvidence or registered authorization evidence referring to it. Canon and Lantern still have no clock capability, and the Kernel does not call upward into Governance for policy evaluation. Any separately published authorization-time tick precedes acquisition of an aggregate plan's guarded basis; a later required tick invalidates that basis. Refuse if the permitted time evidence cannot decide validity at the selected admission point; a stale journal tick is not an extension of a token. Streams explicitly choose and advertise re-admission per emitted page or a bounded authorized lease, with revocation and expiry behavior tested. Root-issuance daily ceilings retain the book's calendar-day and time-zone policy under TimeEvidence, with the charged day epoch recorded. These rules are executable security registry rows and acceptance vectors before the first expiry-gated surface ships.

### 14.3 Segregation of duties

`sod_policy.toml` is data: for each dangerous class (`Restatement`, `PriorPeriodAdjustment`, `PeriodControl::Reopen|Lock`, `PolicyControl::ActivateRule`, `ErasureCut`, `IssueCapability(ops ∋ restate)`), the number of approvers, the roles they must hold, and the exclusions (an approver cannot have prepared any entry in the case; the two approvers of a restatement cannot share a session lineage; an agent cannot approve its own draft's promotion). Between the approvals a commit cites, and against the preparers the policy excludes, independence is decided by signing key as well as by name: two principals who ever registered the same key, in any generation of either chain, are one signer, because a rotation is endorsed by the key it replaces. Registration refuses a key another principal registered. Checks that cite no approval (a draft's promoter against its owner, the reviewer of a document or a finding against its producer) compare names only. This shows that the keys differ, not that two people hold them. The kernel evaluates the policy at commit (FA-INV-10 clause `sod`), so a violation is a refusal with the exact rule cited, never a report finding after the fact — though `jet.self_approved` runs anyway, because a capability misconfiguration should be found twice.

### 14.4 Profiles

Registered capability templates: **Agent** (branch-confined, `requires_dry_run` on every write, amount ceiling, account scope, no `approve`/`close`/`restate`; creation of `Party`/`Instrument` and bank-identifier changes on a `Party` are schema-control effects on a draft promoted only by a human `Principal` — the fictitious-vendor and business-email-compromise vectors; above a registered ceiling, approvers of agent-prepared work must be `Principal.kind = Human`, and an agent approver never shares a `program`/`model` family with the preparer); **Preparer**; **Approver**; **Controller** (close, reopen with case, rule change with dual control); **Auditor** (read, verify, produce bundles, witness; the full known-at range by default — the population is frozen by immutability and by the witnessed checkpoint the firm takes at fieldwork start, not by blinding the auditor to the subsequent events it must evaluate through the report date under AS 2801 / AU-C 560; a `known_at ≤ seq` caveat remains available for examination-scope limits; redaction contract for privileged docs); **Regulator/Examiner** (as Auditor, with the examination's scope and expiry, full access logging); **Investigator** (as Regulator plus `hold`); **Receiver/Trustee** (Controller plus `hold` on a receivership branch, no `erase`; §15.6); **Production** (a one-shot capability that can only produce one named bundle under one redaction contract); **Witness** (sign checkpoints only). Every external profile's reads are fully logged (§9.7).

### 14.5 Access audit and non-repudiation

Every capability use is attributable to a principal and, for agents, to a program, model, and session; approvals and attestations bind the digest of what was approved; the access log is append-only and queryable; the transparency log binds the whole history to witnessed roots. A principal cannot later deny an approval it signed, and the book cannot later deny what a witness signed.

**Approver keys are required (fa-z46b, decided 2026-12-21).** Every approval carries its approver's Ed25519 signature over the approval digest, made with the key registered to that approver when the approval was recorded. The check runs twice. Recording refuses an approver with no registered key, so the approver learns while they can fix it (`fa principal key new`, then `fa principal key add`). Consumption is the security boundary: any new commit that cites an approval, on every route, refuses one that is unsigned or bound to another key (`FA-REF-205`), and refuses two approvals under one key, or an approver using a preparer's key, as one person (`FA-REF-008`). An approval that is not required and not cited needs no key, so single-principal work is unaffected. Approvals recorded unsigned before this rule stay readable, replayable and verifiable; `fa-verify` reports them as unsigned, and no new commit may cite them.

This proves that distinct keys approved. It does not prove that distinct people did: one person can register a key under each of two names. Binding a key to a person needs evidence from outside the book, such as an issued Human token or a key-issuance procedure the organization controls.

### 14.6 Erasure versus retention

§8.5's law, enforced here: erasure is a typed control entry under the `erase` capability with dual control; a legal hold blocks it; the audit log records it; amounts and lineage are never in scope.

---

## 15. Teller: The Agent and Human Surface (Bet A6, part 2)

### 15.1 Design stance

AI agents are the primary users of this system; humans are the primary *authorities*. The surface is designed under one rule: **the first thing an agent instinctively tries must work, or be redirected with a precise, copy-pasteable fix** — and nothing an agent can type by accident may damage the books. The agent-ergonomics Polish Bar is adopted verbatim as a release gate (§19, G3): first-try success on bare invocation and `--help`; `--json`/robot mode on every read; `capabilities --json` and `robot-docs guide` in-tool; at least one mega-command; a documented exit-code dictionary; errors that name what failed, where, and the exact command to run instead; Levenshtein-1 flag correction and intent inference; dangerous operations gated and paired with a safe alternative; byte-deterministic output under `SOURCE_DATE_EPOCH`; `NO_COLOR`/`CI`/non-TTY discipline; no TUI on bare invocation; a regression test pinning every one of these.

All three postures share one **verb registry** (`verbs.toml`): each verb's name, aliases, arguments with types and defaults, required capability, read/write class, output schema id, exit-code mapping, examples, common mistakes, and `next_actions` template. The CLI's subcommands, the daemon's local RPC, and the MCP tools are generated from and checked against that registry (a parity gate fails CI when a verb exists in one surface and not another without a registered reason), so an agent that learned `fa explain balance` already knows the `fa.explain_balance` tool.

### 15.2 Embedded API

```rust
let rt  = fa::runtime_builder().build()?;                   // asupersync runtime, lab-swappable
let book = fa::Book::open(&cx, "acme.fabook", keys)?;       // or Book::create / Book::open_memory
let sess = book.session(&cx, capability_token)?;            // narrowed Cx; capability caveats compiled here

// Reads always name a coordinate; the default is trunk@head, all effective time.
let tb = sess.trial_balance(&cx, Coordinate::default().for_period("2026-03"))?;   // CertifiedReport<TrialBalance>
let b  = sess.balance(&cx, AccountRef::code("1010"), Coordinate::default().known_at(AsOf::Seq(41_999)))?;
let ex = sess.explain_balance(&cx, AccountRef::code("1010"), coord)?;          // legs, entries, evidence heads, proofs

// Writes are intents with a plan first.
let plan = sess.plan(&cx, Intent::RecordInvoice(inv))?;     // Plan { legs, register_deltas, period_decision, sod, certificate }
let out  = sess.commit(&cx, plan)?;                          // Outcome { entry_refs, marker, certificate, next_actions }

// Drafts and scenarios.
let draft = sess.fork_draft(&cx, "close-2026-03-rehearsal")?;
draft.run_close(&cx, PeriodRef::code("2026-03"), CloseMode::DryRun)?;
let diff  = sess.diff(&cx, draft.coordinate(), Coordinate::default())?;      // LedgerDiff { entries, registers, statements }

// Proofs.
let bundle = sess.produce_bundle(&cx, BundleScope::entries(refs).with_evidence())?;
fa_verify::verify(&bundle_bytes, &trusted_checkpoint)?;     // no book needed
```

Every method takes `&Cx`; every read returns a certified value carrying its `Certificate`; every write goes through `plan` → `commit` (a `commit` without a plan is `plan` + `commit` in one call for low-risk intents, refused for the `confirm_plan` classes). GQL is available as `sess.query(&cx, "MATCH …", coord)` with the FrankenAccounting extensions (§15.5).

**Drafts, branches, and scenarios (A6 interim posture, Appendix H row R-BR).** A **draft** is semantically an intent log: a `DraftSet` of planned intents, each validated against the snapshot at planning time, promoted by replaying the intents in one batch at promotion time with full revalidation — which is exactly the substrate's merge-ladder rung 1 (re-evaluate intents against the current head under a stripped `Cx`). When substrate branches ship, a draft may additionally *materialize* on a branch so that registers and statements can be computed over it for review; promotion remains intent replay (the semantic merge), never a storage-level merge of balances. A **scenario** (but-for, pro-forma, policy what-if) is a branch when available and otherwise a deterministic replay of the trunk journal plus scenario intents into a scratch book (`Book::open_memory` is live), which is reproducible by certificate and therefore evidentiary. The coordinate vocabulary is identical in every posture, so no API changes when the substrate lands branches. A draft is *materialized for review* today by replaying trunk-at-`b` plus the draft's intents into an `open_memory` scratch book (the same mechanism as scenarios); statements and `fa close dry-run --draft` run over the scratch book and carry its chain commitment in their certificates (a scratch book has its own `snapshot_identity`; scenario certificates bind it, not trunk's); promotion stays intent replay against trunk under `refresh_snapshot` semantics, each intent's refusal naming the witness that drifted. This is the one law for every draft and scenario read before substrate branches exist (close rehearsal included): a scratch book replays **accounting objects only** (payload and lifecycle objects; never access events, checkpoints, or maintenance records) and says so in its certificates (`scope: accounting_objects_only`); identities and digests are preserved because vids are identity-derived and payloads exclude recorded time (§4.2, §4.9), so approvals bound to proposal digests remain valid across replay; the scratch book's commit sequences differ, so its certificate carries a `SeqMap` (trunk `CommitSeq` → scratch `CommitSeq`) and binds `source_trunk_checkpoint` plus the scratch `snapshot_identity`; a scratch book never forges recorded time and never claims original membership — a promotion that lands on trunk is the entry's only membership.

### 15.3 The `fa` CLI

**Invocation shape.** `fa <verb> [subverb] [args] [--book <dir>] [--as-known-at …] [--for-period …] [--branch …] [--json | --robot] [--dry-run]`. Bare `fa` prints a one-screen triage (book detected or not, daemon status, what needs attention, the five most useful next commands) and exits 0; it never opens a TUI. `fa --help` and `fa help <verb>` mention `--json`, `capabilities`, `robot-docs`, and the exit-code dictionary in their footer.

**Verb taxonomy (1.0).**

| Family | Verbs |
|---|---|
| Orientation | `fa` (triage), `fa triage --json`, `fa doctor`, `fa capabilities --json`, `fa robot-docs guide|schema|exit-codes|examples`, `fa next` (what to do next, from open findings, unmatched items, pending approvals, period state) |
| Book lifecycle | `fa book create|open|info|fork|checkpoint|verify`, `fa migrate` |
| Chart and registries | `fa chart list|show|import|open-account|close-account|promote`, `fa unit list|add`, `fa law list|show`, `fa calendar show|periods`, `fa rule propose|backtest` |
| Posting | `fa post --intent <file|json>` (any intent), `fa invoice|bill|receipt|payment|accrue|defer|reclass|reverse|replace|allocate|revalue|reserve|post-reserve|void-reserve` (typed sugar over `post`; two-phase entries are *reserves* on the CLI so that `fa hold` means only the governance hold), `fa batch` |
| Explain | `fa explain balance <acct>`, `fa explain entry <ref>`, `fa explain lineage <ref>`, `fa explain evidence <ref>`, `fa explain period <code>`, `fa explain register <cell>`, `fa explain refusal <refusal_id>` |
| Query | `fa query "<GQL>"`, `fa gl detail`, `fa tb`, `fa statement <definition>`, `fa statement lint <definition>`, `fa aging ar|ap`, `fa open-items` |
| Time and close | `fa period list|open|soft-close|close|lock|reopen`, `fa close dry-run|run|status`, `fa diff --from … --to …` |
| Restatement | `fa case open|rehearse|approve|post|disclose|show|diff` |
| Evidence | `fa doc import|show|attach|list`, `fa attest`, `fa assert-balance`, `fa bank import|match|confirm|status`, `fa recon book-to-book` |
| Forensics | `fa procedure list|run <id>`, `fa finding list|show|review|dismiss|export`, `fa exhibit mark`, `fa workpaper export`, `fa trace <law> …`, `fa jet`, `fa benford`, `fa sample mus|random` |
| Drafts and scenarios | `fa draft new|list|show|plan|promote|discard`, `fa scenario fork|run|diff`, `fa branch list` |
| Proofs | `fa bundle produce|show`, `fa verify bundle|registers|book|certificate|close|fx-conversion|projections|periods|rules`, `fa checkpoint list|sign|witness`, `fa certificate status <certificate>`, `fa replay <certificate>` |
| Governance | `fa cap issue|list|revoke|show`, `fa hold place|release`, `fa erase` (dual control), `fa access log` |
| Interop | `fa export ads|saft|xbrl|beancount|csv`, `fa import beancount|csv|qbo|camt|bai2|ofx`, `fa recon book-to-book` |
| Daemon | `fad serve|status|stop` (the only long-running process; `fa` auto-routes to it when present) |
| Sandbox | `fa demo init --scenario <name> --seed <n>`, `fa gen book …` |

**Robot mode.** `--robot` (or `--json`) switches every verb to line-oriented NDJSON on stdout with stderr reserved for diagnostics; every line is an envelope `{"v": 1, "event": "<schema id>", "book": …, "coordinate": …, "data": …, "certificate": …}` — `event` is the discriminator exactly as in `fgdb`'s robot mode, and `kind` is reserved for result kinds — with a stable, versioned schema that `fa robot-docs schema <event>` prints and that a regression test pins from `registries/robot_schema/`. `--robot` is accepted in any position and as the first argument (the `fgdb` convention); every non-zero exit emits exactly one `error` event carrying `refusal_id`, `exit`, and `class`, which is what the never-silent-fail regression test asserts. Ordering is canonical (sorted keys, sorted collections); timestamps appear only in fields; `SOURCE_DATE_EPOCH` pins any time the tool would otherwise read; `NO_COLOR`, `CI=true`, `TERM=dumb`, and a non-TTY stdout suppress all styling; no verb ever prompts in non-TTY. Human mode is the default when stdout is a TTY and is plain text tables.

**Exit-code dictionary** (`fa robot-docs exit-codes`; a strict superset of `fgdb`'s so an agent that uses both tools learns one table — §0.4 decision 8): `0` success · `2` usage or input error (bad flag, malformed intent, unknown code — with the exact fix; `= fgdb usage`) · `3` accounting-law or query refusal (unbalanced, unit mismatch, missing required dimension, a query the profile rejects — the law and the cell cited; `= fgdb query`; an *inadmissible class for the period's state* is a safety block, exit `7`, not `3`) · `4` environment or open failure (no book, daemon unreachable, key file missing or wrong permissions, toolchain; `= fgdb open`) · `5` foundation or I/O failure (substrate error, corruption detected, `RecoveryRequired` — fail closed, never partial, with `fa doctor` guidance; `= fgdb io`) · `6` conflict (witness-validation abort after the configured retries, idempotency conflict, `PlanInvalidated`) · `7` safety block (period law, SoD, capability, `confirm_plan` missing, destructive without `--yes`) · `8` verification failure (a proof, bundle, register fold, or certificate replay did not verify). `1` is never emitted. `fa … --json` with no results exits `0` with `data: []`.

**Mega-commands.** `fa triage --json` returns `{health, period_states, unbalanced_drafts, pending_approvals, unmatched_bank_lines, unvalued_foreign_entries, open_findings_by_severity, register_watermark_lag, next_actions: [exact commands]}` in one call. `fa explain balance <acct> --for-period P --as-known-at T --json` returns the register cell, the fold proof, every contributing entry with its evidence heads, and the known-at history of that cell (when the balance last changed and why). `fa next --json` ranks the next actions for the caller's capability. `fa doctor --json` checks book directory, key file, daemon, writer lease, register watermarks, accumulator continuity, witness freshness, and registry epochs.

**Errors that teach.** Every refusal carries `{code, what_failed, where: {entry|leg|field}, why: law or policy cited with registry id, fix: exact command or field change, alternatives: [safe commands], docs: robot-docs anchor}`. Examples from the catalog (Appendix D): posting to a summary account → the leaf children listed with the nearest by name; a float in an amount field → refused with the exact integer-mantissa form and the unit's scale; an effective date in a closed period → the period's state, the admissible classes, the capability needed, and the reclass-into-next-period alternative; unbalanced → the per-unit imbalance, the suggested residual leg if within one minor unit and a rounding account exists (shown, never applied); `--jsno` → `did you mean --json`; `fa post` with legs that look like a reversal of an existing entry → "this looks like a reversal of E…; use `fa reverse E… --reason …` so lineage is recorded". Refusals are themselves addressable (`refusal_id`) so `fa explain refusal` can expand one later and an agent can cite it.

**Intent inference.** Levenshtein-1 correction on flags and verbs (the known-flag list is extracted from `verbs.toml`, not hand-maintained); aliases for the spellings agents try first (`fa trial-balance` = `fa tb`, `fa gl` = `fa gl detail`, `fa balance` = `fa explain balance`, `fa journal` = `fa post`); mis-ordered coordinate flags accepted anywhere; `fa post --dry-run` implied for Agent-profile capabilities (the tool says so once per session); an instant given where a civil date is expected is **refused** (FA-REF-100, exit `2`) with the civil date the book's `time_zone_policy` would derive, so the agent chooses explicitly — never a silent conversion. Correction may *suggest* but never *execute* a write-class verb: `fa psot …` exits `2` with the corrected command, while `fa tb --jsno` runs with a warning. `SOURCE_DATE_EPOCH` affects only display fields (`MANIFEST.md`, human tables), because no data path reads a clock (§7.1a). Without a running `fad`, `fa triage` opens a read view (`open_read_view`) and reports `daemon: absent` rather than failing.

### 15.4 The MCP server

`fa-mcp` (over fastmcp_rust) is hosted by `fad` and exposes the verb registry as tool clusters of at most seven tools each, with resources for discovery and macros for the workflows agents actually run:

| Cluster | Tools |
|---|---|
| `fa.orient` | `triage`, `doctor`, `next`, `capabilities`, `robot_docs` |
| `fa.book` | `create`, `open`, `info`, `checkpoint`, `verify`, `migrate` |
| `fa.chart` | `list_accounts`, `show_account`, `import_chart`, `open_account`, `close_account`, `promote_to_summary`, `list_units_laws_periods` |
| `fa.govern` | `issue_capability`, `revoke_capability`, `list_capabilities`, `place_hold`, `release_hold`, `access_log`, `erase` |
| `fa.io` | `export_ads`, `export_saft`, `export_xbrl`, `export_beancount`, `export_csv`, `import_document_batch`, `import_ledger_text` |
| `fa.post` | `plan_intent`, `commit_plan`, `post_intent` (plan+commit for low-risk classes), `post_batch`, `explain_refusal` |
| `fa.read` | `balance`, `explain_balance`, `trial_balance`, `statement`, `gl_detail`, `query_gql`, `open_items` |
| `fa.time` | `period_status`, `period_transition`, `close_dry_run`, `close_run`, `diff_coordinates` |
| `fa.evidence` | `import_document`, `attach_evidence`, `attest`, `assert_balance`, `bank_import`, `bank_match`, `confirm_match` |
| `fa.forensics` | `run_procedure`, `list_findings`, `review_finding`, `trace`, `sample`, `export_workpaper` |
| `fa.draft` | `fork_draft`, `plan_in_draft`, `promote_draft`, `discard_draft`, `fork_scenario`, `diff_branches` |
| `fa.notary` | `produce_bundle`, `verify_bundle`, `replay_certificate`, `sign_checkpoint`, `list_checkpoints` |
| `fa.case` | `open_case`, `rehearse_case`, `approve_case`, `post_case`, `disclose_case` |

Resources: `resource://fa/book`, `resource://fa/chart/{book}`, `resource://fa/periods/{book}`, `resource://fa/entry/{ref}`, `resource://fa/lineage/{ref}`, `resource://fa/evidence/{ref}`, `resource://fa/findings/{book}?status=open`, `resource://fa/drafts/{principal}`, `resource://fa/draft/{book}/{name}` (one draft's review: every leg, its evidence and the effect of its promotion), `resource://fa/capabilities/{token}`, `resource://fa/laws`, `resource://fa/intents` (the intent schemas), `resource://fa/exit-codes`. Macros: `macro_record_with_evidence` (import document → record event → plan → commit → attach), `macro_month_end_dry_run` (fork draft → run close → statements → diff → summary), `macro_investigate_party` (related-party closure → flows → JET on the party's entries → findings → workpaper), `macro_reconcile_instrument` (import statement → auto-match → list unmatched → assert balance). Every tool returns `next_actions`, stable handles, and a certificate id; the mapping from `verbs.toml` to tools is total — every CLI verb and daemon verb partitions disjointly into an exposed MCP tool or a registered `[[mcp.excluded]]` row classified into a two-tier security taxonomy checked by `registry-check` and `fa-mcp` parity tests: `permanent_host_only` (constitutional §14.2/§14.4/§14.5 boundaries — daemon process control `fad serve|status|stop`, host filesystem and secret key files `demo init`, `principal key`, `checkpoint witness|witness-key`, `produce`, `rule test`, `verify export`, host `fwc` connector subprocesses `bank fetch`, `export warehouse`, intrinsic System sweeps `schedule sweep`, capability issuance/inventory `capability issue|revoke|list|show`, and Human-only governance `book fork`, `party identifiers`, `case open|determine|rehearse|approve|post|disclose|close`, `recover projections|outcomes`, `close map`, `cash-policy define|activate`) and `pending_confirm_plan` (operations currently excluded only while `confirm_plan` or `fad`-hosted session governance is in flight, each pinned to a live non-closed `owner_bead` so closure forces either MCP promotion or explicit reclassification) — and at most 40 tools are exposed by default (many hosts degrade past that; the six core clusters `fa.orient`, `fa.book`, `fa.chart`, `fa.post`, `fa.read`, and `fa.time` expose 35 tools by default, while `fa.evidence`, `fa.draft`, `fa.forensics`, `fa.case`, `fa.notary`, `fa.govern`, and `fa.io` are discoverable on-demand through `fa.orient.capabilities` or a `--profile`); the parity gate compares the JSON schemas generated from `verbs.toml` with fastmcp's `Tool.input_schema`, not just names; amounts cross the MCP boundary only as strings (`"1234.56 USD"`), never as JSON numbers; every error is `{type, message, recoverable, data: {fix_hint, suggested_tool_calls, available_options}}`; mistake detectors catch floats, instants where dates are expected, summary accounts, closed periods, agents calling `approve` on their own draft, placeholder values (`YOUR_BOOK`), and broadcast-style scopes ("all accounts" on a write). Tool documentation follows the Do/Don't/Discovery/Examples/Common-mistakes template verbatim, generated from `verbs.toml`. A fake-CLI stub is not needed because the real CLI exists and routes to the same daemon; the MCP server's `robot_docs` explains both.

### 15.5 Query language

GQL (through the substrate) plus a namespaced FrankenAccounting profile: the profile is a **rewriter**, not an engine extension — `fa-query` compiles profile text to the native statements `Database::query` accepts (`FOR PERIOD P` ⇒ a join on the entry's `IN_PERIOD` edge to the period coded `P`, the period its posting resolved, so an adjustment period's entries never count in the normal period that shares its days, while `EFFECTIVE BETWEEN` bounds the leg's effective day and `EFFECTIVE AT d` keeps every leg effective on or before `d` (the stock `fa tb --as-of d` reads), each an `EffectiveSelector` the coordinate names; `AS KNOWN AT` ⇒ `FOR SYSTEM_TIME AS OF SEQ $seq` with the seq resolved per §7.1a; `AT BRANCH` ⇒ the host branch resolver, trunk only until R-BR, or a scenario scratch book; `CALL fa.<proc>` ⇒ executed in `fa-lantern`/`fa-statements` over the certified native result, admitted anywhere in the pipeline when the procedure is a pure per-row function such as `fa.open_amount`, and otherwise only as the first or last clause — each emitting its own certificate that wraps the substrate's `NativeResultCertificate`); `fa-conformance` pins the corpus of native statements the rewriter may emit, and only `Database::query` is targeted (§0.4 decision 10). The profile type-checks amounts: `sum`, `avg`, and comparison over `Amount` values of different units are refused at rewrite time (`FA-REF-189` QUERY_AMOUNT_LAW; the native read sums no decimal, so the profile computes amount aggregates exactly over the certified native rows), so an aggregate is always grouped by unit or explicitly converted under a named law. The profile adds the selectors of §7.4 as clauses (`FOR PERIOD`, `AS KNOWN AT`, `EFFECTIVE AT|BETWEEN`, `AT BRANCH`, `AS ORIGINALLY REPORTED`, `AS CURRENTLY STATED`, `AS REPORTED IN`), procedures as `CALL fa.<procedure>(…) YIELD …` (every §11 procedure, `fa.trial_balance`, `fa.statement`, `fa.explain_balance`, `fa.fold`), and `EXPLAIN (CERTIFICATE)` inherited. Examples:

```gql
-- Receivables over 90 days from related parties, as the books stood at fieldwork start
MATCH (l:Leg)-[:POSTS_TO]->(a:Account {code: '1200'})<-[:CONTROLS]-(:Subledger {kind:'AR'}),
      (l)-[:FOR]->(:DimensionValue)<-[:REPRESENTS]-(p:Party), (l)-[:IN_UNIT]->(u:Unit)
WHERE EXISTS { MATCH (p)-[:RELATED_TO|OWNS|CONTROLS*1..3]-(:LegalEntity {code:'ACME'}) EFFECTIVE AT l.effective_day }
FOR PERIOD 'FY2025' AS KNOWN AT '2026-02-01T00:00:00Z'
CALL fa.open_amount(l) YIELD open, age_days
WHERE age_days > 90
RETURN p.name, u.code, sum(open) AS exposure ORDER BY exposure DESC;   -- sums are per unit; the profile refuses a sum over mixed units

-- Every entry whose restatement lineage touched Q4, with the net effect
MATCH (e:Entry)-[s:SUPERSEDES {kind:'Restates'}]->(t:Entry) FOR PERIOD 'FY2024-Q4'
CALL fa.lineage_net(t) YIELD net_legs RETURN t, e, s.reason_code, net_legs;

-- Follow the money six hops out from a party within a window, by LIBR
CALL fa.trace('libr', {source: $party, from: '2025-01-01', to: '2025-06-30', max_hops: 6})
YIELD instrument, period, traced_amount, path RETURN *;
```

### 15.6 Worked workflows (the five readers)

**The agent closes a month.** `fa triage --json` → unmatched bank lines on instrument B1, two accrual tasks pending, period 2026-03 `Open`. `fa draft new close-03` → `fa bank import stmt.camt053.xml --instrument B1 --draft close-03` → `fa bank match --draft close-03 --json` (18 exact, 2 proposals) → `fa bank confirm M-7 M-9 --draft close-03` (refused: Agent profile cannot confirm heuristic matches; `fix: ask an approver to run fa bank confirm …`, logged) → `fa accrue --intent accrue_rent.json --draft close-03 --dry-run` (plan: legs, period decision `Open/Adjusting → Admit`) → `fa draft plan close-03 --json` (all plans valid) → `fa close dry-run --period 2026-03 --draft close-03` (statements, diff vs February, warnings: one round-amount manual entry) → `fa draft promote close-03` (refused `7`: promotion requires Approver; `next_actions: [fa draft show close-03 --json]` for the human) → the controller runs `fa draft promote close-03 --yes` → `fa period soft-close 2026-03`. Every refusal taught the next step; nothing touched trunk until a human did.

**The CPA audits FY2025.** The firm receives an Auditor capability pinned `known_at ≤ <engagement start seq>`. `fa export ads --period FY2025 --with-proofs` yields the GL detail in the AICPA layout with the accumulator checkpoint and range proofs; `fa verify bundle` on the firm's laptop confirms completeness. `fa jet --period FY2025 --json` and `fa benford --scope expenses` produce findings; `fa sample mus --population ar-open --seed 20260115 --interval 50000` yields a reproducible sample; `fa explain evidence E…` for each sampled item pulls the invoice and receipt documents; `fa assert-balance` records the bank confirmation; at year-end the firm signs the checkpoint as a witness (`fa checkpoint witness`) — the signature attests only "this root was observed at this time", never the ledger's content, so it creates no bookkeeping or management-function involvement under the independence rules (Regulation S-X Rule 2-01; AICPA ET 1.295). The client cannot alter FY2025 history during fieldwork without the firm's witnessed root exposing it.

**The FDIC examiner needs close-of-business positions.** `fa tb --effective-at 2026-04-10 --json` gives the positions by ledger date; `--as-known-at <seq>` adds what the bank's systems knew at that instant — the receiver wants the first, the examiner of controls the second, and they are different questions. Part 370 is a registered **profile**, not a trial balance: deposit `Instrument { kind: Deposit }` liabilities carrying ownership-right-and-capacity codes, `Party` participants (owners, beneficiaries, agents) as role-typed edges, aggregation per owner across accounts and capacities, provisional holds as `Pending` entries under the `receivership` capability, and `fa-formats` writers for the rule's prescribed output files (customer, account, account-participant, pending) at the end-of-day effective date — inside the 24-hour window the rule names. Every read is logged under the examiner's capability; `fa replay` reproduces each figure later.

**The trustee or receiver takes over.** `fa book fork receivership --at <appointment seq>` plus `fa hold place --scope book --authority '<order>'`: the pre-appointment trunk is locked under hold, the estate posts on the receivership branch (a scratch-book replay until substrate branches land) under the `Receiver` profile, pre-petition and post-petition are a branch boundary rather than a date filter, and the "as of appointment" statements are a certificate the court receives.

**The litigation consultant computes but-for damages.** `fa scenario fork but-for-breach --from 2025-07-01 --periods open-for-scenario --evidence D:<assumption>` (by the time of a lawsuit those months are closed; §7.3) → apply the counterfactual intents (the contract performed; the diverted receipts recorded) → `fa statement income --branch but-for-breach --for-period FY2025` vs trunk → `fa scenario diff` is the damages schedule with a certificate naming every assumption document; `fa bundle produce --certificate <that diff>` is the production, hash-certified, and states which months were closed; a scenario forked without that rule can go out as `--scope scenario:<name> --redaction privileged-v2`, which leaves the journal out and therefore could not show them; opposing counsel runs `fa-verify` and `fa replay` on the same bundle.

**The investigator traces funds.** `fa procedure run graph.related_party_exposure --entity ACME --json`, `fa procedure run graph.layering --window 2025 --json`, `fa trace libr --source P-412 --from 2025-01-01 --to 2025-12-31 --max-hops 8 --json` → findings with cited `BankLine`s and legs → `fa hold place --scope party:P-412 --authority 'GJ subpoena 26-114'` → `fa finding export --format md` as the workpaper; `fa access log --since …` shows the investigator's own trail for the privilege log.

### 15.7 The human surface

Human mode is plain-text tables that fit a terminal, with the same content as robot mode; `--table`, `--wide`, and `--csv` are formatting options. There is no TUI in 1.0 by product choice; `ftui` is eligible, and a `--watch` inline view is a registered post-1.0 scope decision. Web dashboards are downstream consumers of the robot contract.

### 15.8 Sandbox and fixtures

`fa demo init --scenario retail|bank|ponzi|shell-network|worldcom --seed 7` creates a fully populated book from `fa-gen` with planted facts documented in `README.md` of the demo directory, so an agent can practice every verb, every procedure, and every refusal on a realistic book that cannot hurt anyone; the scenarios are the same corpora Lantern's precision/recall is measured on (§11.10).

### 15.9 What an agent wants, mapped

| Want | Feature |
|---|---|
| One call that says what needs attention | `fa triage` / `fa.orient.triage` |
| To be unable to corrupt the books by accident | Agent profile: branch-confined, dry-run required, ceilings; period law; SoD at commit |
| Errors that say exactly what to do | Refusal catalog with `fix` and `alternatives`; `fa explain refusal` |
| Stable IDs to cite | `EntryRef{vid, digest}` and every handle in §4.9 |
| "Why is this balance X" | `fa explain balance` with fold proof and evidence heads |
| Deterministic output to diff | Canonical ordering, `SOURCE_DATE_EPOCH`, certificates |
| Typed intents, with raw legs when needed | Intent catalog + `PostEntry` |
| Evidence attached in the same call | `macro_record_with_evidence`; `evidence` on every intent |
| Bulk and idempotent | `PostBatch`, idempotency keys, outcomes durable before ack |
| A query language it already knows | GQL + the small FrankenAccounting profile |
| Discoverable contract in-tool | `capabilities --json`, `robot-docs`, `resource://fa/intents` |
| A sandbox | `fa demo init` |
| What-if without consequences | Drafts and scenarios |
| Safe, time-boxed access | Caveated capabilities with expiry |
| Reasons for refusals that cite policy | Every refusal names the registry row |
| Streaming for big extracts | NDJSON rows; `fa gl detail --stream` |
| No TUI, no silent failure, no prompts in non-TTY | Polish Bar, regression-tested |
| An audit-ready artifact in one command | `fa bundle produce`, `fa workpaper export` |

---

## 16. Determinism, Evidence Classes, and Verification Doctrine (Bet A5, part 2)

This is not a QA appendix; it is a design pillar with its own budget, inherited from the substrate's §15 and specialized to accounting.

### 16.1 Claim classes and registries

The substrate's lattice (`invariant > proof > bounded_model > statistical > slo > benchmark`) applies verbatim through `fgdb-claim`'s types, so an illegal justification is a compile error. `registries/invariants.toml` holds exactly the FA-INV IDs of Appendix F, each materialized as clauses with `checker_entrypoint`, `negative_test_entrypoint`, `owner`, `first_gate`, `status`, and `waiver = "forbidden"`; `evidence.toml` holds every Lantern detector's evidence row and every calibration row; `slo.toml` holds every §17 number. `claims_lint.toml` scans this plan, the README, and AGENTS.md both ways: every `FA-XXX-NN` marker resolves to a row, and every gate-table region cites a marker. `tools/registry-check` (std-only, like the substrate's) validates all of it and is itself a G0 deliverable.

### 16.2 The reference oracle (`fa-reference`)

A deliberately simple, single-threaded, obviously correct implementation of the full accounting semantics over canonical maps and vectors: posting with the balance law, period law, admissibility matrix, SoD, idempotency; registers as literal folds; bitemporal selectors as filters over `(effective_date, recorded_seq)`; supersession netting; two-phase resolution; escrow bounds as a check after every operation; allocation and FX under the laws; statement definitions evaluated by brute force; every Lantern procedure in its naïve form; the accumulator as a literal Merkle tree. Compiled for tests, fuzzing, and model checking only; never shipped; never optimized. Its dependency allowlist is `std`, `fa-time`, and `fa-registry` (the generated registries) — importing `fa-money`, `fgdb`, `fa-journal`, or any engine crate is a CI-rejected boundary violation (§6.1, §18.1), so the differential cannot be gutted by code sharing. The normative appendices and golden vectors outrank both implementations: a mismatch is triaged against the spec and never resolved by making the reference imitate the engine. **It exists before the first engine line**, which is also what lets FrankenAccounting's semantics be developed while the substrate's planned surfaces land (§2.5).

### 16.3 External oracles

- **Plain-text accounting.** `fa export beancount` and `fa export ledger` produce journals that `bean-check`, `bean-report`, `hledger balance`, and `ledger balance` evaluate; balances are compared cell-by-cell for every fixture book, including multi-currency and lot-tracked fixtures. Divergences are triaged against both specs (Beancount's rounding and price semantics differ by design; the documented divergence table is itself a conformance artifact). These tools are widely used, open, and independently implemented — a two-hop oracle to ground truth for the fold.
- **TigerBeetle semantic corpus.** A scenario corpus of two-leg, two-phase, linked, balancing, closing, and limit cases expressed in both TigerBeetle's API vocabulary and FrankenAccounting intents, with expected balance fields; FrankenAccounting must agree with TigerBeetle's documented semantics where the compat profile claims parity and document divergence elsewhere (N-leg entries, expiry sweeps).
- **AICPA ADS and SAF-T round trips.** Export → the published validators (where available) and schema checks → re-import into a fresh book → fold equality with proofs.
- **XBRL.** Exported instances validate against the taxonomy's calculation linkbase; a failed calculation check is a defect in a statement definition and fails CI.
- **`fa-verify`** as the independent verifier of the producer's bundles (independence discipline: a different crate with its own BLAKE3 and decoders).
- **Public-record forensic case studies.** Documented histories from public filings and investigation reports (WorldCom's line-cost capitalization, Enron's restatements, Lehman's Repo 105 balances, the BLMIS trustee's Exhibit B ledgers, XBRL-tagged restatements, a merger's purchase-price allocation) are replayed as end-to-end tests: a case model in `fa-oracles` and a runner in `crates/fa-cli/tests/cases.rs`. Every fact carries its provenance; a published tie-out is an exact observation on the constructed book, never a proof; a detection or refusal is stated for each encoding the record leaves open; and every case renders what it cannot show. The normative plan is `docs/FORENSIC_CASE_STUDIES_PLAN.md`, and its work items are beads labelled `case-studies`.
- **frankenscipy's `fsci_stats`** as a test-only differential oracle for Benford and sampling statistics — a registered *test-only* dependency, outside every posture closure, listed in `deny.toml`'s dev-dependency allowlist exactly like the external `hledger`/`bean-check` binaries the oracle harness shells out to (§18.4).
- **The substrate behavior suite** (`fa-conformance/substrate/`): one test per relied-upon substrate behavior — a point-read witness conflicts with a concurrent property write in both orders; `SnapshotAdvanced` then `refresh_snapshot`; `delta_since` is gap-free and `DeltaCursorRetired` triggers a rebuild; `create_vertex` refuses `AlreadyLive`; `execute_certified` then `replay` is byte-identical; `open_memory` parity with a directory book; `write_ordered` is one publication under `finish_with_crash` at every `CrashPoint`; and the call-path probes the audit asked for — post-vs-close in both orders, an entry into an empty period (the witness is the `Period` vertex, not a scan), concurrent double application of one receipt, a limited-account race through the `LimitCell` CAS. It runs on every `franken-stack.lock` bump and is the executable form of Appendix H's drift check.

### 16.4 Simulation-first (`fa-sim`)

The entire system — Folio, the register maintainer, the expiry sweep, Canon, Lantern, Notary, `fad` with its MCP and local transports — runs under the asupersync lab runtime with the substrate's lab VFS: seeded deterministic scheduling, virtual time, torn writes, bit flips, ENOSPC, fsync lies, crash points at every barrier of the posting pipeline (between plan and commit; between commit and ack; between delta consumption and watermark publication; between checkpoint computation and checkpoint publication; between case approval and case post; between bundle production and bundle hand-off), and DPOR over the declared interleavings that matter: post vs close, two agents applying the same receipt, promotion vs a trunk post to the same account, a restatement vs a reopen, an expiry sweep vs a manual void. Every failure is a seed with a crashpack and a replay command; failing runs shrink themselves (delta debugging inherited). Lab-vs-live dual runs compare traces for the Genesis slice scenarios.

### 16.5 Consistency oracles (in-sim, continuous)

After every committed transaction in a lab run: balance law on every entry; register-equals-fold on every touched cell; subledger-equals-control; admissibility of every entry for its period's state at commit; SoD on every approval; idempotency outcome stability; supersession acyclicity and exact negation of reversals; accumulator consistency (each root extends the previous); escrow conservation (rights + custody = capacity); bitemporal monotonicity (a known-at view never changes once its seq is passed); projection-equals-payload for legs; erasure leaves amounts intact and downgrades grades attributably. Oracles are implemented against the reference engine, not against the engine's own types, wherever practical.

### 16.6 Differential, metamorphic, and property suites

Model-generated intent histories run against both engines and compare every outcome, register, statement, and finding. Metamorphic laws: the fold is invariant under reordering of commutative entries within a period; reversal-then-replacement equals replacement for every register; posting on a draft and promoting equals posting on trunk; a scenario replay equals a branch when both exist; export-then-import is identity on folds; a register rebuilt from the journal equals the maintained register; a bundle produced twice is byte-identical; compaction, checkpointing, and retention cuts never change any certified result inside the retained range; redaction never changes an amount; calendar generation agrees with a brute-force day-walker. Property suites for Abacus (§6.7), for calendar arithmetic (exhaustive over 1900–2100), for the admissibility matrix (exhaustive), and for the refusal catalog (every refusal has a `fix` that, applied, succeeds on the fixture).

### 16.7 Formal anchors (scoped, honest)

Lean: `Amount` group laws; rounding bounds per law; allocation conservation per law; balance-law preservation under reversal, replacement, and reclassification; supersession-net correctness; bitemporal visibility (an entry is visible at `(known_at, effective)` iff its `recorded_seq ≤ known_at` and its `effective_date ∈ effective`); the period state machine's reachability (no path from `Locked` to `Open` without a `Reopen` control entry carrying a case); escrow bound preservation under the registered transitions. TLA+/TLC: the close run as a DAG under crashes; the restatement case life cycle with dual control; the two-phase hold with expiry sweep and concurrent manual resolution; draft promotion against a moving trunk. Every model states its bounds; trace export demonstrates captured executions are allowed by the spec; none of this is called a proof of the implementation.

### 16.8 Fuzzing

Every `fa-formats` reader (camt, BAI2, OFX, MT940, CSV layouts, Beancount/Ledger text, ADS, SAF-T, XBRL instance), the Canon parser and IR decoder, the bundle decoder, the certificate decoder, the robot-mode request parsers, and the MCP argument normalizers — each with a corpus and a crash/timeout/memory budget in CI.

### 16.9 The gauntlet

Before every release, the convergent multi-round honest-evaluation gauntlet (the suite's `running-the-gauntlet` discipline) runs: oracle and differential harnesses, metamorphic suites, surface-parity audit (CLI vs MCP vs API against `verbs.toml`), the agent-ergonomics Polish Bar scorecard with fresh-context simulated agents attempting the canonical tasks of §15.6, honest performance versus the reference machine's pinned baselines, and a release-readiness scorecard whose every row names its evidence class.

### 16.10 Publish

Target four papers or tech reports: (1) *The Palimpsest Ledger: bitemporal restatement semantics for immutable books*; (2) *Balance = Fold: certified registers over a content-addressed journal*; (3) *Tracing as code: reproducible constructive-trust tracing and Ponzi-flow detection on a temporal money graph*; (4) *Agent-operated books: typed intents, dry-run plans, and structural segregation of duties*. Ambition includes the receipts.

---

## 17. Performance Doctrine and Targets

Reference machine: 32-core/64-thread, 256 GB RAM, PCIe-4 NVMe, single node. Every number is a provisional `EmpiricalGate` (`slo.toml` row), activated only when its benchmark manifest pins CPU, kernel/filesystem/mount, NVMe model and measured fsync distribution, toolchain, substrate revision, book configuration (retention, FEC, encryption, register definitions), fixture (an `fa-gen` book by seed), concurrency, result consumption, and comparison rule. Every gate names its operation class (Appendix G) and must be derivable from the substrate's barrier chain for that class: a posting-latency gate below `barrier_count × pinned fsync p50` is a registry error that fails CI. The standing laws are the substrate's six (no benchmark-only semantics; distributions not averages; never hide compaction or register maintenance; memory is a metric; adaptive numbers disclose their policy; no unpriced protocol weight) plus one of our own: **no "balance read" number is published without stating whether it was served at the watermark or with a tail fold, and the tail length.**

| Domain | Provisional gate |
|---|---|
| Single-entry post (one publication, two ordered syncs, with projections, 2–6 legs) | p50 ≤ 2 × the pinned fsync p50; p99 < 15 ms warm; the sustained *unbatched* rate is bounded above by `1 / (2 × fsync p50)` by derivability on today's single-writer handle and is reported, never gated, until group commit lands (Appendix H R-GC) |
| Batched post (`PostBatch`, N ≤ `max_batch_entries`) | ≥ 20k entries/s sustained at N = 100 on one writer with full durability, encryption, and FEC on; batch p99 < 60 ms |
| Bulk migration (50M legacy lines) | ≥ 500k legs/s into sealed storage via the substrate bulk protocol; opening-balance attestation computed in the same run |
| Balance read at watermark (`SnapshotQuery` class) | p99 < 50 µs warm; tail fold ≤ 1 µs per tail leg, tail length reported |
| Trial balance, 100k leaf accounts, at watermark | < 200 ms; certified against fold |
| Full register rebuild from journal (10M legs) | < 10 s on the reference machine; digest-equal to maintained registers |
| Register watermark lag under sustained post gate | p99 < 250 ms behind head; lag is a reported `slo` row, never an invariant |
| Known-at trial balance (any retained seq) | < 2.5× the head trial balance for the pinned retention fixture |
| Close dry-run (1M-entry period, 40 tasks) | < 30 s to statements and diff |
| Restatement diff certificate (3 periods, 200 statement lines) | < 5 s |
| Bundle production (10k entries with evidence heads and proofs) | < 5 s; `fa-verify` of the same bundle < 2 s on a laptop class machine; per-entry inclusion proof verify < 100 µs |
| Lantern: JET suite over 10M legs | < 20 s total; Benford first-two-digits < 3 s; duplicates < 10 s |
| Lantern: `graph.layering` over a 1M-party, 20M-flow projection, 6 hops | < 60 s with CGSE witness; `trace.libr` over 1 instrument-year < 1 s |
| Consolidation (20 entities, 2M entries each) on a branch | < 2 min to certified consolidated statements |
| Accumulator checkpoint | O(log n) peaks; signing < 10 ms; witness round-trip reported, never gated |
| Totals-only balance proof (one account, 100k entries, §13.1) | < 10 s to produce and verify; the index is rebuilt from the whole checkpoint prefix, so the cost grows with the book until fa-u3zf maintains it in commit order |
| CLI first-try latency (`fa triage --json`, warm daemon) | < 100 ms; bare `fa` with no book < 50 ms |
| MCP tool round-trip (read-class) | < 20 ms over stdio excluding the read itself |
| Memory: bytes per live leg (payload + projections + indexes + registers + accumulator) | reported with component breakdown; provisional ceiling 400 B/leg at steady state |
| Endurance: 24 h sustained post at 50% of gate | no unexplained RSS drift; register lag bounded; compaction debt bounded in the substrate's model terms |

Method: every gate has a bench binary, a committed baseline, a variance budget, and a flamegraph on regression; the harness is deterministic (seeded `fa-gen` workloads, pinned schedules). Performance work follows the house discipline: profile → remove one contention or allocation → re-verify determinism and the oracles → commit with evidence, one lever per change.

---

## 18. Workspace Layout and the Build-It-Ourselves Inventory

### 18.1 Crates (`fa-*` workspace, layered; Cargo-enforced boundaries per the substrate's `workspace_topology.toml` pattern)

| Layer | Crates |
|---|---|
| Foundation | `fa-types` (ids, handles, canonical encodings, claim re-exports), `fa-money-core`, `fa-money` (Abacus), `fa-time` (Almanac calendars and selectors), `fa-registry` (generated registry readers), `fa-claim` (thin re-export of `fgdb-claim` with FA ids), `fa-sim-harness` (the lab-runtime harness every later crate's tests run under — present before the first kernel line) |
| Model | `fa-model` (REA schema, symbols, entry classes, admissibility, labels/edges as typed builders, control payloads) |
| Laws (pure; no I/O; stripped `Cx`) | `fa-canon` (language, type checker, IR, interim evaluator, VM adapter), `fa-policy` (caveat evaluation, SoD policy evaluation, ceilings, evidence-minimum policy), `fa-intents` (intent schemas and plan types) |
| Kernel | `fa-journal` (Folio posting kernel: calls *down* into Laws for rule evaluation and authorization; write path; projections), `fa-registers` (maintainer, checkpoints, folds), `fa-escrow` (balance-limit and usage reservation cells), `fa-palimpsest` (supersession, netting, case and lifecycle state machines — produces no reports) |
| Evidence | `fa-docket` (documents, custody, attestations, bank lines, erasable fields), `fa-notary` (accumulator maintainer in commit order, checkpoints, scope index, bundles, certificates) |
| Analytics | `fa-statements` (definitions, report engine, restatement diffs over two coordinates), `fa-concordat` (multi-book, intercompany, consolidation, FX translation), `fa-lantern` (procedures, findings, tracing laws, projections), `fa-query` (the GQL profile rewriter) |
| Governance | `fa-steward` (capability issuance, profiles, access audit — evaluation lives in `fa-policy` below the kernel) |
| Interop | `fa-formats` (ADS, SAF-T, XBRL, camt/pain, BAI2, OFX, MT940, CSV, QBO, Beancount/Ledger, load files) |
| Surface | `fa-verbs` (the verb registry and parity checker), `fa` (embedded API facade and the *orchestrator* of multi-crate workflows such as case rehearsal = statements over a scratch book + diff), `fa-demo` (production-safe synthetic-book generator for `fa demo init`; no dependency on the reference oracle), `fa-cli` (`fa` binary), `fad` (daemon: writer lease, local RPC, hosts MCP), `fa-mcp` (fastmcp adapter) |
| Verification | `fa-reference` (own limb arithmetic; no engine crate), `fa-sim` (scenarios over `fa-sim-harness`), `fa-oracles`, `fa-gen` (labeled fraud corpora; may depend on `fa-demo`), `fa-bench`, `fa-conformance`, `fa-fuzz`, `fa-verify` (std-only; outside every posture closure except its own) |
| Tooling | `tools/registry-check` (std-only), `tools/xtask` |

Rules: a crate may depend only on its own or lower layers, and the layering above is a legal DAG by construction — the kernel reaches rule evaluation and authorization by calling *down* into the Laws layer, Palimpsest never calls Statements (the facade orchestrates), Notary consumes the kernel's delta feed, and `workspace_topology.toml` plus the beads work graph are both checked acyclic in CI; `fa-reference` and `fa-verify` have registered allowlists (`fa-reference` depends on no engine crate and on no substrate crate — "no engine dependency" and "no foundation dependency" are both true for it, which is why it carries its own arithmetic); no crate is created before its first real slice (no empty prototype crates); every crate root is `#![forbid(unsafe_code)]`; posture closures (`fa`, `fa-cli`, `fad`+`fa-mcp`) contain no test-only or packaging crates; `fa-mcp` is the only crate allowed to depend on `fastmcp-rust`.

### 18.2 Registries (`registries/`, validated by `tools/registry-check` at G0)

`constitution.toml` (claim classes, constraints FA-CON-01…14, the six bets), `invariants.toml` (FA-INV spine), `evidence.toml`, `slo.toml`, `checker_index.toml`, `proof_lanes.toml`, `threat_model.toml`, `workspace_topology.toml`, `foundation_dependencies.toml` (Appendix H as data: each substrate capability, status, interim posture, tracking bead), `symbols.toml`, `object_schemas/*.toml` (Appendix A as data, with the construction order and digest recipes), `units.toml` (unit versions and scale-conversion laws), `rounding_laws.toml`, `allocation_laws.toml`, `fx_laws.toml`, `lot_laws.toml`, `conversion_laws.toml`, `tracing_laws.toml`, `entry_classes.toml`, `supersession_kinds.toml`, `period_states.toml`, `admissibility.toml`, `reason_codes.toml`, `relationship_bases.toml`, `evidence_policy.toml`, `intents.toml`, `procedures.toml`, `capability_caveats.toml` (with the closed `ops` list), `sod_policy.toml`, `verbs.toml` (with the MCP mapping and registered exclusions), `exit_codes.toml`, `refusal_catalog.toml` (one exit per refusal), `formats.toml` (one owner crate per reader/writer), `robot_schema/*.json`, `bundle_schema/*.toml`, `operation_costs.toml` (Appendix G), `claims_lint.toml`.

### 18.3 Built in-house versus consumed

**Built here:** the accounting semantics and contracts in §2.7, reusing suitable suite primitives such as exact rational arithmetic. **Explicitly not built:** the storage engine, MVCC/SSI, system time, valid-time contracts, branches, incremental views, indexes, capability compilation, the audit pipeline, replay manifests, RaptorQ, encryption, the lab runtime, networking, supervision, the MCP protocol machinery, graph algorithms. Accounting laws remain owned here and deterministic under the lab runtime; their primitive implementations can come from other owner-maintained Franken projects.

### 18.4 Dependency policy

The sources below describe the existing integration, not an exhaustive list of eligible projects. Under the owner's 2026-10-10 clarification, adopting another Franken project adds its exact pin, source allowlist and actual transitive wrapper paths in the same change. Existing wrapper restrictions cannot be used as an indirect veto of that adoption. FrankenSymPy's rational integration is specified in §6.1 and tracked by `fa-pri`.

`Cargo.toml` pins `asupersync = { git, rev = "df38967b…", version = "=0.5.0", default-features = false }` plus `[patch.crates-io] asupersync = { git, rev = "df38967b…" }` so `fastmcp-*` (which pins the registry `=0.5.0`) and `fgdb` share one `Cx` (§0.4 decision 9); `frankengraphdb` crates by git `rev`; and `fnx-classes`/`fnx-algorithms = { git, rev = "9d710b1c…" }` at the revision `fgdb-prism` pins to avoid duplicate graph types. `fsym-bigint`, `fsym-rational` and `fsym-budget` use one exact FrankenSymPy revision. `fastmcp-rust` uses the 0.12.0 backport at Git revision `486efea3` in the `fa-mcp` posture. `deny.toml` lists the permitted Git sources and requires revision pins. `franken-stack.lock` records the revisions; each pin change updates its lock entries and is verified against the other foundations.

| Dependency | Source | Pin | Features | Closures |
|---|---|---|---|---|
| `asupersync` | git `Dicklesworthstone/asupersync` | rev `df38967b85ea4fc85987340254de8745431efe3f` (= 0.5.0) | `default-features = false`; `tls` in `fad`/`fa-cli`; `test-internals` in dev-dependencies | all |
| `[patch.crates-io] asupersync` | same git rev | — | — | makes fastmcp's registry `=0.5.0` resolve to the same crate |
| `fgdb`, `fgdb-types`, `fgdb-bigint`, `fgdb-claim`, `fgdb-evidence`, `fgdb-crypto` | git `Dicklesworthstone/frankengraphdb` | rev pinned in `franken-stack.lock` (`b323bd17` at plan time) | default | `fa`, `fa-cli`, `fad`, `fa-mcp` (never `fa-reference`, `fa-verify`) |
| `fnx-classes`, `fnx-algorithms` | git `Dicklesworthstone/franken_networkx` | rev `9d710b1c33e99412c94de7fa4de2f7ce4954110f` (the rev `fgdb-prism` pins) | `default-features = false` | Already transitive in the `fgdb` posture closures through `fgdb-prism`; direct `fa-lantern` consumption is planned |
| `fastmcp-rust` | git `Dicklesworthstone/fastmcp_rust` | rev `486efea3d89f39201d4ae42b155ee5a6b52a40b7` (= 0.12.0) | default | `fa-mcp` only |

`cargo metadata` in CI proves exactly one `asupersync`, one `fnx-classes`, and one `fgdb-types` package id per posture closure; a second copy fails the gate. `deny.toml` bans tokio, async-std, smol, rusqlite, sqlx, chrono, time, rust_decimal, bigdecimal, num-bigint, arrow, polars, petgraph, hyper, axum, reqwest, tantivy, and serde/ring except through exact wrappers — `[bans] deny = [{ name = "serde", wrappers = ["fastmcp-core", "fastmcp-server", "fastmcp-transport", "fastmcp-protocol", "fastmcp", <the asupersync wrappers the substrate already lists>] }, { name = "ring", wrappers = [...] }]` — and because `cargo deny` bans are workspace-global, posture confinement is enforced operationally by `scripts/check-forbidden-deps.sh` running `cargo tree -e normal -p fa -p fa-cli --invert serde` (and `ring`) and failing on any hit: that is what "confined to the `fa-mcp` posture closure" means. Test-only dependencies are a separate, registered allowlist (`[dev-dependencies]` only; `fsci-stats`; the external `hledger`, `ledger`, and `bean-check` binaries invoked by the oracle harness) that `cargo tree -e normal` proves absent from every posture closure; nothing enters it without a registry row. `franken-stack.lock` records each foundation's git commit and checksum. `scripts/check-forbidden-deps.sh` and `cargo deny` run in `scripts/check.sh`.

---

## 19. Workstreams and Convergence Gates

No MVP and no substitute architectures. Work is sequenced by dependency and converges through constitutional gate G0 plus four integration gates; the substrate's planned capabilities are consumed when they land (Appendix H), and the interim postures are themselves gated.

**Gate G0 — Constitutional Contracts (before any engine code):** every registry in §18.2 materialized with its schema and first rows; the FA-INV spine of Appendix F with clause activation predicates, checker entrypoints, and `waiver = "forbidden"`; the threat model; the admissibility matrix with its exhaustive generated test; the unit, law, class, intent, procedure, caveat, verb, exit-code, and refusal catalogs frozen at major 1; the canonical object schemas of Appendix A with `BodyDigest` recipes and golden vectors; the bundle and certificate schemas marked `externally_verifiable`; the robot-mode envelope and schema fixtures; the operation-cost registry (Appendix G) with the derivability law; `foundation_dependencies.toml` with every row's status checked against the substrate on the G0 date; `tools/registry-check` green; `scripts/check.sh` with the verdict contract; README/AGENTS synchronization checks. No workstream may invent a missing semantic choice locally.

| WS | Name | Contents | Depends on |
|---|---|---|---|
| W1 | Bedrock | `fa-types`, `fa-money` (exact mul/div, laws, allocation, FX with Lean lanes), `fa-time` (calendars, periods, selectors, exhaustive tests), `fa-registry`, `fa-model` symbols, `fa-sim-harness` (lab runtime, crash points, oracles scaffold — before the first kernel line), `fa-reference` (the full semantics oracle with its own arithmetic), `fa-demo`/`fa-gen` (synthetic books) | G0 |
| W2 | Folio on the substrate | `fa-model` schema install as journaled schema effects; `fa-journal` posting pipeline with the balance law, leaf-only, unit policy, dimensions, idempotency, batches; projections; `fa-registers` maintainer over `delta_since` with checkpoints and verify-by-fold; two-phase entries and the expiry sweep; interim balance limits; subledger constraints; application and matching; the Genesis slice | W1 |
| W3 | Almanac + Palimpsest | Period state machine as control entries; admissibility at commit with point-read witnesses; selectors; close runs as DAGs with dry-run on drafts; auto-reverse and recurring schedules; entry classes; supersession lineage and netting; restatement cases with dual control and diff certificates; erasure and holds; migration | W2 |
| W4 | Docket + Notary | Documents (inline/external, public commitments, chunk trees), import receipts, attestations and balance assertions, bank statement parsers and bank lines, erasable fields; the journal accumulator maintained **in commit order off the write path** (§13.2) with leaf envelopes and the scope index; checkpoints and witnesses; certificates on every read; bundle format and production profiles; `fa-verify` with its own BLAKE3, Ed25519, and golden proofs | W2 |
| W5 | Teller | `fa-verbs` registry and parity checker; `fa` facade; `fa-cli` with robot mode, exit codes, refusal catalog, intent inference, mega-commands, doctor; `fad` daemon with writer lease and local RPC; `fa-mcp` over fastmcp with clusters, resources, macros, mistake detectors; Polish Bar regression tests; agent simulations of §15.6 | W2–W4 (early slices from W2) |
| W6 | Canon | Language, type checker, IR, interim evaluator under stripped `Cx`; intent catalog bound to rule families; dry-run plans and `confirm_plan`; golden corpora; backtesting; activation with dual control; VM adapter when R-VM lands | W2, W3 |
| W7 | Statements + Concordat | Statement definitions and the report engine with certificates; comparatives and restatement views; multi-book; intercompany constraint; consolidation runs on drafts/branches; revaluation and translation rules; regulatory schedules; XBRL export | W3, W4, W6 |
| W8 | Lantern | Procedure registry; JET, digit, duplicate, sequence, cutoff, aging, reconciliation, sampling; graph procedures over the money-flow projection with `fnx`; tracing laws; solvency and lookback; findings and workpapers; evidence rows and calibration; precision/recall on `fa-gen` scenarios | W2, W4, W7 |
| W9 | Interop + conformance | `fa-formats` readers/writers; ADS and SAF-T with proofs; Beancount/hledger differential oracle; TigerBeetle semantic corpus; XBRL validation; fuzz corpora | W2, W4, W7 |
| W10 | Verification + release | `fa-sim` scenario campaigns and crash matrices accrued per workstream over the W1 harness; oracles; metamorphic suites; TLA+ models; gauntlet; benchmark manifests and baselines; papers | all (the harness itself is W1) |
| W11 | Post-1.0 | TigerBeetle-compatible transfer API profile; FrankenAccounting over `fgdbd` (networked multi-tenant posture); `fa-frames` packaging boundary; substrate-branch materialization of drafts; Ripple-backed registers; storage-level MMR cross-anchoring; macOS/Windows filesystem profiles as the substrate ships them | 1.0 |

**The Genesis slice.** The first integration draws, by design, on W1, W2, and the following named *first slices* needed before their behavior is enabled — the period state machine and admissibility matrix from W3, the certificate wrapper and `fa-verify` of a trivial bundle from W4, the robot envelope and exit codes from W5, caveat evaluation from `fa-policy`, and real PostEntry, IntentHeader and Plan types from `fa-intents` — each registered as a clause-level first slice with its checker live before the behavior it enables (FA-INV-01/02/03.core/04/05.minimum/06/07.core/09/10.core/11.core/14.leaf-and-consistency/15.core/16). It proves, end to end and under the lab: create a book → install the chart and calendar as journaled schema effects → post a balanced two-leg entry via `PostEntry` through admit/resolve/laws/plan/commit → the derived legs exist and equal the payload → the register maintainer advances and `balance = fold` → crash at every barrier (between plan and commit, commit and ack, delta consumption and watermark) and recover → `fa tb --json` returns the certified trial balance → `fa verify registers` is green → an unbalanced proposal is refused with exit `3` and the per-unit imbalance → a post into a `Closed` period is refused with exit `7` and the matrix cell → `fa replay` reproduces the trial balance bytes. No stub register, no post-filter capability, no float, no wall clock.

W2 takes the real first fa-intents slice needed by Genesis before Folio's first slice. W6 later extends that same Laws-layer abstraction for Canon. This is a schedule clarification, not a crate-cycle remedy or no-op evaluator; rule-driven intents remain unsupported until their real Canon slice and law checkers exist.

**Gate G1 — "The Journal Lives":** Genesis slice green under lab and live; the Genesis clause set (FA-INV-01, 02, 03.core, 04, 05.minimum, 06, 07.core, 09, 10.core, 11.core, 14.leaf-and-consistency, 15.core, 16) live with checkers and the remaining clauses registered dormant with their activating workstream named; registers verified by fold on every fixture; idempotency and batches under crash; the reference differential over model-generated histories; the robot-mode envelope and `fa triage`, `fa post`, `fa tb`, `fa explain balance`, `fa doctor` at the Polish Bar; `fa-verify` verifies a produced bundle of the Genesis book.

**Gate G2 — "Time and Truth":** period state machine, admissibility matrix, and witness-resolved post-vs-close races proven in both orders; selectors including `AS ORIGINALLY REPORTED` and `AS REPORTED IN`; supersession netting and restatement cases with diff certificates; two-phase entries with expiry sweeps under lab; documents, custody, attestations, balance assertions; accumulator continuity and witnessed checkpoints; FA-INV-03/07/08/10/14 live; the Beancount/hledger differential green on all fixtures; Canon rules with golden corpora and backtests; dry-run plans with `confirm_plan`.

**Gate G3 — "Agents and Auditors":** the full verb registry across CLI/daemon/MCP with the parity gate green; fresh-context simulated agents complete every §15.6 workflow with zero `useless_error` outcomes in the intent corpus; SoD and caveats enforced at commit (FA-INV-10 full); statements and consolidation certified; Lantern's procedures with evidence rows and measured precision/recall; ADS/SAF-T exports with proofs; `fa demo init` scenarios; the gauntlet's surface-parity and ergonomics scorecards published.

**Gate G4 — "Published":** all activated §17 manifests green and public; conformance matrices (ADS, SAF-T, XBRL, Beancount/hledger, TigerBeetle corpus) published with documented divergences; every FA-INV clause live or its capability absent from the manifest; the papers match the proven scope; `fa-verify` released as a static binary with golden proofs; 1.0.

---

## 20. Risks and Mitigations

| Risk | Reality check | Mitigation |
|---|---|---|
| The substrate is unreleased and several load-bearing surfaces are planned (valid time, branches, Ripple views, escrow, MMR, UDF VM) | True; it is also being completed in parallel by a swarm, and the owner's call is to build on it | Appendix H names every dependency, its status, its interim posture, and its bead; the reference oracle and W1 do not depend on the substrate *engine* at all (`fa-reference` depends on no foundation crate either and carries its own arithmetic); interim postures are permanent-correct designs (intent-log drafts, journal-level accumulator, `delta_since` maintainer) rather than throwaways; a substrate regression is caught by the pinned `rev` and `franken-stack.lock` |
| Hot-account contention before escrow lands | Real on cash and clearing accounts | Registers off the posting path; the `LimitCell` reservation cell only for limited accounts (§5.5); the abort-rate gate is reported in both postures |
| Period law and SoD at commit raise abort rates for long-running agent sessions | They will, by design | Dry-run plans are cheap; `PlanInvalidated` carries a fresh plan; agents work on drafts and promote in one batch |
| Exact arithmetic without a decimal crate | `CanonicalDecimal` lacks mul/div; building it is real work | `fa-money` is W1 with Lean lanes and exhaustive vectors; `fgdb-bigint` provides the wide intermediates; nothing else in the system may do arithmetic on amounts |
| Calendar and date arithmetic bugs | The classic source of "wrong period" defects | Brute-force reference over 1900–2100; golden vectors for every calendar kind including 53-week years; no external crate to disagree with |
| Legal and regulatory claims overreach | A plan that says "FRE 902(14)-compliant" is a liability | §13.4's rule: state technical predicates, never admissibility or compliance; counsel maps |
| Forensic detectors produce false accusations | Statistics are not invariants | Claim typing (§11.9); findings are observations with evidence; thresholds are decision cards; precision/recall measured on labeled corpora and published |
| Agent surface drift between CLI, daemon, and MCP | Three surfaces will diverge without a gate | `verbs.toml` is the single source; the parity checker fails CI; the Polish Bar regression tests pin every applied ergonomics change |
| fastmcp_rust pins a different nightly and carries serde/ring | Confined to one posture closure | `deny.toml` per-crate allowlist; `fa-mcp` built on this repo's pin with the drift tracked as a bead; the daemon's local RPC does not depend on fastmcp |
| Scope creep toward an ERP | Every subledger invites workflow | Anti-goals in §0.3; subledgers are modeled as books and control constraints, never as workflow |
| Erasure obligations versus immutability | A real legal tension | Typed tombstones, attributable grade downgrade, legal holds, amounts never in scope (§8.5) |
| Performance versus a single-core batched engine | FrankenAccounting will not match TigerBeetle's transfer throughput, and should not claim to | The §17 gates are derived from the substrate's barrier chain; the product claim is a system of record with proofs, not a payments core; the compat profile states its envelope |
| Restatement semantics misread by practitioners | "Big R / little r" and retrospective application have edge cases | Cases are explicit objects with kinds and disclosure documents; the diff certificate makes the effect visible; the matrix is exhaustive and generated |
| The plan is too long to act on | A fair worry | §19 decomposes into beads with the dependency graph intact; every section names its registry rows and gate |
| Single-writer embedded handle | All throughput is one process holding one `&mut Database`; multi-agent concurrency is interleaved `WriteTxn`s whose conflicts are first-committer-wins aborts | The honest number is the abort rate under the §17 fixtures, not a contention gate; drafts promote as batches; group commit is a substrate row (R-GC) |
| Substrate parser instability | Several statement parsers race upstream during consolidation | `fa-query` targets `Database::query` only and `fa-conformance` pins the exact native statement corpus it may emit |
| Recovery fences | `RecoveryRequired`/`ensure_readable` refusals from the substrate | Map to `exit 5` with `fa doctor` guidance; `fad` never auto-repairs; the operator runs the substrate's recovery procedure |
| Retired delta cursor forces a full register rebuild | Real whenever checkpoint cadence lags retention | `checkpoint_cadence ≤ retention_floor` is an `slo.toml` row; the 10M-leg rebuild gate (§17) bounds the cost |
| Substrate HLC absent | `AS KNOWN AT <instant>` resolves through journaled ticks only | §7.1a ticks are a permanent corroboration design; the upstream HLC bead is tracked (R-HLC) |

---

### 20.1 Reality check and bridge plan — 2026-10-23

**Assessment: a substantial accounting implementation, with a useful demonstrated
slice, but the six-bet system and G0–G4 acceptance are not yet established.**
This section records an audit and remaining work; it neither changes the target
contracts above nor closes implementation beads. The generated workflow scoreboard
is a sample of commands, not a percentage of the complete product delivered.

#### Current-cut refresh (2026-12-21)

**Decision. Keep 1.0 unqualified.** The ledger core is real. The project cannot
currently prove that, close work, or release. No bead has closed since 2026-10-26;
397 were live when this check began.

**Why nothing closes.** Two independent causes, both fixable now:

1. `cargo deny --locked check` fails on every tree (RUSTSEC-2026-0620, -0649, -0650,
   -0659 and three yanked serde crates). So no Tier-1 PASS can exist, and
   `close_bead.sh` needs one. Two routes were tried in scratch copies (fa-r8zg.4).
   - **Route A, backport (preferred first step):** nkeys 0.5.0 on asupersync 0.5.0, serde
     1.0.230 and serde_json 1.0.157 on FastMCP 0.12.0, and a matching FrankenGraphDB
     repin. It resolves to one runtime with advisories ok. Compilation and tests are unproven.
   - **Route B, full bump** to the current upstreams (asupersync 0.7.0). `fa-journal` alone
     has 72 compile errors, 59 from one changed signature. Crates above it were not reached.
2. The bead graph held a loop through the closure rule. The verdict bead (fa-0hs4.2) was
   blocked by 24 beads that need its verdict to close. Those edges are now `related`, and
   the same beads block fa-wwip, so the release closure lost nothing. fa-r8zg.17 makes a
   gate refuse this shape.

**Defects in claims the product already makes.** All were found by reading source at
ad471fce and then reproduced on a real binary: the first three on a build of the
2026-12-21 working tree, the last two on a 2026-12-11 build. Each bead records what its run
did not cover. The first four now block release qualification (fa-wwip).

| Defect | Goals | Bead |
|---|---|---|
| A caller can award its own document the `Connector` grade and skip human review (since 347fd6cc). | V14, V19 | fa-r8zg.16, then .22 and .25 |
| Versioning the book's own base currency breaks functional reports, receipts against invoices raised before or after the change, and (from code only) limited accounts, with no undo. | V12, V26 | fa-r8zg.18 refuses it now; .23 makes it work |
| An FX-valued intercompany pair posts, and consolidation then reports the book as corrupt (since d18f40c7). By the code this affects every period; the run covered the pair's own period. | V27 | fa-r8zg.19 |
| Every certified procedure run says `split_conformal_calibrated` once the population reaches 100. The choice depends only on entry count. A real calibration command exists, but no run consults its result. | V28, V29 | fa-r8zg.20 |
| With no keys registered, one person typing two `--as` names satisfies dual control, and nothing warns. | V19 | fa-z46b |

**One law behind two of these.** Admission learned a new entry shape before every reader
did. In an append-only book that cannot be undone. The rule is now explicit: the set of
admissible histories lies inside every reader's domain, so a reader returns a result or a
registered refusal and never `Corrupt`. fa-r8zg.21 enforces it twice: exhaustive matches
make an undecided shape fail to compile, and a pairwise covering array over
(shape x reader) tests that the declared answers are true.

**Missing capabilities that had no bead:** changing an account's balance limit
(fa-r8zg.26), reclassifying a foreign-currency amount (fa-r8zg.27), telling approvers that a
Canon rule has no ceiling (fa-r8zg.24), and an independent oracle for consolidation and
non-controlling interest (fa-r8zg.28).

**Goal status, V01–V40.** 3 working, 33 partial, 1 regressed, 3 unproven. These come from
code reading, local probes and static gates. The test suites had not finished when this was
written, so "working" here is weaker than a passing verdict.

| Status | Goals |
|---|---|
| Working | V02 (once periods are materialized), V05, V06 |
| Regressed | V14 |
| Unproven | V34 and V38 (0 of 20 SLOs activated), V36 (no release exists) |
| Partial | all others. V33 improved: the 7 Lean modules build. The TLA+ models and the external ledger comparisons have not run on this host. |

**Would finishing every bead close the gap?** Closer than before, but no. Erasure (fa-v74)
waits for an owner decision, and its old acceptance tests passed without any erasure; they
are now stricter. Native branches, escrow and valid time depend on upstream work. The
retroactivity rule for lot-policy changes is undecided (fa-0hs4.9).

**Order of work.**

1. Route A in the three upstream repositories, then one pin change here (fa-r8zg.4).
2. Land the two containment fixes, fa-r8zg.16 and .18. Both are small, and each stops
   permanent damage to a book.
3. Run the first full verdict (fa-0hs4.2). Attribute every red.
4. Close the backlog that waits only on a verdict, before opening new feature work.
5. Then fa-r8zg.19, .20 and .21, followed by the capabilities above.

#### Current-cut refresh (2026-12-11)

**Decision. Keep 1.0 unqualified.** On the later ef2d15b7 input, discovery
and the associated financial workflows pass 104/104 tests with the proposed
repair. Five other failures reproduce. Fix historical certificate creation
after reopen first, then settle the disputed scope and lineage contracts
with independent controls. The six-role run and distribution proof remain open.

**Starting point.** At local `main` `c0f0907ee3507aa941ca96dfc6e7e3a9022cbd44`
(tree `daea1368e1144c415ce0ece0afebc3454e721bf3`), the strongest demonstrated product is an
evidence-backed ledger with useful portable verification. The weakest link is the handoff
between roles on the same book, at the agreed coordinate, with the recipient able to
detect a wrong result. The README's November RED run and the December 10 assessment
below are history. Neither establishes a verdict on this tree. Local and remote main
have diverged again (30 local-only commits, 14 remote-only, remote main and master
`550e1d3d70d6`). Local master moved from `ec7b5bc3` to `c0f0907e` during the
review. Source counts below exclude concurrent uncommitted repairs and do not
combine the capabilities of the two tips.

**Follow-through on December 11.** While the tests ran, two concurrent commits
moved local main to `ef2d15b749f31a779a90734160e68da074e29d73` (tree
`3dd039165e23dc07e420878b14f5a0c7d61e9575`). They refreshed evidence and
committed the first 625-record graph including the earlier work from this
review. They did not change the handlers, the CLI tests, the query pipeline or
the fixture pin. Local master remained at c0f0907e, both remote tips were
550e1d3d and main was 32 ahead and 14 behind. The release endpoint returned
an empty public list. No installed `fa`, `fad` or `fa-verify` was found on the
reviewer's PATH. Private distributions and other hosts were outside this check.

**New failure evidence.** The clean c0f0907e runs below used RCH's Git
baseline with no overlay. Initial disk refusals and a request for a non-target
file were retried and contribute no tests. Count executions, including passing
cases in suites that returned 101. No rerun replaces a failure.

| Selection | Passed | Failed | Filtered | Interpretation |
|---|---:|---:|---:|---|
| First selection detailed below | 159 | 1 | 22 | Byte pin fails |
| 14 embedded integration targets | 234 | 2 | 0 | Two March lineage target sets differ |
| 15 CLI integration targets | 323 | 3 | 0 | Two conflicting scope expectations and one retired cursor |
| Total on c0f0907e | **716** | **6** | **22** | 722 targeted executions across 39 target runs, no full verdict |

1. **fa-ko5a, V16/V27.** In `crates/fa-cli/tests/procedure_replay.rs:1033`
   the legacy consolidation certificate read after reopen returns
   `DeltaCursorRetired` for sequence 0, retained after 12 with frontier 12.
   Later assertions did not run. Trace the consumer, prove native and
   functional replay at the requested prefix and reject a substituted prefix.
   This is the clearest new product failure for a user relying on prior reports.
2. **fa-n0hq, V19/V20/V40.** `access_log.rs:2056` expects exit 7 for the
   March reader of a March sale. `read_scope.rs:167` expects 7 for the
   account-scoped period activity request at line 657. Both return 0.
   The positive account-subtree activity and replay case passed in that run.
   Check the newer whole-entry and activity contracts independently with
   masked, permitted and denied fixtures. Neither success alone demonstrates
   disclosure. Preserve the refusal coverage and verify the audit effect.
3. **fa-l2bs, V05/V25.** `crates/fa/src/query/pipeline/tests.rs:229,268`
   receives 4 and 2 rows where 3 and 1 were expected. The period transition
   itself gets an IN_PERIOD edge in `fa-journal/src/period.rs`. In the separate
   local bank probe the April target set contained nine originals, one pending
   and one period control. Both non-original targets had empty positions.
   Identify the actual extra IDs in the two failed Rust fixtures before
   changing either code or expectation. Row count alone cannot establish
   a changed amount.

**Qualification after edits.** The reviewed three-file discovery change
on c0f0907e passed 8/8 selected cases with 96 filtered on RCH, including
the original byte pin, per-event discovery, six negative mutations, three
acquisition scenarios and the completed close package. Targeted Clippy with
warnings denied passed on the same input. The edited fixture hash is
`dc9630144a60fcb2274df5dc7842f52bef065fc4d164afaa6083db5f170f5a9d`.
Reconcile any remote-only definitions before qualifying a combined candidate.

On ef2d15b7 I repeated the three complete targets and the affected suites
using RCH with `--clean-overlay` and only the reviewed fixture, robot_schema
and acquisition_allocation test changes. Both commands used source fingerprint
`1039568b8f995435520fbade040b85e14c07f1de25cec3c470ffc97a69d71227`.

| Target on the later input | Passed / executed | Result |
|---|---:|---|
| fa-cli closing, consolidated_suite, robot_schema | 44/44 + 56/56 + 4/4 | 104/104, exit 0 |
| fa query_pipeline, scoped_period_activity | 9/11 + 3/3 | Same two lineage failures |
| fa-cli access_log, read_scope, procedure_replay | 21/22 + 22/23 + 5/6 | Same two policy assertions and retired cursor |

The second command returned 101. Combined, **164/169 passed**, with zero
ignored and zero filtered. These eight targets are a focused rerun. Adding
them to the earlier denominator would mix revisions and count tests twice.

The topology change fixes the macOS reader stall. On identical inputs, the
old script in compatibility mode and the edited script both pass the 35-member,
200-edge graph (37/37) and reject the planted final upward edge (196 passed,
one failed). The old script reported 37 passes even with no members or
unreadable dependencies. Both now return UNRUN, exit 2. The edited default
shell transcript on real input matches the old working transcript byte for byte.
Topology negatives passed 11/11. The same stall affected Beads parsing
(876/876 samples in `heredoc_write`). The default parser now returns, and
the closure self-test passed 24/24 with Bash compatibility after discarding
a run invalidated by concurrent changes. No closure or permission rule changed.
On Linux Bash 5.3.9 the same three script hashes passed 37/37 and 11/11.
The ordinary RCH mirror missed the issue file. A separate run with the
identical exported fa-4tjk description parsed its three tests and exited 0.
This exercises the parser, leaving remote issue lookup unverified.

The longer bounded `scripts/check.sh` run passed formatting and the Python
step (481 passed, 16 skipped) before its 145-second timeout during workspace
check. The gate was RED and the build did not produce a verdict. ShellCheck
passed on the three edited scripts. Direct UBS returned 1 on two existing
panic sites in the acquisition test, also present at c0f0907e. The separate
`cargo deny check` returned 1 with four advisory IDs and three yanked packages
(fa-r8zg.4). No suppression, closure, promotion or publication follows.
On ef2d15b7 normal documentation sync passed 4/4 while the strict version
failed 3/4 with the latest verdict 499 commits behind. Tier 0 with
`--require-clean --no-note` rejected the dirty checkout before compilation.
The local proof wrapper refused it as well. No verdict note exists on that
commit in either namespace.

**Backlog after the additional tests.** A first pass expanded the graph from
614 to 622 records. fa-ynu3 now carries all 40 acceptance decisions, fa-xlfb
covers composed proof failures and fa-co5u checks ambiguous matches. The three
additional regressions above block fa-0hs4.2. The final local export contains
628 records (132 open, 254 in progress, 242 closed). The release reaches 219,
including itself. The 40-row owner fractions below are unchanged. All 19
touched acceptance blocks parsed. The 14 new issues name 43 distinct tests
or steps, including proposed tests. There were 21 open ready tasks and 182
actionable items under the broader bv definition, with zero cycles. The
separate five-reader heading in §15.6 enumerates six roles. All six count.

The three plan revisions added independent recipient expectations, controlled
scale experiments and the matching oracle. Five Beads reviews tightened the
two missing descriptions, conditional dependencies, Cargo discovery, negative
controls and default-shell parsing. A sixth review repeated the checks without
a further change. The late failures received their own coverage, dependency,
evidence and final consistency passes. None of these process counts substitute
for passing the tests.

**Original release blocker (fa-gr10, P0).** The actual
`cargo test -p fa-cli --test robot_schema` target failed on the clean source
(exit 101). The fixture is a legal envelope, but the byte comparison fails at
offset 87,505 where the binary lists `close` as an emitter of `statement`.
The binary's 429,227-byte output matches the separately tested local CLI exactly.

| Contract | Audited source | Pinned v1 line | Difference |
|---|---:|---:|---|
| Events | 325 | 322 | Missing `completed_close_statements`, `acquisition_allocation_recorded` and `acquisition_allocations` |
| Shapes | 351 | 349 | Missing `completed_close_statement` and `acquisition_allocation_summary` |

Three existing event definitions omit `close` from the fixture's emitter
list (`statement`, `custom_statement` and `functional_custom_statement`).
Reconcile the actual handlers and both registries before reviewing the fixture.
The common base already missed close support. Remote `550e1d3d` has a
consistent name inventory (324 events and 354 shapes), including close,
service recognition and additional consolidation shapes. It lacks both
acquisition events and their nested shape. Neither file can be taken wholesale.
Retain the byte test and reject deliberately malformed and unauthorized
emissions. The existing registry tests do not detect this mismatch.

**What the numbers measure.** The scoreboard samples 12 quickstart steps and
4 + 4 + 3 + 2 + 5 + 3 reader steps. All 33 are marked working. Its separate
§19 inventory records 36 working criteria out of 55, two expected refusals
(GEN-09 and GEN-10) and 17 absences. Working rows by group are G0 13/13,
Genesis 9/11, G1 5/7, G2 6/10, G3 3/8 and G4 0/6. A test can pass by observing
the registered absence. Each group still needs its own positive acceptance evidence.
For instance, G1 requires the same candidate's v3 verdict, crash/reopen evidence,
50 seeds and 2,000 races with negative controls (`scripts/g1_release_check.py`).

**Recommended order.** Resolve the contract mismatch as part of reconciling
the candidate (`fa-gr10`, `fa-nfq2.1`). Rerun Tier 0 and the complete Tier 1
on the same tree (`fa-0hs4.2`). In parallel, prioritize the March draft and
the CPA population. These expose missing decisions before a reviewer can act.
Prove the six handoffs below before grading fresh sessions (`fa-y6eu`) and
the composed release run (`fa-wwip`). Retain the evidence requirements of
G1–G4 and V01–V40. Graph coverage and command discovery cannot qualify a gate.

**Six reader handoffs (§15.6).** These are acceptance gaps against the plan.
The command probes used an existing local `fa` binary (SHA-256 prefix `a3a9b4ad139b`)
and a fresh synthetic SMB book. Source checks below explain their scope. They do
not date that binary to the audited commit. An equivalent registered command is
acceptable if it enforces the same policy and proves the same result.

| Reader | What the current evidence supports | Required discriminating test and owner |
|---|---|---|
| Agent | `registries/scoreboard.toml` WF-ACM opens close-03, imports without that draft and soft-closes April. One CAMT.053 imported and reached proposals normally. Both import and match with `--draft close-03` returned usage 2. `draft plan close-03` requested a new intent. | **fa-4tjk**. Carry the source and proposals through a March rehearsal, agent denials, disjoint approval and exactly-once promotion. Compare March's economic state before and after, allowing separate audit events. |
| CPA | `jet --period FY2025` returned 2. `fa-cli/src/cli/procedure.rs::jet_cmd` exposes a ceiling and a through-date. A prior-year posting can precede that through-date. | **fa-msaz** with fa-2q91. Independently reconstruct the year's entries, expense legs and outstanding receivables at one engagement cutoff. Include prior-year open items and exclude post-cutoff backdating. Replay a seeded sample and its evidence. |
| Examiner | A commercial book emitted a successful Part 370 export with zero customers, accounts, participants and pending rows. That is valid for this input. `fa-cli/tests/cli/part370.rs` already has populated, edited and incomplete cases. | **fa-p370**. Use that populated fixture in the reader run. Require four expected files, ownership and pending records, exact totals, replay and rejection of a changed file. Separate ledger date from knowledge at close of business. |
| Trustee | `fa-cli/src/scenario.rs::fork_receivership` supports an appointment sequence. WF-TRT samples HEAD. The sample cannot distinguish appointment from a later state. | **fa-k07b**. Append a distinguishing transaction after appointment, fork at the earlier sequence, verify the prefix hold, post only to the estate and replay the appointment certificate after reopening. |
| Litigation expert | `bundle produce` rejected the proposed scenario scope and redaction options with 2. The additive proof in `fa-notary/src/scenario.rs` has explicitly conditional semantics. Separate production and scenario support do not prove selective replay. | **fa-aqt6** after fa-0m9r. Pin an independent request, verify the disclosed schedule without the source, scan decoded outputs for planted private fields, refuse stronger claims when premises are hidden. |
| Investigator | `document hold place --scope party:P-412` returned 2. `fa-cli/src/document.rs::hold_through` accepts book scope or a prefix. Naming subjects manually leaves the party closure to the operator. | **fa-newk** with fa-7dw and fa-v74. Independently enumerate cited paths, test overlapping holds and contested release, and match a workpaper to the investigator's own recorded access. |

**Two positive controls beyond the scoreboard.**

- I rebuilt the synthetic bank in `crates/fa-cli/tests/cli/part370.rs` through
  the CLI. The April 10 export at sequence 28 contained three customers, five
  deposits, six participants and one pending hold. All four files matched the
  independent profile goldens byte for byte. After a backdated USD 75,000.00
  deposit, the original package still verified against the book, a current
  export had a different digest and a copy with one balance changed failed with
  exit 8. I forked at the order's sequence 29 after that deposit, then posted
  USD 321.99 on the estate only. Account 2810 credits after reopening were
  USD 180,000.00 at appointment, USD 255,000.00 on trunk and USD 180,321.99 on
  the estate. The old package verified again. These are embedded-owner tests.
  Restricted examiner and receiver capabilities, appointment certificate
  delivery, the operational deadline and a real bank remain unproved here.
- The existing local `fa-verify` (SHA-256 prefix `8609df45fffd`) passed 91/91
  checks on the retained university proof with its checkpoint, receipt and
  externally supplied expected digest. One changed bit and a wrong expectation
  each returned 8. The source comparison covered 1,055 rows, 1,051 tagged legs
  across 27 entries, and 86 net and 88 gross nonzero cells for department
  1000001 at FY2024-P12, sequence 270. This verifies the selected published
  fixture and arithmetic. It does not authenticate the original publisher,
  establish a human review or demonstrate a fresh import of an arbitrary book.

**How to tell whether the journeys really work.** Use two inputs that would
give the same answer under a shortcut and must give different answers under
the promised law. Change one thing at a time. Replacing a cutoff with HEAD
must move the late posting into the current balance while leaving the original
certificate unchanged. Moving the same amount between participants must change
their ownership schedule even if the trial balance is identical. Vary an
undisclosed field and check the authorized output for leaks, allowing only the
specified commitment changes. Rebind each transcript to a different book,
principal, selection or policy and require rejection. A self-consistent but
wrong request is a stronger test than a corrupt byte.

Keep the expected answers outside the code under test. Use hand-counted fixture
subjects, independent exact sums, negative controls and a recipient-selected
request. Each result records the candidate, binary digest, book, branch,
effective and known-at coordinates, authority commitment, expected and observed
counts, and replay result. Distinguish a genuinely empty book from a test that
failed to populate one. Keep the valid empty case as a separate control.

**Decision by goal, local c0f0907e.** The table below supersedes the current-state
column of the earlier V01–V40 inventory. Section numbers name the intended contract.
Source names use `crates/fa-<component>/src/<module>.rs`, with `fa/` denoting the
facade. A mechanism is source evidence. Tests run and exact limits appear separately
below. Each row covers the full goal, so a WORKING example can sit inside a PARTIAL
goal. Critical means a wrong amount, disclosure, authority, evidence or release
decision could follow from accepting the incomplete goal. Major means missing
operational or analytical capability. M bounds a focused change, L spans components
and XL requires several independently verified changes or a campaign. These are
engineering estimates, not dates.

The path column counts **active owners reached / active owners named** by the first
40-row table at c0f0907e, using only blocking dependencies from fa-nfq2 on the
622-record export. Owners repeat across rows. Exactly 11/40 rows reach all named
owners, 85/135 owner references are reached and 62/103 distinct owners are reached.
No row has zero named work. Even 100% routing leaves acceptance to be demonstrated.
The last column names the accountable work and one falsifier per goal. Existing
requirements and tests remain in force.

| Goal and contract | Status, impact, effort | What exists and where | Paths | Next change and decisive test |
|---|---|---|---|---|
| **V01** §5 atomic journal | PARTIAL critical L | `journal/post`, `journal/batch` resolve and admit entries | 2/3 | fa-7mhm, fa-0hs4.2. At cap−1/cap/cap+1 compare every leg and refusal to a fresh fold. A bad last leg must leave no batch prefix. |
| **V02** §5 derived registers | PARTIAL critical L | `registers/maintainer` stores cells with a frontier | 1/3 | fa-0hs4.5, fa-0fl. Reopen an unmaterialized period, corrupt one cell in a controlled fixture and verify detection, rebuild and exact equality. |
| **V03** §§5,17 incremental reads | PARTIAL major L | `registers/report_history` reuses resident history | 1/3 | fa-715, fa-0hs4.6. Measure cold, warm, empty and one-delta reads. Reject a hidden full scan or different native or functional result. |
| **V04** §7 period law | PARTIAL critical L | `journal/period` records transitions, `time/calendar` resolves boundaries | 2/3 | fa-94qd, fa-0fl. Cross fiscal and timezone edges, race close and posting in both orders and crash at the witness. Only legal serial outcomes survive. |
| **V05** §§7,12 known-at reads | PARTIAL critical L | `journal/temporal` selects retained ticks. The appointment example distinguishes prefixes. | 2/2 | fa-5c1, fa-vdc. Contrast sequence, instant, original issue and current views after backdating. Refuse an expired capability at the prescribed boundary. |
| **V06** §8 restatement | PARTIAL critical L | `fa/case_statements` selects case frontiers | 2/4 | fa-75j4, fa-0hs4.8, fa-651f. Bind disclosure and authority to a case. A later correction cannot alter the original statement or double-count prior equity. |
| **V07** §7 reviewed close | PARTIAL critical L | `fa/close_run` executes rehearsed tasks. Close discovery drifts. | 1/1 | fa-4o0, fa-gr10. Generate and resume a multi-task close. Refuse changed inputs, require approved layouts exactly once and return a replayable package. |
| **V08** §5 reservations | PARTIAL critical L | `journal/limit`, `journal/sweep` use limits and ticks | 1/4 | fa-0hs4.10, fa-0hs4.11, fa-0fl. Cross a sweep page, race partial capture with expiry, restart and prove one release and conserved availability. |
| **V09** §§7,10 schedules | PARTIAL critical L | `journal/schedule`, `model/service_recognition` cover reversal and forecast | 2/3 | fa-0bi, fa-c34. Bind the approved obligation and calendar. Retry a missed service-day boundary across restart and require exact total once across all periods. |
| **V10** §5.9 outcome recovery | PARTIAL critical XL | `journal/outcome` and `fa/outcome_recovery` cover multiple key families. INV-09 remains incomplete. | 3/3 | fa-nl7, fa-we7. Crash between submission and acknowledgement for each registered family. Distinguish same key, altered payload, durable refusal and unknown outcome. |
| **V11** §8.6 migration | PARTIAL critical L | `journal/migration` stages runs and preserves source identity | 1/3 | fa-nd7g, fa-zddh. Interrupt and resume a large import, reorder one chunk and reconcile source counts, timestamps, totals and pre-finalization visibility. |
| **V12** §6 exact units and FX | PARTIAL critical L | `money/valuation::value_legs` and `journal/carrying` handle base values | 1/4 | fa-pvt7, fa-thp. Independently compute partial foreign relief, reversal, residual and exhaustion. Reject a one-minor-unit drift or wrong quote law. |
| **V13** §§4,5 dimensions | PARTIAL critical L | `fa/external_subledger` retains detail and proposes summaries | 2/3 | fa-ficc, fa-03s. Reconcile gross sides for every dimension tuple. Exchange cancelling lines across sites and require rejection even at zero net. |
| **V14** §9 provenance | PARTIAL critical L | `journal/evidence`, `journal/custody` bind source objects | 1/3 | fa-81lu, fa-c34. Remove a referenced input, attestation or rule. Downgrade precisely, retain provenance and refuse the former strength. |
| **V15** §§5,9 reconciliation | PARTIAL critical L | `fa/bank` reparses retained lines. `fa/aging` computes open items. | 1/3 | fa-nwgf, fa-5woj, fa-4tjk. Detect adjacent-statement drift and a duplicate candidate. Independently replay due-date buckets after partial relief. |
| **V16** §13 portable reports | PARTIAL critical XL | `notary/report`, `verify/report` and the university example support selected families | 3/3 | fa-oimc, fa-0m9r. Cover every advertised family from an isolated verifier. Reject a valid proof for another request or a hidden premise. |
| **V17** §13 witnessed history | PARTIAL critical L | `notary/checkpoint`, `verify/checkpoint` sign and verify checkpoints | 1/3 | fa-qtfd, fa-u3zf. Rotate keys and witness policy. Test T14/T15 against an external checkpoint, retaining the documented local-only limitation. |
| **V18** §§8,9 privacy | PARTIAL critical XL | `journal/retention`, `journal/legal_hold` implement floors and holds. Erasure remains dormant. | 1/1 | fa-v74, fa-newk. Overlap two holds, contest release and then exercise authorized erasure. Keep the tombstone and surviving totals independently checkable. |
| **V19** §14 authority | PARTIAL critical L | `policy/admit`, `policy/approval` encode decisions | 4/5 | fa-651f, fa-kae. Recheck signer lineage, amount and effects at commit. An alias, stale approval or changed coordinate cannot authorize promotion. |
| **V20** §§9,14 access | PARTIAL critical L | `fa/access_log` records bound reads | 2/3 | fa-7dw, fa-ohe. Interrupt before first protected byte. Require durable access evidence, no partial unauthorized entry and an independently verified scoped extract. |
| **V21** §10 Canon | PARTIAL critical L | `canon/check` and `canon/eval` implement checked, deterministic IR | 2/2 | fa-c34, fa-651f. Replay pinned versions under stripped capabilities. Reject undeclared inputs and changed authority, verify recognition schedules against the reference. |
| **V22** §15 drafts | PARTIAL critical XL | `fa/draft_review`, `fa/scenario` support rehearsal and forks. March import fails. | 5/5 | fa-0hs4.24, fa-4tjk, fa-k07b. Exercise scoped agent, concurrent trunk write, replan, approved promotion and isolated estate. One effect may reach trunk. |
| **V23** §15 three postures | PARTIAL critical L | `cli/client` calls fad. Byte-level discovery fails at c0f0907e despite MCP mapping tests. | 2/3 | fa-gr10, fa-z5u. Compare allowed outputs and denied effects through library, socket and actual MCP client. Enforce registered exclusions. |
| **V24** §15 agent usability | PARTIAL major M | `cli/triage`, `cli/refusal_object` and the README run provide bounded guidance | 2/3 | fa-wgsj, fa-y6eu. Start fresh sessions with no coached commands. Execute advertised fixes, measure first-try outcomes and reject unsafe unsolicited changes. |
| **V25** §15.5 query | PARTIAL critical L | `fa/query` compiles the profile. Whole-entry activation is outstanding. | 1/2 | fa-5c1, fa-2zf5. Compose branch, issuance and period selectors on a mixed-authority entry. Require pre-observation refusal and replay a permitted certificate. |
| **V26** §12 statements | PARTIAL critical L | `fa/statements`, `fa/equity_diff` select snapshots and changes | 2/5 | fa-y1vr, fa-oimc, fa-0hs4.8. Independently reconcile opening equity, revisions, cash flow and ending balances through presentation and retained issuance. |
| **V27** §12 groups | PARTIAL critical XL | `fa/consolidation`, `fa/fx_translation`, `journal/acquisition_allocation` supply parts. INV-13 is incomplete. | 3/5 | fa-22v5, fa-76hy, fa-r8zg.2. Bind member prefixes, rates, ownership, eliminations and adjustments. A mismatched reciprocal pair must fail offline. |
| **V28** §11 findings | PARTIAL major XL | `lantern/projection`, `fa/procedure_certificate` derive graph results | 3/4 | fa-b6xs, fa-m35p. For every advertised procedure compare subjects and paths with planted twins. Bound 10M-leg work, report statistical limits and test recipient replay. |
| **V29** §11 sampling | PARTIAL major L | `lantern/sample`, `lantern/conformal` and a 12-procedure corpus | 2/2 | fa-4psc, fa-msaz. Freeze the population before scoring. Report per-procedure confusion counts and seeded inclusion, preserving ties and negative controls. |
| **V30** §§11,13 audit and litigation | PARTIAL critical L | `journal/engagement`, `fa/production` support engagements and volumes | 2/3 | fa-zgn, fa-aqt6, fa-newk. Carry forward linked differences. Verify Bates scope, selective disclosure and access on an independently selected case. |
| **V31** §§15,16 exchange | PARTIAL major XL | `fa/part370`, `fa/interop` and populated four-file control | 3/5 | fa-p370, fa-sa4w, fa-ipom. Compare the declared common subset with external tools. Reject malformed taxonomy mappings and mismatched owners, report unsupported profiles. |
| **V32** §16 reference and lab | PARTIAL critical XL | `reference/reports`, `reference/temporal` and retained lab artifacts | 2/2 | fa-2ihd, fa-0fl. Compare immutable histories stepwise through close/post races and crash barriers. Retain seeds, smallest counterexample and live replay. |
| **V33** §16 models and fuzz | UNPROVEN critical XL | `formal/lean`, `formal/tla` and the registered lanes need candidate proof | 4/4 | fa-09q8, fa-dj6j, fa-apde, fa-yrhb. Check all eleven lanes with bounds and tool pins. Kill a planted fault per lane and retain decoder fuzz reproducers. |
| **V34** §17 performance | UNPROVEN major XL | `bench/lib::measure_kernel_op_witness` reads live counts, superseding the old literal-count finding. Zero activated targets. | 2/3 | fa-0hs4.23, fa-ykbp. Repeat each declared workload at size, fsync policy and quantiles specified. Inject an extra read and reject a below-scale result. |
| **V35** §§18,19 governance | PARTIAL critical L | `scripts/check.sh`, `local_proof.sh` exist. The schema target is red and both full verdicts are missing. | 7/9 | fa-gr10, fa-bnld, fa-0hs4.2, fa-kal6. Run a clean exact-tree chain. A stale receipt, missing test or unsupported skip must prevent acceptance. |
| **V36** §19 release | UNPROVEN critical XL | `scripts/release_work_graph.py` tests routing. No public release was found in the checked endpoint. | 4/4 | fa-nfq2, fa-wwip, fa-rdid. Reproduce on distinct builders, install artifacts without the source tree and repeat six handoffs. Reject swapped digests. |
| **V37** §§5,6 lots and assets | PARTIAL critical L | `fa/lots_certificate`, `fa/asset_cost` retain schedules | 2/3 | fa-0hs4.9, fa-y1vr. Vary method, FX and dimension on a partially exhausted lot. Replay disposal, reversal and final carrying basis exactly. |
| **V38** §17 operability | UNPROVEN major XL | `bench/surface`, `registers/report_history` and bounded CLI observations | 1/7 | fa-0hs4.6, fa-q7vt, fa-vr7q. Count reads and bytes for repeated posts, TB, replay and batch through cold CLI and resident daemon on 100k entries. |
| **V39** cases §§6–12 | PARTIAL major XL | `fa-oracles/cases` contains WorldCom, Enron, Lehman, Minc, XBRL and a self-test | 1/2 | fa-yugf, fa-wwip. Bind each named case to sources, counterfactual twin, release binary and expectations. Minc is I, not Madoff. Check M and C separately. |
| **V40** §§4,14 and A | PARTIAL critical L | `fa/async_book`, `model/entry` and scope registry span caller contexts and control payloads | 1/2 | fa-0hs4.18, fa-zc5w. Cancel under the caller's context. Exclude undated controls from dated rows while preserving required evidence closure and applicability. |

**Additional contracts.** The public case plan distinguishes W, E, L, M, X and C.
`fa-oracles/src/cases/stub.rs` deliberately serializes citation and placeholder
records. A verified citation never establishes possession of the original. Check
BLMIS workloads and merger support separately from a conforming case manifest.
Test TB-01 through TB-05 at the embedded, CLI, daemon, MCP and recipient boundaries
defined in the trust model. Preserve its T14/T15 external-witness requirement.
The 18 FrankenWaste requests have an active umbrella (fa-r8zg.12) outside the
622-record release closure. Keep the downstream worker's independent acceptance
decision explicit. Group WM-01/02/03/08/12 by physical dimension, approved estimate,
schedule and valuation, WM-04/07/10/11/13 by typed evidence, instrument and rule,
WM-05/16/17 by gross feed reconciliation and retry, WM-06/09/14 by member cutoff,
close and delegated limits, and WM-15/18 by measured scale and pinned distribution.
A forecast alone does not post a charge. A document type does not implement an
instrument. At 128 tasks the 12 KiB limit still applies. The interim 300 monthly
publications restriction supplies no latency claim.

**Immediate disposition.** Address V23/V35 first so a reviewer can trust the
contract and the evidence pipeline. In parallel exercise V12/V15/V18/V25 through
the cases above. Require the V32–V34 and V38 experiments before publishing
performance or scale claims. Finish with the V36 recipient on the identical
candidate. Keep downstream-only and conditional foundation work explicit instead
of converting every historical task into a release prerequisite.

**Acceptance across roles (fa-91gh, fa-xlfb).** Start with an independently
prepared request and a reference answer before any operator sees output. Bind
the book, branch, period or effective interval, known-at ceiling, approved
principal lineage, policy versions, requested evidence strength, artifact
identities and expected economic effect. Require the exact authorized subjects
and amounts, permitted omissions and reasons. Retain the source commitment
outside the producer. A producer-selected digest can describe a different
question perfectly.

For every applicable interface start a new process, discover the contract
and capabilities, submit the real request and verify it from a second process.
Run allowed, denied and stale-authority versions. Interrupt once before
admission and once after commit before acknowledgement. Restart and repeat
the same key, then change only its content. Check economic state, immutable
outcome, audit side effects and next safe action separately. For reads compare
the protected bytes released and access evidence. Run a second book with the
same display names and reject cross-book substitution. For unsupported operations
require the documented refusal and keep positive coverage outstanding. A missing
process is UNRUN. An unexpected answer is RED. Report requested, supported,
attempted, passed, expected refusals, unexpected failures and unrun separately
by role and surface. A verified absence cannot earn positive credit.

**What a real-book claim costs (V03, V28, V34, V38).** I ran nine rotating
rounds of three fresh debug CLI processes on the synthetic examiner book.
All 27 trial balances had the expected account 2810 value. Each coordinate
produced one distinct byte digest across its nine repetitions. The appointment
view took 66.53–170.65 ms (median 103.00), current trunk 65.98–159.57 ms
(100.95), and estate 398.60–1,242.49 ms (674.63). These are elapsed process
times with uncontrolled filesystem cache on a small book. The difference
suggests tracing branch reconstruction first. It establishes neither the cause
nor a §17 regression. The triage target applies to a different command.

Use the same signed source histories and exact query answers at 1k, 10k and
100k entries for cold process, warm daemon, historical trunk and estate. Vary
history length with tail fixed, then tail length with history fixed. Pair the
same start and end states across the two branches before introducing a single
estate-only change. Independently vary batch size and periods touched. Log
open, authorize, select, reconstruct, fold, certify and serialize time plus
bytes, scans, transactions, conflicts and durable writes. Measure empty,
single-delta, lagging and invalidated caches. Require recovery after a forced
restart and equality to the full journal at each prefix. Publish raw samples,
denominators, environment, refusals and the registry quantiles. Never extrapolate
to the separate 10M-leg or group workloads. Any speed claim requires the live
incumbent on the same invocation, inputs and durability policy. Keep an absent
incumbent explicit. For the Waste worker separately test the publication cap,
gross opposing entries and retry after acknowledgement loss.

**An independent ambiguity test for reconciliation (V15).** Consider only
authorized, unoccupied one-line/one-leg pairs feasible under the pinned exact
law. Where that law asks for maximum cardinality, find one optimum of size k.
For each chosen edge forbid that edge and solve again. A smaller optimum means
every maximum uses the edge. An equal optimum supplies an alternate assignment
to show the reviewer. A deterministic tie break alone cannot establish unique
identity. This is a bounded reference test. It changes no production matching
objective, authorization rule, money or approval. With a registered priority
or cost compare the full optimum vector before tie breaking. Keep splits,
aggregation and unsupported laws outside this test and explicitly review them.

I checked an augmenting-path solver with this deletion test against independent
enumeration of every injective partial assignment on **all 65,536 labelled 4×4
graphs**. The two methods agreed on size and forced edges for every graph.
49,871 graphs had multiple maxima. In 28,824 of those, at least one edge was
still forced. An all-or-nothing ambiguity label would discard useful distinctions.
Across 231,308 chosen edges, 101,344 were forced and 129,964 had alternatives.
These counts describe the finite input space only. Test the actual bank path
with repeated equal amounts, occupied legs, order permutations, an alternating
cycle, a free endpoint and a separate forced pair. Preserve authorized review
and the registered fallback. Never expose a hidden alternative to a scoped reader.

**What completing the backlog would buy.** All six bets have running parts.
Completing the listed work would address the known product gaps only to the
extent that acceptance is checked independently. No issue status can supply
a witnessed checkpoint, a fresh operator, a genuinely distinct builder or
an observed latency distribution. At the audited commit all 40
V01–V40 rows below had at least one active owner. Yet `fa-nfq2` reached only
199 of 614 records by blocking dependencies, including itself. For **V12,
V15, V18 and V25**, none of the active owners named in the table was reachable.
The existing `scripts/release_work_graph.py` passed all 25 checks because it
reads the 22 named scoreboard obligations and three explicit routes. Both
findings are reproducible on the same committed input.

The edited graph routes `fa-nfq2 → fa-wwip → fa-y6eu → fa-91gh`. That last
task supplies independent expectations for the six cards, including the
cross-unit receivable (`fa-pvt7`), reconciliation drift (`fa-nwgf`), erasure
under hold (`fa-newk → fa-v74`) and whole-entry visibility (`fa-5c1`). It also
requires the new month-close, fiscal analysis and selective production work.
The first repair reached 212 of 622 records and at least one active owner
of every V row. As a control I changed each of the four restored routes to
an informational relationship in separate in-memory copies. Each lost its
respective goal while all 25 existing checks still passed. **fa-kal6** owns
the missing regression checks for mandatory invariant owners and conditional
foundation contracts. The graph edit is complete. The executable guard and
the product work remain open.

**Cross-cutting dependencies.** The rows below connect the individual
acceptance tests to work spanning several goals. A registered
mechanism can still lack a qualified run.

| Goals | Current evidence and next decision |
|---|---|
| V01–V03, V10, V12, V37 | Posting, partial settlement, carrying-value arithmetic and actual folds exist. Extend exact reference comparisons through restart, duplicate intent, durable refusal, correction, cross-unit relief and final lot exhaustion. Reject a one-unit discrepancy. The full intent-outcome checker remains dormant (fa-nl7). |
| V04–V09, V21 | The appointment experiment distinguishes recorded time from effective date. Require the fixed close/post race and crash matrix, reviewed close reruns, committed tick sweeps and scheduled effects on the same calendar. Compare lab results to live runs (fa-0fl, fa-4o0, fa-c34). |
| V11, V13–V17, V26, V31 | Portable proof and the deposit profile have positive examples. Extend through source omission, dimension completeness, referenced-artifact downgrade, witnessed checkpoints, aged items, issued/restated statements and external format oracles (fa-2q91, fa-oimc, fa-qtfd, fa-sa4w). Beancount, hledger and ledger were unavailable on this host. |
| V18–V20, V22–V25, V40 | All 89 registered verbs have capability mappings. This does not demonstrate an authorized result for every principal. Require denial before observation, separation of duties, access before first protected byte, whole-entry scope, cancellation, erasure and draft confinement across the applicable surfaces (fa-651f, fa-7dw, fa-z5u, fa-91gh). |
| V27 | Local Concordat and translated multi-book functions exist. Reachability classified some as verification-only. Reconcile both tips before claiming the full route. Exercise mismatched pairs, ownership, translation, eliminations and independent replay on one cut (fa-22v5, fa-76hy, fa-r8zg.2). |
| V28–V30, V39 | Of 71 Lantern procedures, 12 have corpus calibration and 59 are uncalibrated. Separate synthetic truth, public-record citations, negative case twins and field performance. Require reproducible populations, disclosed assumptions and independent recipients (fa-4psc, fa-yugf, fa-0m9r). |
| V32–V34, V38 | Seven of eleven formal lanes are listed live. No SLO is activated out of 20. Rebind lab, mutation, formal and calibration artifacts to the candidate. Measure cold CLI and resident daemon latency at named book sizes, with an incumbent in the same run for any competitive claim (fa-2ihd, fa-0fl, fa-09q8, fa-dj6j, fa-ykbp). |
| V35–V36 | Reconcile the release input, qualify the actual tree, independently build and verify packages, then test installation and retained proof on a recipient host (fa-0hs4.2, fa-rdid, fa-nfq2). The web parity suite exists and ran, but a prebuilt Wasm file has no demonstrated source binding here. Resolve the direct host Cargo invocation in `scripts/web_check.sh` under the suite's RCH rules (fa-r8zg.11). |

Of 83 clauses under the 16 invariants, 75 are registered live. The eight
dormant clauses are 05.by-reference-downgrade, 09.intent-outcome,
10.whole-entry, 10.access-log, 11.report-replay, 13.declared-pairs,
14.erasure and 15.escrow. The foundation ledger has 11 live, 20 interim and
two unconsumed rows. In particular R-ESC specifies per-account LimitCell CAS
while substrate escrow is planned. Its listed future activator `fa-0mft`
is outside the blocking closure. Verify both conflict orders under the
current posture and require the registered switch evidence before asserting
native escrow. A historical repin task cannot supply that evidence.

**Verification limits.** Of 46 local verdict notes, 22 were RED, 16 void
and eight partial passes dated October 25. None recorded a passing workspace
test step. Neither Tier 0 nor Tier 1 had a note on the audited commit. The
README status date check passed while warning of a 17-day gap to the latest
recorded verdict and 497 intervening commits. Its 161 command checks are
registry lookups. At intake, 121 of 372 active records lacked an acceptance
test fence and 65 in-progress records had no update since before November 11.
The closure audit counted 242 of 242 historical closures without a cited
verdict and refused to resolve HEAD. Requalify the relevant work against
the candidate. Those bookkeeping counts alone say nothing about correctness.

**Test receipts and their limits.** RCH built the committed tree with
`--base c0f0907e… --clean-overlay --no-overlay`. The README integration
target passed 10/10, including the executable walkthrough. The scoreboard
passed 20/20, the registry checker binary tests 26/26 and the independent
verifier's CLI and consolidated integration suites 8/8 and 66/66. All three
selected Part 370 tests and the receivership hold/fork test passed on the
same commit (22 other tests filtered out across those two targets). MCP
parity passed 22/22 and its dependency-policy tests passed 2/2. Those tests
exercise registered mappings and restrictions. A complete fresh-client run
against a live daemon is a separate requirement. Including both robot schema
cases, the targeted Rust total is **159 passed, one failed**. An earlier
ordinary remote mirror passed 18/20 scoreboard tests. Both failures cited
a missing `.beads/issues.jsonl` for GOV-01. The committed source included it.
The reachability tool reported 314/317 modules and 2,590/2,660 library items
reached, with the balance registered for verification. The remote command
exited zero but RCH rejected the foreign artifact (E327, client exit 102).
That invocation supplies no local gate pass.

Separate working-copy checks passed format, doctrine (7/7), dependency
boundaries and ordinary documentation sync (4/4). Strict docs sync failed
the stale verdict check (3/4, exit 1, fa-r8zg.7). The seven Python selections
ran 497 cases, 481 passing and 16 skipped. TypeScript and three Bun tests
passed with 56 assertions against existing native and Wasm artifacts. On
macOS Bash 5.3.9, the default topology script stalled in `heredoc_write`.
A 12-second reproduction timed out at the registry row loop. Identical
metadata passed 37/37 under `BASH_COMPAT=5.0` (fa-bnld). The bounded
`scripts/check.sh` run reached format and timed out during the Python step
after 40 seconds (124). The proof wrapper refused a dirty tree (2).
UBS found no supported scanner for the two planning files (3). The Beads
export reconciled 622/622 records with no cycles. All eight new acceptance
blocks parsed, identifying 25 distinct tests or gate steps. Parsing does
not establish that those tests exist or pass.
No complete workspace run, formal campaign, external oracle or release proof
is claimed from these checks.

#### Current-cut refresh (2026-12-10)

The branch divergence audited on 2026-12-05 and 2026-12-06 is reconciled: commit `1bf0545b` (2026-12-08) merged `origin/main` (`c9631c00`, resolving 55 conflicts) into canonical `main`, followed by 15 feature and audit commits (`f1f81412..69b04b8e`). All four refs (`main`, `master`, `origin/main`, `origin/master`) match identically at `69b04b8e058e271603fee6eea6e9b3669331ae70` (tree `f5b51bd4f777f215d48fdcd76d33c1eb93dced27`), with zero git worktrees and zero stale branches. The codebase comprises 1,317,162 LOC of memory-safe Rust across 32 workspace crates plus 2 tooling crates (`713,953` non-test LOC + `603,209` test LOC; zero `unsafe`, zero `todo!()`/`unimplemented!()`, zero floats in production crates, 89/89 CLI verbs wired, 71/71 Lantern procedures present, independent `fa-reference`, and 0-dependency std-only `fa-verify`).

**The 1.0 release remains unqualified, and G0 / Tier 1 are actively RED on `HEAD` (`69b04b8e`).** Zero full Tier-1 `PASS` notes exist in `refs/notes/fa-verdict` (of 46 notes, all 8 marked `verdict=pass` are from 2026-10-25 and ran only 6 shell selftests; zero notes record `"step":"test","status":"PASS"`). The 15 post-merge commits (`f1f81412..69b04b8e`) landed without `refs/notes/fa-tier0` notes (`fa.prePushStrict` unset locally; last Tier-0 pass note is `1bf0545b`, 2,341s on `vmi1227854`). Zero GitHub Releases, zero git tags, and zero published binaries exist.

**Executed evidence at `69b04b8e` (2026-12-10):**

| Check | Result | Scope and exact observation |
|---|---|---|
| Workspace compile (`--all-targets`) | **PASS** | `rch exec -- cargo check --locked --workspace --all-targets` exited `0` on `ovh-a` (335 crates, `363.2s`). |
| Static & constitutional gates | **PASS** | `cargo fmt --all --check`, `scripts/check-forbidden-deps.sh` (`fa` 27, `fa-cli` 27, `fad` 27, `fa-mcp` 36 foundation IDs), `scripts/doctrine_check.sh` (7/7 across 1,570 Rust files), `scripts/topology_check.sh` (36/36), `shellcheck`, `scripts/release_work_graph.py` (22/22 owners reachable), `br dep cycles --include-closed` (0 cycles). |
| Lean 4 formal theorems | **PASS** | `python3 -B scripts/lean_proofs.py` exited `0`: 42 constructive theorems across `FA-PROOF-01`..`FA-PROOF-07`, `0 sorry`, `0 Classical.choice`, planted `Locked->Open` negative control rejected. |
| Python tooling & harness suites | **PASS** | `scripts/tests` (485 ran, 27 skipped), `tools/public-data` (18/18), `tools/case-fetch` (72/72), `tools/dashboard/tests` (76 ran, 1 skipped). |
| Documentation sync (`docs_sync_check.sh`) | **PASS*** | Exited `0` (21 markers, 161 README commands, 37 `check.sh` steps, 13/13 selftest), **exposing a staleness blind spot**: `README.md:16` stayed 17 days behind (`2026-11-23`) because the script compares only against the stale `2026-11-24` verdict note rather than `HEAD` commit date (`fa-r8zg.7`). |
| **Locked dependency audit (`cargo deny`)** | **FAIL** | Exited `1` with **7 errors**: `RUSTSEC-2026-0620` (`curve25519-dalek 4.1.3` via `asupersync @ 78b64636`, `fa-dalek-audit-bs17`), `RUSTSEC-2026-0649`/`0650`/`0659` (`serde_json = "=1.0.151"` via `fastmcp-rust @ 1fd4b6c4`, `fa-nfq2.3` + `fa-r8zg.4`), and yanked `serde`/`serde_core`/`serde_derive 1.0.229` (`fa-r8zg.4`). |
| **Registry & claims lint (`registry-check`)** | **FAIL** | Exited `1` — actively breaking G0: `claims_lint.toml` rejects `README.md` paragraph 377 (`README.md:3481`, commit `8b56b9b2`; paragraphs 378–379 also use the same trigger word without `FA-ART-*`/`FA-INV-*` citations; `fa-r8zg.1`). |
| **Reachability (`xtask reachability`)** | **FAIL** | Exited `2` — **16 `UNREGISTERED` unwired public functions** (77 unreached of 2,625 items; 61 registered `verification_item`): 11 multi-book consolidation/translation/verification functions across `fa` and `fa-statements` (`fa-r8zg.2`), 2 cash-flow solvency functions in `fa-lantern::solvency`, plus `fa_policy::bank_matching::pinned_bank_candidate`, `fa_money_core::step_round`, and `fa_journal::rule::prepare_automatic_rules_in_draft` (`fa-r8zg.3`). |
| **Web workspace (`web/`)** | **FAIL (0 tests)** | 158 git-tracked files (556 MB on disk, incl. `web/engine` `fa-web` WASM), `bun test src` matches 0 `.test.ts` files, excluded from `scripts/check.sh` (`fa-r8zg.11`, scope-gated). |
| **TLA+ models & external plaintext oracles** | **UNRUN** | `scripts/tlc_models.py` exited `3` (`TLA2TOOLS_JAR` missing; `FA-MODEL-01`..`FA-MODEL-04` dormant, `fa-dj6j`); `bean-check`, `hledger`, and `ledger` absent from PATH (`fa-sa4w`). |
| **Clippy & full Rust workspace tests** | **UNRUN** | Not executed on `69b04b8e` during this audit (RCH queue saturation / 96%-full local Mac disk; prior full Tier-1 run timed out at 96 minutes with 6 monolith files totaling 114,080 LOC, `fa-r8zg.5`, `fa-r8zg.6`). |

**Newly discovered unowned gaps (`NO_BEAD`) and bridge umbrella `fa-r8zg`.**
Auditing the 598-issue graph (242 closed with 0 closures in 6 weeks and 0/242 carrying `[verdict_note:]`; 240 `in_progress` with 65 untouched >30 days; 116 open; 121/356 non-closed beads missing fenced `acceptance-tests` blocks) showed that completing all existing non-closed beads would still leave live G0/Tier-1 breaks and systemic bottlenecks unowned. Following three in-place ambition rounds and five plan-space refinement passes (verified via `close_bead.sh --parse-block`, `br dep cycles --include-closed`, `bv --robot-insights`, and `release_work_graph.py`), umbrella epic `fa-r8zg` adds 15 self-contained child beads (bringing the tracked graph to 614 issues, 0 cycles, 22/22 mandatory §19 owners reachable from `fa-nfq2`):

- **Immediate G0 & Tier-1 circuit-breakers (blocking `fa-0hs4.2`):** `fa-r8zg.1` (`README.md:3481-3502` `claims_lint` repair + fast static G0 pre-push guard), `fa-r8zg.2` (wire 11 multi-book translated consolidation/verification functions with exact rational cocycle checks across CLI/daemon/MCP/pure-`std` `fa-verify`), `fa-r8zg.3` (wire cash-flow solvency min-plus liquidity envelope + `pinned_bank_candidate` + `step_round` + `prepare_automatic_rules_in_draft`), `fa-r8zg.4` (clear yanked `serde* 1.0.229`, `RUSTSEC-2026-0659`, and ship lockstep foundation-closure qualification harness alongside `fa-nfq2.3` & `fa-dalek-audit-bs17`), `fa-r8zg.5` (Tarjan SCC-guided isomorphic de-monolithization of the 6 largest compile/test files + `xtask scc-check`), `fa-r8zg.6` (Graham LPT test-binary sharding + 100% set-cover & Merkle input-closure recording), and `fa-r8zg.7` (`docs_sync_check.sh` deterministic `HEAD`-commit-date staleness + authentic Rust-test PASS check + `trunk_audit.sh` Tier-0 streak detection).
- **Scaling, topology, parity, freshness, and backlog hygiene:** `fa-r8zg.8` (eliminate $O(N)$ linear scan in `query_procedure` via DBSP/Z-set bitemporal index in `fa-registers` proved equivalent to `fa-reference` under `FA-INV-04`), `fa-r8zg.9` (extract `crates/fa-concordat` from 7,165 LOC in `fa-statements` and adjudicate `fa-types`/`fa-claim` `planned = true` rows), `fa-r8zg.10` (reconcile Plan §15.4 vs 38 `[[mcp.excluded]]` rows in `registries/verbs.toml` via machine-checked `tier` + non-closed `owner_bead` rules in `registry-check`), `fa-r8zg.14` (refresh retained artifacts `FA-ART-CAL-01`, `FA-ART-LAB-01`..`FA-ART-LAB-04`, `kernel_laws.toml` currently 464–1,946 commits behind `HEAD`, align stale `bench/manifests/*.toml` pins `b323bd17`/`6deef75`, and enforce manifest/freshness checks in `registry-check`), `fa-r8zg.15` (backfill 121 missing fenced `acceptance-tests` blocks and reconcile 65 stale `in_progress` claims incl. implemented `fa-0hs4.23` and merged `fa-nfq2.1`), and companion E2E/12-control planted-fault convergence bead `fa-r8zg.13` (blocking `fa-wwip` and `fa-nfq2`).
- **Owner-scope-gated extensions (`related` to `fa-0hs4.17`, non-blocking on `fa-nfq2` unless elevated to 1.0):** `fa-r8zg.11` (`web/` WASM parity vs native pure-`std` `fa-verify`) and `fa-r8zg.12` (FrankenWaste `WM-01`..`WM-18` domain extension).
- **Unanswered owner decisions (44–45 days open):** `fa-yugf.1` (Forensic Case Studies OD 1–6) and `fa-0hs4.17` (gate-host toolchains TLC/`bean-check`/`hledger`, bench incumbent bootstrap SHA, Tier-0 push enforcement, sequencing, case-study release gating, require-token defaults).

#### Current-cut refresh (2026-12-06)

FrankenAccounting delivers a substantive journal-to-evidence workflow in the
tested profiles. The 1.0 release is unqualified. The main dependency is a
single candidate containing both histories and their negative controls. A
release built from either tip alone would omit behavior available in the other.

**Audited revisions.** Local `main` was `5047b546868c94e0c7649022ff5430d9f624f397`
(tree `4e648216e1a778be4b00221d3f8f578d08445855`). GitHub `main` and `master`
both pointed to `c5d0adc9cd4bf3d27b5080af23ffee725664c2bf`
(tree `7e369e4891caa9dc6e618481d1add8b0a0324f76`). There were 249 local-only
and 125 public-only commits since `20392953d9fa466947082f390685467debce8d5f`.
The checked GitHub releases list was empty. Local source preserves reviewed
close FX and recurring obligations, the sweep cursor, portable parent stock,
dimension-aware additive scenario proofs, and the new receipt-driven Genesis
roll-up. Public source adds ordered scenario batches and typed FX invoicing
and settlement, a common instant resolved independently for each consolidation
member, recipient-selected audit transaction IDs, witness rotation, and the
larger CloseRun envelope. These differences were inspected at the two Git
revisions. Neither tip had a Tier 0 or Tier 1 note in the local verification refs.

During the review local `main` advanced to `24f874c23bc80ea453c4e68ba59d84343780cbd3`
(tree `d2371f15ef12d09b265f85e2e41a08be3942931b`), making the split 250 local-only
and 125 public-only commits. That commit compares the reopened unit table
to the original Book root, with a control that changes membership and its
head commitment together (`fa-genesis-unit-commitment-p027`). Its test remains
UNRUN here. The final format check exited 1 on the same CLI test import order,
and the offending file's Git blob matched the new commit. This tip also lacked
both exact-tree notes.

**Executed evidence.**

| Probe | Result and scope |
|---|---|
| New persistent invoice book | The retained CLI passed all 21 README commands, including the native fold, projection verification and checkpoint. The replayed trial-balance NDJSON line was byte-identical. The unbalanced Original refused with exit 3 and `FA-REF-001` at unchanged frontier 22. The Original in a Closed period refused with exit 7 and `FA-REF-010` at unchanged frontier 23. |
| Local RPC and MCP | A retained daemon returned the direct CLI's exact trial-balance data and coordinate over its writer-lease socket. A separate retained stdio MCP process returned the CLI's pinned data after discovery and tool listing, and refused a per-call principal override. These are two bounded transport checks. The grouped, issued-token, fad-hosted session campaign remains open. |
| Public university artifact | The standalone retained verifier passed 91 checks after matching every compressed and decompressed file to the public example manifest. An incorrect expected certificate digest returned 8. The selected question was department 1000001 in FY2024-P12 at native sequence 270. |
| Current source checks | The four public-ledger test commands passed 145, 25, 6 and 22 tests. The seven doctrine checks passed. The documentation gate passed four probes and its selftests, including resolution of 151 present-tense CLI examples. The working copy's formatting check exited 1 on an unstaged import ordering change in `crates/fa-cli/tests/cli.rs`. The proof runner and clean Tier 0 preflight refused the dirty working copy. The configured path on hz2 was not a Git checkout, and the canonical checkout on trj was a different, dirty tree. The Mac's build-space preflight also refused. Current-tree compilation, workspace tests and full Tier 1 remain UNRUN in this review. |
| Proof driver | The Genesis driver accepted nine positive fixture rows and the two exact required refusals. Six planted mutations produced the expected FAIL or UNRUN outcomes, and a different candidate tree was refused. These eight controls exercised the receipt parser and roll-up. The full shell self-test encountered a false note-publication failure on Darwin when the consumer exited early (pipeline statuses 141 and 0). The expected note was present and reading it fully returned 0 and 0. A separate Homebrew Bash verifier run timed out; the system Bash replay verified the same partial fixture. `fa-0hs4.2.4` tracks both reproducible shell observations. |
| Dependency and release scope | Both audited lockfiles still resolve `curve25519-dalek` 4.1.3. The prior locked audit failed on `RUSTSEC-2026-0620`, whose published exposure is the x86-64 AVX-512 backend. The repair remains with `fa-dalek-audit-bs17`. Source-only procedure and invariant counts provide an inventory, and all 20 performance rows remain inactive. |

The retained executables used above are identified by SHA-256 prefixes. They
are `645405f8c456` (CLI), `8bf31be51b27` (daemon), `67dae7a62ca6` (MCP),
and `3b33a4ac4a0d` (offline verifier). These results apply to those executables
and inputs. The scoreboard still declares 33 runnable probes and 55 gate
criteria with 36 positive expectations, two expected refusals and 17 absent.
The new `local_proof_verify.sh --genesis` path interprets the eleven observed
criteria from a stable retained v3 test receipt. The generated table still
shows Genesis UNMET from its expectation-only all-`works` predicate.
`fa-ubl0.3` owns the observed verdict, with both required refusals retained.

**Vision checklist and acceptance gaps.**

| Goals | What the evidence supports | Decisive remaining acceptance and owners |
|---|---|---|
| V01, V02, V08, V10, V11 · Posting, journals, reservations and migration | The CLI exercised a persisted two-leg entry through the N-leg kernel, lawful refusals and journal-derived verification. The public workload evidence includes complete attributed extracts with explicitly modeled counterparts. | Exercise ordered retries after uncertain publication, held capacity, staged invisibility and atomic migration activation against the independent fold. `fa-lm7`, `fa-nl7`, `fa-zddh`, `fa-0fl`. |
| V03, V34 · Maintained reads and cost | The native and functional maintained paths, historical fold and exact tail have real implementations. Existing scoped work counts show bounded reads in some paths and increasing scanned rows in others. | Run the §17 workload matrix with the registered source and live incumbent. Preserve field work counts, cache and tail basis, fsync floor, crash or cold fallback, gross memory and lag. `fa-715`, `fa-rcw1`, `fa-vtzt`, `fa-ykbp`. |
| V04–V06 · Period law, recorded time and restatement | The refusal probe covered period law on the retained CLI. Code enforces period state inside the witnessed transaction and retains issued and later restated views. | Run both publication orders under the pinned substrate and prove that a later issued restatement leaves the earlier report and approval evidence replayable. `fa-0fl`, `fa-75j4`, `fa-wrrw`, `fa-vdc`. |
| V07, V09 · Close and scheduled effects | Retained close actions and recurring, asset, FX and bank checks exist in source with narrower support than the complete close workflow. | Combine the public 128-task bound and 12 KiB envelope with local source revalidation. Run at least 40 meaningful tasks including recurring drafts and full FX discovery. Resume after a durable partial receipt, reject a stale source even when net effects cancel, then attest and issue from the completed basis. `fa-4o0`, `fa-0bi`, `fa-chk8`, `fa-nfq2.1`. |
| V12, V13, V15, V37 · Exact accounting laws and control detail | Integer amounts, wide rounding, lots, native AR/AP, explicit bank layouts, matured installments and audited functional profiles are implemented for specified inputs. | Preserve historical unit identities, derived carrying and relief laws, source-bound external detail and aging-to-control ties, including zero-net omissions, stale allocations, and unsupported legacy identities. `fa-thp`, `fa-pvt7`, `fa-03s`, `fa-y1vr`, `fa-0hs4.9`. |
| V14, V16–V18 · Provenance, offline proof and custody | Independent verification is demonstrated for a source-bound report at a fixed coordinate. Source also contains checkpoint continuity, witness and scoped evidence mechanisms. | Authenticate the reported scope independently of the producer. Preserve key, epoch, original source and redaction semantics. Finish cross-epoch receipt and witness policy qualification, including refusal after a trust-anchor or Book change. Substrate-dependent erasure stays absent until its checker is live. `fa-ge0y`, `fa-70h4`, `fa-qtfd`, `fa-v74`. |
| V19–V21, V23–V24 · Authority, Canon and surfaces | The retained transports served a pinned report. Source has scoped tokens, retirement, access receipts, rule admission, approval and commit-time reproduction. | On CLI, fad-hosted MCP and embedded paths, verify issued independent Human authority, scope agreement after access journaling, revocation, expiry and redirection through usable refusal fixes. Retain full commit-time SoD and `confirm_plan` controls. `fa-651f`, `fa-7dw`, `fa-c34`, `fa-we7`, `fa-z5u`, `fa-y6eu`. |
| V22, V25 · Drafts, scenarios and query composition | In-book scratch replay and gated promotion are real. Local portable proof supports additive Original proposals, including its dimensioned profile. Public native scenario source can execute typed FX batches. Local query source has bounded open-item continuation with exact-unit checks. | Keep supported additive offline replay and ordered native FX behavior on one candidate. Retain original rates, carrying operations, planner policy and ordered effects before claiming offline FX replay. A restricted recipient must see a typed refusal until that profile can be recomputed. Complete correlated valid-time query work. `fa-k07b`, `fa-0m9r`, `fa-70h4.1`, `fa-5c1`. |
| V26–V27 · Statements and consolidation | Custom layouts, historical issuance, calibrated presentations and portable parent stock have concrete source paths. Public cross-book code retains common-instant, translation, CTA and intercompany behavior. | Independently check entity membership, exact rates, translations, eliminations, minority interests and top-side effects at the chosen member coordinates. Reject a different parent, rate, member or historical instant, including a changed input with the same net result. `fa-bwri`, `fa-76hy`, `fa-259c`, `fa-oimc`. |
| V28–V31, V38–V39 · Professional workflows and interop | Source registers 71 forensic procedures. The publicly retained BLMIS and government-ledger executions have exact bounded source comparisons. Part 370 and receivership have runnable scoreboard probes. Native audit extract formats disclose their own profile. | Use independently retained populations and expectations for the six reader workflows. Require regulator-format and representative near-miss validation for the claims made. Retain unanswered or branched scenarios in the public-record case studies. `fa-wwip`, `fa-4psc`, `fa-p370`, `fa-k07b`, `fa-ipom`, `fa-yugf`. |
| V32–V33 · Independent tests and models | The reference engine is separate from production arithmetic. Registered lab artifacts, constructive proofs and bounded model results cover stated predicates. | Execute full generated-history and crash campaigns, check reference trace and evidence-class coverage, and run fuzz, differential and planted fault controls on the reconciled candidate. `fa-2ihd`, `fa-0fl`, `fa-sa4w`, `fa-apde`, `fa-yrhb`. |
| V35–V36 · Credible qualification and delivery | The gate machinery and installer exist. The exact-tree ledger, full native verdict, live performance matrix and downloadable artifacts are outstanding. | Require matching candidate and proof tree, release graph reachability, independent installed-verifier checks, distinct-builder results and four publications within the proven scope. `fa-0hs4.2`, `fa-ygj2`, `fa-0hs4.3`, `fa-nfq2.2`, `fa-q5kx`, `fa-rdid`, `fa-nfq2`. |

**Bridge and evidence order.**

1. Recover a trustworthy candidate. Reconcile through `fa-nfq2.1` with both
   tip inventories and negative controls preserved. Make the current dependency
   audit green through its pinned foundation owner. Record exact-tree Tier 0
   and a canonical Tier 1 proof with a complete native test inventory.
2. Qualify the joint ledger mechanics before timing them. Include ordered
   effects, prepared publication in both orders, exact retry after lost
   acknowledgement, evidence/approval invalidation, and uninterrupted old
   certificate replay. A synthetic proof-driver fixture exercises the driver.
   The executed ledger tests supply the actual Genesis and workflow evidence.
3. Exercise the reader questions on the same candidate. The agent's reviewed
   close binds authority and effects to the final issued package. The CPA and
   receiver reproduce the selected audit population or deposits with two
   independent controls. The trustee pins the appointment and estate branch.
   The expert verifies a supported counterfactual while the investigator
   replays source citations and the governed access trail. Select scope,
   trust anchors, source and report digests independently of the producer.
   Perturb one source record, rate, signer, dimension, or order at a time.
4. Measure and publish only after those predicates hold. Run the reference
   workload, including 1M entries and 40 close tasks, with the incumbent in
   the same invocation. Check target linkage, install shipped artifacts into
   a fresh destination and run the standalone verifier offline with golden
   and tampered inputs. Bind reader, measurement and artifact evidence to the
   one delivered tree.

The live graph initially had 580 issues, and the G4 milestone reached 170
including itself. G1-05 and G3-03 had owners outside that chain. The composed
workflow also lacked links to the observed Genesis work and full Tier 1.
GOV-02 and GOV-03 fell outside the release chain. The bridge adds those six
links and the `fa-nfq2.2` graph-coverage control. It makes a missing blocking
path visible even when the graph is acyclic. The full-gate work also blocks
on `fa-0hs4.2.4` for the two reproducible shell observations. Existing
product owners cover the identified accounting, authority, proof, format
and measurement gaps. Closing issue records alone would still leave the
same-tree runtime and publication predicates to prove.

The revised live graph has 582 issues (119 open, 221 in progress, 242 closed).
The release chain reaches 185 records and all 20 named absent gate or
governance owners. Replacing either of the two missing §19 blocking links
with an informational link in a read-only graph copy leaves its owner
unreachable. Both `br dep cycles --include-closed` and the computed `bv`
cycle result were empty. The existing closure checker found proof debt on
all 242 historical closures. The exact-ID Beads exporter exited 65 with 104
undeclared existing record changes. The new records and links are visible
in the live database and await a coordinated tracked export.

#### Current-cut refresh (2026-12-05)

FrankenAccounting already runs a useful accounting-to-evidence workflow. It has a durable posting kernel, historical reporting, and a standalone verifier that answers independently selected questions for supported artifacts. Release qualification depends first on reconciling the two histories of `main` and then proving their combined behavior. Both histories contain features and negative controls the other lacks.

**Audited source.** The local checkout was `954d82c076feb1c6d811113fc88b919385f3b2e1`, tree `61bdbcf037fba5f50693494c515f6f5d5627de81`. GitHub `main` was `84e3775dc25fbd0203e5fe8d0864bb8d1c06ea9a` and `master` was `e14380c11b1e73fc5696a1de97f472080c9b7934`. The two `main` tips had 247 local-only and 109 public-only commits since `20392953d9fa466947082f390685467debce8d5f`. Local `main` carries reviewed close FX and recurring source bindings, the timed sweep changes, and portable parent stock verification. Public `main` carries native cross-book translation, intercompany and top-side adjustments, fragment-backed register verification, and `2893717a`'s 128-task CloseRun envelope with a separate 12 KiB bound. The local retained CLI refused a 40-task inventory with exit 2 and stayed at book sequence 22. Public source already has the capacity change. The million-entry, 40-task benchmark remains a separate measurement.

**What ran on December 5.**

| Check | Result and evidence boundary |
|---|---|
| Invoice through checkpoint and replay | All 21 README commands exited 0 on the retained local CLI. A fresh process reproduced the exact certified trial-balance robot line. The two Genesis controls returned `FA-REF-001`/3 for a one-cent imbalance and `FA-REF-010`/7 for an Original in a Closed period. A fresh read after each refusal confirmed an unchanged frontier. The retained CLI has SHA-256 `645405f8c45679796dc740c5fae6ca02afd24c951fa83210cbacf1db4fcb9727` and unknown build provenance. |
| Invoice delivered to a recipient | A separate retained verifier passed all 12 detached-receipt bundle checks on the new invoice book and rejected an unrelated signer key with exit 8. This verifier predates recipient-account arguments for `bundle`. Its SHA-256 is `3b33a4ac4a0da778e0e923bc1f5e435c94c589c59bd71d2b64be68170f584b44`. |
| Published university fixture | That verifier passed 91 of 91 checks on the three hash-checked public artifacts without the native book. Changing only the expected certificate digest refused with exit 8. The source report is department 1000001, FY2024-P12, at sequence 270 under the fixture signer. |
| Source and bounded models | Formatting, all 198 public-ledger Python tests, all four production foundation postures, the seven doctrine checks, all four documentation checks, 42 constructive Lean theorems, and five complete bounded TLC state spaces passed. TLC found all five planted counterexamples. The docs check resolves 151 present-tense CLI examples and 37 gate steps. These results each cover their own executed predicate. |
| All-target compilation on the exact local Git cut | `cargo check --locked --workspace --all-targets` exited 0 through the standard RCH clean-overlay lane on `ovh-a`, build `30139647887671615`. The terminal receipt identifies the audited Git commit and tree. This supplies the compilation predicate. Exact-tree Tier 0 and Tier 1 notes remain unpublished. |
| Native verifier on the exact local Git cut | The standard RCH clean-overlay lane on `trj` completed 14 golden and six regulatory verifier tests with exit 0 and an overlay receipt for the audited tree. These include bad approval signatures, amount and map edits, and untrusted or wrong recipient selections. This is a focused 20-test result. |
| Locked dependency audit | `cargo deny --locked check` exited 1. The advisory is `RUSTSEC-2026-0620` on `curve25519-dalek` 4.1.3 through `ed25519-dalek`, `nkeys`, and the pinned `asupersync`. The public Git lockfile contains the same dependency chain. The published exposure is specific to the x86-64 AVX-512 backend. The bans, licenses and sources sections passed. `fa-dalek-audit-bs17` owns the dependency repair and blocks G4 delivery. [RustSec advisory](https://rustsec.org/advisories/RUSTSEC-2026-0620.html) |
| Full repository proof | The checkout was already dirty in Beads and had untracked hook state. The clean-tree proof runner refused it. The configured canonical gate checkout was absent on the audit Mac. The diagnostic `scripts/check.sh` run passed formatting and public-ledger unit checks and was stopped during compilation after the separate dependency audit failed. This diagnostic gave no exact-tree verdict. One scoped RCH workspace attempt timed out in the queue. `fa-0hs4.2.3` records two optional source-content receipt refusals before Cargo, alongside the successful verifier tests in the supported standard lane. |

The checked-in scoreboard declares 33 runnable command probes and 55 §19 criteria. It lists 36 positive expectations, two required refusals, and 17 absent criteria. Genesis's `UNMET` summary also has a predicate bug. The renderer only counts `works`, so even an execution that met all nine positive expectations and both required refusals could never make the printed Genesis aggregate `MET`. `fa-ubl0.3` requires real receipt-backed decisions for every criterion and tests both the correct refusal and the false-positive cases. The existing positive probe improvements are present in source. They do not supply the current verdict. The local Tier 1 note set held 46 notes, including eight marked `pass`; zero contained a passing workspace test step. Neither audited tip had a local Tier 0 or Tier 1 note. The closure checker reported 242 historical closures in debt. GitHub offered no release archives at observation.

**Vision and remaining acceptance.** The groups below cover the existing V01–V39 checklist. A retained pass applies only to its exact fixture and executable. The 83 invariant clauses cover 16 invariants, with 75 live and eight dormant by declaration on the local source. Gate execution determines which checkers actually passed.

| Vision scope | Demonstrated or present in source | Remaining decisive acceptance and existing owners |
|---|---|---|
| V01–V03, V08, V10–V11 · Journal, derived registers, reservations, batch, migration | The invoice crosses journal, projections, native folds, checkpoint and replay. Prepared Folio commits and maintained cell cursors have real code. Retained public campaigns prove extension profiles, not the complete workload. | Prove staged invisibility, finalization, concurrent reservations and whole-batch retry after uncertain publication against the independent fold. Measure ordinary post, warm and cold reporting, and rebuild on real-size books. `fa-lm7`, `fa-715`, `fa-nl7`, `fa-zddh`, `fa-rcw1`. |
| V04–V07, V09 · Time, restatement, close and recurring effects | Typed period transitions take native witnesses. Known-at replay, statement issuance, case posting, reviewed CloseRuns and timed work all have source and executable fixtures. Local and public close work must be reconciled before composition. | Execute reviewed recurring, asset, bank, threshold, rate and statement-package obligations at one coordinate. Crash, reopen and retry at both publication orders. Prove original issuance and later restatement with unchanged earlier bytes. `fa-0fl`, `fa-4o0`, `fa-0bi`, `fa-wrrw`, `fa-75j4`, `fa-nfq2.1`. |
| V12–V13, V15, V26–V27, V37 · Accounting laws, books and reports | Exact native amounts and functional valuations, company layouts, contractual aging, allocations and lot accounting have real implementations. Public native cross-book consolidation and local portable parent stock solve related questions at separate interfaces. | Preserve and verify both sources. Require authenticated member data, exact intercompany and FX/CTA/NCI treatment, replay of statements, and source-to-control tie-outs at pinned coordinates. Check epoch changes and the supported unit lifecycle. `fa-bwri`, `fa-76hy`, `fa-259c`, `fa-22v5`, `fa-03s`, `fa-y1vr`, `fa-thp`, `fa-pvt7`. |
| V14, V16–V18, V30 · Custody and recipient verification | Independent invoice and public-report verification has been exercised. Official witnesses can cosign, and engagement, production and hold objects have native paths. | Complete provenance and external witness policy/rotation, historical approval and source binding, redaction/erasure, and recipient-side closure for unresolved report families. Distinguish native authority admission from the predicates the offline verifier checks. `fa-ge0y`, `fa-70h4`, `fa-0m9r`, `fa-qtfd`, `fa-v74`, `fa-6l9`. |
| V19–V25 · Operator authority, Canon and three surfaces | There are issued tokens, plan artifacts, bound MCP sessions, journaled rules, authorized promotion, and scratch replay with a retained scenario diff. Tokenless owner mode still permits the host to assert a principal. | Through actual CLI, daemon and MCP, exercise independent Human approval, scope reduction, expiry, revocation and evidence admission before protected bytes. Finish `confirm_plan`, access-stream coverage, full caveat/query behavior and fresh-agent workflows. `fa-yok`, `fa-651f`, `fa-7dw`, `fa-we7`, `fa-c34`, `fa-z5u`, `fa-y6eu`, `fa-5c1`. |
| V28–V29, V31, V38–V39 · Investigator, regulator and representative sources | Lantern has 71 registered procedures, including independent verifier profiles and synthetic calibration for a subset. Public-ledger and BLMIS evidence includes exact source comparisons under declared scope. Part 370 and receivership have working command probes. | Use independent original-source populations, refusal controls and benchmarked work for each externally claimed question. Require external format and regulator-target acceptance beyond the native ADS, SAF-T and XBRL profiles. `fa-4psc`, `fa-yugf`, `fa-ipom`, `fa-p370`, `fa-k07b`, `fa-wwip`. |
| V32–V36 · Verification ladder, measured cost and release | Lean and TLC execute within their declared bounds. There are earlier generated-history and lab receipts, a source installer, and registered performance manifests. Zero of 20 SLOs are activated locally. | Bind the full joint native gate to one release cut. Finish crash and race trace conformance, independent oracles, live incumbent measurements, install from shipped artifacts, and qualify the published scope. `fa-2ihd`, `fa-0fl`, `fa-apde`, `fa-sa4w`, `fa-ykbp`, `fa-0hs4.2`, `fa-q5kx`, `fa-nfq2`. |

**Bridge sequence.**

1. **Reconcile the release input.** `fa-nfq2.1` blocks both composed reader acceptance and G4 delivery. Preserve the two tip inventories and their negative controls. Demonstrate the public large-close acceptance with local FX and recurring source revalidation, the two cross-book source postures and the register fragment control on the same tree. Keep the source-content receipt diagnostic `fa-0hs4.2.3` scoped to that additional RCH lane. A separate standard scope may run the native checks, and its receipt records the actual source mechanism.
2. **Settle the core accounting proof.** Clear `fa-dalek-audit-bs17` through the pinned foundation closure and rerun the ordinary advisory and foundation checks. Run the exact format/type gate and the full workspace chain, including crash and generated-history witnesses for G1-04/05 on the selected cut. Exercise both required Genesis refusals with the exact error details and an unchanged-book readback. Keep the scoreboard's declared expectations and observed verdicts independently visible. Bind closure to named gate evidence.
3. **Complete the reader journeys.** Carry a real question from authorized input through journal publication and replay to the intended user across the relevant surface. Preserve the exact recipient request, trust anchor, source coordinate and independent output. Test absent, wrong-scope, stale and tampered inputs with declared expectations. Existing owners retain ownership of close packages, Canon breadth, dual control, standards, witness policy and statistical calibration.
4. **Qualify cost and delivery.** Run the registered scales, including 1M entries and 40 CloseRun tasks, with actual work counters and a live independently pinned incumbent in the same invocation. Exercise distinct builders, supported installation targets and the separately distributed `fa-verify` with golden proofs. Existing format and regulatory limitations travel with the installed artifact's measured scope.

Closing the pre-audit open issues as written would still leave the reconciliation and the Genesis roll-up defect without specific acceptance. The additional optional compatibility item `fa-2jf8` specifies explicit authenticated adoption for supported pre-payload unit tables. The indirect cash-flow portability contradiction is attached to existing documentation work `fa-0hs4.16` and points to the three-basis implementation test. The reconciliation includes the public large-close implementation and its controls.

The first plan review compared both source histories and converted the disjoint feature evidence into a single-candidate acceptance requirement. The second required independent recipient, status and refusal checks that cannot become green from successful command dispatch alone. The five subsequent checks reconciled duplicate work, checked acceptance against exact test scopes, priced missing runtime and measurement evidence, validated the edge direction and cycles, and rechecked the written claims against terminal receipts. The live Beads graph contained 573 records after the four additions. `br dep cycles --include-closed` and `bv` over a projection of those same records both computed zero cycles. The exact-ID export refused with exit 65 because the working JSONL already included 105 undeclared records against `HEAD`. The audit issues and edges are in the live Beads database, with a separate read-only record snapshot.

#### Current-cut refresh (2026-11-23)

At `68bae145` a fresh Cargo fetch selected all eight FastMCP 0.12 crates
from the published upstream backport `1fd4b6c4`, with `url` 2.5.9 and
one asupersync package. The ordinary dependency audit, all four production
foundation checks, 17 negative controls and all 128 native MCP tests passed.
An examiner can bind an ADS package to an independently supplied checkpoint,
civil cutoff and optional account code. The standalone verifier made all
17 expected decisions across six real packages and invalid selections.
Chart labels are authenticated for a whole-prefix proof. A single-account
index proof authenticates that account's population and leaves labels informational.

At `4918b308` the CLI routes a post-only draft reversal to its owned-draft
planner and reopens original bank evidence during procedure-certificate replay.
The candidate passed the 31 CLI authority tests, 50 bank tests and 62 proof
tests. Warehouse receipt coverage used the host connector subprocess fixture.
The combined tree passed Tier 0. The first full-gate run on this tree passed
formatting and 195 public-ledger tests before worker refusals.

At `826f7e1e` the offline verifier accepts signed allocated receipts and
payments whose cash leg names its own party. Substituting another registered
party in the signed bytes fails the proposal digest check. At `af9b7c1f`
the CLI exercised all 296 declared CLI events. A retention cut preview checks
the caller's erase authority, the recorded subject, active holds and retention
floors. An allowed preview leaves the journal head unchanged. Physical cuts
remain unavailable. At `3d4c02f5` seven forensic reports replayed identically
at their retained frontier after a later posting. The cash-flow catalog runs
v5 and v6 and explicitly refuses a request to execute v4. Historical v4
certificate framing has a separate verification test.

The source selected for the three exact-arithmetic crates is FrankenSymPy
`9fd3a317`, a first-parent revision of public main. Its full workspace on
Darwin ARM64 passed 1,883 tests with one ignored, using the registered
sibling revisions and the SymPy 1.14.0 oracle. On the prior pin, the same
host passed 1,192 tests and failed two operation-count assertions. The
corrected pin preserves the accounting dependency edges and enabled features.

At `cec2e391c86a` the Linux CLI completed the 21-command README invoice in a
fresh book. A reopened book returned the signed checkpoint it had published.
After another posting, register verification agreed with a journal refold and
the first certified trial balance replayed byte-for-byte. The Rust checkpoint,
purchase-matching and README suites passed all 20 tests. All nine scoreboard
tests passed against the tracked graph, including the four Genesis and recipient
criteria described below. A separate macOS verifier made all nine expected
decisions about the Linux artifacts, including wrong account, wrong dates,
missing witness and reversed checkpoint order.

At the March 31 coordinate through commit 26, the native trial balance, CSV,
Beancount and hledger agreed on two entries, four postings and two USD cells.
The ten comparisons covered balances, gross activity and counts. In a separate
37-command run, a post-only Agent confined to its draft prepared two matching
rules under one receipt. A retry returned both original entry identities. An
independent controller promoted the reviewed 42.00 USD total. Activating another
matching rule before review caused rehearsal and promotion to refuse without
advancing the book.

**Qualification remains open.** Exact-tree Tier 0 passed. The verified Tier 1
note `0b82d9bfce7a` records three passes, an MCP test Clippy error and an
unrun workspace test step. The native scale campaign also found 9,187 read
units against the registered `query_procedure` ceiling of one at 1,000 entries.
The forensic snapshot checks historical `CONTROLS` edge semantics by enumerating
the stored edges. Preserve that check when addressing `fa-0hs4.27`. The dependency
gate independently found RUSTSEC-2026-0592 through both MCP parents, which pin
`url` 2.5.8 exactly. The first fixed version is 2.5.9 (`fa-0hs4.26`).

At `74861677` all 77 offline forensic procedure tests, nine engine
reclassification tests and three reference reclassification tests passed
on Linux x86-64 and macOS ARM64. All 19 standalone recipient decisions
reproduced the retained invoice and public examination results. Beancount
and hledger agreed with the native posted balances and gross activity on
all seven registered demo books, covering 81 entries, 183 postings and
72 account/unit cells. A separate reservation on a fresh book kept USD 5
pending, posted USD 3 on capture and released a later USD 4 hold. Both
external tools agreed at all four frontiers.

The Linux reference differential exercised eight generated histories and
131 combinations of entry class, period state and outcome. Its serial
replay examined 320 races, including 119 conflicts. The planted mutation
and two invalid serial histories were detected. A 50-seed macOS run reached
147 distinct combinations and replayed 2,000 races. Of 951 contended races,
794 conflicted and 253 retries were admitted. The same native binary then
completed all 1,000 seed indices in 20 disjoint shards. The union reached
149 combinations. Of 40,000 races, 19,897 contended, 16,868 conflicted
and 5,299 retries were admitted. These counts describe the implemented
history generator. The native batch test also
reopened after seven publication faults and checked all-or-none recovery
and idempotent retry. These runs supply evidence for parts of G1-04 and
G1-05. Their scoreboard rows still lack these executable probes.

The checkpoint meter exposed eight reads at 1,000 entries and ten at
10,000. Binding the cached prefix to its signed publication and reusing its
delta floor brought both counts to the registered two on the macOS scale
run. The forensic procedure still exceeded its own ceiling with 9,187 reads
at 1,000 entries. The native Genesis campaign also
exposed a stale historical witness that the stored-artifact scoreboard
accepted. The fiscal-year and chart outcome vertices account for the
certificate changes. The original financial outputs and the two controlled
diagnostics are recorded in [the negative evidence ledger](docs/NEGATIVE_EVIDENCE.md).

#### Current-cut refresh (2026-11-22)

**The journal-to-recipient workflow works on retained binaries. A new operator cannot build the CLI from the reviewed source.** Local `main` was `6683789e947d`, tree `10cca6a52e55`, seven commits ahead of published `main` and `master` at `adb8e10ddbcd`. The 34 intervening commits since the November 20 review added meaningful accounting behavior, including whole automatic-rule groups in drafts, explicit purchase-line coverage and bank-reconciliation requirements in close runs. The fresh-build failure sits at the junction of two of those changes. This entry updates the V01–V39 assessment below. The §19 exit criteria continue to govern qualification.

**What actually ran.**

| Question | Observation and scope |
|---|---|
| Can the reviewed source run the README? | Strict remote `cargo test --locked -p fa-cli --test readme` reached rustc and exited 101 before any README test ran. `cli.rs:7113` cannot resolve `PostBatch` (E0425). `matching.rs:126` tries to borrow the CLI context again while the admitted book still borrows its provider (E0499). |
| Did Tier 0 qualify this tree? | `scripts/tier0.sh --no-note` exited 1. The formatter reported eight hunks in three files. RCH refused the aggregate compile for disk headroom, so that step was UNRUN. Neither Tier 0 nor Tier 1 had a PASS note for this commit. Before any audit edits, the proof wrapper also refused the existing untracked Lean build products. |
| Can a bookkeeper get an independently checkable result? | The retained November Linux CLI completed all 21 README commands in a new book, including the invoice, book verification and byte-identical trial-balance replay. It produced a fresh bundle and detached receipt. The separate macOS `fa-verify`, given the checkpoint public key, passed 9/9 checks. Flipping one bundle byte produced verification exit 8 with two failed checks. The checkpoint key came from this test book. Both executable identities were captured. |
| Can a recipient check someone else's artifact? | On the pinned Oklahoma university department report, the standalone verifier passed 91/91 checks over the public fixture. Changing only the recipient's expected certificate digest produced exit 8. This uses the fixture's documented signer. Neither execution qualifies an agency signing key or a binary built from the reviewed tree. |
| Which November 20 failures still reproduce? | The local Lean build exited 0. Python discovery in `scripts/tests` ran 416 tests, with 389 passes and 27 skips. The dashboard ran 72, with 71 passes and one skip. Documentation sync still exited 1 on verdict-date freshness, while marker coverage, current-command registration and gate-step parity passed. |
| Can the cost checks detect an omitted scan charge? | The doctrine gate passed 7/7 and its stock negative suite passed 8/8. The stock unmetered-scan fixture correctly failed. Moving a test-only item above the same production scan made the checker exit 0 with zero findings. Its line scanner stays in test scope past the end of that item. Production modules already use this ordering. This establishes a hole in the checker. Actual operation counts require measurement at the storage boundary. |

The retained Linux MCP process also opened an issued read-only Agent session through the retained macOS daemon. A private SSH forward connected its Unix socket across the two test hosts. The first `tools/list` page contained 39 tools. Both trial-balance rows, unit totals and the balanced predicate matched the CLI on the same book. Requesting certification with the same token returned `FA-REF-011`. The daemon reported serving and stopped cleanly. This run covers one authenticated read and one refusal across the two processes. The full surface-parity and promotion campaigns remain open.

The positive and negative controls can be reproduced from the README's **Try it today** fixture and the [pinned Oklahoma report record](evidence/public_ledger/validation-2026-11-03-entry-fragments.json). The public recipient's expected certificate for department 1000001 in FY2024-P12 is `538f44d7cf22fe3f0b39ffd88db708ec22de4036c40f044abfe90f5e56567044`.

**Where the six bets stand.**

| Bet and workstreams | Evidence on hand | Next acceptance that matters to a user |
|---|---|---|
| A1. Journal-derived balances · W1, W2, W7 | A posted invoice yields a replayable trial balance. The matching path enumerates purchase lines and the close path checks bank coverage. | Prove the maintainer advances after another post, compare each cell with a journal fold, then repeat via cold CLI and resident daemon on the same 100k-entry book. `fa-lm7`, `fa-ubl0.1`, `fa-0hs4.6`. |
| A2. Period and recorded-time law · W2, W3 | The posting and period paths take transaction witnesses. Close rehearsal and carried engagement ancestry have implementations and named tests. | Exercise post versus close under the lab scheduler, recover after interruption, then reproduce the original issuance and later restatement at their respective coordinates. `fa-0fl`, `fa-4o0`, `fa-75j4`. |
| A3. Evidence and outsider verification · W4, W7, W9 | Two recipient-side positive/negative pairs ran above. Historical HMRC evidence includes external agreement on 2,860 postings and 135 account/currency cells. | Bind selected scope and independently supplied trust to the candidate verifier. Extend coverage to remaining certificate families and counterfactuals, and exercise an external witness across a checkpoint extension. `fa-ubl0.1`, `fa-70h4`, `fa-oimc`, `fa-0m9r`. |
| A4. Graph forensics · W8, W9 | Lantern registers 71 procedures. The standalone verifier recognizes 26 distinct registered procedure IDs. The calibration registry identifies 12 corpus-calibrated procedures and 59 uncalibrated. The BLMIS evidence uses 3,793 observations from 13 public account tables with declared analysis counterparts. | Require a source-bound question, scope, independent replay and stated statistical limits per claimed procedure. Public table reconstructions do not establish access to the firm's original ledger. `fa-4psc`, `fa-yugf`, `fa-wwip`. |
| A5. Exact and deterministic accounting · W1, W6, W7 | The doctrine scan covers 40 crate roots and 750 files across 15 amount-path crates. Portable report replay and the historical gross/net external oracle exercise concrete arithmetic outcomes. | Complete multi-book, intercompany and FX reporting through supported surfaces. Run the registered theorem and model lanes, including their negative controls. All seven Lean and four model lanes remain dormant despite the successful local Lean build. `fa-259c`, `fa-22v5`, `fa-09q8`, `fa-dj6j`. |
| A6. Agents and counterfactuals · W5, W6, W10 | All 89 verb registry keys have capability mappings. Source routes whole rule groups through owned drafts. The local CLI build currently prevents an operator from using the latest change. | Demonstrate a scoped agent's refusal, repair, rehearsal, promotion by a separate authority and independently replayed diff through the daemon and MCP. Run the six reader journeys together on the candidate. `fa-0hs4.31`, `fa-651f`, `fa-z5u`, `fa-y6eu`, `fa-wwip`. |

**Why the scoreboard overstates readiness.** Among 55 §19 criteria the registry declares 36 working, two lawful refusals and 17 absent. The working counts are G0 13/13, Genesis 9/11, G1 5/7, G2 6/10, G3 3/8 and G4 0/6. All 33 workflow steps are declared working. Four positive criteria accept an observation too weak to settle their question. GEN-05 observes a balance explanation without observing the maintainer's cursor. GEN-07 runs an uncertified trial balance. G1-07 ends at the producer's `bundle_produced` event. G2-06 verifies the accumulator without requiring an independent witness. Existing feature-level positives remain valuable. Each scoreboard criterion needs its own consumer and a negative control that can fail while the producer still succeeds. Of 83 clauses across the sixteen invariants, 72 are declared live, including all 18 G1 clauses. Their execution on this tree requires a passing test transcript.

On another freshly posted invoice, before materialization, the exact GEN-05 command returned `balance_explained` with exit 0. Register verification then reported `uninitialized`, zero cells checked, 17 entries of lag and no verified frontier. The exact GEN-07 command emitted one `trial_balance` event with a null certificate. The G2-06 command accepted a single book-signed checkpoint as `accumulator_verified` without any external witness or extension. The harness had prepared registers and a certificate beforehand, but the named probes would accept these weaker states. The retained binaries provide reproductions and the reviewed source still uses those same probes.

Two G1 criteria remain explicitly absent. They cover batch retry after a crash and comparison with the independent reference over generated histories. G2 still calls for full external-oracle fixture coverage, backtested Canon golden cases and confirmed dry runs. At G3 the open questions include cross-surface authority and certified consolidation. For G4 the owner must be able to install the same candidate that the controller, CPA, examiner, trustee, litigation consultant and investigator used to complete their six workflows.

For investigators, only **8 of 71** registered procedure IDs occur in both the offline verifier and the labeled calibration corpus. Eighteen more appear only in the verifier, four only in the calibration registry, and 41 in neither set. The overlap establishes scope. Field accuracy requires separate evidence.

**Would finishing the existing graph deliver the vision?** The pre-audit graph had 507 records, with 136 open, 129 in progress and 242 closed. The earlier vision inventory still covers the principal product families. In the earlier V01–V37 detailed owner map, 35 rows still cited a nonclosed owner. For the other two, current Genesis and capacity work covers posting, and the recipient, calibration and release work covers forensic observations. V38 and V39 retain explicit owners for real-book operation and public-record case studies. The uncovered work was precise acceptance work. The old graph allowed a broken CLI and four weaker observations to coexist with successful rows. The following changes make these failures actionable. Completion still requires the actual runs.

1. **Restore the entry point.** New P0 `fa-0hs4.31` requires the two CLI fixes, formatting, the real README harness, complete-inventory and stale-rule negative controls, and exact-tree Tier 0. It blocks the first full verdict (`fa-0hs4.2`) and the scoreboard repair. The latest public-ledger build on published `adb8e10d` also failed at its native build step. Its log is evidence about that revision alone.
2. **Make four §19 decisions observable.** New `fa-ubl0.1` requires a cursor/fold comparison, original issued bytes replayed after a later post, a separate verifier with its own trust input, and witness continuity. It blocks composed reader qualification (`fa-wwip`). Scope drift, a missing certificate, a changed bundle and an omitted witness each need an explicit rejection in the corresponding test.
3. **Prove costs and keep operator instructions truthful.** Add the production-after-test regression to `fa-0hs4.27`. Measure total request work at two book sizes before making a scaling claim. The driver samples four named workloads and **0/20 SLOs are active**. Add the stale automatic-rule draft, carry-forward and installer statements to `fa-0hs4.16`. A repository installer exists. The public release listing was empty at review.
4. **Qualify the composed product.** After the source gate, run period/recovery and certificate-family campaigns, fresh-agent tasks and the 100k-entry cold/resident comparison. Require native binaries, original sources, expected questions, refusal decisions and independent recipients for the six reader journeys. Finish with distinct-builder reproduction and installation of the published candidate (`fa-0hs4.6`, `fa-wwip`, `fa-nfq2`). Until those receipts exist, the clearest demonstrated use is a bounded accounting and evidence workflow.

The full gate lost its first verdict when a concurrent Beads-only commit advanced `main` to `e92391ad70e4`. A second invocation on the settled revision exited 1. The public-ledger unit step passed and formatting failed. Workspace check, Clippy and workspace tests were UNRUN. RCH could not start the first of 205 test targets in three attempts, so the other 204 were never submitted. The driver stopped there. Neither invocation supplies a release verdict.

The final Beads export changed six records. Of 509 issues, 138 are open, 129 are in progress and 242 are closed. `bv --robot-triage` classified 118 as actionable and 149 as blocked. `br dep cycles` found zero active cycles. The closure-debt checker counted 242 historical closures without a cited verdict and could not resolve a verdict for this tip. The two new issues remain open.

#### Current-cut refresh (2026-11-20)

**Assessment: substantive engineering progress continued across 62 commits since
2026-11-11 (`3f944175` → `830a4ff2`, now 1,089,818 LOC / 1,361 Rust files / 6,956
`#[test]` functions / 0 `todo!()`/`unimplemented!()`), fixing `fa-0hs4.20` (`fx_routes`),
most `fa-0hs4.21`/`fa-0hs4.22` script defects, `fa-0hs4.4` closed scoreboard owners,
`fa-0hs4.5` uninitialized `verify book`, `fa-0hs4.24` scoped draft caveats, `fa-m35p`
`graph.kiting` (procedure #71), and lifting `fa-verify` offline procedure replay from 5/70
to 16/71 — YET canonical `HEAD` (`830a4ff2cb8b`, tree `bbb7587c10ae`) is currently RED on
SEVEN independent live gates (including Tier 0 compilation, `G0` `registry-check`,
`xtask reachability`, `cargo deny`, `ubs_scan.sh`, `docs_sync_check.sh`, and macOS
`check_classify.sh`), `formal/lean` fails `lake build` on its own pinned toolchain,
`fa-bench`'s `op_witness` (`fa-0hs4.23`) commits metering evasion on 4 of 9 operations,
zero full Tier-1 `fa-verdict` PASS notes have landed in 26 days, and zero beads have closed
in 25 days (all 123 `in_progress` beads stale >24h).**

All 368 lines of `AGENTS.md`, all 2,900 lines of `README.md`, and the plan, registries,
scripts, formal specs, and all 501 pre-audit `.beads/issues.jsonl` records were audited on
canonical `main` (`830a4ff2cb8b9da9ab3732653744d68b4f694d83`, tree
`bbb7587c10ae7aa5d548a382713ac238d80f4cb7`; 3 local commits ahead of `origin/main`
`dd3508e6`; local `master` 15 commits behind at `7634677a`; `core.hooksPath` unset). No
branch or worktree was created, no gate was weakened, no implementation bead was closed,
and no file was deleted.

**Live execution receipts on `830a4ff2cb8b` (strict separation of PASS, FAIL, UNRUN):**

- **PASS (`exit 0`):**
  - `cargo fmt --all --check` (`exit 0`).
  - `bash scripts/doctrine_check.sh` (`exit 0`, 6/6: 40/40 `#![forbid(unsafe_code)]`, 0 floats across 15 amount crates / 723 files, 0 raw GQL, 0 detached threads, 0 serde durable derives, single `fnx-classes`).
  - `bash scripts/topology_check.sh registries/workspace_topology.toml <meta>` (`exit 0`, 35/35 incl. `facade-bytes`; 5 planned crates — `fa-types`, `fa-claim`, `fa-sim-harness`, `fa-concordat`, `fa-sim` — remain uncreated).
  - `bash scripts/check-forbidden-deps.sh` (`exit 0`, 27 foundation IDs in `fa`/`fa-cli`/`fad`, 36 in `fa-mcp`, single shared `Cx`).
  - `bash scripts/gate_health.sh` (`exit 0`, 3/3: `hz2` 2/2 warning 68.9 GB, `vmi1152480` 3/3 healthy 116.6 GB, `last_tier0=44c5b96cebaf@2026-11-05`, `last_tier1=ba456b5553d1@2026-10-25`).
  - `shellcheck -S warning install.sh scripts/*.sh` (`exit 0`).
  - `public_ledger_unit` (`scripts/check.sh:753-773` exact 4 sub-suites: `59 + 25 + 6 + 18 = 108/108 OK`).
  - Selftests & Python tools: `tier0_selftest.sh` (12/12), `close_bead_selftest.sh`, `gate_health_selftest.sh` (12/12), `installer_integration.sh` (60/60), `gate_evidence_negative.sh` (11/11), `local_proof_selftest.sh`, `merge_train_selftest.sh`, `owner_watch.sh --self-test`, `tools/public-data` (18/18), `tools/case-fetch` (55/55), `br dep cycles` (0 cycles).
- **FAIL (genuine live defects reproduced on `HEAD`):**
  - `bash scripts/tier0.sh --no-note` (`ovh-b`, 792s, `exit 101` -> **Tier 0 FAIL**, `fa-0hs4.25`): all 32 other crates compile, **except** `crates/fa-lantern/tests/lantern/kiting.rs:289` and `:304` (`E0599: no method named unwrap found for struct Kiting`, introduced `2026-11-20` in `dd3508e6`).
  - `cargo test -p registry-check --bins` (`exit 101`, `13 passed; 5 failed`, `fa-0hs4.25`): `tests::real_workspace_registries_pass` (and 4 siblings) panic with `operation_costs.toml: unregistered operation_class legal_hold_lifecycle` (`registries/operation_costs.toml:278` added in `8c39f0c2` without registering `"legal_hold_lifecycle"` in `REQUIRED_OPERATION_CLASS_IDS` at `crates/fa-registry/src/g0.rs:1060`) — breaking **`G0` itself** (`OperationCosts::embedded()`).
  - `cargo run -p xtask -- reachability --today 2026-11-20` (`exit 2`, `fa-0hs4.25`): `fa_registry::procedures::legacy_v1_document` (`crates/fa-registry/src/procedures.rs:360`) is `UNREGISTERED` (2,311/2,383 reached, 15 unwired, 56 verification, 1 unregistered).
  - `cargo deny check` (`exit 1`, `advisories FAILED`, `fa-0hs4.26`): **`RUSTSEC-2026-0543`** (`chrono 0.4.45` newly flagged unmaintained via `fastmcp-server 0.12.0 -> fastmcp-rust 0.12.0 -> fa-mcp`, no safe upgrade), plus unmatched `fgdb-unsafe-vfs` exception (`deny.toml:91`).
  - `bash scripts/ubs_scan.sh` (`exit 1`, `32 passed, 1 failed, 0 unrun`, `fa-0hs4.26`): `crates/fa-journal/src/policy.rs:603,605,606` triggers 3 `CRITICAL` `rust.security.constant-time-compare` findings.
  - `bash scripts/docs_sync_check.sh` (`exit 1`, `3 passed, 1 failed`): `readme-status-date` fails (`README.md:24` `2026-11-05` is 11 days from latest `fa-verdict` `2026-10-25`, 26 days stale today; max 7 days).
  - `bash scripts/tests/check_classify.sh` (`exit 1`, `10 passed, 1 failed`, `fa-0hs4.29`): `ubs_scan_classifies_each_package_scan` fails on macOS `/private/var` vs `/var` (`scripts/ubs_scan.sh:36` `pwd` instead of `pwd -P`).
  - `(cd formal/lean && ~/.elan/bin/lake build)` (`exit 1`, `fa-0hs4.28`): 5/7 Lean files pass, 2 fail on pinned Lean `v4.12.0` (`Escrow.lean:34` `omega`, `Amount.lean:87` `split`); all 11 dormant `registries/proof_lanes.toml` rows still point `owning_bead = "fa-8x9"` (CLOSED).
  - `python3 -m unittest discover -s scripts/tests` (`exit 1`, `17 failures, 1 error, 27 skipped` / 415 tests, `fa-0hs4.29`): all 18 failures are macOS `/private/var` vs `/var` mismatches in `test_blmis_magnify_continue.py` (5) and `test_native_document_readback.py` (13).
  - `python3 -m unittest discover -s tools/dashboard/tests -p 'test_*.py'` (`exit 1`, `71/72`, `fa-0hs4.29`): `test_report_assets.py:52` expects `src="/app.js"`, whereas `tools/dashboard/web/index.html:11` uses `/workbench.mjs`.
- **UNRUN:** Full 205-target workspace `cargo test`; `fa-bench --smoke`, `fa-cli --test readme --test scoreboard`, `fa-verify --lib`, and `clippy --lib --bins` (cancelled after 19.5m cold debug compile on `vmi1153651`; note also that `fa-bench` and `scoreboard` call `OperationCosts::embedded()` which is broken by `fa-0hs4.25`, and running `cargo` without `-j 2` hits 4-core RCH `queue_timeout` across 2–3 slot workers); all 20 inactive `slo.toml` rows; all 11 dormant `proof_lanes.toml` lanes; external binaries absent on host (`tlc`, `bean-check`, `hledger`, `ledger`, `verapdf`, `cargo-mutants`).

**Newly uncovered architectural & governance defects filed under `fa-0hs4` (`fa-0hs4.25`–`fa-0hs4.30`):**

1. **`fa-0hs4.25` (P0, blocks `fa-0hs4.2`):** Three live `HEAD` regressions (`kiting.rs:289,304` `E0599`, `operation_costs.toml:278` `legal_hold_lifecycle` breaking `G0` `registry-check`, and `fa_registry::procedures::legacy_v1_document` breaking `xtask reachability`).
2. **`fa-0hs4.26` (P0, blocks `fa-0hs4.2`):** Live Tier-1 security/static blockers (`cargo deny` `RUSTSEC-2026-0543` on `chrono 0.4.45` via `fastmcp-rust` + stale `fgdb-unsafe-vfs`; `ubs_scan.sh` 3 criticals in `fa-journal/src/policy.rs:603-606`).
3. **`fa-0hs4.27` (P1, blocks `fa-0hs4.6`, `fa-ykbp`):** **`op_witness` metering evasion (`fa-0hs4.23` follow-up).** Because `fa_journal::op_witness` is an opt-in manual counter rather than a substrate wrapper, 4 of the 9 metered operations silently execute uninstrumented full-book `O(N)`/`O(E)` scans while reporting constant manual counts in `kernel_op_witness_scales_invariantly_between_1k_and_10k_entries`: `checkpoint` (`fa-notary/src/state.rs:790,835`), `fold_per_entry` (`fa-registers/src/maintainer.rs:356,398,590`), `verify_per_cell` (`fa-registers/src/lib.rs:1475,1494,1517,1572`, also measured on empty periods `FY2026-P05`/`P06` in `fa-bench/src/lib.rs:2386,2395`), and `query_procedure` (`fa-lantern/src/snapshot.rs:140-141`, literally calling `record_snapshot_read(1)` on the line after `db.vertices_at(seq)?`). Only 5 of 90 scan sites in `fa-journal/src` call `record_vertex_scan`, `fa-bench/src/lib.rs:683-720` pre-warms RAM-only `CarriedHistory` (hiding cold-CLI `O(N)` scans), and `fa-bench/src/lib.rs:25-29` still claims 0/19 §17 workloads are timed while `driver.rs` implements 4/19.
4. **`fa-0hs4.28` (P1, blocks `fa-09q8`):** Broken `formal/lean` `lake build` (`Escrow.lean:34`, `Amount.lean:87`) + all 11 dormant `registries/proof_lanes.toml` rows pointing to CLOSED `fa-8x9`, requiring open-owner registry validation across all registries and live formal compilation.
5. **`fa-0hs4.29` (P1, blocks `fa-0hs4.2`):** macOS canonical-path failures in `ubs_scan.sh:36` / `check_classify.sh` (1/11) and `scripts/tests/` (18/415 in `test_blmis_magnify_continue.py` & `test_native_document_readback.py`), stale dashboard `test_report_assets.py:52` (`/app.js` vs `/workbench.mjs`), and unfixed `scripts/local_proof.sh:124` recursive `sources/` copy nesting.
6. **`fa-0hs4.30` (P1, blocks `fa-09q8`, `fa-651f`):** `registries/invariants.toml [shipped_capabilities]` covers only 24 of 90 shipped verbs (`fa-j6ue` closed, leaving 66 verbs unmapped against dormant clauses), and `crates/fa-policy/src/approval.rs:12-16` still omits Appendix A `effects_digest` and `target_coordinate` despite Canon and branches having shipped.

**Would completing all pre-audit open/in-progress beads reach 100%?** **No.** Without
`fa-0hs4.25`–`fa-0hs4.30`, (1) `main` cannot compile `--all-targets`, pass `G0`
`registry-check`, pass `xtask reachability`, pass `cargo deny`, pass `ubs_scan.sh`, or pass
`check_classify.sh` on macOS — making `fa-0hs4.2` (the first full Tier-1 verdict)
unreachable; (2) `fa-bench`'s `op_witness` would falsely certify `O(N)` full-book scans in
4 of 9 operations as `O(1)`; (3) `formal/lean` does not compile and all 11 `proof_lanes.toml`
rows point to closed `fa-8x9`; and (4) 66/90 shipped verbs bypass `invariants.toml`
capability mapping while `Approval` omits Appendix A `effects_digest`/`target_coordinate`.
With `fa-0hs4.25`–`fa-0hs4.30` filed and `br dep cycles` verified at 0, the critical path to
unjam the entire 507-bead work graph is strictly sequential: **clear `fa-0hs4.25` +
`fa-0hs4.26` + `fa-0hs4.29` -> execute `fa-0hs4.2` (first real full-scope Tier-1 PASS on
`main`) -> close already-implemented `in_progress` beads (`fa-0hs4.20`–`.24`, `fa-0hs4.5`,
`fa-yugf.3`/`.22`, etc.) via `close_bead.sh` to break the 25-day zero-closure freeze ->
enforce unbypassable `op_witness` (`fa-0hs4.27`) and eliminate real `O(N)` scans
(`fa-0hs4.6`) -> converge `G1`–`G4`.**

#### Current-cut refresh (2026-11-11)

**Assessment: kernel discipline, exactness laws, and standalone proof machinery are
unusually strong, and 280 commits since 2026-11-04 closed real transport, PDF/A-2b,
draft-isolation, functional-register, and offline-verifier gaps — yet `HEAD`
(`3f944175f266`) currently fails `--all-targets` compilation/Clippy in `fa-journal`
integration tests, `docs_sync_check.sh` and `tier0.sh` fail on `main` due to script
defects, zero full Tier-1 `fa-verdict` PASS notes have landed in 17 days, and the
complete six-bet 1.0 product remains unqualified (`G1`–`G4` UNMET).**

All 368 lines of `AGENTS.md` (50,524 bytes), all 2,840 lines of `README.md`, and all
2,654 lines of this plan were read byte-for-byte on canonical `main` at
`3f944175f2662315053fdb50ab9cfcdfdee045b2` (tree
`023a0cab330097f0d268fa201e1f7d18fa27d5c4`), alongside a three-subagent source audit
covering all 33 workspace crates (481,622 LOC across 1,311 Rust files), registries,
proof scripts, formal specs, and all 496 pre-audit `.beads/issues.jsonl` records. No
branch or worktree was created, no gate was weakened, and no file was deleted.

**Live execution receipts on `3f944175f266` (exact separation of PASS, FAIL, UNRUN):**

- **PASS (`exit 0`):**
  - `cargo fmt --all --check` (`exit 0`).
  - `cargo metadata --format-version 1 --no-deps` (`exit 0`, 33 workspace members; 5 planned crates — `fa-types`, `fa-claim`, `fa-sim-harness`, `fa-concordat`, `fa-sim` — remain uncreated).
  - `bash scripts/doctrine_check.sh` (`exit 0`, 6/6 checks: 40/40 `#![forbid(unsafe_code)]` roots, 0 floats across 15 amount crates, 0 durable `serde` derives, 0 detached `std::thread::spawn`, single `fnx-classes`, 0 `todo!`/`unimplemented!`).
  - `bash scripts/topology_check.sh` (`exit 0`, 35/35 checks incl. `facade-bytes`).
  - `bash scripts/check-forbidden-deps.sh` (`exit 0`, 27 foundation IDs in `fa`/`fa-cli`/`fad`, 36 in `fa-mcp`, single shared `Cx` identity).
  - `cargo run -p registry-check --quiet` (`exit 0`: 84 TOML files, 72/83 live invariant clauses, 155 refusals, 88 verbs, 132 MCP tools, 72 doc markers, 5 evidence artifacts).
  - `cargo test -p fa-verify -- --nocapture` (`exit 0`: **1,002 passed, 0 failed**, 7 APFS non-UTF-8 filename `EILSEQ` ignored across 32 test binaries, incl. 700 `lib` unit tests).
  - Standalone `target/debug/fa-verify` (`sha256:6372f008093677efad020c0329055719b28158768ec07ddacd3e488c96391c27`, zero external deps) over retained public-ledger bundles: `university_source_bound` **91/91 checks (`verified`, `exit 0`)**, `museum_recovered_source_bound` **37/37 checks (`verified`, `exit 0`)**, 1-byte tampered `university` copy **`failed` (`exit 8` on `record_derivation`)**.
  - `bash scripts/local_proof_selftest.sh` (`exit 0`, including the 762,597-byte / 20,000-test inventory controls added in `000d6d29`).
- **FAIL (genuine repository and gate defects reproduced live):**
  - `rch exec -- cargo clippy --workspace --all-targets -- -D warnings` (`ovh-b`, 779.8s across 329+ crates) → **`exit 101` (RED)**. The Nov 4 `crates/fa/src/proof.rs:220` `too_many_arguments` failure is fixed, and every library crate compiles cleanly, **except** `fa-journal` integration test `fx_routes`, which fails to compile in commits `93531d67` and `3f944175` (pushed without a Tier-0 note after local `asupersync` `SIGKILL`): two `E0425` errors (`fa_model::reversal_vid` at `crates/fa-journal/tests/fx_routes/outcome_keys/closing.rs:350` and `crates/fa-journal/tests/fx_routes/outcome_keys.rs:366`; the function lives at `fa_journal::rows::reversal_vid`) and two `clippy::unusual_byte_groupings` errors (`0xfeed_227` at `closing.rs:360`, `0xfeed_221` at `outcome_keys.rs:376`).
  - `bash scripts/docs_sync_check.sh` → **`exit 1`** (`3 passed, 1 failed: readme-status-date`). `scripts/docs_sync_check.sh:299-314` reads `git notes --ref=refs/notes/fa-verdict list` and takes `splitlines()[-1]`; because `git notes list` sorts by **40-hex target OID** rather than chronologically (`gate_health.sh:195` fixed this in `8849fdbe`, leaving `docs_sync_check.sh` broken), `ea34e8dfdea0` (`2026-10-25`) overrides `README.md:16` (`fb0e12018d10`, `2026-11-01`) and fails against `README.md:24` (`2026-11-05`, 11 days > 7 days), while `registry-check` passes on the same files.
  - `bash scripts/tier0.sh --no-note` → **`exit 1` (false-RED script bug)**. After remote RCH admission refusal (`exit 103` on `hz3`/`hz4`), local fallback runs `RCH_CARGO_WRAPPER_BYPASS=1 "$CARGO_BIN" check ...` (`scripts/tier0.sh:305-319`), resolving `cargo` to `~/.rch/shims/cargo`, which aborts pre-Cargo (`exit 1`, `refusing caller-set RCH_CARGO_WRAPPER_BYPASS=1 while RCH_REQUIRE_REMOTE is enabled`), and `tier0.sh:318` misclassifies that shim refusal as compilation `FAIL` (`verdict=red`) instead of `UNRUN` (`exit 2`).
  - `bash scripts/gate_health.sh` → **`exit 1`**: `vmi1152480` PASS; `hz2` FAIL on `pressure=critical` memory pressure despite 80.3 GB free disk (misleadingly reported as `"below disk threshold"`). `origin/refs/notes/fa-verdict` (`f609f00ce2a3`) remains at `ba456b5553d1` (`2026-10-25`, 17 days stale).
- **UNRUN:** Full 205-target workspace `cargo test`, the 20 inactive `slo.toml` rows, the 11 dormant formal/model lanes (`proof_lanes.toml`), and external schema/oracle binaries absent on this host (`bean-check`, `hledger`, `ledger`, `verapdf`; `lean` is installed at `~/.elan/bin/lean`).

**Substantive progress in the 280 commits since 2026-11-04 (`d46d0662` → `3f944175`):**

1. **Verdict transport & fanout backpressure (`fa-0hs4.19`, `fa-abhg`):** `scripts/local_proof_verify.sh:98-154` (`000d6d29`) streams `git cat-file blob` via `subprocess.Popen` stdin (verified at 762 KB / 20,000 tests); `scripts/check.sh:570-611` (`7fd0fa52`) halts test fanout on RCH `E330` admission exhaustion and records unsubmitted targets as `UNRUN` (`exit 2`); `scripts/tier0.sh:254` (`c2d9375b`) marks unconfirmed remote completion as `UNRUN` without replay.
2. **Shared `IntentOutcome`, query authority & functional maintenance (`fa-nl7`, `fa-5c1`, `fa-715`):** `set_fx_route` and `set_closing_route` co-publish shared `IntentOutcome` claims (`fa:vid:intent-outcome:v1`; test binary compilation pending `fa-0hs4.20`); historical `AS KNOWN AT` capability bounds, certified `open_amount` pipelines, and registered Lantern `CALL` procedures landed across library/CLI/daemon/MCP; `fad` maintains native and functional register cells round-robin via `delta_since` and reuses persisted functional TB history.
3. **PDF/A-2b, atomic lot-relieving sales, confined draft prep & Canon (`fa-cet`, `fa-qh60`, `fa-txgy.5`, `fa-txgy.7`, `fa-canon`):** Self-contained PDF/A-2b reports (`fmd-font` CMU Typewriter + `/ToUnicode` + XMP + sRGB ICC, container `verapdf` 5,987 checks) and presentation-rounded statements landed; sales invoices relieve native inventory lots atomically; `branch`-confined drafts prepare FX, subledger, and lot-disposal proposals without whole-book `Op::Read`; Canon added source-defined `Accrue`/`Defer` adjusting rules, atomic multi-rule event batches, and canonical-version-bound `RuleAuthority`.
4. **Standalone `fa-verify` & migration hardening (`fa-verify`, `fa-5woj`):** `fa-verify` grew to 122,546 LOC / 1,002 passing tests, adding offline replay for 5 of 70 Lantern procedures (`jet.round_amounts`, `jet.period_end_timing`, `jet.post_closing`, `duplicates.same_same_same`, `benford.first_digit`), attributed lot schedules, item FX revaluation, allocated FX settlements, and migrated statement traces; migration/import hardened nanosecond legacy timestamps, unit-scale guards, Beancount grammar, and contra-account plaintext TB parity.

**Newly uncovered architectural & verification defects (beyond known open beads):**

1. **Broken `HEAD` `--all-targets` build (`fa-0hs4.20`) & unhooked push path (`fa-0hs4.3`):** `3f944175` and `93531d67` pushed directly without Tier-0 notes; in this canonical macOS clone `git config core.hooksPath` is unset, `remote.origin.fetch` omits `+refs/notes/*:refs/notes/*` (`0/150` recent first-parent commits have local `fa-tier0` notes), and `GOV-03` (`registries/scoreboard.toml:1122`) cites nonexistent `.githooks/pre-commit, .githooks/pre-push` instead of `scripts/hooks/pre-push`.
2. **Gate & closure script bugs (`fa-0hs4.21`, `fa-0hs4.22`):** Beyond `tier0.sh:305-319`, `docs_sync_check.sh:299-314`, and `gate_health.sh`, `scripts/close_bead.sh` passes `"$decision_json"` in `sys.argv[1]` (`L661-665`, `MAX_ARG_STRLEN` `E2BIG` hazard), uses unanchored `git log --grep="$bead_id"` (`L642`), matches ambiguous OID prefixes across `<blob> <commit>` (`L319,615`), and strips `<crate>::` in `matches_inventory` (`L362-368`); `scripts/local_proof.sh` swallows `git notes`/`git push` errors (`L315-319`), recursively nests `sources/` on `--resume-from` (`L120-126`), and uses `errors="replace"` (`L252,282`) where `local_proof_verify.sh:228,565` requires strict UTF-8.
3. **Tautological `OpCount` smoke witness (`fa-0hs4.23`):** `crates/fa-bench/src/lib.rs:596-994` (`measure_kernel_op_witness`) executes `Book` calls and then returns hardcoded `OpCount` struct literals / arithmetic formulas (`point_reads: 4, witnesses: 2, cas_moves: 1` at `L775-782`) instead of reading live `fgdb` operation counters — explaining why `fa-bench --smoke` stays green despite remaining `O(N)` kernel scans. Only 4 of 19 §17 workloads (`FA-BENCH-01`, `02`, `06`, `11`) have timed runners.
4. **Scoped `Agent` draft caveat incompatibility (`fa-0hs4.24`):** `draft_reach` (`crates/fa-journal/src/draft.rs:853-870`) sets `periods: None, through: None, accounts: None`, which `admit_within` (`crates/fa-policy/src/admit.rs:289-345`) treats as whole-book reach and unconditionally refuses whenever an `Agent` capability carries `accounts`, `periods`, or `effective` caveats required by Plan §14.4.
5. **Exact remaining 100k-entry `O(N)` / `O(D²)` scan sites (`fa-0hs4.6`):** (a) RAM-only `CarriedHistory` (`crates/fa/src/async_book.rs:122`) + warm `Resolution`/`Replacement` bypass (`crates/fa-journal/src/post.rs:583-637`) trigger full-book `CapacityHistory::summarize` (`register_capacity.rs:270,702`) on every cold CLI `fa post`; (b) `draft.rs:1566,2112-2137` calls `db.edges_at(seq)?` (400k+ edges) instead of `in_neighbours(..., IN_CASE)` and rehearses `1..=D` (`O(D²)`); (c) `fa-registers/src/lib.rs:2051,2084,2247,2293` scans `vertices_at` for chart/period metadata, decodes every `Entry` on any unmaterialized empty period (`period_has_postings_at`), scans `vertices()`/`edges()` in `maintainer.rs:356,398,1200`, and calls `entries_at` on `balance_as_of`/`open_items`/`aging`/`lots`; (d) `fa-notary/src/state.rs:709-846` performs **two** full-journal scans + MMR/`ScopeIndex` rebuilds on every `fa checkpoint create`.
6. **Unwired library islands (`fa-0hs4.14`), closed-owner scoreboard rows (`fa-0hs4.4`), and work-graph jam:** `fa-registers/src/fx.rs` (`remeasure_temporal` L2065, `plan_remeasurement_entry` L2441, `translate_current_rate` L1413, `plan_cta_deconsolidation_recycling` L1902 — while `fa-journal/src/fx.rs:756` refuses fresh `Translation`/`Remeasurement` with `FA-REF-001`), `fa-policy/src/sod.rs` (`ConservedRightsPool`, `EmptinessWitness`, `JudgmentCache`, `SingleUsePermit`), `fa-policy/src/decision.rs` (`BundleEvidenceInlining`, `TrainBatchSize`), and `fa-statements/src/concordat.rs` (`BookKind::AdjustmentLayer`, `reconcile_book_to_book`) have zero non-test callers. `registries/scoreboard.toml` points UNMET `G2-08` (`L895`) and `G4-02` (`L1041`) to **closed** `fa-3ock` and UNMET `G3-08` (`L1015`) to **closed** `fa-nmk4`; `FA-INV-01.dimensions`, `FA-INV-10.post-evaluation`, and `FA-INV-10.access-log` have live code while still marked `dormant` in `invariants.toml`. Across the work graph, `242/242` historical closures remain in closure debt, `103/110` `in_progress` claims are stale (>24h) across 5 WIP-limit violations (up to 51 on one agent), and `123/254` pre-audit open/in-progress beads (incl. 52 P0/P1) lack `acceptance-tests` blocks.

**Vision checklist refresh (`V01`–`V40`).** No 1.0 goal is promoted to `WORKING` without a current full-gate verdict and its end-to-end acceptance criteria satisfied.

| Goal | Current reality and remaining completion condition | Active owners |
|---|---|---|
| V01 Immutable N-leg posting | PARTIAL real posting/fragments/refusals; full regression baseline (`fx_routes` broken at HEAD) and capacity bounds remain | fa-0hs4.20, fa-0hs4.2, fa-7mhm |
| V02 Derived state equals journal | PARTIAL register/projection verification; unmaterialized-period `verify book` exit-8 bug and corruption/recovery campaign remain | fa-0hs4.5, fa-jmh, fa-0fl |
| V03 Incremental reports | PARTIAL native + functional `delta_since` daemon maintenance and TB history reuse landed; chart/empty-period vertex scans and non-TB folds remain | fa-715, fa-0hs4.6, fa-9xf9 |
| V04 Period/calendar law | PARTIAL commit-time matrix/witnesses; calendar/time-zone edges and full crash/race campaign remain | fa-94qd, fa-7uhr, fa-0fl |
| V05 Bitemporal and issuance reads | PARTIAL historical capability query bounds and issuance/certificate views; `TimeEvidence` token expiry and full query composition remain | fa-5c1, fa-vdc |
| V06 Corrections/restatement | PARTIAL lifecycle, lineage, equity roll-forward work in flight; full case disclosure binding and signed approval contracts remain | fa-0hs4.7, fa-0hs4.8, fa-75j4, fa-651f |
| V07 Close orchestration | PARTIAL reviewed `CloseRun` DAG/resume/combined rehearsal; automatic close-task generation, full package, and global review gate remain | fa-4o0 |
| V08 Holds/availability | PARTIAL proportional resolution, limits, timed sweeps; paged sweep index advance and race/capacity closure remain | fa-0hs4.10, fa-0hs4.11, fa-0fl, fa-7mhm |
| V09 Scheduled effects | PARTIAL committed-tick reversal, recurrence, asset and `Accrue`/`Defer` rules; `Recognize` multi-period schedules and lab campaign remain | fa-0bi, fa-c34, fa-0fl |
| V10 Atomic intents/retries | PARTIAL post/reversal/batch/FX/closing `IntentOutcome` claims; HEAD `fx_routes` test compile fix, durable admitted refusals, 8 `SchemaChange` kinds, and governance/migration outcomes remain | fa-0hs4.20, fa-nl7, fa-we7 |
| V11 Source-bound migration | PARTIAL public-data staged/finalized runs, fragments, nanosecond legacy timestamps; streaming bulk loader and capacity/visibility closure remain | fa-zddh, fa-nd7g, fa-mv0f |
| V12 Exact amounts/FX/units | PARTIAL exact arithmetic, carrying-value settlement, item revaluation; wiring `fa-registers/src/fx.rs` translation/remeasurement (`IAS29`), post-genesis unit evolution, and `fa-types` remain | fa-pvt7, fa-thp, fa-ryvp, fa-0hs4.14 |
| V13 Dimensions/subledgers | PARTIAL native attribution, hierarchies, atomic invoice lot relief; external detail/clause/manifest acceptance remains | fa-ficc, fa-03s, fa-vz7e |
| V14 Evidence closure | PARTIAL originals, custody, source/rule closures; FRE 902(11) certification; complete artifact/principal/approval provenance remains | fa-ge0y, fa-81lu, fa-c34 |
| V15 Bank/aging | PARTIAL BAI2/CAMT/MT940/OFX/CSV matching and contractual aging; NACHA, due-date offline aging closure, and continuity drift remain | fa-0hs4.13, fa-nwgf, fa-5woj |
| V16 Offline reports | PARTIAL 1,002 passing `fa-verify` tests, PDF/A-2b, 5/70 Lantern procedures, public bundles (`91/91`, `37/37`); unified 14-tag certificate contract, remaining 65 procedures, GQL cert replay, and counterfactual bundles remain | fa-70h4, fa-oimc, fa-0m9r |
| V17 Witnessed history | PARTIAL signed/cosigned checkpoints; double full-journal scan in `checkpoint create` and unjournaled `WitnessPolicy`/`KeyRotation` remain | fa-qtfd, fa-u3zf, fa-0hs4.6 |
| V18 Privacy/retention | PARTIAL guarded disclosure and legal holds; subject-key lifecycle and `ErasureCut` (`FA-REF-088`) remain unavailable | fa-v74 |
| V19 Authority/SoD | PARTIAL caveats, key signatures, canonical `RuleAuthority`; `Approval` `effects_digest`/`target_coordinate`, keyless `--as` SoD bypass, and unwired `sod.rs` primitives remain | fa-z46b, fa-kae, fa-651f, fa-0x0, fa-mg2j |
| V20 Access audit | PARTIAL bound-session records and accumulator leaves; whole-entry `accounts` read rules, owner posture, and offline certified access extracts remain | fa-0hs4.12, fa-7dw, fa-ohe |
| V21 Canon | PARTIAL typed compiler, `Accrue`/`Defer`, multi-rule event batches; top-level `rules/` golden corpus, `Recognize`, and full intent families remain | fa-c34, fa-651f |
| V22 Plans/drafts/scenarios | PARTIAL portable plans and confined draft FX/subledger/lot prep (`fa-txgy.7`); scoped `Agent` `draft_reach` refusal bug, `O(D²)`/`edges_at` draft scan, confirmation exchange, and offline scenarios remain | fa-0hs4.24, fa-s7x, fa-we7, fa-k07b, fa-0m9r |
| V23 Three postures | PARTIAL embedded/CLI/daemon/MCP parity (88 verbs, 132 MCP tools); complete transport/authority/confirmation parity remains | fa-z5u, fa-2iu5, fa-ohe |
| V24 Agent ergonomics | PARTIAL walkthrough, guidance, refusal catalog (155 codes); complete refusal-fix executability and fresh-agent gauntlet (`G3-08` re-homed from closed `fa-nmk4`) remain | fa-wgsj, fa-y6eu, fa-0hs4.4 |
| V25 Query profile | PARTIAL historical capability bounds, `open_amount`, and Lantern `CALL`; offline GQL certificate verification, `accounts`-scoped whole-entry reads, and full runtime graph remain | fa-5c1, fa-2zf5 |
| V26 Statements | PARTIAL PDF/A-2b, SVG font metrics, presentation rounding, diffs/traces; equity roll-forward prior-period line and unified family certificates remain | fa-qh60, fa-0hs4.8, fa-nzix, fa-y1vr, fa-oimc |
| V27 Multi-book/consolidation | PARTIAL single-book shared-unit consolidation; wiring `concordat.rs` cross-book adjustment layers, `fa-registers/src/fx.rs` translation/CTA, paired intercompany posting, and `fa-concordat` crate remain | fa-259c, fa-22v5, fa-76hy, fa-q3cx, fa-0hs4.14 |
| V28 Forensic observations | PARTIAL 70 deterministic procedures and 5 offline `fa-verify` replays; remaining offline procedure verifiers, input semantics, and 10M-leg scale bounds remain | fa-3afh, fa-b6xs, fa-m35p, fa-wwip |
| V29 Calibration/sampling | PARTIAL seeded MUS/classical sampling and 12-procedure synthetic confusion matrix; full 70-procedure statistical calibration and near-miss controls remain | fa-4psc, fa-m35p |
| V30 Audit/litigation | PARTIAL engagements, SUD, Bates/load-file productions, FRE 902(11) certification; counsel's review of its wording, carry-forward provenance, and full reader qualification remain | fa-zgn, fa-ge0y, fa-wwip |
| V31 Standards/regulatory | PARTIAL Beancount/hledger/contra-account oracle subsets and regulatory surfaces; SAP IDoc/`ACDOCA`, XAF/SIE4/FEC/GoBD, `ledger` CLI, external XSD/XBRL taxonomy validation, and scoreboard re-homing from closed `fa-3ock` remain | fa-sa4w, fa-ipom, fa-p370, fa-doa9, fa-0hs4.4 |
| V32 Reference/simulation | PARTIAL `fa-reference` arithmetic/folds and fault/history tests; `fa-sim`/`fa-sim-harness`, 1,000-seed DPOR/chaos, and full barrier/race campaign remain | fa-2ihd, fa-0fl |
| V33 Formal/model/fuzz | UNPROVEN 0/11 formal/model lanes active in CI (`lean` present locally) and bounded fuzz campaign not yet qualified | fa-09q8, fa-dj6j, fa-apde, fa-yrhb |
| V34 Performance | UNPROVEN 0/20 `slo.toml` rows active, 4/19 timed runners, and `measure_kernel_op_witness` uses hardcoded `OpCount` literals (`fa-0hs4.23`) | fa-0hs4.23, fa-ykbp, fa-7mhm |
| V35 Qualification/governance | RED on `HEAD` `clippy --all-targets` (`fa-0hs4.20`), `docs_sync_check.sh`, and `tier0.sh` (`fa-0hs4.21`); 17-day `fa-verdict` drought, `close_bead.sh` bugs (`fa-0hs4.22`), 242/242 closure debt, and closed-owner scoreboard pointers remain | fa-0hs4.20, fa-0hs4.21, fa-0hs4.22, fa-0hs4.1, fa-0hs4.2, fa-0hs4.3, fa-0hs4.4, fa-8jcr, fa-ubl0 |
| V36 Release/publications | UNPROVEN distinct-builder reproducibility, symbol linkage audit, offline installer matrix, and composed 6-reader release campaign | fa-nfq2, fa-wwip, fa-q5kx, fa-rdid |
| V37 Lots/assets | PARTIAL atomic sales-invoice lot relief, attributed lot schedules in `fa-verify`, asset schedules; full dimension/FX/method/certificate closure remains | fa-0hs4.9, fa-c34, fa-y1vr |
| V38 Real-book operability | UNPROVEN 100k-entry cold CLI + resident `fad` with substrate-counted `O(1)`/`O(tail)` work across the 5 remaining scan sites | fa-0hs4.23, fa-0hs4.6, fa-q7vt, fa-rcw1, fa-wo2n, fa-rbs3, fa-vr7q |
| V39 Public-record cases | PARTIAL Oklahoma/HMRC/House/Enron/WorldCom/Satriale/Autonomy artifacts; runnable `BLMIS` and `Merger` cases and release-binary receipts remain | fa-yugf, fa-wwip |
| V40 Scope-aware controls/API | PARTIAL registered controls and `AsyncBook` `&Cx`; optional posting dates on `EntryPayload`, undated Book-control closure, and universal `&Cx`/`Coordinate` surface remain | fa-0hs4.18, fa-zc5w |

**Would completing all pre-audit open/in-progress beads reach 100%?** **No, not without
the 5 newly filed bug beads (`fa-0hs4.20`–`fa-0hs4.24`) and scoreboard/acceptance-block
re-homing.** Specifically: (1) `HEAD`'s broken `fx_routes` test target (`fa-0hs4.20`)
and the `tier0.sh` / `docs_sync_check.sh` / `close_bead.sh` defects (`fa-0hs4.21`,
`fa-0hs4.22`) were actively preventing Tier-0/Tier-1 gates from passing or closing work
truthfully; (2) `fa-bench`'s hardcoded `OpCount` smoke witness (`fa-0hs4.23`) would have
allowed `O(N)` scans to pass smoke verification undetected; (3) `draft_reach`'s whole-book
`None` caveat mismatch (`fa-0hs4.24`) broke Plan §14.4 scoped `Agent` drafts; and (4)
`scoreboard.toml` pointed three UNMET gate rows (`G2-08`, `G3-08`, `G4-02`) at already
closed beads (`fa-3ock`, `fa-nmk4`). With `fa-0hs4.20`–`fa-0hs4.24` added and `fa-0hs4.4`
updated, every `V01`–`V40` gap and `G0`–`G4` clause has an active owner, though 123
pre-existing beads still need `acceptance-tests` blocks under `fa-8jcr` and 103 stale
`in_progress` claims require WIP hygiene.

**Prioritized bridge plan (refined through 3 Ambition passes and 5 Plan-Space Refinement passes):**

- *Ambition upgrades applied:* (A1) Replace brittle single-shot 205-target gate runs and hardcoded `OpCount` literals with deterministic exact-tree shard-union proof assembly (`--resume-from`) plus live substrate `fgdb` operation counters; (A2) Replace warm-daemon-only RAM caches with journal-recoverable checkpointed carry/chart/non-empty-period watermarks (`FA-INV-04`), `IN_CASE` draft adjacency, incremental open-item/aging/lot folds, and incremental `prev_state_oid` Notary checkpoints so cold CLI and warm `fad` both meet 100k-entry `O(1)`/`O(tail)` bounds; (A3) Close the four end-to-end composition seams together — scoped `Agent` draft caveats (`§14.4`), signed `effects_digest`/`target_coordinate` `Approval`s, universal `IntentOutcome`s (incl. durable admitted refusals), and unified 14-tag certificate retention + multi-book `Concordat`/FX wiring + family-grouped `fa-verify` procedure/GQL replay.

1. **Tier 0 — Unbreak `HEAD`, truthful gates & shard-union Tier-1 baseline (`fa-0hs4.20`, `fa-0hs4.21`, `fa-0hs4.22`, `fa-0hs4.2`, `fa-0hs4.3`, `fa-abhg`, `fa-0hs4.4`):** Fix `fx_routes` compile/Clippy at `HEAD`; fix `tier0.sh` RCH-shim `UNRUN` classification, `docs_sync_check.sh` chronological `fa-verdict` selection, `gate_health.sh` pressure reporting, and `close_bead.sh`/`local_proof*.sh` hazards; enforce `install-hooks.sh` (`core.hooksPath` + `+refs/notes/*:refs/notes/*`); re-home closed scoreboard pointers (`G2-08`, `G3-08`, `G4-02`, `GOV-03`); execute all 205 test targets across exact-tree RCH waves via `--resume-from` and publish the first genuine full-scope v3 `fa-verdict` PASS note, unblocking `close_bead.sh` and draining the 103 stale `in_progress` claims.
2. **Tier 1 — Substrate-counted 100k-entry operability across cold CLI & resident `fad` (`fa-0hs4.23`, `fa-0hs4.6`, `fa-0hs4.5`, `fa-0hs4.11`):** Wire real `fgdb` storage counters into `measure_kernel_op_witness`; persist recoverable capacity/chart/non-empty-period watermarks bounded by `delta_since`; switch `draft.rs` from `edges_at` + `O(D²)` rehearsal to `in_neighbours(..., IN_CASE)` + incremental snapshot; extend incremental register maintenance to open-items/aging/lots and fix `verify book` on unmaterialized empty periods; make `fa-notary` extend checkpoints incrementally from `prev_state_oid`; prove 10k vs 100k invariance with an injected-scan negative control.
3. **Tier 2 — Complete authority, scoped drafts & universal `IntentOutcome` (`fa-0hs4.24`, `fa-z46b`, `fa-kae`, `fa-nl7`, `fa-we7`, `fa-0hs4.18`, `fa-zc5w`):** Admit `accounts`/`periods`/`effective` caveats on `draft_reach` while checking per-proposal targets before observation; bind `Approval` to `effects_digest` + `target_coordinate` and refuse keyless `--as` dual-control satisfaction; complete `IntentOutcome` across durable admitted refusals, the remaining 8 `SchemaChange` kinds, migrations, and governance controls; finish optional posting dates for undated `Book` controls (`fa-0hs4.18`) and universal `&Cx`/`Coordinate` embedded signatures (`fa-zc5w`).
4. **Tier 3 — Multi-book Concordat, FX/Canon & unified outsider verification (`fa-0hs4.14`, `fa-oimc`, `fa-70h4`, `fa-qtfd`, `fa-259c`, `fa-22v5`, `fa-76hy`, `fa-c34`, `fa-4o0`):** Wire `fa-registers/src/fx.rs` temporal remeasurement + current-rate translation/CTA (`IAS29`) and `concordat.rs` cross-book adjustment layers into `fa`/`fa-cli`/`fad`/`fa-mcp`; finish Canon `Recognize` schedules, top-level `rules/` corpus, and automatic `CloseRun` packages; unify retention/replay/status across all 14 certificate tags (`fa-oimc`), journal `WitnessPolicy`/`KeyRotation` (`fa-qtfd`), and complete family-grouped offline `fa-verify` replay for Lantern procedures and GQL certificates.
5. **Tier 4 — Independent differential, formal/model/fuzz & empirical SLO activation (`fa-sa4w`, `fa-ipom`, `fa-2ihd`, `fa-0fl`, `fa-09q8`, `fa-dj6j`, `fa-apde`, `fa-yrhb`, `fa-ykbp`, `fa-7mhm`, `fa-0hs4.15`):** Provision gate-host `bean-check`, `hledger`, `ledger`, XSD/XBRL validators, Lean, and TLC (`fa-0hs4.17`); add SAP IDoc/`ACDOCA`, NACHA, and XAF/SIE4/FEC/GoBD adapters; run the 1,000-seed lab DPOR/chaos + `fa-reference` differential campaign, the 38 kernel-law mutants, and the 11 formal/model lanes; implement the remaining 15 timed §17 benchmarks against live pinned incumbents and activate all 20 `slo.toml` rows.
6. **Tier 5 — Six-reader acceptance, runnable public cases & reproducible release (`fa-yugf`, `fa-y6eu`, `fa-wgsj`, `fa-wwip`, `fa-nfq2`):** Finish runnable `BLMIS` and `Merger` case harnesses, run the fresh-agent ergonomics campaign, execute all six reader workflows end-to-end on candidate release binaries with standalone `fa-verify`, and qualify distinct-builder reproducibility, linkage, and offline installation across all `G0`–`G4` gates.

**Tracker publication (2026-11-11).** Pre-mutation snapshot retained in session scratch
(`issues.pre-20261111.jsonl`, 496 records). Five focused bug beads were created under
`fa-0hs4` with machine-readable `acceptance-tests` blocks (`fa-0hs4.20` P0, `fa-0hs4.21`
P0, `fa-0hs4.22` P1, `fa-0hs4.23` P1, `fa-0hs4.24` P1), wired cleanly to downstream
owners (`fa-0hs4.2`, `fa-nl7`, `fa-0hs4.3`, `fa-0hs4.1`, `fa-8jcr`, `fa-ykbp`, `fa-0hs4.6`,
`fa-s7x`, `fa-txgy.7`), with dated source-evidence comments added to `fa-0hs4`,
`fa-0hs4.2`, `fa-0hs4.3`, `fa-0hs4.4`, `fa-0hs4.6`, `fa-0hs4.14`, `fa-0hs4.19`, and
`fa-nl7`. The exported `.beads/issues.jsonl` has **501 records (`149 open`, `110 in_progress`,
`242 closed`)**, **1,199 dependencies (`113 actionable`, `146 blocked` non-closed)**,
and **zero active cycles** (`br --no-db dep cycles --json` = `0`). Automated field-by-field
verification confirms 100% preservation of all 496 prior records, statuses, titles,
descriptions, acceptance criteria, notes, dependencies, and comments; zero issues were
closed.

#### Current-cut refresh (2026-11-04, DustyIbis)

**Assessment: substantial accounting software with independently checked public-data
workflows; the complete six-bet product remains unqualified. The largest remaining
gaps are a trustworthy full baseline, real-book operability, complete authority
and approval contracts, and acceptance of the composed reader workflows.** The
right next milestone is an evidence-backed integration gate. Another command,
case study or selected-test pass does not establish it.

All 364 lines of AGENTS.md and all 2,565 lines of README.md were read, including
the distinction between the implemented surface and the 1.0 target. This review
also inspected the suite instructions, normative gate/API/admissibility contracts,
previous assessments, registries, posting/approval/register/close/query/MCP and
independent-verifier source, test sources, work graph and retained execution
records. It is a project-level assessment with selected source investigations,
not a line-by-line audit of every implementation or companion document. The
first observed HEAD was `a036aa86e`; the verification/source cut is
`d46d06627c9f7aadf86cc1338d15101e71b4ae5c`, tree
`59bc8346d3976fcf76d6baa9718c7d1d1b2cd549`. The canonical `/Users/jemanuel/projects/`
path resolves to this `/data/projects/` checkout. No auxiliary branch or worktree
was created. Receipts and the pre-review JSONL snapshot are retained at
`/home/ubuntu/.codex/artifacts/fa-reality-20261104.zysJCz`.

**Progress that changes the earlier assessment.**

- **Real public records now exercise the system.** Committed execution records
  cover complete published BLMIS account tables, Oklahoma agency activity,
  HMRC expenditure and House disbursements. For example, the attributed HMRC
  record retains 127 entries, 2,860 legs, 42 expense areas, 160 suppliers,
  source-population binding, historical invisibility and independent report
  verification. The House record retains 352 entries and 7,710 legs with actual
  Beancount/hledger comparison. These records bind earlier executable/helper
  identities; reading them does not rerun them on this cut. Published observations
  and explicitly modeled counterpart accounts are not the publishers' original
  complete double-entry ledgers, independent Human approvals or fraud labels.
- **External plaintext checks are no longer wholly absent.**
  `scripts/plaintext_oracle.py` and `docs/conformance/plaintext-external-oracle.md`
  retain real tool commands, exits and exact gross/net/count comparisons for
  selected public-data exports. Full-fixture, lot and valuation-divergence
  acceptance remains with fa-sa4w; published ADS/SAF-T schemas and XBRL taxonomy
  validation remain with fa-ipom. Self round trips retain their narrower class.
- **Large real entries exposed and drove a storage repair.** The complete
  university activity entry has 157 dimension-qualified legs. Its preserved
  18,470-byte substrate-row refusal and subsequent authenticated fragment replays
  are recorded in `evidence/public_ledger/validation-2026-11-03-entry-fragments.json`.
  The portable example supplies a real report, checkpoint and receipt without a
  private key or native book. This is stronger than a constructed format fixture;
  it does not finish every large-object/capacity obligation in fa-nd7g/fa-7mhm.
- **CloseRun is implemented.** `fa/src/close_run.rs`, `close_rehearsal.rs` and
  `fa-journal/src/close_run.rs` implement reviewed draft tasks, durable completion
  receipts, ordered resume, combined scratch rehearsal and optional selection of
  the exact retained review. Automatic task generation, complete statement
  packages, a durable run-level review attachment and the global execution gate
  remain distinct unfinished requirements. The old blanket absence claim is stale.
- **Principal signatures exist.** `fa-journal/src/policy.rs` requires the current
  registered principal key's signature when that key exists and witnesses the
  key chain during approval creation. Principals without a registered key still
  have an unsigned route. `fa-policy/src/approval.rs` still states that separate
  effects/target-coordinate fields are absent. Source-supported signature work
  must not be described as nonexistent, nor equated with mandatory independently
  authenticated dual control on every supported route.
- **The query profile has a bounded per-row CALL.** `fa.open_amount` preserves
  the historical open amount and native unit through a bounded continuation.
  It requires an effective cutoff and refuses two-stage certification. Broader
  pipeline placement, scoped queries and the full runtime graph remain fa-5c1.
- **Native register reads have real incremental paths.** Checked native cells,
  exact tails, historical selection, checkpoints and explicit literal fallbacks
  exist. Daemon scheduling/commit wakes and shared batch reconciliation indexes
  are source improvements. They do not establish an O(1) whole request, functional
  register maintenance, all-family cached reads or the composed 100k-entry target.

**Qualification evidence and a new uncovered defect.**

The initial JSONL has **491 issues: 148 open, 101 in progress and 242 closed**.
Its ID/title/status projection agrees with `br`'s database. Robot triage reports
883 edges, 108 actionable and 141 dependency-blocked nonclosed records;
`br --no-db dep cycles --json` and computed `bv --robot-insights` report no
active cycles. Neither issue counts nor the forecast's low-confidence estimates
measure product delivery.

The registry still declares **16 invariants / 83 clauses, 72 live and 11
dormant**, all **20 SLOs inactive**, and all **11 proof/model lanes dormant**.
These declarations do not establish that a complete current execution passed.
There are 70 registered procedures; the retained 210-case confusion table covers
12 procedures on constructed populations. The background intentionally avoids
the planted patterns, so perfect synthetic tallies are not field precision or
fraud-detection assurance.

All 23 locally retained `fa-verdict` notes were inspected structurally. The
eight PASS notes record only 6–8 steps each. None records a full canonical PASS.
The later RED attempt at `9bc4c99a27c1` records format, Python protocol checks,
workspace check and Clippy PASS, followed by **5,397 passed tests and 11 named
failures**; its outer exit is 143 and only five step records are present. Those
failures include the generated-history differential, outcome recovery, robot
schema/events/refusal fixes, register serving/capacity and forensic/conformance
expectations. This is historical diagnostic evidence: later repairs must be
re-executed, and the interrupted remainder is not a pass. The README's older
RED badge therefore remains consistent with the absence of full qualification,
although it is not the newest available diagnostic.

**New reproducible transport failure:** the actual command
`bash scripts/local_proof_verify.sh --repository /Users/jemanuel/projects/franken_accounting --note 9bc4c99a27c1`
exits 1 at line 101 with `/usr/bin/python3: Argument list too long`. The retained
note is 473,204 bytes. The verifier supplies the entire note as one Python argv
element before checking its contents. A 4,736-byte historical note instead
reaches a normal semantic refusal. The existing large note is RED, not an example
of a valid PASS being rejected; the demonstrated defect is inability to inspect
that genuine retained input. A sufficiently large successful inventory would use
the same transport. `note-argv-reproduction.json` retains the exact command,
exits, stderr, source/note hashes and small-input control. Additional direct
subprocess size probes encountered permission errors and are not presented as
a measured OS limit. A search of existing issue text found no focused owner.

The required repair is to read the selected immutable note through a bounded
stream/file descriptor or file, keeping Python program text and note bytes on
separate channels. Preserve duplicate-key, checksum, source/tree/toolchain,
step-completeness, inventory and closure checks. Never truncate inventories,
replace them with unchecked summaries or make the verifier accept this RED note
for closure. Ordinary regression tests must exercise a valid large synthetic
v3 proof/note, wrong-tree and changed-log negatives, duplicate/truncated records,
a large RED note rejected for closure, and a caller of `close_bead.sh`. Full-scope
proof publication depends on this transport working at real inventory size.

Local `core.hooksPath` now equals `scripts/hooks`; the old statement that no
hooks are installed is stale. The pre-push script checks an exact-tree Tier-0
note. In the inspected last 150 first-parent commits, 28 have a Tier-0 note;
this is presence, not independent validity or proof that every intermediate
local commit was pushed separately. Initial HEAD has neither a Tier-0 nor a
Tier-1 note. GOV-03 remains absent. Enforcement coverage and trustworthy note
admission stay open under fa-0hs4.3/fa-ygj2 rather than being inferred from a
configured hook path.

Fresh execution: `fa-verify --lib` passed **632 tests, zero failures/ignores**
through strict RCH (remote exit 0). `docs_sync_check.sh` exited 0 with all 12
selftest cases, 131 current-surface command resolutions and 37-step parity.
The freshly built standalone verifier also executed the retained university
source-bound example without its native book, private key or network: all **91
checks passed**, exit 0. Flipping one byte in a separate bundle copy preserved
checkpoint-signature success but failed record derivation on `proposal_digest`,
exit 8. `university-offline-receipt.json` binds both executions to the new verifier
SHA-256 `8a87abcc1e9292b3a9f2cc27b1e440fdd1628e3b8bf4a8bd8920316d908e5c48`
and the original example's checked compressed/decompressed identities. This
executes the current verifier over a historical producer artifact; it does not
rerun the original agency import or authenticate the publisher as signer.
The ordinary `local_proof_selftest.sh` exits 0 while the real large note still
fails at process launch: its existing small fixtures do not cover this boundary.
The doctrine gate exits 0 (six checks), workspace topology exits 0 (35 checks),
and the resolved normal reference closure contains only fa-reference,
fa-registry and fa-time. `close_bead.sh --closure-debt --json` reports all 242
closed records in current evidence debt, with no verdict/process closure tokens;
that is missing closure evidence, not a finding that all their code is absent.
UBS exits 3 on the changed Markdown because it ran no applicable scanner; it
is not a clean static-analysis result.

The fresh repository diagnostic completes `check --workspace --all-targets`
successfully, then Clippy diagnoses `too_many_arguments` at
`crates/fa/src/proof.rs:220` (`migration_balance_requests`, nine arguments versus
the enforced seven). The root gate obligation remains fa-ze0y/fa-0hs4.2; ordinary
repair must preserve the lint and its accounting checks. Clippy completes with
remote exit 101. The diagnostic driver was then stopped (outer exit 143) after
the first split library-test job began; no completed workspace-test verdict was
reached. Its manifest retains three PASS steps and Clippy FAIL; remaining steps
are uncompleted, not passes. The driver also correctly voids exact-tree
attribution because this assessment changed during the run. The initial Tier-0 run
also completes format and remote workspace check, but exits 2/VOID because this
assessment was edited while it ran. Its compile success is a scoped observation,
not a Tier-0 PASS for the edited tree. A final settled-tree run is required
before publication.
The separate README/scoreboard test request ended with remote/outer exit 137
at the 1,800-second offload cap while compiling the facade. Neither target
executed; this is UNRUN, not a failing walkthrough or passing command campaign.
The AST scan found no `todo!` or `unimplemented!` macro calls; this establishes
neither architectural completeness nor behavioral correctness. Remaining
diagnostic outcomes and final audit publication are recorded in the evidence
directory; no pending job or incomplete run supplies a PASS.

**Vision checklist refresh.** PARTIAL names a concrete implemented subset;
UNPROVEN names missing acceptance. Historical public-data receipts and scoped
passes are credited only for their exact predicates and executable identities.
No whole 1.0 goal is promoted to WORKING from source existence alone.

| Goal | Current reality and remaining completion condition | Existing active owners |
|---|---|---|
| V01 Immutable N-leg posting | PARTIAL real posting/plans/refusals; all capacity and activation paths need the complete current regression gate | fa-0hs4.2, fa-7mhm |
| V02 Derived state equals journal | PARTIAL projection/register/replay verification and explicit cache lag; complete corruption/recovery campaign remains | fa-jmh, fa-0fl |
| V03 Incremental reports | PARTIAL native head/historical cells plus tail/fallback; functional/all-family and total-request work remain | fa-715, fa-9xf9 |
| V04 Period/calendar law | PARTIAL commit-time matrix/witnesses and bounded races; calendar/time-zone and full timing/crash qualification remain | fa-94qd, fa-7uhr, fa-0fl |
| V05 Bitemporal and issuance reads | PARTIAL sequence, tick, first-issuance/audience/certificate views; complete upgrade/query composition remains | fa-5c1, fa-vdc |
| V06 Corrections/restatement | PARTIAL lifecycle, exact lineage, issued/custom comparisons; all case disclosures and approval contracts remain | fa-75j4, fa-0hs4.7, fa-651f |
| V07 Close orchestration | PARTIAL reviewed task DAG/resume/combined rehearsal now exists; automatic full close package and durable global review gate remain | fa-4o0 |
| V08 Holds/availability | PARTIAL proportional resolution, full release, limits, timed sweeps and migration activation; complete race/capacity acceptance remains | fa-0hs4.10, fa-0fl, fa-7mhm |
| V09 Scheduled effects | PARTIAL committed-tick reversal, recurrence and asset schedules; complete rule/time/authority campaign remains | fa-0bi, fa-c34, fa-0fl |
| V10 Atomic intents/retries | PARTIAL batches and durable successes; complete effect manifest/outcome/approval protocol remains | fa-nl7, fa-we7 |
| V11 Source-bound migration | PARTIAL real public-data staged/finalized runs and fragments; plan-scale loader/capacity/visibility closure remains | fa-zddh, fa-nd7g, fa-mv0f |
| V12 Exact amounts/FX/units | PARTIAL budgeted exact arithmetic and carrying-value settlement; mixed workflows, unit evolution and structural amount encapsulation remain | fa-pvt7, fa-thp, fa-ryvp |
| V13 Dimensions/subledgers | PARTIAL native attribution, historical hierarchy and control reconciliation; external/detail and clause/manifest acceptance remain | fa-ficc, fa-03s, fa-vz7e |
| V14 Evidence closure | PARTIAL actual originals, custody, sources, rules and portable closures; every artifact/principal/approval contract remains | fa-ge0y, fa-81lu, fa-c34 |
| V15 Bank/aging | PARTIAL declared formats, matching, contractual receivable/payable maturity and portable reconciliation; complete continuity/drift coverage remains | fa-0hs4.13, fa-nwgf, fa-5woj |
| V16 Offline reports | PARTIAL broad native/custom/functional portable families and source witnesses; counterfactual/all-family closure remains | fa-70h4, fa-0m9r, fa-oimc |
| V17 Witnessed history | PARTIAL signed checkpoints/cosigning/explicit anchors; incremental accumulation and journaled policy/key rotation remain | fa-qtfd, fa-u3zf |
| V18 Privacy/retention | PARTIAL guarded disclosure and legal holds; subject-key lifecycle and crypto-erasure remain unavailable | fa-v74 |
| V19 Authority/SoD | PARTIAL issued tokens, key signatures and prepared policy checks; unsigned owner routes and full effects/coordinate/RuleAuthority admission remain | fa-z46b, fa-kae, fa-651f, fa-0x0, fa-mg2j |
| V20 Access audit | PARTIAL bound-session records and accumulator coverage; owner posture, complete observed-object edges and certified extracts remain | fa-7dw, fa-0hs4.12, fa-ohe |
| V21 Canon | PARTIAL typed compiler, activation, reproduction and backtests; full intent families and effective-leg authority intersection remain | fa-c34, fa-651f |
| V22 Plans/drafts/scenarios | PARTIAL real portable plans, intent replay and certified scratch diffs; confirmation exchange, lifecycle and offline scenarios remain | fa-we7, fa-s7x, fa-k07b, fa-0m9r |
| V23 Three postures | PARTIAL library/CLI/daemon/MCP integrations; complete transport/authority/confirmation parity remains | fa-z5u, fa-2iu5, fa-ohe |
| V24 Agent ergonomics | PARTIAL runnable walkthrough, guidance and refusal regressions; complete fix execution and fresh-agent campaign remain | fa-wgsj, fa-y6eu |
| V25 Query profile | PARTIAL native certification and bounded open_amount continuation; scoped queries, broader pipelines and full runtime graph remain | fa-5c1, fa-2zf5 |
| V26 Statements | PARTIAL approved layouts, functional/presentation, diffs/traces and many portable workpapers; every family/definition/surface contract remains | fa-qh60, fa-nzix, fa-y1vr, fa-oimc |
| V27 Multi-book/consolidation | PARTIAL shared-functional-unit single-book consolidation; cross-book basis layers, paired posting, translation/CTA and branch eliminations remain | fa-259c, fa-22v5, fa-76hy, fa-q3cx |
| V28 Forensic observations | PARTIAL deterministic registered procedures, real-source comparisons and tracing; complete methods, input semantics and bounded execution remain | fa-3afh, fa-b6xs, fa-m35p, fa-wwip |
| V29 Calibration/sampling | PARTIAL seeded sampling and 12-procedure synthetic calibration; meaningful near misses and complete statistical coverage remain | fa-4psc, fa-m35p |
| V30 Audit/litigation | PARTIAL engagements/SUD, productions and governed evidence; complete carry-forward/provenance/authority qualification remains | fa-zgn, fa-ge0y, fa-wwip |
| V31 Standards/regulatory | PARTIAL real plaintext oracle subsets, own-format round trips and regulatory surfaces; published schema/taxonomy and all-fixture conformance remain | fa-sa4w, fa-ipom, fa-p370, fa-doa9 |
| V32 Reference/simulation | PARTIAL independent arithmetic and fault/history tests; full system, 1,000-seed and all barrier/race campaign remain | fa-2ihd, fa-0fl |
| V33 Formal/model/fuzz | UNPROVEN formal lanes and full fuzz campaign; source models/smoke are narrower evidence | fa-09q8, fa-dj6j, fa-apde, fa-yrhb |
| V34 Performance | UNPROVEN stated-scale SLOs; all 20 remain inactive and self-speedups do not establish competitive wins | fa-ykbp, fa-7mhm |
| V35 Qualification/governance | Current Clippy diagnostic is RED; full canonical PASS is UNPROVEN; large-note transport, closure debt, capability joins and scoreboard semantics remain | fa-0hs4.1, fa-0hs4.2, fa-0hs4.3, fa-0hs4.4, fa-0hs4.19, fa-8jcr, fa-ubl0 |
| V36 Release/publications | UNPROVEN actual distinct-builder/linkage/offline-install and composed all-reader acceptance | fa-nfq2, fa-wwip, fa-q5kx, fa-rdid |
| V37 Lots/assets | PARTIAL source-bound relief and schedules; full dimension/FX/method/batch/certificate acceptance remains | fa-0hs4.9, fa-c34, fa-y1vr |
| V38 Real-book operability | UNPROVEN 100k-entry CLI/fad composition with counted total work and unchanged fold/proof results | fa-0hs4.6, fa-q7vt, fa-rcw1, fa-wo2n, fa-rbs3, fa-vr7q |
| V39 Public-record cases | PARTIAL actual sourced executions now exist; each method's source/binary-bound acceptance and no-claim limits remain | fa-yugf, fa-wwip |
| V40 Scope-aware controls/API | PARTIAL registered control contract and caller-context async core; undated-control closure and universal contextual/capability API remain | fa-0hs4.18, fa-zc5w |

**Would all open beads finish the product?** Existing active owners cover all
40 broad goals, including final integration and release; that is not a proof
that all detailed obligations are captured or satisfied. The large-note defect
was an uncovered concrete requirement inside V35. Several descriptions still
say that now-present slices are absent. Preserve historical observations and
acceptance, update current scope, and finish the residual contract rather than
reimplementing a first slice. Do not close an umbrella issue because its easiest
example works. The 101 in-progress records indicate claimed work, not 101
independently qualified deliverables.

The scoreboard's 33/33 sampled workflows are useful surface regressions. Its
55 plan clauses still render G1–G4 UNMET. Genesis additionally classifies its
two required successful negative tests as `refused`, while its renderer declares
a gate met only when every row is `works`. This is a representation issue to
adjudicate under fa-ubl0/fa-0hs4.4: distinguish satisfying a refusal requirement
from an unavailable capability, retain the exact negative probes, and never
convert that distinction into a full Genesis or release PASS without the rest
of its required evidence. G0's rendered MET is likewise not a current full-gate
verdict.

**Bridge, ordered by delivered value and falsifiable completion.**

1. **Transport and verify real-sized evidence (V35).** Repair the reproduced
   note transport with its ordinary positive/negative tests together. Then run
   the existing exact-tree verifier/closure selftests, including large real
   inventories. Completion means inspection reaches the semantic result and
   every tampered input still refuses; a RED note remains ineligible for closure.
2. **Establish one complete baseline (fa-0hs4.2/fa-ze0y).** Settle a canonical
   candidate, run every canonical step and named test target, retain failure and
   UNRUN attribution, repair current failures under their existing owners, and
   publish a verified stable full PASS. Preserve law gates and negative controls.
   A checksum-valid union may reuse only evidence whose exact input closure and
   toolchain match. Gate-enforcement and closure debt remain separate obligations.
3. **Demonstrate total-request operability (fa-0hs4.6).** Compose cold CLI and
   resident fad at the declared 100k-entry scale. Count open/admission/hash/index,
   posting, maintenance/tail, report, verify and bundle work, not only the helper
   that improved. Preserve exact results against literal folds. A deliberately
   restored whole-history scan must fail the count bound. Report maintenance,
   memory, durability and historical-read costs as well as the happy path.
4. **Complete authority and plan review (fa-ohe/fa-z46b/fa-we7/fa-zc5w).** Run
   one matrix through embedded, CLI, daemon and MCP: current/expired/revoked
   tokens; asserted versus key-backed principals; changed effects/coordinate;
   self/shared-lineage approval; denied observation; uncertain-ack retry. Show
   no protected read or partial write on refusal. Optional signature support is
   a component, not the acceptance result for universal authenticated SoD.
5. **Finish the existing reader contracts.** Extend CloseRun/Canon, case
   disclosures, report families, unit evolution and Concordat under their listed
   owners. One book with a shared functional unit does not discharge multi-book
   translation. A portable historical report does not discharge counterfactual
   assumptions. Keep code and normal unit/real-binary tests together, with exact
   boundary refusals for unsupported combinations.
6. **Independently falsify the composition.** Extend actual plaintext tools to
   the full fixture set; validate published schemas/taxonomies; execute registered
   lab/formal/fuzz campaigns. Include offsetting omissions, dimension-only and
   source-population substitutions, changed policy/assumption text, corrupted
   caches and valid proofs for the wrong recipient question. Preserve gross,
   count, scope and provenance checks even when net balances agree.
7. **Qualify the actual delivery (fa-wwip/fa-nfq2).** All six reader workflows
   must use the actual release-candidate binaries and intended authorities,
   including standalone offline verification. Execute stated-scale measurements
   against the live pinned incumbent in the same invocation, then distinct
   builders, actual linkage, offline installation and the four scoped reports.
   Missing evidence stays UNRUN. No target feature, test or proof obligation is
   removed by this assessment.

**Plan-space review.** The frozen generation/refinement prompts are retained in
`review-prompts.txt`. Two ambition passes strengthened the bridge from isolated
command success to complete reader questions, then from producer assertions to
independent falsification of scope, source and authority. Refinement checks cover
V01–V40 owner completeness, stale source/receipt claims, exact negative and
resource-bound acceptance, minimal dependency edges and graph/export integrity.
The fresh large-note counterexample is included in the bridge rather than hidden
by adding another nominal PASS count. Final graph ownership and execution
outcomes are recorded with the audit landing; no implementation bead closes from
this planning work.

**Tracker publication.** IvoryHorizon handed off the exclusive graph-writer
reservation before any tracker mutation. New P1 bug **fa-0hs4.19** owns the
real-sized verdict transport repair and its ordinary positive/negative tests
together. fa-0hs4.2 depends on it. The publisher already streams its note through
`git notes -F -`; the new task preserves that path and requires a publication
regression plus inspection of closure callers. Synthetic validation fixtures
remain explicitly distinguished from executed accounting evidence.

Evidence comments update the eight existing owners fa-0hs4, fa-0hs4.2/.3/.4/.6,
fa-kae, fa-sa4w and fa-wwip. fa-0hs4.3's title now reflects the configured hooks;
its historical description and acceptance remain intact. The final graph has
**492 records: 149 open, 101 in progress, 242 closed**, 884 graph edges and no
active cycles. No implementation issue was closed.

Export initially refused a stale DB. A reviewed additive reconciliation imported
only the owner's already committed fa-txgy/fa-txgy.2 corrections from JSONL,
including the existing Sage-workflow blocker; it deleted nothing and retained
the nine local modified/new records. The exporter also sorted comments on 47
otherwise untouched records and remapped ten colliding internal comment IDs,
so 65 raw records differ. The preservation check proves that all 491 original
records, exact original dependency rows, acceptance, statuses, owners, assignees,
priorities, labels, descriptions, notes and every comment's author, text, issue
binding and creation time survive. Original raw JSONL is retained. The exact
65-record attribution helper exits 0; `export-preservation-verified.json` names
every raw changed ID and internal-ID remap. This is export normalization, not
65 completed tasks or additional product scope. Final refinement found no other
unowned broad goal or dependency cycle within this audited cut.

#### Current-cut refresh (2026-10-30, IvoryHorizon)

**Assessment: FrankenAccounting has substantial real accounting machinery, but
the complete six-bet product is not qualified for release. The immediate priority
is a reproducible passing baseline, followed by composed operability and authority;
adding more surface area does not discharge those obligations.** This refresh
preserves every target above and supersedes earlier absence claims only where
current source supports a concrete implementation. It does not close a feature,
activate an invariant, or establish any performance target.

The initial inspected commit is `be4d5617472691daeb79e9a52ff8b728d1a65f26`, tree
`56188e1b9fd750b2c7d56531a35f3ae3ba171422`. All 364 lines of AGENTS.md and
1,842 lines of README.md were read, together with the design contracts, prior
assessment, registry/checker code, surface/kernel/report/proof implementations
and relevant companion documents. The shared main continued advancing during
the review. Therefore later source findings and diagnostic executions are named
separately; they are not an exact-tree release verdict. Evidence is retained at
`/home/ubuntu/.codex/artifacts/fa-reality-20261030.nqetdn`.

**What changed since the previous check.** The old conclusion that the project
has no real public-record cases is obsolete: WorldCom, Enron, Lehman and XBRL
case books, source receipts, generated write-ups and real-binary runner paths
exist. Their claimed rows are bounded reconstructions, not recovered complete
general ledgers or demonstrations that historical fraud would have been stopped.
Source also now contains the following repairs/slices:

- `fa-registers::CacheStatus::Uninitialized` distinguishes absent caches from
  corruption and records lag without certifying an unprocessed prefix.
- `fa-journal::proportional` derives a law-bound hold sub-vector and the posting
  path recomputes it; full original reservation release remains explicit.
- `fad::timed` advances the paged sweep index, with a dedicated timer-cycle
  regression. The old unconditional-full-scan finding is no longer the source.
- `fa-notary::journal` includes AccessEvents after a versioned access boundary;
  older checkpoints retain their original coverage.
- Contractual due-date aging, native reconciliation and an independent portable
  reconciliation decoder exist. Credit-leg maturity remains the admitted source
  contract; receivable debit legs are not silently assigned invented terms.
- Lot disposal reaches the posting kernel under retained lot policy and an
  aggregate-basis guard. Source-bound straight-line asset-cost schedules exist.
  Their unsupported dimension/foreign/mixed-operation combinations remain explicit.
- Company statement definitions have journaled review/activation, partition
  checking, native/functional certificates and presentation rounding.
- MCP has token-bound daemon routing, 12 resources and four implemented macros.
  Those macros are bounded compositions and are not the complete §15.6 workflows.

These are source-supported improvements with regression sources. Qualification
of each current implementation still requires its named tests and the composed
gate; none is marked WORKING solely because its module exists.

**Fresh evidence and its limits.**

- The initial graph has **462 issues: 140 open, 77 in progress, 245 closed**.
  `bv --robot-triage` and `--robot-insights` exit 0; `br --no-db dep cycles --json`
  exits 0 with no active cycles. There are 867 graph edges and 133 dependency-
  blocked nonclosed issues, despite the separate status count `blocked = 0`.
  Issue counts measure records, not delivered value.
- The invariant registry has **83 clauses: 72 live, 11 dormant**. Dormant clauses
  include dimensions, full rule-effect authorization, whole-entry visibility,
  access audit, complete outcome semantics, portable report replay and declared
  intercompany pairs. All **20 SLO rows are inactive**, and all **11 proof/model
  lanes are dormant**. No full-scope claim follows from a live checker name.
- Nine retained `fa-verdict` notes were examined: eight say PASS for selected
  subsets (6–8 recorded steps), while the only 36-step note, `c710637644d2`, is
  RED with `test` and `test-list` UNRUN. Two selected-step PASS notes have step
  tree hashes inconsistent with their note tree. The current verifier correctly
  rejects `90fbbcc4c` with `step tree_hash mismatch` (exit 1): this repair in
  admission does not create the missing full PASS or settle closure debt.
- The initial HEAD has no Tier-0 or Tier-1 note. Only **10 of the inspected last
  150 first-parent commits** have a Tier-0 note; that is note presence, not
  independently validated coverage. `core.hooksPath` is unset locally.
- Fresh `scripts/check.sh` runs format successfully, then the initial remote
  check diagnoses a missing `crates/fa-oracles/cases/enron/books/native.toml`
  required by `include_str!` in `embedded.rs`. This is a real source failure at
  the initial cut, not an RCH capacity refusal. A peer subsequently adds the
  tracked file in `ddce1668b`; that repair requires a fresh qualified execution.
  The failed driver was terminated during the subsequent Clippy compilation
  (outer exit 143); its per-step manifest retains format PASS and check FAIL
  (remote exit 101). The remaining steps have no completed verdict. No partly
  executed chain is a green gate.
- The initial focused README/scoreboard build encountered the same missing
  fixture and was canceled (exit 143). A second build includes the repair;
  it was stopped after about 13 minutes while a foundation dependency was still
  compiling (exit 143); neither test target executed. Its separate log is
  `repaired-readme-scoreboard.log`. The standalone verifier test request was
  refused for fleet capacity (exit 103, UNRUN); its retry was terminated before
  producing execution output (exit 143, UNRUN). Neither refusal nor interruption
  establishes a product regression or a passing test.
- `scripts/docs_sync_check.sh` exits 0, including 12 selftest cases, README
  command resolution and the 36-step documentation join. `git diff --check`
  also exits 0. These checks do not replace compilation or workspace tests.
- After the review, the exported graph has **463 issues: 139 open, 79 in
  progress, 245 closed**, with 868 edges and no active cycles. JSONL/database
  reconciliation preserved all pre-review issue IDs, author/text comment pairs
  and dependencies; source-only records and relations were restored through
  `br` before export. Export normalization also changed timestamp spelling and
  internal comment ordering/IDs, so its raw diff is larger than the one new
  feature and 11 intentionally commented owners. Snapshots and preservation
  checks remain in the evidence directory. No issue was closed by this review.
- Local Lean/lake, Java/TLC and external ledger executables are absent. The
  committed conformance matrices explicitly describe self round trips and
  project-authored expectations, not external-tool or published-schema validation.
  No remote-tool absence is inferred from this local observation.

**Current vision checklist.** PARTIAL means an inspected implementation serves
a subset of the target; UNPROVEN means the required acceptance is not established
for this cut; ABSENT identifies the specifically named missing composition, not
an assertion that the whole subsystem is empty. The source paths below are
relative to `crates/`. Earlier execution receipts remain scoped historical evidence.

| Goal | Current code, remaining gap and classification | Active bridge owners |
|---|---|---|
| V01 Immutable N-leg posting | PARTIAL broad lawful posting, capacity admission and prepared commits in `fa-journal/src/post.rs`; current full acceptance unqualified | fa-0hs4.2, fa-7mhm |
| V02 Journal-derived state | PARTIAL payload/projection/register verification and explicit uninitialized caches; source repair needs corruption/lag/recovery acceptance | fa-jmh, fa-0hs4.5, fa-0fl |
| V03 Incremental reads | PARTIAL native cells plus bounded tail and daemon maintenance; journaled historical checkpoints, functional/all-family maintenance and scale remain | fa-715, fa-9xf9 |
| V04 Period/calendar law | PARTIAL real state machine and prepared witnesses; full campaign, non-UTC/custom calendar closure and conflict qualification remain | fa-0fl, fa-94qd, fa-7uhr |
| V05 Historical/issuance selectors | PARTIAL sequence/instant/issuance/audience/certificate reads and replay; complete composition and upgrade qualification remain | fa-5c1, fa-vdc |
| V06 Restatement and supersession | PARTIAL full lifecycle source and new disclosure/diff work; complete effects approvals and all-definition/first-issuance acceptance remain | fa-75j4, fa-0hs4.7, fa-651f, fa-nl7 |
| V07 Close orchestration | PARTIAL real incremental YearEndClose/reclose; CloseRun/CloseTask DAG is ABSENT as an implementation in the inspected paths | fa-4o0 |
| V08 Holds and availability | PARTIAL law-bound proportional resolution, limits, expiry and full release; all prepared/crash/capacity combinations remain | fa-0hs4.10, fa-0fl, fa-7mhm |
| V09 Scheduled effects | PARTIAL reversals, fixed recurrence and asset-cost schedules; complete rule-driven execution/authority/crash coverage remains | fa-0bi, fa-c34, fa-0fl |
| V10 Atomic intents and retries | PARTIAL successful scoped-key claims now cover monetary and several control families; complete ordered effect manifest and admitted durable refusals remain | fa-nl7, fa-we7 |
| V11 Migration | PARTIAL staged visibility, tie-out and limit activation; scale, chunk/object closure and portable migrated extracts remain | fa-zddh, fa-nd7g, fa-mv0f |
| V12 Exact money/FX/units | PARTIAL exact budgeted rational arithmetic, valuation and settlement; full typed differences, mixed/group workflows and unit evolution remain | fa-pvt7, fa-thp, fa-ryvp |
| V13 Dimensions/subledgers | PARTIAL native/external detail and certified subledger source; dimensions clause and complete supported-capability join remain | fa-ficc, fa-03s, fa-vz7e |
| V14 Evidence provenance | PARTIAL retained originals, supplements and rule reproduction; complete principal/approval/retention closure across artifact kinds remains | fa-ge0y, fa-81lu, fa-c34 |
| V15 Bank reconciliation/aging | PARTIAL real formats, matching, due-date aging and portable reconciliation; debit-leg terms and full continuity/drift qualification remain | fa-0hs4.13, fa-nwgf |
| V16 Offline report proofs | PARTIAL substantially broader native report families; complete custom/functional/scenario and migration closure remain | fa-70h4, fa-0m9r, fa-mv0f |
| V17 Witnessed history | PARTIAL signed checkpoints, cosigning and explicit trust; incremental accumulator, journaled witness policy and rotation remain | fa-qtfd, fa-u3zf |
| V18 Privacy/retention | PARTIAL privileged separation and holds; subject-key lifecycle and crypto-erasure remain correctly unavailable | fa-v74 |
| V19 Authority/SoD | PARTIAL issued tokens, current-policy checks and lineage exclusions; owner assertions are not independent human authentication, and Approval lacks complete effects/target fields and signatures | fa-yok, fa-z46b, fa-kae, fa-651f, fa-0x0, fa-mg2j |
| V20 Access audit | PARTIAL bound sessions journal attempts before disclosure and checkpoints now include them; owner posture, object-complete READ edges and certified selection remain | fa-7dw, fa-ohe, fa-0hs4.12 |
| V21 Canon | PARTIAL real compiler/evaluator/activation/reproduction; RuleAuthority intersection and complete intent families remain | fa-c34, fa-651f, fa-vz7e |
| V22 Plans/drafts/scenarios | PARTIAL real portable posting plans, intent-log promotion and scratch replay; complete confirmation, approval/effect binding and offline counterfactual closure remain | fa-we7, fa-s7x, fa-k07b, fa-0m9r |
| V23 Three product postures | PARTIAL working source integrations and MCP resources/macros; full authority/confirmation/schema/transport acceptance remains | fa-z5u, fa-y9ug, fa-ohe |
| V24 Agent ergonomics | PARTIAL executable walkthrough/refusals/guidance; fresh-context full workflow campaign and remaining refusal-fix qualification remain | fa-y6eu, fa-nfq2 |
| V25 Query profile | PARTIAL native GQL rewriting, exact aggregates and certification; per-row CALL composition, scoped queries and complete runtime graph remain | fa-5c1 |
| V26 Statements | PARTIAL custom activation, functional reports, rounding and many certificate families; full report-family/portable/definition parity remains | fa-qh60, fa-nzix, fa-y1vr, fa-oimc |
| V27 Multi-book/consolidation | PARTIAL certified single-book/shared-functional-unit consolidation; cross-book basis layers, paired posting, translation/CTA and branch-posted eliminations remain | fa-259c, fa-22v5, fa-76hy, fa-bwri |
| V28 Forensic observations | PARTIAL broad procedures, maturity-aware screens, tracing and workpapers; real-book bounded execution and composed qualification remain | fa-7mhm, fa-b6xs, fa-wwip |
| V29 Calibration/sampling | PARTIAL synthetic P/R and seeded methods; benign construction is not a field false-positive estimate, and kiting/full statistical coverage remain | fa-4psc, fa-m35p, fa-b6xs |
| V30 Audit/litigation products | PARTIAL engagement/SUD, production and exhibit work; complete carry-forward and provenance/authority acceptance remain | fa-zgn, fa-ge0y, fa-wwip |
| V31 External standards/regulatory | PARTIAL own-format exports and own linkbases; actual external tool/schema/taxonomy agreement and Part 370 profile remain | fa-sa4w, fa-ipom, fa-p370, fa-doa9 |
| V32 Independent reference/simulation | PARTIAL own arithmetic and growing history/DPOR/fault suites; entire-system barrier/race coverage, crashpacks and Genesis campaign remain | fa-2ihd, fa-0fl |
| V33 Formal/model/fuzz | PARTIAL source models and decoder smoke; actual Lean/TLC evidence and complete coverage-guided campaigns remain UNPROVEN | fa-09q8, fa-dj6j, fa-apde, fa-yrhb |
| V34 Measured performance | UNPROVEN all stated-scale targets; real sampling harness exists, but all 20 SLOs are inactive and no incumbent-composed target is established here | fa-ykbp, fa-7mhm |
| V35 Trustworthy qualification | UNPROVEN full current baseline; old invalid notes are rejected but no complete PASS replaces them, and capability joins/closure debt remain | fa-0hs4.1, fa-0hs4.2, fa-0hs4.3, fa-0hs4.4, fa-8jcr, fa-ubl0, fa-vz7e |
| V36 Release/publications | UNPROVEN final artifacts, distinct-builder/linkage/offline install and all-reader campaign; no local release tag establishes delivery | fa-nfq2, fa-wwip, fa-q5kx, fa-rdid |
| V37 Lots/assets | PARTIAL source-bound disposal and straight-line depreciation/amortization now reach posting; full method/dimension/FX/batch/certificate campaign remains | fa-0hs4.9, fa-c34, fa-y1vr, fa-oimc |
| V38 Real-book operability | UNPROVEN composed 100k-entry CLI/fad outcome; carried helpers do not prove whole-product complexity or remove O(N²) replay verification | fa-0hs4.6, fa-q7vt, fa-rcw1, fa-wo2n, fa-rbs3, fa-vr7q |
| V39 Public-record cases | PARTIAL real case books, sources and runners now exist; each claimed row needs the exact-source run, and unresolved case/harness work remains | fa-yugf, fa-wwip |
| V40 Scope-aware controls | PARTIAL dated v1 container, PeriodCreation exception and separate undated accumulator list; registered per-discriminant scope/applicability/extract contract lacks a dedicated owner before this review | fa-0hs4.18 |

**Would completing the old active graph close the gap?** It covers almost all
previously identified functional work, provided completion means satisfying the
full acceptance text and the final fa-wwip/fa-nfq2 joins. It does not, by itself,
prove coverage: several old owner lists now name only closed issues (V01/V28),
many active descriptions claim already-implemented slices are absent, and new
source can introduce obligations beyond those titles. One specific uncovered
contract was found: V40. New feature **fa-0hs4.18** owns it, including versioned
representation, registry totality, current authority, historical interpretation,
extract/closure separation and independent negative tests. It complements the
existing authority/registry owners rather than reopening fa-g23's numbering work.

**Bridge order and completion tests.**

1. **Establish the baseline.** Recheck the settled candidate after the missing
   Enron fixture repair. Execute all 36 canonical steps with complete inventory;
   retain every failed/unrun job and its owning issue, then publish a verified
   exact-tree full PASS. Install and test Tier-0 enforcement without rewriting
   old evidence. fa-0hs4.1/.2/.3, fa-8jcr and fa-ygj2 remain the owners.
2. **Make the existing product operable and authoritative.** Compose the
   resident and fresh-process workloads at the declared 100k-entry scale, with
   counted work, correct fallbacks and identical fold/proof output. Separately
   exercise impersonation, self-grant, changed effects/coordinate, stale time,
   revocation and interleaved approval through library/CLI/fad/MCP. Finish V40's
   control contract without weakening period law or making scope a permission.
3. **Finish the reader workflows.** Complete CloseRun, full restatement tables,
   Canon intent families, supported report/confirmation parity, multi-book and
   regulatory inputs. Each owner keeps code, ordinary unit/e2e tests and negative
   controls together. Do not implement an already-present first slice again.
4. **Independently falsify the composition.** Run real external oracles, full
   lab histories/crash matrix, meaningful formal/model lanes, decoder campaigns
   and all-reader CLI/fad/MCP/standalone-verifier scenarios. Check both amount
   results and every claimed evidence predicate. These campaigns supplement,
   rather than replace, the ordinary tests attached to feature beads.
5. **Qualify and deliver the actual artifacts.** Run side-by-side measured
   workloads with the live pinned incumbent in the same invocation, publish the
   honest outcomes, then qualify distinct builders, linkage and offline install
   on the exact release bytes. No release, compliance claim or feature closure
   follows from a sampled workflow percentage or from this planning update.

**Plan-space review.** The skill's frozen bead-generation/refinement prompts
were retained verbatim in the evidence directory. Two ambition passes expanded
the bridge from isolated bugs to reader-level composition and independent
falsification. Five refinement passes checked (1) full V01–V40 coverage and
closed-owner drift, (2) current-source progress versus historical receipts,
(3) proof/authority/format boundaries and negative controls, (4) minimal real
dependencies and preservation of existing acceptance, and (5) graph/export and
execution attribution. The new control feature carries its implementation and
ordinary tests together: separate closures for types/implementation/tests would
violate the suite's scope-splitting rule. Existing fa-0fl/fa-2ihd/fa-wwip provide
the independent campaigns. The final coverage/owner check and cycle scan found
no further unowned goal within V01–V40 and no active cycle. No feature or
performance requirement was removed.

#### Current-cut refresh (2026-10-26, StormyJay)

**Assessment: the product is broad and mostly honest about itself. Two foundations are not yet real: its verdicts and its scale.** Breadth is outrunning both. The review cut is origin/main `8a17bb7bd`.

**How the check was made:**
- AGENTS.md and README.md were read in full, plus §19 and this section.
- Five independent read-only subsystem audits re-scored V01–V37.
- Fresh debug `fa` and `fa-verify` were built from that commit (rch, standalone clone) and run end to end on a new book.
- The checker read the `refs/notes/fa-verdict` and `refs/notes/fa-tier0` notes, the recent full-test logs and the bead graph (442 issues: 139 open, 50 in progress, 253 closed).
- Bead graph: epic `fa-0hs4` and its 17 children. Where an existing owner covers a gap, the finding is a comment on that owner instead.

**Executed (synthetic inputs):**
- All 21 `### Try it today` commands exit 0, and `fa replay` reproduces the certified trial balance.
- The Genesis negatives hold: unbalanced → exit 3 FA-REF-001; post into Closed → exit 7 FA-REF-010; a float amount → exit 2; no evidence → exit 3 FA-REF-080.
- `fa-verify` accepts the prefix, account bundle and certified-TB report; a one-byte bundle tamper exits 8.
- Self-approval is refused at commit (exit 7 FA-REF-008).
- `fa demo init --scenario worldcom` and the JET, Benford and related-party procedures run.

**Product findings:**
- Single posts: 118 ms → 439 ms across 300 posts (about 1.1 ms more per entry already in the book, debug build).
- `fa verify book` takes 15 s at 324 entries and **exits 8 on a healthy book** whenever a period holds entries but was never materialized. An absent register cache is reported as corruption (`fa-registers` lib.rs:1040); this is `fa-0hs4.5`.
- Dual control on the owner CLI is satisfied by typing a second `--as` name.

**Verdict findings:**
- **No genuine full verdict exists.** Every `fa-verdict` PASS note records only 6–8 selftest/shellcheck steps.
- **Some notes carry copied step records.** On 90fbbcc4c (the README badge) the steps carry the parent's tree. Three notes for three trees share one `started_utc`, 10–11 h before those commits were authored.
- **Seven closures cite these notes.**
- **The last complete workspace run was 24c64e79** (3407 passed / 15 failed). Main has since taken 404 commits. The latest attempt was killed at the 7,200 s cap (1671 passed / 21 failed).
- **Tier 0 is not enforced.** Only 20 of the last 150 first-parent main commits carry a Tier-0 note, and no hooks are installed.

| Goal | 2026-10-26 status | New owners (existing owners keep their scope) |
|---|---|---|
| V01 | WORKING (capacity admission closed; per-post cost remains under fa-rcw1) | — |
| V02 | WORKING for native/functional measures; dimensions dormant | `fa-0hs4.5` |
| V05 | WORKING selectors incl. AS CURRENTLY STATED; GQL per-row CALL refused | — |
| V06 | PARTIAL: disclosure binds no diff; diff "as reported" is pre-Post, not first issuance | `fa-0hs4.7` |
| V07 | YearEndClose real; CloseRun DAG NOT_STARTED | — |
| V08, V10, V11 | PARTIAL; daemon sweep ignores the paged index; ProportionalPost absent | `fa-0hs4.10`, `fa-0hs4.11` |
| V15 | PARTIAL; no due-date aging despite journaled maturity terms | `fa-0hs4.13` |
| V19 | PARTIAL; SoD binds asserted names; approvals unsigned and bind no effects digest | `fa-0hs4.4` (claim), `fa-0hs4.17` (require-token) |
| V20 | PARTIAL; AccessEvents not accumulator leaves | `fa-0hs4.12` |
| V26 | PARTIAL, much advanced; prior-period adjustments absent from equity | `fa-0hs4.8` |
| V31, V33 | external oracles and Lean/TLC never executed; toolchains absent on hosts | `fa-0hs4.17` |
| V34 | UNPROVEN; harness exists, incumbent bootstrap undecided | `fa-0hs4.17` |
| V35 | **REGRESSED**: all nine 10-23 owners closed while the goal regressed | `fa-0hs4.1`–`.4`, fa-ygj2 |
| V36 | NOT_STARTED | — |
| V37 | PARTIAL; relief plans never reach posting | `fa-0hs4.9` |
| V38 (new) | Operable at real-book scale through the CLI and fad: NOT_STARTED as a composed outcome | `fa-0hs4.6` |
| V39 (new) | Public-record case studies (owner request 2026-10-24): 98 beads, zero real cases | fa-yugf, `fa-0hs4.17` item 5 |

All other V-rows keep their 10-23 status with the progress the owners recorded.

**Bridge sequence (proposed; the owner decides in `fa-0hs4.17`):** truth (`fa-0hs4.1`–`.4`), then operability (`fa-0hs4.6`, `.5`, `.11`), then authority (fa-z46b, fa-kae, fa-yok), then breadth. Until the first three hold, no new verbs, MCP tools, Lantern procedures or case-harness machinery land. Product fixes found by the case research stay exempt.

**Plan-space review record.**
- *Two ambition passes:*
  - replace per-term performance bugs with one composed, counted-work operability outcome;
  - make verdict evidence derived from retained logs and attributable, instead of self-asserted.
- *Five refinement passes:*
  - owner overlap (fa-ygj2, fa-5fq9, fa-75j4, fa-7uhr, fa-zddh, fa-ykbp);
  - claim re-verification against source;
  - acceptance-test blocks and logging on every implementation child;
  - dependency edges (blocking only where a child truly needs another bead's landing);
  - V-goal owner coverage, which found V35 owner-less after its owners closed.

#### Source, execution, and claim boundaries

**Current-cut refresh (2026-10-23, GrayStork).** The review cut is
`065475f997c44841c45448a26bd3fe7dfad1f5bd`, tree
`3428d3ea56c22c1eb494274970f7990ee64e60d2`. All 342 AGENTS lines and
1,298 README lines were read; independent fresh-context reviews read the
complete plan, companion designs and verification sources. The shared Beads
edits and `.ee/` were preserved. Raw evidence is retained at
`/Users/jemanuel/.codex/artifacts/fa-reality-check-20261023-full.9aFKam`.
The earlier-cut receipts below remain historical evidence, not current results.

The source has advanced materially: Canon now compiles and evaluates typed rules,
journals and activates versions under dual control, and re-derives Rule-origin
entries inside the posting transaction (`fa-journal/src/rule.rs`). Restatement
posting and session-lineage negatives exist in `fa-cli/tests/cli.rs`. Token-bound
MCP can be hosted by `fad serve --mcp stdio --token`, forwarding each request to
the daemon's one leased book; launch-config MCP retains its direct-lease posture.
Dimensions and same-functional-currency, single-book consolidation have real
surface callers. These are source-supported slices awaiting current execution;
the older claims that these implementations are absent must not steer new work.

The initial graph contains 322 issues: 105 open, 26 in progress, 191 closed;
639 dependency records and no active cycles. Those counts measure work records,
not product delivery. There are 82 invariant clauses, 69 declared live and
13 dormant; all 20 SLO rows remain inactive and all 11 formal/model lanes dormant.
No local release tags or verdict/merge-train/owner-watch note refs are present.
This is a local-ref observation, not a new assertion about remote releases.

Two fresh shell counterexamples extend the bridge:

- **Resume evidence is not bound before reuse.** Exact unmodified helpers from
  `scripts/check.sh` reuse a prior stdout `PASS test` despite a mismatched
  toolchain, producing a current-toolchain PASS record with `log_digest=none`.
  A mutated prior step log is also reused while its stored SHA names the original
  bytes. The exact `local_proof.sh` resume-admission block accepts mutated
  `tools.txt` even though independent `shasum` verification fails. Valid,
  wrong-tree, no-stdout/toolchain-mismatch and explicit-FAIL controls distinguish
  the defect. This is an isolated helper/admission reproduction, not a claim
  that a complete forged proof was landed. Receipt:
  `/Users/jemanuel/.codex/artifacts/fa-resume-exact-helpers-7ttd2m88/receipt.json`.
  Focused P0 `fa-hlnd.1` now owns the repair and ordinary regression tests;
  `fa-j1fc` depends on it, and `fa-8jcr` owns independent final-proof/closure
  rejection tests. Verified partial-UNRUN reuse remains an explicit positive
  requirement; repairing this defect must not eliminate legitimate split runs.
- **Source installation can select stale artifacts.** `install.sh` now refuses
  empty/incomplete/unverified release sets and probes all four binaries before
  publication; the earlier empty-directory bug is repaired in source. However,
  `--from-source` inherits `CARGO_TARGET_DIR` and then selects
  `$ROOT/target/release`. In isolated real-installer fixtures, a nondefault target
  with no local outputs fails after a successful fixture build; with old local
  outputs it installs all four STALE executables and reports successful probes.
  The default-target control installs CURRENT bytes. These are explicitly shell
  stand-ins, proving path selection, not Rust compilation or release authenticity.
  Receipt: `/Users/jemanuel/.codex/artifacts/fa-installer-target-review-dakv0wqq/receipt.json`.
  Existing `fa-o3zg` owns this remaining repair and shell regressions; `fa-q5kx`
  additionally requires the real installed bytes to match current builder outputs.

**Invariant coverage join:** `invariants.toml` omits exposed `rule`, `dimension`
and `subledger` surfaces from `[shipped_capabilities]`. The checker at
`fa-registry/src/invariants.rs:427–452` validates only existing table keys.
It therefore cannot prove total exposed-capability coverage, including the
dormant post-evaluation, dimensions and subledger obligations. Existing
`fa-vz7e`/`fa-ubl0` now require a total supported verb/subcommand-to-clause mapping,
an explicit unsupported classification, and planted omission/dormant-dependency
negatives. Do not activate a clause merely to make the registry green.

The local disk preflight now passes (about 350 GB available). Strict RCH
`cargo test --workspace --locked` at the frozen commit, without an overlay,
**executed and failed, exit 101**: three `E0308` errors at
`fa-policy/src/sod.rs:1628,1631,1643` pass an optional preparer set to
`evaluate_in`, which requires `Witnessed`. No workspace test denominator was
reached. The log is `workspace-test-attempt3.log` in the current evidence folder.
This used an isolated diagnostic source mirror on `trj`, not the canonical warm
gate worktree, and supplies no landing verdict. A separate frozen no-overlay
diagnostic passed all six README tests and both scoreboard tests (exit 0,
`readme-scoreboard-test.log`). It executes the full `Try it today` walkthrough
against the real binary, checks declared surfaces and exercises planted drift
controls. It proves that bounded workflow and the sampled scoreboard's declared
contract; it does not establish the full plan gates or erase the workspace RED.
The broader shared-tree `scripts/check.sh` diagnostic, started with tree label
`d83274e0170e137cb67f5b2444df3c60cd74a84e`, later compiles the full test inventory
but its `cargo test --workspace` exits 101 in the first `fa` library target:
**547 passed, 10 failed, zero ignored**. The failures are an aging-reconciliation
workpaper and nine settlement-group/review/approval cases receiving unexpected
`FA-REF-071` from the RemainingCarryingValue foreign-application law. This may
require lawful fixture adaptation or workflow repair; it is not permission to
weaken carrying-value admission. Existing fa-ze0y/fa-pvt7 retain the failures and
test names. Later workspace targets were not executed. The log is
`check/test.log`; this changing-tree diagnostic is not exact-tree qualification.
The wrapper separately reports check, Clippy and test inventory UNRUN because
the required remote-completion marker is absent despite underlying command exit
0; invariant checker aggregation remains UNRUN after the failed test target.
**Full chain terminal result: exit 1, 11 PASS / 7 FAIL / 11 UNRUN.** The driver
voided its verdict because HEAD moved from `8ffe4a39` to `159e1222` and the plan
and Beads changed during inspection. Only those two tracked paths differed; this
is still not a settled-tree proof. Preserve its diagnostics, then reproduce on
the canonical, settled candidate before attributing a full verdict to code.
The following additional observations are deliberately bounded:

- Installer mechanics pass 43 real-process shell fixture tests. They do not
  qualify actual Rust release artifacts or the newly reproduced target-dir case.
- The decoder smoke process reports 13 targets, 66 seeds and 4,224 mutations;
  the benchmark driver reports zero measured workloads, 19 unmeasured and nine
  operation witnesses. Both offloads exit 102 after incompatible Linux artifacts
  are refused for Mac retrieval; no transport-complete gate pass is claimed.
- All 13 conformance mutation runs are UNRUN (exit 103): RCH refuses an unfinished
  overlapping source owner. Registry-check and reachability are also UNRUN.
  Recoverable source ownership and artifact guards were preserved, not bypassed.
- Cargo-deny exits 5: Canon/Query inherit the real license, but their exact-name
  clarification policy does not classify it; `ctutils 0.4.3` is flagged by the
  [official RUSTSEC-2026-0385 advisory](https://rustsec.org/advisories/RUSTSEC-2026-0385.html),
  issued that day and patched in `>=0.4.4`. Application exploitability is not
  established. New fa-hlnd.2 owns narrow policy and dependency-closure repair;
  fa-q5kx depends on it. No blanket exception or license change is authorized.
- Whole-project UBS exits 2 with an incomplete AST analysis: 837 files,
  24 untriaged critical candidates, output over 16 MiB and truncated diagnostic
  JSON. Those are not 24 confirmed bugs. The audit's Markdown/JSONL-only scan
  separately exits 3 because no scanner applies. Neither is a clean scan.
- Doctrine lint flags 16 float tokens in `fa-notary/src/ct_harness.rs`, imported
  only under `cfg(test)` for timing statistics. This is not proof of a float on
  an amount path. fa-vz7e/fa-cs80 own the domain/guard reconciliation, retaining
  production prohibitions and independently discriminating negative controls.

The complete step records and transcripts are in `check/`. No invariant,
performance, release, canonical landing or implementation closure follows from
this diagnostic. The reviewed work graph and remaining acceptance are concrete;
the next full proof requires the existing fixes, correct target/ownership
admission and a settled canonical tree.

Shared HEAD subsequently advanced to `84b7da390ef258cb61e09c0b24b65926e8cc63e2`,
including calibration and decoder work, and peer working-tree edits were
preserved. The three script hashes in the two counterexample receipts are
unchanged at that committed cut. The policy-test correction subsequently landed
as `0e2a0fd1`, followed by rule/reference repairs; those sources require a new
composed verdict. New calibration records and these corrections cannot be
composed into the frozen run's result.

#### Earlier audit evidence and its exact scope

The primary inspected cut was `32bed7d723d9d533eb925a8cb8f03830c10930ed`.
Shared main advanced during inspection to
`c7b5eb5853523f2f606f8c8373443def235150d8`; the additional carrying-close CLI,
external-subledger and monthly recurring-entry sources were then inspected too.
Concurrent `.beads/issues.jsonl`, `crates/fad/src/main.rs`, and `.ee/` work was
preserved. The complete project AGENTS and README were read, followed by the
plan's subsystem contracts and appendices, threat model, negative evidence,
conformance matrices, maintenance/proof notes and downstream dashboard contracts.
The cited `/data/projects/AGENTS.md` is absent on this Mac; the local parent rules
and the project's stated fallback summary apply. No missing rule was invented.

Evidence retained under
`/Users/jemanuel/.codex/artifacts/fa-reality-check-20261023.Nemi4F`:

- **Fresh execution, older binaries:** all 21 `Try it today` commands exit 0 on a
  new synthetic book. The certified trial-balance line replays byte-for-byte,
  including after later backdated entries; its status then names those entries
  as `SupersededBy`. Signed prefix, account balance and inline-document bundle
  with detached receipt verify offline. The older bundle verifier explicitly
  trusts the signed scope index rather than independently deriving it from the
  journal; that predicate remains distinct from prefix membership and amount
  recomputation. A changed bundle exits 8, imbalance
  exits 3 with FA-REF-001, and an Original in a genuinely Closed period exits 7
  with FA-REF-010. The close first requires confirmation and a reason, and those
  refusal attempts remain in the transcript. These are synthetic test inputs,
  not real invoices or approvals.
- The executable hashes are
  `fa=5da52e3660586a140482405a9fa99e6267fb3c23477e5fcf691a1d3e50786078`
  and
  `fa-verify=445de3b74e96a92aa2e0cb759213170661dcbd3b9612bee3989ef55a4b7f2903`.
  They predate the inspected source. Their results do **not** qualify new
  carrying-close, recurrence, external-feed or portable-report code.
- **Earlier-cut shell counterexample:** invoking `install.sh --offline`
  with a new empty artifact directory, a new empty destination and `--verify`
  exits 0 and prints `self-verification passed`, installing no binaries. The
  artifact-directory path also skips checksum verification when SHA256SUMS is
  absent. At that cut `install.sh` could not establish successful verified
  installation. No existing executable or destination was overwritten.
- **Current lightweight checks:** formatting and the six mechanical doctrine
  lint checks exit 0; the latter's graph fallback inspects Cargo.lock, not fresh
  resolved posture receipts. Shell syntax and the gate's warning-level
  ShellCheck invocation pass for the installer/reproducibility scripts.
  Seventy registry/workspace/stack
  TOML files parse; the narrow facade document-byte signature guard passes both
  Book adapters; the initial active Beads graph has no cycles. Parsing and this
  source guard are not substitutes for registry-check, compiler, tests or runtime
  authorization. No local or origin `refs/notes/*` were advertised when checked.
  UBS v5.5 exits 3 on the changed Markdown/JSONL, explicitly reporting that no
  scanner ran; this is UNRUN, not a static-analysis pass.
- **Retained exact-source runtime:** the complete no-overlay workspace run at
  `836009e9` has 197 target summaries, 3,075 passed, 31 failed, zero ignored,
  remote exit 101. Nineteen MCP discovery cases, eleven daemon integration cases
  and one daemon version assertion failed. The repair sources exist; subsequent
  repaired campaigns are UNRUN, not green. See the exact logs and later repair
  attempts in `docs/NEGATIVE_EVIDENCE.md`.
- **Retained focused evidence:** the solvency repair has seven passing focused
  tests at base `1b1c1853` plus the named overlay; aggregate guards have 159
  passing substrate/genesis tests at `95c6239d`, an actual failing original-code
  control at `522f2979`, and later selected repair results at other stated cuts.
  These do not compose into a verdict for current main. The older network-trace
  budget counterexample and still-unrun repair remain separately identified.
- **Earlier-cut full gate: UNRUN.** `sbh check --need 20G` exits 1, reporting critical
  Data-volume pressure (about 3.82% free). Heavy compilation, `cargo test`,
  Clippy and `scripts/check.sh` were not launched past this admission failure.
  No fallback, pressure-threshold change, gate relaxation or cleanup deletion
  was attempted. No implementation bead is eligible for closure from this audit.

The earlier evidence retractions are present, not pending discoveries: all 20
SLO rows are inactive; all 11 formal/model lanes are dormant;
`FA-INV-06.proofs` is dormant; the external binary probe returns `Present`,
not verified balances. At the inspected cut 68 of 82 invariant clauses are
declared live and 14 dormant. Every dormant clause names an open activating
bead. A `live` registry declaration is not a freshly passing checker result.

#### Testable vision checklist and gap ownership

`DEMONSTRATED` below means the precisely bounded older-binary run above;
`PARTIAL` means inspected code serves a subset of the target; `UNPROVEN` means
source exists but acceptance for the inspected cut has not executed. None of
these labels promotes a sampled command into a passed integration gate.

| Goal | Source reality and remaining acceptance | Bridge owners |
|---|---|---|
| V01 Immutable N-leg posting with lawful refusals | DEMONSTRATED basic book/post/refusal path; cumulative gross register capacity still requires pre-publication admission, including activation paths | fa-apdv, fa-ys52, fa-4aym |
| V02 One posting universe, derived projections | DEMONSTRATED registers/projections/book verification; source has recovery and phantom-cell negatives; certify every supported measure against the payload fold | fa-jmh, fa-0fl |
| V03 Fast native and functional register reads | PARTIAL native delta maintainer, commit wake and checked-cell-plus-tail head TB/activity reads; historical RegisterCheckpoints, functional maintenance, all-family bounded reads and cadence remain; no throughput claim | fa-715, fa-9xf9 |
| V04 Period/calendar law and prepared races | PARTIAL real state machine, matrix, prepared witnesses and both-order tests; complete lab campaign, custom calendar/time-zone/effectivity closure and typed conflict remain | fa-0fl, fa-94qd, fa-7uhr |
| V05 Bitemporal reports and issuance selectors | DEMONSTRATED sequence-pinned TB/replay; PARTIAL retained ticks, issuance, audience and certificate views; full GQL/restatement composition remains | fa-wrrw, fa-5c1, fa-vdc |
| V06 Supersession and complete restatement | PARTIAL reversal/replacement/reclass and case lifecycle, including source-supported Restatement posting and shared-lineage refusal tests; full authenticated principal/approval policy, ordered manifests and disclosure/table acceptance remain unqualified | fa-75j4, fa-651f, fa-nl7 |
| V07 Mechanical year-end close and CloseRun DAG | UNPROVEN latest native/functional carrying-close sources and CLI review; a correct YearEndClose is not the CloseTask DAG, task approvals, restart/rehearsal and reclose campaign | fa-4o0, fa-r19j |
| V08 Holds, releases and limited availability | PARTIAL unique resolutions, full hold release, LimitCell and committed-tick expiry; arbitrary per-procedure work bounds and complete race/crash campaign remain | fa-0fl, fa-gpd4, fa-7mhm |
| V09 Accrual, reversal and recurrence | PARTIAL scheduled reversals; UNPROVEN new approved fixed monthly recurrence at `83efdee3`; broader rule-driven schedules and timing/revocation/crash acceptance remain | fa-0bi, fa-c34, fa-0fl |
| V10 Atomic batches and durable retries | PARTIAL successful PostBatch and keyed posting outcomes; dedicated control writers, admitted durable refusals and the full ordered effect/approval protocol remain | fa-nl7, fa-we7 |
| V11 Staged migration at declared scale | PARTIAL opening/detail/period-balance visibility and tie-out; complete activation/capacity/open-item and large-object/loader campaign remain | fa-zddh, fa-nd7g, fa-ys52 |
| V12 Exact arithmetic, law-bound FX and units | PARTIAL exact wide/rational arithmetic, valuations, carrying relief and revaluation; complete application policies, unit evolution and all amount-path overflow acceptance remain | fa-pvt7, fa-3ock, fa-thp, fa-4aym |
| V13 Dimensions and native/external control detail | PARTIAL party-qualified controls, external-summary source and journaled dimension values/hierarchy/required-value admission; dimension-filtered TB exists but certification does not; both FA-INV-12 clauses and FA-INV-01.dimensions remain dormant pending full acceptance | fa-ficc, fa-03s, fa-vz7e |
| V14 Full provenance and retained external evidence | DEMONSTRATED original-cited document bundle subset; source now checks rule reproduction in the posting transaction; complete approvals/session/supplement/retention closure, independently portable across every report family, remains | fa-ge0y, fa-81lu, fa-c34, fa-v6di |
| V15 Reconciliation and truthful aging | PARTIAL bank formats, retained layouts, matching/confirmation, assertions and effective-date aging; drift monitoring, continuity findings and due-date obligations remain | fa-d22b, fa-nwgf, fa-5dpd |
| V16 Independent portable report verification | UNPROVEN new complete-prefix, sequence-selected native TB bundle at `ffd012fb`; independent decoder explicitly refuses instant and statement certificates; full statement and scenario closure remain | fa-70h4, fa-0m9r |
| V17 Witnessed history with explicit trust | DEMONSTRATED book-key signatures over a limited checkpoint; source has cosigning; quorum/policy/rotation and independent index derivation remain separate predicates | fa-qtfd, fa-u3zf, fa-7uhr |
| V18 Governed privacy, holds and erasure | PARTIAL privileged separation and holds; subject-key lifecycle/crypto-erasure is explicitly unavailable pending foundation cooperation; do not advertise erasure from an enum arm | fa-v74, fa-v6di |
| V19 Authenticated agent authority and real SoD | PARTIAL issued tokens and bound MCP launch; owner CLI assertions are not independent human authentication; principal signatures, full caveats, expiry and every-write authorization remain | fa-yok, fa-z46b, fa-651f, fa-0x0, fa-mg2j |
| V20 Access audit before disclosure | PARTIAL read-only Human bound sessions; Agent/writing sessions, protected findings/documents and stream admission require full policy coverage | fa-7dw, fa-ohe |
| V21 Typed pure Canon rules | PARTIAL compiler, typed IR/evaluator, journaled versions, dual-control activation, event derivation with commit-time reproduction, golden test/backtest surfaces; full intent rule families and caller caveats intersected with RuleAuthority remain; FA-INV-10.post-evaluation is dormant and rules need explicit shipped-capability mapping | fa-c34, fa-651f, fa-vz7e |
| V22 Safe plans, drafts and counterfactuals | PARTIAL real plans, intent-log promotion, scratch replay and certified diff; all manifest/approval bindings, generic lifecycle and offline counterfactual replay remain | fa-we7, fa-s7x, fa-k07b, fa-0m9r |
| V23 All three surfaces on one authority | PARTIAL broad CLI/library, launch-bound MCP and token-bound fad-hosted stdio routing through the daemon's one lease; complete clusters/resources/macros, confirmation exchange, scope parity, revocation while serving and repaired-runtime qualification remain | fa-z5u, fa-y9ug, fa-b295, fa-ze0y |
| V24 Executable agent guidance and ergonomics | DEMONSTRATED walkthrough and teaching refusals; complete refusal-fix, fresh-agent, non-TTY and schema-level parity campaigns remain | fa-wgsj, fa-y6eu, fa-nmk4, fa-6his |
| V25 Query profile over native certified reads | PARTIAL selectors, exact amount aggregation and native replay; per-row CALL composition, full selectors, scoped tokens and complete runtime graph remain | fa-5c1 |
| V26 Statements and journaled definitions | PARTIAL native/functional statements, certified GL/aging/roll-forward/cash-flow families and rendering; custom-definition activation/lint, presentation rounding and full family parity remain | fa-qh60, fa-nzix, fa-y1vr, fa-oimc, fa-cet |
| V27 Multi-book and consolidation | PARTIAL real CLI/native certified single-book consolidation from retained shared-functional-unit entities, eliminations and NCI; this read posts nothing. Cross-book basis layers, commit-time intercompany pairing, branch-posted eliminations, foreign-functional-currency translation and CTA remain | fa-259c, fa-22v5, fa-76hy, fa-bwri |
| V28 Reproducible forensic observations | PARTIAL broad registered procedures, tracing, findings and sampling; signed solvency screen is not documented fair value, posting dates are not maturities, and remaining network work must be charged inside execution | fa-8j3g, fa-5dpd, fa-6l8g, fa-1tvm, fa-v0m2 |
| V29 Calibrated graph and sampling methods | PARTIAL role-driven populations, algorithms and seeded sampling; later `84b7da39` source pins synthetic P/R/Wilson tallies for 12 procedures, 30 seeds and seven scenarios at scale 1. Its safe background makes perfect precision/zero clean flags construction effects, not an informative false-positive estimate; realistic near-miss calibration, full method/conformal/FDR coverage, kiting and complexity remain unqualified | fa-m35p, fa-4psc, fa-b6xs, fa-kxc4, fa-k1ts |
| V30 Audit and litigation work products | PARTIAL engagement/SUD, confirmations, Bates/privilege/load files and receipt bundles; exhibit marks, carry-forward limits and complete closure remain | fa-zgn, fa-6l9, fa-ge0y |
| V31 Real standards and regulatory delivery | PARTIAL self round trips, own linkbase and ordinary ADS proofs; real Beancount/hledger comparisons, published ADS/SAF-T/XBRL validation, Part 370 data inputs and schedule edits remain | fa-sa4w, fa-ipom, fa-w3n6, fa-p370, fa-doa9 |
| V32 Independent reference and full simulation | PARTIAL independent reference arithmetic/state machine, bounded seeded histories with coverage checks and shrinking, 24-seed report-oracle source, real DPOR/prepared post-close tests and seven-point fault-VFS post/batch/soft-close matrices; full cross-subsystem barrier/interleaving campaign, crashpacks and 1,000-seed Genesis qualification remain | fa-2ihd, fa-0fl, fa-eid6 |
| V33 Formal/model and fuzz evidence | PARTIAL source hygiene and bounded Rust models; actual Lean/TLC execution with theorem/state inventory, trace conformance and coverage-guided decoder campaigns remain | fa-09q8, fa-dj6j, fa-apde, fa-yrhb |
| V34 Measured performance and bounded costs | UNPROVEN all §17 targets; 20 rows correctly inactive; execute actual workloads, count work, measure barriers/memory/endurance, compare an independent incumbent in the same invocation | fa-ykbp, fa-vtzt, fa-7mhm |
| V35 Exact-tree gates, truthful closure and scoreboard | PARTIAL drivers exist, frozen workspace test is compile RED and later shared-tree fa-lib execution has 547 passes/10 failures; full check exits 1 with a void verdict. Fresh helper controls reproduce unbound resumed PASS evidence; capability mapping, dependency policy and static-gate qualification remain incomplete. Sample scoreboard's 32/33 workflows and 17/18 active criteria omit substantial §19 obligations | fa-hlnd.1, fa-hlnd.2, fa-1qk0, fa-j1fc, fa-8jcr, fa-ubl0, fa-ldfy, fa-abhg, fa-vz7e |
| V36 Delivered release and matching publications | UNPROVEN DSR/repro recipe and improved installer exist; fresh fixtures reproduce stale source-artifact selection under nondefault CARGO_TARGET_DIR. Final composed six-workflow campaign, distinct-builder/linkage/offline qualification and four scoped papers remain | fa-nfq2, fa-o3zg, fa-wwip, fa-q5kx, fa-rdid |
| V37 Quantity lots and scheduled asset costs | PARTIAL `fa-registers/src/lots.rs` folds paired quantity/cost open items and `fa gl lots` plans FIFO/LIFO/SpecificId/weighted-average relief with regime checks; lot certification explicitly refuses. Depreciation/amortization rule families remain owned by Canon/close comments, not established by a fixed recurring entry | fa-y1vr, fa-oimc, fa-c34, fa-4o0, fa-4aym |

#### Bridge sequence and success criteria

1. **Recover one trustworthy baseline (W10/G0–G1).** fa-abhg supplies admitted
   canonical worker capacity; fa-ze0y proves repaired MCP discovery and daemon
   fixtures at one committed candidate. Run Tier 0, the complete test inventory,
   Clippy and `scripts/check.sh`, then verify and publish its exact-tree manifest.
   Keep prior red runs and expected-failure controls. First repair the verified
   resume trust defects through fa-hlnd.1, preserving valid partial reuse and
   publishing admitted/refused controls. fa-1qk0/fa-j1fc/fa-8jcr must
   make that path govern main and closure; fa-ubl0 transcribes every §19 criterion
   without equating a CLI sample with lab, oracle, proof or measurement evidence.
2. **Protect admitted accounting (W2–W3/G1–G2).** Finish capacity/overflow,
   aggregate basis, idempotent outcomes, principal/approval bindings and timing
   laws before adding throughput. Tests must cover both prepared commit orders,
   intervening metadata/ticks/AccessEvents, crash before and after publication,
   same-key changed-content refusal, exact uncertain-ack retry and unchanged
   accounting state on refusal. Include batch, draft/case, recurring effects and
   migration Finalize; the latest two source additions create no exemption.
3. **Complete the operator workflows (W3–W8/G2–G3).** Extend the existing
   CloseRun/case, Canon, authority, report and Concordat owners in the table,
   retaining code and its unit/real-binary tests together. Promote a checklist
   row only after its real CLI/fad/MCP consumer works under the intended profile.
   No duplicate reporting engine, mutable register truth, substitute storage or
   blanket global lock is introduced. Unit evolution, privacy and foundation
   switch-overs retain their explicit version/admission rules.
4. **Prove the evidence joins (W4/W8–W10/G2–G4).** Complete offline statement
   and scenario closure, independent scope derivation, actual external oracles,
   labeled forensic calibration, generated-history differentials, crash matrix,
   real Lean/TLC, fuzzing and measured workloads. Companion acceptance campaigns
   independently test the implementation; ordinary unit and e2e tests still ship
   in each implementation bead. Log source/tree, seed, coordinate, capability
   commitment, work counters, artifact hashes and verdict; never log secrets.
5. **Deliver the inspected artifact (G4).** Qualify the source-present installer
   checks and bind source installation to the actual Cargo target outputs;
   validate reproducibility on distinct builders and
   verify each target's actual linkage rather than calling std-only “static.”
   The current reproducibility script does two same-host `rustc` builds, declares
   but never invokes a perturbation control, and has a deletion trap; it was not
   executed in this session. Final delivery uses DSR and a new destination for
   installation/air-gap tests, binds all results to the exact artifacts, and
   publishes only the four §16.10 reports' supported predicates. No live release
   is authorized merely by creating these planning beads.

Each implementation owner retains its normal tests, negative controls and full
gate obligation. A release-wide acceptance task cannot close its implementation
dependencies, and a document change cannot substitute for them. Most product
gaps already have detailed open beads; the new coverage gap is the **final
acceptance and delivery join** after previously closed release engineering, plus
the reproduced installer bug. Completing old issue titles alone would miss it.

#### Plan-space review record

The reality-check skill's frozen bead-generation and refinement prompts were
applied without dropping scope. Two ambition passes improved the bridge in place:

- **Ambition 1 — compose all six bets for each reader.** Replace the tempting
  “one missing Part 370 command” conclusion with V01–V37, including standalone
  verifier trust, authenticated human approvals, multi-book and evidence closure.
- **Ambition 2 — require independent falsification.** Separate scope membership
  from scope derivation, current source from older binaries, a focused pass from
  a full red run, and std-only from static linkage. Add final release composition
  and installer acceptance rather than adding new product scope.

Five refinement passes: (1) mapped every checklist gap to existing owners and
all dormant clauses to open activators; (2) sequenced baseline → safety → operator
workflow → independent evidence → release and kept production tests with code;
(3) corrected stale retraction/solvency and unified-certificate descriptions from
current source and retained logs; (4) ran the positive walkthrough and negative
controls, discovered the installer counterexample and priced it as real follow-up;
(5) reviewed moving-head additions, preserving their source-only classification.
Final Beads edges, exact export attribution and `bv --robot-triage` / cycle
validation are recorded on fa-hlnd; no percentage or bead closure is inferred
from this planning work.

The additive graph join is fa-nfq2, depending on installer repair
fa-o3zg, composed six-workflow acceptance fa-wwip, actual
DSR/build/linkage/offline-install qualification fa-q5kx, and publication
scope validation fa-rdid. The campaign depends on the existing
component owners above; release qualification also waits for real measurements,
oracles, formal/model/fuzz/metamorphic evidence, exact-tree verdicts and
evidence-bound closure. Fifty-six blocking edges were added; the final dependency
review explicitly gates the reader campaign on red-main repair, Tier 0,
published verdicts and admitted worker capacity. No existing
dependency, feature, test or acceptance condition was removed.
The earlier audit's final graph had 319 issues: 110 open, 25 in progress and 184 closed;
At that time `br ready` reported 40 ready and 72 blocked. Both `br dep cycles` and the
computed `bv --robot-insights` cycle result are empty; robot triage and plan
exit 0. A final review found no additional gap within this audited source cut.

**Current refresh review outcome (GrayStork).** Two ambition passes and six
refinement passes rechecked current implementations, every V01–V37 owner,
authority and currency boundaries, independent negative controls, regression
acceptance and dependency ordering. The sixth independent pass found no further
revision after correcting the limited calibration claim and historical/source
labels. Every goal appears once and has at least one nonclosed owner. The graph
now has 324 issues (106 open, 27 in progress, 191 closed), including two new
focused repairs, fa-hlnd.1 and fa-hlnd.2. The final evidence review found no
additional acceptance or claim-scope revision; existing owners cover the static
gate findings. A peer's fa-b6xs claim is preserved. No initial issue
or original comment author/text pair was lost. Both active and archived
`br dep cycles` checks are empty; `bv --robot-triage`, `--robot-plan` and
`--robot-insights` exit 0, with cycle computation completed and no cycles.
The first publication's exact 85-record JSONL export-attribution helper passed;
the final evidence refresh's exact 88-record attribution also passed, including
the dependency and gate findings.
This preserves prior local audit follow-ups as well as this refresh's changes. The original
guarded database/WAL was not repaired or replaced. No implementation bead was
closed. Detailed frozen prompts, review rounds, goal-owner mapping and receipts
are retained in the current evidence directory.

## Appendix A — Canonical Object Schemas (normative contract)

All durable FrankenAccounting objects are properties and payloads of substrate elements and therefore inherit the substrate's Appendix A encoding laws: declared format major/minor; little-endian fixed integers; canonical unsigned LEB128 only where a field says varint; length-before-allocation; checked arithmetic; per-kind maximum sizes; unknown additive-minor fields length-delimited and skipped only under a registered `canonical_default_law_id`; unknown required flags fail closed. Every `BodyDigest<T>` row declares `{domain_separator, schema_major, included_field_tags, excluded_field_tags}` and uses the substrate's recipe `BLAKE3(domain_separator ‖ canonical(schema_major, T excluding exactly the one BodyDigest field))`. The pseudo-schemas below are checked renderings of `registries/object_schemas/*.toml`; a field absent from the registry is unencodable.

`EntryProposal` and the committed `Entry` use the explicit recipes below. Their registry rows enumerate exact exclusions and component encodings; the generic whole-body BodyDigest recipe does not override them. Producer and verifier use the same normative preimage per domain separator.

Any changed positional schema or existing field type requires its explicit breaking-major/version transition and matching encoder, decoder, registry and independent vectors before activation. These renderings specify the selected target contract; they do not silently redefine bytes already implemented as v1. Until the matching checker and representation exist, affected behavior remains unsupported.

**Open-item maturity (extension 33, `fa-0hs4.13`).** Its retained body is
`u16 version ‖ list(u16 leg_ordinal ‖ u8 status [‖ u16 reason_code for Disputed]
‖ list(i32 due_day ‖ positive i128 amount))`. Version 1 retains its historical
credit-obligation-only admission; version 2 admits either debit-receivable or
credit-obligation terms, with the referenced leg determining the side.
Both require sorted unique leg ordinals, sorted unique installment dates and
exact coverage of the original leg in its native unit. Contractual terms have
at least one installment; MissingMaturity has none; disputed terms stay
explicitly unscheduled. Intent field `obligation_maturity` retains v1 for
credit-only declarations and selects v2 when any named leg is a debit;
mixed-side v2 declarations remain exact per leg. The mutually exclusive
`receivable_maturity` spelling always selects v2 and requires every named leg
to be a debit. Typed `invoice` and `bill` verbs accept optional `--due-date`
and record one contractual installment covering the exact control-leg total;
omitting it leaves maturity undeclared. Proposal and entry digests
bind the complete versioned terms. Due-date aging and its independent portable
verifier consume both versions and relieve earliest installments under the
historical application fold. Liability solvency continues to select credit
obligations; debit terms are neither liabilities nor forecast inflows. No due
date or later amendment is inferred from a posting date or a missing document.

```text
Amount            { unit_id: u32, mantissa: i128 }                       // scale from units.toml; no exponent field
Rate              { numerator: BigIntCanonical, denominator: BigIntCanonical }   // exact rational; denominator > 0
DimensionSet      { entries: sorted [(dimension_id: u32, value_ref: VId)] }       // canonical sort by dimension_id
EntryRef          { vid: VId128, entry_digest: [u8;32] }
ProposalRef       { vid: VId128, proposal_digest: [u8;32] }
EntryTarget       = Committed { entry_ref: EntryRef }
                  | Proposed { proposal_ref: ProposalRef }  // earlier member of the same ordered manifest only
EffectManifest    { book_id, target_coordinate, execution_order: [ProposalRef],
                    authorization_refs: sorted [TypedRef],
                    effects_digest: BLAKE3("fa:effects:v1" ‖ canonical(all preceding fields)) }
IntentOutcome     { book_id, principal_scope, idempotency_key: Bytes(1..=64), intent_oid: Oid,
                    result: Committed { entries: ordered [EntryRef] } | Refused { canonical_refusal: Bytes }, body_digest }
ApprovalRef       { approval_vid: VId128, approved_digest: [u8;32] }

Entry (schema fa:entry:v1)                                                // §4.2; explicit envelope-digest recipe below, not the generic whole-body recipe
  { schema_major: u16 = 1, schema_minor: u16,
    book_id: Id128, branch_id: Id128,
    class: EntryClass (u16 tag from entry_classes.toml),
    effective_date: Option<DateDay>,         // Some for Period scope; None for Book controls; DateDay = i32 days since 1970-01-01, proleptic Gregorian
    document_date: Option<DateDay>,
    description: Erasable<String (≤ 1024 bytes UTF-8 NFC)>,
    effective_period: Option<PeriodRef>,     // discriminator when the date lies in a range shared with a special period (§7.3)
    legs: List<LegPayload> (registered arity ≤ max_legs_per_entry; posting arity ≥ 2 except registered SingleSided statistical legs; Resolution is disposition-sensitive under §5.4; control classes and Resolution(Voids|Expires): exactly 0),
    control: Option<ControlPayload>,         // present iff legs is empty: control classes or Resolution(Voids|Expires)
    unit_totals: sorted Map<unit_id, { debits: i128, credits: i128 }>,
    base_totals: Option<{ unit_id, debits: i128, credits: i128, fx_law_oid: Oid, rate_doc_oids: sorted [Oid], residual: Option<{ leg_ordinal: u16, amount: Amount }> }>,   // residual as §5.2: absorbed by one designated leg
    idempotency_key: Bytes (1..=64),
    origin: EntryOrigin,
    principal_ref: VId128, session_ref: Option<VId128>,
    proposal_digest: BLAKE3("fa:entry-proposal:v1" ‖ canonical(every field except plan_certificate_oid, approvals, proposal_digest, entry_digest)),
    plan_certificate_oid: Option<Oid>,       // ENVELOPE field: the dry-run certificate is computed over a plan that already contains proposal_digest, so it can only bind here (acyclic); None for rule-, sweep-, control-, and migration-origin entries
    approvals: [ApprovalRef],                // each binds proposal_digest; the transcript is part of the envelope
    evidence: sorted [{ document_oid: Oid (strong), doc_commit: [u8;32], role: EvidenceRole(u8) }],
    supersession: [{ target: EntryRef, kind: SupersessionKind(u8), reason_code: u16 }],
    pending: Option<{ timeout_ns: Option<u64>, resolution_of: Option<EntryRef>, disposition: Option<Disposition> }>,
    external_ids: sorted [{ system: String(≤64), id: Erasable<String(≤256)> }],
    tags: sorted Map<String(≤64), Erasable<TagValue>> (≤ 32 entries, ≤ 4 KiB),   // TagValue = Null | Bool | Int(i64) | Text(≤256) | Bytes(≤1024): the storable scalar subset under FrankenAccounting's own codec, so the durable format never tracks the substrate's scalar encoding
    entry_digest: BLAKE3("fa:entry:v1" ‖ proposal_digest ‖ canonical(plan_certificate_oid) ‖ canonical(approvals)) }   // the committed envelope

ControlPayload (closed union; legs are empty; explicit u8 tags pinned by the declared schema version's object_schemas registry, never inferred from rendering order)
  = PeriodTransition   { period_ref, from: u8, to: u8, reason_code: u16, case_ref: Option<VId128> }
  // Preserve all existing variant discriminants; admit ReservationRelease only after assigning a fresh unused tag in the declared version and pinning codec fixtures.
  | SchemaChange       { kind: u16, canonical_bytes: Bytes }              // chart, dimension, unit-version, calendar, symbol table
  | PolicyActivation   { policy_oid: Oid, effective: [DateDay, DateDay) }  // rule versions, laws, evidence policy, SoD policy
  | LifecycleTransition { object_ref: VId128, from: u8, to: u8, proof_refs: [TypedRef], reason_code: u16 }
  | TimeTick           { observed_utc_ns: u64, source: u8, monotonic_ok: bool }
  | SweepCursor        { sweep_kind: u8, last_pending_vid: VId128, tick_ref: VId128 }
  | ScheduleCancelled  { schedule_ref: VId128, cause_ref: VId128 }
  | CapabilityEvent    { commitment: [u8;32], kind: Issue | Revoke | Attenuate, caveats_digest }
  | HoldEvent          { scope_digest, authority_oid: Oid, kind: Place | Release }
  | ErasureCut         { subject_ref: VId128, field_digests: sorted [[u8;32]] }
  | MigrationControl   { run_ref: VId128, kind: Open | Finalize | Abandon, tie_out_digest }
  | ReservationRelease {}                              // Resolution(Voids|Expires); target/disposition live in pending

Erasable<T>           { profile: ErasableProfileRef, context: { subject_ref: Option<VId128>, type_id: TypeId, field_role: FieldRole, key_epoch: KeyEpoch }, field_digest: [u8;32], nonce: [u8;24], sealed: Bytes }   // versioned profile defines canonical context encoding, randomized foundation AEAD, authenticated expected context, and the fresh salted field commitment; salt stays encrypted. The parent digest covers this full immutable wire (§8.5). This target shape is not an admission claim for the current codec; no guessing-security guarantee follows from the salt alone.

LegPayload (wire type, inline)
  { side: u8 (0 = Debit, 1 = Credit),
    account_ref: VId128,
    amount: Amount,
    base_amount: Option<Amount>,
    dimension_set: DimensionSet,
    memo: Option<Erasable<String(≤ 512)>>,
    settles: [{ target_leg: (EntryTarget, ordinal: u16), amount: Amount }] }

EntryOrigin (closed union)
  = Intent     { intent_oid: Oid, intent_kind: u16 }                                   // the plan certificate is an envelope field, never part of the proposal it is computed from
  | Rule       { rule_version_oid: Oid, event_ref: VId128, inputs_digest: [u8;32] }
  | Migration  { run_ref: VId128, source_system: String(≤64), source_id: Erasable<String(≤256)>, source_recorded_at: Option<i64 ns>,
                 source_entered_by: Option<Erasable<String>>, source_approved_by: Option<Erasable<String>>, batch_oid: Oid }
  | Control    { control_kind: u16, spec_body_digest: [u8;32] }
  | Sweep      { sweep_kind: u8, tick_evidence_oid: Oid }

Disposition = Posts { source_ordinals: [u16] }          // parallel to Entry.legs; original pending-leg ordinals; intent sugar stays in Appendix B
            | Voids | Expires { at_tick: u64 }

Account           { book_id, code: String(≤64), name, type: u8, normal_balance: u8, posting: u8,
                    unit_policy: Single(u32) | AnyCurrency | AnyUnit, control_of: Option<VId128>,
                    dimension_requirements: sorted [u32], balance_limit: Option<EscrowDomainRef>,
                    _valid_from, _valid_to }                               // valid time via contract or interim property
Period            { calendar_id, code: String(≤32), fiscal_year: i32, ordinal: u16, kind: u8,
                    start: DateDay, end: DateDay (half-open), state: u8 (versioned; every change is a control entry) }
Unit              { code: String(≤16), kind: u8 (+ iso4217 numeric for currencies), scale: u8 (≤ 18),
                    rounding_default: u16 (rounding_laws.toml), symbol, display_scale: u8 }
Register (derived native measure; functional folds registered under §5.3) { key: { book_id, branch_id, account_ref, unit_id, period_ref, dimension_subset_key: [u8;16], rollup: bool },
                    debits_posted: i128, credits_posted: i128, debits_pending: i128, credits_pending: i128,
                    entry_count: u64, watermark: CommitSeq, fold_digest: [u8;32] }
RegisterCheckpoint { definition_oid, commit_seq: CommitSeq, cells_root: [u8;32], cell_count: u64, body_digest }
Document          { oid: Oid (substrate ObjectId of canonical bytes), kind: u8, mime: String(≤128), size: u64,
                    storage: Inline { object_ref } | External { locator: String(≤2048), fetch_proof: { digest, import_receipt_oid } },
                    parsed: Option<{ parser_id: u16, parser_version: u32, projection_oid: Oid }>,
                    redaction: Option<RedactionContractRef>, retrieved_by: VId128, custody: ImportReceiptRef }
ImportReceipt     { source: Upload{principal} | Connector{name, version} | Email{message_id} | Scan{device},
                    digest_at_receipt: [u8;32], transformations: [{ kind: u16, version: u32, output_digest }], body_digest }
Attestation       { claim: AttestationClaim, subject_refs: sorted [TypedRef], principal_ref, evidence_refs: sorted [Oid],
                    signed_digest: [u8;32] = BLAKE3("fa:attestation:v1" ‖ canonical(claim, subject_refs, principal_ref, evidence_refs)),   // excludes signature and itself
                    signature: { scheme: u16 (Ed25519), key_id, bytes } }
AttestationClaim  = Prepared | Reviewed { against: [Oid] } | Reconciled { instrument_ref, through: DateDay }
                  | RegisterEquals { cell_key, amount: Amount, as_of_effective: DateDay, evaluated_known_at: CommitSeq, fold_digest: [u8;32] }   // one period's movement; immutable; drift is a monitor finding (§9.4)
                  | ClosingBalance { account, entity: Option<Code>, balance: Amount, as_of_effective: DateDay, evaluated_known_at: CommitSeq, fold_digest: [u8;32] }   // the balance at the end of a day, over every period (tag 12, §9.4)
                  | Confirmed { by_party: VId128, balance: Amount, as_of: DateDay } | Examined { bundle_oid } | Custom { kind: u16, body_digest }
Approval          { capability_ref, principal_ref, approved_proposal_digest: [u8;32], effects_digest: [u8;32], book_id, target_coordinate, security_policy_epoch: u64, role: u16, body_digest }   // binds the proposal, never the committed envelope; recorded sequence = created_at
RestatementCase   (lifecycle object) body { kind: u8, periods_affected: sorted [PeriodRef], determination: Option<{ day: DateDay, authority_oid }>, narrative_oid: Option<Oid>, proposal_digest }
                    projection { status: u8, rehearsal_certificate_oid: Option<Oid>, disclosure_oid: Option<Oid> }   // approvals are Approval objects binding proposal_digest; transitions are LifecycleTransition control entries
CloseRun          { book_id, period_ref, mode: DryRun | Execute, draft_ref: Option<VId128>, tasks: [CloseTaskRef],
                    rehearsal_certificate_oid: Option<Oid>, status: u8 }
DraftSet          { owner_principal, name, planned_intents: [{ intent_oid, plan_certificate_oid, order: u32 }],
                    status: Open | Promoted { batch_entry_refs } | Discarded { reason } }
Finding           { procedure_id: u16, procedure_version: u32, parameters_digest, coordinate: Coordinate, severity: u8,
                    statistic: CanonicalPropertyValue, population: { count: u64, scope_digest }, cites: [TypedRef],
                    narrative_template_id: u16, status: u8, certificate_oid: Oid, body_digest }
Certificate       { closure: { book_root: [u8;32], branch_head: MarkerRef, known_at: SystemSelector,
                               resolved_sequence: CommitSeq, resolution_frontier: MarkerRef,
                               instant_resolution: Option<{ lower_tick: EntryRef,
                                 upper_bracket: Open | Closed { upper_tick: EntryRef }, precision_grade: TickBucket }>,
                               effective: EffectiveSelector,
                               subject: Definition{oid}|Procedure{id,version}|Plan{intent_oid}|Bundle{scope_digest}|Query{normalized_digest},
                               parameters_digest, registry_epochs: sorted Map<registry_id, epoch>, rule_versions: sorted [Oid],
                               laws: sorted [u16], inputs: sorted [Oid], capability_commitment: [u8;32], numeric_profile_oid },
                    output_digest: [u8;32], replay_command: String, completeness_grade: u8, body_digest }
AccumulatorState  { commit_seq: CommitSeq, leaf_count: u64, peaks: [[u8;32]], root: [u8;32], prev_state_oid: Option<Oid> }
LeafEnvelope      { kind: u8, book_id, branch_id, commit_seq: u64, within_commit_ordinal: u32, record_digest: [u8;32], class: u16, effective_day: Option<i32>, account_vids: sorted [VId128], unit_ids: sorted [u32] }
ScopeIndex (derived) { checkpoint_ref, tuples: sorted [(book_id, branch_id, account_vid, effective_day, leaf_index)], root: [u8;32] }
TotalsIndex (derived) { checkpoint_ref, leaves: sorted by hash [H("fa:totals-leaf:v1" ‖ tag ‖ dates ‖ net ‖ gross)], unit_table_digest: [u8;32],
                    root = H("fa:totals-root:v1" ‖ fold_version u16 ‖ leaf_count u64 ‖ unit_table_digest ‖ tree root) }   // one leaf per (account, unit code, interval between active days); salts from K_c (§13.1); rebuilt, never stored
TransparencyCheckpoint { book_id, commit_seq, root, leaf_count, scope_index_root: [u8;32], substrate_chain_commitment: [u8;32], witness_policy_oid: Option<Oid>, time_evidence_oid,
                    totals_index_root: Option<[u8;32]>,   // body minor 1 exactly when present (fa-r8zg.55); minor 0 is still read, encoded and derived byte for byte
                    body_digest = BLAKE3("fa:checkpoint:v1" ‖ canonical(all preceding fields)),   // excludes signatures
                    signatures: sorted [{ signer_key_id, scheme, bytes }] }
TrustAnchorSet    { signers: sorted [{ key_id, public_key, valid: [CommitSeq, CommitSeq) }], root_signature }
ProductionReceipt { bundle_digest: [u8;32], producer_principal, produced_at_seq, capability_commitment, time_evidence_oid, signature }
Bundle (.fab)     { manifest: { book_identity, coordinate, redaction_contract_oid: Option<Oid>, scope: BundleScope,
                               completeness_scope: SeqRangeComplete{from,to} | ScopeIndexComplete | FilterAttested, scope_label: u8, checkpoint_oid },   // deterministic body: no producer, no time
                    entries: [Entry], closures: [{ entry_digest, documents: [Document | DocumentStub{doc_commit, kind, length, disclosed_chunks}], events, rules, approvals }],
                    leaf_envelopes: [LeafEnvelope], inclusion_proofs: [{ leaf_index: u64, path: [[u8;32]] }], scope_proof: Option<{ tuples, boundary_neighbors, paths }>, checkpoint: TransparencyCheckpoint,
                    registers: [{ cell, value, fold_legs: [(EntryRef, ordinal)] }], statements: [{ rows, certificate }],
                    findings: [Finding], manifest_md: String, bundle_digest: BodyDigest<Bundle> }   // a ProductionReceipt travels beside the bundle, never inside it
SupplementalEvidence { entry_ref, documents: sorted [{ document_oid, doc_commit, role }], attached_by: VId128, body_digest }   // recorded sequence = created_at
UsageCell (interim, §14.2) { root_issuance_commitment: [u8;32], day: DateDay, unit_id, gross_debits: Decimal, generation: Int }
Capability (metadata only) { token_commitment: [u8;32], issuer_principal, holder_principal, caveats: sorted [Caveat], issued_seq, expires_at, revoked: Option<{ seq, reason }> }
StatementIssuance { definition_oid, period_ref, certificate_oid, issued_to: u8, document_oid: Option<Oid>, body_digest }
TimeEvidence      { observed_utc_ns: u64, source: DaemonClock | AuthorityDocument{oid} | SubstrateMarker | CommandClock, monotonic_ok: bool, body_digest }
MigrationRun      { source_system, mode: OpeningOnly | PeriodBalances{periods} | FullDetail, trial_balance_oid, opening_date: DateDay, chunks: [ChunkRef], attestation_oid: Option<Oid>, status: u8 }
Engagement        { firm_principal, kind: u8, scope_periods: [PeriodRef], materiality: { overall: Amount, performance: Amount, clearly_trivial: Amount }, report_release_day: Option<DateDay>, documentation_completion_day: Option<DateDay>, capability_commitment, workpaper_index_oid }
ProposedAdjustment { engagement_ref, draft_entry_payload: Bytes, status: Proposed | Booked{entry_ref} | Passed{reason_code, principal_ref}, body_digest }
ProductionProfile { matter_id, bates_prefix: String(≤16), next_bates: u64, designations: sorted Map<Oid, u8>, protective_order_oid: Option<Oid>, load_file_format: u8 }
LimitCell (interim, §5.5) { account_ref, reserved_debits: Decimal, reserved_credits: Decimal, generation: Int }
AccessEvent       { capability_commitment, principal_ref, snapshot_seq, query_digest, objects_touched_digest, kind: u8 }
```

Reference semantics: `TypedRef` is the substrate's exact tagged reference union generated per containing schema; **Reference law for this appendix:** every `*_oid`, `*_ref`, and `*_vid` field is a retaining strong reference unless its row is marked `weak` (comparison only) or `locator` (nonretaining), so FA-INV-05's retention is a generated check rather than a convention; `document_oid` in evidence lists is strong and is accompanied by the public `doc_commit`; `locator` strings are weak; erasure converts a strong reference to a strong tombstone reference whose target records the erased field digests; `certificate_oid` on a `Finding` is strong and points to an object constructed earlier (acyclic by the construction order below). Storage form: every schema above is encoded as a canonical `Bytes` payload on its vertex with scalar mirrors for predicates (§4.2 storage form), because the substrate stores scalar properties only; `DateDay` is mirrored as `Int` days, amounts as `Decimal` when representable and otherwise as `Bytes`. **Construction order (normative, acyclic):** `EntryProposal`s (earlier ProposalRefs only) → `proposal_digest`s → `EffectManifest` → `effects_digest` → dry-run `Certificate` (over the plan, which contains the proposal and effects digests) → `Approval`s (over `proposal_digest`, `effects_digest`, coordinate, policy epoch) → `Entry` envelope (proposal + plan_certificate_oid + ordered approvals) → `entry_digest` → `IntentOutcome` (binding the committed ordered EntryRefs) → `LeafEnvelope` → `AccumulatorState`/`ScopeIndex` → `TransparencyCheckpoint` (signed last) → report/procedure `Certificate`s over existing outputs → `Finding`s that cite them → `Bundle` body → `ProductionReceipt`. Lifecycle bodies hash before their first transition; transitions and projections never enter a body digest. A generated construction-DAG test rejects any schema row whose digest recipe could include a later object, including an Approved transition made a member of its own approved manifest. `Oid` is a substrate `ObjectId`; `VId128` is the substrate's 128-bit element identity; `MarkerRef`/`CommitSeq` are the substrate's. No FrankenAccounting object stores a float, a wall-clock instant it read itself, or a future object's identity.

`known_at` retains the requested selector; `resolved_sequence` is the concrete read/replay prefix, bounded by `resolution_frontier` on the named book/branch. For `Head` it is that frontier's sequence; for `AsOfSeq` it is the admitted requested sequence. `instant_resolution` is present exactly for `AsOfTime`; both tick references resolve to retained TimeEvidence controls, whose payloads carry their source grades. The lower tick is at or before the resolved sequence and its observed instant is at or before the requested instant. A closed upper bracket names the first later tick with an observed instant greater than the requested instant within the resolution frontier; otherwise it is explicitly Open. No current head is consulted to re-resolve the selector during replay. This rendering completes the existing retention obligation; its canonical registry encoding must land with its first codec.

`disclosed_chunks` is a bounded canonical list of `{chunk_index, bytes, proof}` or one canonical multiproof under a registered tagged law. Reuse §9.1's fixed 4 KiB chunks and `fa:doc:v1` commitment over kind, length and chunk_root. The grammar fixes tree shape, leaf/node domain separation, odd/final-partial-chunk handling, count/index derivation from committed length, canonical ordering, withheld chunks and sub-chunk disclosure_only, empty/whole-document cases, and rejection of duplicate/out-of-range indices. Apply Appendix A's size/allocation bounds before decoding. Complete this grammar at G0 or register the DocumentStub arm as absent until complete. Independent producer/fa-verify BLAKE3 vectors and decoder fuzzing validate the implementation; format completion itself proves neither implementation.

## Appendix B — Intent Catalog (normative fields)

Every intent carries the common header `{ book, branch?: draft|branch name, idempotency_key, dry_run: bool, confirm_plan?: CertificateRef, evidence?: [DocumentRef], description?: String, tags?: Map }`. Required capability and admissible classes are registry columns; field types use Appendix A.

`intent_oid` hashes the canonical accounting request: its verb, typed body, book and intended target, idempotency key, evidence, description, and tags. Transport controls `dry_run` and `confirm_plan` are excluded, so confirmation does not change the identity of the request rehearsed. Execution mode and scratch-book location do not silently change the intended target branch. A changed semantic field creates a changed intent identity. The proposal continues to bind every semantic Entry field specified in Appendix A, including provenance and supersession.

| Intent | Fields | Produces |
|---|---|---|
| `PostEntry` | `class`, `effective_date`, `legs: [{side, account: code|ref, amount: {unit, mantissa}|"1234.56 USD" (parsed exactly), base_amount?, dimensions?: {dim: value}, memo?, settles?}]`, `supersedes?`, `pending?` | 1 entry |
| `PostBatch` | `intents: [Intent]` (bounded), `atomic: true` | N entries, all or none |
| `RecordEvent` | `kind`, `occurred_on`, `party?`, `lines: [{quantity: {unit, mantissa}, unit_price?: Amount, item?, dims?}]`, `attributes: Map`, `documents: [DocumentRef]` | event + rule-derived entries |
| `RecordInvoice` / `RecordBill` | `party`, `invoice_date`, `due_date?`, `lines`, `tax_jurisdiction?`, `dims?`, `external_id?` | event + entries |
| `ApplyPayment` / `ApplyReceipt` | `instrument`, `amount`, `date`, `applications: [{open_item: EntryRef|external_id, amount}]`, `on_account?: bool`, `differences?: [{kind: Discount | ShortPay | Writeoff | BankCharge | RealizedFx, account?: code (defaulted by `application_policy`), amount}]` — every difference between cash and the open amount is an explicit reason-typed leg in the plan; a difference without a kind is a refusal naming the open amount; cross-currency applications route through the conversion account (§5.2) | entry with `settles` |
| `Reserve` / `PostReserve` / `VoidReserve` | `Reserve`: as `PostEntry` with `class: Pending`, `timeout?`; `PostReserve`: `pending: EntryRef`, `posted_legs: [LegPayload] | amount (two-leg sugar) | proportion: {law, rate}`; `VoidReserve`: `pending: EntryRef` | pending / resolution (§5.4) |
| `Accrue` / `Defer` | `effective_date`, `legs`, `auto_reverse_on?: DateDay` | adjusting (+ scheduled reversal) |
| `Reclass` | `from: [{leg: (EntryRef, ordinal)|account+dims, amount}]`, `to: [{account, dims, amount}]`, `reason_code` | reclassification |
| `Reverse` | `target: EntryRef` with admitted target-class netting law (§8.2), `effective_date?` (default: target's; may be the next open period), `reason_code` | reversal; unsupported target classes are refused |
| `Replace` | `target: EntryRef`, `replacement: PostEntry fields`, `reason_code` | reversal + replacement batch |
| `Allocate` | `source: {account, dims?, amount|AllOfPeriod}`, `law: AllocationLawId`, `targets: [{account, dims, weight: Rate|Amount}]`, `driver_document?` | allocation |
| `Revalue` / `Translate` | `period`, `law: FxLawId`, `rate_documents: [DocumentRef]`, `scope: accounts|entity` | revaluation entries |
| `Depreciate` / `Amortize` | `instrument|asset refs`, `period`, `schedule_rule`; the schedule holds the acquisition leg and, for an asset taken over from other books, the leg of the same entry with its earlier recognition | adjusting entries |
| `MatchBank` / `ConfirmMatch` / `AssertBalance` | `instrument`, `statement: DocumentRef` / `matches: [MatchRef]` / `account, entity, balance, as_of_effective or period, activity, evidence` | MATCHES edges / attestation |
| `OpenAccount` / `CloseAccount` / `PromoteToSummary` / `ImportChart` | Appendix A `Account` fields / `code, effective` / `code, effective` / `template_oid` | schema control |
| `OpenPeriod` … `ReopenPeriod` | `period`, `reason`, (`case` for reopen) | period control |
| `RunClose` | `period`, `mode: DryRun|Execute`, `draft?`, `tasks?: subset` | close run |
| `OpenRestatementCase` … `DiscloseCase` | `kind`, `periods_affected`, `narrative_document?` / `case` / `case` / `case` / `case, disclosure: DocumentRef` | case transitions |
| `AttachEvidence` / `Attest` / `ImportDocument` | `target, documents, role` / `claim, subjects, evidence` / `bytes|locator, kind, mime` | edges / attestation / document |
| `Migrate` | `manifest: {source_system, mode: OpeningOnly | PeriodBalances | FullDetail, trial_balance: DocumentRef, opening_date, chunks: [...]}` inside an open `MigrationRun` | migration batch (§8.6) |
| `IssueStatements` | `definition`, `period`, `certificate: CertificateRef`, `issued_to`, `document?` | `StatementIssuance` (§12.5) |
| `ProposeAdjustment` / `BookAdjustment` / `PassAdjustment` | `engagement`, `entry: PostEntry fields` / `proposal` / `proposal, reason_code` | engagement objects (§11.12) |
| `OpenEngagement` / `CompleteDocumentation` / `Represent` | Appendix A `Engagement` fields / `engagement, day` / `engagement, claims, as_of, document` | engagement control |
| `MarkExhibit` / `Produce` | `ref, label, matter` / `profile, scope, redaction, out` | attestation / bundle with Bates ranges (§13.2) |
| `IssueCapability` / `Revoke` / `LegalHold` / `ReleaseHold` / `ErasureCut` | `holder, caveats, expires` / `commitment, reason` / `scope, authority` / `hold` / `subject, authority` | governance control |
| `ForkDraft` / `PromoteDraft` / `DiscardDraft` / `ForkScenario` / `DiffBranches` | `name` / `draft` / `draft, reason` / `name, from_seq?` / `from: Coordinate, to: Coordinate, scope` | drafts / diff |

Amount parsing: `"1234.56 USD"` is parsed exactly to `{unit: USD, mantissa: 123456}`; `1234.56` as a JSON number is **refused** with the exact string form (a float cannot be trusted to be exact); `"1234.567 USD"` is refused as exceeding the unit's scale with the rounding laws listed as explicit options.

## Appendix C — Entry-Class × Period-State Admissibility Matrix

`Admit` = any principal with `post`; `W(cap[, approvals])` = admitted only with the named capability and approval count; `Refuse` = never. Generated from `admissibility.toml`; the exhaustive test covers every cell.

| Class \ State | `Future` | `Open` | `SoftClosed` | `Closed` | `Locked` |
|---|---|---|---|---|---|
| `Original` | Refuse | Admit | W(`post_softclosed`) | Refuse | Refuse |
| `Pending` | Refuse | Admit | W(`post_softclosed`) | Refuse | Refuse |
| `Resolution` | Refuse | Admit | Admit | `Posts` W(`post_closed`); `Voids`/`Expires` Admit (the sweep's intrinsic `post_closed`) | `Voids`/`Expires` Admit; `Posts` Refuse |
| `Reversal` | Refuse | Admit | Admit | W(`post_closed`) | Refuse (reverse in next open period instead; the refusal says so) |
| `Replacement` | Refuse | Admit | Admit | W(`post_closed`, 1) | Refuse |
| `Reclassification` | Refuse | Admit | Admit | W(`post_closed`, 1) | Refuse |
| `Adjusting` | Refuse | Admit | Admit | W(`post_closed`, 1) | Refuse |
| `Closing` (incremental, §7.5) | Refuse | W(`close`) | W(`close`) | W(`close`, 1) | W(`restate`, 2) inside an `Approved` case |
| `Allocation` / `Revaluation` / `Elimination` | Refuse | Admit (rule) | Admit (rule) | W(`post_closed`, 1) | Refuse |
| `Migration` | Refuse | Refuse | Refuse | Refuse | W(`migrate`, 2) in `Opening` and `Historical` periods only, inside an open `MigrationRun` (§8.6) |
| `Revision` | Refuse | Refuse | Refuse | W(`restate`, 1) inside a `Revision` case | W(`restate`, 2) inside a `Revision` case |
| `Restatement` | Refuse | Refuse | Refuse | W(`restate`, 2) inside an `Approved` case | W(`restate`, 2) inside an `Approved` case |
| `PriorPeriodAdjustment` (posts in the *current* open period against opening retained earnings; `reason_code.relates_to` names the historical error period) | Refuse | W(`restate`, 2) inside an `Approved` case | W(`restate`, 2) inside an `Approved` case | Refuse | Refuse |
| `PeriodControl` | `Open` only | `SoftClose`, `Close` | `Close`, `Reopen→Open` W(`reopen`, 1) | `Lock` W(`close`, 1), `Reopen` W(`reopen`, 2, case) | `Reopen` W(`reopen`, 2, case) |
| `SchemaControl` / `PolicyControl` | not period-scoped: W(`rule_change`|`schema_change`, 2 for activations) | | | | |

**Period kinds.** A period's kind narrows the matrix before its state decides (`[[kind]]` rows in `admissibility.toml`): a `Historical` period (§7.2) admits only `Migration`, and every other class is refused `FA-REF-010` whatever the period's state; every transition of a `Historical` period is refused `FA-REF-040`. A special period (`Opening`, `Adjustment`, `Closing`) ending on or before the book's opening date is born `Locked`, keeps its kind, admits only `Migration` (others `FA-REF-010`), and refuses every transition (`FA-REF-040`), all by the `[[pre_opening]]` table. Any other `Normal`, `Adjustment`, `Opening`, or `Closing` period is decided by the class × state cells alone. The exhaustive test decides every posting class against every kind row.

Universal rules: an `Original` is never admissible in `Closed` or `Locked`; a `Restatement` is admissible only inside an `Approved` case; the preparer of any entry in a case cannot be one of its approvers; `post_closed` and `restate` caveats may be bounded by `effective ≥ date` so an auditor's adjustment capability cannot reach older periods.

## Appendix D — CLI/MCP Contract

**Envelope (robot mode, one JSON object per line):** `{"v": 1, "event": "<schema-id>", "book": "<id>", "coordinate": {...}, "data": ..., "certificate": "<oid>" | null, "warnings": [...], "next_actions": [{"command": "...", "why": "..."}]}`; every non-zero exit emits exactly one `error` event with `refusal_id`, `exit`, `class`. Diagnostics never appear on stdout. `fa robot-docs schema <event>` prints the JSON schema; fixtures live in `registries/robot_schema/`.

**Exit codes** (strict superset of `fgdb`'s): `0` ok · `2` usage/input · `3` accounting-law or query refusal · `4` environment/open · `5` foundation/I/O failure · `6` conflict · `7` safety block · `8` verification failure. `1` is never emitted. Empty results are `0`.

**Refusal object:** `{"refusal_id": "...", "code": "FA-REF-NNN", "exit": n, "what_failed": "...", "where": {"entry|leg|field|period|account": ...}, "why": {"law": "FA-INV-01.per-unit" | "policy": "sod_policy#restate" | "matrix": {"state": "Closed", "class": "Original"}}, "fix": {"command": "...", "or_field_change": {...}}, "alternatives": [...], "docs": "robot-docs#..."}`.

**Refusal catalog (excerpt; full list in `refusal_catalog.toml`):**

| Code | Name (`refusal_catalog.toml`) | Trigger | `fix` |
|---|---|---|---|
| FA-REF-001 | `UNBALANCED` | Unbalanced per unit | the imbalance per unit; the residual leg suggestion when within one minor unit and a rounding account exists |
| FA-REF-002 | `NOT_A_LEAF` | Leg on a summary account | the leaf children, nearest-by-name first |
| FA-REF-003 | `UNIT_POLICY` | Unit policy mismatch on account | post in the account's unit or choose an account whose policy admits it |
| FA-REF-004 | `UNKNOWN_ACCOUNT` | Unknown account code | `fa chart list --json` to find the account, or `fa chart import` to add it |
| FA-REF-005 | `DIMENSION_MISSING` | Missing required dimension | the dimension and its allowed values (`legal_entity` in multi-entity books) |
| FA-REF-006 | `LOOKS_LIKE_REVERSAL` | Over MCP, an `Original` entry, alone or in a batch, is the mirror image of one posted in the session, with neither a document of its own nor a stated reason | `fa reverse <ref> --reason …`; or cite the document that shows the money really came back, or state with `--allow-duplicate <reason>`, in a batch in the member's own `allow_duplicate`, why the entry is separate |
| FA-REF-007 | `CONFIRMATION_REQUIRED` | `confirm_plan` / `--yes` missing on a dangerous class | the dry-run or safe command to run first, or rerun with `--yes` |
| FA-REF-008 | `SOD` | SoD: approver prepared an entry in the case / self-approval | the policy row; collect approval from a different admissible principal |
| FA-REF-009 | *(reserved alias)* | Idempotency conflict (canonical: `FA-REF-032`) | the recorded digest and outcome; a new key suggestion |
| FA-REF-010 | `PERIOD_LAW` | Effective date in `Closed`/`Locked` (or period state refuses class) | the state, the matrix row, the capability needed, and `fa reclass`/next-period alternative |
| FA-REF-011 | `CAPABILITY` | Capability lacks op/scope | the caveat/operation that blocked; who can issue (`--grant <op>`) |
| FA-REF-012 | `APPROVALS` | Required approvals missing | record the approvals over this proposal digest and resubmit citing them |
| FA-REF-013 | `AGENT_TRUNK` | Agent profile write without draft | `fa draft new …` and the same command with `--draft`, or ask a Human principal |
| FA-REF-014 | `EXPIRED` | Capability expired | obtain a fresh capability; an expired token is never extended |
| FA-REF-015 | `CEILING` | Leg amount exceeds capability ceiling (`amount ≤ A`) | split the work under the ceiling, or have a principal with a higher ceiling post it |
| FA-REF-016 | `APPROVAL_BINDING` | Approval does not bind this proposal digest | re-approve the exact proposal digest being posted |
| FA-REF-017 | `UNKNOWN_APPROVAL` | Unknown approval cited | cite approvals recorded in this book |
| FA-REF-018 | `LEASE_HELD` | Another writer holds the book's writer lease | route via `fad` (automatic) or `fad status` |
| FA-REF-021 | `PERIOD_UNKNOWN` | Unknown period code | `fa period create --fiscal-year <FY>`, then transition the period |
| FA-REF-032 | `IDEMPOTENCY_CONFLICT` | Idempotency key reused with different content | use a fresh idempotency key, or resubmit the recorded content exactly |
| FA-REF-034 | `PLAN_INVALIDATED` | Plan invalidated (basis advanced or authority changed) | rehearse the intent again at the current head, review its new certificate, then commit |
| FA-REF-062 | `ALREADY_RESOLVED` | Pending entry already resolved | read the existing resolution with `fa entry show`; a pending entry is resolved once |
| FA-REF-100 | `STRUCTURE` | Structural/syntax refusal (float/over-scale amount, or instant given where a civil date is expected) | exact integer-mantissa string at the unit's scale, or `--effective <YYYY-MM-DD>` |
| FA-REF-127 | `CHECKPOINT_INVALID` | Checkpoint / bundle / proof verification failed | run `fa verify accumulator` and preserve the store for investigation |
| FA-REF-150 | `CERTIFICATE_INVALID` | Report certificate replay or status verification failed | recreate the certificate from the original book and selector |
| FA-REF-154 | `UNIT_UNREGISTERED` | Unregistered unit version in amount | post in a unit registered in `registries/units.toml` (`fa book info --json`) |
| FA-REF-205 | `APPROVAL_SIGNATURE` | Approver has no registered signing key, or the approval is unsigned or not signed by that key | `fa principal key new`, then `fa principal key add`, then approve with `--sign-key <key file>` |
| FA-REF-219 | `ASSET_LIFECYCLE` | Fixed-asset lifecycle or reporting-framework law violated (post-retirement charge/event, US GAAP impairment reversal, unposted prior depreciation, or out-of-order lifecycle reversal) | `fa verify assets --json`; catch up with `fa depreciate`, or reverse the blocking entry with `fa reverse <vid> --reason DataEntryError` |
| FA-REF-222 | `FOREIGN_UNVALUED` | A leg in another currency has no value in the book's own currency | `fa fx rate add --from-json <rate.json>`, then `--fx-rate D:<oid>` or the intent's `fx` block |
| FA-REF-223 | `SIDE_IN_USE` | An entry, a balance limit, a lot policy, an asset schedule or a retained bank statement rests on the account's normal side | `fa chart open <account.json> --opened <YYYY-MM-DD>` with the right side, then `fa reclass` what belongs there; if only a limit is in the way, `fa chart limit clear <code> --reason <text> --review-out <file>` |

**MCP tools:** the clusters of §15.4, each tool documented from `verbs.toml` with Discovery, When-to-use, Parameters, Returns (`next_actions` always), Do/Don't, Examples (JSON-RPC), Common mistakes, Idempotency, Edge cases. Errors are `{error: {type, message, recoverable, data: {fix_hint, suggested_tool_calls, available_options, refusal_id}}}`.

**Determinism:** output ordering canonical; `SOURCE_DATE_EPOCH` honored; `NO_COLOR`/`CI`/`TERM=dumb`/non-TTY suppress styling and prompts; `verify-determinism`, `verify-stdout-stderr-split`, and `verify-non-tty-discipline` are regression tests.

## Appendix E — Working Bibliography (anchors reviewed for this plan)

Accounting theory and patterns: Pacioli, *Summa de arithmetica, geometria, proportioni et proportionalità* (1494), tractate *Particularis de computis et scripturis* · McCarthy, "The REA Accounting Model" (*The Accounting Review*, 1982); ISO/IEC 15944-4 · Ijiri, "A Framework for Triple-Entry Bookkeeping" (1986) and *Momentum Accounting and Triple-Entry Bookkeeping* (1989) · Grigg, "Triple Entry Accounting" (2005) · Fowler, *Analysis Patterns* (1997) ch. 6, "Accounting Patterns" and "Temporal Patterns" (martinfowler.com) · Helland, "Immutability Changes Everything" (CIDR 2015) · Fowler/Young on event sourcing. Temporal databases: Snodgrass, *Developing Time-Oriented Database Applications in SQL* (1999) · Jensen & Snodgrass, "Temporal Data Management" · SQL:2011 system-versioned and application-time tables · FrankenGraphDB plan §4.6 (valid-time contracts). Ledger systems: TigerBeetle documentation (data model, two-phase transfers, linked events, `imported`, `closed`, balance limits), TIGER_STYLE.md, VOPR · Stripe, "Ledger: Stripe's system for tracking and validating money movement" · Uber Engineering, "LedgerStore" · Formance Ledger and Numscript · Modern Treasury Ledgers · Fragment · Beancount (v3), hledger, Ledger-cli documentation (balance assertions, pads, prices) · SAP S/4HANA Universal Journal (`ACDOCA`) · Oracle Fusion Subledger Accounting. Audit and forensic: AICPA Audit Data Standards (Base and General Ledger standards) · OECD SAF-T · XBRL GL and the US GAAP / IFRS taxonomies · ISO 20022 (`camt.052/053`, `pain.001`), BAI2, OFX, SWIFT MT940 · PCAOB AS 2401 ¶.58–.62, AS 1215, AS 2201, AS 2315, AS 2310; AU-C/ISA 240, 230, 500, 505, 530 · COSO Internal Control–Integrated Framework · Nigrini, *Benford's Law* (2012) and *Forensic Analytics* (2011, 2nd ed. 2020) · Wells, *Principles of Fraud Examination* · ACFE *Fraud Examiners Manual* (kiting, lapping, shell companies, Ponzi). Law and regulation (technical predicates only): SOX §302, §404, §802; 18 U.S.C. §1519 · SEC Rule 17a-4(f) as amended 2022 (audit-trail alternative); FINRA Rule 4511; CFTC Reg. 1.31 · FRE 702, 902(13), 902(14), 1006 · FDIC 12 CFR Part 370 · FFIEC Call Report instructions; FR Y-9C · Bank Secrecy Act (CTR/SAR), 31 U.S.C. §5324 · 11 U.S.C. §547, §548; UVTA/UFTA · tracing: *Cunningham v. Brown*, 265 U.S. 1 (1924); the lowest intermediate balance rule in *Restatement (Third) of Restitution* §59. Verifiability: RFC 6962 (Certificate Transparency) · Merkle Mountain Ranges (opentimestamps lineage) · FrankenGraphDB plan §5.8 · BLAKE3 specification. Foundations: FrankenGraphDB plan and `IMPLEMENTATION_STATUS.md` (2026-10-05) · asupersync v4 plan and formal semantics · franken_networkx CGSE doctrine · fastmcp_rust MCP 2026-07-28 conformance record (`99a3b4e8`) · eidetic_engine_cli and frankengit dependency conventions. Agent surfaces: the suite's agent-ergonomics kernel (19 axioms, Polish Bar, eleven dimensions) and the MCP server design principles (mistake detection, structured errors, macros, resources).

## Appendix F — Invariant and Evidence Registries

This table contains exactly sixteen top-level invariant IDs. G0 materializes each as one or more stable subordinate clause records in `invariants.toml`; subordinate clause keys do not create additional IDs. Every clause records its exact statement, activation predicate, dependencies, resolvable checker and negative-test entrypoints, model/proof scope, owner, first gate, status, and `waiver = "forbidden"`. CI verifies the sixteen-ID set and table hash, the dependency DAG, checker/test existence, and the activation closure. Statistical, configuration-model, and empirical claims live in their separate registries.

| ID | Invariant | Enforcement |
|---|---|---|
| FA-INV-01 | **Balance law.** For every committed entry and every unit among its legs, debit and credit totals are exactly equal in that unit (`per-unit`); native balancing dimensions enforce equality per `(unit, legal_entity)` (`per-entity`); when base totals are present, base debits equal base credits under the named FX law, separately per legal entity in multi-entity books (`base`), with each representable valuation adjustment recorded and absorbed within its entity (`base-residual`); realized FX uses the paired postings of §5.2 (`realized-fx`); memo and statistical units balance separately (`memo`); every leg posts to a `Leaf` account effective at the entry's date, or to a former `Leaf` when an earlier entry dictates the leg, and the account's unit policy admits the leg's unit (`leaf-only`, `unit-policy`); required dimensions are present (`dimensions`). | Kernel check at step 5 from the payload alone; Canon compiler proof per rule; reference-engine differential; Lean lane for reversal/replacement/reclassification preservation; fuzzed payload decoder. |
| FA-INV-02 | **Append-only.** Every payload object is immutable after commit in every field (`payload-immutable`); every lifecycle object's authoritative history is its sequence of `LifecycleTransition` control entries and its `status` is a rebuildable projection (`lifecycle-by-transition`); correction is a new object with lineage; no path updates or deletes a committed object; schema and registry changes are journaled control entries with empty legs and a typed control payload (`control-record`); unit versions are immutable and historical mantissas are never reinterpreted (`unit-version`). | Substrate immutability (FG-INV-13) plus FrankenAccounting's secure-view facade as the only writer; mutation-attempt negatives; recovery rebuilds derived state only. |
| FA-INV-03 | **Period law.** A period-scoped entry's effective date and special-period discriminator resolve to exactly one permitted period; book-scoped controls follow their registered authority/SoD row without a posting period; the entry's class is admissible for that period's state under the registered matrix and the principal's capability; period transitions occur only through journaled `PeriodControl` entries with the required approvals; `Locked` admits only case-bound restatement classes, case-bound recloses, and reservation releases; the period-state read is a retained point-read witness validated by the substrate's commit-time certifier (first-committer-wins today, SSI when `fgdb-txn` lands) so a transition and a post cannot both commit against stale state; a scenario's declared period rule applies to its scratch replay alone, is stated wherever the scenario is shown, and gives none of its entries a way into the journal; after the latest `Closing` entry of a fiscal year the money on the nominal accounts folds to zero at that known-at; quantities, which have no value, stay and are named (`nominal-zero`). | Generated exhaustive matrix test; conflict oracle over post-vs-close interleavings in both orders under DPOR; reference differential; `fa verify close`; Lean lane for the state machine's reachability. |
| FA-INV-04 | **Registers are folds.** Every native or functional-value register cell, checkpoint, statement row, roll-forward, aging bucket, open-amount cell, lot, and reconciliation state equals the deterministic fold of the visible legs at its coordinate and watermark; a statement definition's mappings partition the leaf accounts it covers (`mapping-partition`); derived structures are never authoritative (inherits FG-INV-18); recomputation from the journal reproduces `fold_digest` bit-for-bit; a mismatch is a correctness defect that discards the derived structure. | `fa verify registers` in CI on every fixture; maintainer crash matrix between delta consumption and watermark publication; reference fold differential; metamorphic suite (rebuild equals maintained). |
| FA-INV-05 | **Evidence closure.** Every committed entry has a registered origin and satisfies the class's registered evidence minimum (`evidence-minimum`); external evidence retains bytes unless an attested by-reference policy downgrades dependent certificates (`external-retained`); supplemental evidence is a new object (`supplemental`); its provenance closure (documents by digest, event, rule version with inputs digest, principal/session, approvals, rate and basis documents, supersession targets) is enumerable and strongly retained for the retention floor; an entry whose origin or evidence references an unknown object is unencodable. | Generated reference checker over Appendix A field rows; retention/GC oracle; `fa explain evidence` conformance; bundle round-trip. |
| FA-INV-06 | **Exactness.** Every amount is an exact fixed-scale integer in a registered unit; every rounding, allocation, FX conversion, and presentation rounding names a registered law; allocations conserve totals exactly; overflow is refused; no float enters any amount path. | Type-level (no float type in `fa-money`); Lean lanes for rounding bounds and allocation conservation; cross-platform determinism harness; property suites. |
| FA-INV-07 | **Bitemporal visibility.** For period-scoped entry selection at `(known_at, effective)`, the creating sequence must lie in the selected known-at prefix and the posting date must satisfy the effective selector, together with the registered branch, lifecycle and migration predicates. Book-scoped controls follow §7.1's known-at control-history and class-applicability rules without a posting date; extract-row selection is distinct from retaining required control/metadata closure; `recorded_at` is only ever the commit stream's assignment; distinct known-at or effective selectors never alias; a known-at view is immutable once its sequence has passed; `AS ORIGINALLY REPORTED` resolves to the first `StatementIssuance` (else the first `Lock`) and `AS REPORTED IN` to a certificate's closure; imported history never double counts with opening balances (`migration-disjoint`). | Reference visibility differential covering Period/Book scopes, control applicability and closure versus extract selection; Lean lane; selector golden corpus; negative fixture for any user-supplied recorded time; migration provenance oracle. |
| FA-INV-08 | **Supersession lineage.** `SUPERSEDES`/`RESOLVES` edges form a DAG over existing targets; every kind has a registered netting law (`net-law`: negation, paired replacement, partial reclassification, or delta); a `Reversal` is the exact side-swap of its target, reverses the target's application effects through an authenticated derived `UNSETTLES` projection (`unsettle`), subject to the exhaustive target-class admissibility table, and an entry is fully reversed at most once by identity (`reversed-once`); a `Replacement` is paired with its reversal in one batch; a pending entry is resolved at most once; a scheduled reversal is cancelled by lineage when its target is superseded; net effects are computable and the originally-posted and currently-stated views agree with the lineage. | Generated reference checker; Lean lane for negation and netting; two-phase resolution model; metamorphic (reverse+replace = replace). |
| FA-INV-09 | **Idempotent intents.** Within one book and principal scope, an idempotency key maps to at most one immutable outcome; retries with identical canonical semantic request bytes return it; differing semantic request bytes are refused; transport-only execution controls are excluded under Appendix B; outcomes are durable before acknowledgement (inherits FG-INV-01). The key-derived immutable `IntentOutcome` is the scoped retry namespace; target-derived Entry identities separately enforce reversal/resolution uniqueness (§4.9). A duplicate outcome is a point conflict, with semantic request equality checked before disclosure. | Retry-storm and lost-response tests under lab; key-conflict negatives; `AlreadyLive`/`IdentitySpent` conformance; outcome-durability crash points. |
| FA-INV-10 | **Authorization before observation; duties segregated.** Capability caveats are enforced before any storage observation (inherits FG-INV-20) or, in the interim posture, by refusal before query construction — never as a result filter; authority is re-evaluated against current policy at commit (`current-policy`), rule-generated effects are authorized after evaluation (`post-evaluation`), ceilings are debited serially (`ceiling`), whole-entry visibility governs scoped reads (`whole-entry`); SoD policy is evaluated at commit for every dangerous class; an approval binds the proposal digest, effects digest, coordinate, and policy epoch of what it approves (`approval-binds-proposal`); a principal cannot approve its own draft's promotion or a case containing its own entries; every external-profile read is logged. | Capability type matrices; SoD negatives for every policy row; approval-digest mismatch negatives; access-log completeness oracle. |
| FA-INV-11 | **Determinism and replay.** Every report, finding, plan, and bundle carries a certificate naming its closure; the same closure reproduces byte-identical canonical output; nondeterministic procedures are seeded and declared; missing or erased closure elements downgrade the completeness grade attributably (inherits FG-INV-19). | Replay CI over every certified artifact; cross-platform digest comparison; erasure-downgrade tests. |
| FA-INV-12 | **Subledger–control reconciliation.** At every committed coordinate the fold of a subledger's detail legs equals its control account's register; external summary feeds must name the detail batch digest they summarize and are refused if the detail does not fold to the summary. | Synchronous kernel check; reference differential; external-feed negatives. |
| FA-INV-13 | **Cross-book and consolidation conservation.** Declared intercompany pairs match under the FX law or carry an explicit difference leg; elimination entries are derived deterministically from matched pairs and the ownership graph; consolidated equity reconciles to the entities' equity plus eliminations and non-controlling interest; book-to-book bridges explain every difference by rule version. | Pair-matching oracle; consolidation replay; bridge completeness test. |
| FA-INV-14 | **Tamper evidence and accumulator continuity.** Each `AccumulatorState` extends the previous (consistency); leaf envelopes bind record kind, coordinate, commit sequence, and within-commit ordinal (`leaf-envelope`); every checkpoint binds a root and a scope-index root the verifier recomputes from the journal prefix, and from body minor 1 a totals-index root recomputed from that prefix and the book key, against which one balance is proved only as a signed claim (`totals-index`); inclusion proofs verify against checkpoints and scope-completeness proofs are sound for their labeled scope (`scope-complete`); public document commitments are recomputable from bytes alone (`public-commitment`); erasure leaves a typed tombstone whose digest the prior proofs still bind; amounts, dates, accounts, and lineage are never in erasure scope. | `fa-verify` as independent oracle; consistency-proof CI across checkpoints; erasure negatives; rollback-detection tests with witnessed checkpoints. |
| FA-INV-15 | **Two-phase and limits.** Pending legs are reserved and the full original pending amounts are removed exactly once at resolution. Posts has one positive balanced sub-vector in Entry.legs with source-ordinal mapping; Voids/Expires has no posting legs and uses the registered ReservationRelease control. Resolution is unique by identity (`sub-vector`, `resolve-once`); reserved availability obeys the §5.4 equations (`availability`); expiry is journaled by sweep under time evidence, never by ambient clock; balance limits are enforced through escrow rights (or, interim, the `LimitCell` reservation of §5.5) and never silently exceeded; `Balancing` legs record the amount actually moved. | Two-phase model under lab with concurrent manual and sweep resolution; escrow conservation inherited from FG-INV-02; limit-breach negatives. |
| FA-INV-16 | **Projections equal payloads.** The derived `Leg` vertices and `HAS_LEG`/`POSTS_TO`/`FOR`/`IN_UNIT` edges of an entry equal its inline legs exactly, are written in the same transaction, and are rebuilt from payloads on recovery; no reader treats a projection as more authoritative than the payload. | Post-commit oracle in sim; recovery rebuild test; projection-drift negatives. |

### Statistical, evidence, and configuration gates (not invariants)

| ID | Qualified claim | Required disclosure/gate |
|---|---|---|
| FA-EVID-01 | Journal-entry-test procedure calibration | population and lookback; per-test parameters; expected flag rate on the clean `fa-gen` scenario; observed rate |
| FA-EVID-02 | Benford conformity | population eligibility rule; digit test; MAD and chi-square with the conformity ranges named; sample size floor |
| FA-EVID-03 | Duplicate and near-duplicate detection | tolerance and similarity thresholds; precision/recall on the labeled corpus |
| FA-EVID-04 | Graph detector performance (layering, kiting, Ponzi motif, shell signature, related-party) | labeled-scenario precision/recall per seed; CGSE policy; complexity witness |
| FA-EVID-05 | Bank-match heuristic confidence | method, features, confidence calibration on confirmed matches; the exact-match rule is not evidence (it is deterministic) |
| FA-CAL-01 | Decision-card threshold tuning | pinned default; tuning principal and engagement; before/after flag rates; fallback |
| FA-CFG-01 | Register watermark-lag capacity model | maintainer throughput model; post rate; predicted versus observed lag; backpressure policy |
| FA-CFG-02 | Expiry-sweep tick capacity | pending population; tick cadence; sweep batch bounds |
| FA-CFG-03 | Retention and durability model | inherits FG-CFG-01 for the book directory; evidence-byte growth model |

## Appendix G — Operation Cost Registry (normative contract)

Each FrankenAccounting operation class maps onto exactly one FrankenGraphDB Appendix G row (its substrate class), and its §17 gate must be derivable from that row's barrier chain. `registries/operation_costs.toml` is the machine-checkable artifact; CI regenerates this projection and byte-compares it. The substrate-class column names the *target protocol* row; today every `write`/`commit` on the embedded handle is one publication (capsule-first, marker-last, two ordered syncs) with no group commit (Appendix H R-GC), and the registry carries a `today` column beside each target row so no gate is derived from a protocol that has not landed.

| Operation class | Substrate class | Substrate transactions | Derived objects minted (FrankenAccounting) | External authorities | Notes |
|---|---|---|---|---|---|
| Balance read at watermark | `SnapshotQuery` | 0 | 0 | none | register cell + bounded tail fold |
| Certified report (TB, statement) | `SnapshotQuery` (reads) + 0 writes | 0 | 1 `Certificate` (persisted lazily on request) | none | pure over registers and tail |
| Single-entry post | Autocommit write, fused arm | 1 | 1 `Entry` + *n* `Leg` + edges + `ExternalId`s + 1 `IntentOutcome` | none; a rate lookup is a *document* already in the book, never a synchronous call | group-commit amortized |
| Portable single-entry plan and confirmed commit (R-POST-PLAN) | Full posting preparation, aborted; revalidated preparation and one commit | 0 for planning; 1 for commit, with no additional publication | admitted posting census + 1 immutable graph `Certificate` containing the bounded plan bytes + 1 `CITES` edge | none | same-basis native effects comparison; certificate retention extends the same transaction; no shared mutable object; durable `IntentOutcome` remains a separate unimplemented contract |
| Batch post (*N* entries) | Autocommit write, fused arm (one `WriteBatch`) | 1 | *N* Entry/Leg censuses + one outcome per keyed intent + any separately keyed batch outcome + one retained EffectManifest per approved effect set | none | bounded by `max_batch_entries` |

| Admitted durable refusal | Authorized refusal publication | 1 when published | 1 immutable `IntentOutcome` | none | refusal registry classifies which failures can be durable (§5.9) |
| Release-only resolution | Same bounded resolution publication | 1 | 1 `Resolution` + 0 `Leg` projections + outcome/lineage effects | none | full original pending decrement; no posted increment (§5.4) |

| Effect-manifest closure | Canonical ordered manifest retained before its approvals | 1 additional pre-approval publication if separately persisted; 0 extra if canonically embedded in the existing plan publication | 1 manifest per effect set; O(N) bounded ProposalRefs plus target/authorization references; bytes charged to plan/approval closure | none | never multiply the full manifest per member unless those duplicated bytes are charged; persist/embedding choice is a schema row |
| Draft promotion (*N* planned intents) | Autocommit write, fused arm | 1 | batch census + `DraftSet` transition | none | intent replay with revalidation |
| Period transition | Autocommit write, fused arm | 1 | 1 `PeriodControl` entry | none | SSI witness for racing posts |
| Close run (execute) | sequence of batch posts + transitions | *k* (task count + 1) | per task | none | rehearsal is reads over a draft/scratch book |
| Restatement case post | Batch post | 1 — the case's entries and its `Posted` `LifecycleTransition` are one `write_ordered` transaction, so a crash leaves either nothing or everything | case entries + diff `Certificate` | none | dual-control approvals are prior transactions |
| Register maintenance flush | Autocommit write, fused arm (maintenance class) | 1 per flush tick | touched `Register` cells; periodic `RegisterCheckpoint` | none | off the posting path; amortized |
| Accumulator checkpoint | Autocommit write, fused arm | 1 per cadence | 1 `AccumulatorState` + 1 `TransparencyCheckpoint` | witnesses episodic, never synchronous | peaks derived in commit order |
| Expiry sweep tick | Autocommit write, fused arm | 1 per tick | `Resolution(Expires)` entries | time evidence (substrate's profiled observation) | bounded batch per tick |
| Bundle production | reads | 0 | 1 `Bundle` object (optional persist) | none | deterministic |
| External-profile read (Auditor/Regulator/Investigator/Production) | `SnapshotQuery` + 1 maintenance publication | 1 (the `AccessEvent`, committed before the first protected byte streams; batched per request) | 1 `AccessEvent` | none | internal profiles stay at 0 |
| Ceiling-bearing post | Autocommit write, fused arm | 1 (same transaction) | single-entry census + `UsageCell` CAS | none | the second registered hot-object exception (§14.2) |
| Bulk migration (*M* lines) | substrate bulk protocol (staged chunks, one finalizing transaction) | 1 + chunk staging | `Migration` entries; opening attestation | none | gap-free chunk manifests |

Laws: **derivability** (every §17 gate names its class and counting unit and is consistent with the substrate row's barrier floor); **same-change update** (any change adding a substrate transaction, a synchronous external interaction, or a per-entry derived object updates the registry in the same change); **no hot object on the write path** (a class may not add a shared mutable object — register, accumulator peak, counter — to the posting transaction; the registry's "derived objects" column is checked against the write-path code by the topology gate; the interim `LimitCell` of §5.5 and ceiling-bearing `UsageCell` of §14.2 are the two registered, scoped exceptions, each with its retirement condition recorded).

## Appendix H — Foundation Dependency Ledger (status 2026-10-10)

`registries/foundation_dependencies.toml` copies this table row for row, and fa-registry's tests fail when the two differ or when a `franken-stack.lock` revision drifts from a workspace `Cargo.toml` pin (fa-37f). Current adopted pins and their scopes live in `franken-stack.lock`; each capability row below must be verified against its pinned foundation before use. A foundation's presence does not imply every planned capability is live.

| Row | Foundation capability | Status 2026-10-10 | FrankenAccounting interim posture | Switch-over rule |
|---|---|---|---|---|
| R-ICC | FrankenMarkdown `pdfa::compact_srgb_icc` at the exact `franken-stack.lock` revision | Complete compact RGB output profile integrated; native and external client qualification required at landing | Fixed color-profile data only, with gamma-2.2 approximation named explicitly; no accounting or layout inputs enter the builder and full Markdown rendering remains open in `fa-cet` | Re-pin only with profile identity, tag bounds, dependency closure, PDF/A and independent client checks |
| R-FONT | FrankenMarkdown `fmd-font` at the exact `franken-stack.lock` revision | Bundled TrueType font programs and integer metrics integrated in statement PDFs; native and external qualification required at landing | Accounting IR, amounts, timestamps and footings remain owned here; full Markdown-engine adoption remains open in `fa-cet` | Re-pin only with font, dependency-closure, external PDF/A and deterministic-render checks |
| R-RATIONAL | FrankenSymPy `fsym-bigint`, `fsym-rational`, `fsym-budget` at the exact `franken-stack.lock` revision | `fa-money` uses public upstream revision `9fd3a317` for metered arbitrary-size rates and exact conversion intermediates | Fixed-scale `i128` amounts and accounting rounding/FX laws remain owned here; `fgdb-bigint` and the reference engine remain independent oracles | Re-pin only with arithmetic, codec, resource-refusal and dependency-closure gates; no symbolic-engine adoption implied |
| R-API | `fgdb::Database` embedded API: `WriteBatch`, `WriteTxn` (`begin`, point reads, `write_ordered`, `refresh_snapshot`, `commit`), `Database::query`, `execute_certified`, `edges_by_relation_at`, `replay`, `read_session`, `subscribe_native`, `delta_since`/`ensure_delta_window`, `open_memory`, `bulk_load` | Live (single-writer handle) | the legacy `execute_gql*`/`BoundPlan` path is never called | — |
| R-ST | Chronicle system time, `FOR SYSTEM_TIME AS OF SEQ`, retention | Live | — | retention policy per book |
| R-SSI | Full Graph-SSI (`fgdb-txn`) | Planned ("deliberately not SSI" today; pinned WriteTxn already has point/scan witnesses and admitted bounded single-vertex predicate-selection prefixes) | bounded optimistic `WriteTxn` with first-committer-wins over point-read witnesses for dependencies they cover; mutating aggregate-derived plans additionally require §5.10's atomic basis guard. Point-only ordinary posts gain no scan witness or shared hot object. Guard activation requires pinned-foundation conformance and both-order tests; conservative invalidation can require retry or quiescence under the existing soft-close workflow | adopt SSI; the conflict oracle is unchanged |
| R-CAT | Graph catalog (`CREATE GRAPH`) | Absent | label-partitioned regions with `_graph` property | migrate to named graphs with a differential run |
| R-VT | `ValidTimeContract`, slices, `FOR VALID_TIME`, temporal non-overlap | Planned (normative) | `effective_date` and effectivity bounds as indexed properties; `fa-time` interval algebra in the kernel; pinned point/scan witnesses where they cover the dependency, with §5.10's atomic basis guard for aggregate-derived mutations; no index-range witnesses | shadow-build/validate/activate with the full §16 temporal suite on both representations |
| R-ESC | Escrow domains (balance limits without hot locks) | Planned | per-limited-account `LimitCell` reservation cells updated by CAS (§5.5, §0.4 decision 7) | registered decision row; abort-rate gate reported in both |
| R-REG | Ripple materialized views | Planned | `fa-registers` maintainer actor over `delta_since` (pull-only; `ensure_delta_window` on open; rebuild from the last `RegisterCheckpoint` on `DeltaCursorRetired`; woken by `fad` after each commit) with checkpoints and tail folds | replace the maintainer body; readers unchanged |
| R-SUB | `subscribe_native` / `SUBSCRIBE TO` | Live, in-process only, no durable resume, requires an unrestricted-scope capability | used for incremental findings and live triage post-1.0 once scoped capabilities and durable resume land | — |
| R-BR | Branch fork/merge, `DIFF` family | Read selectors live; fork/merge planned | drafts as intent logs (promotion = replay = merge-ladder rung 1); scenarios as scratch-book replay via `open_memory`; a `Migration` chunk carries no `settles` (legacy applications inside a `MigrationRun` are refused `SETTLE_SHAPE`; each legacy open item is imported net of its legacy applications, §8.6) | drafts gain optional branch materialization; scenarios become forks; promotion stays intent replay; legacy applications inside a `FullDetail` run return on a staged branch (or fa-omi's staged applications) whose open amounts are proven equal to the fold |
| R-IDX | Beacon durable property/range indexes; FTS/HNSW | In-memory property *equality* index per published snapshot only; no durable, range, or commit-maintained index; no range witnesses; FTS/HNSW per-call | accelerators only, never semantics; the posting transaction never scans (§7.8) | — |
| R-PRISM | `CALL fnx.*` over `SnapshotGraphView` | Live subset | direct `fnx` over Lantern projections where the subset lacks an algorithm | — |
| R-WARDEN | Macaroon caveats compiled to planner predicates; redaction; audit pipeline | Types live; compilation in progress; audit pipeline planned | caveats evaluated by Steward before query construction (refusal, never result filtering); FrankenAccounting access log; redaction by document-class storage separation | adopt compiled caveats and substrate redaction; FA-INV-10 clause text updated by registered decision |
| R-CERT | `execute_certified` → `NativeResultCertificate`, `replay`, `ReplayManifest` grades | Live for native reads including `fnx` procedure evidence; not for writes or subscriptions | FrankenAccounting `Certificate.inputs` embeds every `NativeResultCertificate` and replay calls `Database::replay` per input (§13.6) | — |
| R-POST-PLAN | `WriteTxn::staged_effect_digest` and application certificate object retention | Native staged effects digest is live; the embedded API exposes no generic application object storage or portable write-witness export | rehearse through the posting kernel and abort; authenticate the portable plan with a book-scoped key; require the same basis and repeat all laws and native effects at commit; atomically retain a graph `Certificate` and entry `CITES` edge. Public digests are locators; `Entry.plan_certificate` stays absent. Existing approvals are required before planning | adopt native certificate object references only when public staging and retaining-reference APIs exist; adopt witness-based rebasing only with a verified portable witness closure; preserve already retained graph certificates |
| R-MMR | §5.8 accumulator, transparency checkpoints, witness policies, verifier SDK | Planned | journal-level accumulator and checkpoints (permanent design) | cross-anchor `AccumulatorState` into the substrate MMR; two independent chains |
| R-SIGN | Ed25519 (RFC 8032) key derivation and signing in `fgdb-crypto` | Absent | in-house signer in `fa-notary` (`sign`): constant-time by construction (fixed-base table, mask-select behind an optimization barrier, no secret-dependent branch or index), timed per host by a dudect harness (statistical evidence per run, fa-cs80); `fa-verify` keeps its own independent verifier | when `fgdb-crypto` ships Ed25519 at a pinned revision, sign through it and remove the in-house signer (requested: frankengraphdb#3) |
| R-VM | `fgdb-udf-vm` deterministic bytecode | Planned | Canon IR interpreter under stripped `Cx`; IR frozen | compile IR to VM; differential on every golden corpus |
| R-BULK | Bulk-load protocol with durable chunk manifests and a load registry (substrate §7.5) | A bounded, chunked, resumable online loader (`bulk_load`, `BulkLoadPolicy`, `BulkLoadCheckpoint`; caller-managed continuation) is live; the manifest/registry protocol is planned | `MigrationRun` carries FrankenAccounting-level chunk manifests and resume over the live loader | adopt substrate manifests |
| R-EXP | `ExpiryContract` / epoch advance | Planned | FrankenAccounting expiry sweep control entries under time evidence | adopt the contract for pending-entry visibility; sweep remains for resolutions |
| R-CLI | `fgdb` robot-mode conventions (`--robot` first, `event`-discriminated NDJSON, `robot schema`, exit codes 0/2/3/4/5) | Live (`doctor`/`--json` are the substrate's W10 target) | matched by `fa`; `fa`'s dictionary is a strict superset | — |
| R-SRV | `fgdbd` server posture, FGP | Live (bounded) | not used in 1.0; `fad` is embedded + local RPC + MCP | post-1.0 networked posture |
| R-LAB | `fgdb-sim`, lab VFS, crash matrices | Live for bounded scenarios | `fa-sim` extends | — |
| R-HLC | Wall-clock/HLC instant on `CommitMarker` | Planned (`commit_hlc` carries the sequence number) | journaled `TimeEvidence` ticks (§7.1a); `AS KNOWN AT <instant>` resolves through ticks and certificates record the bracketing ticks | substrate HLC becomes primary; ticks remain as corroboration |
| R-CON | Key/existence/cardinality/check constraints (`fgdb-constraints`, `fgdb-secure-view`) | Planned | identity-derived `vid`s (§4.9) make duplicates point conflicts; required dimensions and leaf-only are kernel checks | constraints become a redundant guard, never a replacement |
| R-SYM | Durable label/property/relation catalog | Absent (host-interned ids; host supplies `GraphSymbolResolver`) | `registries/symbols.toml` frozen at G0, journaled at book creation, checked by `fa doctor` | adopt the substrate catalog with a differential run |
| R-GC | Group commit on the embedded handle | Planned (one publication, two syncs, per `write`/`commit`) | intent-level batching (`PostBatch`, draft promotion); §17's unbatched rate reported, not gated | derive the fused-arm gates from the registry row |
| R-ERASE | `ErasureCutSpec`, typed tombstones, crypto-erasure with GC cooperation | Planned | `ErasureCut` is a feature-flagged absence refused with this row cited | enable the intent; FA-INV-14 erasure clauses go live |
| R-RED | Redaction contracts with proofs (substrate §12.6) | Planned | privileged bytes in a separate `PrivilegedDocument` class gated by the `privileged` caveat before query construction | adopt substrate redaction proofs |
| R-KEY | `fgdb-keymgr` key lifecycle and rotation | Planned | the three-line 0600 `DatabaseKeys` file managed by `fad`; rotation is a registered absence | adopt the lifecycle |
| R-MCP | fastmcp-rust `=0.12.0` at upstream Git revision `486efea3` (`fastmcp-core`, `-protocol`, `-transport`, `-server`, `-client`, `-derive`, `-console`), `[patch.crates-io] asupersync` to the workspace revision | Linked by `fa-mcp` (fa-xex): dual-era stdio server, tools and resources over the verb registry; one `asupersync` package id in the graph | the `fa-mcp` posture only: transitive `serde`/`serde_json` (every `fastmcp-*`), `chrono` (`fastmcp-server`), `time` (`fastmcp-console` → `rich_rust`; asupersync `tls` → `x509-parser`/`asn1-rs`), `ring` (`fastmcp-protocol` jose; `rustls`), `cap-std`/`cap-fs-ext` (`fastmcp-server`), `num-rational`/`num-bigint` (`rich_rust`, `der-parser`) are confined by `deny.toml` wrapper rows; `fad serve --mcp stdio` launches `fa-mcp` bound to the daemon's book | in-process MCP hosting inside `fad` (eliminating child-process hop) and parity comparison of generated input schemas, not names only |

---

*Fin. The books the 2030s deserve — immutable, bitemporal, evidenced, exact, provable, and operable by machines — built from parts the 2020s already proved: ours.*
