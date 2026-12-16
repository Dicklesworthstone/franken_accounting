# Tracing as Code: Reproducible Constructive-Trust Tracing and Ponzi-Flow Detection on a Temporal Money Graph

- **Report-ID:** `FA-RPT-03`
- **Plan-Ref:** `COMPREHENSIVE_PLAN_FOR_THE_DESIGN_OF_FRANKENACCOUNTING.md` §16.10 (report 3 of 4)
- **Owning-Bead:** `fa-rdid` (Gate `G4-04`)
- **Publication-Status:** `PRE-RELEASE RESEARCH DRAFT` — narrower research draft bound to the exact repository source and artifact cuts below; not authorized for public submission or 1.0 release publication.
- **Foundation-Cut:** `frankengraphdb@1f854205dae212914a8a41ef53053b8b4d8e201a`, `asupersync@78b64636e99fea4ea2d868096576021dd3b8e519`, `franken_networkx@9d710b1c33e99412c94de7fa4de2f7ce4954110f`, `fastmcp-rust@1fd4b6c4f874ae05b8d34ecb5a334fe22d28dad6`, `frankensympy@9fd3a317ab1ca9225559e130a4ef7bd907fbe3be`, `franken_markdown@7d0472b240372922384b9e19765f5c785d78ae3a` (`registries/foundation_dependencies.toml`).

---

## 1. Scope & Implemented Semantics

FrankenAccounting models accounts, entities, parties, instruments, documents, periods, and findings as vertices in an immutable REA property graph over FrankenGraphDB, executing forensic tracing and anomaly procedures inside the `fa-lantern` crate under a capability-stripped `Cx` with zero clock, entropy, network, or filesystem authority (`crates/fa-lantern/src/lib.rs`, `FA-INV-16`). Seventy-one procedures are cataloged in `registries/procedures.toml`, spanning constructive-trust tracing (`crates/fa-lantern/src/trace.rs`), temporal kiting cycles (`crates/fa-lantern/src/kiting.rs`), graph round-trips and structuring (`crates/fa-lantern/src/graph.rs`), min-plus liquidity solvency screening (`crates/fa-lantern/src/solvency.rs`), journal-entry testing (`crates/fa-lantern/src/jet.rs`), duplicate detection (`crates/fa-lantern/src/duplicates.rs`), cutoff boundary analysis (`crates/fa-lantern/src/cutoff.rs`), sequence and digit tests (`crates/fa-lantern/src/numbers.rs`, `crates/fa-lantern/src/digits.rs`), and conformal calibration (`crates/fa-lantern/src/conformal.rs`).

Constructive-trust tracing implements five registered tracing laws in `registries/tracing_laws.toml` — Lowest Intermediate Balance Rule (`LIBR`), First-In First-Out (`Clayton's Rule`), Last-In First-Out (`LIFO`), Pro-Rata Sharing (`Cunningham v. Brown`), and Court-Ordered Restitution Schedule — with explicit ordering policies (`StatementOrdinal`, `ValueDate`, `WithdrawalsFirst`, `DepositsFirst`) and explicit redeposit rules (`Never`, `OnEvidence`). Graph algorithms execute over `franken_networkx` (`fnx-classes`, single resolved package ID verified by `scripts/doctrine_check.sh`) with CGSE determinism witnesses (`crates/fa-lantern/src/witness.rs`) so rankings replay deterministically from a fixed journal snapshot. Party-scoped legal holds and investigator workpapers bind party aliases, cited entries, matched bank lines, manifests, and retained documents without widening across unrelated parties (`crates/fa-journal/src/legal_hold/party_scope.rs`, `crates/fa-cli/tests/document/party_hold.rs`).

## 2. Verification & Independent Oracle Method

Forensic detectors and tracing procedures deliberately separate deterministic accounting/graph computation from statistical calibration:

- **Synthetic labeled corpus calibration (`statistical` class, `FA-ART-CAL-01`, `FA-INV-16`):** `FA-ART-CAL-01` (`evidence/calibration/lantern_corpus_v1.toml`) evaluates 12 labeled Lantern procedures (`cutoff.period_boundary`, `duplicates.same_same_different`, `duplicates.same_same_same`, `graph.round_trips`, `graph.structuring`, `jet.period_end_timing`, `jet.post_closing`, `jet.round_amounts`, `jet.self_approved`, `jet.thin_descriptions`, `jet.weekend`, `numbers.sequence_gaps`) over seeds `1..=30` of every `fa-gen` scenario (`210` corpora). Each procedure's confusion tuple `(TP, FP, FN, TN)` is recomputed on every run of `calibration_tests::labeled_procedures_measure_what_the_calibration_registry_pins` against the clean-retailer control (`0` false positives across `1,200` true negatives per procedure on the synthetic generator).
- **Exact-arithmetic tracing and legal-hold differentials (`differential` / `invariant` class, `FA-INV-06`, `FA-INV-16`):** Constructive-trust traces run over exact fixed-scale `i128` amounts (`FA-INV-06`) and replay deterministically from retained snapshots and parameters (`crates/fa-lantern/src/snapshot.rs`). Party-scoped legal-hold closure verifies both exact bank-match citation inclusion and strict exclusion of unrelated parties (`crates/fa-cli/tests/document/party_hold.rs`, `crates/fa-cli/tests/cli/reader_cards.rs`).
- **Public-record forensic case studies (`crates/fa-oracles/src/cases/mod.rs`):** End-to-end public-record case studies (WorldCom, Enron, Lehman, Madoff/BLMIS, SunPower, and companion exhibits under `fa-yugf` / `V39`) remain scoped outside core 1.0 release blocking; public BLMIS scripts (`scripts/blmis_replay.py`, `scripts/blmis_magnify_replay.py`, `scripts/forensic_case_run.py`) explicitly distinguish published trustee computations and statement reproductions from independent legal credit determinations.

## 3. Claim-to-Evidence Ledger

| Claim ID | Statement | Claim Class | Status | Evidence ID | Artifact Manifest BLAKE3 | Artifact Git Commit | Source Paths |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `TC-C01` | Twelve labeled Lantern procedures achieve exact recorded confusion matrices across 210 synthetic `fa-gen` corpora (`seeds 1..=30`) | `statistical` | `live` | `FA-ART-CAL-01`, `FA-INV-16` | `8554ba911b287c899de2d5f4d74844841b6af668384004dba4a778667d8d80dd` | `c0f0907ee3507aa941ca96dfc6e7e3a9022cbd44` | `evidence/calibration/lantern_corpus_v1.toml`, `registries/procedures.toml`, `crates/fa-lantern/src/lib.rs` |
| `TC-C02` | Five constructive-trust tracing laws and exact `i128` arithmetic execute deterministically under a stripped `Cx` without floats | `invariant` | `live` | `FA-INV-06`, `FA-INV-16` | `unresolved` | `unresolved` | `registries/tracing_laws.toml`, `crates/fa-lantern/src/trace.rs`, `crates/fa-lantern/src/witness.rs` |
| `TC-C03` | Party-scoped legal holds resolve matched bank statements, manifests, and line documents without widening into unrelated parties | `differential` | `live` | `FA-INV-05`, `FA-INV-10` | `unresolved` | `unresolved` | `crates/fa-journal/src/legal_hold/party_scope.rs`, `crates/fa-cli/tests/document/party_hold.rs`, `crates/fa-cli/tests/cli/reader_cards.rs` |
| `TC-C04` | Min-plus liquidity solvency screen computes cash-flow liquidity envelopes from journaled maturities and balances | `differential` | `live` | `FA-INV-06`, `FA-INV-16` | `unresolved` | `unresolved` | `crates/fa-lantern/src/solvency.rs`, `registries/procedures.toml` |
| `TC-C05` | Public-record forensic case-study suite (`W/E/L/M/X/C`, `fa-yugf`) as end-to-end external validation | `fixture` | `unresolved` | `FA-INV-16` | `unresolved` | `unresolved` | `crates/fa-oracles/src/cases/mod.rs`, `docs/FORENSIC_CASE_STUDIES_PLAN.md` |
| `TC-C06` | Stated-scale 1M/20M-edge graph trace latency SLOs (`FA-BENCH-*`) | `benchmark` | `unactivated` | `FA-BENCH-12`, `FA-BENCH-13` | `unresolved` | `unresolved` | `registries/slo.toml`, `registries/operation_costs.toml` |

## 4. Exact Bounds, External-Oracle Divergences, & Trust Assumptions

- **Exact Bounds & Work Accounting (`registries/limits.toml`, `scripts/doctrine_check.sh`):** All 523 metered production files obey metered substrate scan checks (`metered-substrate-scans` in `scripts/doctrine_check.sh`), preventing unbounded graph walks from escaping work or cancellation accounting (`&Cx`). Single `fnx-classes` package resolution prevents divergent graph algorithm semantics across postures.
- **Synthetic vs. Real-World Divergence (`FA-ART-CAL-01`, `FA-INV-16`):** The `0` false-positive rate in `FA-ART-CAL-01` reflects the clean synthetic `fa-gen` retailer corpus across 12 procedures; real-world corporate ledgers exhibit legitimate unusual entries, year-end reclassifications, and noisy memos where statistical detectors produce non-zero false positives and false negatives. Calibration metrics are strictly `statistical` evidence and are never promoted to `invariant` or `proof` class.
- **Trust Assumptions (`registries/threat_model.toml`):** Tracing and forensic detectors consume committed journal legs, bank-import artifacts, and party links as recorded in the book; an omitted off-book bank account or unrecorded cash transfer cannot be discovered solely from an incomplete ledger graph. Under `FA-THR-01` and `TB-05`, witnessed roots confirm that a finding was computed over an authentic committed prefix, not that the underlying external bank records are complete.

## 5. Cost Registry & Unmeasured Workloads

All 20 rows in `registries/slo.toml` (including graph trace, kiting, and forensic scan SLOs) remain `activated = false`. Large-graph (`1M`–`20M` edges) tracing latencies and memory footprints are **not measured** on this cut and remain unactivated pending stated-scale benchmark qualification (`fa-0hs4.6`, `fa-r8zg.14`).

## 6. Known Failures & Negative Evidence

Concrete historical defects logged in `docs/NEGATIVE_EVIDENCE.md`:

- **2026-11-09 (`retained procedure readers lost calibration and export coordinates`):** Retained forensic finding exports dropped calibration and coordinate metadata until replay schemas bound both explicitly.
- **2026-11-07 (`lapping searches escaped work and cancellation accounting`):** Early lapping graph traversal bypassed metered work accounting and `&Cx` cancellation checks until metered scan guards were enforced across production files.
- **2026-11-07 (`unversioned lapping arithmetic broke saved v2 replay` & `layering hop order and historical registry replay`):** Subtle ordering and arithmetic changes broke replay of previously retained forensic findings until explicit versioned parameters and canonical hop ordering were bound into retained artifacts.
- **2026-11-07 (`lookback window narrowing and retained-parameter error class`):** Lookback parameter narrowing raised mismatched refusal classes until explicit validation was enforced.
- **2026-12-16 (`fa-newk`, `crates/fa-journal/src/legal_hold/party_scope.rs`):** Party-scoped legal holds initially missed confirmed `BankMatch` statements and manifests because `BankMatch` emits `CITES` edges to `entry_vid` rather than `leg_vid`; fixed in `ec5748dd` / `d441b6c2` with live end-to-end positive and non-widening negative coverage.

## 7. Explicit Non-Claims & Publication Boundaries

- **Statistical detector flags are not accusations or invariants:** Every Lantern anomaly score is `statistical` evidence (`FA-INV-16`), never an `invariant`, legal accusation, or determination of fraud or intent; human investigators and counsel interpret findings against primary records.
- **The solvency screen is not fair value:** The min-plus liquidity envelope (`crates/fa-lantern/src/solvency.rs`) screens contractual cash-flow timing and recorded balances; it is **not** a fair-value asset valuation, balance-sheet appraisal, or legal bankruptcy/insolvency opinion under 11 U.S.C. § 101(32) or state fraudulent-transfer statutes.
- **Detection via witnessed roots is not prevention or accounting truth:** Witnessed cryptographic roots bind the inputs and outputs of a trace computation; they neither prevent improper disbursements nor establish legal ownership or economic truth.
- **No inference from older artifact cuts to current runtime:** `FA-ART-CAL-01` binds commit `c0f0907ee3507aa941ca96dfc6e7e3a9022cbd44`; current `HEAD` runtime verification requires an exact-tree gate run.
- **Drafting closes nothing & no public release authorization:** Open forensic case studies (`fa-yugf`), unactivated SLOs, and pending G4 release gates remain unresolved; no public submission or 1.0 release is authorized.
