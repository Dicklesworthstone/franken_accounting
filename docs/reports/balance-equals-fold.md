# Balance = Fold: Certified Registers Over a Content-Addressed Journal

- **Report-ID:** `FA-RPT-02`
- **Plan-Ref:** `COMPREHENSIVE_PLAN_FOR_THE_DESIGN_OF_FRANKENACCOUNTING.md` §16.10 (report 2 of 4)
- **Owning-Bead:** `fa-rdid` (Gate `G4-04`)
- **Publication-Status:** `PRE-RELEASE RESEARCH DRAFT` — narrower research draft bound to the exact repository source and artifact cuts below; not authorized for public submission or 1.0 release publication.
- **Foundation-Cut:** `frankengraphdb@7979fa5f07b8fb5be8ca2be579e0fb5076ff40e7`, `asupersync@df38967b85ea4fc85987340254de8745431efe3f`, `franken_networkx@9d710b1c33e99412c94de7fa4de2f7ce4954110f`, `fastmcp-rust@486efea3d89f39201d4ae42b155ee5a6b52a40b7`, `frankensympy@9fd3a317ab1ca9225559e130a4ef7bd907fbe3be`, `franken_markdown@7d0472b240372922384b9e19765f5c785d78ae3a` (`registries/foundation_dependencies.toml`).

---

## 1. Scope & Implemented Semantics

FrankenAccounting eliminates mutable balance rows as authoritative state (`FA-INV-01`, `FA-INV-04`, `FA-INV-06`). Every trial balance, general-ledger register, aging schedule, roll-forward, cash-flow schedule, lot valuation, and financial statement is defined as a deterministic fold over the immutable journal at a fixed `(book, branch, known_at, effective)` coordinate (`crates/fa-registers/src/lib.rs`, `crates/fa-money/src/lib.rs`, `crates/fa-notary/src/report.rs`). Materialized register projections advance incrementally via Chronicle `delta_since` cursors (`crates/fa-journal/src/projections.rs`, `crates/fa-journal/src/register_capacity.rs`) and are disposable caches: recovery discards and rebuilds them from the journal, and `fa verify registers` checks exact equality against a fresh fold (`FA-INV-04`).

Monetary arithmetic operates exclusively over exact fixed-scale integers `Amount { unit, mantissa: i128 }` with zero IEEE-754 floating-point tokens in any amount crate (`scripts/doctrine_check.sh`, `FA-INV-06`). Every rounding operation names one of the 9 registered laws in `registries/rounding_laws.toml` (`HalfUp`, `HalfDown`, `HalfEven`, `HalfAwayFromZero`, `HalfTowardZero`, `Ceiling`, `Floor`, `TowardZero`, `AwayFromZero`), every allocation names one of the 6 registered laws in `registries/allocation_laws.toml` (`LargestRemainder`, `ProRataResidualToNamed`, `Waterfall`, `Tiered`, `EqualSplitResidualFirst`, `ByUnitsThenValue`), and every currency conversion names one of the 11 registered laws in `registries/fx_laws.toml`.

Certified outputs bind their exact inputs, registry epoch digest, and coordinate into content-addressed certificates (`crates/fa-notary/src/checkpoint.rs`, `crates/fa-notary/src/bundle.rs`, `crates/fa-notary/src/scenario_package.rs`, `FA-INV-11`, `FA-INV-14`). Outsiders verify exported bundles, Ed25519 checkpoint signatures, Merkle inclusion and prefix completeness, 4 KiB document chunks, and recomputed balances offline using the `std`-only `fa-verify` crate (`crates/fa-verify/src/lib.rs`, `crates/fa-verify/src/balance.rs`, `crates/fa-verify/src/bundle.rs`, `crates/fa-verify/src/ed25519.rs`, `crates/fa-verify/src/blake3.rs`), which declares zero third-party dependencies in `crates/fa-verify/Cargo.toml`.

## 2. Verification & Independent Oracle Method

- **Constructive algebraic and rounding theorem proofs (`proof` class, `FA-ART-LEAN-01`, `FA-INV-06`):** `formal/lean/FrankenAccounting/Amount.lean` (`FA-PROOF-01`), `formal/lean/FrankenAccounting/RoundingLaws.lean` (`FA-PROOF-02`), and `formal/lean/FrankenAccounting/Allocation.lean` (`FA-PROOF-03`) establish 22 constructive Lean 4.12.0 theorems (included in the 42 theorems of `FA-ART-LEAN-01`) with zero `sorry` and zero `Classical.choice`: exact `Amount` abelian group laws and checked-addition commutativity/exactness, Euclidean half-ULP bounds for all 5 half-family rounding laws and strict directed-ULP bounds for all 4 directed laws generated directly from `registries/rounding_laws.toml`, and list-based `LargestRemainder` total conservation plus per-share within-one-unit bounds.
- **Genesis lab-vs-live equivalence and crash recovery (`bounded_model` / differential, `FA-ART-LAB-04`, `FA-INV-01`, `FA-INV-04`, `FA-INV-11`):** `FA-ART-LAB-04` runs the full Genesis slice (`GEN-01`..`GEN-11`) across 32 deterministic lab seeds over a fault VFS and 4 live production-runtime seeds over the host filesystem with real process restarts (`36` runs total). Every live seed matches its corresponding lab seed byte-for-byte in journal head, trial balance bytes, certificate bytes, and March fold after crash and reopen.
- **Offline outsider verification and external plaintext oracles (`differential`, `FA-INV-04`, `FA-INV-11`, `FA-INV-14`):** `crates/fa-verify` independently recomputes balance folds, Merkle proofs, and counterfactual scenario diffs (`crates/fa-verify/tests/scenario_report.rs`) without opening the source book or linking any substrate crate. `scripts/plaintext_oracle.py` validates untouched native GL CSV/Beancount/hledger exports against real `bean-check`, `bean-query`, and `hledger` executables when installed (`UNRUN` if unavailable).

## 3. Claim-to-Evidence Ledger

| Claim ID | Statement | Claim Class | Status | Evidence ID | Artifact Manifest BLAKE3 | Artifact Git Commit | Source Paths |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `BF-C01` | Exact `Amount` satisfies abelian group laws and checked addition is commutative and exact when defined | `proof` | `live` | `FA-ART-LEAN-01`, `FA-PROOF-01`, `FA-INV-06` | `71fb06a17fa2b1d3273cc95ba070d5a6ddfa23774bd2b80ae1c72acd2a176a3e` | `f2223c9eef5b25b842f52325400e23567d031600` | `formal/lean/FrankenAccounting/Amount.lean`, `crates/fa-money/src/lib.rs` |
| `BF-C02` | All 9 rounding laws in `registries/rounding_laws.toml` satisfy their exact Euclidean half-ULP or directed-ULP error bounds | `proof` | `live` | `FA-ART-LEAN-01`, `FA-PROOF-02`, `FA-INV-06` | `71fb06a17fa2b1d3273cc95ba070d5a6ddfa23774bd2b80ae1c72acd2a176a3e` | `f2223c9eef5b25b842f52325400e23567d031600` | `formal/lean/FrankenAccounting/RoundingLaws.lean`, `registries/rounding_laws.toml` |
| `BF-C03` | List-based `LargestRemainder` allocation conserves total exactly and keeps every share within one unit of exact | `proof` | `live` | `FA-ART-LEAN-01`, `FA-PROOF-03`, `FA-INV-06` | `71fb06a17fa2b1d3273cc95ba070d5a6ddfa23774bd2b80ae1c72acd2a176a3e` | `f2223c9eef5b25b842f52325400e23567d031600` | `formal/lean/FrankenAccounting/Allocation.lean`, `registries/allocation_laws.toml` |
| `BF-C04` | Genesis book creation, posting, refusal checks, register folding, trial balance certification, and crash replay match byte-for-byte across 32 lab seeds and 4 live runs | `bounded_model` | `live` | `FA-ART-LAB-04`, `FA-INV-01`, `FA-INV-04`, `FA-INV-11` | `2316e6249d2d1ed6a0348fb47f1e3754d4edc4942ed21ea2ee08890654d55bf2` | `c740c985748671db80989b195dcea8f2dedfe8b7` | `evidence/lab_campaign/genesis_lab_and_live.toml`, `crates/fa-registers/src/lib.rs` |
| `BF-C05` | `crates/fa-verify` is `std`-only and verifies offline balances, checkpoints, and scenario diffs without opening the book | `invariant` | `live` | `FA-INV-14`, `FA-THR-01` | `unresolved` | `unresolved` | `crates/fa-verify/Cargo.toml`, `crates/fa-verify/src/balance.rs`, `crates/fa-verify/tests/scenario_report.rs` |
| `BF-C06` | Universal report/finding/bundle byte-for-byte replay including erased-closure downgrade (`FA-INV-11.report-replay`) | `invariant` | `dormant` | `FA-INV-11` | `unresolved` | `unresolved` | `registries/invariants.toml`, `crates/fa-notary/src/report.rs` |
| `BF-C07` | Distinct-builder reproducible release artifacts, verified Linux static linkage, and offline air-gapped golden installation (`G4-05`) | `fixture` | `unresolved` | `FA-INV-14` | `unresolved` | `unresolved` | `scripts/check_reproducible_verify.sh`, `.dsr/repos.yaml` |
| `BF-C08` | Stated-scale register fold and cold CLI throughput/latency SLOs (`FA-BENCH-01`..`FA-BENCH-20`) | `benchmark` | `unactivated` | `FA-BENCH-01`, `FA-BENCH-02` | `unresolved` | `unresolved` | `registries/slo.toml`, `registries/operation_costs.toml` |

## 4. Exact Bounds, External-Oracle Divergences, & Trust Assumptions

- **Exact Arithmetic & Format Bounds (`registries/limits.toml`, `crates/fa-verify/src/codec.rs`):** Signed `i128` fixed-scale mantissas up to registered scale 38 with checked wide intermediates; chunked object verification at `object_chunk_bytes = 4_096`; zero `serde` derives on any durable format (`scripts/doctrine_check.sh`).
- **External-Oracle Divergences (`scripts/plaintext_oracle.py`, `FA-INV-01`, `FA-INV-04`):** The Beancount/hledger oracle verifies signed unit totals and posting counts across exported native GL rows; it does not cover multi-basis FX revaluation, lot relief, presentation rounding residual lines, or cryptographic certificate closures. Scale consistency across exported units must hold strictly (`docs/NEGATIVE_EVIDENCE.md`, 2026-11-10).
- **Trust Assumptions (`registries/threat_model.toml`):** Under `TB-05` (`offline_bundle_fa_verify`), the verifier trusts only the caller-supplied public key set and independent external witnesses, treating bundle bytes, checkpoints, receipts, and inline documents as untrusted input. `std`-only compilation of `fa-verify` does not by itself establish static binary linkage on Linux or Darwin; actual ELF/Mach-O linkage must be inspected on each released target binary (`fa-q5kx`).

## 5. Cost Registry & Unmeasured Workloads

All 20 SLO entries in `registries/slo.toml` carry `activated = false`. Per-operation work counters exist in `registries/operation_costs.toml`, while full 100k-entry cold CLI, resident `fad`, and 50M-entry register fold timings are **not measured** on this cut and remain explicitly unactivated until live-incumbent benchmarks land (`fa-0hs4.6`, `fa-q7vt`, `fa-vr7q`).

## 6. Known Failures & Negative Evidence

Concrete historical defects logged in `docs/NEGATIVE_EVIDENCE.md`:

- **2026-11-10 (`inconsistent scales could certify an unbalanced plaintext export`):** Scale normalization mismatches across units allowed an unbalanced export edge case before strict scale-checked folding was enforced.
- **2026-11-04 (`symbol 67 changes authenticated certificate inputs`):** Adding `DimensionConstraint = 67` altered authenticated genesis certificate digests (`FA-ART-LAB-04` documents the exact `GOLDEN-CHANGE` history and prior Git blobs).
- **2026-10-10 & 2026-10-11 (`fa-pri / fa-p7r arithmetic review` and `fa-p7r valuation boundaries`):** Overflow and boundary edge cases in wide-integer valuation paths required explicit checked intermediates and boundary tests.
- **2026-10-31 (`fa-fabf`):** `fa-verify`'s evidence decoder initially misnumbered `ImportRun` intake sources `0..3` instead of `fa-model`'s `1..4`, breaking whole-prefix verification over uploads, connectors, and scans until fixed (`6717714e9`) with a cross-crate producer differential.

## 7. Explicit Non-Claims & Publication Boundaries

- **Detection via witnessed roots is neither prevention nor accounting truth:** Offline verification of Merkle roots, Ed25519 checkpoints, and balance refolds (`FA-INV-04`, `FA-INV-14`) proves arithmetic consistency with the committed journal prefix and detects tampering after checkpointing; it does not prevent fraudulent source entries or certify economic truth.
- **No static-binary claim without target inspection:** Until distinct-builder DSR qualification (`fa-q5kx`) inspects actual binary linkage per target triple, this draft makes no claim of released static binaries.
- **No inference from older artifact cuts to current runtime:** `FA-ART-LEAN-01` binds commit `f2223c9eef5b25b842f52325400e23567d031600` and `FA-ART-LAB-04` commit `c740c985748671db80989b195dcea8f2dedfe8b7`; current `HEAD` equivalence requires an exact-tree gate run.
- **Drafting closes nothing & no public release authorization:** Dormant `FA-INV-11.report-replay`, unactivated `FA-BENCH-*` SLOs, and `fa-q5kx` remain open; external submission or 1.0 release requires explicit owner authorization.
