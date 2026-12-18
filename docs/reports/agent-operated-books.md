# Agent-Operated Books: Typed Intents, Dry-Run Plans, and Structural Segregation of Duties

- **Report-ID:** `FA-RPT-04`
- **Plan-Ref:** `COMPREHENSIVE_PLAN_FOR_THE_DESIGN_OF_FRANKENACCOUNTING.md` §16.10 (report 4 of 4)
- **Owning-Bead:** `fa-rdid` (Gate `G4-04`)
- **Publication-Status:** `PRE-RELEASE RESEARCH DRAFT` — narrower research draft bound to the exact repository source and artifact cuts below; not authorized for public submission or 1.0 release publication.
- **Foundation-Cut:** `frankengraphdb@1f854205dae212914a8a41ef53053b8b4d8e201a`, `asupersync@78b64636e99fea4ea2d868096576021dd3b8e519`, `franken_networkx@9d710b1c33e99412c94de7fa4de2f7ce4954110f`, `fastmcp-rust@1fd4b6c4f874ae05b8d34ecb5a334fe22d28dad6`, `frankensympy@9fd3a317ab1ca9225559e130a4ef7bd907fbe3be`, `franken_markdown@7d0472b240372922384b9e19765f5c785d78ae3a` (`registries/foundation_dependencies.toml`).

---

## 1. Scope & Implemented Semantics

FrankenAccounting treats AI agents as first-class, untrusted-by-default day-to-day bookkeepers governed by structural kernel invariants rather than prompt etiquette (`FA-INV-05`, `FA-INV-10`, `FA-INV-11`). One canonical verb registry (`registries/verbs.toml` — 89 CLI verbs and 153 MCP tools) drives all three product postures: the embedded Rust library (`crates/fa`), the robot-mode NDJSON CLI (`crates/fa-cli`, byte-pinned to `registries/robot_schema/1.jsonl`), and the single-writer daemon `fad` (`crates/fad/src/lib.rs`) hosting the MCP server (`crates/fa-mcp/src/registry.rs`, enforced by `crates/fa-mcp/tests/parity.rs`). All 161 registered refusal codes (`registries/refusal_catalog.toml`) follow an exact exit-code dictionary (`0 ok`, `2 usage`, `3 accounting-law/query refusal`, `4 environment`, `5 foundation/I-O`, `6 conflict`, `7 safety block`, `8 verification failure`; exit `1` is never emitted) and carry actionable `fix` guidance.

Every write passes through typed canonical intents (`crates/fa-intents/src/lib.rs`) and dry-run planning (`crates/fa-journal/src/plan.rs`, `crates/fa-cli/src/cli/plan_commit.rs`). Dry-run planning rehearses the full posting pipeline without writing, emits a book-key-authenticated `PlanCertificate` binding exact proposal digest, native effects digest, caller capability, security policy epoch, and snapshot sequence (`FA-INV-11`), and computes journal-entry testing warnings (`RoundAmount`, `SoftClosedPeriod`, `PossibleDuplicate`, `CutoffDrift`, `UnusualAccount`) alongside replayable threshold `decision_cards` with pinned `registry_default` fallbacks (`crates/fa/src/plan_warnings.rs`). Any intervening state or authority drift between plan and commit fails closed with typed `PlanInvalidated` refusals.

Structural segregation of duties (`FA-INV-10`, `registries/sod_policy.toml`, `crates/fa-policy/src/lib.rs`) enforces four boundaries at commit time:

1. **Authorization precedes observation:** Capability caveats (`registries/capability_caveats.toml`) are checked before storage reads or query execution, never as post-hoc result filters (`FA-INV-10`).
2. **Agent trunk-write isolation:** `Profile::Agent` capabilities are refused on trunk writes (`FA-REF-013`) and instead stage intent-log drafts (`crates/fa-journal/src/draft.rs`, `crates/fa-cli/src/cli/draft_scenario.rs`) that require an independent `Human` approver to promote. Agent-profile postings and drafts also fail closed with `FA-REF-213` (`POSSIBLE_DUPLICATE`) unless explicitly opted in via `--allow-duplicate <reason>` (`crates/fa-cli/src/cli/posting.rs`).
3. **Self-approval and self-sourced evidence prohibition:** A preparer cannot self-approve dangerous entry classes or period transitions (`FA-REF-008`, `FA-THR-02`), and agent-uploaded documents (`AgentUpload`) require human `Reviewed` attestation before satisfying evidence minimums (`FA-INV-05`, `FA-REF-015`, `FA-THR-03`).
4. **Counterfactual scenario isolation:** What-if and but-for scenarios execute on isolated scratch branches (`crates/fa-journal/src/scenario.rs`) producing replayable scenario diffs without mutating trunk (`crates/fa-verify/tests/scenario_report.rs`).

## 2. Verification & Independent Oracle Method

- **Parity, robot-schema, and policy oracle tests (`invariant` / `differential` class, `FA-INV-10`, `FA-INV-11`):** `crates/fa-mcp/tests/parity.rs` verifies exact CLI/MCP verb and JSON-schema parity against `registries/verbs.toml`. `crates/fa-cli/tests/robot_schema.rs` verifies `fa robot-docs schema --json` byte-for-byte against `registries/robot_schema/1.jsonl`. `crates/fa-cli/tests/plans.rs` exercises plan dry-runs, staleness invalidation, dry-run warnings, decision cards, Agent `FA-REF-213` opt-in, and draft promotion on the real CLI binary. `crates/fa-policy/tests/sod_oracle.rs` checks the live SoD engine against an independent reference oracle.
- **Six-reader handoff & fresh-context non-coaching campaign (`differential` / `fixture` class, `FA-INV-10`, `FA-INV-11`, `FA-INV-14`):** `crates/fa-cli/tests/cli/reader_cards.rs` exercises all six §15.6 reader handoffs (controller/agent close, external auditor, regulator/examiner, litigation expert, management CFO, forensic investigator) with independent totals and planted wrong-scope negatives. `scenarios/agent-cards/README.md` (with 6 non-coaching scenario cards) and `scripts/agent_campaign_grade.py` grade fresh-context transcripts against registered CLI/MCP surfaces and `FA-REF-*` refusal codes, failing on coaching hints or `useless_error` responses. `scripts/release_acceptance.py` composes single-tree registry provenance, domain evidence, and all six reader workflows without turning `UNRUN` into `PASS`.
- **Lab crash and race harnesses (`bounded_model`, `FA-ART-LAB-01`, `FA-ART-LAB-02`, `FA-ART-LAB-05`, `FA-INV-09`, `FA-INV-10`):** Idempotency retries, atomic batches, durable refusal outcomes, and post-vs-close races are tested under the deterministic `asupersync` lab runtime and fault VFS.
- **Bounded TLA+/TLC draft-promotion model (`bounded_model`, `FA-ART-TLC-03`, `FA-MODEL-03`, `FA-INV-09`, `FA-INV-10`):** TLC2 2.19 exhausts the bounded state space of `DraftPromotionMovingTrunk.tla` (`56` states generated, `23` distinct states, depth `6`, zero errors) and rejects a planted-bug control removing the human-approver guard (`AgentNeverPromotesToTrunk`, exit `12`, `2`-state counterexample). This is a bounded specification check only and not a proof of the Rust implementation; lab trace validation against the spec remains tracked in `fa-apde`.

## 3. Claim-to-Evidence Ledger

| Claim ID | Statement | Claim Class | Status | Evidence ID | Artifact Manifest BLAKE3 | Artifact Git Commit | Source Paths |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `AO-C01` | Agent-profile trunk writes fail closed (`FA-REF-013`), self-approval fails closed (`FA-REF-008`), and capability checks precede storage observation | `invariant` | `live` | `FA-INV-10`, `FA-THR-02`, `FA-THR-03` | `unresolved` | `unresolved` | `crates/fa-policy/src/lib.rs`, `crates/fa-journal/src/policy.rs`, `registries/sod_policy.toml` |
| `AO-C02` | Dry-run plans bind exact proposals, effects, policy epochs, and replayable warning decision cards; Agent duplicates require `--allow-duplicate` (`FA-REF-213`) | `invariant` | `live` | `FA-INV-11`, `FA-REF-213` | `unresolved` | `unresolved` | `crates/fa/src/plan_warnings.rs`, `crates/fa-cli/src/cli/plan_commit.rs`, `crates/fa-cli/tests/plans.rs` |
| `AO-C03` | Single verb registry drives CLI, `fad`, and MCP with byte-pinned robot schema and parity checks | `invariant` | `live` | `FA-INV-10`, `FA-INV-11` | `unresolved` | `unresolved` | `registries/verbs.toml`, `registries/robot_schema/1.jsonl`, `crates/fa-mcp/tests/parity.rs` |
| `AO-C04` | Single posts, atomic batches, and durable refusal outcomes preserve idempotency and conflict exclusion (`FA-REF-032`) across all 7 crash points | `bounded_model` | `live` | `FA-ART-LAB-05`, `FA-INV-09` | `943810b7df21254ff4923563d525bb16b7200081e2a0d160ee321ae01c7bed2c` | `f2223c9eef5b25b842f52325400e23567d031600` | `evidence/lab_campaign/idempotency_and_batches_under_crash.toml`, `crates/fa-journal/src/batch.rs` |
| `AO-C05` | Six §15.6 non-coaching agent scenario cards, transcript grader, and six-reader acceptance harness execute over real registered CLI/MCP surfaces | `fixture` | `live` | `FA-INV-10`, `FA-INV-11` | `unresolved` | `unresolved` | `scenarios/agent-cards/README.md`, `scripts/agent_campaign_grade.py`, `scripts/release_acceptance.py`, `crates/fa-cli/tests/cli/reader_cards.rs` |
| `AO-C06` | TLA+/TLC bounded model checking of `DraftPromotionMovingTrunk` (`FA-MODEL-03`, specification check only; trace validation tracked in `fa-apde`) | `bounded_model` | `live` | `FA-ART-TLC-03`, `FA-MODEL-03` | `4b8114aa859f16438c9de2c70d450e12c35b3ffbdce7bd4c894c5f9149581f22` | `8d3f54d0257ee06aed7648b84ea3883094c6e5d3` | `formal/tla/DraftPromotionMovingTrunk.tla`, `evidence/tlc/draft_promotion_moving_trunk.toml`, `registries/proof_lanes.toml` |
| `AO-C07` | Mandatory cryptographic approver keys across all human principals (`fa-z46b`) and fresh-agent live LLM campaign transcripts (`G3-02` / `G3-08`) | `fixture` | `unresolved` | `FA-THR-02`, `FA-INV-10` | `unresolved` | `unresolved` | `registries/threat_model.toml`, `scenarios/agent-cards/README.md` |
| `AO-C08` | Resident `fad` / MCP command latency and throughput SLOs (`FA-BENCH-*`) | `benchmark` | `unactivated` | `FA-BENCH-01`, `FA-BENCH-05` | `unresolved` | `unresolved` | `registries/slo.toml`, `registries/operation_costs.toml` |

## 4. Exact Bounds, External-Oracle Divergences, & Trust Assumptions

- **Exact Bounds (`crates/fa/src/plan_warnings.rs`, `registries/limits.toml`):** Dry-run `UnusualAccount` leg history scans are bounded at `2,048` historical legs per planning pass; idempotency keys are capped at `64` bytes; plan certificates expire on any intervening snapshot or policy epoch mutation.
- **External-Oracle Scope (`scripts/plaintext_oracle.py`, `FA-INV-10`):** External plaintext accounting tools (Beancount, hledger) have no concept of capability tokens, Agent vs. Human profiles, intent-log drafts, dual-control SoD, or plan certificates; authorization and workflow safety rely on the internal SoD reference oracle (`crates/fa-policy/tests/sod_oracle.rs`), live CLI/MCP end-to-end suites, and fresh-context non-coaching campaigns rather than plaintext tool comparisons.
- **Trust Assumptions (`registries/threat_model.toml`):** Under `TB-02`, `TB-03`, and `TB-04`, launch-bound MCP authority (`fa-mcp`) fixes principal, profile, and allowed ops at server launch, while token-less local owner CLI invocations allow a local OS user holding the book directory to pass `--as <name>` for unkeyed principals (`FA-THR-02` explicitly documents that full cryptographic dual control across all approvers requires `fa-z46b`). Prompt-injection boundary marking for untrusted document text remains tracked separately (`FA-THR-03`).

## 5. Cost Registry & Unmeasured Workloads

All 20 SLO rows in `registries/slo.toml` remain `activated = false`. Cold CLI startup, resident `fad` socket round-trip latency, and 100k-entry agent-session memory/CPU costs are **not measured** on this cut and await stated-scale operability runs (`fa-0hs4.6`, `fa-q7vt`, `fa-vr7q`).

## 6. Known Failures & Negative Evidence

Concrete historical defects logged in `docs/NEGATIVE_EVIDENCE.md`:

- **2026-12-14 (`direct retries consulted the key before asset authority` & `FX plan export checked paths before disclosure authority`):** Two Doctrine-8 regressions where idempotency key lookup or host path validation ran before verifying caller authority; both were fixed with planted authority-precedes-observation regressions.
- **2026-12-14 (`resealing the same refused intent produced a conflict`):** Re-planning an already-refused intent collided with prior refusal bookkeeping until refusal-outcome handling was corrected.
- **2026-11-30 (`a refused allocation restore retained its driver`):** A refused allocation restore failed to discard staged driver state cleanly until fixed.
- **2026-11-25 (`access publication crossed a token's expiry`):** External-profile `AccessEvent` recording needed strict expiry validation at publication time.
- **2026-10-11 (`fa-syy approval binding after balancing`):** Balancing intents mutated resolved leg amounts after planning, requiring approvals to bind the exact resolved proposal digest.

## 7. Explicit Non-Claims & Publication Boundaries

- **Structural guardrails do not guarantee economic accuracy:** Typed intents, dry-run plans, `FA-REF-213` duplicate opt-ins, and dual-control SoD enforce workflow, authority, and arithmetic boundaries (`FA-INV-10`, `FA-INV-11`); they do not prevent a colluding human approver from approving an economically erroneous entry.
- **Detection via witnessed roots is not prevention or accounting truth:** Witnessed checkpoints and signed access/decision logs detect post-hoc tampering or unauthorized disclosure after publication; they are neither absolute prevention nor legal proof of business validity.
- **No inference from older artifact cuts to current runtime:** `FA-ART-LAB-05` binds commit `f2223c9eef5b25b842f52325400e23567d031600` and `FA-ART-TLC-03` binds commit `8d3f54d0257ee06aed7648b84ea3883094c6e5d3` (bounded specification check only, not a proof of the Rust implementation); current `HEAD` runtime claims require exact-tree Tier-1 verification.
- **Drafting closes nothing & no public release authorization:** Lab trace validation against the TLA+ specs (`fa-apde`), open `fa-z46b` mandatory approver keys, unactivated `FA-BENCH-*` SLOs, and live fresh-agent LLM campaign execution (`G3-02` / `G3-08`) remain unresolved; external publication or 1.0 release requires explicit owner authorization.
