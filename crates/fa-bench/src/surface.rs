//! Remaining §17 benchmark workloads (`FA-BENCH-03`, `FA-BENCH-13`,
//! `FA-BENCH-14`, `FA-BENCH-16`, `FA-BENCH-17`, `FA-BENCH-19`; plan §17,
//! bead `fa-ykbp`):
//!
//! - [`BulkMigrationBench`]: `bulk_migration` (`FA-BENCH-03`) — opens a real
//!   `RunMode::OpeningOnly` migration run over a locked opening period, stages
//!   `legs` balanced `EntryClass::MIGRATION` legs with independent SoD
//!   approvals, verifies exact `migration_tie_out` (zero mismatches), and
//!   finalizes the run.
//! - [`GraphTraceBook`]: `lantern_graph_trace` (`FA-BENCH-13`) — builds a
//!   multi-hop transfer graph and times `graph.layering` + `trace.libr`
//!   together, asserting deterministic `findings_digest` repeatability.
//! - [`ConsolidationBook`]: `consolidation_branch` (`FA-BENCH-14`) — builds a
//!   two-entity group with 80% ownership, registered intercompany/investment/NCI
//!   roles, and entity-tagged postings, then times `Book::consolidation`
//!   verifying deterministic `run_digest`.
//! - [`CliLatencyBench`]: `cli_first_try_latency` (`FA-BENCH-16`) — times
//!   `fa_cli::entry::fa_with_authority` invocations (`capabilities --json` +
//!   `robot-docs schema --json` / bare `fa --json`) and validates every output
//!   line against `verbs.toml`.
//! - [`McpRoundTripBench`]: `mcp_tool_round_trip` (`FA-BENCH-17`) — times
//!   read-class `fa_mcp::dispatch::run` tool calls through `McpRegistry` and
//!   validates zero errors and robot-schema conformance on every call.
//! - [`EnduranceBook`]: `endurance_sustained_post` (`FA-BENCH-19`) — creates a
//!   directory-backed book on the target filesystem and times sustained rounds
//!   of atomic batch posts + incremental register maintenance + signed
//!   accumulator checkpoints verified offline by `fa-verify`.

use std::path::{Path, PathBuf};
use std::time::Instant;

use fa::SigningKey;
use fa::book::{Book, BookKeys, Entropy};
use fa_cli::authority::{LaunchAuthority, LaunchProfile};
use fa_cli::cli::{Files, Stdin};
use fa_journal::genesis::LegalEntitySpec;
use fa_journal::{
    AccountSpec, BookSpec, Capability, Document, PostBatch, PostRequest, RunBody,
    RunControlRequest, RunMode, TrialBalanceLine, UnitPolicy,
};
use fa_lantern::graph::Layering;
use fa_lantern::trace::{Law, Trace};
use fa_mcp::registry::McpRegistry;
use fa_model::{
    AccountType, ApprovalRef, EntryClass, EntryOrigin, EntryPayload, EvidenceRef, Id128,
    LEGAL_ENTITY_DIMENSION, LegPayload, Oid, OwnershipPct, PeriodRef, RelationshipKind,
    RelationshipSpec, account_vid, domain_digest, entity_value_vid, legal_entity_vid,
    principal_vid,
};
use fa_money::{Amount, Side, UnitRegistry};
use fa_time::{DateDay, FiscalCalendar, PeriodTransition};
use fgdb_types::VId;

use crate::BenchError;
use crate::rebuild::{Ledger, exec, spec};

/// Entries committed per sustained endurance round (`FA-BENCH-19`).
pub const ENDURANCE_BATCH_ENTRIES: u64 = 10;

/// Maximum legs packed into one `EntryClass::MIGRATION` chunk (`FA-BENCH-03`,
/// matching `counting_unit = "chunk_1000_legs"` in `registries/slo.toml`).
pub const MIGRATION_CHUNK_LEGS: u64 = 1_000;

fn unique_bench_dir(tag: &str) -> PathBuf {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let seq = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    std::env::temp_dir().join(format!(
        "fa-bench-{tag}-{}-{nanos}-{seq}",
        std::process::id()
    ))
}

/// Owns a unique scratch directory created under `std::env::temp_dir()` and
/// removes it on drop so surface benchmark runs do not leak `/tmp` books.
struct BenchDir(PathBuf);

impl Drop for BenchDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn build_posted_dir_book(tag: &str, seed: u8) -> Result<(BenchDir, PathBuf), BenchError> {
    let dir = BenchDir(unique_bench_dir(tag));
    let book_id = Id128([seed; 16]);
    let (spec, usd) = spec(book_id, "Bench Surface Read Book")?;
    let keys = BookKeys::for_development(seed);
    let book = Book::create_dir(
        &dir.0,
        keys.clone(),
        spec,
        Entropy::deterministic(u64::from(seed)),
    )
    .map_err(exec)?;
    let keys_path = dir.0.join("book.keys");
    keys.save(&keys_path).map_err(exec)?;
    let mut ledger = Ledger::prepare(book, book_id, usd, u64::from(seed))?;
    let members = (0..12_u64)
        .map(|i| ledger.entry(tag, i))
        .collect::<Result<Vec<_>, _>>()?;
    let batch = PostBatch::new(format!("bench:{tag}-init").into_bytes(), members).map_err(exec)?;
    ledger
        .book
        .post_batch(batch, &ledger.post)
        .map_err(exec)?
        .map_err(|r| exec(r.message))?;
    let operator = principal_vid("operator");
    let maintain = Capability::embedded(operator, &["read", "verify", "maintain"]).map_err(exec)?;
    for period in &ledger.periods {
        ledger
            .book
            .advance_registers(operator, &maintain, period)
            .map_err(exec)?
            .map_err(|r| exec(r.message))?;
    }
    drop(ledger);
    Ok((dir, keys_path))
}

fn micros(start: Instant) -> Result<u64, BenchError> {
    u64::try_from(start.elapsed().as_micros()).map_err(exec)
}

// ---------------------------------------------------------------------------
// FA-BENCH-03: bulk_migration
// ---------------------------------------------------------------------------

/// One timed end-to-end opening-balance migration run (`open -> chunks ->
/// tie-out -> finalize`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BulkMigrationSample {
    pub elapsed_us: u64,
    pub legs_migrated: u64,
    pub chunks_tied: u64,
}

pub struct BulkMigrationBench {
    legs: u64,
    seed: u64,
    round: u64,
}

pub fn build_bulk_migration(legs: u64, seed: u64) -> Result<BulkMigrationBench, BenchError> {
    if legs == 0 || !legs.is_multiple_of(2) {
        return Err(BenchError::Execution(format!(
            "bulk_migration needs a positive even leg count, got {legs}"
        )));
    }
    Ok(BulkMigrationBench {
        legs,
        seed,
        round: 0,
    })
}

/// The two approvers of the migration run.
const APPROVERS: [VId; 2] = [VId(8), VId(9)];

fn approver_key(approver: VId) -> SigningKey {
    SigningKey::from_seed(&domain_digest(
        b"fa:bench:approver-key:v1",
        &[&approver.0.to_le_bytes()],
    ))
}

fn approve_two(book: &mut Book, proposal: &EntryPayload) -> Result<Vec<ApprovalRef>, BenchError> {
    let digest = proposal.proposal_digest().map_err(exec)?;
    let mut approvals = Vec::with_capacity(2);
    for approver in APPROVERS {
        let cap = Capability::embedded(approver, &["approve"]).map_err(exec)?;
        let approved = book
            .approve_signed(cap, digest, &approver_key(approver))
            .map_err(exec)?
            .map_err(|r| exec(r.message))?;
        approvals.push(approved.approval());
    }
    Ok(approvals)
}

impl BulkMigrationBench {
    /// Execute one complete opening-balance migration run over `self.legs` legs
    /// (`legs / 2` balanced two-leg `MIGRATION` chunks), timing opening the run,
    /// posting every chunk, running `migration_tie_out`, and finalizing.
    pub fn run_round(&mut self) -> Result<BulkMigrationSample, BenchError> {
        let round = self.round;
        self.round = self.round.wrapping_add(1);

        let book_id = Id128(*b"FA-BENCH-MIGRAT3");
        let (spec, usd) = spec(book_id, "Bench Bulk Migration Book")?;
        let mut book = Book::create_memory(
            BookKeys::for_development(61),
            spec,
            Entropy::deterministic(61_u64.wrapping_add(round)),
        )
        .map_err(exec)?;

        let operator = principal_vid("operator");
        let controller = principal_vid("controller");
        let opening_day = DateDay::from_ymd(2026, 1, 1).map_err(|e| exec(format!("{e:?}")))?;
        let schema = Capability::embedded(operator, &["read", "schema_change"]).map_err(exec)?;
        let close = Capability::embedded(controller, &["close"]).map_err(exec)?;
        let chart = vec![
            AccountSpec {
                code: "1000".into(),
                name: "Cash".into(),
                account_type: AccountType::ASSET.0,
                normal_balance: 0,
                is_leaf: true,
                unit_policy: UnitPolicy::Single(usd),
                parent_code: None,
                limit: None,
            },
            AccountSpec {
                code: "3000".into(),
                name: "Opening Equity".into(),
                account_type: AccountType::EQUITY.0,
                normal_balance: 1,
                is_leaf: true,
                unit_policy: UnitPolicy::Single(usd),
                parent_code: None,
                limit: None,
            },
        ];
        book.install_chart(&chart, operator, opening_day, b"bench:mig-chart", &schema)
            .map_err(exec)?
            .map_err(|r| exec(r.message))?;
        book.create_periods(2026, operator, &schema)
            .map_err(exec)?
            .map_err(|r| exec(r.to_string()))?;

        for approver in APPROVERS {
            book.register_principal_key(
                Capability::embedded(approver, &["approve"]).map_err(exec)?,
                &approver_key(approver),
                None,
                opening_day,
                format!("bench:approver-key:{}", approver.0).as_bytes(),
                "Register a bench approver's signing key",
            )
            .map_err(exec)?
            .map_err(|r| exec(r.message))?;
        }

        let opening = "FY2026-OPEN";
        for (idx, tr) in [
            PeriodTransition::Open,
            PeriodTransition::SoftClose,
            PeriodTransition::Close,
        ]
        .into_iter()
        .enumerate()
        {
            book.transition_period(
                opening,
                tr,
                controller,
                1,
                format!("bench:mig-open-{idx}").as_bytes(),
                &close,
            )
            .map_err(exec)?
            .map_err(|r| exec(r.message))?;
        }
        let lock = book
            .plan_transition(
                &close,
                opening,
                PeriodTransition::Lock,
                controller,
                1,
                b"bench:mig-lock-open",
            )
            .map_err(exec)?
            .map_err(|r| exec(r.message))?;
        let lock_digest = book
            .plan_digest(&lock)
            .map_err(exec)?
            .map_err(|r| exec(r.message))?;
        let lock_approval = book
            .approve_signed(
                Capability::embedded(APPROVERS[0], &["approve"]).map_err(exec)?,
                lock_digest,
                &approver_key(APPROVERS[0]),
            )
            .map_err(exec)?
            .map_err(|r| exec(r.message))?
            .approval();
        book.transition_planned(&lock, PeriodTransition::Lock, &close, &[lock_approval])
            .map_err(exec)?
            .map_err(|r| exec(r.message))?;

        let total_pairs = self.legs / 2;
        let pairs_per_chunk = MIGRATION_CHUNK_LEGS / 2;
        let expected_chunks = total_pairs.div_ceil(pairs_per_chunk);
        let mut state = self.seed ^ round.wrapping_mul(0x9E37_79B9_7F4A_7C15);
        let mut pair_amounts = Vec::with_capacity(usize::try_from(total_pairs).map_err(exec)?);
        let mut total_cents = 0i128;
        for _ in 0..total_pairs {
            state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let cents = 100 + i128::from(state % 100_000);
            total_cents = total_cents
                .checked_add(cents)
                .ok_or_else(|| BenchError::Execution("bulk_migration total overflow".into()))?;
            pair_amounts.push(cents);
        }

        let evidence = Document {
            book_id,
            kind: 18,
            mime: "text/csv".into(),
            grade: 3,
            retrieved_by: operator,
            bytes: format!(
                "account,unit,net\n1000,USD,{total_cents}\n3000,USD,{}\n",
                -total_cents
            )
            .into_bytes(),
        };
        book.add_document(&evidence)
            .map_err(exec)?
            .map_err(|r| exec(r.message))?;
        let evidence_ref = evidence.evidence_ref(1);
        let migration_cap =
            Capability::embedded(operator, &["read", "post", "migrate"]).map_err(exec)?;

        let body = RunBody {
            book_id,
            run_key: format!("bench-mig-{round}"),
            source_system: "legacy-gl".into(),
            mode: RunMode::OpeningOnly,
            trial_balance: evidence.oid(),
            opening_date: opening_day,
            lines: [("1000", total_cents), ("3000", -total_cents)]
                .into_iter()
                .map(|(account_code, mantissa)| TrialBalanceLine {
                    account_code: account_code.into(),
                    unit: usd,
                    mantissa,
                })
                .collect(),
            periods: Vec::new(),
            detail_base: Vec::new(),
            sole_opening_source: false,
        };
        let open_desc = book.seal_text("Open bench migration run").map_err(exec)?;
        let chunk_desc = book
            .seal_text("Bench migration opening chunk")
            .map_err(exec)?;
        let fin_desc = book
            .seal_text("Finalize bench migration run")
            .map_err(exec)?;
        let cash = account_vid(book_id, "1000");
        let equity = account_vid(book_id, "3000");

        let start = Instant::now();
        let open_proposal = book
            .open_migration_proposal(
                operator,
                &body,
                vec![evidence_ref],
                format!("bench:mig:open:{round}").as_bytes(),
                open_desc,
            )
            .map_err(exec)?;
        book.open_migration_run(
            &body,
            RunControlRequest {
                proposal: open_proposal,
                capability: migration_cap.clone(),
                approvals: Vec::new(),
            },
        )
        .map_err(exec)?
        .map_err(|r| exec(r.message))?;

        let mut legs_migrated = 0u64;
        let chunk_size = usize::try_from(pairs_per_chunk).map_err(exec)?;
        for (i, group) in pair_amounts.chunks(chunk_size).enumerate() {
            let mut legs = Vec::with_capacity(group.len() * 2);
            for &cents in group {
                legs.push(LegPayload::simple(
                    Side::Debit,
                    cash,
                    Amount::new(usd, cents),
                ));
                legs.push(LegPayload::simple(
                    Side::Credit,
                    equity,
                    Amount::new(usd, cents),
                ));
            }
            let chunk_legs = u64::try_from(legs.len()).map_err(exec)?;
            let source_id = book
                .seal_text(&format!("legacy-chunk-{round}-{i}"))
                .map_err(exec)?;
            let proposal = EntryPayload {
                schema_minor: 0,
                book_id,
                branch_id: Id128::TRUNK,
                class: EntryClass::MIGRATION,
                effective_date: opening_day,
                document_date: None,
                description: chunk_desc.clone(),
                effective_period: Some(PeriodRef {
                    calendar: "US-FY".into(),
                    code: opening.into(),
                }),
                unit_totals: EntryPayload::fold_unit_totals(&legs).map_err(exec)?,
                legs,
                control: None,
                base_totals: None,
                origin: EntryOrigin::Migration {
                    run_ref: body.vid(),
                    source_system: body.source_system.clone(),
                    source_id,
                    source_recorded_at_ns: None,
                    source_entered_by: None,
                    source_approved_by: None,
                    batch_oid: evidence.oid(),
                },
                idempotency_key: format!("bench:mig:chunk:{round}:{i}").into_bytes(),
                principal_ref: operator,
                session_ref: None,
                evidence: vec![evidence_ref],
                supersession: Vec::new(),
                pending: None,
                external_ids: Vec::new(),
                extensions: Vec::new(),
                tags: Vec::new(),
            };
            let approvals = approve_two(&mut book, &proposal)?;
            book.post(PostRequest {
                proposal,
                approvals,
                plan_certificate: None,
                capability: migration_cap.clone(),
            })
            .map_err(exec)?
            .map_err(|r| exec(r.message))?;
            legs_migrated += chunk_legs;
        }

        let run = book
            .migration_run(&migration_cap, body.vid(), None)
            .map_err(exec)?
            .map_err(|r| exec(r.message))?
            .ok_or_else(|| BenchError::Execution("bulk_migration missing run".into()))?;
        let tie = book
            .migration_tie_out(&migration_cap, &run, None)
            .map_err(exec)?
            .map_err(|r| exec(r.message))?;
        if !tie.mismatches.is_empty() {
            return Err(BenchError::Execution(format!(
                "bulk_migration tie-out had {} mismatches",
                tie.mismatches.len()
            )));
        }
        let finalize_proposal = book
            .plan_migration_transition(
                &migration_cap,
                body.vid(),
                fa_journal::migration::kind::FINALIZE,
                operator,
                format!("bench:mig:finalize:{round}").as_bytes(),
                fin_desc,
            )
            .map_err(exec)?
            .map_err(|r| exec(r.message))?;
        let fin_approvals = approve_two(&mut book, &finalize_proposal)?;
        book.transition_migration_run(RunControlRequest {
            proposal: finalize_proposal,
            capability: migration_cap,
            approvals: fin_approvals,
        })
        .map_err(exec)?
        .map_err(|r| exec(r.message))?;

        let elapsed_us = micros(start)?;
        let chunks_tied = u64::try_from(tie.chunks.len()).map_err(exec)?;
        if legs_migrated != self.legs || chunks_tied != expected_chunks {
            return Err(BenchError::Execution(format!(
                "bulk_migration witness mismatch: legs={legs_migrated}/{}, chunks={chunks_tied}/{expected_chunks}",
                self.legs
            )));
        }
        Ok(BulkMigrationSample {
            elapsed_us,
            legs_migrated,
            chunks_tied,
        })
    }
}

// ---------------------------------------------------------------------------
// FA-BENCH-13: lantern_graph_trace
// ---------------------------------------------------------------------------

/// One timed Lantern `graph.layering` + `trace.libr` forensic trace run.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GraphTraceSample {
    pub elapsed_us: u64,
    pub entries_traced: u64,
    pub legs_scanned: u64,
}

pub struct GraphTraceBook {
    book: Book,
    read_cap: Capability,
    layering: Layering,
    libr: Trace,
    effective_through: DateDay,
    expected_digests: ([u8; 32], [u8; 32]),
    pub entries_posted: u64,
}

pub fn build_graph_trace(entries: u64, seed: u64) -> Result<GraphTraceBook, BenchError> {
    if entries == 0 {
        return Err(BenchError::Execution(
            "lantern_graph_trace needs at least 1 entry".into(),
        ));
    }
    let book_id = Id128(*b"FA-BENCH-GTRACE!");
    let (spec, usd) = spec(book_id, "Bench Lantern Graph/Trace Book")?;
    let mut book = Book::create_memory(
        BookKeys::for_development(67),
        spec,
        Entropy::deterministic(67),
    )
    .map_err(exec)?;
    let operator = principal_vid("operator");
    let controller = principal_vid("controller");
    let opening = DateDay::from_ymd(2026, 1, 1).map_err(|e| exec(format!("{e:?}")))?;
    let schema = Capability::embedded(operator, &["schema_change"]).map_err(exec)?;
    let close = Capability::embedded(controller, &["close"]).map_err(exec)?;
    let post = Capability::embedded(operator, &["post"]).map_err(exec)?;

    let accounts: Vec<AccountSpec> = [
        ("1010", "Cash Hop 0", AccountType::ASSET, 0),
        ("1020", "Cash Hop 1", AccountType::ASSET, 0),
        ("1030", "Cash Hop 2", AccountType::ASSET, 0),
        ("1040", "Cash Hop 3", AccountType::ASSET, 0),
        ("1050", "Cash Hop 4", AccountType::ASSET, 0),
        ("4000", "Funding Source", AccountType::REVENUE, 1),
    ]
    .into_iter()
    .map(|(code, name, kind, normal_balance)| AccountSpec {
        code: code.into(),
        name: name.into(),
        account_type: kind.0,
        normal_balance,
        is_leaf: true,
        unit_policy: UnitPolicy::Single(usd),
        parent_code: None,
        limit: None,
    })
    .collect();
    book.install_chart(&accounts, operator, opening, b"bench:gt-chart", &schema)
        .map_err(exec)?
        .map_err(|r| exec(r.message))?;
    book.create_periods(2026, operator, &schema)
        .map_err(exec)?
        .map_err(|r| exec(r.to_string()))?;
    for m in 1..=12 {
        let p = format!("FY2026-P{m:02}");
        book.transition_period(
            &p,
            PeriodTransition::Open,
            controller,
            1,
            format!("bench:gt-open:{p}").as_bytes(),
            &close,
        )
        .map_err(exec)?
        .map_err(|r| exec(r.message))?;
    }

    let doc = Document {
        book_id,
        kind: 1,
        mime: "text/plain".into(),
        grade: 3,
        retrieved_by: operator,
        bytes: b"bench-graph-trace-wire".to_vec(),
    };
    book.add_document(&doc)
        .map_err(exec)?
        .map_err(|r| exec(r.message))?;
    let ev = doc.evidence_ref(1);
    let desc = book.seal_text("bench graph hop").map_err(exec)?;

    let hops = [
        ("1010", "4000"),
        ("1020", "1010"),
        ("1030", "1020"),
        ("1040", "1030"),
        ("1050", "1040"),
    ];
    let mut state = seed;
    let mut source_vid = None;
    for i in 0..entries {
        state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let amount = if i == 0 {
            1_000_000_i128
        } else {
            10_000 + i128::from(state % 90_000)
        };
        let (debit, credit) = if i == 0 {
            hops[0]
        } else {
            hops[1 + (usize::try_from(i - 1).map_err(exec)? % (hops.len() - 1))]
        };
        let month = u8::try_from((i / 28) % 12).map_err(exec)? + 1;
        let day = u8::try_from(i % 28).map_err(exec)? + 1;
        let effective = DateDay::from_ymd(2026, month, day).map_err(|e| exec(format!("{e:?}")))?;
        let legs = vec![
            LegPayload::simple(
                Side::Debit,
                account_vid(book_id, debit),
                Amount::new(usd, amount),
            ),
            LegPayload::simple(
                Side::Credit,
                account_vid(book_id, credit),
                Amount::new(usd, amount),
            ),
        ];
        let key = format!("bench:gt:{i}").into_bytes();
        let proposal = EntryPayload {
            schema_minor: 0,
            book_id,
            branch_id: Id128::TRUNK,
            class: EntryClass::ORIGINAL,
            effective_date: effective,
            document_date: Some(effective),
            description: desc.clone(),
            effective_period: None,
            unit_totals: EntryPayload::fold_unit_totals(&legs).map_err(exec)?,
            legs,
            control: None,
            base_totals: None,
            origin: EntryOrigin::Intent {
                intent_oid: Oid(domain_digest(b"fa:intent:v1", &[&key])),
                intent_kind: 1,
            },
            idempotency_key: key,
            principal_ref: operator,
            session_ref: None,
            evidence: vec![ev],
            supersession: Vec::new(),
            pending: None,
            external_ids: Vec::new(),
            extensions: Vec::new(),
            tags: Vec::new(),
        };
        let posted = book
            .post(PostRequest {
                proposal,
                approvals: Vec::new(),
                plan_certificate: None,
                capability: post.clone(),
            })
            .map_err(exec)?
            .map_err(|r| exec(r.message))?;
        if i == 0 {
            source_vid = Some(posted.entry_ref().vid);
        }
    }

    let source_entry =
        source_vid.ok_or_else(|| BenchError::Execution("missing source entry".into()))?;
    let effective_through = DateDay::from_ymd(2026, 12, 31).map_err(|e| exec(format!("{e:?}")))?;
    let layering = Layering::new().map_err(exec)?;
    let libr = Trace::new(Law::Libr, account_vid(book_id, "1010"), source_entry).map_err(exec)?;
    let read_cap = Capability::embedded(operator, &["read"]).map_err(exec)?;
    let l_run = book
        .run_procedure(&read_cap, &layering, None, Some(effective_through), None)
        .map_err(exec)?
        .map_err(|r| exec(r.message))?;
    let t_run = book
        .run_procedure(&read_cap, &libr, None, Some(effective_through), None)
        .map_err(exec)?
        .map_err(|r| exec(r.message))?;
    Ok(GraphTraceBook {
        book,
        read_cap,
        layering,
        libr,
        effective_through,
        expected_digests: (l_run.findings_digest, t_run.findings_digest),
        entries_posted: entries,
    })
}

impl GraphTraceBook {
    pub fn run_trace(&self) -> Result<GraphTraceSample, BenchError> {
        let start = Instant::now();
        let l_run = self
            .book
            .run_procedure(
                &self.read_cap,
                &self.layering,
                None,
                Some(self.effective_through),
                None,
            )
            .map_err(exec)?
            .map_err(|r| exec(r.message))?;
        let t_run = self
            .book
            .run_procedure(
                &self.read_cap,
                &self.libr,
                None,
                Some(self.effective_through),
                None,
            )
            .map_err(exec)?
            .map_err(|r| exec(r.message))?;
        let elapsed_us = micros(start)?;
        if (l_run.findings_digest, t_run.findings_digest) != self.expected_digests {
            return Err(BenchError::Execution(
                "lantern_graph_trace findings_digest drifted between rounds".into(),
            ));
        }
        let legs_scanned = l_run.work.legs.saturating_add(t_run.work.legs);
        Ok(GraphTraceSample {
            elapsed_us,
            entries_traced: self.entries_posted,
            legs_scanned,
        })
    }
}

// ---------------------------------------------------------------------------
// FA-BENCH-14: consolidation_branch
// ---------------------------------------------------------------------------

/// One timed multi-entity group consolidation run.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ConsolidationSample {
    pub elapsed_us: u64,
    pub entries_consolidated: u64,
    pub members: usize,
}

pub struct ConsolidationBook {
    book: Book,
    read_cap: Capability,
    expected_digest: [u8; 32],
    pub entries_posted: u64,
}

pub fn build_consolidation(entries: u64, seed: u64) -> Result<ConsolidationBook, BenchError> {
    if entries == 0 {
        return Err(BenchError::Execution(
            "consolidation_branch needs at least 1 entry".into(),
        ));
    }
    let units = UnitRegistry::embedded().map_err(exec)?;
    let usd = units
        .lookup("USD")
        .ok_or_else(|| BenchError::Execution("missing USD".into()))?;
    let book_id = Id128(*b"FA-BENCH-CONSOL!");
    let day1 = DateDay::from_ymd(2026, 1, 1).map_err(|e| exec(format!("{e:?}")))?;
    let day15 = DateDay::from_ymd(2026, 1, 15).map_err(|e| exec(format!("{e:?}")))?;
    let spec = BookSpec {
        book_id,
        name: "Bench Consolidation Group".into(),
        base_unit: usd,
        calendar: FiscalCalendar::monthly("group-cal", 1, 1).map_err(|e| exec(format!("{e:?}")))?,
        time_zone_policy: None,
        entities: vec![
            LegalEntitySpec {
                code: "P".into(),
                name: "Parent Corp".into(),
                functional_unit: usd,
            },
            LegalEntitySpec {
                code: "S".into(),
                name: "Subsidiary LLC".into(),
                functional_unit: usd,
            },
        ],
        opening_date: None,
    };
    let mut book = Book::create_memory(
        BookKeys::for_development(71),
        spec,
        Entropy::deterministic(71),
    )
    .map_err(exec)?;
    let principal = principal_vid("consolidator");
    let schema = Capability::embedded(principal, &["read", "schema_change"]).map_err(exec)?;
    let close = Capability::embedded(principal, &["close"]).map_err(exec)?;
    let poster = Capability::embedded(principal, &["read", "post"]).map_err(exec)?;
    let read_cap = Capability::embedded(principal, &["read"]).map_err(exec)?;

    let chart: Vec<AccountSpec> = [
        ("1000", "Cash", AccountType::ASSET),
        ("1300", "Due from group", AccountType::ASSET),
        ("1500", "Subsidiary investment", AccountType::ASSET),
        ("2300", "Due to group", AccountType::LIABILITY),
        ("3000", "Share capital", AccountType::EQUITY),
        ("3200", "Minority equity", AccountType::EQUITY),
        ("4000", "Sales", AccountType::REVENUE),
        ("5900", "Minority share of income", AccountType::EXPENSE),
    ]
    .into_iter()
    .map(|(code, name, kind)| AccountSpec {
        code: code.into(),
        name: name.into(),
        account_type: kind.0,
        normal_balance: u8::from(matches!(
            kind,
            AccountType::LIABILITY | AccountType::EQUITY | AccountType::REVENUE
        )),
        is_leaf: true,
        unit_policy: UnitPolicy::Single(usd),
        parent_code: None,
        limit: None,
    })
    .collect();
    book.install_chart(&chart, principal, day1, b"bench:cons-chart", &schema)
        .map_err(exec)?
        .map_err(|r| exec(r.message))?;
    for (code, role) in [
        ("1300", "intercompany"),
        ("2300", "intercompany"),
        ("1500", "investment_in_subsidiary"),
        ("3000", "contributed_capital"),
        ("3200", "noncontrolling_interest"),
        ("5900", "noncontrolling_interest_income"),
    ] {
        book.record_account_role(
            &fa::account_role::AccountRoleSpec {
                account: account_vid(book_id, code),
                role: role.into(),
                assigned: true,
            },
            principal,
            format!("bench:cons-role:{code}").as_bytes(),
            &schema,
        )
        .map_err(exec)?
        .map_err(|r| exec(r.message))?;
    }
    book.create_periods(2026, principal, &schema)
        .map_err(exec)?
        .map_err(|r| exec(r.to_string()))?;
    book.transition_period(
        "FY2026-P01",
        PeriodTransition::Open,
        principal,
        1,
        b"bench:cons-open-p01",
        &close,
    )
    .map_err(exec)?
    .map_err(|r| exec(r.message))?;
    book.record_relationship(
        &RelationshipSpec {
            from: legal_entity_vid(book_id, "P"),
            to: legal_entity_vid(book_id, "S"),
            kind: RelationshipKind::Owns {
                pct: OwnershipPct::new(4, 5)
                    .ok_or_else(|| BenchError::Execution("invalid ownership pct".into()))?,
            },
            basis: "equity_voting".into(),
            valid_from: day1,
            valid_to: None,
        },
        principal,
        day1,
        b"bench:cons-owns",
        &schema,
    )
    .map_err(exec)?
    .map_err(|r| exec(r.message))?;

    let doc = Document {
        book_id,
        kind: 21,
        mime: "text/plain".into(),
        grade: 3,
        retrieved_by: principal,
        bytes: b"bench consolidation source".to_vec(),
    };
    book.add_document(&doc)
        .map_err(exec)?
        .map_err(|r| exec(r.message))?;
    let ev: EvidenceRef = doc.evidence_ref(1);
    let desc = book.seal_text("bench consolidation entry").map_err(exec)?;

    let post_entity = |book: &mut Book,
                       key: &str,
                       entity: &str,
                       debit: &str,
                       credit: &str,
                       amount: i128|
     -> Result<(), BenchError> {
        let legs: Vec<LegPayload> = [(Side::Debit, debit), (Side::Credit, credit)]
            .into_iter()
            .map(|(side, code)| {
                let mut leg =
                    LegPayload::simple(side, account_vid(book_id, code), Amount::new(usd, amount));
                leg.dimension_set =
                    vec![(LEGAL_ENTITY_DIMENSION, entity_value_vid(book_id, entity))];
                leg
            })
            .collect();
        let key_bytes = key.as_bytes().to_vec();
        let proposal = EntryPayload {
            schema_minor: fa_model::entry::SCHEMA_MINOR,
            book_id,
            branch_id: Id128::TRUNK,
            class: EntryClass::ORIGINAL,
            effective_date: day15,
            document_date: None,
            description: desc.clone(),
            effective_period: None,
            unit_totals: EntryPayload::fold_unit_totals(&legs).map_err(exec)?,
            legs,
            control: None,
            base_totals: None,
            origin: EntryOrigin::Intent {
                intent_oid: Oid(domain_digest(b"fa:intent:v1", &[&key_bytes])),
                intent_kind: 1,
            },
            idempotency_key: key_bytes,
            principal_ref: principal,
            session_ref: None,
            evidence: vec![ev],
            supersession: Vec::new(),
            pending: None,
            external_ids: Vec::new(),
            extensions: Vec::new(),
            tags: Vec::new(),
        };
        book.post(PostRequest {
            proposal,
            approvals: Vec::new(),
            plan_certificate: None,
            capability: poster.clone(),
        })
        .map_err(exec)?
        .map_err(|r| exec(r.message))?;
        Ok(())
    };

    post_entity(
        &mut book,
        "bench:cons:p-cap",
        "P",
        "1000",
        "3000",
        2_000_000,
    )?;
    post_entity(
        &mut book,
        "bench:cons:s-cap",
        "S",
        "1000",
        "3000",
        1_000_000,
    )?;
    post_entity(&mut book, "bench:cons:p-inv", "P", "1500", "1000", 800_000)?;
    post_entity(&mut book, "bench:cons:p-ic", "P", "1300", "1000", 100_000)?;
    post_entity(&mut book, "bench:cons:s-ic", "S", "1000", "2300", 100_000)?;

    let mut state = seed;
    for i in 0..entries {
        state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let cents = 100 + i128::from(state % 50_000);
        let entity = if i.is_multiple_of(2) { "S" } else { "P" };
        post_entity(
            &mut book,
            &format!("bench:cons:sale:{i}"),
            entity,
            "1000",
            "4000",
            cents,
        )?;
    }

    let baseline = book
        .consolidation("FY2026-P01", None, &read_cap)
        .map_err(exec)?
        .map_err(|r| exec(r.message))?;
    Ok(ConsolidationBook {
        book,
        read_cap,
        expected_digest: baseline.run_digest,
        entries_posted: entries,
    })
}

impl ConsolidationBook {
    pub fn consolidate(&self) -> Result<ConsolidationSample, BenchError> {
        let start = Instant::now();
        let run = self
            .book
            .consolidation("FY2026-P01", None, &self.read_cap)
            .map_err(exec)?
            .map_err(|r| exec(r.message))?;
        let elapsed_us = micros(start)?;
        if run.run_digest != self.expected_digest {
            return Err(BenchError::Execution(
                "consolidation_branch run_digest drifted between rounds".into(),
            ));
        }
        if run.members.len() < 2 {
            return Err(BenchError::Execution(format!(
                "consolidation_branch expected >= 2 members, got {}",
                run.members.len()
            )));
        }
        Ok(ConsolidationSample {
            elapsed_us,
            entries_consolidated: self.entries_posted,
            members: run.members.len(),
        })
    }
}

// ---------------------------------------------------------------------------
// FA-BENCH-16: cli_first_try_latency
// ---------------------------------------------------------------------------

/// One timed batch of real `fa_cli::entry::fa_with_authority` invocations with
/// full robot-schema verification on every emitted line.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CliLatencySample {
    pub elapsed_us: u64,
    pub invocations_timed: u64,
}

pub struct CliLatencyBench {
    invocations: u64,
    authority: LaunchAuthority,
    argv: Vec<String>,
    _dir: BenchDir,
}

pub fn build_cli_latency(invocations: u64) -> Result<CliLatencyBench, BenchError> {
    if invocations == 0 {
        return Err(BenchError::Execution(
            "cli_first_try_latency needs at least 1 invocation".into(),
        ));
    }
    let (book_dir, keys_path) = build_posted_dir_book("cli-triage", 79)?;
    let authority = LaunchAuthority::new(
        book_dir.0.clone(),
        Some(keys_path),
        "bench-cli-agent",
        LaunchProfile::Agent,
        &["read"],
    )
    .map_err(exec)?;
    Ok(CliLatencyBench {
        invocations,
        authority,
        argv: vec!["triage".into(), "--json".into()],
        _dir: book_dir,
    })
}

impl CliLatencyBench {
    pub fn run_round(&self) -> Result<CliLatencySample, BenchError> {
        let reg = fa_cli::verbs::registry().map_err(exec)?;
        let start = Instant::now();
        let mut completed = 0u64;
        for _ in 0..self.invocations {
            let files = Files {
                cwd: None,
                stdin: Stdin::Missing,
            };
            let (exit, out) =
                fa_cli::entry::fa_with_authority(&self.argv, files, &self.authority, true);
            if exit != 0 {
                return Err(BenchError::Execution(format!(
                    "cli_first_try_latency triage exited {exit}: {}",
                    out.stderr
                )));
            }
            let mut saw_triage = false;
            for line in out.stdout.lines() {
                let event = reg.check_line(line).map_err(exec)?;
                if event == "book_triage" {
                    saw_triage = true;
                }
            }
            if !saw_triage {
                return Err(BenchError::Execution(
                    "cli_first_try_latency emitted no book_triage robot event".into(),
                ));
            }
            completed += 1;
        }
        let elapsed_us = micros(start)?;
        Ok(CliLatencySample {
            elapsed_us,
            invocations_timed: completed,
        })
    }
}

// ---------------------------------------------------------------------------
// FA-BENCH-17: mcp_tool_round_trip
// ---------------------------------------------------------------------------

/// One timed batch of real read-class `fa_mcp::dispatch::run` tool dispatches
/// (`fa_read_trial_balance` against a posted directory book).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct McpRoundTripSample {
    pub elapsed_us: u64,
    pub calls_dispatched: u64,
}

pub struct McpRoundTripBench {
    calls: u64,
    authority: LaunchAuthority,
    invocation: fa_mcp::registry::Invocation,
    _dir: BenchDir,
}

pub fn build_mcp_round_trip(calls: u64) -> Result<McpRoundTripBench, BenchError> {
    if calls == 0 {
        return Err(BenchError::Execution(
            "mcp_tool_round_trip needs at least 1 call".into(),
        ));
    }
    let (book_dir, keys_path) = build_posted_dir_book("mcp-read", 83)?;
    let reg = fa_cli::verbs::registry().map_err(exec)?;
    let mcp = McpRegistry::embedded().map_err(exec)?;
    let tool = mcp
        .tool_by_wire("fa_read_trial_balance")
        .ok_or_else(|| BenchError::Execution("missing fa_read_trial_balance MCP tool".into()))?;
    let tb_args = fa_mcp::dispatch::parse_wire_json("{\"period\":\"FY2026-P01\"}")
        .ok_or_else(|| BenchError::Execution("valid JSON object".into()))?;
    let invocation = tool
        .invocation(&mcp, reg, &tb_args)
        .map_err(|e| exec(format!("{e:?}")))?;
    let authority = LaunchAuthority::new(
        book_dir.0.clone(),
        Some(keys_path),
        "bench-mcp-agent",
        LaunchProfile::Agent,
        &["read"],
    )
    .map_err(exec)?;
    Ok(McpRoundTripBench {
        calls,
        authority,
        invocation,
        _dir: book_dir,
    })
}

impl McpRoundTripBench {
    pub fn run_round(&self) -> Result<McpRoundTripSample, BenchError> {
        let reg = fa_cli::verbs::registry().map_err(exec)?;
        let start = Instant::now();
        let mut completed = 0u64;
        for _ in 0..self.calls {
            let reply =
                fa_mcp::dispatch::run(reg, &self.invocation, &self.authority).map_err(exec)?;
            if reply.exit != 0 || reply.error().is_some() {
                return Err(BenchError::Execution(format!(
                    "mcp_tool_round_trip failed with exit {}: {}",
                    reply.exit, reply.stderr
                )));
            }
            if !reply.lines.iter().any(|l| l.event == "trial_balance") {
                return Err(BenchError::Execution(
                    "mcp_tool_round_trip emitted no trial_balance event".into(),
                ));
            }
            completed += 1;
        }
        let elapsed_us = micros(start)?;
        Ok(McpRoundTripSample {
            elapsed_us,
            calls_dispatched: completed,
        })
    }
}

// ---------------------------------------------------------------------------
// FA-BENCH-19: endurance_sustained_post
// ---------------------------------------------------------------------------

/// One timed sustained disk-backed endurance cycle: atomic batch post +
/// incremental register maintenance + signed checkpoint + offline verification.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EnduranceRoundSample {
    pub elapsed_us: u64,
    pub entries_committed: u64,
    pub leaf_count: u64,
}

pub struct EnduranceBook {
    ledger: Ledger,
    maintain: Capability,
    witness: Capability,
    key: [u8; 32],
    next: u64,
    last_leaf_count: u64,
}

pub fn build_endurance(dir: &Path, seed: u64) -> Result<EnduranceBook, BenchError> {
    if dir.exists() {
        return Err(BenchError::Execution(format!(
            "{} exists; endurance_sustained_post creates its book in a new directory",
            dir.display()
        )));
    }
    let book_id = Id128(*b"FA-BENCH-ENDUR19");
    let (spec, usd) = spec(book_id, "Bench Endurance Book")?;
    let book = Book::create_dir(
        dir,
        BookKeys::for_development(73),
        spec,
        Entropy::deterministic(73),
    )
    .map_err(exec)?;
    let mut ledger = Ledger::prepare(book, book_id, usd, seed)?;
    let operator = principal_vid("operator");
    let maintain = Capability::embedded(operator, &["read", "verify", "maintain"]).map_err(exec)?;
    let witness = Capability::embedded(operator, &["witness"]).map_err(exec)?;
    let key = ledger.book.checkpoint_public_key();
    let initial = ledger
        .book
        .checkpoint(operator, &witness)
        .map_err(exec)?
        .map_err(|r| exec(r.message))?;
    Ok(EnduranceBook {
        ledger,
        maintain,
        witness,
        key,
        next: 0,
        last_leaf_count: initial.stored.state.leaf_count,
    })
}

impl EnduranceBook {
    pub fn run_cycle(&mut self) -> Result<EnduranceRoundSample, BenchError> {
        let first = self.next;
        let members = (first..first + ENDURANCE_BATCH_ENTRIES)
            .map(|i| self.ledger.entry("endur", i))
            .collect::<Result<Vec<_>, _>>()?;
        self.next += ENDURANCE_BATCH_ENTRIES;
        let batch = PostBatch::new(format!("bench:endur-of:{first}").into_bytes(), members)
            .map_err(exec)?;
        let operator = principal_vid("operator");

        let start = Instant::now();
        let posted = self
            .ledger
            .book
            .post_batch(batch, &self.ledger.post)
            .map_err(exec)?
            .map_err(|r| exec(r.message))?;
        for period in &self.ledger.periods {
            self.ledger
                .book
                .advance_registers(operator, &self.maintain, period)
                .map_err(exec)?
                .map_err(|r| exec(r.message))?;
        }
        let cp = self
            .ledger
            .book
            .checkpoint(operator, &self.witness)
            .map_err(exec)?
            .map_err(|r| exec(r.message))?;
        let verified =
            fa_verify::verify_checkpoint(&cp.checkpoint.bytes, &[self.key]).map_err(exec)?;
        let elapsed_us = micros(start)?;

        let committed = if posted.already_recorded {
            0
        } else {
            u64::try_from(posted.entries.len()).map_err(exec)?
        };
        if verified.checkpoint.leaf_count <= self.last_leaf_count {
            return Err(BenchError::Execution(format!(
                "endurance_sustained_post checkpoint leaf_count {} did not advance past {}",
                verified.checkpoint.leaf_count, self.last_leaf_count
            )));
        }
        self.last_leaf_count = verified.checkpoint.leaf_count;
        Ok(EnduranceRoundSample {
            elapsed_us,
            entries_committed: committed,
            leaf_count: verified.checkpoint.leaf_count,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fresh_dir(name: &str) -> PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        std::env::temp_dir().join(format!(
            "fa-bench-surface-{name}-{}-{nanos}",
            std::process::id()
        ))
    }

    #[test]
    fn six_remaining_section_17_workloads_verify_exact_witnesses() {
        let mut mig = build_bulk_migration(1_004, 42).expect("build bulk migration");
        let r_mig = mig.run_round().expect("run bulk migration");
        assert_eq!(r_mig.legs_migrated, 1_004);
        assert_eq!(r_mig.chunks_tied, 2);

        let gt = build_graph_trace(12, 42).expect("build graph trace");
        let r_gt = gt.run_trace().expect("run graph trace");
        assert_eq!(r_gt.entries_traced, 12);
        assert!(
            r_gt.legs_scanned >= 11,
            "expected >= 11 metered flow/trace legs, got {}",
            r_gt.legs_scanned
        );

        let cons = build_consolidation(10, 42).expect("build consolidation");
        let r_cons = cons.consolidate().expect("run consolidation");
        assert_eq!(r_cons.entries_consolidated, 10);
        assert_eq!(r_cons.members, 2);

        let cli = build_cli_latency(4).expect("build cli latency");
        let r_cli = cli.run_round().expect("run cli latency");
        assert_eq!(r_cli.invocations_timed, 4);

        let mcp = build_mcp_round_trip(4).expect("build mcp round trip");
        let r_mcp = mcp.run_round().expect("run mcp round trip");
        assert_eq!(r_mcp.calls_dispatched, 4);

        let dir = fresh_dir("endurance");
        let mut endur = build_endurance(&dir, 42).expect("build endurance");
        let r_e1 = endur.run_cycle().expect("endurance cycle 1");
        let r_e2 = endur.run_cycle().expect("endurance cycle 2");
        assert_eq!(r_e1.entries_committed, ENDURANCE_BATCH_ENTRIES);
        assert_eq!(r_e2.entries_committed, ENDURANCE_BATCH_ENTRIES);
        assert!(r_e2.leaf_count > r_e1.leaf_count);
    }
}
