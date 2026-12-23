#![allow(dead_code, unused_imports)]
//! Shared test harness, fixtures, and oracle helpers for the migration
//! integration test binaries (`tests/migration.rs`,
//! `tests/migration_scratch_replay.rs`, `tests/migration_detail_and_limits.rs`).

pub use std::collections::{BTreeMap, BTreeSet};

pub use asupersync::runtime::{Runtime, RuntimeBuilder};
pub use asupersync::{Budget, Cx};
pub use fa_journal::evidence::{Document, add_document};
pub use fa_journal::migration::{kind, read_run};
pub use fa_journal::*;
pub use fa_model::{
    ApprovalRef, EntryClass, EntryOrigin, EntryPayload, EntryRef, Erasable, EvidenceRef, Id128,
    LegPayload, Oid, PeriodRef, SealKey, Settlement, SymbolTable, account_vid,
};
pub use fa_money::{Amount, Side, UnitId, UnitRegistry};
pub use fa_reference::{
    Account, FullDetailSpec, Intent, Known, Leg, Limit, Oracle, RunSpec, TrialBalance, Verdict,
};
pub use fa_registers::fold_period_at;
pub use fa_time::{DateDay, FiscalCalendar, PeriodState, PeriodTransition};
pub use fgdb::{Database, DatabaseKeys, MemVfs, WriteBatch};
pub use fgdb_types::context::PurposeContexts;
pub use fgdb_types::ids::DatabaseSecurityNamespaceId;
pub use fgdb_types::{CommitSeq, VId};

#[path = "../../../fa-journal/tests/support/signed_approval.rs"]
pub mod signed_approval;

pub const PRINCIPAL: VId = VId(7);
pub const BOB: VId = VId(8);
pub const CAROL: VId = VId(9);
pub const OPENING: &str = "FY2026-OPEN";
pub const P01: &str = "FY2026-P01";
/// Unrestricted accounts in the seeded history. Account "1500" is limited;
/// staged chunks affect it only when their run finalizes.
pub const FREE: [&str; 6] = ["1000", "1200", "2000", "3000", "4000", "6000"];
pub const GO_LIVE_PERIOD: &str = "FY2026-P04";

/// xorshift64*: deterministic, dependency-free.
pub struct Rng(pub u64);
impl Rng {
    pub fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    pub fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
    pub fn chance(&mut self, pct: u64) -> bool {
        self.below(100) < pct
    }
}

pub struct Kernel {
    pub runtime: Runtime,
    pub root: Cx,
    pub db: Database<MemVfs>,
    pub book: BookContext,
    pub vfs: MemVfs,
    /// The legacy trial balance document (Spreadsheet, HumanUpload).
    pub tb: EvidenceRef,
}

impl Kernel {
    pub fn ctx(&self) -> PurposeContexts {
        PurposeContexts::narrow_runtime_root(&self.root)
    }
}

pub fn db_keys() -> DatabaseKeys {
    DatabaseKeys::new(
        [0x6a; 32],
        DatabaseSecurityNamespaceId([0x6b; 32]),
        [0x6c; 32],
    )
}

pub fn usd() -> UnitId {
    UnitRegistry::with_defaults().lookup("USD").unwrap()
}

pub fn opening_date() -> DateDay {
    DateDay::from_ymd(2026, 1, 1).unwrap()
}

pub fn setup() -> (Kernel, Oracle) {
    setup_with(None)
}

/// The fixture book. `go_live`: the book's opening date (plan §7.2) and the
/// live period it starts, which is the one opened; every Normal period before
/// it is born Historical and Locked. `None`: no opening date, and P01 opens.
pub fn setup_with(go_live: Option<(DateDay, &str)>) -> (Kernel, Oracle) {
    setup_with_limit(
        go_live,
        BalanceLimit {
            lower: Some(0),
            upper: None,
            scope: LimitScope::Lifetime,
        },
    )
}

pub fn setup_with_limit(go_live: Option<(DateDay, &str)>, limit: BalanceLimit) -> (Kernel, Oracle) {
    let runtime = RuntimeBuilder::new().build().expect("runtime");
    let root = runtime.request_cx_with_budget(Budget::INFINITE);
    let ctx = PurposeContexts::narrow_runtime_root(&root);
    let vfs = MemVfs::new().expect("memory filesystem");
    let dir = vfs.database_dir();
    let mut db = runtime
        .block_on(async {
            Database::create_with_vfs(&ctx.commit(), vfs.clone(), dir, db_keys()).await
        })
        .expect("open");
    let units = UnitRegistry::with_defaults();
    let usd = units.lookup("USD").unwrap();
    let calendar = FiscalCalendar::monthly("cal", 1, 1).unwrap();
    let book_id = Id128([0x6d; 16]);
    let spec = BookSpec {
        book_id,
        name: "Migration Co".into(),
        base_unit: usd,
        calendar: calendar.clone(),
        time_zone_policy: None,
        entities: Vec::new(),
        opening_date: go_live.map(|(day, _)| day),
    };
    let symbols = SymbolTable::compiled();
    runtime
        .block_on(async { create_book(&mut db, &ctx, &spec, &units, &symbols).await })
        .expect("create_book");
    let book = BookContext {
        book_id,
        calendar: calendar.clone(),
        units,
        seal_key: SealKey([0x11; 32]),
        symbols,
    };
    let mut chart: Vec<AccountSpec> = FREE
        .iter()
        .map(|code| {
            let (ty, normal) = match &code[..1] {
                "1" => (1, 0),
                "2" => (2, 1),
                "3" => (3, 1),
                "4" => (4, 1),
                _ => (5, 0),
            };
            AccountSpec {
                code: (*code).into(),
                name: (*code).into(),
                account_type: ty,
                normal_balance: normal,
                is_leaf: true,
                unit_policy: UnitPolicy::Single(usd),
                parent_code: None,
                limit: None,
            }
        })
        .collect();
    chart.push(AccountSpec {
        code: "1500".into(),
        name: "1500".into(),
        account_type: 1,
        normal_balance: 0,
        is_leaf: true,
        unit_policy: UnitPolicy::Single(usd),
        parent_code: None,
        limit: Some(limit),
    });
    runtime
        .block_on(async {
            install_chart(
                &mut db,
                &ctx,
                &book,
                &chart,
                PRINCIPAL,
                opening_date(),
                b"chart",
                Erasable::seal(&"chart".to_string(), None, &book.seal_key, [5; 32], [6; 24]),
                &Capability::embedded(PRINCIPAL, &["schema_change"]).unwrap(),
            )
            .await
        })
        .expect("kernel")
        .expect("installs");
    runtime
        .block_on(async {
            create_periods(
                &mut db,
                &ctx,
                &book,
                2026,
                fgdb_types::VId(1),
                fa_model::Erasable::seal(
                    &"periods".to_string(),
                    None,
                    &book.seal_key,
                    [1; 32],
                    [2; 24],
                ),
                &fa_journal::Capability::embedded(fgdb_types::VId(1), &["schema_change"]).unwrap(),
            )
            .await
        })
        .expect("periods")
        .expect("admitted");
    let tb_doc = Document {
        book_id,
        kind: 18,
        mime: "text/csv".into(),
        grade: 3,
        retrieved_by: PRINCIPAL,
        bytes: b"account,unit,net\nlegacy trial balance (migration fixture)\n".to_vec(),
    };
    runtime
        .block_on(async { add_document(&mut db, &ctx, &book, &tb_doc).await })
        .expect("kernel")
        .expect("the trial balance document is admitted");
    let mut k = Kernel {
        runtime,
        root,
        db,
        book,
        vfs,
        tb: tb_doc.evidence_ref(1),
    };
    let mut oracle = Oracle::new(calendar);
    for code in FREE.iter().chain(["1500"].iter()) {
        oracle.add_account(Account {
            code: (*code).into(),
            is_leaf: true,
            unit: Some(usd.0),
        });
    }
    oracle.set_limit(
        "1500",
        Limit {
            normal: fa_reference::Side::Debit,
            lower: limit.lower,
            upper: limit.upper,
            per_period: limit.scope == LimitScope::Period,
        },
    );
    if let Some((day, _)) = go_live {
        oracle.set_opening_date(day);
    }
    oracle.create_periods(2026);
    // The Opening period is Locked for the run: walked there when it is a
    // live period, born Locked when it precedes the book's opening date
    // (the pre_opening rule, ruling 3685).
    let born_locked = oracle.period_state(OPENING) == Some(PeriodState::Locked);
    let transitions = if born_locked {
        Vec::new()
    } else {
        vec![
            PeriodTransition::Open,
            PeriodTransition::SoftClose,
            PeriodTransition::Close,
            PeriodTransition::Lock,
        ]
    };
    for (i, t) in transitions.into_iter().enumerate() {
        transition(&mut k, OPENING, t, &format!("lock-opening-{i}"));
        oracle.transition(OPENING, t).expect("oracle");
    }
    let live = go_live.map_or(P01, |(_, code)| code);
    transition(&mut k, live, PeriodTransition::Open, "open-live");
    oracle
        .transition(live, PeriodTransition::Open)
        .expect("oracle");
    (k, oracle)
}

pub fn transition(k: &mut Kernel, code: &str, t: PeriodTransition, key: &str) {
    // Lock is dual-controlled (sod_policy.toml): Bob approves exactly the
    // proposal this transition commits. Lock is legal only from Closed.
    let approvals = if matches!(t, PeriodTransition::Lock) {
        let digest = transition_proposal(
            &k.book,
            &fa_journal::policy::calendar_period(&k.book, code).expect("calendar period"),
            PeriodState::Closed,
            PeriodState::Locked,
            PRINCIPAL,
            1,
            key.as_bytes(),
            sealed(&k.book, "period"),
        )
        .proposal_digest()
        .expect("digest");
        approve_by(k, digest, &[BOB])
    } else {
        Vec::new()
    };
    let ctx = k.ctx();
    let db = &mut k.db;
    let book = &k.book;
    let desc = sealed(book, "period");
    k.runtime
        .block_on(async move {
            transition_period(
                db,
                &ctx,
                book,
                code,
                t,
                PRINCIPAL,
                1,
                key.as_bytes(),
                desc,
                &capability(&["close"]),
                &approvals,
            )
            .await
        })
        .expect("kernel")
        .expect("transition");
}

/// Sealed with fixed salt and nonce, so a retried proposal is byte-identical.
pub fn sealed(book: &BookContext, text: &str) -> Erasable<String> {
    Erasable::seal(&text.to_string(), None, &book.seal_key, [1; 32], [2; 24])
}

pub fn leg(side: fa_reference::Side, account: &str, mantissa: i128) -> Leg {
    Leg {
        side,
        account: account.into(),
        unit: usd().0,
        entity: None,
        mantissa,
    }
}

pub fn chunk_intent(key: &str, legs: Vec<Leg>) -> Intent {
    Intent {
        class: "Migration".into(),
        date: opening_date(),
        discriminator: Some(OPENING.into()),
        legs,
        key: key.as_bytes().to_vec(),
        ops: vec!["post".into(), "migrate".into()],
        approvals: 2,
        reverses: None,
        supersession_reason: 1,
        resolves: None,
        settles: Vec::new(),
    }
}

pub fn trunk_intent(key: &str, legs: Vec<Leg>) -> Intent {
    Intent {
        class: "Original".into(),
        date: DateDay::from_ymd(2026, 1, 15).unwrap(),
        discriminator: None,
        legs,
        key: key.as_bytes().to_vec(),
        ops: vec!["post".into()],
        approvals: 0,
        reverses: None,
        supersession_reason: 1,
        resolves: None,
        settles: Vec::new(),
    }
}

pub fn body_of(k: &Kernel, spec: &RunSpec) -> RunBody {
    RunBody {
        book_id: k.book.book_id,
        run_key: spec.key.clone(),
        source_system: "legacy-gl".into(),
        mode: if spec.full_detail.is_some() {
            RunMode::FullDetail
        } else if spec.periods.is_empty() {
            RunMode::OpeningOnly
        } else {
            RunMode::PeriodBalances
        },
        trial_balance: k.tb.document_oid,
        opening_date: spec.opening_date,
        lines: spec
            .lines
            .iter()
            .map(|(a, u, m)| TrialBalanceLine {
                account_code: a.clone(),
                unit: UnitId(*u),
                mantissa: *m,
            })
            .collect(),
        // Each elapsed period's trial balance is stated in the fixture
        // document too (one document may state several).
        periods: spec
            .periods
            .iter()
            .map(|(code, lines)| PeriodBalance {
                period_code: code.clone(),
                trial_balance: k.tb.document_oid,
                lines: lines
                    .iter()
                    .map(|(a, u, m)| TrialBalanceLine {
                        account_code: a.clone(),
                        unit: UnitId(*u),
                        mantissa: *m,
                    })
                    .collect(),
            })
            .collect(),
        detail_base: spec
            .full_detail
            .as_ref()
            .map(|f| {
                f.detail_base
                    .iter()
                    .map(|(a, u, m)| TrialBalanceLine {
                        account_code: a.clone(),
                        unit: UnitId(*u),
                        mantissa: *m,
                    })
                    .collect()
            })
            .unwrap_or_default(),
        sole_opening_source: spec.full_detail.as_ref().is_some_and(|f| f.sole),
    }
}

/// A trial balance in USD from `(account, net in debit sign)`, zero lines
/// omitted, ascending by account.
pub fn usd_lines(nets: &[(&str, i128)]) -> Vec<(String, u32, i128)> {
    let mut out: Vec<(String, u32, i128)> = nets
        .iter()
        .filter(|(_, m)| *m != 0)
        .map(|(a, m)| ((*a).to_string(), usd().0, *m))
        .collect();
    out.sort();
    out
}

/// Create fiscal year `fy`'s periods on both sides.
pub fn create_year(k: &mut Kernel, oracle: &mut Oracle, fy: i32) {
    let ctx = k.ctx();
    let (db, book) = (&mut k.db, &k.book);
    k.runtime
        .block_on(async move {
            create_periods(
                db,
                &ctx,
                book,
                fy,
                fgdb_types::VId(1),
                fa_model::Erasable::seal(
                    &"periods".to_string(),
                    None,
                    &book.seal_key,
                    [1; 32],
                    [2; 24],
                ),
                &fa_journal::Capability::embedded(fgdb_types::VId(1), &["schema_change"]).unwrap(),
            )
            .await
        })
        .expect("periods")
        .expect("admitted");
    oracle.create_periods(fy);
}

pub fn capability(ops: &[&str]) -> Capability {
    Capability::embedded(PRINCIPAL, ops).expect("registered ops")
}

/// Bob and Carol (Humans, `approve`) approve `digest`.
pub fn approve(k: &mut Kernel, digest: [u8; 32]) -> Vec<ApprovalRef> {
    approve_by(k, digest, &[BOB, CAROL])
}

/// Each of `approvers` (Humans, `approve`) approves `digest`.
pub fn approve_by(k: &mut Kernel, digest: [u8; 32], approvers: &[VId]) -> Vec<ApprovalRef> {
    let mut out = Vec::new();
    for &who in approvers {
        let ctx = k.ctx();
        let db = &mut k.db;
        let book = &k.book;
        let req = ApprovalRequest {
            capability: Capability::embedded(who, &["approve"]).expect("approve"),
            approved_proposal_digest: digest,
            role: 0,
        };
        let approved = k
            .runtime
            .block_on(signed_approval::approve(db, &ctx, book, req, None))
            .expect("kernel")
            .expect("approval recorded");
        out.push(approved.approval());
    }
    out
}

pub fn kernel_open(
    k: &mut Kernel,
    spec: &RunSpec,
    key: &str,
    ops: &[&str],
) -> Result<RunControlled, Refusal> {
    let body = body_of(k, spec);
    let proposal = open_proposal(
        &k.book,
        PRINCIPAL,
        &body,
        vec![k.tb],
        key.as_bytes(),
        sealed(&k.book, "open run"),
    )
    .expect("proposal");
    let req = RunControlRequest {
        proposal,
        capability: capability(ops),
        approvals: Vec::new(),
    };
    let ctx = k.ctx();
    let db = &mut k.db;
    let book = &k.book;
    k.runtime
        .block_on(async move { open_run(db, &ctx, book, &body, req).await })
        .expect("kernel")
}

/// How a planted chunk departs from a well-formed one.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Shape {
    Chunk,
    /// Migration class with an ordinary Intent origin: no run named.
    NoRun,
    /// An Original carrying migration provenance.
    ProvenanceOnOriginal,
}

pub fn chunk_payload(
    k: &Kernel,
    run: VId,
    intent: &Intent,
    shape: Shape,
    legacy_ns: Option<i64>,
) -> EntryPayload {
    let legs: Vec<LegPayload> = intent
        .legs
        .iter()
        .map(|l| {
            LegPayload::simple(
                if l.side == fa_reference::Side::Debit {
                    Side::Debit
                } else {
                    Side::Credit
                },
                account_vid(k.book.book_id, &l.account),
                Amount::new(UnitId(l.unit), l.mantissa),
            )
        })
        .collect();
    let unit_totals = EntryPayload::fold_unit_totals(&legs).expect("small amounts");
    let origin = match shape {
        Shape::NoRun => EntryOrigin::Intent {
            intent_oid: Oid([1; 32]),
            intent_kind: 1,
        },
        Shape::Chunk | Shape::ProvenanceOnOriginal => EntryOrigin::Migration {
            run_ref: run,
            source_system: "legacy-gl".into(),
            source_id: Erasable::seal(
                &format!("JE-{}", String::from_utf8_lossy(&intent.key)),
                None,
                &k.book.seal_key,
                [3; 32],
                [4; 24],
            ),
            source_recorded_at_ns: legacy_ns,
            source_entered_by: None,
            source_approved_by: None,
            batch_oid: Oid([5; 32]),
        },
    };
    EntryPayload {
        schema_minor: 0,
        book_id: k.book.book_id,
        branch_id: Id128::TRUNK,
        class: EntryClass::from_name(&intent.class).expect("registered class"),
        effective_date: intent.date,
        document_date: None,
        description: sealed(&k.book, "migrated"),
        effective_period: intent.discriminator.as_ref().map(|c| PeriodRef {
            calendar: "cal".into(),
            code: c.clone(),
        }),
        legs,
        control: None,
        unit_totals,
        base_totals: None,
        idempotency_key: intent.key.clone(),
        origin,
        principal_ref: PRINCIPAL,
        session_ref: None,
        evidence: vec![k.tb],
        supersession: Vec::new(),
        pending: None,
        external_ids: Vec::new(),
        extensions: Vec::new(),
        tags: Vec::new(),
    }
}

pub fn kernel_post(
    k: &mut Kernel,
    proposal: EntryPayload,
    ops: &[&str],
    approved: bool,
) -> Result<Posted, Refusal> {
    let approvals = if approved {
        approve(k, proposal.proposal_digest().expect("digest"))
    } else {
        Vec::new()
    };
    let req = PostRequest {
        proposal,
        approvals,
        capability: capability(ops),
        plan_certificate: None,
    };
    let ctx = k.ctx();
    let db = &mut k.db;
    let book = &k.book;
    k.runtime
        .block_on(async move { post(db, &ctx, book, req).await })
        .expect("kernel")
}

pub fn kernel_plan(k: &Kernel, run: VId, control: u8, key: &str) -> Result<EntryPayload, Refusal> {
    plan_run_transition(
        &k.db,
        &k.book,
        run,
        control,
        PRINCIPAL,
        key.as_bytes(),
        sealed(&k.book, "run transition"),
    )
    .expect("kernel")
}

pub fn kernel_transition(
    k: &mut Kernel,
    proposal: EntryPayload,
    approved: bool,
) -> Result<RunControlled, Refusal> {
    let approvals = if approved {
        approve(k, proposal.proposal_digest().expect("digest"))
    } else {
        Vec::new()
    };
    let req = RunControlRequest {
        proposal,
        capability: capability(&["post", "migrate"]),
        approvals,
    };
    let ctx = k.ctx();
    let db = &mut k.db;
    let book = &k.book;
    k.runtime
        .block_on(async move { transition_run(db, &ctx, book, req).await })
        .expect("kernel")
}

/// A kernel verdict and an oracle verdict must name the same outcome.
pub fn agree(
    step: u64,
    what: &str,
    kernel: Result<(), &'static str>,
    oracle: Result<(), &'static str>,
) {
    assert_eq!(kernel, oracle, "step {step}: {what}");
}

pub fn code_of<T>(r: &Result<T, Refusal>) -> Result<(), &'static str> {
    r.as_ref().map(|_| ()).map_err(|e| e.code)
}

/// What a kernel post did: posted, recorded, or refused.
pub fn outcome_kind(r: &Result<Posted, Refusal>) -> &'static str {
    match r {
        Ok(Posted::Committed { .. }) => "posted",
        Ok(Posted::AlreadyRecorded { .. }) => "recorded",
        Err(_) => "refused",
    }
}

/// What the oracle did, in [`outcome_kind`]'s words.
pub fn verdict_kind(v: &Verdict) -> &'static str {
    match v {
        Verdict::Posted { .. } => "posted",
        Verdict::Recorded { .. } => "recorded",
        Verdict::Refused { .. } => "refused",
    }
}

pub fn verdict_code(v: &Verdict) -> Result<(), &'static str> {
    match v {
        Verdict::Posted { .. } | Verdict::Recorded { .. } => Ok(()),
        Verdict::Refused { code } => Err(code),
    }
}

/// The kernel's fold of `period` at `seq` against the oracle's at `known`.
pub fn assert_fold(
    k: &Kernel,
    oracle: &Oracle,
    period: &str,
    seq: CommitSeq,
    known: Known,
    step: u64,
) {
    let fold = fold_period_at(&k.db, &k.book, period, Some(seq)).expect("fold");
    let codes: BTreeMap<VId, &str> = FREE
        .iter()
        .chain(["1500"].iter())
        .map(|c| (account_vid(k.book.book_id, c), *c))
        .collect();
    let kernel: BTreeMap<(String, u32), (i128, i128, u64)> = fold
        .cells
        .iter()
        .map(|c| {
            (
                (codes[&c.key.account].to_string(), c.key.unit_id),
                (c.debits, c.credits, c.entry_count),
            )
        })
        .collect();
    let model: BTreeMap<(String, u32), (i128, i128, u64)> = oracle
        .activity_known(&[period], known)
        .into_iter()
        .map(|(key, c)| {
            (
                key,
                (
                    c.debits.to_i128().unwrap(),
                    c.credits.to_i128().unwrap(),
                    c.entry_count,
                ),
            )
        })
        .collect();
    assert_eq!(
        kernel, model,
        "step {step}: {period} at {} vs {known:?}",
        seq.0
    );
}

/// A balanced run: `chunks` two-leg pairs over the free accounts; the
/// declared lines are their net per account (debit sign), zeros dropped.
pub fn plan_run(rng: &mut Rng, key: &str) -> (RunSpec, Vec<Vec<Leg>>) {
    loop {
        let n = 2 + rng.below(3) as usize;
        let mut chunks = Vec::new();
        let mut net: BTreeMap<String, i128> = BTreeMap::new();
        for _ in 0..n {
            let a = FREE[rng.below(6) as usize];
            let mut b = FREE[rng.below(6) as usize];
            while b == a {
                b = FREE[rng.below(6) as usize];
            }
            let x = 1 + i128::from(rng.below(50_000));
            *net.entry(a.into()).or_default() += x;
            *net.entry(b.into()).or_default() -= x;
            chunks.push(vec![
                leg(fa_reference::Side::Debit, a, x),
                leg(fa_reference::Side::Credit, b, x),
            ]);
        }
        let lines: Vec<(String, u32, i128)> = net
            .into_iter()
            .filter(|(_, m)| *m != 0)
            .map(|(a, m)| (a, usd().0, m))
            .collect();
        if !lines.is_empty() {
            return (
                RunSpec {
                    key: key.into(),
                    opening_date: opening_date(),
                    lines,
                    periods: Vec::new(),
                    full_detail: None,
                },
                chunks,
            );
        }
    }
}

pub struct LiveRun {
    pub vid: VId,
    pub oracle: usize,
    pub chunks: Vec<Vec<Leg>>,
    pub posted: usize,
    /// Chunk keys, reused verbatim by a retry run.
    pub prefix: String,
    pub key: String,
    /// Each posted chunk's legacy timestamp (an identical retry repeats it).
    pub legacy: Vec<Option<i64>>,
}

#[derive(Default)]
pub struct Floors {
    pub opened: usize,
    pub chunks: usize,
    pub finalized: usize,
    pub abandoned: usize,
    pub retried: usize,
    pub legacy_timestamps: usize,
    pub recorded: usize,
    pub trunk: usize,
    pub refused: BTreeMap<&'static str, usize>,
    pub known_checks: usize,
}

pub fn refuse(f: &mut Floors, code: &'static str) {
    *f.refused.entry(code).or_default() += 1;
}

/// Drop the handle (a crash) and reopen the store over the same in-memory
/// filesystem: exactly what committed survives.
pub fn crash_and_reopen(k: Kernel) -> Kernel {
    let Kernel {
        runtime,
        root,
        db,
        book,
        vfs,
        tb,
    } = k;
    drop(db);
    let ctx = PurposeContexts::narrow_runtime_root(&root);
    let dir = vfs.database_dir();
    let db = runtime
        .block_on(async {
            Database::open_with_vfs(&ctx.commit(), vfs.clone(), dir, db_keys()).await
        })
        .expect("reopen after the crash");
    Kernel {
        runtime,
        root,
        db,
        book,
        vfs,
        tb,
    }
}

/// The Opening period's fold as `account → net` (debit sign), zeros dropped.
pub fn opening_net(k: &Kernel, at: Option<CommitSeq>) -> BTreeMap<String, i128> {
    let codes: BTreeMap<VId, &str> = FREE
        .iter()
        .map(|c| (account_vid(k.book.book_id, c), *c))
        .collect();
    fold_period_at(&k.db, &k.book, OPENING, at)
        .expect("fold")
        .cells
        .iter()
        .map(|c| {
            (
                codes[&c.key.account].to_string(),
                c.net().expect("cell net fits in i128"),
            )
        })
        .filter(|(_, net)| *net != 0)
        .collect()
}

pub fn declared(spec: &RunSpec) -> BTreeMap<String, i128> {
    spec.lines.iter().map(|(a, _, m)| (a.clone(), *m)).collect()
}

pub fn post_chunk(k: &mut Kernel, run: VId, key: &str, legs: Vec<Leg>) -> Posted {
    let intent = chunk_intent(key, legs);
    let proposal = chunk_payload(k, run, &intent, Shape::Chunk, None);
    kernel_post(k, proposal, &["post", "migrate"], true).expect("the chunk stages")
}

pub fn empty_scratch(k: &Kernel) -> Database<MemVfs> {
    let ctx = k.ctx();
    k.runtime
        .block_on(async { Database::open_memory(&ctx.commit(), db_keys()).await })
        .expect("a fresh scratch database")
}

pub fn replay(
    k: &mut Kernel,
    target: &mut Database<MemVfs>,
    prefix: CommitSeq,
) -> Result<SeqMap, Refusal> {
    let ctx = k.ctx();
    let (db, book, runtime) = (&mut k.db, &k.book, &k.runtime);
    runtime
        .block_on(async move { replay_into(db, target, &ctx, book, Some(prefix)).await })
        .expect("kernel")
}

pub fn verify(k: &Kernel, target: &Database<MemVfs>, map: &SeqMap) -> Result<(), Refusal> {
    fa_registers::replay::verify_replay(&k.db, target, &k.book, map)
        .expect("kernel")
        .map(|_| ())
}

/// A scratch book's fold of `period` at `scratch_seq` against the oracle.
pub fn assert_scratch_fold(
    k: &Kernel,
    scratch: &Database<MemVfs>,
    oracle: &Oracle,
    period: &str,
    scratch_seq: CommitSeq,
    known: Known,
) {
    let codes: BTreeMap<VId, &str> = FREE
        .iter()
        .chain(["1500"].iter())
        .map(|c| (account_vid(k.book.book_id, c), *c))
        .collect();
    let fold = fold_period_at(scratch, &k.book, period, Some(scratch_seq)).expect("scratch fold");
    let got: BTreeMap<(String, u32), (i128, i128)> = fold
        .cells
        .iter()
        .map(|c| {
            (
                (codes[&c.key.account].to_string(), c.key.unit_id),
                (c.debits, c.credits),
            )
        })
        .collect();
    let want: BTreeMap<(String, u32), (i128, i128)> = oracle
        .activity_known(&[period], known)
        .into_iter()
        .map(|(key, c)| {
            (
                key,
                (c.debits.to_i128().unwrap(), c.credits.to_i128().unwrap()),
            )
        })
        .collect();
    assert_eq!(
        got, want,
        "{period} at scratch {} vs {known:?}",
        scratch_seq.0
    );
}

pub fn kernel_post_req(k: &mut Kernel, req: PostRequest) -> Result<Posted, Refusal> {
    let ctx = k.ctx();
    let db = &mut k.db;
    let book = &k.book;
    k.runtime
        .block_on(async move { post(db, &ctx, book, req).await })
        .expect("kernel")
}

/// A raw substrate write (planted history fa itself never produces).
pub fn write_raw(k: &mut Kernel, batch: WriteBatch) {
    let ctx = k.ctx();
    let db = &mut k.db;
    k.runtime
        .block_on(async move { db.write(&ctx.commit(), batch).await })
        .expect("raw write");
}

pub fn go_live() -> DateDay {
    DateDay::from_ymd(2026, 4, 1).unwrap()
}

/// A chunk staged in elapsed period `period`, dated `date` inside it.
pub fn period_chunk(key: &str, period: Option<&str>, date: DateDay, legs: Vec<Leg>) -> Intent {
    Intent {
        date,
        discriminator: period.map(str::to_string),
        ..chunk_intent(key, legs)
    }
}

/// Stage `intent` into `run` on both sides; both must agree on the verdict.
pub fn stage_both(
    k: &mut Kernel,
    oracle: &mut Oracle,
    run: (VId, usize),
    intent: &Intent,
    step: u64,
    what: &str,
) -> Result<(), &'static str> {
    let proposal = chunk_payload(k, run.0, intent, Shape::Chunk, None);
    let kernel = kernel_post(k, proposal, &["post", "migrate"], true);
    let model = oracle.post_migration(run.1, intent);
    agree(step, what, code_of(&kernel), verdict_code(&model));
    code_of(&kernel)
}

/// A legacy trial balance over cash 1000, equity 3000, revenue 4000, expense
/// 6000 and payables 2000 (zero lines omitted, ascending by account).
pub fn tb(cash: i128, payables: i128, revenue: i128, expense: i128) -> Vec<(String, u32, i128)> {
    [
        ("1000", cash),
        ("2000", payables),
        ("3000", -10_000),
        ("4000", revenue),
        ("6000", expense),
    ]
    .into_iter()
    .filter(|(_, m)| *m != 0)
    .map(|(a, m)| (a.to_string(), usd().0, m))
    .collect()
}

/// Stage each chunk on both sides; every one must stage.
pub fn stage_all(
    k: &mut Kernel,
    oracle: &mut Oracle,
    run: (VId, usize),
    chunks: &[Intent],
    what: &str,
) {
    for (i, intent) in chunks.iter().enumerate() {
        stage_both(k, oracle, run, intent, i as u64, what).expect("stages");
    }
}

/// Finalize `run` on both sides, planned over `chunks` chunks.
pub fn finalize_both(
    k: &mut Kernel,
    oracle: &mut Oracle,
    run: (VId, usize),
    chunks: usize,
    key: &str,
) {
    let ops = vec!["post".to_string(), "migrate".to_string()];
    let plan = kernel_plan(k, run.0, kind::FINALIZE, key).expect("ties out");
    kernel_transition(k, plan, true).expect("finalizes");
    oracle
        .finalize_run(run.1, chunks, key.as_bytes(), &ops, 2)
        .expect("oracle finalizes");
}

pub fn full_detail(
    key: &str,
    lines: TrialBalance,
    periods: Vec<(String, TrialBalance)>,
    detail_base: TrialBalance,
    sole: bool,
) -> RunSpec {
    RunSpec {
        key: key.into(),
        opening_date: opening_date(),
        lines,
        periods,
        full_detail: Some(FullDetailSpec { detail_base, sole }),
    }
}
