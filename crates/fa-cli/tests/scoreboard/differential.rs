//! Executable scoreboard differential probe for Gate G1-05 (`fa-2ihd`, plan §19):
//! "the reference differential over model-generated histories".
//!
//! Drives the real `fa-journal` posting kernel and `fa-registers` maintainer
//! alongside the independent `fa-reference::Oracle` over deterministic,
//! model-generated histories covering ordinary postings, adjustments, reversals,
//! pending holds, posting & voiding resolutions, open-item settlements, exact &
//! conflicting idempotency retries, period transitions (with dual-control
//! approvals), and adversarial refusals; compares every step verdict, every
//! maintained register cell (posted & pending), and a full serial replay; and
//! proves via a planted divergence + `ddmin` shrinker that disagreement fails
//! loudly and reduces to a minimal counterexample.

use std::collections::BTreeSet;

use asupersync::runtime::{Runtime, RuntimeBuilder};
use asupersync::{Budget, Cx};
use fa_journal::evidence::{Document, add_document};
use fa_journal::{
    AccountSpec, ApprovalRequest, BookContext, BookSpec, Capability, PeriodRow, PostRequest,
    Posted, Refusal, TimeZonePolicy, UnitPolicy, create_book, create_periods, install_chart, post,
    transition_period, transition_proposal,
};
use fa_model::{
    ControlPayload, Disposition, EntryClass, EntryOrigin, EntryPayload, EntryRef, Erasable,
    EvidenceRef, Id128, LegPayload, Oid, Pending, PeriodRef, SealKey, Settlement, Supersession,
    SupersessionKind, SymbolTable, account_vid,
};
use fa_money::{Amount, Side, UnitId, UnitRegistry};
use fa_reference::{Account, Intent, Leg, Oracle, Resolve, Settle, Verdict};
use fa_registers::{advance, fold_period, verify_period};
use fa_time::{DateDay, FiscalCalendar, PeriodKind, PeriodState, PeriodTransition};
use fgdb::{Database, DatabaseKeys, MemVfs};
use fgdb_types::VId;
use fgdb_types::context::PurposeContexts;
use fgdb_types::ids::DatabaseSecurityNamespaceId;

use super::ProbeOutcome;

#[path = "../../../fa-journal/tests/support/signed_approval.rs"]
mod signed_approval;

const PRINCIPAL: VId = VId(7);
const SEED_COUNT: u64 = 4;
const STEPS_PER_SEED: usize = 120;

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }

    fn chance(&mut self, pct: u64) -> bool {
        self.below(100) < pct
    }
}

fn splitmix(mut x: u64) -> u64 {
    x = x.wrapping_add(0x9E37_79B9_7F4A_7C15);
    x = (x ^ (x >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    x ^ (x >> 31)
}

struct Harness {
    runtime: Runtime,
    root: Cx,
    db: Database<MemVfs>,
    book: BookContext,
    evidence: Vec<EvidenceRef>,
}

impl Harness {
    fn ctx(&self) -> PurposeContexts {
        PurposeContexts::narrow_runtime_root(&self.root)
    }
}

fn setup() -> (Harness, Oracle, Vec<String>) {
    let runtime = RuntimeBuilder::new().build().expect("runtime");
    let root = runtime.request_cx_with_budget(Budget::INFINITE);
    let ctx = PurposeContexts::narrow_runtime_root(&root);
    let vfs = MemVfs::new().expect("memory vfs");
    let dir = vfs.database_dir();
    let keys = DatabaseKeys::new(
        [0x7a; 32],
        DatabaseSecurityNamespaceId([0x7b; 32]),
        [0x7c; 32],
    );
    let mut db = runtime
        .block_on(async { Database::create_with_vfs(&ctx.commit(), vfs, dir, keys).await })
        .expect("create db");
    let units = UnitRegistry::with_defaults();
    let usd = units.lookup("USD").expect("USD unit");
    let calendar = FiscalCalendar::monthly("cal", 1, 1).expect("monthly calendar");
    let book_id = Id128([0xd1; 16]);
    let spec = BookSpec {
        book_id,
        name: "G1-05 Diff Co".into(),
        base_unit: usd,
        calendar: calendar.clone(),
        time_zone_policy: Some(TimeZonePolicy::Utc),
        entities: Vec::new(),
        opening_date: None,
    };
    let symbols = SymbolTable::compiled();
    runtime
        .block_on(async { create_book(&mut db, &ctx, &spec, &units, &symbols).await })
        .expect("create book");
    let book = BookContext {
        book_id,
        calendar: calendar.clone(),
        units,
        seal_key: SealKey([0x11; 32]),
        symbols,
    };
    let accounts: &[(&str, u8, bool)] = &[
        ("1000", 1, true),
        ("1200", 1, true),
        ("4000", 4, true),
        ("6000", 5, true),
        ("1", 1, false),
    ];
    let chart: Vec<AccountSpec> = accounts
        .iter()
        .map(|(code, ty, leaf)| AccountSpec {
            code: (*code).into(),
            name: (*code).into(),
            account_type: *ty,
            normal_balance: 0,
            is_leaf: *leaf,
            unit_policy: UnitPolicy::Single(usd),
            parent_code: None,
            limit: None,
        })
        .collect();
    let day = DateDay::from_ymd(2026, 1, 1).expect("2026-01-01");
    runtime
        .block_on(async {
            install_chart(
                &mut db,
                &ctx,
                &book,
                &chart,
                PRINCIPAL,
                day,
                b"g1-05-chart",
                Erasable::seal(&"chart".to_string(), None, &book.seal_key, [5; 32], [6; 24]),
                &Capability::embedded(PRINCIPAL, &["schema_change"]).expect("cap"),
            )
            .await
        })
        .expect("kernel")
        .expect("install chart");
    let (_, periods) = runtime
        .block_on(async {
            create_periods(
                &mut db,
                &ctx,
                &book,
                2026,
                VId(1),
                Erasable::seal(
                    &"periods".to_string(),
                    None,
                    &book.seal_key,
                    [1; 32],
                    [2; 24],
                ),
                &Capability::embedded(VId(1), &["schema_change"]).expect("cap"),
            )
            .await
        })
        .expect("kernel")
        .expect("create periods");
    let normal: Vec<String> = periods
        .iter()
        .filter(|p| p.kind == PeriodKind::Normal)
        .map(|p| p.code.clone())
        .collect();
    let source = Document {
        book_id: book.book_id,
        kind: 1,
        mime: "text/plain".into(),
        grade: 3,
        retrieved_by: PRINCIPAL,
        bytes: b"INVOICE (G1-05 differential fixture source)".to_vec(),
    };
    runtime
        .block_on(async { add_document(&mut db, &ctx, &book, &source).await })
        .expect("kernel")
        .expect("add doc");
    let evidence = vec![source.evidence_ref(1)];

    let mut oracle = Oracle::new(calendar);
    for (code, _, leaf) in accounts {
        oracle.add_account(Account {
            code: (*code).into(),
            is_leaf: *leaf,
            unit: Some(usd.0),
        });
    }
    oracle.create_periods(2026);
    (
        Harness {
            runtime,
            root,
            db,
            book,
            evidence,
        },
        oracle,
        normal,
    )
}

fn kernel_request(k: &Harness, intent: &Intent, usd: UnitId, refs: &[EntryRef]) -> PostRequest {
    let mut legs: Vec<LegPayload> = intent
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
                Amount::new(usd, l.mantissa),
            )
        })
        .collect();
    for s in &intent.settles {
        legs[s.leg].settles.push(Settlement {
            target: refs[s.target],
            ordinal: u16::try_from(s.ordinal).expect("ordinal"),
            amount: Amount::new(usd, s.mantissa),
        });
    }
    let unit_totals = EntryPayload::fold_unit_totals(&legs).expect("unit totals");
    let pending = match (intent.class.as_str(), &intent.resolves) {
        ("Pending", _) => Some(Pending {
            timeout_ns: None,
            resolution_of: None,
            disposition: None,
        }),
        (_, Some(r)) => Some(Pending {
            timeout_ns: None,
            resolution_of: Some(refs[r.target]),
            disposition: Some(match &r.posts {
                Some(ordinals) => Disposition::Posts {
                    source_ordinals: ordinals.clone(),
                },
                None => Disposition::Voids,
            }),
        }),
        _ => None,
    };
    let control = match &pending {
        Some(Pending {
            disposition: Some(Disposition::Voids),
            ..
        }) => Some(ControlPayload::ReservationRelease),
        _ => None,
    };
    let supersession = intent
        .reverses
        .map(|i| {
            vec![Supersession {
                target: refs[i],
                kind: SupersessionKind::Reverses,
                reason_code: intent.supersession_reason,
            }]
        })
        .unwrap_or_default();
    let proposal = EntryPayload {
        schema_minor: 0,
        book_id: k.book.book_id,
        branch_id: Id128::TRUNK,
        class: EntryClass::from_name(&intent.class).expect("registered class"),
        effective_date: intent.date,
        document_date: None,
        description: Erasable::seal(
            &"g1-05".to_string(),
            None,
            &k.book.seal_key,
            [1; 32],
            [2; 24],
        ),
        effective_period: intent.discriminator.as_ref().map(|c| PeriodRef {
            calendar: "cal".into(),
            code: c.clone(),
        }),
        legs,
        control,
        unit_totals,
        base_totals: None,
        idempotency_key: intent.key.clone(),
        origin: EntryOrigin::Intent {
            intent_oid: Oid([1; 32]),
            intent_kind: 1,
        },
        principal_ref: PRINCIPAL,
        session_ref: None,
        evidence: k.evidence.clone(),
        supersession,
        pending,
        external_ids: Vec::new(),
        extensions: Vec::new(),
        tags: Vec::new(),
    };
    let ops: Vec<&str> = intent.ops.iter().map(String::as_str).collect();
    PostRequest {
        proposal,
        approvals: Vec::new(),
        plan_certificate: None,
        capability: Capability::embedded(PRINCIPAL, &ops).expect("ops"),
    }
}

fn kernel_post(
    k: &mut Harness,
    intent: &Intent,
    usd: UnitId,
    refs: &[EntryRef],
) -> Result<Posted, Refusal> {
    let req = kernel_request(k, intent, usd, refs);
    let ctx = k.ctx();
    let db = &mut k.db;
    let book = &k.book;
    k.runtime
        .block_on(async move { post(db, &ctx, book, req).await })
        .expect("kernel error")
}

fn transition_both(
    k: &mut Harness,
    oracle: &mut Oracle,
    code: &str,
    t: PeriodTransition,
    step: u64,
) -> Result<bool, String> {
    let desc = Erasable::seal(
        &"period".to_string(),
        None,
        &k.book.seal_key,
        [3; 32],
        [4; 24],
    );
    let from =
        k.db.vertex(fa_model::period_vid(&k.book.calendar.id, code))
            .map_err(|e| format!("read period {code}: {e}"))?
            .map(|row| PeriodRow::decode(&row).expect("period row").state);
    let approvals = match (from, t) {
        (Some(from), PeriodTransition::Lock | PeriodTransition::Reopen { .. }) => {
            match fa_time::period::transition(from, t) {
                Ok(to) => {
                    let digest = transition_proposal(
                        &k.book,
                        &fa_journal::policy::calendar_period(&k.book, code)
                            .expect("calendar period"),
                        from,
                        to,
                        PRINCIPAL,
                        1,
                        format!("t-{step}").as_bytes(),
                        desc.clone(),
                    )
                    .proposal_digest()
                    .expect("digest");
                    // Match the oracle's full quorum. A missing second approval
                    // would mask the case exclusion on a locked-period reopen.
                    let count = if matches!(t, PeriodTransition::Reopen { .. })
                        && matches!(from, PeriodState::Closed | PeriodState::Locked)
                    {
                        2
                    } else {
                        1
                    };
                    let mut approvals = Vec::new();
                    for approver in 70..70 + count {
                        let ctx = k.ctx();
                        let db = &mut k.db;
                        let book = &k.book;
                        let req = ApprovalRequest {
                            capability: Capability::embedded(VId(approver), &["approve"])
                                .expect("approve"),
                            approved_proposal_digest: digest,
                            role: 0,
                        };
                        let app = k
                            .runtime
                            .block_on(signed_approval::approve(db, &ctx, book, req, None))
                            .expect("kernel")
                            .expect("approval")
                            .approval();
                        approvals.push(app);
                    }
                    approvals
                }
                Err(_) => Vec::new(),
            }
        }
        _ => Vec::new(),
    };
    let key = format!("t-{step}");
    let cap = Capability::embedded(PRINCIPAL, &["close", "reopen", "post"]).expect("ops");
    let ctx = k.ctx();
    let db = &mut k.db;
    let book = &k.book;
    let kr = k
        .runtime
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
                &cap,
                &approvals,
            )
            .await
        })
        .expect("kernel");
    let mr = oracle.transition_with_reason(code, t, 1);
    if from == Some(PeriodState::Locked)
        && matches!(t, PeriodTransition::Reopen { .. })
        && mr != Err(fa_reference::code::SOD)
    {
        return Err(format!(
            "step {step}: expected a case-bound reopen refusal for {code}, got {mr:?}"
        ));
    }
    match (kr, mr) {
        (Ok(done), Ok((of, ot))) => {
            if done.from != of || done.to != ot {
                return Err(format!(
                    "step {step}: transition {code} kernel {:?}->{:?} != oracle {of:?}->{ot:?}",
                    done.from, done.to
                ));
            }
            Ok(true)
        }
        (Err(r), Err(mc)) => {
            if r.code != mc {
                return Err(format!(
                    "step {step}: transition {code} refusal {} != oracle {mc}",
                    r.code
                ));
            }
            Ok(false)
        }
        (kr, mr) => Err(format!(
            "step {step}: transition {code} disagreement kernel={kr:?} oracle={mr:?}"
        )),
    }
}

#[derive(Clone, Debug, Default)]
struct Coverage {
    posted: u32,
    recorded: u32,
    holds: u32,
    resolutions_post: u32,
    resolutions_void: u32,
    reversals: u32,
    applications: u32,
    transitions: u32,
    refused: BTreeSet<&'static str>,
    register_checks: u32,
    serial_replayed: usize,
}

impl Coverage {
    fn add(&mut self, other: &Self) {
        self.posted += other.posted;
        self.recorded += other.recorded;
        self.holds += other.holds;
        self.resolutions_post += other.resolutions_post;
        self.resolutions_void += other.resolutions_void;
        self.reversals += other.reversals;
        self.applications += other.applications;
        self.transitions += other.transitions;
        self.refused.extend(other.refused.iter().copied());
        self.register_checks += other.register_checks;
        self.serial_replayed += other.serial_replayed;
    }
}

fn check_registers(k: &mut Harness, oracle: &Oracle, periods: &[String]) -> Result<u32, String> {
    let mut checked = 0u32;
    for period in periods {
        let ctx = k.ctx();
        let maintained = k
            .runtime
            .block_on(advance(&mut k.db, &ctx, &k.book, period))
            .map_err(|e| format!("advance {period}: {e}"))?;
        let fresh =
            fold_period(&k.db, &k.book, period).map_err(|e| format!("fold {period}: {e}"))?;
        if maintained.fold != fresh {
            return Err(format!("register fold drift in {period}"));
        }
        let report =
            verify_period(&k.db, &k.book, period).map_err(|e| format!("verify {period}: {e}"))?;
        if !report.is_green() {
            return Err(format!("verify_period not green in {period}: {report:?}"));
        }
        for (cells, expected) in [
            (&maintained.fold.cells, oracle.fold(period)),
            (&maintained.fold.pending, oracle.pending_fold(period)),
        ] {
            if cells.len() != expected.len() {
                return Err(format!(
                    "{period}: cell count kernel={} != oracle={}",
                    cells.len(),
                    expected.len()
                ));
            }
            for ((code, unit), exp) in expected {
                let Some(cell) = cells.iter().find(|c| {
                    c.key.account == account_vid(k.book.book_id, &code) && c.key.unit_id == unit
                }) else {
                    return Err(format!("{period}: missing cell ({code}, {unit})"));
                };
                let got = (cell.debits, cell.credits, cell.entry_count);
                let want = (
                    exp.debits.to_i128().expect("debits"),
                    exp.credits.to_i128().expect("credits"),
                    exp.entry_count,
                );
                if got != want {
                    return Err(format!(
                        "{period}: cell ({code}, {unit}) kernel={got:?} != oracle={want:?}"
                    ));
                }
            }
        }
        checked += 1;
    }
    Ok(checked)
}

#[derive(Clone)]
enum RecordedOp {
    Transition(String, PeriodTransition, u64),
    Post(Intent),
}

fn run_seed(
    seed: u64,
    steps: usize,
    subset: Option<&[usize]>,
    plant: Option<&'static str>,
) -> Result<Coverage, String> {
    let (mut k, mut oracle, periods) = setup();
    let active_periods: Vec<String> = periods.iter().take(4).cloned().collect();
    let usd = k.book.units.lookup("USD").expect("USD");
    let mut cov = Coverage::default();
    let mut replay_log: Vec<RecordedOp> = Vec::new();

    // Open Feb and Mar up front. Jan opens on step 8. Apr stays Future.
    for (idx, code) in ["FY2026-P02", "FY2026-P03"].iter().enumerate() {
        let t_id = 10_000 + idx as u64;
        if transition_both(&mut k, &mut oracle, code, PeriodTransition::Open, t_id)? {
            cov.transitions += 1;
            replay_log.push(RecordedOp::Transition(
                (*code).to_string(),
                PeriodTransition::Open,
                t_id,
            ));
        }
    }

    let dates = [
        DateDay::from_ymd(2026, 1, 15).expect("date"),
        DateDay::from_ymd(2026, 2, 14).expect("date"),
        DateDay::from_ymd(2026, 3, 20).expect("date"),
        DateDay::from_ymd(2026, 4, 10).expect("date"),
    ];
    let leaf_codes = ["1000", "6000", "4000"];
    let mut rng = Rng(seed);
    let mut refs: Vec<EntryRef> = Vec::new();
    let mut posted_intents: Vec<Intent> = Vec::new();
    let mut holds: Vec<usize> = Vec::new();
    let mut resolved: BTreeSet<usize> = BTreeSet::new();
    let mut reversed: BTreeSet<usize> = BTreeSet::new();
    let mut invoices: Vec<usize> = Vec::new();
    let mut did_unbalanced = false;
    let mut did_conflict = false;
    let mut did_future = false;
    let mut did_closed = false;

    for step in 0..steps {
        let step_state = rng.next();
        if let Some(keep) = subset
            && !keep.contains(&step)
        {
            continue;
        }
        let mut s_rng = Rng(step_state ^ 0xA5A5_5A5A_1234_5678);

        // Deterministic transition checkpoints exercise Future -> Open -> SoftClosed -> Closed -> Locked
        // plus invalid Reopen without case.
        if step == 8 {
            if transition_both(
                &mut k,
                &mut oracle,
                "FY2026-P01",
                PeriodTransition::Open,
                step as u64,
            )? {
                cov.transitions += 1;
                replay_log.push(RecordedOp::Transition(
                    "FY2026-P01".into(),
                    PeriodTransition::Open,
                    step as u64,
                ));
            }
            continue;
        }
        if step == 36 {
            if transition_both(
                &mut k,
                &mut oracle,
                "FY2026-P02",
                PeriodTransition::SoftClose,
                step as u64,
            )? {
                cov.transitions += 1;
                replay_log.push(RecordedOp::Transition(
                    "FY2026-P02".into(),
                    PeriodTransition::SoftClose,
                    step as u64,
                ));
            }
            continue;
        }
        if step == 64 {
            if transition_both(
                &mut k,
                &mut oracle,
                "FY2026-P02",
                PeriodTransition::Close,
                step as u64,
            )? {
                cov.transitions += 1;
                replay_log.push(RecordedOp::Transition(
                    "FY2026-P02".into(),
                    PeriodTransition::Close,
                    step as u64,
                ));
            }
            continue;
        }
        if step == 92 {
            if transition_both(
                &mut k,
                &mut oracle,
                "FY2026-P02",
                PeriodTransition::Lock,
                step as u64,
            )? {
                cov.transitions += 1;
                replay_log.push(RecordedOp::Transition(
                    "FY2026-P02".into(),
                    PeriodTransition::Lock,
                    step as u64,
                ));
            } else if subset.is_none() {
                return Err(format!(
                    "step {step}: failed to lock FY2026-P02 before the reopen probe"
                ));
            }
            // Also attempt illegal Reopen without case on Locked period.
            let _ = transition_both(
                &mut k,
                &mut oracle,
                "FY2026-P02",
                PeriodTransition::Reopen {
                    to: PeriodState::Open,
                },
                step as u64 + 1000,
            )?;
            continue;
        }

        let key = format!("s-{seed:016x}-{step}").into_bytes();
        let amount = 100 + (s_rng.below(9_900) as i128);
        let day = dates[s_rng.below(dates.len() as u64) as usize];

        let intent = if !did_unbalanced && step >= 3 {
            did_unbalanced = true;
            Intent {
                class: "Original".into(),
                date: dates[2],
                discriminator: None,
                legs: vec![
                    Leg {
                        side: fa_reference::Side::Debit,
                        account: "1000".into(),
                        unit: usd.0,
                        entity: None,
                        mantissa: amount,
                    },
                    Leg {
                        side: fa_reference::Side::Credit,
                        account: "4000".into(),
                        unit: usd.0,
                        entity: None,
                        mantissa: amount - 1,
                    },
                ],
                key,
                ops: vec!["post".into()],
                approvals: 0,
                reverses: None,
                supersession_reason: 1,
                resolves: None,
                settles: Vec::new(),
            }
        } else if !did_future && step >= 4 {
            did_future = true;
            Intent {
                class: "Original".into(),
                date: dates[3], // FY2026-P04 is Future
                discriminator: None,
                legs: vec![
                    Leg {
                        side: fa_reference::Side::Debit,
                        account: "1000".into(),
                        unit: usd.0,
                        entity: None,
                        mantissa: amount,
                    },
                    Leg {
                        side: fa_reference::Side::Credit,
                        account: "4000".into(),
                        unit: usd.0,
                        entity: None,
                        mantissa: amount,
                    },
                ],
                key,
                ops: vec!["post".into()],
                approvals: 0,
                reverses: None,
                supersession_reason: 1,
                resolves: None,
                settles: Vec::new(),
            }
        } else if !did_closed && step >= 68 {
            did_closed = true;
            Intent {
                class: "Original".into(),
                date: dates[1], // FY2026-P02 is Closed
                discriminator: None,
                legs: vec![
                    Leg {
                        side: fa_reference::Side::Debit,
                        account: "1000".into(),
                        unit: usd.0,
                        entity: None,
                        mantissa: amount,
                    },
                    Leg {
                        side: fa_reference::Side::Credit,
                        account: "4000".into(),
                        unit: usd.0,
                        entity: None,
                        mantissa: amount,
                    },
                ],
                key,
                ops: vec!["post".into()],
                approvals: 0,
                reverses: None,
                supersession_reason: 1,
                resolves: None,
                settles: Vec::new(),
            }
        } else if !did_conflict && !posted_intents.is_empty() && step >= 12 {
            did_conflict = true;
            let mut mutated = posted_intents[0].clone();
            if let Some(leg) = mutated.legs.get_mut(0) {
                leg.mantissa += 10;
            }
            if let Some(leg) = mutated.legs.get_mut(1) {
                leg.mantissa += 10;
            }
            mutated
        } else if !posted_intents.is_empty() && s_rng.chance(10) {
            // Exact idempotent retry.
            posted_intents[s_rng.below(posted_intents.len() as u64) as usize].clone()
        } else {
            let pick = s_rng.below(10);
            let open_hold = holds.iter().copied().find(|h| !resolved.contains(h));
            if pick < 2 {
                // Pending hold in an open month (Mar).
                Intent {
                    class: "Pending".into(),
                    date: dates[2],
                    discriminator: None,
                    legs: vec![
                        Leg {
                            side: fa_reference::Side::Debit,
                            account: "6000".into(),
                            unit: usd.0,
                            entity: None,
                            mantissa: amount,
                        },
                        Leg {
                            side: fa_reference::Side::Credit,
                            account: "1000".into(),
                            unit: usd.0,
                            entity: None,
                            mantissa: amount,
                        },
                    ],
                    key,
                    ops: vec!["post".into()],
                    approvals: 0,
                    reverses: None,
                    supersession_reason: 1,
                    resolves: None,
                    settles: Vec::new(),
                }
            } else if pick < 4
                && let Some(target) = open_hold
            {
                // Resolution: alternate Posts and Voids so both paths always execute.
                let do_posts = cov.resolutions_post <= cov.resolutions_void;
                let orig = oracle.entry(target).expect("hold entry");
                let (legs, posts) = if do_posts {
                    let legs = orig.legs.clone();
                    let ordinals: Vec<u16> = (0..legs.len() as u16).collect();
                    (legs, Some(ordinals))
                } else {
                    (Vec::new(), None)
                };
                Intent {
                    class: "Resolution".into(),
                    date: dates[2],
                    discriminator: None,
                    legs,
                    key,
                    ops: vec!["post".into()],
                    approvals: 0,
                    reverses: None,
                    supersession_reason: 1,
                    resolves: Some(Resolve { target, posts }),
                    settles: Vec::new(),
                }
            } else if pick < 6 {
                // Receivable invoice (Dr 1200 / Cr 4000) in Mar.
                Intent {
                    class: "Original".into(),
                    date: dates[2],
                    discriminator: None,
                    legs: vec![
                        Leg {
                            side: fa_reference::Side::Debit,
                            account: "1200".into(),
                            unit: usd.0,
                            entity: None,
                            mantissa: amount,
                        },
                        Leg {
                            side: fa_reference::Side::Credit,
                            account: "4000".into(),
                            unit: usd.0,
                            entity: None,
                            mantissa: amount,
                        },
                    ],
                    key,
                    ops: vec!["post".into()],
                    approvals: 0,
                    reverses: None,
                    supersession_reason: 1,
                    resolves: None,
                    settles: Vec::new(),
                }
            } else if pick == 6 && !invoices.is_empty() {
                // Settlement application against an earlier invoice (may over-apply -> FA-REF-070!).
                let target = invoices[s_rng.below(invoices.len() as u64) as usize];
                let inv_amt = oracle.entry(target).expect("inv").legs[0].mantissa;
                let settle_amt = if s_rng.chance(30) {
                    inv_amt + 50 // intentional over-application (FA-REF-070)
                } else {
                    (inv_amt / 2).max(1)
                };
                Intent {
                    class: "Original".into(),
                    date: dates[2],
                    discriminator: None,
                    legs: vec![
                        Leg {
                            side: fa_reference::Side::Debit,
                            account: "1000".into(),
                            unit: usd.0,
                            entity: None,
                            mantissa: settle_amt,
                        },
                        Leg {
                            side: fa_reference::Side::Credit,
                            account: "1200".into(),
                            unit: usd.0,
                            entity: None,
                            mantissa: settle_amt,
                        },
                    ],
                    key,
                    ops: vec!["post".into()],
                    approvals: 0,
                    reverses: None,
                    supersession_reason: 1,
                    resolves: None,
                    settles: vec![Settle {
                        leg: 1,
                        target,
                        ordinal: 0,
                        mantissa: settle_amt,
                    }],
                }
            } else if pick == 7 && !refs.is_empty() {
                let target = (0..refs.len())
                    .find(|i| {
                        !reversed.contains(i)
                            && oracle
                                .entry(*i)
                                .is_some_and(|e| e.class == "Original" && !e.legs.is_empty())
                    })
                    .unwrap_or(0);
                let orig = oracle.entry(target).expect("orig");
                let legs = orig
                    .legs
                    .iter()
                    .map(|l| Leg {
                        side: l.side.flipped(),
                        account: l.account.clone(),
                        unit: l.unit,
                        entity: l.entity.clone(),
                        mantissa: l.mantissa,
                    })
                    .collect();
                Intent {
                    class: "Reversal".into(),
                    date: dates[2],
                    discriminator: None,
                    legs,
                    key,
                    ops: vec!["post".into()],
                    approvals: 0,
                    reverses: Some(target),
                    supersession_reason: 1,
                    resolves: None,
                    settles: Vec::new(),
                }
            } else {
                // Ordinary / Adjusting entry across dates (exercises SoftClosed/Closed/Future too).
                let class = if s_rng.chance(30) {
                    "Adjusting"
                } else {
                    "Original"
                };
                let d_acc = leaf_codes[s_rng.below(leaf_codes.len() as u64) as usize];
                let c_acc = leaf_codes[s_rng.below(leaf_codes.len() as u64) as usize];
                Intent {
                    class: class.into(),
                    date: day,
                    discriminator: None,
                    legs: vec![
                        Leg {
                            side: fa_reference::Side::Debit,
                            account: d_acc.into(),
                            unit: usd.0,
                            entity: None,
                            mantissa: amount,
                        },
                        Leg {
                            side: fa_reference::Side::Credit,
                            account: c_acc.into(),
                            unit: usd.0,
                            entity: None,
                            mantissa: amount,
                        },
                    ],
                    key,
                    ops: vec!["post".into()],
                    approvals: 0,
                    reverses: None,
                    supersession_reason: 1,
                    resolves: None,
                    settles: Vec::new(),
                }
            }
        };

        let kr = kernel_post(&mut k, &intent, usd, &refs);
        let mr = oracle.post(&intent);
        match (&kr, &mr) {
            (
                Ok(Posted::Committed {
                    period, entry_ref, ..
                }),
                Verdict::Posted { period: p, index },
            ) => {
                if period != p || *index != refs.len() {
                    return Err(format!(
                        "step {step}: period/index mismatch kernel=({period}, {}) oracle=({p}, {index})",
                        refs.len()
                    ));
                }
                refs.push(*entry_ref);
                posted_intents.push(intent.clone());
                replay_log.push(RecordedOp::Post(intent.clone()));
                cov.posted += 1;
                if intent.class == "Pending" {
                    holds.push(*index);
                    cov.holds += 1;
                }
                if intent.class == "Original"
                    && intent.legs.len() == 2
                    && intent.legs[0].account == "1200"
                    && intent.settles.is_empty()
                {
                    invoices.push(*index);
                }
                if !intent.settles.is_empty() {
                    cov.applications += 1;
                }
                if let Some(t) = intent.reverses {
                    reversed.insert(t);
                    cov.reversals += 1;
                }
                if let Some(r) = &intent.resolves {
                    resolved.insert(r.target);
                    if r.posts.is_some() {
                        cov.resolutions_post += 1;
                    } else {
                        cov.resolutions_void += 1;
                    }
                }
            }
            (Ok(Posted::AlreadyRecorded { entry_ref, .. }), Verdict::Recorded { index }) => {
                if *entry_ref != refs[*index] {
                    return Err(format!("step {step}: recorded entry_ref mismatch"));
                }
                cov.recorded += 1;
            }
            (Err(r), Verdict::Refused { code }) => {
                if r.code != *code {
                    return Err(format!(
                        "step {step}: refusal kernel={} != oracle={code}",
                        r.code
                    ));
                }
                if plant == Some(*code) {
                    return Err(format!("step {step}: planted divergence on {code}"));
                }
                cov.refused.insert(code);
            }
            _ => {
                return Err(format!(
                    "step {step}: verdict mismatch kernel={kr:?} oracle={mr:?}"
                ));
            }
        }

        if step % 30 == 29 {
            cov.register_checks += check_registers(&mut k, &oracle, &active_periods)?;
        }
    }

    // Final register check across every active period.
    cov.register_checks += check_registers(&mut k, &oracle, &active_periods)?;

    // Serial replay of committed operations from scratch must reproduce every fold exactly.
    if subset.is_none() && plant.is_none() {
        let (mut rk, mut roracle, _) = setup();
        let mut rrefs = Vec::new();
        for op in &replay_log {
            match op {
                RecordedOp::Transition(code, t, id) => {
                    if !transition_both(&mut rk, &mut roracle, code, *t, *id)? {
                        return Err(format!("serial replay refused committed transition {code}"));
                    }
                }
                RecordedOp::Post(intent) => {
                    let kr = kernel_post(&mut rk, intent, usd, &rrefs);
                    let mr = roracle.post(intent);
                    match (kr, mr) {
                        (Ok(Posted::Committed { entry_ref, .. }), Verdict::Posted { .. }) => {
                            rrefs.push(entry_ref);
                        }
                        other => {
                            return Err(format!("serial replay diverged: {other:?}"));
                        }
                    }
                }
            }
            cov.serial_replayed += 1;
        }
        check_registers(&mut rk, &roracle, &active_periods)?;
    }

    Ok(cov)
}

fn ddmin(mut steps: Vec<usize>, fails: &dyn Fn(&[usize]) -> bool) -> Vec<usize> {
    let mut n = 2usize;
    while steps.len() >= 2 {
        let chunk = steps.len().div_ceil(n);
        let reduced = (0..n).find_map(|i| {
            let start = i * chunk;
            if start >= steps.len() {
                return None;
            }
            let end = (start + chunk).min(steps.len());
            let complement: Vec<usize> = steps[..start]
                .iter()
                .chain(&steps[end..])
                .copied()
                .collect();
            (!complement.is_empty() && fails(&complement)).then_some(complement)
        });
        match reduced {
            Some(complement) => {
                steps = complement;
                n = n.saturating_sub(1).max(2);
            }
            None => {
                if n >= steps.len() {
                    break;
                }
                n = (n * 2).min(steps.len());
            }
        }
    }
    steps
}

pub(super) fn g1_reference_differential_model_histories() -> ProbeOutcome {
    let mut total = Coverage::default();
    for i in 1..=SEED_COUNT {
        let seed = splitmix(i);
        match run_seed(seed, STEPS_PER_SEED, None, None) {
            Ok(cov) => total.add(&cov),
            Err(err) => return ProbeOutcome::err(format!("seed {i} ({seed:#018x}): {err}")),
        }
    }

    if total.posted < 60
        || total.recorded < 4
        || total.holds < 8
        || total.resolutions_post < 3
        || total.resolutions_void < 3
        || total.reversals < 4
        || total.applications < 4
        || total.transitions < 16
        || total.register_checks < 64
        || total.serial_replayed < 60
    {
        return ProbeOutcome::err(format!("vacuous differential coverage: {total:?}"));
    }
    for must in ["FA-REF-001", "FA-REF-010", "FA-REF-032", "FA-REF-070"] {
        if !total.refused.contains(must) {
            return ProbeOutcome::err(format!(
                "refusal {must} never exercised across {SEED_COUNT} seeds: {:?}",
                total.refused
            ));
        }
    }

    // Planted divergence + ddmin shrinker check: prove disagreement fails and shrinks.
    let shrink_seed = splitmix(1);
    let planted = run_seed(shrink_seed, 20, None, Some("FA-REF-001"));
    if !planted
        .as_ref()
        .is_err_and(|e| e.contains("planted divergence on FA-REF-001"))
    {
        return ProbeOutcome::err(format!(
            "planted FA-REF-001 divergence was not caught: {planted:?}"
        ));
    }
    let shrunk = ddmin((0..20).collect(), &|keep| {
        run_seed(shrink_seed, 20, Some(keep), Some("FA-REF-001")).is_err()
    });
    if shrunk.is_empty() || shrunk.len() > 3 {
        return ProbeOutcome::err(format!(
            "ddmin did not shrink planted divergence cleanly: {shrunk:?}"
        ));
    }

    ProbeOutcome::ok("differential_ok")
}

#[test]
fn g1_05_scoreboard_differential_catches_planted_oracle_drift() {
    let ok = g1_reference_differential_model_histories();
    assert_eq!(ok.exit, 0, "G1-05 probe failed: {}", ok.raw_stderr);
    assert_eq!(ok.event, "differential_ok");

    let seed = splitmix(2);
    let err = run_seed(seed, 30, None, Some("FA-REF-032"))
        .expect_err("planted FA-REF-032 divergence must fail");
    assert!(err.contains("planted divergence on FA-REF-032"), "{err}");
    let shrunk = ddmin((0..30).collect(), &|keep| {
        run_seed(seed, 30, Some(keep), Some("FA-REF-032")).is_err()
    });
    assert!(
        !shrunk.is_empty() && shrunk.len() <= 4,
        "expected minimal failing trace for FA-REF-032 conflict, got {shrunk:?}"
    );
}
