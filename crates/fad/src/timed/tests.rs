//! Real AsyncBook effects and the real framing loop on the lab runtime.
//! These are bounded scenarios, not the full fa-ffo crash/DPOR campaign.

use super::*;
use std::future::Future;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use asupersync::Budget;
use asupersync::cx::cap::CapMask;
use asupersync::io::{AsyncReadExt, AsyncWriteExt};
use asupersync::lab::{AutoAdvanceTermination, LabConfig, LabRuntime};
use asupersync::net::tcp::VirtualTcpStream;
use asupersync::types::CancelKind;
use fa::{BookKeys, Entropy};
use fa_cli::wire::{Op as WireOp, Request, Response, encode};
use fa_journal::{AccountSpec, BookSpec, Document, PostRequest, TimeZonePolicy, UnitPolicy};
use fa_model::{EntryClass, EntryOrigin, EntryPayload, LegPayload, Oid, Pending, account_vid};
use fa_money::{Amount, Side, UnitRegistry};
use fa_time::{DateDay, FiscalCalendar, PeriodTransition};
use fgdb::MemVfs;
use fgdb_types::VId;

#[path = "../../../fa-journal/tests/support/foreign_money.rs"]
mod foreign_money;
#[path = "../../../fa/tests/support/signed_approval.rs"]
mod signed_approval;
use signed_approval::ApproveWithKeyAsync;

const POLICY: Policy = Policy {
    tick_ns: 10,
    sweep_batch: 1,
    clock_drift_ns: 0,
};

#[test]
fn production_tick_reads_preserve_caller_cancellation_and_recorded_evidence() {
    use asupersync::runtime::RuntimeBuilder;

    let book_id = Id128([184; 16]);
    let mut book = Book::create_memory(
        BookKeys::for_development(184),
        BookSpec {
            book_id,
            name: "Production tick read context".into(),
            base_unit: UnitRegistry::embedded().unwrap().lookup("USD").unwrap(),
            calendar: FiscalCalendar::monthly("production-tick-reads", 1, 1).unwrap(),
            time_zone_policy: Some(TimeZonePolicy::Utc),
            entities: Vec::new(),
            opening_date: None,
        },
        Entropy::deterministic(184),
    )
    .unwrap();
    let system = fa_journal::rows::system_principal(book_id);
    let capability = Capability::new(system, Profile::System, &[Op::Witness], system)
        .unwrap()
        .for_books(&[book_id])
        .unwrap();
    let runtime = RuntimeBuilder::new().build().unwrap();
    let live = runtime.request_cx_with_budget(Budget::INFINITE);
    let reader = Capability::embedded(VId(1), &["read"]).unwrap();
    let before = book.head(&reader).unwrap().unwrap();
    assert_eq!(TimedBook::latest_tick(&book, &live).unwrap(), None);
    let ticked = runtime
        .block_on(TimedBook::record_tick(
            &mut book,
            &live,
            1_000_000_000,
            true,
            &capability,
        ))
        .unwrap()
        .unwrap();
    let after = book.head(&reader).unwrap().unwrap();
    eprintln!(
        "production tick reads seed=184 frontier={} tick_seq={}",
        after.0, ticked.recorded_at.0
    );
    assert!(ticked.recorded_at > before);
    assert_eq!(
        TimedBook::latest_tick(&book, &live).unwrap(),
        Some(ticked.tick)
    );
    assert_eq!(
        TimedBook::corroborated_tick_at(&book, &live, before).unwrap(),
        None
    );
    assert_eq!(
        TimedBook::corroborated_tick_at(&book, &live, ticked.recorded_at).unwrap(),
        Some(ticked.tick)
    );

    let cancelled = runtime.request_cx_with_budget(Budget::INFINITE);
    cancelled.cancel_with(CancelKind::User, Some("stop the production tick reads"));
    // Exercise the production adapter directly so an earlier timer checkpoint
    // cannot hide a read which substitutes the book's private context.
    assert!(matches!(
        TimedBook::latest_tick(&book, &cancelled),
        Err(BookError::Context(_))
    ));
    assert!(matches!(
        TimedBook::corroborated_tick_at(&book, &cancelled, ticked.recorded_at),
        Err(BookError::Context(_))
    ));
    assert_eq!(book.head(&reader).unwrap().unwrap(), after);
    assert_eq!(
        TimedBook::latest_tick(&book, &live).unwrap(),
        Some(ticked.tick)
    );
}

fn lab<T, F>(
    seed: u64,
    test: impl FnOnce(Cx) -> F + Send + 'static,
) -> Result<Option<T>, asupersync::runtime::JoinError>
where
    F: Future<Output = T> + Send + 'static,
    T: Send + 'static,
{
    let mut lab = LabRuntime::new(LabConfig::new(seed).with_auto_advance());
    let root = lab.state.create_root_region(Budget::INFINITE);
    let (task, mut handle) = lab
        .state
        .create_task(root, Budget::INFINITE, async move {
            test(Cx::current().expect("lab task context")).await
        })
        .unwrap();
    lab.scheduler
        .lock()
        .schedule(task, Budget::INFINITE.priority);
    let advanced = lab.run_with_auto_advance();
    assert!(
        matches!(advanced.termination, AutoAdvanceTermination::Quiescent),
        "{advanced:?}"
    );
    assert!(lab.report().lab_test_passed(), "{:?}", lab.report());
    handle.try_join()
}

struct Fixture {
    book: AsyncBook<MemVfs>,
    request: PostRequest,
    // Shares the book's in-memory filesystem, so a test can reopen the
    // store underneath the facade.
    vfs: MemVfs,
}

async fn fixture(root: &Cx, seed: u8) -> Fixture {
    let usd = UnitRegistry::embedded().unwrap().lookup("USD").unwrap();
    fixture_with_unit_policy(root, seed, UnitPolicy::Single(usd)).await
}

async fn fixture_with_unit_policy(root: &Cx, seed: u8, unit_policy: UnitPolicy) -> Fixture {
    let cx = PurposeContexts::narrow_runtime_root(root);
    let vfs = cx.commit().with_restriction(MemVfs::new).unwrap();
    let book_id = Id128([seed; 16]);
    let usd = UnitRegistry::embedded().unwrap().lookup("USD").unwrap();
    let spec = BookSpec {
        book_id,
        name: "Daemon timed-work lab book".into(),
        base_unit: usd,
        calendar: FiscalCalendar::monthly("timed-calendar", 1, 1).unwrap(),
        time_zone_policy: Some(TimeZonePolicy::Utc),
        entities: Vec::new(),
        opening_date: None,
    };
    let mut book = AsyncBook::create_with_vfs(
        &cx,
        vfs.clone(),
        Path::new("timed-book"),
        BookKeys::for_development(seed),
        spec,
        Entropy::deterministic(u64::from(seed)),
    )
    .await
    .unwrap();
    let principal = VId(1);
    let day = DateDay::from_ymd(2026, 3, 15).unwrap();
    let chart = [("1000", "Cash", 1), ("6000", "Rent", 5)].map(|(code, name, kind)| AccountSpec {
        code: code.into(),
        name: name.into(),
        account_type: kind,
        normal_balance: 0,
        is_leaf: true,
        unit_policy,
        parent_code: None,
        limit: None,
    });
    book.install_chart(
        &cx,
        &chart,
        principal,
        day,
        b"chart",
        &Capability::embedded(principal, &["schema_change"]).unwrap(),
    )
    .await
    .unwrap()
    .unwrap();
    book.create_periods(
        &cx,
        2026,
        principal,
        &Capability::embedded(principal, &["schema_change"]).unwrap(),
    )
    .await
    .unwrap()
    .unwrap();
    let controller = Capability::embedded(principal, &["close"]).unwrap();
    for period in ["FY2026-P03", "FY2026-P04"] {
        book.transition_period(
            &cx,
            period,
            PeriodTransition::Open,
            principal,
            1,
            period.as_bytes(),
            &controller,
        )
        .await
        .unwrap()
        .unwrap();
    }
    let document = Document {
        book_id,
        kind: 1,
        mime: "text/plain".into(),
        grade: 3,
        retrieved_by: principal,
        bytes: b"Invoice supporting timed lab postings".to_vec(),
    };
    book.add_document(&cx, &document).await.unwrap().unwrap();
    let legs = vec![
        LegPayload::simple(
            Side::Debit,
            account_vid(book_id, "6000"),
            Amount::new(usd, 1_000),
        ),
        LegPayload::simple(
            Side::Credit,
            account_vid(book_id, "1000"),
            Amount::new(usd, 1_000),
        ),
    ];
    let proposal = EntryPayload {
        schema_minor: 0,
        book_id,
        branch_id: Id128::TRUNK,
        class: EntryClass::ORIGINAL,
        effective_date: day,
        document_date: None,
        description: book.seal_text(&cx, "timed work fixture").unwrap(),
        effective_period: None,
        unit_totals: EntryPayload::fold_unit_totals(&legs).unwrap(),
        legs,
        control: None,
        base_totals: None,
        idempotency_key: b"fixture".to_vec(),
        origin: EntryOrigin::Intent {
            intent_oid: Oid([1; 32]),
            intent_kind: 1,
        },
        principal_ref: principal,
        session_ref: None,
        evidence: vec![document.evidence_ref(1)],
        supersession: Vec::new(),
        pending: None,
        external_ids: Vec::new(),
        extensions: Vec::new(),
        tags: Vec::new(),
    };
    Fixture {
        book,
        request: PostRequest {
            proposal,
            approvals: Vec::new(),
            plan_certificate: None,
            capability: Capability::embedded(principal, &["post"]).unwrap(),
        },
        vfs,
    }
}

/// A book whose March entry is in euros and carries no value in dollars. Only
/// an older book holds one, so it is written beneath the closed facade.
async fn older_foreign_fixture(root: &Cx, seed: u8) -> Fixture {
    let Fixture { book, request, vfs } =
        fixture_with_unit_policy(root, seed, UnitPolicy::AnyUnit).await;
    let cx = PurposeContexts::narrow_runtime_root(root);
    let context = book.context().clone();
    drop(book);
    let mut foreign = request.clone();
    let eur = context.units.lookup("EUR").unwrap();
    for leg in &mut foreign.proposal.legs {
        leg.amount.unit = eur;
    }
    foreign.proposal.unit_totals = EntryPayload::fold_unit_totals(&foreign.proposal.legs).unwrap();
    let commit = cx.commit();
    let directory = fa_journal::blob::DurableDirectory::open_existing(
        &commit,
        vfs.clone(),
        Path::new("./timed-book"),
    )
    .await
    .unwrap();
    let mut db = fgdb::Database::open_with_vfs(
        &commit,
        vfs.clone(),
        directory.path().join("store"),
        fgdb::DatabaseKeys::new(
            [seed; 32],
            fgdb_types::ids::DatabaseSecurityNamespaceId([seed + 1; 32]),
            [seed + 2; 32],
        ),
    )
    .await
    .unwrap();
    foreign_money::post_unvalued(&mut db, &cx, &context, foreign).await;
    drop(db);
    let book = AsyncBook::open_with_vfs(
        &cx,
        vfs.clone(),
        Path::new("timed-book"),
        BookKeys::for_development(seed),
        Entropy::deterministic(u64::from(seed) + 1),
    )
    .await
    .unwrap();
    Fixture { book, request, vfs }
}

async fn valued_foreign_fixture(root: &Cx, seed: u8) -> Fixture {
    use fa_journal::fx::{FxLawId, FxRateDocument, FxRatePurpose, RATE_DOCUMENT_KIND};
    use fa_money::RoundingLaw;
    use fa_money::rate::{ArithmeticBudget, BudgetLimits};

    let mut fixture = fixture_with_unit_policy(root, seed, UnitPolicy::AnyCurrency).await;
    let cx = PurposeContexts::narrow_runtime_root(root);
    let units = &fixture.book.context().units;
    let rate = FxRateDocument {
        base_unit: units.lookup("USD").unwrap(),
        quote_unit: units.lookup("EUR").unwrap(),
        rate_num: 5,
        rate_den: 4,
        rounding: RoundingLaw::HalfEven,
        as_of: fixture.request.proposal.effective_date,
        retrieved_at_ns: 1,
        purpose: FxRatePurpose::SpotClose,
        source: "Retained daemon functional-maintenance rate".into(),
    };
    let document = Document {
        book_id: fixture.book.context().book_id,
        kind: RATE_DOCUMENT_KIND,
        mime: "application/vnd.fa.fx-rate".into(),
        grade: 3,
        retrieved_by: VId(1),
        bytes: rate.canonical_bytes().unwrap(),
    };
    fixture
        .book
        .add_document(&cx, &document)
        .await
        .unwrap()
        .unwrap();
    let mut proposal = fixture.request.proposal.clone();
    for leg in &mut proposal.legs {
        leg.amount.unit = rate.quote_unit;
    }
    proposal.unit_totals = EntryPayload::fold_unit_totals(&proposal.legs).unwrap();
    let spec = fixture.book.spec(&cx).unwrap();
    let arithmetic = root.restrict::<asupersync::cx::cap::None>();
    let mut budget = ArithmeticBudget::new(&arithmetic, BudgetLimits::uniform(1_000_000, 0), 4096);
    fixture.request.proposal = cx
        .merge_eval()
        .with_restriction(|| {
            fa_journal::fx::value_proposal(
                &mut budget,
                proposal,
                &spec,
                &fixture.book.context().units,
                FxLawId::SpotClose,
                std::slice::from_ref(&rate),
            )
        })
        .unwrap();
    fixture
}

fn observation(cx: &Cx, utc_ns: u64) -> Observation {
    let at = clock::timer(cx).unwrap().now().as_nanos();
    Observation {
        utc_ns,
        before_ns: at,
        after_ns: at,
    }
}

async fn advance(cx: &Cx, nanos: u64) {
    let deadline = clock::deadline_after(clock::timer(cx).unwrap().now(), nanos).unwrap();
    clock::Deadline::new(cx, deadline).unwrap().await.unwrap();
}

async fn hold(fixture: &mut Fixture, cx: &PurposeContexts, key: &[u8], timeout: u64) {
    let mut request = fixture.request.clone();
    request.proposal.class = EntryClass::PENDING;
    request.proposal.idempotency_key = key.to_vec();
    request.proposal.pending = Some(Pending {
        timeout_ns: Some(timeout),
        resolution_of: None,
        disposition: None,
    });
    fixture.book.post(cx, request).await.unwrap().unwrap();
}

#[test]
fn checkpoint_binds_preceding_tick_without_sweeping_or_postponing_timers() {
    lab(181, |root| async move {
        let mut fixture = fixture(&root, 181).await;
        let cx = PurposeContexts::narrow_runtime_root(&root);
        let secret = [181; 32];
        let principal = fa_model::principal_vid("timed-human-witness");
        let issuer = Capability::embedded(VId(1), &["issue_capability", "witness"]).unwrap();
        let issued = Capability::new(principal, Profile::Human, &[Op::Witness], issuer.holder())
            .unwrap()
            .holder_bound(fa_model::domain_digest(
                b"fa:capability-possession:v1",
                &[&secret],
            ));
        fixture
            .book
            .issue_capability(
                &cx,
                issuer,
                issued.clone(),
                DateDay::from_ymd(2026, 3, 15).unwrap(),
                b"issue-timed-human-witness",
                "Witness the timed checkpoint",
            )
            .await
            .unwrap()
            .unwrap();
        let token =
            fa_cli::authority::CapabilityToken::new("timed-human-witness", issued, secret).unwrap();
        let authority = fa_cli::authority::LaunchAuthority::from_operator_token(
            std::path::PathBuf::from("/books/timed-witness"),
            None,
            &token,
        )
        .unwrap();
        assert!(authority.can_confirm());
        let mut work =
            TimedWork::bootstrap_for_book(&root, fixture.book.context().book_id, POLICY).unwrap();
        let scheduled = work.deadline();
        let startup = work
            .command_observation(&root, &mut fixture.book, Ok(observation(&root, 1_000)))
            .await;
        assert!(matches!(
            startup,
            Err(TimedError::Refused(ref refusal))
                if refusal.code == fa_journal::refusal::code::TICK_UNCORROBORATED
        ));
        hold(&mut fixture, &cx, b"command-must-not-sweep", 5).await;
        advance(&root, 10).await;
        let ticked = work
            .command_observation(&root, &mut fixture.book, Ok(observation(&root, 1_010)))
            .await
            .unwrap();
        assert!(!ticked.already_recorded);
        assert_eq!(work.cycles, 0, "a command observation is not a timed cycle");
        assert_eq!(work.deadline(), scheduled);
        assert_eq!(fixture.book.due_holds(&cx).unwrap().len(), 1);

        let checkpoint = fixture
            .book
            .checkpoint(&cx, authority.principal_vid(), authority.capability())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(checkpoint.stored.state.through_seq, ticked.recorded_at);
        assert!(checkpoint.stored.recorded_at > ticked.recorded_at);
        assert_eq!(
            checkpoint.checkpoint.checkpoint.body.time_evidence_oid,
            Some(Oid(ticked.entry_ref.entry_digest))
        );
        assert_eq!(fixture.book.due_holds(&cx).unwrap().len(), 1);

        let before_retry = fixture.book.head(&cx).unwrap();
        assert!(matches!(
            work.command_observation(&root, &mut fixture.book, Ok(observation(&root, 1_010)))
                .await,
            Err(TimedError::StaleTick)
        ));
        assert_eq!(fixture.book.head(&cx).unwrap(), before_retry);
        assert_eq!(work.deadline(), scheduled);
    })
    .unwrap()
    .unwrap();
}

#[test]
fn critical_command_uses_the_kernels_committed_corroboration_grade() {
    lab(182, |root| async move {
        let mut fixture = fixture(&root, 182).await;
        let cx = PurposeContexts::narrow_runtime_root(&root);
        let mut work =
            TimedWork::bootstrap_for_book(&root, fixture.book.context().book_id, POLICY).unwrap();
        let _ = work
            .command_observation(&root, &mut fixture.book, Ok(observation(&root, 1_000)))
            .await;
        // Locally corroborated elapsed time can still exceed the kernel's
        // retained maximum gap. The command must consume the latter verdict.
        let gap = fa_model::limits::MAX_CLOCK_SKEW_NS + 1;
        advance(&root, gap).await;
        let result = work
            .command_observation(
                &root,
                &mut fixture.book,
                Ok(observation(&root, 1_000 + gap)),
            )
            .await;
        assert!(matches!(
            result,
            Err(TimedError::Refused(ref refusal))
                if refusal.code == fa_journal::refusal::code::TICK_UNCORROBORATED
        ));
        assert_eq!(work.last_tick_monotonic_ok, Some(false));
        let tick = fixture.book.latest_tick(&cx).unwrap().unwrap();
        assert_ne!(
            fixture
                .book
                .corroborated_tick_at(&cx, fixture.book.head(&cx).unwrap())
                .unwrap(),
            Some(tick)
        );
    })
    .unwrap()
    .unwrap();
}

/// fa-r8zg.56: after a gap longer than the skew limit the daemon says so,
/// names the command that ends it, and never ends it by itself.
#[test]
fn a_clock_gap_is_reported_and_the_daemon_never_ends_it() {
    lab(183, |root| async move {
        let mut fixture = fixture(&root, 183).await;
        let cx = PurposeContexts::narrow_runtime_root(&root);
        let mut work =
            TimedWork::bootstrap_for_book(&root, fixture.book.context().book_id, POLICY).unwrap();
        for ns in [1_000, 1_010] {
            work.run_observation(&root, &mut fixture.book, Ok(observation(&root, ns)))
                .await
                .unwrap();
            advance(&root, 10).await;
        }
        let gap_days = |work: &TimedWork| {
            fa_cli::json::obj(status_fields(Some(work)))
                .get("clock_gap_days")
                .cloned()
        };
        assert_eq!(gap_days(&work), Some(Json::Null));

        // 400 days later: the daemon's own timer agrees with the time that
        // passed, but a restarted daemon could not know that.
        let gap = 400 * 86_400_000_000_000_u64;
        advance(&root, gap).await;
        for step in [0, 10] {
            let cycle = work
                .run_observation(
                    &root,
                    &mut fixture.book,
                    Ok(observation(&root, 1_020 + gap + step)),
                )
                .await
                .unwrap();
            assert!(!cycle.corroborated);
            assert_eq!(gap_days(&work), Some(Json::Int(400)));
            let text = status_text(Some(&work));
            assert!(text.contains("fa schedule confirm-clock"), "{text}");
            advance(&root, 10).await;
        }
        let refused = work
            .command_observation(
                &root,
                &mut fixture.book,
                Ok(observation(&root, 1_040 + gap)),
            )
            .await;
        assert!(
            matches!(
                refused,
                Err(TimedError::Refused(ref refusal))
                    if refusal.code == fa_journal::refusal::code::CLOCK_GAP
                        && refusal.fix.contains("fa schedule confirm-clock")
            ),
            "{refused:?}"
        );
        assert!(fixture.book.clock_gap(&cx).unwrap().is_some());
    })
    .unwrap()
    .unwrap();
}

#[test]
fn daemon_cycle_records_real_ticks_and_bounds_both_kinds_of_effects() {
    lab(71, |root| async move {
        let mut fixture = fixture(&root, 71).await;
        let cx = PurposeContexts::narrow_runtime_root(&root);
        let mut work =
            TimedWork::bootstrap_for_book(&root, fixture.book.context().book_id, POLICY).unwrap();
        let april = DateDay::from_ymd(2026, 4, 1).unwrap();
        let midnight = u64::try_from(april.0).unwrap() * 86_400_000_000_000;
        let start = midnight - 100;
        let first = work
            .run_observation(&root, &mut fixture.book, Ok(observation(&root, start)))
            .await
            .unwrap();
        assert!(!first.corroborated);
        for key in [b"hold-a", b"hold-b", b"hold-c"] {
            hold(&mut fixture, &cx, key, 5).await;
        }
        for key in [b"reverse-a", b"reverse-b"] {
            let mut request = fixture.request.clone();
            request.proposal.class = EntryClass::ADJUSTING;
            request.proposal.idempotency_key = key.to_vec();
            request.proposal = fa_journal::with_auto_reverse(request.proposal, april);
            fixture.book.post(&cx, request).await.unwrap().unwrap();
        }
        advance(&root, 100).await;
        let first_due = work
            .run_observation(&root, &mut fixture.book, Ok(observation(&root, midnight)))
            .await
            .unwrap();
        assert_eq!(
            (
                first_due.corroborated,
                first_due.expired,
                first_due.reversed
            ),
            (true, 1, 1)
        );
        assert_eq!(fixture.book.due_holds(&cx).unwrap().len(), 2);
        assert_eq!(fixture.book.due_reversals(&cx).unwrap().len(), 1);
        assert_eq!(
            work.deadline().unwrap().as_nanos(),
            clock::timer(&root).unwrap().now().as_nanos() + 10
        );
        advance(&root, 10).await;
        let second = work
            .run_observation(
                &root,
                &mut fixture.book,
                Ok(observation(&root, midnight + 10)),
            )
            .await
            .unwrap();
        assert_eq!((second.expired, second.reversed), (1, 1));
        assert_eq!(fixture.book.due_holds(&cx).unwrap().len(), 1);
        assert!(fixture.book.due_reversals(&cx).unwrap().is_empty());
        advance(&root, 10).await;
        assert_eq!(
            work.run_observation(
                &root,
                &mut fixture.book,
                Ok(observation(&root, midnight + 20))
            )
            .await
            .unwrap()
            .expired,
            1
        );
        assert!(fixture.book.due_holds(&cx).unwrap().is_empty());
        assert!(
            fixture
                .book
                .verify_projections(&cx, None)
                .unwrap()
                .is_green()
        );
    })
    .unwrap()
    .expect("lab completed");
}

/// fa-r8zg.33: reversals dated in a period that has closed stay blocked. They
/// are reported on every tick, add nothing to the journal, and do not hold up
/// a later reversal, although there are more of them than one batch takes.
#[test]
fn blocked_reversals_write_nothing_on_later_ticks_and_hold_up_no_later_one() {
    lab(74, |root| async move {
        let mut fixture = fixture(&root, 74).await;
        let cx = PurposeContexts::narrow_runtime_root(&root);
        let mut work =
            TimedWork::bootstrap_for_book(&root, fixture.book.context().book_id, POLICY).unwrap();
        let april = DateDay::from_ymd(2026, 4, 1).unwrap();
        let may = DateDay::from_ymd(2026, 5, 1).unwrap();
        let day_ns = 86_400_000_000_000_u64;
        let midnight = u64::try_from(april.0).unwrap() * day_ns;
        let mut now = midnight - 30;
        work.run_observation(&root, &mut fixture.book, Ok(observation(&root, now)))
            .await
            .unwrap();
        let controller = Capability::embedded(VId(1), &["close"]).unwrap();
        fixture
            .book
            .transition_period(
                &cx,
                "FY2026-P05",
                PeriodTransition::Open,
                VId(1),
                1,
                b"open-may",
                &controller,
            )
            .await
            .unwrap()
            .unwrap();
        for (key, reverse_on) in [
            (b"closed-a", april),
            (b"closed-b", april),
            (b"in-may-c", may),
        ] {
            let mut request = fixture.request.clone();
            request.proposal.class = EntryClass::ADJUSTING;
            request.proposal.idempotency_key = key.to_vec();
            request.proposal = fa_journal::with_auto_reverse(request.proposal, reverse_on);
            fixture.book.post(&cx, request).await.unwrap().unwrap();
        }
        for (transition, key) in [
            (PeriodTransition::SoftClose, b"soft-april".as_slice()),
            (PeriodTransition::Close, b"close-april".as_slice()),
        ] {
            fixture
                .book
                .transition_period(&cx, "FY2026-P04", transition, VId(1), 1, key, &controller)
                .await
                .unwrap()
                .unwrap();
        }
        // The cycles before April reach no reversal; the second one shows
        // what a tick writes by itself.
        let mut written = Vec::new();
        for (step, blocked) in [(10, 0), (10, 0), (10, 2), (10, 2), (10, 2)] {
            advance(&root, step).await;
            now += step;
            let before = fixture.book.head(&cx).unwrap();
            let cycle = work
                .run_observation(&root, &mut fixture.book, Ok(observation(&root, now)))
                .await
                .unwrap();
            assert!(cycle.corroborated, "{cycle:?}");
            assert_eq!(
                (cycle.reversed, cycle.blocked_reversals),
                (0, blocked),
                "at {now}: {cycle:?}"
            );
            written.push(fixture.book.head(&cx).unwrap().0 - before.0);
        }
        assert_eq!(
            written[2..],
            [written[1]; 3],
            "a blocked reversal writes nothing: {written:?}"
        );

        advance(&root, 30 * day_ns).await;
        now += 30 * day_ns;
        let later = work
            .run_observation(&root, &mut fixture.book, Ok(observation(&root, now)))
            .await
            .unwrap();
        assert_eq!(
            (later.reversed, later.blocked_reversals),
            (1, 2),
            "{later:?}"
        );
    })
    .unwrap()
    .expect("lab completed");
}

/// fa-0hs4.11: a corroborated timer cycle advances the disposable paged
/// sweep index (fa-gpd4), so discovery reads the committed delta instead of
/// scanning every vertex. The index refolds green against the journal after
/// the cycle's own expiry, and the cycle's effects are unchanged by it.
#[test]
fn timed_cycle_reads_the_paged_sweep_index() {
    lab(73, |root| async move {
        let mut fixture = fixture(&root, 73).await;
        let cx = PurposeContexts::narrow_runtime_root(&root);
        let mut work =
            TimedWork::bootstrap_for_book(&root, fixture.book.context().book_id, POLICY).unwrap();
        let april = DateDay::from_ymd(2026, 4, 1).unwrap();
        let midnight = u64::try_from(april.0).unwrap() * 86_400_000_000_000;
        let first = work
            .run_observation(
                &root,
                &mut fixture.book,
                Ok(observation(&root, midnight - 100)),
            )
            .await
            .unwrap();
        assert!(
            !first.corroborated && !first.sweep_index_current,
            "{first:?}"
        );
        assert!(
            !fixture.book.verify_sweep_index(&cx).unwrap().index_present,
            "no cycle has advanced an index yet"
        );
        for key in [b"index-a", b"index-b"] {
            hold(&mut fixture, &cx, key, 5).await;
        }
        advance(&root, 100).await;
        let due = work
            .run_observation(&root, &mut fixture.book, Ok(observation(&root, midnight)))
            .await
            .unwrap();
        assert!(due.corroborated && due.sweep_index_current, "{due:?}");
        assert_eq!(due.expired, 1, "{due:?}");
        let reads = work
            .expiry_reads
            .expect("completed expiry sweep has actual reads");
        assert!(reads.used_index, "{reads:?}");
        assert!(reads.pages_read > 0, "{reads:?}");
        assert!(reads.candidates_read >= due.expired, "{reads:?}");
        assert_eq!(reads.unrelated_entries_decoded, 0);
        let fields = fa_cli::json::obj(status_fields(Some(&work)));
        assert_eq!(
            fields.get("expiry_reads").and_then(|v| v.get("used_index")),
            Some(&Json::Bool(true))
        );
        assert_eq!(fields.get("sweep_index"), Some(&s("rebuilt")));
        let index = fixture.book.verify_sweep_index(&cx).unwrap();
        assert!(index.index_present && index.is_green(), "{index:?}");
        assert_eq!(fixture.book.due_holds(&cx).unwrap().len(), 1);
        advance(&root, 10).await;
        let next = work
            .run_observation(
                &root,
                &mut fixture.book,
                Ok(observation(&root, midnight + 10)),
            )
            .await
            .unwrap();
        assert!(next.sweep_index_current && next.expired == 1, "{next:?}");
        assert_eq!(
            fa_cli::json::obj(status_fields(Some(&work))).get("sweep_index"),
            Some(&s("verified"))
        );
        assert!(fixture.book.due_holds(&cx).unwrap().is_empty());
        assert!(fixture.book.verify_sweep_index(&cx).unwrap().is_green());
        advance(&root, 10).await;
        let jumped = work
            .run_observation(
                &root,
                &mut fixture.book,
                Ok(observation(&root, midnight + 10_000)),
            )
            .await
            .unwrap();
        assert!(!jumped.corroborated, "{jumped:?}");
        assert_eq!(
            fa_cli::json::obj(status_fields(Some(&work))).get("expiry_reads"),
            Some(&Json::Null),
            "an uncorroborated cycle must not present prior discovery counts"
        );
        assert_eq!(
            fa_cli::json::obj(status_fields(Some(&work))).get("sweep_index"),
            Some(&Json::Null)
        );
    })
    .unwrap()
    .expect("lab completed");
}

/// Count expiry discovery after maintaining each prefix. This does not count
/// index bootstrap/maintenance, nor claim a whole-cycle or latency bound.
#[test]
fn expiry_discovery_witness_is_independent_of_ten_thousand_unrelated_entries() {
    async fn scenario(root: &Cx, seed: u8, history: u64) -> SweepReadWitness {
        let mut fixture = fixture(root, seed).await;
        let cx = PurposeContexts::narrow_runtime_root(root);
        eprintln!("expiry discovery start seed={seed} unrelated_entries={history}");
        for n in 0..history {
            let mut request = fixture.request.clone();
            request.proposal.idempotency_key = format!("unrelated-{n}").into_bytes();
            fixture.book.post(&cx, request).await.unwrap().unwrap();
        }
        let mut work = TimedWork::bootstrap_for_book(
            root,
            fixture.book.context().book_id,
            Policy {
                sweep_batch: 3,
                ..POLICY
            },
        )
        .unwrap();
        let april = DateDay::from_ymd(2026, 4, 1).unwrap();
        let midnight = u64::try_from(april.0).unwrap() * 86_400_000_000_000;
        work.run_observation(
            root,
            &mut fixture.book,
            Ok(observation(root, midnight - 100)),
        )
        .await
        .unwrap();
        // Bootstrap is intentionally outside the measured discovery. Every
        // unrelated entry above went through the ordinary admitted post path.
        fixture.book.advance_sweep_index(&cx).await.unwrap();
        for key in [b"scale-a", b"scale-b", b"scale-c"] {
            hold(&mut fixture, &cx, key, 5).await;
        }
        advance(root, 100).await;
        let cycle = work
            .run_observation(root, &mut fixture.book, Ok(observation(root, midnight)))
            .await
            .unwrap();
        assert_eq!(cycle.expired, 3, "{cycle:?}");
        assert!(fixture.book.due_holds(&cx).unwrap().is_empty());
        assert!(fixture.book.verify_sweep_index(&cx).unwrap().is_green());
        let reads = work.expiry_reads.unwrap();
        assert!(reads.used_index, "{reads:?}");
        assert_eq!(reads.pages_read, 1);
        assert_eq!(reads.candidates_read, 3);
        assert_eq!(reads.unrelated_entries_decoded, 0);
        assert!(
            reads.substrate_rows_read
                <= reads.pages_read * fa_journal::sweep::SWEEP_INDEX_PAGE_SIZE,
            "the three-hold discovery/validation work fits one candidate page: {reads:?}"
        );
        eprintln!(
            "expiry discovery seed={seed} unrelated_entries={history} frontier={} reads={reads:?}",
            fixture.book.head(&cx).unwrap().0,
        );
        reads
    }
    let small = lab(191, |root| async move { scenario(&root, 191, 0).await })
        .unwrap()
        .expect("small lab completed");
    let large = lab(
        192,
        |root| async move { scenario(&root, 192, 10_000).await },
    )
    .unwrap()
    .expect("large lab completed");
    assert_eq!(
        large, small,
        "expiry discovery witness excludes unrelated retained history"
    );
}

/// The real book, except that its paged sweep index cannot advance.
struct IndexFails<'a>(&'a mut AsyncBook<MemVfs>);

impl TimedBook for IndexFails<'_> {
    fn latest_tick(&self, cx: &Cx) -> Result<Option<Tick>, BookError> {
        TimedBook::latest_tick(&*self.0, cx)
    }

    fn corroborated_tick_at(&self, cx: &Cx, at: CommitSeq) -> Result<Option<Tick>, BookError> {
        TimedBook::corroborated_tick_at(&*self.0, cx, at)
    }

    async fn record_tick(
        &mut self,
        cx: &Cx,
        ns: u64,
        ok: bool,
        cap: &Capability,
    ) -> Outcome<Ticked> {
        TimedBook::record_tick(&mut *self.0, cx, ns, ok, cap).await
    }

    async fn sweep_expiry(
        &mut self,
        cx: &Cx,
        cap: &Capability,
        max: usize,
    ) -> Outcome<(Option<SweepBatch>, SweepReadWitness)> {
        TimedBook::sweep_expiry(&mut *self.0, cx, cap, max).await
    }

    async fn sweep_reversals(
        &mut self,
        cx: &Cx,
        cap: &Capability,
        max: usize,
    ) -> Outcome<Option<ReversalBatch>> {
        TimedBook::sweep_reversals(&mut *self.0, cx, cap, max).await
    }

    async fn sweep_recurring(
        &mut self,
        cx: &Cx,
        cap: &Capability,
        max: usize,
        history: &mut Option<fa::RecurringHistory>,
    ) -> Outcome<Option<fa_journal::recurring::RecurringBatch>> {
        TimedBook::sweep_recurring(&mut *self.0, cx, cap, max, history).await
    }

    async fn advance_sweep_index(&mut self, _cx: &Cx) -> Result<SweepIndexAdvance, BookError> {
        Err(BookError::Runtime("planted index failure".into()))
    }
}

/// fa-0hs4.11: an index that cannot advance never stops a cycle (discovery
/// falls back to the exact scan) and is never dropped silently: status
/// names it until a later cycle advances the index again.
#[test]
fn a_sweep_index_that_cannot_advance_is_reported_and_the_cycle_still_expires() {
    lab(79, |root| async move {
        let mut fixture = fixture(&root, 79).await;
        let cx = PurposeContexts::narrow_runtime_root(&root);
        let mut work =
            TimedWork::bootstrap_for_book(&root, fixture.book.context().book_id, POLICY).unwrap();
        let april = DateDay::from_ymd(2026, 4, 1).unwrap();
        let midnight = u64::try_from(april.0).unwrap() * 86_400_000_000_000;
        work.run_observation(
            &root,
            &mut fixture.book,
            Ok(observation(&root, midnight - 100)),
        )
        .await
        .unwrap();
        let fields = fa_cli::json::obj(status_fields(Some(&work)));
        assert_eq!(fields.get("sweep_index_current"), Some(&Json::Null));
        assert_eq!(fields.get("expiry_reads"), Some(&Json::Null));
        assert_eq!(fields.get("sweep_index"), Some(&Json::Null));
        hold(&mut fixture, &cx, b"index-fails", 5).await;
        advance(&root, 100).await;
        let failed = work
            .run_observation(
                &root,
                &mut IndexFails(&mut fixture.book),
                Ok(observation(&root, midnight)),
            )
            .await
            .unwrap();
        assert!(
            failed.corroborated && !failed.sweep_index_current,
            "{failed:?}"
        );
        assert_eq!(failed.expired, 1, "the exact scan still found the due hold");
        let reads = work.expiry_reads.expect("fallback reports actual work");
        assert!(!reads.used_index, "{reads:?}");
        assert_eq!(reads.pages_read, 0);
        assert!(reads.substrate_rows_read > 0, "{reads:?}");
        let fields = fa_cli::json::obj(status_fields(Some(&work)));
        assert_eq!(fields.get("sweep_index_current"), Some(&Json::Bool(false)));
        assert_eq!(fields.get("sweep_index"), Some(&s("fallback")));
        assert!(
            matches!(fields.get("sweep_index_error"),
                Some(Json::Str(error)) if error.contains("planted index failure")),
            "{fields:?}"
        );
        assert_eq!(fields.get("timed_work_error"), Some(&Json::Null));
        assert!(
            status_text(Some(&work)).contains("discovery fell back to the full scan"),
            "{}",
            status_text(Some(&work))
        );
        assert!(!fixture.book.verify_sweep_index(&cx).unwrap().index_present);

        advance(&root, 10).await;
        let recovered = work
            .run_observation(
                &root,
                &mut fixture.book,
                Ok(observation(&root, midnight + 10)),
            )
            .await
            .unwrap();
        assert!(recovered.sweep_index_current, "{recovered:?}");
        let fields = fa_cli::json::obj(status_fields(Some(&work)));
        assert_eq!(fields.get("sweep_index_current"), Some(&Json::Bool(true)));
        assert_eq!(fields.get("sweep_index_error"), Some(&Json::Null));
        assert_eq!(fields.get("sweep_index"), Some(&s("rebuilt")));
        assert!(work.expiry_reads.unwrap().used_index);
        assert!(fixture.book.verify_sweep_index(&cx).unwrap().is_green());

        // Failed maintenance can leave an index with a servable exact tail.
        // The discovery witness, not maintenance's Result, decides its path.
        hold(&mut fixture, &cx, b"index-tail-still-servable", 5).await;
        advance(&root, 10).await;
        let from_tail = work
            .run_observation(
                &root,
                &mut IndexFails(&mut fixture.book),
                Ok(observation(&root, midnight + 20)),
            )
            .await
            .unwrap();
        assert_eq!(from_tail.expired, 1);
        assert!(!from_tail.sweep_index_current);
        assert!(work.expiry_reads.unwrap().used_index);
        assert!(!status_text(Some(&work)).contains("fell back to the full scan"));
        assert_eq!(
            fa_cli::json::obj(status_fields(Some(&work))).get("sweep_index"),
            Some(&s("verified"))
        );
    })
    .unwrap()
    .expect("lab completed");
}

/// fa-0hs4.11 negative control: a sweep-index page damaged underneath the
/// facade (one payload bit flipped, not resealed) never reaches discovery.
/// The next corroborated cycle's advance finds the page corrupt and rebuilds
/// the index from the journal; the cycle still expires the due holds, and
/// status reports the index current with no error.
#[test]
fn corrupt_sweep_index_is_rebuilt_and_reported() {
    lab(83, |root| async move {
        let mut fixture = fixture(&root, 83).await;
        let cx = PurposeContexts::narrow_runtime_root(&root);
        let mut work =
            TimedWork::bootstrap_for_book(&root, fixture.book.context().book_id, POLICY).unwrap();
        let april = DateDay::from_ymd(2026, 4, 1).unwrap();
        let midnight = u64::try_from(april.0).unwrap() * 86_400_000_000_000;
        work.run_observation(
            &root,
            &mut fixture.book,
            Ok(observation(&root, midnight - 1_000)),
        )
        .await
        .unwrap();
        for key in [b"corrupt-a", b"corrupt-b"] {
            hold(&mut fixture, &cx, key, 500).await;
        }
        advance(&root, 10).await;
        let built = work
            .run_observation(
                &root,
                &mut fixture.book,
                Ok(observation(&root, midnight - 990)),
            )
            .await
            .unwrap();
        assert!(built.corroborated && built.sweep_index_current, "{built:?}");
        assert_eq!(built.expired, 0, "neither hold is due yet: {built:?}");
        let index = fixture.book.verify_sweep_index(&cx).unwrap();
        assert!(index.index_present && index.is_green(), "{index:?}");
        assert_eq!(index.holds_checked, 2, "{index:?}");

        // Flip one payload bit of the hold page through the real substrate,
        // without resealing it, while the facade is closed.
        let Fixture { book, vfs, .. } = fixture;
        drop(book);
        let commit = cx.commit();
        let directory = fa_journal::blob::DurableDirectory::open_existing(
            &commit,
            vfs.clone(),
            Path::new("./timed-book"),
        )
        .await
        .unwrap();
        let mut db = fgdb::Database::open_with_vfs(
            &commit,
            vfs.clone(),
            directory.path().join("store"),
            fgdb::DatabaseKeys::new(
                [83; 32],
                fgdb_types::ids::DatabaseSecurityNamespaceId([84; 32]),
                [85; 32],
            ),
        )
        .await
        .unwrap();
        let page = fa_journal::rows::sweep_index_page_vid(fa_journal::sweep::SWEEP_EXPIRY, 0);
        let row = db.vertex(page).unwrap().expect("hold page 0");
        let payload_key = fa_model::symbols::property::FA_PAYLOAD;
        let mut payload = fa_journal::rows::bytes(&row, payload_key, "hold page 0").unwrap();
        let last = payload.len() - 1;
        payload[last] ^= 0x01;
        let mut tamper = fgdb::WriteBatch::new(fa_model::symbols::relation::IN_BOOK);
        tamper.set_vertex_property(
            page,
            payload_key,
            Some(fa_journal::rows::scalar_bytes("tampered page", payload).unwrap()),
        );
        db.write(&commit, tamper).await.unwrap();
        drop(db);
        let mut book = AsyncBook::open_with_vfs(
            &cx,
            vfs,
            Path::new("timed-book"),
            BookKeys::for_development(83),
            Entropy::deterministic(83),
        )
        .await
        .unwrap();
        let corrupt = book.verify_sweep_index(&cx).unwrap();
        assert!(
            corrupt.drift.iter().any(|d| d.contains("hold page 0")),
            "{corrupt:?}"
        );

        advance(&root, 990).await;
        let due = work
            .run_observation(&root, &mut book, Ok(observation(&root, midnight)))
            .await
            .unwrap();
        assert!(due.corroborated && due.sweep_index_current, "{due:?}");
        assert_eq!(due.expired, 1, "{due:?}");
        let fields = fa_cli::json::obj(status_fields(Some(&work)));
        assert_eq!(fields.get("sweep_index_current"), Some(&Json::Bool(true)));
        assert_eq!(fields.get("sweep_index_error"), Some(&Json::Null));
        assert_eq!(
            fields.get("sweep_index"),
            Some(&s("rebuilt")),
            "the post-effects advance must retain the earlier reconstruction"
        );
        let rebuilt = book.verify_sweep_index(&cx).unwrap();
        assert!(rebuilt.index_present && rebuilt.is_green(), "{rebuilt:?}");
        assert_eq!(rebuilt.holds_checked, 1, "{rebuilt:?}");

        advance(&root, 10).await;
        let next = work
            .run_observation(&root, &mut book, Ok(observation(&root, midnight + 10)))
            .await
            .unwrap();
        assert_eq!(next.expired, 1, "{next:?}");
        assert!(book.due_holds(&cx).unwrap().is_empty());
        assert!(book.verify_sweep_index(&cx).unwrap().is_green());
    })
    .unwrap()
    .expect("lab completed");
}

/// fa-0bi: the daemon mints approved recurring occurrences. A corroborated
/// timer cycle posts the occurrence its tick made due, through the ordinary
/// posting law, exactly once; a same-day cycle mints nothing, and the next
/// month's corroborated cycle mints the next occurrence.
#[test]
fn daemon_cycles_mint_approved_recurring_occurrences_exactly_once() {
    lab(75, |root| async move {
        let mut fixture = fixture(&root, 75).await;
        let cx = PurposeContexts::narrow_runtime_root(&root);
        let mut work =
            TimedWork::bootstrap_for_book(&root, fixture.book.context().book_id, POLICY).unwrap();
        let poster = Capability::embedded(VId(1), &["post", "read"]).unwrap();
        let mut template = fixture.request.proposal.clone();
        template.idempotency_key = b"recurring-template".to_vec();
        template.effective_date = DateDay::from_ymd(2026, 3, 20).unwrap();
        let spec = fa::RecurringSpec {
            name: "monthly-rent".into(),
            template,
            every_months: 1,
            month_end: fa_time::MonthEndPolicy::ClampToMonthEnd,
            end: Some(DateDay::from_ymd(2026, 4, 30).unwrap()),
        };
        let plan = fixture
            .book
            .plan_recurring(&cx, &poster, spec)
            .unwrap()
            .unwrap();
        let approval = fixture
            .book
            .approve_with_key(
                &cx,
                Capability::embedded(VId(70), &["approve"]).unwrap(),
                plan.proposal_digest().unwrap(),
            )
            .await
            .unwrap()
            .unwrap()
            .approval();
        fixture
            .book
            .create_recurring(&cx, &poster, plan, vec![approval])
            .await
            .unwrap()
            .unwrap();
        let day_ns = |day: DateDay| u64::try_from(day.0).unwrap() * 86_400_000_000_000;
        let march = day_ns(DateDay::from_ymd(2026, 3, 20).unwrap());
        let first = work
            .run_observation(
                &root,
                &mut fixture.book,
                Ok(observation(&root, march - 100)),
            )
            .await
            .unwrap();
        assert!(!first.corroborated && first.recurring == 0, "{first:?}");
        advance(&root, 100).await;
        let due = work
            .run_observation(&root, &mut fixture.book, Ok(observation(&root, march)))
            .await
            .unwrap();
        assert!(due.corroborated, "{due:?}");
        assert_eq!((due.recurring, due.blocked_recurring), (1, 0), "{due:?}");
        advance(&root, 10).await;
        let again = work
            .run_observation(&root, &mut fixture.book, Ok(observation(&root, march + 10)))
            .await
            .unwrap();
        assert_eq!(
            (again.recurring, again.blocked_recurring),
            (0, 0),
            "{again:?}"
        );
        assert_eq!(
            work.recurring_history
                .as_ref()
                .unwrap()
                .read_work()
                .snapshot_scans,
            1,
            "the newly committed occurrence must be verified before carrying its ordinal"
        );
        // One month later on both clocks, so the observation is corroborated
        // progress, not a jump.
        let month = day_ns(DateDay::from_ymd(2026, 4, 20).unwrap()) - march;
        advance(&root, month).await;
        let april = work
            .run_observation(
                &root,
                &mut fixture.book,
                Ok(observation(&root, march + 10 + month)),
            )
            .await
            .unwrap();
        assert!(april.corroborated, "{april:?}");
        assert_eq!(
            (april.recurring, april.blocked_recurring),
            (1, 0),
            "{april:?}"
        );
        assert_eq!(
            work.recurring_history
                .as_ref()
                .unwrap()
                .read_work()
                .snapshot_scans,
            0,
            "the verified March prefix carries across the next timer tick"
        );
        let schedules = fixture
            .book
            .recurring_schedules(&cx, &poster)
            .unwrap()
            .unwrap();
        assert_eq!(schedules.len(), 1, "{schedules:?}");
        assert_eq!(schedules[0].next_index, 2, "{schedules:?}");
        assert!(
            fixture
                .book
                .verify_projections(&cx, None)
                .unwrap()
                .is_green()
        );
    })
    .unwrap()
    .expect("lab completed");
}

#[test]
fn daemon_recurring_discovery_carries_ordinary_posts_and_restarts_from_the_journal() {
    lab(79, |root| async move {
        let mut fixture = fixture(&root, 79).await;
        let cx = PurposeContexts::narrow_runtime_root(&root);
        let book_id = fixture.book.context().book_id;
        let mut work = TimedWork::bootstrap_for_book(&root, book_id, POLICY).unwrap();
        work.run_observation(&root, &mut fixture.book, Ok(observation(&root, 1_000)))
            .await
            .unwrap();
        advance(&root, 10).await;
        work.run_observation(&root, &mut fixture.book, Ok(observation(&root, 1_010)))
            .await
            .unwrap();
        assert_eq!(
            work.recurring_history
                .as_ref()
                .unwrap()
                .read_work()
                .snapshot_scans,
            1
        );
        fixture
            .book
            .post(&cx, fixture.request.clone())
            .await
            .unwrap()
            .unwrap();
        advance(&root, 10).await;
        let cycle = work
            .run_observation(&root, &mut fixture.book, Ok(observation(&root, 1_020)))
            .await
            .unwrap();
        assert!(cycle.corroborated);
        assert_eq!(cycle.recurring, 0);
        let carried = work.recurring_history.as_ref().unwrap().read_work();
        assert_eq!((carried.snapshot_scans, carried.snapshot_rows), (0, 0));
        assert_eq!(
            carried.entries_decoded, 2,
            "only the new post and tick are decoded"
        );
        advance(&root, 10).await;
        work.run_observation(&root, &mut fixture.book, Ok(observation(&root, 1_030)))
            .await
            .unwrap();
        assert_eq!(
            work.recurring_history
                .as_ref()
                .unwrap()
                .read_work()
                .snapshot_scans,
            0
        );

        let mut restarted = TimedWork::bootstrap_for_book(&root, book_id, POLICY).unwrap();
        assert!(restarted.recurring_history.is_none());
        advance(&root, 10).await;
        restarted
            .run_observation(&root, &mut fixture.book, Ok(observation(&root, 1_040)))
            .await
            .unwrap();
        advance(&root, 10).await;
        restarted
            .run_observation(&root, &mut fixture.book, Ok(observation(&root, 1_050)))
            .await
            .unwrap();
        assert_eq!(
            restarted
                .recurring_history
                .as_ref()
                .unwrap()
                .read_work()
                .snapshot_scans,
            1
        );
    })
    .unwrap()
    .expect("lab completed");
}

#[test]
fn forward_jump_rollback_and_old_true_tick_retry_do_not_sweep() {
    lab(73, |root| async move {
        let mut fixture = fixture(&root, 73).await;
        let cx = PurposeContexts::narrow_runtime_root(&root);
        let mut work =
            TimedWork::bootstrap_for_book(&root, fixture.book.context().book_id, POLICY).unwrap();
        work.run_observation(&root, &mut fixture.book, Ok(observation(&root, 1_000)))
            .await
            .unwrap();
        hold(&mut fixture, &cx, b"still-pending", 100).await;
        advance(&root, 10).await;
        assert!(
            work.run_observation(&root, &mut fixture.book, Ok(observation(&root, 1_010)))
                .await
                .unwrap()
                .corroborated
        );
        let old_tick = fixture.book.latest_tick(&cx).unwrap().unwrap();
        advance(&root, 10).await;
        let jump = work
            .run_observation(&root, &mut fixture.book, Ok(observation(&root, 2_000)))
            .await
            .unwrap();
        assert!(!jump.corroborated);
        assert_eq!(jump.expired, 0);
        assert_eq!(fixture.book.due_holds(&cx).unwrap().len(), 1);
        let newest = fixture.book.latest_tick(&cx).unwrap().unwrap();
        assert_ne!(newest, old_tick);
        let unchanged = fixture.book.head(&cx).unwrap();
        // Establish a second process baseline whose elapsed reading could
        // repeat the old true tick. The adapter's idempotent return must
        // not become permission to sweep under the newer false tick.
        let mut retry =
            TimedWork::bootstrap_for_book(&root, fixture.book.context().book_id, POLICY).unwrap();
        assert!(matches!(
            retry
                .run_observation(&root, &mut fixture.book, Ok(observation(&root, 1_000)))
                .await,
            Err(TimedError::StaleTick)
        ));
        advance(&root, 10).await;
        let error = retry
            .run_observation(&root, &mut fixture.book, Ok(observation(&root, 1_010)))
            .await
            .unwrap_err();
        assert!(matches!(error, TimedError::StaleTick), "{error:?}");
        assert_eq!(fixture.book.head(&cx).unwrap(), unchanged);
        assert_eq!(fixture.book.latest_tick(&cx).unwrap(), Some(newest));
        advance(&root, 10).await;
        assert!(
            work.run_observation(&root, &mut fixture.book, Ok(observation(&root, 900)))
                .await
                .is_err()
        );
        assert_eq!(fixture.book.head(&cx).unwrap(), unchanged);
        assert_eq!(fixture.book.due_holds(&cx).unwrap().len(), 1);
        assert!(work.error.as_deref().unwrap().contains("FA-REF-094"));
    })
    .unwrap()
    .expect("lab completed");
}

#[test]
fn far_future_wall_jump_does_not_brick_subsequent_honest_ticks_or_sweeps() {
    lab(77, |root| async move {
        let mut fixture = fixture(&root, 77).await;
        let cx = PurposeContexts::narrow_runtime_root(&root);
        let mut work =
            TimedWork::bootstrap_for_book(&root, fixture.book.context().book_id, POLICY).unwrap();
        let april = DateDay::from_ymd(2026, 4, 1).unwrap();
        let midnight = u64::try_from(april.0).unwrap() * 86_400_000_000_000;
        let start = midnight - 100;
        let first = work
            .run_observation(&root, &mut fixture.book, Ok(observation(&root, start)))
            .await
            .unwrap();
        assert!(!first.corroborated);

        advance(&root, 10).await;
        let baseline = work
            .run_observation(&root, &mut fixture.book, Ok(observation(&root, start + 10)))
            .await
            .unwrap();
        assert!(baseline.corroborated);

        hold(&mut fixture, &cx, b"hold-survives-jump", 50).await;
        let mut rev = fixture.request.clone();
        rev.proposal.class = EntryClass::ADJUSTING;
        rev.proposal.idempotency_key = b"rev-survives-jump".to_vec();
        rev.proposal = fa_journal::with_auto_reverse(rev.proposal, april);
        fixture.book.post(&cx, rev).await.unwrap().unwrap();

        // u64::MAX is out of representable InstantUtc range and refused with FA-REF-100.
        advance(&root, 10).await;
        let overflow = work
            .run_observation(&root, &mut fixture.book, Ok(observation(&root, u64::MAX)))
            .await
            .unwrap_err();
        assert!(matches!(overflow, TimedError::Refused(ref r) if r.code == "FA-REF-100"));

        // A representable far-future jump (~year 2262) is journaled as uncorroborated
        // without firing expiry or scheduled-reversal sweeps.
        let far_future = fa_model::limits::MAX_TICK_UTC_NS;
        let jumped = work
            .run_observation(&root, &mut fixture.book, Ok(observation(&root, far_future)))
            .await
            .unwrap();
        assert!(!jumped.corroborated);
        assert_eq!((jumped.expired, jumped.reversed), (0, 0));

        // When the wall clock returns to its honest trajectory at midnight (start + 100),
        // the daemon records a corroborated tick and sweeps the due hold and reversal.
        advance(&root, 80).await;
        let recovered = work
            .run_observation(&root, &mut fixture.book, Ok(observation(&root, midnight)))
            .await
            .unwrap();
        assert_eq!(
            (
                recovered.corroborated,
                recovered.expired,
                recovered.reversed
            ),
            (true, 1, 1)
        );
        assert!(fixture.book.due_holds(&cx).unwrap().is_empty());
        assert!(fixture.book.due_reversals(&cx).unwrap().is_empty());
    })
    .unwrap()
    .expect("lab completed");
}

#[test]
fn missing_clock_and_human_system_substitution_are_refused() {
    lab(79, |root| async move {
        let stripped = {
            let _guard = Cx::push_restriction(CapMask::none());
            Cx::current().unwrap()
        };
        assert!(matches!(
            TimedWork::bootstrap_for_book(&stripped, Id128([79; 16]), POLICY),
            Err(TimedError::Clock(ClockError::MissingTimeCapability))
        ));
        let mut fixture = fixture(&root, 79).await;
        let cx = PurposeContexts::narrow_runtime_root(&root);
        let mut work =
            TimedWork::bootstrap_for_book(&root, fixture.book.context().book_id, POLICY).unwrap();
        let cap = work.capability.as_ref().expect("bootstrap capability");
        assert_eq!(cap.books().unwrap().len(), 1);
        assert!(!cap.admits_book(Id128([80; 16])));
        assert!(!cap.holds(Op::Approve));
        assert!(!cap.holds(Op::IssueCapability));
        work.capability = Some(Capability::embedded(VId(1), &["witness", "post"]).unwrap());
        work.run_observation(&root, &mut fixture.book, Ok(observation(&root, 100)))
            .await
            .unwrap();
        hold(&mut fixture, &cx, b"human-cannot-expire", 5).await;
        advance(&root, 10).await;
        let error = work
            .run_observation(&root, &mut fixture.book, Ok(observation(&root, 110)))
            .await
            .unwrap_err();
        assert!(matches!(error, TimedError::Refused(ref r) if r.code == "FA-REF-011"));
        assert_eq!(fixture.book.due_holds(&cx).unwrap().len(), 1);
    })
    .unwrap()
    .expect("lab completed");
}

#[test]
fn cancellation_finishes_the_driver_without_recording_another_tick() {
    let completed = Arc::new(AtomicBool::new(false));
    let done = completed.clone();
    let result = lab(83, move |root| async move {
        let mut fixture = fixture(&root, 83).await;
        let mut work =
            TimedWork::bootstrap_for_book(&root, fixture.book.context().book_id, POLICY).unwrap();
        work.run_observation(&root, &mut fixture.book, Ok(observation(&root, 100)))
            .await
            .unwrap();
        let sample = observation(&root, 110);
        root.cancel_with(CancelKind::User, Some("stop timed work"));
        assert!(matches!(
            work.run_observation(&root, &mut fixture.book, Ok(sample))
                .await,
            Err(TimedError::Clock(ClockError::Cancelled))
        ));
        assert_eq!(work.last_tick_utc_ns, Some(100));
        assert_eq!(work.deadline(), None);
        done.store(true, Ordering::Release);
    });
    assert!(
        completed.load(Ordering::Acquire),
        "cancellation assertions completed"
    );
    assert!(
        matches!(result, Err(asupersync::runtime::JoinError::Cancelled(_))),
        "{result:?}"
    );
}

/// fa-jve5: fad tells a command its clock was recorded only while the timed
/// loop is still scheduled and its latest observation recorded a tick, or
/// when it journaled a fresh tick for that very command. Before the first
/// cycle after launch, after a failed cycle, and once a cancellation or a
/// timer error stops the loop, the latest record may be stale while fad keeps
/// serving, so a timed hold posted then must take its own reading instead of
/// counting from it.
#[test]
fn a_command_after_the_timed_loop_stops_is_not_told_the_clock_was_recorded() {
    use fa_cli::cli::DaemonClock;
    let completed = Arc::new(AtomicBool::new(false));
    let done = completed.clone();
    let result = lab(173, move |root| async move {
        let mut fixture = fixture(&root, 173).await;
        for ticked in [false, true] {
            assert_eq!(TimedWork::command_clock(None, ticked), DaemonClock::Off);
        }
        let maintenance =
            TimedWork::maintenance_only(&root, POLICY, vec!["FY2026-P03".into()]).unwrap();
        assert_eq!(
            TimedWork::command_clock(Some(&maintenance), false),
            DaemonClock::Off,
            "maintenance alone records no clock"
        );

        let mut work =
            TimedWork::bootstrap_for_book(&root, fixture.book.context().book_id, POLICY).unwrap();
        // Scheduled but not yet run: the latest record, if any, predates
        // this launch and may be days old.
        assert!(work.deadline().is_some());
        assert_eq!(
            TimedWork::command_clock(Some(&work), false),
            DaemonClock::Off,
            "no tick recorded since launch"
        );
        assert_eq!(
            TimedWork::command_clock(Some(&work), true),
            DaemonClock::Recorded
        );
        // The first cycle records a tick, but it only sets the judge's
        // baseline, so a hold would still count from an older corroborated
        // tick.
        work.run_observation(&root, &mut fixture.book, Ok(observation(&root, 100)))
            .await
            .unwrap();
        assert_eq!(work.last_tick_utc_ns, Some(100));
        assert_eq!(work.last_tick_monotonic_ok, Some(false));
        assert_eq!(
            TimedWork::command_clock(Some(&work), false),
            DaemonClock::Off,
            "the first tick since launch is uncorroborated"
        );
        advance(&root, 4).await;
        work.run_observation(&root, &mut fixture.book, Ok(observation(&root, 104)))
            .await
            .unwrap();
        assert_eq!(work.last_tick_monotonic_ok, Some(true));
        assert!(work.deadline().is_some());
        for ticked in [false, true] {
            assert_eq!(
                TimedWork::command_clock(Some(&work), ticked),
                DaemonClock::Recorded
            );
        }

        // A failed cycle keeps the loop scheduled but records nothing, so
        // the latest record starts to go stale until a cycle records again.
        assert!(
            work.run_observation(&root, &mut fixture.book, Err(ClockError::BeforeUnixEpoch))
                .await
                .is_err()
        );
        assert!(work.deadline().is_some());
        assert_eq!(
            TimedWork::command_clock(Some(&work), false),
            DaemonClock::Off,
            "a failed cycle recorded no tick"
        );
        advance(&root, 3).await;
        work.run_observation(&root, &mut fixture.book, Ok(observation(&root, 107)))
            .await
            .unwrap();
        assert_eq!(work.last_tick_monotonic_ok, Some(true));
        assert_eq!(
            TimedWork::command_clock(Some(&work), false),
            DaemonClock::Recorded
        );

        // What a timer error leaves behind (`schedule_next`): no next tick
        // and the error. Timing is still configured, the loop no longer runs.
        let mut failed =
            TimedWork::bootstrap_for_book(&root, fixture.book.context().book_id, POLICY).unwrap();
        failed.next = None;
        failed.error = Some("timer unavailable".into());
        // Its last cycle's tick was fresh when the timer failed, so only the
        // stopped loop says the record will go stale.
        failed.fresh_record = true;
        assert!(failed.timing_enabled());
        assert_eq!(
            TimedWork::command_clock(Some(&failed), false),
            DaemonClock::Off
        );

        // A cancellation stops the loop the same way.
        let sample = observation(&root, 110);
        root.cancel_with(CancelKind::User, Some("stop timed work"));
        assert!(matches!(
            work.run_observation(&root, &mut fixture.book, Ok(sample))
                .await,
            Err(TimedError::Clock(ClockError::Cancelled))
        ));
        assert_eq!(work.deadline(), None);
        assert!(work.timing_enabled());
        assert_eq!(
            TimedWork::command_clock(Some(&work), false),
            DaemonClock::Off
        );
        // A critical command still gets the tick `before_command` journaled
        // for it, and so records no second one (`fa schedule sweep`).
        assert_eq!(
            TimedWork::command_clock(Some(&work), true),
            DaemonClock::Recorded
        );
        done.store(true, Ordering::Release);
    });
    assert!(
        completed.load(Ordering::Acquire),
        "stopped-loop assertions completed"
    );
    assert!(
        matches!(result, Err(asupersync::runtime::JoinError::Cancelled(_))),
        "{result:?}"
    );
}

struct Fragmented {
    client: VirtualTcpStream,
    frame: Vec<u8>,
    release: bool,
    seen: Vec<String>,
    book: AsyncBook<MemVfs>,
    work: TimedWork,
    started: u64,
}

impl crate::Service for Fragmented {
    async fn handle(&mut self, _cx: &Cx, request: Request) -> (Response, crate::Next) {
        self.seen = request.argv;
        assert_eq!(request.op, WireOp::Stop);
        (
            Response {
                op: WireOp::Stop,
                exit: 0,
                stdout: "stopped".into(),
                stderr: String::new(),
            },
            crate::Next::Stop,
        )
    }

    fn deadline(&self) -> Option<Time> {
        self.work.deadline()
    }

    async fn tick(&mut self, cx: &Cx) {
        let elapsed = clock::timer(cx).unwrap().now().as_nanos() - self.started;
        self.work
            .run_observation(cx, &mut self.book, Ok(observation(cx, 1_000 + elapsed)))
            .await
            .unwrap();
        if self.release {
            let middle = self.frame.len() / 2;
            match self.work.cycles {
                2 => self.client.write_all(&self.frame[2..middle]).await.unwrap(),
                3 => self.client.write_all(&self.frame[middle..]).await.unwrap(),
                _ => (),
            }
        }
    }
}

#[test]
fn partial_prefix_and_payload_survive_multiple_real_timed_cycles_and_idle_is_bounded() {
    for (seed, release) in [(89, true), (97, false)] {
        lab(seed, move |root| async move {
            let fixture = fixture(&root, seed as u8).await;
            let (mut stream, mut client) =
                VirtualTcpStream::pair(([127, 0, 0, 1], 1).into(), ([127, 0, 0, 1], 2).into());
            let request = Request {
                op: WireOp::Stop,
                argv: vec!["--json".into()],
                cwd: None,
                stdin: None,
                token: None,
                work_witness: false,
                files: None,
            };
            let frame = encode(request.to_json(1).render().as_bytes(), 4096).unwrap();
            client.write_all(&frame[..2]).await.unwrap();
            let work = TimedWork::bootstrap_for_book(&root, fixture.book.context().book_id, POLICY)
                .unwrap();
            let mut service = Fragmented {
                client,
                frame,
                release,
                seen: Vec::new(),
                book: fixture.book,
                work,
                started: clock::timer(&root).unwrap().now().as_nanos(),
            };
            let limits = crate::Limits {
                protocol: 1,
                max_frame_bytes: 4096,
                idle: Some(Duration::from_nanos(25)),
            };
            let ended = crate::serve_connection_with(
                &root,
                &mut stream,
                limits,
                Path::new("timed-book"),
                &mut service,
            )
            .await;
            assert_eq!(service.work.cycles, 3);
            assert_eq!(service.work.last_tick_utc_ns, Some(1_020));
            if release {
                assert_eq!(ended, crate::Ended::Stop);
                assert_eq!(service.seen, vec!["--json"]);
                drop(stream);
                let mut reply = Vec::new();
                service.client.read_to_end(&mut reply).await.unwrap();
                assert!(!reply.is_empty());
            } else {
                assert_eq!(ended, crate::Ended::Idle);
                assert!(
                    service.seen.is_empty(),
                    "a partial frame never reaches the handler"
                );
            }
        })
        .unwrap()
        .expect("lab completed");
    }
}

#[test]
fn register_maintenance_alone_never_bootstraps_timed_authority() {
    lab(139, |root| async move {
        let work =
            TimedWork::maintenance_only(&root, POLICY, vec!["FY2026-P03".to_string()]).unwrap();
        assert!(!work.timing_enabled());
        assert!(work.capability.is_none());
        assert_eq!(work.cycles, 0);
        assert_eq!(work.last_tick_utc_ns, None);
        assert_eq!(work.last_tick_monotonic_ok, None);
        assert!(work.register_maintenance().is_some());

        let fields = status_fields(Some(&work));
        let status = fa_cli::json::obj(fields);
        assert_eq!(status.get("timed_work_enabled"), Some(&Json::Bool(false)));
        assert_eq!(status.get("timed_authority"), Some(&Json::Null));
        assert_eq!(status.get("tick_ns"), Some(&Json::Null));
        assert_eq!(status.get("sweep_batch"), Some(&Json::Null));
        assert_eq!(status.get("clock_drift_ns"), Some(&Json::Null));
        assert!(
            status
                .get("register_maintenance")
                .is_some_and(|value| value != &Json::Null)
        );
        assert!(status_text(Some(&work)).contains("no System authority was bootstrapped"));
    })
    .unwrap()
    .expect("lab completed");
}

#[test]
fn commit_wakes_advance_real_registers_without_ticks_or_a_self_wake() {
    lab(149, |root| async move {
        let mut fixture = fixture(&root, 149).await;
        let cx = PurposeContexts::narrow_runtime_root(&root);
        let mut work = TimedWork::maintenance_only(
            &root,
            Policy {
                tick_ns: 1_000_000_000,
                ..POLICY
            },
            vec!["FY2026-P03".into()],
        )
        .unwrap();
        let scheduled = work.next;
        for ordinal in 0..2 {
            let mut request = fixture.request.clone();
            request.proposal.idempotency_key = format!("wake-{ordinal}").into_bytes();
            fixture.book.post(&cx, request).await.unwrap().unwrap();
            let posted_at = fixture.book.head(&cx).unwrap();
            work.notify_commit();
            work.notify_commit();
            assert_eq!(work.deadline(), Some(Time::from_nanos(0)));
            assert!(work.run_register_wake(&root, &mut fixture.book).await);
            let registers = work.register_maintenance().unwrap();
            assert_eq!(
                registers.attempts(),
                ordinal + 1,
                "coalesced into one attempt"
            );
            assert_eq!(
                registers.periods()[0]
                    .last_success
                    .as_ref()
                    .unwrap()
                    .through,
                posted_at.0
            );
            assert!(
                fixture
                    .book
                    .verify_registers(&cx, "FY2026-P03")
                    .unwrap()
                    .is_green()
            );
            assert!(!work.run_register_wake(&root, &mut fixture.book).await);
            assert_eq!(work.next, scheduled, "commits never postpone periodic work");
            assert_eq!(
                work.deadline(),
                scheduled,
                "cache writes never wake themselves"
            );
            assert_eq!(work.cycles, 0);
            assert_eq!(work.last_tick_utc_ns, None);
            assert!(fixture.book.latest_tick(&cx).unwrap().is_none());
            assert!(!work.timing_enabled());
        }
    })
    .unwrap()
    .expect("lab completed");
}

#[test]
fn functional_maintenance_follows_foreign_values_and_resumes_the_durable_tail_after_restart() {
    use registers::{Measure, MeasureSelection};

    lab(189, |root| async move {
        let mut fixture = valued_foreign_fixture(&root, 189).await;
        let cx = PurposeContexts::narrow_runtime_root(&root);
        let policy = Policy {
            tick_ns: 1_000_000_000,
            ..POLICY
        };
        let mut work = TimedWork::maintenance_only_with_measures(
            &root,
            policy,
            vec!["FY2026-P03".into()],
            MeasureSelection::Both,
        )
        .unwrap();
        fixture
            .book
            .post(&cx, fixture.request.clone())
            .await
            .unwrap()
            .unwrap();
        let posted_at = fixture.book.head(&cx).unwrap();
        work.notify_commit();
        work.notify_commit();
        work.run_due(&root, &mut fixture.book).await;
        let native = work.register_maintenance().unwrap().periods()[0]
            .last_success
            .clone()
            .unwrap();
        assert_eq!(native.through, posted_at.0);
        assert_eq!(work.register_maintenance().unwrap().attempts(), 1);
        assert!(!work.run_register_wake(&root, &mut fixture.book).await);
        assert_eq!(
            work.register_maintenance().unwrap().periods()[1].measure,
            Measure::Functional
        );
        assert!(
            work.register_maintenance().unwrap().periods()[1]
                .last_success
                .is_none()
        );

        advance(&root, policy.tick_ns).await;
        work.run_due(&root, &mut fixture.book).await;
        let functional = work.register_maintenance().unwrap().periods()[1]
            .last_success
            .clone()
            .unwrap();
        assert_eq!(work.register_maintenance().unwrap().attempts(), 2);
        assert!(functional.wrote && functional.rebuilt);
        let reader = Capability::embedded(VId(1), &["read", "verify"]).unwrap();
        let verified = fixture
            .book
            .verify_functional_registers(&cx, VId(1), &reader, "FY2026-P03", None)
            .await
            .unwrap()
            .unwrap();
        assert!(verified.available && verified.is_green(), "{verified:?}");
        assert_eq!(verified.through.map(|seq| seq.0), Some(functional.through));
        let literal = fixture
            .book
            .functional_period_activity(&cx, &reader, "FY2026-P03", verified.through)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(literal.total_debits().unwrap(), 1_250);
        assert_eq!(literal.total_credits().unwrap(), 1_250);
        assert!(
            fixture
                .book
                .verify_registers(&cx, "FY2026-P03")
                .unwrap()
                .is_green()
        );
        assert!(fixture.book.latest_tick(&cx).unwrap().is_none());
        assert_eq!(work.cycles, 0);
        assert!(!work.timing_enabled());
        assert!(!work.run_register_wake(&root, &mut fixture.book).await);

        // Reopen the real persisted store and create a fresh scheduler. Its
        // unattempted status cannot claim the prior process's work, but the
        // maintainer must resume the saved prefix instead of refolding it.
        let Fixture {
            book,
            mut request,
            vfs,
        } = fixture;
        drop(book);
        let mut book = AsyncBook::open_with_vfs(
            &cx,
            vfs,
            Path::new("timed-book"),
            BookKeys::for_development(189),
            Entropy::deterministic(189),
        )
        .await
        .unwrap();
        let mut restarted = TimedWork::maintenance_only_with_measures(
            &root,
            policy,
            vec!["FY2026-P03".into()],
            MeasureSelection::Functional,
        )
        .unwrap();
        assert!(
            restarted.register_maintenance().unwrap().periods()[0]
                .last_success
                .is_none()
        );
        request.proposal.idempotency_key = b"foreign-after-restart".to_vec();
        book.post(&cx, request).await.unwrap().unwrap();
        let posted_at = book.head(&cx).unwrap();
        restarted.notify_commit();
        restarted.run_due(&root, &mut book).await;
        let continued = restarted.register_maintenance().unwrap().periods()[0]
            .last_success
            .as_ref()
            .unwrap();
        assert_eq!(continued.through, posted_at.0);
        assert_eq!(
            continued.entries_decoded, 1,
            "only the new foreign entry is decoded"
        );
        assert!(
            !continued.rebuilt,
            "restart consumes the durable functional cursor"
        );
        assert!(continued.wrote);
        let verified = book
            .verify_functional_registers(&cx, VId(1), &reader, "FY2026-P03", None)
            .await
            .unwrap()
            .unwrap();
        assert!(verified.available && verified.is_green(), "{verified:?}");
        assert_eq!(verified.through.map(|seq| seq.0), Some(continued.through));
        let literal = book
            .functional_period_activity(&cx, &reader, "FY2026-P03", verified.through)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(literal.total_debits().unwrap(), 2_500);
        assert_eq!(literal.total_credits().unwrap(), 2_500);
        assert_eq!(
            book.verify_registers(&cx, "FY2026-P03")
                .unwrap()
                .verified_through
                .map(|seq| seq.0),
            Some(native.through)
        );
        assert!(book.latest_tick(&cx).unwrap().is_none());
        assert!(!restarted.timing_enabled());
        assert!(!restarted.run_register_wake(&root, &mut book).await);
    })
    .unwrap()
    .expect("lab completed");
}

#[test]
fn an_unvalued_foreign_period_does_not_block_native_or_other_functional_periods() {
    use registers::MeasureSelection;

    lab(191, |root| async move {
        let mut fixture = older_foreign_fixture(&root, 191).await;
        let cx = PurposeContexts::narrow_runtime_root(&root);
        let mut april = fixture.request.clone();
        april.proposal.idempotency_key = b"unaffected-april".to_vec();
        april.proposal.effective_date = DateDay::from_ymd(2026, 4, 15).unwrap();
        fixture.book.post(&cx, april).await.unwrap().unwrap();
        let mut work = TimedWork::maintenance_only_with_measures(
            &root,
            POLICY,
            vec!["FY2026-P03".into(), "FY2026-P04".into()],
            MeasureSelection::Both,
        )
        .unwrap();
        for count in 1..=4 {
            advance(&root, POLICY.tick_ns).await;
            let before = fixture.book.head(&cx).unwrap();
            work.run_due(&root, &mut fixture.book).await;
            assert_eq!(work.register_maintenance().unwrap().attempts(), count);
            if count == 2 {
                assert_eq!(
                    fixture.book.head(&cx).unwrap(),
                    before,
                    "failed functional fold publishes nothing"
                );
            }
        }
        let periods = work.register_maintenance().unwrap().periods();
        assert!(periods[0].last_success.is_some() && periods[0].error.is_none());
        assert!(periods[1].last_success.is_none());
        assert!(
            periods[1]
                .error
                .as_ref()
                .unwrap()
                .contains("carries no value in USD")
        );
        assert!(periods[2].last_success.is_some() && periods[2].error.is_none());
        assert!(periods[3].last_success.is_some() && periods[3].error.is_none());
        let failure = periods[1].error.clone();
        let reader = Capability::embedded(VId(1), &["read", "verify"]).unwrap();
        let march = fixture
            .book
            .verify_functional_registers(&cx, VId(1), &reader, "FY2026-P03", None)
            .await
            .unwrap()
            .unwrap();
        assert!(!march.available && march.through.is_none());
        let april = fixture
            .book
            .verify_functional_registers(&cx, VId(1), &reader, "FY2026-P04", None)
            .await
            .unwrap()
            .unwrap();
        assert!(april.available && april.is_green(), "{april:?}");
        let literal = fixture
            .book
            .functional_period_activity(&cx, &reader, "FY2026-P04", april.through)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(literal.total_debits().unwrap(), 1_000);
        assert_eq!(literal.total_credits().unwrap(), 1_000);
        for period in ["FY2026-P03", "FY2026-P04"] {
            assert!(
                fixture
                    .book
                    .verify_registers(&cx, period)
                    .unwrap()
                    .is_green()
            );
        }
        advance(&root, POLICY.tick_ns).await;
        work.run_due(&root, &mut fixture.book).await;
        assert_eq!(
            work.register_maintenance().unwrap().periods()[1].error,
            failure,
            "a later native success never erases the functional failure"
        );
        assert_eq!(work.cycles, 0);
        assert!(fixture.book.latest_tick(&cx).unwrap().is_none());
    })
    .unwrap()
    .expect("lab completed");
}

#[test]
fn a_due_timing_cycle_consumes_a_commit_wake_only_once() {
    lab(151, |root| async move {
        let mut fixture = fixture(&root, 151).await;
        let mut work = TimedWork::bootstrap_for_book(&root, fixture.book.context().book_id, POLICY)
            .unwrap()
            .with_register_maintenance(vec!["FY2026-P03".into()])
            .unwrap();
        work.notify_commit();
        assert!(!work.run_register_wake(&root, &mut fixture.book).await);
        assert_eq!(work.register_maintenance().unwrap().attempts(), 0);
        work.run_maintained_observation(&root, &mut fixture.book, Ok(observation(&root, 1_000)))
            .await
            .unwrap();
        assert_eq!(work.cycles, 1);
        assert_eq!(work.register_maintenance().unwrap().attempts(), 1);
        assert_eq!(work.last_tick_utc_ns, Some(1_000));
        assert!(!work.register_wake);
        assert!(work.deadline().unwrap() > clock::timer(&root).unwrap().now());
    })
    .unwrap()
    .expect("lab completed");
}

#[test]
fn a_commit_notification_never_enables_unconfigured_or_stopped_work() {
    lab(157, |root| async move {
        let fixture = fixture(&root, 157).await;
        let mut work =
            TimedWork::bootstrap_for_book(&root, fixture.book.context().book_id, POLICY).unwrap();
        let next = work.next;
        work.notify_commit();
        assert!(!work.register_wake);
        assert_eq!(work.deadline(), next);
        let mut work = work
            .with_register_maintenance(vec!["FY2026-P03".into()])
            .unwrap();
        work.next = None;
        work.notify_commit();
        assert!(!work.register_wake);
        assert_eq!(work.deadline(), None);
        assert_eq!(work.register_maintenance().unwrap().attempts(), 0);
    })
    .unwrap()
    .expect("lab completed");
}

#[test]
fn cancelling_a_queued_commit_wake_prevents_native_maintenance_and_rearming() {
    let completed = Arc::new(AtomicBool::new(false));
    let done = completed.clone();
    let result = lab(167, move |root| async move {
        let mut fixture = fixture(&root, 167).await;
        let mut work = TimedWork::maintenance_only(
            &root,
            POLICY,
            vec!["FY2026-P03".into(), "FY2026-P04".into()],
        )
        .unwrap();
        work.notify_commit();
        root.cancel_with(CancelKind::User, Some("stop queued register work"));
        assert!(work.run_register_wake(&root, &mut fixture.book).await);
        let registers = work.register_maintenance().unwrap();
        assert_eq!(
            registers.attempts(),
            0,
            "no native publication was attempted"
        );
        assert!(registers.periods().iter().all(|p| p.last_success.is_none()));
        assert_eq!(
            registers.status().get("next_period"),
            Some(&s("FY2026-P03"))
        );
        assert_eq!(work.deadline(), None);
        assert!(!work.register_wake);
        work.notify_commit();
        assert!(
            !work.register_wake,
            "cancellation cannot be undone by a notification"
        );
        assert!(!work.run_register_wake(&root, &mut fixture.book).await);
        done.store(true, Ordering::Release);
    });
    assert!(
        completed.load(Ordering::Acquire),
        "all cancellation assertions ran"
    );
    assert!(matches!(
        result,
        Err(asupersync::runtime::JoinError::Cancelled(_))
    ));
}

#[test]
fn cancelling_a_queued_functional_wake_prevents_publication_and_rearming() {
    let completed = Arc::new(AtomicBool::new(false));
    let done = completed.clone();
    let result = lab(193, move |root| async move {
        let mut fixture = valued_foreign_fixture(&root, 193).await;
        let cx = PurposeContexts::narrow_runtime_root(&root);
        fixture
            .book
            .post(&cx, fixture.request.clone())
            .await
            .unwrap()
            .unwrap();
        let mut work = TimedWork::maintenance_only_with_measures(
            &root,
            POLICY,
            vec!["FY2026-P03".into()],
            registers::MeasureSelection::Functional,
        )
        .unwrap();
        work.notify_commit();
        root.cancel_with(CancelKind::User, Some("stop queued functional maintenance"));
        assert!(work.run_register_wake(&root, &mut fixture.book).await);
        let registers = work.register_maintenance().unwrap();
        assert_eq!(registers.attempts(), 0);
        assert!(registers.periods()[0].last_success.is_none());
        assert_eq!(
            registers.status().get("next_measure"),
            Some(&s("functional"))
        );
        assert_eq!(work.deadline(), None);
        assert!(!work.register_wake);
        work.notify_commit();
        assert!(!work.register_wake);
        assert!(!work.run_register_wake(&root, &mut fixture.book).await);
        done.store(true, Ordering::Release);
    });
    assert!(
        completed.load(Ordering::Acquire),
        "all cancellation assertions ran"
    );
    assert!(matches!(
        result,
        Err(asupersync::runtime::JoinError::Cancelled(_))
    ));
}
