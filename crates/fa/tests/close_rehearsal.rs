//! Combined close review uses native batches and detects interactions between
//! independently reviewed drafts without publishing any hypothetical effect.

#![forbid(unsafe_code)]

use fa::{
    Book, BookKeys, CLOSE_RUN_REHEARSAL_CERTIFICATE_FORMAT, CloseRunRehearsalCertificate,
    CloseStatementSelection, CloseTaskRehearsalOutcome, CustomStatementSelection, Entropy,
    MAX_CLOSE_RUN_REHEARSAL_CERTIFICATE_BYTES, RehearsalCertificateStatus, ReportOutput,
    ReviewedCloseAction, ReviewedCloseTask, Statement, StatementDefinition, StatementSelection,
};
use fa_intents::PostIntent;
use fa_journal::{
    AccountSpec, BalanceLimit, BookSpec, Document, DraftState, LimitScope, TimeZonePolicy,
    UnitPolicy,
};
use fa_model::{
    AccountType, CloseRunBody, EntryClass, EntryOrigin, EntryPayload, EvidenceRef, Id128,
    LegPayload, Oid, Reader, Writer, account_vid, domain_digest,
};
use fa_money::{Amount, Side, UnitId, UnitRegistry};
use fa_policy::{Capability, Op, Profile, possession_digest};
use fa_time::{DateDay, FiscalCalendar, MonthEndPolicy, PeriodState, PeriodTransition};
use fgdb_types::{CommitSeq, VId};

const ADMIN: VId = VId(211);
const PLANNER: VId = VId(212);
const REVIEWER: VId = VId(213);
const PERIOD: &str = "FY2026-P01";
const RUN: &str = "january-close";
const FIRST: &str = "january-rent";
const SECOND: &str = "january-fees";
const FEBRUARY: &str = "FY2026-P02";

#[test]
fn recurring_close_rehearsal_reports_the_draft_effects_without_a_due_schedule() {
    let mut f = Fixture::new(None);
    f.book
        .open_draft(planner(), FIRST, day(), "January invoice")
        .unwrap()
        .unwrap();
    f.plan(FIRST, 450, b"posted-close-preview");
    let known_at = f.book.head().unwrap();
    let observer = cap(REVIEWER, &["read"]).known_at_most(known_at);
    let report = f
        .book
        .rehearse_recurring_close_with_drafts(&observer, PERIOD, known_at, vec![FIRST.into()])
        .unwrap()
        .unwrap();
    assert!(report.recurring.entries.is_empty());
    assert_eq!(report.recurring.inputs.known_at, known_at);
    assert_eq!(report.drafts.len(), 1);
    assert_eq!(report.drafts[0].source.body.name, FIRST);
    assert_eq!(
        report.trial_balance.known_at,
        report.drafts[0].batch.recorded_at
    );
    assert_eq!(
        report.trial_balance.unit_totals.get(&f.usd.0),
        Some(&(450, 450))
    );
    assert_eq!(f.book.head().unwrap(), known_at);
}

fn day() -> DateDay {
    DateDay::from_ymd(2026, 1, 15).unwrap()
}

fn cap(principal: VId, ops: &[&str]) -> Capability {
    Capability::embedded(principal, ops).unwrap()
}

fn planner() -> Capability {
    Capability::new(PLANNER, Profile::Agent, &[Op::Read, Op::Post], ADMIN).unwrap()
}

fn producer() -> Capability {
    cap(REVIEWER, &["read", "produce"])
}

fn executor() -> Capability {
    cap(REVIEWER, &["read", "close", "approve"])
}

fn recurring_executor(book: &Book) -> Capability {
    let system = fa_journal::rows::system_principal(book.context().book_id);
    Capability::new(
        system,
        Profile::System,
        &[Op::Read, Op::Close, Op::Post],
        system,
    )
    .unwrap()
}

fn open_month(book: &mut Book, period: &str) {
    book.transition_period(
        period,
        PeriodTransition::Open,
        ADMIN,
        1,
        period.as_bytes(),
        &cap(ADMIN, &["close"]),
    )
    .unwrap()
    .unwrap();
}

fn close_tick(book: &mut Book, date: &str) {
    let runtime = asupersync::runtime::RuntimeBuilder::new().build().unwrap();
    let root = runtime.request_cx_with_budget(asupersync::Budget::INFINITE);
    let days = u64::try_from(DateDay::parse(date).unwrap().0).unwrap();
    runtime
        .block_on(book.record_tick(
            &root,
            days.checked_mul(86_400_000_000_000).unwrap(),
            true,
            &cap(ADMIN, &["witness"]),
        ))
        .unwrap()
        .unwrap();
}

fn recurring_lease(fixture: &mut Fixture, name: &str) {
    create_recurring_lease(
        fixture,
        name,
        &cap(ADMIN, &["read", "post"]),
        day(),
        DateDay::parse("2026-02-15").unwrap(),
    );
}

fn create_recurring_lease(
    fixture: &mut Fixture,
    name: &str,
    authority: &Capability,
    start: DateDay,
    end: DateDay,
) {
    let spec = fa::RecurringSpec {
        name: name.into(),
        template: fixture.expense(start, ADMIN, 100, b"reviewed-lease-template"),
        every_months: 1,
        month_end: MonthEndPolicy::ClampToMonthEnd,
        end: Some(end),
    };
    let plan = fixture
        .book
        .plan_recurring(authority, spec)
        .unwrap()
        .unwrap();
    let approved = fixture
        .book
        .approve(cap(REVIEWER, &["approve"]), plan.proposal_digest().unwrap())
        .unwrap()
        .unwrap()
        .approval();
    fixture
        .book
        .create_recurring(authority, plan, vec![approved])
        .unwrap()
        .unwrap();
}

fn recurring_task(source_known_at: CommitSeq) -> ReviewedCloseTask {
    ReviewedCloseTask {
        id: "recurring".into(),
        depends_on: Vec::new(),
        action: ReviewedCloseAction::PostRecurring { source_known_at },
    }
}

fn retain_run_review(book: &mut Book) -> fa::CertifiedCloseRunRehearsal {
    let review = book
        .certify_close_run_rehearsal(REVIEWER, &producer(), RUN)
        .unwrap()
        .unwrap();
    book.retain_close_run_rehearsal(REVIEWER, &producer(), &review.certificate)
        .unwrap()
        .unwrap();
    review
}

#[test]
fn close_run_checks_the_recurring_planners_earliest_execution_basis() {
    for can_execute in [false, true] {
        let mut f = Fixture::with_time_zone(None, Some(TimeZonePolicy::Utc));
        open_month(&mut f.book, FEBRUARY);
        // Approval, schedule creation and the clock tick establish the source.
        // Opening and review retention advance it by two more publications.
        let latest_start = CommitSeq(f.book.head().unwrap().0 + 3);
        let expiry = CommitSeq(latest_start.0 + 2 + u64::from(can_execute));
        let authority = cap(ADMIN, &["read", "post"]).expiring_at(expiry);
        create_recurring_lease(
            &mut f,
            "lease",
            &authority,
            day(),
            DateDay::parse("2026-02-15").unwrap(),
        );
        close_tick(&mut f.book, "2026-02-28");
        let source = f.book.head().unwrap();
        assert_eq!(source, latest_start);
        let forecast = f
            .book
            .rehearse_recurring_close(&producer(), FEBRUARY, source)
            .unwrap()
            .unwrap();
        assert_eq!(forecast.entries.len(), 2);

        let opened = f
            .book
            .start_close_run(
                executor(),
                RUN,
                FEBRUARY,
                vec![recurring_task(source)],
                "February close",
            )
            .unwrap();
        if !can_execute {
            let refusal = opened.unwrap_err();
            assert_eq!(refusal.code, fa_journal::refusal::code::PLAN_INVALIDATED);
            assert!(refusal.message.contains("expires before"));
            assert_eq!(f.book.head().unwrap(), source);
            assert!(
                f.book
                    .close_run_status(RUN, &executor())
                    .unwrap()
                    .unwrap()
                    .is_none()
            );
            continue;
        }

        assert_eq!(opened.unwrap().opened_at, CommitSeq(source.0 + 1));
        let reviewed = retain_run_review(&mut f.book);
        assert_eq!(f.book.head().unwrap(), CommitSeq(expiry.0 - 1));
        let system = recurring_executor(&f.book);
        let posted = f
            .book
            .execute_reviewed_close_task(
                RUN,
                "recurring",
                system,
                "February lease catch-up",
                &reviewed.certificate,
                None,
                vec![],
            )
            .unwrap()
            .unwrap();
        assert_eq!(posted.receipt.recorded_at, expiry);
        assert_eq!(f.book.head().unwrap(), expiry);
        assert_eq!(
            f.book.recurring_schedules(&producer()).unwrap().unwrap()[0].next_index,
            2
        );
        let retry = f
            .book
            .start_close_run(
                executor(),
                RUN,
                FEBRUARY,
                vec![recurring_task(source)],
                "February close",
            )
            .unwrap()
            .unwrap();
        assert_eq!(retry.tasks[0].completion, Some(posted.receipt));
        assert_eq!(f.book.head().unwrap(), expiry);
    }
}

#[test]
fn close_preflight_counts_only_unretained_draft_reviews_before_open() {
    for has_time_to_retain in [false, true] {
        let mut f = Fixture::with_time_zone(None, Some(TimeZonePolicy::Utc));
        f.book
            .open_draft(planner(), FIRST, day(), "January fees")
            .unwrap()
            .unwrap();
        f.plan(FIRST, 25, b"fees-with-pending-close-review");

        // Schedule approval, creation and TimeEvidence precede the preflight.
        let source = CommitSeq(f.book.head().unwrap().0 + 3);
        let expiry = CommitSeq(source.0 + 3 + u64::from(has_time_to_retain));
        let authority = cap(ADMIN, &["read", "post"]).expiring_at(expiry);
        create_recurring_lease(&mut f, "lease", &authority, day(), day());
        close_tick(&mut f.book, "2026-01-31");
        let review = f
            .book
            .certify_draft_diff(REVIEWER, &producer(), FIRST, PERIOD)
            .unwrap()
            .unwrap();
        assert_eq!(f.book.head().unwrap(), source);
        let tasks = vec![
            recurring_task(source),
            ReviewedCloseTask {
                id: "fees".into(),
                depends_on: vec!["recurring".into()],
                action: ReviewedCloseAction::DraftCertificate(*review.certificate.digest()),
            },
        ];
        let reviews = [review.certificate];
        let preflight = |book: &mut Book, controller: &Capability| {
            book.preflight_close_run(
                controller,
                RUN,
                PERIOD,
                tasks.clone(),
                "January close",
                &reviews,
            )
            .unwrap()
        };
        if has_time_to_retain {
            let expiring = executor().expiring_at(CommitSeq(source.0 + 1));
            let refusal = preflight(&mut f.book, &expiring).unwrap_err();
            assert_eq!(refusal.code, fa_policy::denial::code::EXPIRED);
            assert_eq!(f.book.head().unwrap(), source);
        }
        let controller = executor().expiring_at(CommitSeq(source.0 + 2));
        let result = preflight(&mut f.book, &controller);
        assert_eq!(f.book.head().unwrap(), source);
        if !has_time_to_retain {
            let refusal = result.unwrap_err();
            assert_eq!(refusal.code, fa_journal::refusal::code::PLAN_INVALIDATED);
            assert!(refusal.message.contains("expires before"));
            continue;
        }
        result.unwrap();
        f.book
            .retain_draft_diff(REVIEWER, &producer(), &reviews[0])
            .unwrap()
            .unwrap();
        let retained_at = CommitSeq(source.0 + 1);
        preflight(&mut f.book, &controller).unwrap();
        assert_eq!(f.book.head().unwrap(), retained_at);
        let opened = f
            .book
            .start_close_run(controller, RUN, PERIOD, tasks, "January close")
            .unwrap()
            .unwrap();
        assert_eq!(opened.opened_at, CommitSeq(retained_at.0 + 1));
    }
}

#[test]
fn close_run_replays_recurring_batch_at_one_capability_basis() {
    let mut f = Fixture::with_time_zone(None, Some(TimeZonePolicy::Utc));
    for month in 2..=8 {
        open_month(&mut f.book, &format!("FY2026-P{month:02}"));
    }
    let period = "FY2026-P08";
    let expiry = CommitSeq(f.book.head().unwrap().0 + 8);
    let planner = cap(ADMIN, &["read", "post"]).expiring_at(expiry);
    create_recurring_lease(
        &mut f,
        "lease",
        &planner,
        day(),
        DateDay::parse("2026-08-15").unwrap(),
    );
    close_tick(&mut f.book, "2026-08-31");
    let source = f.book.head().unwrap();
    assert!(source < expiry && CommitSeq(source.0 + 7) >= expiry);
    let forecast = f
        .book
        .rehearse_recurring_close_with_drafts(&producer(), period, source, Vec::new())
        .unwrap()
        .unwrap();
    assert_eq!(forecast.recurring.entries.len(), 8);
    assert_eq!(forecast.trial_balance.known_at, CommitSeq(source.0 + 1));
    assert_eq!(
        forecast.trial_balance.unit_totals.get(&f.usd.0),
        Some(&(800, 800))
    );
    assert_eq!(f.book.head().unwrap(), source);

    f.book
        .start_close_run(
            executor(),
            RUN,
            period,
            vec![recurring_task(source)],
            "August lease catch-up",
        )
        .unwrap()
        .unwrap();
    let reviewed = retain_run_review(&mut f.book);
    let [recurring] = reviewed.report.tasks.as_slice() else {
        panic!("one recurring close task");
    };
    let CloseTaskRehearsalOutcome::Rehearsed {
        batch_outcome,
        entries,
        ..
    } = &recurring.outcome
    else {
        panic!("reviewed recurring batch");
    };
    assert_eq!(*entries, forecast.recurring.entries);
    let system = recurring_executor(&f.book);
    let before = f.book.head().unwrap();
    assert!(before < expiry);
    let recorded = f
        .book
        .execute_reviewed_close_task(
            RUN,
            "recurring",
            system,
            "August lease catch-up",
            &reviewed.certificate,
            None,
            vec![],
        )
        .unwrap()
        .unwrap();
    assert_eq!(recorded.receipt.effect, *batch_outcome);
    assert_eq!(recorded.receipt.recorded_at, CommitSeq(before.0 + 1));
    assert_eq!(f.book.head().unwrap(), recorded.receipt.recorded_at);
    assert_eq!(
        f.book.recurring_schedules(&producer()).unwrap().unwrap()[0].next_index,
        8
    );
}

#[test]
fn close_run_executes_exact_reviewed_recurring_occurrences_and_resumes_without_duplicates() {
    let mut f = Fixture::with_time_zone(None, Some(TimeZonePolicy::Utc));
    open_month(&mut f.book, FEBRUARY);
    recurring_lease(&mut f, "lease");
    close_tick(&mut f.book, "2026-02-28");
    let source = f.book.head().unwrap();
    let original = f
        .book
        .rehearse_recurring_close(&producer(), FEBRUARY, source)
        .unwrap()
        .unwrap();
    assert_eq!(original.entries.len(), 2);

    let february = DateDay::parse("2026-02-20").unwrap();
    f.book
        .open_draft(planner(), "fees", february, "February fees")
        .unwrap()
        .unwrap();
    let proposal = f.expense(february, PLANNER, 25, b"february-close-fee");
    f.book
        .plan_into_draft(
            planner(),
            "fees",
            PostIntent::new(proposal, vec![]).unwrap(),
        )
        .unwrap()
        .unwrap();
    let fees = f
        .book
        .certify_draft_diff(REVIEWER, &producer(), "fees", FEBRUARY)
        .unwrap()
        .unwrap();
    f.book
        .retain_draft_diff(REVIEWER, &producer(), &fees.certificate)
        .unwrap()
        .unwrap();
    f.book
        .start_close_run(
            executor(),
            RUN,
            FEBRUARY,
            vec![
                ReviewedCloseTask {
                    id: "fees".into(),
                    depends_on: vec!["recurring".into()],
                    action: ReviewedCloseAction::DraftCertificate(*fees.certificate.digest()),
                },
                recurring_task(source),
            ],
            "February close",
        )
        .unwrap()
        .unwrap();

    let reviewed = retain_run_review(&mut f.book);
    let [recurring, draft] = reviewed.report.tasks.as_slice() else {
        panic!("two native monetary tasks")
    };
    assert_eq!((&*recurring.id, &*draft.id), ("recurring", "fees"));
    let CloseTaskRehearsalOutcome::Rehearsed {
        batch_outcome,
        recorded_at,
        entries,
    } = &recurring.outcome
    else {
        panic!("native recurring batch")
    };
    assert_eq!(
        *recorded_at,
        CommitSeq(reviewed.report.source_known_at.0 + 1)
    );
    assert_eq!(*entries, original.entries);
    assert!(
        matches!(draft.outcome, CloseTaskRehearsalOutcome::Rehearsed { recorded_at: draft_at, .. }
        if draft_at == CommitSeq(recorded_at.0 + 1))
    );

    close_tick(&mut f.book, "2026-03-01");
    let system = recurring_executor(&f.book);
    let head = f.book.head().unwrap();
    let denied = f
        .book
        .execute_reviewed_close_task(
            RUN,
            "recurring",
            executor(),
            "February lease",
            &reviewed.certificate,
            None,
            vec![],
        )
        .unwrap()
        .unwrap_err();
    assert_eq!(denied.code, fa_journal::refusal::code::CAPABILITY);
    assert_eq!(f.book.head().unwrap(), head);

    let first = f
        .book
        .execute_reviewed_close_task(
            RUN,
            "recurring",
            system.clone(),
            "February lease",
            &reviewed.certificate,
            None,
            vec![],
        )
        .unwrap()
        .unwrap();
    assert!(!first.already_recorded);
    assert_eq!(first.receipt.effect, *batch_outcome);
    assert_eq!(first.receipt.principal, system.holder());
    assert_eq!(first.receipt.recorded_at, CommitSeq(head.0 + 1));
    let recovered = f
        .book
        .close_run_status(RUN, &executor())
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(
        recovered
            .tasks
            .iter()
            .find(|task| task.id == "recurring")
            .unwrap()
            .completion,
        Some(first.receipt.clone())
    );
    assert!(
        recovered
            .tasks
            .iter()
            .any(|task| task.id == "fees" && task.ready)
    );
    let retry = f
        .book
        .execute_reviewed_close_task(
            RUN,
            "recurring",
            system,
            "February lease",
            &reviewed.certificate,
            None,
            vec![],
        )
        .unwrap()
        .unwrap();
    assert!(retry.already_recorded);
    assert_eq!(retry.receipt, first.receipt);
    assert_eq!(f.book.head().unwrap(), first.receipt.recorded_at);
    assert_eq!(
        f.book.recurring_schedules(&producer()).unwrap().unwrap()[0].next_index,
        2
    );

    let remaining = retain_run_review(&mut f.book);
    let completed = f
        .book
        .execute_reviewed_close_run(
            RUN,
            executor(),
            "February fees",
            &remaining.certificate,
            None,
        )
        .unwrap()
        .unwrap();
    assert!(completed.run.complete);
    assert_eq!(completed.completed.len(), 1);
    assert_eq!(completed.completed[0].task, "fees");
    assert_eq!(
        f.book
            .trial_balance(&producer(), &[FEBRUARY.into()])
            .unwrap()
            .unwrap()
            .unit_totals
            .get(&f.usd.0),
        Some(&(225, 225))
    );
}

#[test]
fn close_run_refuses_changed_recurring_inputs_before_publication() {
    for cancel in [false, true] {
        let mut f = Fixture::with_time_zone(None, Some(TimeZonePolicy::Utc));
        open_month(&mut f.book, FEBRUARY);
        recurring_lease(&mut f, "lease");
        close_tick(&mut f.book, "2026-02-28");
        let source = f.book.head().unwrap();
        f.book
            .start_close_run(
                executor(),
                RUN,
                FEBRUARY,
                vec![recurring_task(source)],
                "February close",
            )
            .unwrap()
            .unwrap();
        let reviewed = retain_run_review(&mut f.book);
        if cancel {
            f.book
                .cancel_recurring(
                    &cap(ADMIN, &["read", "post"]),
                    "lease",
                    "Lease ended before posting",
                )
                .unwrap()
                .unwrap();
        } else {
            recurring_lease(&mut f, "another-lease");
        }
        let head = f.book.head().unwrap();
        let retry = f
            .book
            .start_close_run(
                executor(),
                RUN,
                FEBRUARY,
                vec![recurring_task(source)],
                "February close",
            )
            .unwrap()
            .unwrap();
        assert!(retry.opened_at < head);
        let stale_name = "stale-february-close";
        let refusal = f
            .book
            .start_close_run(
                executor(),
                stale_name,
                FEBRUARY,
                vec![recurring_task(source)],
                "February close",
            )
            .unwrap()
            .unwrap_err();
        assert_eq!(refusal.code, fa_journal::refusal::code::PLAN_INVALIDATED);
        assert!(
            f.book
                .close_run_status(stale_name, &executor())
                .unwrap()
                .unwrap()
                .is_none()
        );
        assert_eq!(f.book.head().unwrap(), head);

        let system = recurring_executor(&f.book);
        let refusal = f
            .book
            .execute_reviewed_close_task(
                RUN,
                "recurring",
                system,
                "February lease",
                &reviewed.certificate,
                None,
                vec![],
            )
            .unwrap()
            .unwrap_err();
        assert_eq!(refusal.code, fa_journal::refusal::code::PLAN_INVALIDATED);
        assert_eq!(f.book.head().unwrap(), head);
        let run = f
            .book
            .close_run_status(RUN, &executor())
            .unwrap()
            .unwrap()
            .unwrap();
        assert!(run.reviews.is_empty());
        assert!(run.tasks[0].ready && run.tasks[0].completion.is_none());
        assert!(
            f.book
                .recurring_schedules(&producer())
                .unwrap()
                .unwrap()
                .iter()
                .all(|schedule| schedule.next_index == 0)
        );
        assert_eq!(
            f.book
                .trial_balance(&producer(), &[FEBRUARY.into()])
                .unwrap()
                .unwrap()
                .unit_totals
                .get(&f.usd.0),
            None
        );
    }
}

#[test]
fn terminal_close_rechecks_recurring_cutoff_without_a_recurring_task() {
    for (transition, before, after, reason) in [
        (
            PeriodTransition::Close,
            PeriodState::Open,
            PeriodState::Closed,
            1,
        ),
        (
            PeriodTransition::Lock,
            PeriodState::Closed,
            PeriodState::Locked,
            3,
        ),
    ] {
        let mut f = Fixture::with_time_zone(None, Some(TimeZonePolicy::Utc));
        if transition == PeriodTransition::Lock {
            f.book
                .transition_period(
                    PERIOD,
                    PeriodTransition::Close,
                    ADMIN,
                    1,
                    b"close-before-lock",
                    &cap(ADMIN, &["close"]),
                )
                .unwrap()
                .unwrap();
        }
        f.book
            .start_close_run(
                executor(),
                RUN,
                PERIOD,
                vec![ReviewedCloseTask {
                    id: "finish".into(),
                    depends_on: Vec::new(),
                    action: ReviewedCloseAction::PeriodTransition(transition),
                }],
                "No recurring occurrence at review",
            )
            .unwrap()
            .unwrap();
        let reviewed = retain_run_review(&mut f.book);
        let plan = f
            .book
            .plan_close_task_transition(RUN, "finish", &executor(), reason, b"finish", "Finalize")
            .unwrap()
            .unwrap();
        let approvals = if transition == PeriodTransition::Lock {
            let digest = f.book.plan_digest(&plan).unwrap().unwrap();
            vec![
                f.book
                    .approve(cap(ADMIN, &["approve"]), digest)
                    .unwrap()
                    .unwrap()
                    .approval(),
            ]
        } else {
            Vec::new()
        };

        let scheduler = cap(ADMIN, &["read", "post"]);
        let auditor = cap(REVIEWER, &["read"]);
        let future = DateDay::parse("2026-02-15").unwrap();
        create_recurring_lease(&mut f, "future-lease", &scheduler, future, future);
        assert_eq!(
            f.book
                .close_run_rehearsal_status(REVIEWER, &auditor, &reviewed.certificate)
                .unwrap()
                .unwrap(),
            RehearsalCertificateStatus::Current {
                checked_at: f.book.head().unwrap()
            }
        );

        close_tick(&mut f.book, "2026-01-31");
        create_recurring_lease(&mut f, "due-lease", &scheduler, day(), day());
        let checked_at = f.book.head().unwrap();
        assert_eq!(
            f.book
                .close_run_rehearsal_status(REVIEWER, &auditor, &reviewed.certificate)
                .unwrap()
                .unwrap(),
            RehearsalCertificateStatus::Changed { checked_at }
        );
        assert_eq!(
            f.book
                .replay_close_run_rehearsal(REVIEWER, &auditor, &reviewed.certificate)
                .unwrap()
                .unwrap(),
            reviewed.report
        );
        assert!(matches!(
            f.book
                .certificate_status(&auditor, reviewed.certificate.trunk())
                .unwrap()
                .unwrap(),
            fa::CertificateStatus::Current { .. }
        ));

        let rehearsal = f
            .book
            .certify_close_run_rehearsal(REVIEWER, &producer(), RUN);
        let current_plan = f.book.plan_close_task_transition(
            RUN,
            "finish",
            &executor(),
            reason,
            b"current-plan",
            "Finalize",
        );
        let direct = f.book.execute_close_task(
            RUN,
            "finish",
            executor(),
            "Finalize",
            Some(plan.clone()),
            approvals.clone(),
        );
        for refusal in [
            rehearsal.unwrap().unwrap_err(),
            current_plan.unwrap().unwrap_err(),
            direct.unwrap().unwrap_err(),
        ] {
            assert_eq!(refusal.code, fa_journal::refusal::code::PLAN_INVALIDATED);
            assert!(
                refusal.message.contains("unminted recurring occurrences"),
                "{refusal}"
            );
        }
        let reviewed_step = f
            .book
            .execute_reviewed_close_task(
                RUN,
                "finish",
                executor(),
                "Finalize",
                &reviewed.certificate,
                Some(plan.clone()),
                approvals.clone(),
            )
            .unwrap()
            .unwrap_err();
        assert_eq!(
            reviewed_step.code,
            fa_journal::refusal::code::PLAN_INVALIDATED
        );
        assert_eq!(f.book.head().unwrap(), checked_at);
        assert!(
            f.book
                .periods(&fa_policy::Capability::embedded(fgdb_types::VId(1), &["read"]).unwrap())
                .unwrap()
                .unwrap()
                .iter()
                .any(|row| row.code == PERIOD && row.state == before)
        );
        let pending = f
            .book
            .close_run_status(RUN, &executor())
            .unwrap()
            .unwrap()
            .unwrap();
        assert!(pending.reviews.is_empty() && pending.tasks[0].completion.is_none());
        let schedules = f.book.recurring_schedules(&auditor).unwrap().unwrap();
        assert_eq!(schedules.len(), 2);
        assert!(schedules.iter().all(|schedule| schedule.next_index == 0));

        f.book
            .cancel_recurring(&scheduler, "due-lease", "The due lease was cancelled")
            .unwrap()
            .unwrap();
        let completed = f
            .book
            .execute_reviewed_close_task(
                RUN,
                "finish",
                executor(),
                "Finalize",
                &reviewed.certificate,
                Some(plan),
                approvals,
            )
            .unwrap()
            .unwrap();
        assert!(completed.run.complete);
        assert!(
            f.book
                .periods(&fa_policy::Capability::embedded(fgdb_types::VId(1), &["read"]).unwrap())
                .unwrap()
                .unwrap()
                .iter()
                .any(|row| row.code == PERIOD && row.state == after)
        );
    }
}

#[test]
fn recurring_close_open_rechecks_posting_law_after_the_reviewed_prefix() {
    let mut f = Fixture::with_time_zone(None, Some(TimeZonePolicy::Utc));
    open_month(&mut f.book, FEBRUARY);
    recurring_lease(&mut f, "lease");
    close_tick(&mut f.book, "2026-02-28");
    let source = f.book.head().unwrap();
    let controller = executor();
    let tasks = vec![recurring_task(source)];
    let preflight = |book: &mut Book| {
        book.preflight_close_run(
            &controller,
            RUN,
            FEBRUARY,
            tasks.clone(),
            "February close",
            &[],
        )
        .unwrap()
    };
    preflight(&mut f.book).unwrap();
    assert_eq!(f.book.head().unwrap(), source);

    // January remains open. February's refusal must discard even the first
    // occurrence that can still be staged from the same reviewed inventory.
    f.book
        .transition_period(
            FEBRUARY,
            PeriodTransition::Close,
            ADMIN,
            1,
            b"february-closed-after-review",
            &cap(ADMIN, &["close"]),
        )
        .unwrap()
        .unwrap();
    let closed_at = f.book.head().unwrap();
    let refused_preflight = preflight(&mut f.book).unwrap_err();
    let refused_open = f
        .book
        .start_close_run(controller, RUN, FEBRUARY, tasks, "February close")
        .unwrap()
        .unwrap_err();
    for refusal in [refused_preflight, refused_open] {
        assert_eq!(refusal.code, fa_journal::refusal::code::PERIOD_LAW);
        let loci = refusal.detail.unwrap().at;
        assert!(loci.contains(&("period", FEBRUARY.into())));
        assert!(loci.contains(&("occurrence_index", 1u64.into())));
    }
    assert_eq!(f.book.head().unwrap(), closed_at);
    assert!(
        f.book
            .close_run_status(RUN, &executor())
            .unwrap()
            .unwrap()
            .is_none()
    );
    assert_eq!(
        f.book.recurring_schedules(&producer()).unwrap().unwrap()[0].next_index,
        0
    );
}

#[test]
fn a_later_recurring_member_can_refuse_without_publishing_earlier_members() {
    let mut f = Fixture::with_time_zone(Some(-250), Some(TimeZonePolicy::Utc));
    open_month(&mut f.book, FEBRUARY);
    open_month(&mut f.book, "FY2026-P03");
    recurring_lease(&mut f, "lease");
    close_tick(&mut f.book, "2026-02-28");
    let source = f.book.head().unwrap();
    f.book
        .start_close_run(
            executor(),
            RUN,
            FEBRUARY,
            vec![recurring_task(source)],
            "February close",
        )
        .unwrap()
        .unwrap();
    let reviewed = retain_run_review(&mut f.book);

    // March contributes nothing to the February stock baseline. Its posting
    // does consume lifetime capacity that the second staged member needs.
    let proposal = f.expense(
        DateDay::parse("2026-03-03").unwrap(),
        ADMIN,
        100,
        b"other-month-post",
    );
    f.book
        .post(fa_journal::PostRequest {
            proposal,
            approvals: Vec::new(),
            capability: cap(ADMIN, &["post"]),
            plan_certificate: None,
        })
        .unwrap()
        .unwrap();
    let head = f.book.head().unwrap();
    let refusal = f
        .book
        .close_run_rehearsal(REVIEWER, &producer(), RUN)
        .unwrap()
        .unwrap_err();
    assert_eq!(refusal.code, fa_journal::refusal::code::AVAILABILITY_LOWER);
    assert!(
        refusal
            .detail
            .unwrap()
            .at
            .contains(&("occurrence_index", fa_journal::refusal::Locus::Index(1),))
    );
    let system = recurring_executor(&f.book);
    assert!(
        f.book
            .execute_reviewed_close_task(
                RUN,
                "recurring",
                system,
                "February lease",
                &reviewed.certificate,
                None,
                vec![]
            )
            .unwrap()
            .is_err()
    );
    assert_eq!(f.book.head().unwrap(), head);
    assert_eq!(
        f.book.recurring_schedules(&producer()).unwrap().unwrap()[0].next_index,
        0
    );
    assert!(
        f.book
            .close_run_status(RUN, &executor())
            .unwrap()
            .unwrap()
            .unwrap()
            .tasks[0]
            .completion
            .is_none()
    );
}

#[test]
fn terminal_close_refuses_new_due_occurrences_after_recurring_completion() {
    let mut f = Fixture::with_time_zone(None, Some(TimeZonePolicy::Utc));
    open_month(&mut f.book, FEBRUARY);
    recurring_lease(&mut f, "lease");
    close_tick(&mut f.book, "2026-02-28");
    let source = f.book.head().unwrap();
    f.book
        .start_close_run(
            executor(),
            RUN,
            FEBRUARY,
            vec![
                recurring_task(source),
                ReviewedCloseTask {
                    id: "period".into(),
                    depends_on: vec!["recurring".into()],
                    action: ReviewedCloseAction::PeriodTransition(PeriodTransition::SoftClose),
                },
            ],
            "February close",
        )
        .unwrap()
        .unwrap();
    let reviewed = retain_run_review(&mut f.book);
    let system = recurring_executor(&f.book);
    f.book
        .execute_reviewed_close_task(
            RUN,
            "recurring",
            system,
            "February lease",
            &reviewed.certificate,
            None,
            vec![],
        )
        .unwrap()
        .unwrap();
    let remaining = f
        .book
        .close_run_rehearsal(REVIEWER, &producer(), RUN)
        .unwrap()
        .unwrap();
    assert!(matches!(
        remaining.tasks[1].outcome,
        CloseTaskRehearsalOutcome::AwaitingNativeTransitionReview { .. }
    ));

    recurring_lease(&mut f, "new-due-lease");
    let head = f.book.head().unwrap();
    let refusal = f
        .book
        .close_run_rehearsal(REVIEWER, &producer(), RUN)
        .unwrap()
        .unwrap_err();
    assert_eq!(refusal.code, fa_journal::refusal::code::PLAN_INVALIDATED);
    assert!(refusal.message.contains("unminted recurring occurrences"));
    assert_eq!(f.book.head().unwrap(), head);
    assert!(
        f.book
            .replay_close_run_rehearsal(REVIEWER, &producer(), &reviewed.certificate)
            .unwrap()
            .is_ok()
    );
}

struct Fixture {
    book: Book,
    usd: UnitId,
    evidence: EvidenceRef,
}

impl Fixture {
    fn new(limit: Option<i128>) -> Self {
        Self::with_options(limit, None, false)
    }

    fn with_time_zone(limit: Option<i128>, time_zone_policy: Option<TimeZonePolicy>) -> Self {
        Self::with_options(limit, time_zone_policy, false)
    }

    fn with_currency(limit: Option<i128>, multi: bool) -> Self {
        Self::with_options(limit, None, multi)
    }

    fn with_options(
        limit: Option<i128>,
        time_zone_policy: Option<TimeZonePolicy>,
        multi: bool,
    ) -> Self {
        let usd = UnitRegistry::embedded().unwrap().lookup("USD").unwrap();
        let book_id = Id128([211; 16]);
        let mut book = Book::create_memory(
            BookKeys::for_development(211),
            BookSpec {
                book_id,
                name: "Combined close rehearsal".into(),
                base_unit: usd,
                calendar: FiscalCalendar::monthly("combined-close", 1, 1).unwrap(),
                time_zone_policy,
                entities: Vec::new(),
                opening_date: None,
            },
            Entropy::deterministic(211),
        )
        .unwrap();
        let schema = cap(ADMIN, &["schema_change"]);
        let chart = [
            AccountSpec {
                code: "1000".into(),
                name: "Cash".into(),
                account_type: AccountType::ASSET.0,
                normal_balance: 0,
                is_leaf: true,
                unit_policy: if multi {
                    UnitPolicy::AnyCurrency
                } else {
                    UnitPolicy::Single(usd)
                },
                parent_code: None,
                limit: limit.map(|lower| BalanceLimit {
                    lower: Some(lower),
                    upper: None,
                    scope: LimitScope::Lifetime,
                }),
            },
            AccountSpec {
                code: "6000".into(),
                name: "Expenses".into(),
                account_type: AccountType::EXPENSE.0,
                normal_balance: 0,
                is_leaf: true,
                unit_policy: if multi {
                    UnitPolicy::AnyCurrency
                } else {
                    UnitPolicy::Single(usd)
                },
                parent_code: None,
                limit: None,
            },
        ];
        book.install_chart(&chart, ADMIN, day(), b"chart", &schema)
            .unwrap()
            .unwrap();
        book.create_periods(2026, ADMIN, &schema).unwrap().unwrap();
        book.transition_period(
            PERIOD,
            PeriodTransition::Open,
            ADMIN,
            1,
            b"open-period",
            &cap(ADMIN, &["close"]),
        )
        .unwrap()
        .unwrap();
        let document = Document {
            book_id,
            kind: 1,
            mime: "text/plain".into(),
            grade: 3,
            retrieved_by: ADMIN,
            bytes: b"Independent January invoice evidence for the complete close".to_vec(),
        };
        book.add_document(&document).unwrap().unwrap();
        Self {
            book,
            usd,
            evidence: document.evidence_ref(1),
        }
    }

    fn plan(&mut self, name: &str, amount: i128, key: &[u8]) {
        let proposal = self.expense(day(), PLANNER, amount, key);
        self.book
            .plan_into_draft(
                planner(),
                name,
                PostIntent::new(proposal, Vec::new()).unwrap(),
            )
            .unwrap()
            .unwrap();
    }

    fn expense(&self, date: DateDay, principal: VId, amount: i128, key: &[u8]) -> EntryPayload {
        let book_id = self.book.context().book_id;
        let legs = vec![
            LegPayload::simple(
                Side::Debit,
                account_vid(book_id, "6000"),
                Amount::new(self.usd, amount),
            ),
            LegPayload::simple(
                Side::Credit,
                account_vid(book_id, "1000"),
                Amount::new(self.usd, amount),
            ),
        ];
        EntryPayload {
            schema_minor: 0,
            book_id,
            branch_id: Id128::TRUNK,
            class: EntryClass::ORIGINAL,
            effective_date: date,
            document_date: None,
            description: self.book.seal_text("Reviewed close expense").unwrap(),
            effective_period: None,
            unit_totals: EntryPayload::fold_unit_totals(&legs).unwrap(),
            legs,
            control: None,
            base_totals: None,
            idempotency_key: key.to_vec(),
            origin: EntryOrigin::Intent {
                intent_oid: Oid([211; 32]),
                intent_kind: 1,
            },
            principal_ref: principal,
            session_ref: None,
            evidence: vec![self.evidence],
            supersession: Vec::new(),
            pending: None,
            external_ids: Vec::new(),
            extensions: Vec::new(),
            tags: Vec::new(),
        }
    }

    fn review(&mut self, name: &str, amount: i128, key: &[u8]) -> [u8; 32] {
        self.book
            .open_draft(planner(), name, day(), "January close task")
            .unwrap()
            .unwrap();
        self.plan(name, amount, key);
        let review = self
            .book
            .certify_draft_diff(REVIEWER, &producer(), name, PERIOD)
            .unwrap()
            .unwrap();
        self.book
            .retain_draft_diff(REVIEWER, &producer(), &review.certificate)
            .unwrap()
            .unwrap();
        *review.certificate.digest()
    }

    fn start(&mut self, first: i128, second: i128, terminal: bool) {
        let first = self.review(FIRST, first, b"rent");
        let second = self.review(SECOND, second, b"fees");
        let mut tasks = vec![
            ReviewedCloseTask {
                id: "a-second".into(),
                depends_on: vec!["z-first".into()],
                action: ReviewedCloseAction::DraftCertificate(second),
            },
            ReviewedCloseTask {
                id: "z-first".into(),
                depends_on: Vec::new(),
                action: ReviewedCloseAction::DraftCertificate(first),
            },
        ];
        if terminal {
            tasks.push(ReviewedCloseTask {
                id: "period".into(),
                depends_on: vec!["a-second".into(), "z-first".into()],
                action: ReviewedCloseAction::PeriodTransition(PeriodTransition::SoftClose),
            });
        }
        self.book
            .start_close_run(
                executor(),
                RUN,
                PERIOD,
                tasks,
                "Review the complete January close",
            )
            .unwrap()
            .unwrap();
        // Retention and maintenance are genuine publications, but neither
        // becomes a forged source Certificate in any scratch database.
        self.book
            .advance_registers(ADMIN, &cap(ADMIN, &["read", "verify", "maintain"]), PERIOD)
            .unwrap()
            .unwrap();
    }

    fn execute(&mut self, task: &str) {
        self.book
            .execute_close_task(
                RUN,
                task,
                executor(),
                "Execute the reviewed close task",
                None,
                Vec::new(),
            )
            .unwrap()
            .unwrap();
    }

    fn later_entry(&mut self, key: &[u8], opposite: bool, pending: bool) {
        let mut proposal = self
            .book
            .draft_entries(&planner(), FIRST)
            .unwrap()
            .unwrap()
            .into_iter()
            .next()
            .unwrap()
            .proposal;
        proposal.principal_ref = ADMIN;
        proposal.idempotency_key = key.to_vec();
        if opposite {
            for leg in &mut proposal.legs {
                leg.side = match leg.side {
                    Side::Debit => Side::Credit,
                    Side::Credit => Side::Debit,
                };
            }
        }
        if pending {
            proposal.class = EntryClass::PENDING;
            proposal.pending = Some(fa_model::Pending {
                timeout_ns: None,
                resolution_of: None,
                disposition: None,
            });
        }
        proposal.unit_totals = EntryPayload::fold_unit_totals(&proposal.legs).unwrap();
        self.book
            .post(fa_journal::PostRequest {
                proposal,
                approvals: Vec::new(),
                capability: cap(ADMIN, &["post"]),
                plan_certificate: None,
            })
            .unwrap()
            .unwrap();
    }
}

fn statement_request(name: &str, comparative: &[&str]) -> StatementSelection {
    StatementSelection {
        definition: StatementDefinition::embedded(name).unwrap(),
        periods: vec![PERIOD.into()],
        comparative: comparative.iter().map(|period| (*period).into()).collect(),
    }
}

fn statement_amounts(statement: &Statement, line: &str) -> Vec<i128> {
    statement
        .lines
        .iter()
        .find(|row| row.code == line)
        .unwrap()
        .amounts
        .clone()
}

fn post_dated_expense(f: &mut Fixture, draft: &str, date: DateDay, key: &[u8], opposite: bool) {
    let mut proposal = f
        .book
        .draft_entries(&planner(), draft)
        .unwrap()
        .unwrap()
        .into_iter()
        .next()
        .unwrap()
        .proposal;
    proposal.principal_ref = ADMIN;
    proposal.idempotency_key = key.to_vec();
    proposal.effective_date = date;
    proposal.effective_period = None;
    if opposite {
        for leg in &mut proposal.legs {
            leg.side = match leg.side {
                Side::Debit => Side::Credit,
                Side::Credit => Side::Debit,
            };
        }
        proposal.unit_totals = EntryPayload::fold_unit_totals(&proposal.legs).unwrap();
    }
    f.book
        .post(fa_journal::PostRequest {
            proposal,
            approvals: Vec::new(),
            capability: cap(ADMIN, &["post"]),
            plan_certificate: None,
        })
        .unwrap()
        .unwrap();
}

#[test]
fn certified_close_statements_use_native_stock_and_activity_folds_and_replay_after_execution() {
    let mut f = Fixture::new(None);
    f.book
        .create_periods(2025, ADMIN, &cap(ADMIN, &["schema_change"]))
        .unwrap()
        .unwrap();
    f.book
        .transition_period(
            "FY2025-P12",
            PeriodTransition::Open,
            ADMIN,
            1,
            b"prior-period",
            &cap(ADMIN, &["close"]),
        )
        .unwrap()
        .unwrap();
    f.book
        .open_draft(
            planner(),
            "prior-source",
            day(),
            "Prior-year statement source",
        )
        .unwrap()
        .unwrap();
    f.plan("prior-source", 50, b"prior-source-plan");
    post_dated_expense(
        &mut f,
        "prior-source",
        DateDay::from_ymd(2025, 12, 15).unwrap(),
        b"prior-posted-expense",
        false,
    );
    f.start(100, 200, false);
    let head = f.book.head().unwrap();
    let certified = f
        .book
        .certify_close_run_rehearsal_with_statements(
            REVIEWER,
            &producer(),
            RUN,
            vec![
                statement_request("income-statement", &["FY2025-P12"]),
                statement_request("balance-sheet", &["FY2025-P12"]),
            ],
        )
        .unwrap()
        .unwrap();
    assert_eq!(
        f.book.head().unwrap(),
        head,
        "both financial previews are read-only"
    );
    assert_eq!(
        certified.report.output_format(),
        fa::CLOSE_RUN_STATEMENT_REHEARSAL_OUTPUT_FORMAT
    );
    let find = |name| {
        certified
            .report
            .statements
            .iter()
            .find(|statement| statement.selection.definition.name() == name)
            .unwrap()
    };
    let income = find("income-statement");
    assert_eq!(statement_amounts(&income.before, "expense"), vec![0, 50]);
    assert_eq!(statement_amounts(&income.after, "expense"), vec![300, 50]);
    assert_eq!(
        statement_amounts(&income.after, "net_income"),
        vec![-300, -50]
    );
    let balance = find("balance-sheet");
    assert_eq!(statement_amounts(&balance.before, "assets"), vec![-50, -50]);
    assert_eq!(statement_amounts(&balance.after, "assets"), vec![-350, -50]);
    assert_eq!(
        statement_amounts(&balance.after, "balance_check"),
        vec![0, 0]
    );
    for statement in &certified.report.statements {
        assert_eq!(
            statement.before,
            f.book
                .statement(&producer(), statement.selection.clone(), Some(head))
                .unwrap()
                .unwrap()
        );
    }
    let certificate =
        CloseRunRehearsalCertificate::decode(&certified.certificate.canonical_bytes().unwrap())
            .unwrap();
    assert_eq!(certificate, certified.certificate);
    assert_eq!(
        certificate.statement_selections().unwrap(),
        certified
            .report
            .statements
            .iter()
            .map(|statement| statement.selection.clone())
            .collect::<Vec<_>>()
    );
    f.book
        .retain_close_run_rehearsal(REVIEWER, &producer(), &certificate)
        .unwrap()
        .unwrap();
    assert!(matches!(
        f.book
            .close_run_rehearsal_status(REVIEWER, &producer(), &certificate)
            .unwrap()
            .unwrap(),
        RehearsalCertificateStatus::Current { .. }
    ));
    let executed = f
        .book
        .execute_reviewed_close_run(
            RUN,
            executor(),
            "Execute the reviewed statements and drafts",
            &certificate,
            None,
        )
        .unwrap()
        .unwrap();
    assert!(executed.run.complete);
    assert!(executed.stop.is_none());
    for statement in &certified.report.statements {
        let mut actual = f
            .book
            .statement(&producer(), statement.selection.clone(), None)
            .unwrap()
            .unwrap();
        actual.known_at = statement.after.known_at;
        assert_eq!(
            actual, statement.after,
            "the preview equals the native result after real execution"
        );
    }
    assert_eq!(
        f.book
            .replay_close_run_rehearsal(REVIEWER, &producer(), &certificate)
            .unwrap()
            .unwrap(),
        certified.report
    );
}

#[test]
fn close_statement_comparative_currentness_is_checked_beyond_the_primary_balance() {
    let mut f = Fixture::new(None);
    f.book
        .transition_period(
            "FY2026-P02",
            PeriodTransition::Open,
            ADMIN,
            1,
            b"comparative-open",
            &cap(ADMIN, &["close"]),
        )
        .unwrap()
        .unwrap();
    f.start(100, 200, false);
    let certified = f
        .book
        .certify_close_run_rehearsal_with_statements(
            REVIEWER,
            &producer(),
            RUN,
            vec![statement_request("income-statement", &["FY2026-P02"])],
        )
        .unwrap()
        .unwrap();
    let reader = cap(REVIEWER, &["read"]);
    let primary = f
        .book
        .trial_balance_at(&reader, &[PERIOD.into()], None)
        .unwrap()
        .unwrap();
    post_dated_expense(
        &mut f,
        FIRST,
        DateDay::from_ymd(2026, 2, 15).unwrap(),
        b"changed-comparative-only",
        false,
    );
    post_dated_expense(
        &mut f,
        FIRST,
        DateDay::from_ymd(2026, 2, 15).unwrap(),
        b"offsetting-comparative-only",
        true,
    );
    let current = f
        .book
        .trial_balance_at(&reader, &[PERIOD.into()], None)
        .unwrap()
        .unwrap();
    assert_eq!(
        primary.rows, current.rows,
        "the selected January stock is unchanged"
    );
    let statement = f
        .book
        .statement(
            &reader,
            statement_request("income-statement", &["FY2026-P02"]),
            None,
        )
        .unwrap()
        .unwrap();
    assert_eq!(
        statement.lines, certified.report.statements[0].before.lines,
        "offsetting comparative activity cannot be detected from displayed totals alone"
    );
    assert!(matches!(
        f.book
            .certificate_status(&reader, certified.certificate.trunk())
            .unwrap()
            .unwrap(),
        fa::CertificateStatus::Current { .. }
    ));
    assert!(matches!(
        f.book
            .close_run_rehearsal_status(REVIEWER, &producer(), &certified.certificate)
            .unwrap()
            .unwrap(),
        RehearsalCertificateStatus::Changed { .. }
    ));
    let head = f.book.head().unwrap();
    assert!(
        f.book
            .execute_reviewed_close_run(
                RUN,
                executor(),
                "Changed comparative refuses before any close effect",
                &certified.certificate,
                None
            )
            .unwrap()
            .is_err()
    );
    assert_eq!(f.book.head().unwrap(), head);
    assert_eq!(
        f.book
            .replay_close_run_rehearsal(REVIEWER, &producer(), &certified.certificate)
            .unwrap()
            .unwrap(),
        certified.report
    );
}

#[test]
fn close_statement_requests_are_canonical_bounded_and_bound_by_full_replay() {
    let mut f = Fixture::new(None);
    f.start(100, 200, false);
    let legacy = f
        .book
        .certify_close_run_rehearsal(REVIEWER, &producer(), RUN)
        .unwrap()
        .unwrap();
    let empty = f
        .book
        .certify_close_run_rehearsal_with_statements(REVIEWER, &producer(), RUN, Vec::new())
        .unwrap()
        .unwrap();
    assert_eq!(
        legacy.certificate.canonical_bytes().unwrap(),
        empty.certificate.canonical_bytes().unwrap(),
        "opting out preserves v1 byte-for-byte"
    );
    assert_eq!(
        empty.report.output_format(),
        fa::CLOSE_RUN_REHEARSAL_OUTPUT_FORMAT
    );
    let selection = statement_request("income-statement", &["FY2026-P02"]);
    let certified = f
        .book
        .certify_close_run_rehearsal_with_statements(
            REVIEWER,
            &producer(),
            RUN,
            vec![selection.clone()],
        )
        .unwrap()
        .unwrap();
    let head = f.book.head().unwrap();
    for change in ["statement-result", "statement-selection"] {
        let forged = rehashed(&certified.certificate, change);
        assert!(
            f.book
                .replay_close_run_rehearsal(REVIEWER, &producer(), &forged)
                .unwrap()
                .is_err(),
            "{change}"
        );
    }
    for change in ["statement-count", "statement-truncated"] {
        assert!(
            CloseRunRehearsalCertificate::decode(&rehashed_bytes(&certified.certificate, change))
                .is_err(),
            "{change}"
        );
    }
    let mut wrong_period = selection.clone();
    wrong_period.periods = vec!["FY2026-P02".into()];
    for selections in [
        vec![selection.clone(), selection.clone()],
        vec![wrong_period],
        vec![selection; fa::MAX_CLOSE_REHEARSAL_STATEMENTS + 1],
    ] {
        assert!(
            f.book
                .close_run_rehearsal_with_statements(REVIEWER, &producer(), RUN, selections)
                .unwrap()
                .is_err()
        );
    }
    assert_eq!(
        f.book.head().unwrap(),
        head,
        "invalid reviews publish nothing"
    );
}

fn activate_close_layout(f: &mut Fixture, version: u32) -> CustomStatementSelection {
    let mut definition = fa::CustomStatementDefinition::from_builtin(
        &StatementDefinition::embedded("income-statement").unwrap(),
    );
    definition.name = "company-close-income".into();
    definition.title = format!("Company close income {version}");
    definition.version = version;
    let capability = cap(ADMIN, &["rule_change"]);
    let plan = f
        .book
        .plan_statement_definition(
            &capability,
            definition,
            DateDay::from_ymd(2026, 1, version as u8).unwrap(),
            format!("close-layout-{version}").as_bytes(),
        )
        .unwrap()
        .unwrap();
    let digest = plan.proposal_digest().unwrap();
    let approvals = [VId(215), VId(216)]
        .into_iter()
        .map(|principal| {
            f.book
                .approve(cap(principal, &["approve"]), digest)
                .unwrap()
                .unwrap()
                .approval()
        })
        .collect();
    let active = f
        .book
        .activate_statement_definition(&capability, plan, approvals)
        .unwrap()
        .unwrap();
    CustomStatementSelection {
        definition: active.definition,
        activation: active.activation,
        activated_at: active.recorded_at,
        functional: false,
        periods: vec![PERIOD.into()],
        comparative: Vec::new(),
        presentation: Some(fa::PresentationRoundingSpec {
            rounding_law: fa_money::RoundingLaw::HalfEven,
            scale_reduction_digits: 1,
            residual_line_code: "rounding".into(),
            residual_line_label: "Presentation rounding".into(),
        }),
    }
}

fn financial_statement(output: &ReportOutput) -> &Statement {
    match output {
        ReportOutput::Statement(statement) | ReportOutput::FunctionalStatement(statement) => {
            statement
        }
        ReportOutput::CustomStatement(report) => &report.statement,
        _ => panic!("not a financial statement"),
    }
}

#[test]
fn combined_functional_and_company_previews_preserve_original_fx_and_execute_exactly() {
    let mut f = Fixture::with_currency(None, true);
    let custom = activate_close_layout(&mut f, 1);
    let first = f.review(FIRST, 101, b"functional-usd");
    let eur = f.book.context().units.lookup("EUR").unwrap();
    let posting = cap(ADMIN, &["read", "post"]);
    let rate = fa::FxRateDocument::new(
        fa::FxRateTerms {
            base_unit: f.usd,
            quote_unit: eur,
            rate_num: 3,
            rate_den: 2,
            rounding: fa_money::RoundingLaw::HalfEven,
        },
        day(),
        1_767_571_200_000_000_000,
        fa::FxRatePurpose::SpotClose,
        "Original close expense rate",
    )
    .unwrap();
    let rate = f.book.upload_fx_rate(&posting, &rate).unwrap().unwrap().oid;
    f.book
        .open_draft(planner(), SECOND, day(), "Foreign close expense")
        .unwrap()
        .unwrap();
    let mut proposal = f.book.draft_entries(&planner(), FIRST).unwrap().unwrap()[0]
        .proposal
        .clone();
    proposal.idempotency_key = b"functional-eur".to_vec();
    for leg in &mut proposal.legs {
        leg.amount = Amount::new(eur, 200);
        leg.base_amount = None;
    }
    proposal.base_totals = None;
    proposal.unit_totals = EntryPayload::fold_unit_totals(&proposal.legs).unwrap();
    let proposal = f
        .book
        .value_fx_proposal(&planner(), proposal, fa::FxLawId::SpotClose, &[rate])
        .unwrap()
        .unwrap();
    f.book
        .plan_into_draft(
            planner(),
            SECOND,
            PostIntent::new(proposal, Vec::new()).unwrap(),
        )
        .unwrap()
        .unwrap();
    let second = f
        .book
        .certify_draft_diff(REVIEWER, &producer(), SECOND, PERIOD)
        .unwrap()
        .unwrap();
    f.book
        .retain_draft_diff(REVIEWER, &producer(), &second.certificate)
        .unwrap()
        .unwrap();
    f.book
        .start_close_run(
            executor(),
            RUN,
            PERIOD,
            vec![
                ReviewedCloseTask {
                    id: "first".into(),
                    depends_on: Vec::new(),
                    action: ReviewedCloseAction::DraftCertificate(first),
                },
                ReviewedCloseTask {
                    id: "second".into(),
                    depends_on: vec!["first".into()],
                    action: ReviewedCloseAction::DraftCertificate(*second.certificate.digest()),
                },
            ],
            "Review native, functional and company results together",
        )
        .unwrap()
        .unwrap();
    let mut functional_custom = custom.clone();
    functional_custom.functional = true;
    let selections = vec![
        CloseStatementSelection::Native(statement_request("income-statement", &[])),
        CloseStatementSelection::Functional(statement_request("income-statement", &[])),
        CloseStatementSelection::Custom(custom),
        CloseStatementSelection::Custom(functional_custom),
    ];
    let head = f.book.head().unwrap();
    let certified = f
        .book
        .certify_close_run_rehearsal_with_financial_statements(
            REVIEWER,
            &producer(),
            RUN,
            selections,
        )
        .unwrap()
        .unwrap();
    assert_eq!(f.book.head().unwrap(), head);
    assert_eq!(
        certified.report.output_format(),
        fa::CLOSE_RUN_FINANCIAL_REHEARSAL_OUTPUT_FORMAT
    );
    assert!(certified.report.statements.is_empty());
    assert_eq!(certified.report.financial_statements.len(), 4);
    for preview in &certified.report.financial_statements {
        let before = financial_statement(&preview.before);
        let after = financial_statement(&preview.after);
        assert!(
            before
                .lines
                .iter()
                .all(|line| line.amounts.iter().all(|amount| *amount == 0))
        );
        let expense = |unit| {
            after
                .lines
                .iter()
                .find(|line| line.code == "expense" && line.unit_id == unit)
                .unwrap()
                .amounts
                .clone()
        };
        if preview.selection.is_functional() {
            assert_eq!(expense(f.usd.0), [401]);
            assert!(after.lines.iter().all(|line| line.unit_id == f.usd.0));
        } else {
            assert_eq!(expense(f.usd.0), [101]);
            assert_eq!(expense(eur.0), [200]);
        }
        if let ReportOutput::CustomStatement(report) = &preview.after {
            assert!(report.presented.is_some());
        }
    }
    let certificate =
        CloseRunRehearsalCertificate::decode(&certified.certificate.canonical_bytes().unwrap())
            .unwrap();
    assert_eq!(
        certificate.financial_statement_selections().unwrap(),
        certified
            .report
            .financial_statements
            .iter()
            .map(|preview| preview.selection.clone())
            .collect::<Vec<_>>()
    );
    assert!(
        certificate.statement_selections().is_err(),
        "legacy callers cannot silently lose the valuation basis"
    );
    f.book
        .retain_close_run_rehearsal(REVIEWER, &producer(), &certificate)
        .unwrap()
        .unwrap();

    // A later rate is independent information; the approved hypothetical
    // entries keep their original conversion and the review remains current.
    let later_rate = fa::FxRateDocument::new(
        fa::FxRateTerms {
            base_unit: f.usd,
            quote_unit: eur,
            rate_num: 9,
            rate_den: 1,
            rounding: fa_money::RoundingLaw::HalfEven,
        },
        day(),
        1_767_571_200_000_000_001,
        fa::FxRatePurpose::SpotClose,
        "Later rate must not revalue a reviewed close",
    )
    .unwrap();
    f.book
        .upload_fx_rate(&posting, &later_rate)
        .unwrap()
        .unwrap();
    assert!(matches!(
        f.book
            .close_run_rehearsal_status(REVIEWER, &producer(), &certificate)
            .unwrap()
            .unwrap(),
        RehearsalCertificateStatus::Current { .. }
    ));
    let executed = f
        .book
        .execute_reviewed_close_run(
            RUN,
            executor(),
            "Execute the exact functional review",
            &certificate,
            None,
        )
        .unwrap()
        .unwrap();
    assert!(executed.run.complete);
    for preview in &certified.report.financial_statements {
        let mut actual = match &preview.selection {
            CloseStatementSelection::Native(selection) => ReportOutput::Statement(Box::new(
                f.book
                    .statement(&producer(), selection.clone(), None)
                    .unwrap()
                    .unwrap(),
            )),
            CloseStatementSelection::Functional(selection) => {
                ReportOutput::FunctionalStatement(Box::new(
                    f.book
                        .functional_statement(REVIEWER, &producer(), selection.clone(), None)
                        .unwrap()
                        .unwrap(),
                ))
            }
            CloseStatementSelection::Custom(selection) => ReportOutput::CustomStatement(Box::new(
                f.book
                    .custom_statement(&producer(), selection.clone(), None)
                    .unwrap()
                    .unwrap(),
            )),
        };
        match &mut actual {
            ReportOutput::Statement(report) | ReportOutput::FunctionalStatement(report) => {
                report.known_at = preview.after.known_at().0;
            }
            ReportOutput::CustomStatement(report) => {
                report.statement.known_at = preview.after.known_at().0;
                if let Some(presented) = &mut report.presented {
                    presented.known_at = preview.after.known_at().0;
                }
            }
            _ => unreachable!(),
        }
        assert_eq!(
            actual, preview.after,
            "preview equals independently folded real execution"
        );
    }
    activate_close_layout(&mut f, 2);
    assert_eq!(
        f.book
            .replay_close_run_rehearsal(REVIEWER, &producer(), &certificate)
            .unwrap()
            .unwrap(),
        certified.report,
        "historical review pins the original approved layout after a newer activation"
    );
}

#[test]
fn extended_close_replay_admits_late_issued_readers_on_current_source_and_refuses_revocation() {
    let mut f = Fixture::new(None);
    let mut custom = activate_close_layout(&mut f, 1);
    custom.functional = true;
    f.start(101, 200, false);
    let certified = f
        .book
        .certify_close_run_rehearsal_with_financial_statements(
            REVIEWER,
            &producer(),
            RUN,
            vec![
                CloseStatementSelection::Functional(statement_request("balance-sheet", &[])),
                CloseStatementSelection::Custom(custom),
            ],
        )
        .unwrap()
        .unwrap();
    let auditor = VId(214);
    let reader = Capability::new(auditor, Profile::Human, &[Op::Read], ADMIN)
        .unwrap()
        .holder_bound(possession_digest(&[214; 32]));
    f.book
        .issue_capability(
            cap(ADMIN, &["read", "issue_capability"]),
            reader.clone(),
            day(),
            b"late-functional-reader",
            "Current reader of original functional and company close",
        )
        .unwrap()
        .unwrap();
    let at = f.book.head().unwrap();
    assert!(at > certified.certificate.known_at());
    assert_eq!(
        f.book
            .replay_close_run_rehearsal(auditor, &reader, &certified.certificate)
            .unwrap()
            .unwrap(),
        certified.report,
    );
    let scoped = reader.clone().for_accounts(&["1000"]).unwrap();
    assert!(
        f.book
            .replay_close_run_rehearsal(auditor, &scoped, &certified.certificate)
            .unwrap()
            .is_err()
    );
    assert_eq!(f.book.head().unwrap(), at);
    f.book
        .revoke_capability(
            cap(ADMIN, &["issue_capability"]),
            reader.commitment().unwrap(),
            day(),
            b"revoke-functional-reader",
            "Historical evidence cannot restore revoked authority",
        )
        .unwrap()
        .unwrap();
    let at = f.book.head().unwrap();
    let refusal = f
        .book
        .replay_close_run_rehearsal(auditor, &reader, &certified.certificate)
        .unwrap()
        .unwrap_err();
    assert_eq!(refusal.code, "FA-REF-023");
    assert_eq!(f.book.head().unwrap(), at);
}

#[test]
fn extended_close_questions_bind_basis_activation_results_and_keep_native_compatibility() {
    let mut f = Fixture::new(None);
    let mut custom = activate_close_layout(&mut f, 1);
    custom.functional = true;
    custom.comparative = vec!["FY2026-P02".into()];
    f.start(100, 200, false);
    let native = statement_request("income-statement", &["FY2026-P02"]);
    let old = f
        .book
        .certify_close_run_rehearsal_with_statements(
            REVIEWER,
            &producer(),
            RUN,
            vec![native.clone()],
        )
        .unwrap()
        .unwrap();
    let new = f
        .book
        .certify_close_run_rehearsal_with_financial_statements(
            REVIEWER,
            &producer(),
            RUN,
            vec![CloseStatementSelection::Native(native.clone())],
        )
        .unwrap()
        .unwrap();
    assert_eq!(
        old, new,
        "native-only selectors preserve the original v2 bytes and public fields"
    );
    let old_empty = f
        .book
        .certify_close_run_rehearsal(REVIEWER, &producer(), RUN)
        .unwrap()
        .unwrap();
    let new_empty = f
        .book
        .certify_close_run_rehearsal_with_financial_statements(
            REVIEWER,
            &producer(),
            RUN,
            Vec::new(),
        )
        .unwrap()
        .unwrap();
    assert_eq!(old_empty, new_empty, "empty questions preserve v1 bytes");

    let selections = vec![
        CloseStatementSelection::Functional(native),
        CloseStatementSelection::Custom(custom.clone()),
    ];
    let certified = f
        .book
        .certify_close_run_rehearsal_with_financial_statements(
            REVIEWER,
            &producer(),
            RUN,
            selections.clone(),
        )
        .unwrap()
        .unwrap();
    let mut reversed = selections.clone();
    reversed.reverse();
    assert_eq!(
        f.book
            .certify_close_run_rehearsal_with_financial_statements(
                REVIEWER,
                &producer(),
                RUN,
                reversed,
            )
            .unwrap()
            .unwrap(),
        certified,
        "input order never changes a complete question"
    );
    let at = f.book.head().unwrap();
    for change in [
        "statement-result",
        "statement-selection",
        "statement-basis",
        "statement-activation",
    ] {
        let forged = rehashed(&certified.certificate, change);
        assert!(
            f.book
                .replay_close_run_rehearsal(REVIEWER, &producer(), &forged)
                .unwrap()
                .is_err(),
            "{change}"
        );
    }
    for change in ["statement-count", "statement-tag", "statement-truncated"] {
        assert!(
            CloseRunRehearsalCertificate::decode(&rehashed_bytes(&certified.certificate, change))
                .is_err(),
            "{change}"
        );
    }
    let mut forged = certified.report.clone();
    let company = forged
        .financial_statements
        .iter_mut()
        .find(|preview| matches!(preview.selection, CloseStatementSelection::Custom(_)))
        .unwrap();
    let ReportOutput::CustomStatement(after) = &mut company.after else {
        panic!("company result")
    };
    after.presented.as_mut().unwrap().lines[0].presented_amounts[0] += 1;
    assert!(
        forged.canonical_bytes().is_err(),
        "presentation is recomputed under its bound law"
    );

    let mut wrong_period = custom.clone();
    wrong_period.periods = vec!["FY2026-P02".into()];
    let mut wrong_activation = custom.clone();
    wrong_activation.activation.0 ^= 1;
    for requests in [
        vec![selections[0].clone(), selections[0].clone()],
        vec![CloseStatementSelection::Custom(wrong_period)],
        vec![CloseStatementSelection::Custom(wrong_activation)],
        vec![selections[0].clone(); fa::MAX_CLOSE_REHEARSAL_STATEMENTS + 1],
    ] {
        assert!(f.book.close_run_rehearsal_with_financial_statements(
            REVIEWER, &producer(), RUN, requests,
        ).unwrap().is_err());
    }
    assert_eq!(
        f.book.head().unwrap(),
        at,
        "invalid questions and tampered reviews write nothing"
    );
}

#[test]
fn functional_company_comparatives_detect_offsetting_source_changes_before_execution() {
    let mut f = Fixture::new(None);
    let mut custom = activate_close_layout(&mut f, 1);
    custom.functional = true;
    custom.comparative = vec!["FY2026-P02".into()];
    f.book
        .transition_period(
            "FY2026-P02",
            PeriodTransition::Open,
            ADMIN,
            1,
            b"company-comparative-open",
            &cap(ADMIN, &["close"]),
        )
        .unwrap()
        .unwrap();
    f.start(100, 200, false);
    let certified = f
        .book
        .certify_close_run_rehearsal_with_financial_statements(
            REVIEWER,
            &producer(),
            RUN,
            vec![CloseStatementSelection::Custom(custom.clone())],
        )
        .unwrap()
        .unwrap();
    post_dated_expense(
        &mut f,
        FIRST,
        DateDay::from_ymd(2026, 2, 15).unwrap(),
        b"functional-comparative-change",
        false,
    );
    post_dated_expense(
        &mut f,
        FIRST,
        DateDay::from_ymd(2026, 2, 15).unwrap(),
        b"functional-comparative-offset",
        true,
    );
    let current = f
        .book
        .custom_statement(&producer(), custom, None)
        .unwrap()
        .unwrap();
    assert_eq!(
        current.statement.lines,
        financial_statement(&certified.report.financial_statements[0].before).lines,
        "offsetting activity preserves the displayed totals"
    );
    assert!(matches!(
        f.book
            .close_run_rehearsal_status(REVIEWER, &producer(), &certified.certificate)
            .unwrap()
            .unwrap(),
        RehearsalCertificateStatus::Changed { .. }
    ));
    let at = f.book.head().unwrap();
    assert!(
        f.book
            .execute_reviewed_close_run(
                RUN,
                executor(),
                "Changed comparative cannot publish close tasks",
                &certified.certificate,
                None,
            )
            .unwrap()
            .is_err()
    );
    assert_eq!(f.book.head().unwrap(), at);
    assert_eq!(
        f.book
            .replay_close_run_rehearsal(REVIEWER, &producer(), &certified.certificate)
            .unwrap()
            .unwrap(),
        certified.report
    );
}

#[test]
fn complete_graph_rehearses_dependencies_and_cumulative_balances_without_trunk_writes() {
    let mut f = Fixture::new(None);
    f.start(1_000, 250, true);
    let head = f.book.head().unwrap();
    let first = f
        .book
        .draft(
            &fa_policy::Capability::embedded(fgdb_types::VId(1), &["read"]).unwrap(),
            FIRST,
        )
        .unwrap()
        .unwrap()
        .unwrap();
    let second = f
        .book
        .draft(
            &fa_policy::Capability::embedded(fgdb_types::VId(1), &["read"]).unwrap(),
            SECOND,
        )
        .unwrap()
        .unwrap()
        .unwrap();
    let state = f
        .book
        .periods(&fa_policy::Capability::embedded(fgdb_types::VId(1), &["read"]).unwrap())
        .unwrap()
        .unwrap()
        .into_iter()
        .find(|period| period.code == PERIOD)
        .unwrap()
        .state;
    let reader = cap(REVIEWER, &["read"]);
    let baseline = f
        .book
        .trial_balance(&reader, &[PERIOD.into()])
        .unwrap()
        .unwrap();
    let certified = f
        .book
        .certify_close_run_rehearsal(REVIEWER, &producer(), RUN)
        .unwrap()
        .unwrap();
    let report = &certified.report;
    assert_eq!(
        report
            .tasks
            .iter()
            .map(|task| task.id.as_str())
            .collect::<Vec<_>>(),
        ["z-first", "a-second", "period"]
    );
    assert_eq!(report.source_known_at, head);
    assert_eq!(report.rehearsal_known_at, CommitSeq(head.0 + 2));
    assert!(report.seq_map_digest.is_some());
    assert!(!report.complete_on_trunk);
    assert!(
        matches!(&report.tasks[0].outcome, CloseTaskRehearsalOutcome::Rehearsed { recorded_at, entries, .. } if *recorded_at == CommitSeq(head.0 + 1) && entries.len() == 1)
    );
    assert!(
        matches!(&report.tasks[1].outcome, CloseTaskRehearsalOutcome::Rehearsed { recorded_at, entries, .. } if *recorded_at == CommitSeq(head.0 + 2) && entries.len() == 1)
    );
    assert!(matches!(
        report.tasks[2].outcome,
        CloseTaskRehearsalOutcome::AwaitingNativeTransitionReview { to: 2 }
    ));
    assert_eq!(
        report
            .rows
            .iter()
            .map(|row| (row.code.as_str(), row.delta, row.pending_delta))
            .collect::<Vec<_>>(),
        [("1000", -1_250, 0), ("6000", 1_250, 0)]
    );
    assert_eq!(f.book.head().unwrap(), head);
    assert_eq!(
        f.book
            .draft(
                &fa_policy::Capability::embedded(fgdb_types::VId(1), &["read"]).unwrap(),
                FIRST,
            )
            .unwrap()
            .unwrap()
            .unwrap(),
        first
    );
    assert_eq!(
        f.book
            .draft(
                &fa_policy::Capability::embedded(fgdb_types::VId(1), &["read"]).unwrap(),
                SECOND,
            )
            .unwrap()
            .unwrap()
            .unwrap(),
        second
    );
    assert_eq!(
        f.book
            .periods(&fa_policy::Capability::embedded(fgdb_types::VId(1), &["read"]).unwrap())
            .unwrap()
            .unwrap()
            .into_iter()
            .find(|period| period.code == PERIOD)
            .unwrap()
            .state,
        state
    );
    assert_eq!(
        f.book
            .trial_balance(&reader, &[PERIOD.into()])
            .unwrap()
            .unwrap(),
        baseline
    );
    let bytes = certified.certificate.canonical_bytes().unwrap();
    let decoded = CloseRunRehearsalCertificate::decode(&bytes).unwrap();
    assert_eq!(decoded, certified.certificate);
    assert_eq!(decoded.output(), report.canonical_bytes().unwrap());
    assert_eq!(
        f.book
            .replay_close_run_rehearsal(REVIEWER, &cap(REVIEWER, &["read"]), &decoded)
            .unwrap()
            .unwrap(),
        *report
    );
    assert_eq!(f.book.head().unwrap(), head);
}

#[test]
fn independent_reviews_that_overspend_together_refuse_without_partial_effects() {
    let mut f = Fixture::new(Some(-1_000));
    // Each original review can lawfully spend 600; the combined close cannot
    // spend 1,200. Only a sequential native rehearsal detects that interaction.
    f.start(600, 600, true);
    let head = f.book.head().unwrap();
    let reader = cap(REVIEWER, &["read"]);
    let before = f
        .book
        .trial_balance(&reader, &[PERIOD.into()])
        .unwrap()
        .unwrap();
    let refusal = f
        .book
        .certify_close_run_rehearsal(REVIEWER, &producer(), RUN)
        .unwrap()
        .unwrap_err();
    assert_eq!(
        refusal.code,
        fa_journal::refusal::code::AVAILABILITY_LOWER,
        "{refusal}"
    );
    assert!(refusal.message.contains("a-second"), "{refusal}");
    assert_eq!(f.book.head().unwrap(), head);
    assert_eq!(
        f.book
            .trial_balance(&reader, &[PERIOD.into()])
            .unwrap()
            .unwrap(),
        before
    );
    for draft in [FIRST, SECOND] {
        assert_eq!(
            f.book
                .draft(
                    &fa_policy::Capability::embedded(fgdb_types::VId(1), &["read"]).unwrap(),
                    draft,
                )
                .unwrap()
                .unwrap()
                .unwrap()
                .state,
            DraftState::Open
        );
    }
    let run = f
        .book
        .close_run_status(RUN, &cap(REVIEWER, &["read"]))
        .unwrap()
        .unwrap()
        .unwrap();
    assert!(!run.complete);
    assert!(run.tasks.iter().all(|task| task.completion.is_none()));
}

#[test]
fn close_execution_refuses_combined_overspend_before_any_task_publishes() {
    let mut f = Fixture::new(Some(-1_000));
    f.start(600, 600, true);
    let head = f.book.head().unwrap();
    let reader = cap(REVIEWER, &["read"]);
    let baseline = f
        .book
        .trial_balance(&reader, &[PERIOD.into()])
        .unwrap()
        .unwrap();
    let first = f
        .book
        .draft(
            &fa_policy::Capability::embedded(fgdb_types::VId(1), &["read"]).unwrap(),
            FIRST,
        )
        .unwrap()
        .unwrap()
        .unwrap();
    let second = f
        .book
        .draft(
            &fa_policy::Capability::embedded(fgdb_types::VId(1), &["read"]).unwrap(),
            SECOND,
        )
        .unwrap()
        .unwrap()
        .unwrap();
    for _ in 0..2 {
        let execution = f
            .book
            .execute_close_run(RUN, executor(), "Execute the complete close", None)
            .unwrap()
            .unwrap();
        assert!(execution.completed.is_empty());
        assert!(!execution.run.complete);
        assert!(
            execution
                .run
                .tasks
                .iter()
                .all(|task| task.completion.is_none())
        );
        let Some(fa::CloseRunStop::Refused { task, refusal }) = execution.stop else {
            panic!("the combined limit violation must stop the entire invocation");
        };
        assert_eq!(task, "a-second");
        assert_eq!(refusal.code, fa_journal::refusal::code::AVAILABILITY_LOWER);
        assert_eq!(f.book.head().unwrap(), head);
        assert_eq!(
            f.book
                .trial_balance(&reader, &[PERIOD.into()])
                .unwrap()
                .unwrap(),
            baseline
        );
        assert_eq!(
            f.book
                .draft(
                    &fa_policy::Capability::embedded(fgdb_types::VId(1), &["read"]).unwrap(),
                    FIRST,
                )
                .unwrap()
                .unwrap()
                .unwrap(),
            first
        );
        assert_eq!(
            f.book
                .draft(
                    &fa_policy::Capability::embedded(fgdb_types::VId(1), &["read"]).unwrap(),
                    SECOND,
                )
                .unwrap()
                .unwrap()
                .unwrap(),
            second
        );
    }
}

#[test]
fn close_execution_rehearses_remaining_tasks_at_the_exact_limit_without_reapplying_receipts() {
    let mut f = Fixture::new(Some(-1_000));
    f.start(600, 400, false);
    f.execute("z-first");
    let before = f.book.head().unwrap();
    let execution = f
        .book
        .execute_close_run(RUN, executor(), "Resume the close at its exact limit", None)
        .unwrap()
        .unwrap();
    assert!(execution.run.complete);
    assert!(execution.stop.is_none());
    assert_eq!(execution.completed.len(), 1);
    assert_eq!(execution.completed[0].task, "a-second");
    assert_eq!(f.book.head().unwrap(), CommitSeq(before.0 + 1));
    let balance = f
        .book
        .trial_balance(&cap(REVIEWER, &["read"]), &[PERIOD.into()])
        .unwrap()
        .unwrap();
    let cash = balance.rows.iter().find(|row| row.code == "1000").unwrap();
    assert_eq!((cash.debits, cash.credits), (0, 1_000));
    assert_eq!((cash.debits_pending, cash.credits_pending), (0, 0));
    let report = f
        .book
        .close_run_rehearsal(REVIEWER, &cap(REVIEWER, &["read"]), RUN)
        .unwrap()
        .unwrap();
    assert!(report.complete_on_trunk);
    assert!(report.rows.is_empty());
    let retry = f
        .book
        .execute_close_run(RUN, executor(), "Retry the completed close", None)
        .unwrap()
        .unwrap();
    assert_eq!(retry.run, execution.run);
    assert!(retry.completed.is_empty());
    assert_eq!(f.book.head().unwrap(), CommitSeq(before.0 + 1));
}

#[test]
fn partial_run_rehearses_only_remaining_work_and_replays_after_real_completion() {
    let mut f = Fixture::new(None);
    f.start(1_000, 250, false);
    f.execute("z-first");
    let certified = f
        .book
        .certify_close_run_rehearsal(REVIEWER, &producer(), RUN)
        .unwrap()
        .unwrap();
    let report = &certified.report;
    assert!(matches!(
        report.tasks[0].outcome,
        CloseTaskRehearsalOutcome::AlreadyCompleted(_)
    ));
    assert!(matches!(
        report.tasks[1].outcome,
        CloseTaskRehearsalOutcome::Rehearsed { .. }
    ));
    assert_eq!(
        report.rehearsal_known_at,
        CommitSeq(report.source_known_at.0 + 1)
    );
    let cash = report.rows.iter().find(|row| row.code == "1000").unwrap();
    assert_eq!(
        (cash.trunk_credits, cash.draft_credits, cash.delta),
        (1_000, 1_250, -250)
    );
    assert!(!report.complete_on_trunk);
    let invented_receipt = rehashed(&certified.certificate, "receipt");
    let refusal = f
        .book
        .replay_close_run_rehearsal(REVIEWER, &cap(REVIEWER, &["read"]), &invented_receipt)
        .unwrap()
        .unwrap_err();
    assert_eq!(
        refusal.code,
        fa::certificate::code::CERTIFICATE_INVALID,
        "{refusal}"
    );
    f.execute("a-second");
    let executed_at = f.book.head().unwrap();
    assert_eq!(
        f.book
            .replay_close_run_rehearsal(REVIEWER, &cap(REVIEWER, &["read"]), &certified.certificate)
            .unwrap()
            .unwrap(),
        *report
    );
    assert_eq!(f.book.head().unwrap(), executed_at);
    let complete = f
        .book
        .certify_close_run_rehearsal(REVIEWER, &producer(), RUN)
        .unwrap()
        .unwrap();
    assert!(complete.report.complete_on_trunk);
    assert!(complete.report.rows.is_empty());
    assert!(complete.report.seq_map_digest.is_none());
    assert_eq!(
        complete.report.source_known_at,
        complete.report.rehearsal_known_at
    );
    assert!(
        complete
            .report
            .tasks
            .iter()
            .all(|task| matches!(task.outcome, CloseTaskRehearsalOutcome::AlreadyCompleted(_)))
    );
}

#[test]
fn already_completed_dependencies_are_satisfied_before_selecting_the_next_task() {
    let mut f = Fixture::new(Some(-1_000));
    let done = f.review(FIRST, 100, b"done");
    let next = f.review(SECOND, 400, b"next");
    let independent = f.review("january-other", 200, b"independent");
    f.book
        .start_close_run(
            executor(),
            RUN,
            PERIOD,
            vec![
                ReviewedCloseTask {
                    id: "a-next".into(),
                    depends_on: vec!["z-done".into()],
                    action: ReviewedCloseAction::DraftCertificate(next),
                },
                ReviewedCloseTask {
                    id: "b-independent".into(),
                    depends_on: Vec::new(),
                    action: ReviewedCloseAction::DraftCertificate(independent),
                },
                ReviewedCloseTask {
                    id: "z-done".into(),
                    depends_on: Vec::new(),
                    action: ReviewedCloseAction::DraftCertificate(done),
                },
            ],
            "Continue a partially completed native close",
        )
        .unwrap()
        .unwrap();
    f.execute("z-done");
    let report = f
        .book
        .close_run_rehearsal(REVIEWER, &cap(REVIEWER, &["read"]), RUN)
        .unwrap()
        .unwrap();
    assert_eq!(
        report
            .tasks
            .iter()
            .map(|task| task.id.as_str())
            .collect::<Vec<_>>(),
        ["z-done", "a-next", "b-independent"]
    );
    assert!(matches!(
        report.tasks[0].outcome,
        CloseTaskRehearsalOutcome::AlreadyCompleted(_)
    ));
    assert!(
        matches!(&report.tasks[1].outcome, CloseTaskRehearsalOutcome::Rehearsed { recorded_at, .. } if *recorded_at == CommitSeq(report.source_known_at.0 + 1))
    );
    assert!(
        matches!(&report.tasks[2].outcome, CloseTaskRehearsalOutcome::Rehearsed { recorded_at, .. } if *recorded_at == CommitSeq(report.source_known_at.0 + 2))
    );
    let cash = report.rows.iter().find(|row| row.code == "1000").unwrap();
    assert_eq!(
        (cash.trunk_credits, cash.draft_credits, cash.delta),
        (100, 700, -600)
    );
    assert_eq!(f.book.head().unwrap(), report.source_known_at);
}

#[test]
fn changed_draft_membership_refuses_current_rehearsal_but_preserves_original_replay() {
    let mut f = Fixture::new(None);
    f.start(1_000, 250, false);
    let certified = f
        .book
        .certify_close_run_rehearsal(REVIEWER, &producer(), RUN)
        .unwrap()
        .unwrap();
    f.plan(FIRST, 70, b"later-unreviewed-member");
    let head = f.book.head().unwrap();
    assert_eq!(
        f.book
            .close_run_rehearsal_status(REVIEWER, &cap(REVIEWER, &["read"]), &certified.certificate)
            .unwrap()
            .unwrap(),
        RehearsalCertificateStatus::Changed { checked_at: head },
        "a changed native membership is successful stale evidence, not a corrupt historical certificate",
    );
    let refusal = f
        .book
        .close_run_rehearsal(REVIEWER, &cap(REVIEWER, &["read"]), RUN)
        .unwrap()
        .unwrap_err();
    assert!(
        refusal.message.contains("membership") || refusal.message.contains("reviewed effects"),
        "{refusal}"
    );
    assert_eq!(
        f.book
            .replay_close_run_rehearsal(REVIEWER, &cap(REVIEWER, &["read"]), &certified.certificate)
            .unwrap()
            .unwrap(),
        certified.report
    );
    assert_eq!(f.book.head().unwrap(), head);
}

/// Alter a valid container and recompute its public digest. A hash check alone
/// cannot detect this; source graph validation and full replay must refuse it.
fn rehashed(
    certificate: &CloseRunRehearsalCertificate,
    change: &str,
) -> CloseRunRehearsalCertificate {
    CloseRunRehearsalCertificate::decode(&rehashed_bytes(certificate, change)).unwrap()
}

fn rehashed_bytes(certificate: &CloseRunRehearsalCertificate, change: &str) -> Vec<u8> {
    let bytes = certificate.canonical_bytes().unwrap();
    let mut r = Reader::new(&bytes);
    assert_eq!(
        r.bytes(64, "format").unwrap(),
        CLOSE_RUN_REHEARSAL_CERTIFICATE_FORMAT
    );
    let trunk = r
        .bytes(MAX_CLOSE_RUN_REHEARSAL_CERTIFICATE_BYTES, "trunk")
        .unwrap();
    let mut body = CloseRunBody::decode(
        r.bytes(fa_model::limits::MAX_CLOSE_RUN_BYTES, "graph")
            .unwrap(),
    )
    .unwrap();
    let opened_at = r.u64("opened at").unwrap();
    let reviews = r
        .list(fa_model::limits::MAX_CLOSE_RUN_TASKS, "reviews", |r| {
            r.bytes(MAX_CLOSE_RUN_REHEARSAL_CERTIFICATE_BYTES, "review")
        })
        .unwrap();
    let producer = r.u128("producer").unwrap();
    let authority: [u8; 32] = r.fixed("capability").unwrap();
    let mut output = r
        .bytes(MAX_CLOSE_RUN_REHEARSAL_CERTIFICATE_BYTES, "output")
        .unwrap()
        .to_vec();
    let _: [u8; 32] = r.fixed("digest").unwrap();
    r.finish().unwrap();
    match change {
        "output" => *output.last_mut().unwrap() ^= 1,
        "statement-result" => {
            let mut q = Reader::new(&output);
            assert!(matches!(
                q.str(64, "format").unwrap(),
                fa::CLOSE_RUN_STATEMENT_REHEARSAL_OUTPUT_FORMAT
                    | fa::CLOSE_RUN_FINANCIAL_REHEARSAL_OUTPUT_FORMAT
            ));
            assert!(q.u32("statements").unwrap() > 0);
            q.bytes(MAX_CLOSE_RUN_REHEARSAL_CERTIFICATE_BYTES, "selection")
                .unwrap();
            q.bytes(MAX_CLOSE_RUN_REHEARSAL_CERTIFICATE_BYTES, "before")
                .unwrap();
            let offset = q.offset() - 1;
            output[offset] ^= 1;
        }
        "statement-selection" => {
            let mut q = Reader::new(&output);
            q.str(64, "format").unwrap();
            assert!(q.u32("statements").unwrap() > 0);
            let start = q.offset() + 4;
            let selection = q
                .bytes(MAX_CLOSE_RUN_REHEARSAL_CERTIFICATE_BYTES, "selection")
                .unwrap();
            let offset = selection
                .windows(b"FY2026-P02".len())
                .position(|bytes| bytes == b"FY2026-P02")
                .unwrap();
            output[start + offset + b"FY2026-P02".len() - 1] = b'3';
        }
        "statement-basis" | "statement-tag" => {
            let mut q = Reader::new(&output);
            assert_eq!(
                q.str(64, "format").unwrap(),
                fa::CLOSE_RUN_FINANCIAL_REHEARSAL_OUTPUT_FORMAT
            );
            assert!(q.u32("statements").unwrap() > 0);
            let start = q.offset() + 4;
            q.bytes(MAX_CLOSE_RUN_REHEARSAL_CERTIFICATE_BYTES, "selection")
                .unwrap();
            assert_eq!(
                output[start], 1,
                "functional built-in sorts before company layouts"
            );
            output[start] = if change == "statement-tag" { 255 } else { 0 };
        }
        "statement-activation" => {
            let mut q = Reader::new(&output);
            assert_eq!(
                q.str(64, "format").unwrap(),
                fa::CLOSE_RUN_FINANCIAL_REHEARSAL_OUTPUT_FORMAT
            );
            let count = q.u32("statements").unwrap();
            let mut offset = None;
            for _ in 0..count {
                let start = q.offset() + 4;
                let selection = q
                    .bytes(MAX_CLOSE_RUN_REHEARSAL_CERTIFICATE_BYTES, "selection")
                    .unwrap();
                let mut selection = Reader::new(selection);
                if matches!(selection.u8("kind").unwrap(), 2 | 3) {
                    selection
                        .bytes(
                            fa_model::limits::MAX_STATEMENT_DEFINITION_BYTES,
                            "definition",
                        )
                        .unwrap();
                    offset = Some(start + selection.offset());
                    break;
                }
                q.bytes(MAX_CLOSE_RUN_REHEARSAL_CERTIFICATE_BYTES, "before")
                    .unwrap();
                q.bytes(MAX_CLOSE_RUN_REHEARSAL_CERTIFICATE_BYTES, "after")
                    .unwrap();
            }
            output[offset.expect("company selection")] ^= 1;
        }
        "statement-count" => {
            let mut q = Reader::new(&output);
            q.str(64, "format").unwrap();
            let offset = q.offset();
            output[offset..offset + 4].copy_from_slice(&u32::MAX.to_le_bytes());
        }
        "statement-truncated" => {
            output.pop();
        }
        "graph" => body
            .tasks
            .iter_mut()
            .find(|task| task.id == "a-second")
            .unwrap()
            .depends_on
            .clear(),
        "map" => {
            let mut q = Reader::new(&output);
            q.str(64, "format").unwrap();
            q.str(128, "name").unwrap();
            q.u128("run").unwrap();
            let _: [u8; 32] = q.fixed("graph").unwrap();
            q.str(128, "period").unwrap();
            q.u64("opened at").unwrap();
            q.u64("source at").unwrap();
            assert_eq!(q.u8("has map").unwrap(), 1);
            let offset = q.offset();
            output[offset] ^= 1;
        }
        "receipt" => {
            let mut q = Reader::new(&output);
            q.str(64, "format").unwrap();
            q.str(128, "name").unwrap();
            q.u128("run").unwrap();
            let _: [u8; 32] = q.fixed("graph").unwrap();
            q.str(128, "period").unwrap();
            q.u64("opened at").unwrap();
            q.u64("source at").unwrap();
            let _: Option<[u8; 32]> = q.opt("map", |q| q.fixed("map")).unwrap();
            q.u64("scratch head").unwrap();
            q.bool("complete").unwrap();
            assert!(q.u32("tasks").unwrap() > 0);
            q.str(128, "task").unwrap();
            assert_eq!(q.u8("outcome").unwrap(), 0);
            let offset = q.offset();
            output[offset] ^= 1;
        }
        _ => unreachable!(),
    }
    let mut w = Writer::new();
    w.bytes(CLOSE_RUN_REHEARSAL_CERTIFICATE_FORMAT)
        .bytes(trunk)
        .bytes(&body.canonical_bytes().unwrap())
        .u64(opened_at)
        .list(&reviews, |w, review| {
            w.bytes(review);
        })
        .u128(producer)
        .fixed(&authority)
        .bytes(&output);
    let mut changed = w.finish().unwrap();
    let digest = domain_digest(b"fa:close-run-rehearsal-certificate-digest:v1", &[&changed]);
    changed.extend_from_slice(&digest);
    changed
}

#[test]
fn current_holder_bound_reader_issued_after_the_source_can_replay_every_scratch_task() {
    let mut f = Fixture::new(None);
    f.start(1_000, 250, false);
    let certified = f
        .book
        .certify_close_run_rehearsal(REVIEWER, &producer(), RUN)
        .unwrap()
        .unwrap();
    let auditor = VId(214);
    let reader = Capability::new(auditor, Profile::Human, &[Op::Read], ADMIN)
        .unwrap()
        .holder_bound(possession_digest(&[214; 32]));
    f.book
        .issue_capability(
            cap(ADMIN, &["read", "issue_capability"]),
            reader.clone(),
            day(),
            b"new-reviewer",
            "A current reader admitted after the historical close prefix",
        )
        .unwrap()
        .unwrap();
    let head = f.book.head().unwrap();
    assert!(head > certified.certificate.known_at());
    assert_eq!(
        f.book
            .replay_close_run_rehearsal(auditor, &reader, &certified.certificate)
            .unwrap()
            .unwrap(),
        certified.report
    );
    assert_eq!(f.book.head().unwrap(), head);
    f.book
        .revoke_capability(
            cap(ADMIN, &["issue_capability"]),
            reader.commitment().unwrap(),
            day(),
            b"revoke-new-reviewer",
            "The historical report cannot resurrect current authority",
        )
        .unwrap()
        .unwrap();
    let revoked_at = f.book.head().unwrap();
    let refusal = f
        .book
        .replay_close_run_rehearsal(auditor, &reader, &certified.certificate)
        .unwrap()
        .unwrap_err();
    assert_eq!(refusal.code, "FA-REF-023", "{refusal}");
    assert_eq!(f.book.head().unwrap(), revoked_at);
}

#[test]
fn rehashed_graph_source_map_and_amount_substitutions_fail_historical_replay() {
    let mut f = Fixture::new(None);
    f.start(1_000, 250, true);
    let certified = f
        .book
        .certify_close_run_rehearsal(REVIEWER, &producer(), RUN)
        .unwrap()
        .unwrap();
    let head = f.book.head().unwrap();
    for change in ["graph", "map", "output"] {
        let forged = rehashed(&certified.certificate, change);
        assert_ne!(forged.digest(), certified.certificate.digest());
        let refusal = f
            .book
            .replay_close_run_rehearsal(REVIEWER, &cap(REVIEWER, &["read"]), &forged)
            .unwrap()
            .unwrap_err();
        assert_eq!(
            refusal.code,
            fa::certificate::code::CERTIFICATE_INVALID,
            "{change}: {refusal}"
        );
        let refusal = f
            .book
            .close_run_rehearsal_status(REVIEWER, &cap(REVIEWER, &["read"]), &forged)
            .unwrap()
            .unwrap_err();
        assert_eq!(
            refusal.code,
            fa::certificate::code::CERTIFICATE_INVALID,
            "{change}: {refusal}"
        );
        assert_eq!(f.book.head().unwrap(), head, "{change}");
    }
}

#[test]
fn terminal_only_review_preserves_pending_transition_and_never_claims_completion() {
    let mut f = Fixture::new(None);
    f.book
        .start_close_run(
            executor(),
            RUN,
            PERIOD,
            vec![ReviewedCloseTask {
                id: "period".into(),
                depends_on: Vec::new(),
                action: ReviewedCloseAction::PeriodTransition(PeriodTransition::SoftClose),
            }],
            "The only remaining work requires its native transition review",
        )
        .unwrap()
        .unwrap();
    let certified = f
        .book
        .certify_close_run_rehearsal(REVIEWER, &producer(), RUN)
        .unwrap()
        .unwrap();
    assert!(!certified.report.complete_on_trunk);
    assert!(certified.report.rows.is_empty());
    assert!(certified.report.seq_map_digest.is_none());
    assert_eq!(
        certified.report.rehearsal_known_at,
        certified.report.source_known_at
    );
    assert!(matches!(
        certified.report.tasks[0].outcome,
        CloseTaskRehearsalOutcome::AwaitingNativeTransitionReview { to: 2 }
    ));
    let plan = f
        .book
        .plan_close_task_transition(
            RUN,
            "period",
            &executor(),
            1,
            b"soft-close",
            "Review the native final transition",
        )
        .unwrap()
        .unwrap();
    f.book
        .execute_close_task(
            RUN,
            "period",
            executor(),
            "Execute the final native transition",
            Some(plan),
            Vec::new(),
        )
        .unwrap()
        .unwrap();
    assert_eq!(
        f.book
            .replay_close_run_rehearsal(REVIEWER, &cap(REVIEWER, &["read"]), &certified.certificate)
            .unwrap()
            .unwrap(),
        certified.report
    );
    assert!(
        f.book
            .close_run_rehearsal(REVIEWER, &cap(REVIEWER, &["read"]), RUN)
            .unwrap()
            .unwrap()
            .complete_on_trunk
    );
}

#[test]
fn pending_transition_freshness_tracks_period_control_and_matches_execution() {
    let mut f = Fixture::new(None);
    f.book
        .start_close_run(
            executor(),
            RUN,
            PERIOD,
            vec![ReviewedCloseTask {
                id: "period".into(),
                depends_on: Vec::new(),
                action: ReviewedCloseAction::PeriodTransition(PeriodTransition::Close),
            }],
            "Pending close depends on the original period state",
        )
        .unwrap()
        .unwrap();
    let certified = f
        .book
        .certify_close_run_rehearsal(REVIEWER, &producer(), RUN)
        .unwrap()
        .unwrap();
    f.book
        .retain_close_run_rehearsal(REVIEWER, &producer(), &certified.certificate)
        .unwrap()
        .unwrap();
    assert_eq!(
        f.book
            .close_run_rehearsal_status(REVIEWER, &cap(REVIEWER, &["read"]), &certified.certificate)
            .unwrap()
            .unwrap(),
        RehearsalCertificateStatus::Current {
            checked_at: f.book.head().unwrap()
        },
    );
    f.book
        .transition_period(
            PERIOD,
            PeriodTransition::SoftClose,
            ADMIN,
            1,
            b"external-soft-close",
            &cap(ADMIN, &["close"]),
        )
        .unwrap()
        .unwrap();
    let checked_at = f.book.head().unwrap();
    assert!(matches!(
        f.book
            .certificate_status(&cap(REVIEWER, &["read"]), certified.certificate.trunk())
            .unwrap()
            .unwrap(),
        fa::CertificateStatus::Current { .. },
    ));
    assert!(
        !f.book
            .close_run_status(RUN, &executor())
            .unwrap()
            .unwrap()
            .unwrap()
            .complete
    );
    assert_eq!(
        f.book
            .close_run_rehearsal_status(REVIEWER, &cap(REVIEWER, &["read"]), &certified.certificate)
            .unwrap()
            .unwrap(),
        RehearsalCertificateStatus::Changed { checked_at },
        "unchanged monetary rows and the same pending tag do not hide a period transition",
    );
    let refused = f
        .book
        .execute_reviewed_close_run(
            RUN,
            executor(),
            "An old period basis cannot execute",
            &certified.certificate,
            None,
        )
        .unwrap()
        .unwrap_err();
    assert_eq!(refused.code, fa_journal::refusal::code::PLAN_INVALIDATED);
    assert_eq!(f.book.head().unwrap(), checked_at);
    let current = f
        .book
        .certify_close_run_rehearsal(REVIEWER, &producer(), RUN)
        .unwrap()
        .unwrap();
    assert_eq!(
        f.book
            .close_run_rehearsal_status(REVIEWER, &cap(REVIEWER, &["read"]), &current.certificate)
            .unwrap()
            .unwrap(),
        RehearsalCertificateStatus::Current { checked_at },
        "a fresh review binds the changed period basis",
    );
}

#[test]
fn certificate_provenance_does_not_replace_current_read_or_produce_authority() {
    let mut f = Fixture::new(None);
    f.start(1_000, 250, false);
    let certified = f
        .book
        .certify_close_run_rehearsal(REVIEWER, &producer(), RUN)
        .unwrap()
        .unwrap();
    let refusal = f
        .book
        .certify_close_run_rehearsal(REVIEWER, &cap(REVIEWER, &["read"]), RUN)
        .unwrap()
        .unwrap_err();
    assert!(refusal.message.contains("produce"), "{refusal}");
    let reader = cap(REVIEWER, &["read"]);
    f.book
        .revoke_capability(
            cap(ADMIN, &["issue_capability"]),
            reader.commitment().unwrap(),
            day(),
            b"revoke-close-reader",
            "Revoke current close reader",
        )
        .unwrap()
        .unwrap();
    let head = f.book.head().unwrap();
    let refusal = f
        .book
        .replay_close_run_rehearsal(REVIEWER, &reader, &certified.certificate)
        .unwrap()
        .unwrap_err();
    assert_eq!(refusal.code, "FA-REF-023", "{refusal}");
    let refusal = f
        .book
        .close_run_rehearsal_status(REVIEWER, &reader, &certified.certificate)
        .unwrap()
        .unwrap_err();
    assert_eq!(refusal.code, "FA-REF-023", "{refusal}");
    assert_eq!(f.book.head().unwrap(), head);
}

#[test]
fn malformed_or_unknown_close_rehearsal_containers_are_refused() {
    assert!(CloseRunRehearsalCertificate::decode(&[]).is_err());
    let mut w = Writer::new();
    w.bytes(b"fa:close-run-rehearsal-certificate:v2");
    assert!(CloseRunRehearsalCertificate::decode(&w.finish().unwrap()).is_err());
    let mut w = Writer::new();
    w.bytes(CLOSE_RUN_REHEARSAL_CERTIFICATE_FORMAT)
        .bytes(b"not a native certificate");
    assert!(CloseRunRehearsalCertificate::decode(&w.finish().unwrap()).is_err());
}

#[test]
fn reviewed_close_execution_accepts_retention_and_an_independent_certificate_producer() {
    let mut f = Fixture::new(None);
    f.start(1_000, 250, true);
    let reviewer = cap(ADMIN, &["read", "produce"]);
    let certified = f
        .book
        .certify_close_run_rehearsal(ADMIN, &reviewer, RUN)
        .unwrap()
        .unwrap();
    assert_ne!(certified.certificate.producer(), executor().holder());
    f.book
        .retain_close_run_rehearsal(ADMIN, &reviewer, &certified.certificate)
        .unwrap()
        .unwrap();
    let retained_at = f.book.head().unwrap();
    assert!(retained_at > certified.certificate.known_at());
    assert_eq!(
        f.book
            .close_run_rehearsal_status(REVIEWER, &cap(REVIEWER, &["read"]), &certified.certificate)
            .unwrap()
            .unwrap(),
        RehearsalCertificateStatus::Current {
            checked_at: retained_at
        },
    );
    let execution = f
        .book
        .execute_reviewed_close_run(
            RUN,
            executor(),
            "Execute the selected complete review",
            &certified.certificate,
            None,
        )
        .unwrap()
        .unwrap();
    assert_eq!(
        execution
            .completed
            .iter()
            .map(|task| task.task.as_str())
            .collect::<Vec<_>>(),
        ["z-first", "a-second"]
    );
    assert!(matches!(
        execution.stop,
        Some(fa::CloseRunStop::TransitionRequired { task, .. }) if task == "period"
    ));
    assert!(!execution.run.complete);
    assert_eq!(f.book.head().unwrap(), CommitSeq(retained_at.0 + 2));
    assert_eq!(
        f.book
            .close_run_rehearsal_status(REVIEWER, &cap(REVIEWER, &["read"]), &certified.certificate)
            .unwrap()
            .unwrap(),
        RehearsalCertificateStatus::Changed {
            checked_at: f.book.head().unwrap()
        },
    );
    assert_eq!(execution.run.reviews.len(), 1);
    assert_eq!(
        execution.run.reviews[0].certificate,
        *certified.certificate.digest()
    );
    assert_eq!(
        execution.run.reviews[0].recorded_at,
        execution.completed[0].receipt.recorded_at
    );
    assert!(
        execution
            .run
            .tasks
            .iter()
            .filter(|task| task.completion.is_some())
            .all(|task| task.rehearsal == Some(*certified.certificate.digest()))
    );
    let balance = f
        .book
        .trial_balance(&cap(REVIEWER, &["read"]), &[PERIOD.into()])
        .unwrap()
        .unwrap();
    let cash = balance.rows.iter().find(|row| row.code == "1000").unwrap();
    assert_eq!((cash.debits, cash.credits), (0, 1_250));
    assert_eq!((cash.debits_pending, cash.credits_pending), (0, 0));
}

#[test]
fn reviewed_close_execution_rejects_offsetting_posted_and_pending_baseline_changes() {
    for pending in [false, true] {
        let mut f = Fixture::new(None);
        f.start(1_000, 250, false);
        let certified = f
            .book
            .certify_close_run_rehearsal(REVIEWER, &producer(), RUN)
            .unwrap()
            .unwrap();
        f.later_entry(b"later-outflow", false, pending);
        f.later_entry(b"later-inflow", true, pending);
        let head = f.book.head().unwrap();
        assert_eq!(
            f.book
                .close_run_rehearsal_status(
                    REVIEWER,
                    &cap(REVIEWER, &["read"]),
                    &certified.certificate
                )
                .unwrap()
                .unwrap(),
            RehearsalCertificateStatus::Changed { checked_at: head },
            "offsetting posted or pending gross activity invalidates the monetary baseline",
        );
        let reader = cap(REVIEWER, &["read"]);
        let baseline = f
            .book
            .trial_balance(&reader, &[PERIOD.into()])
            .unwrap()
            .unwrap();
        let cash = baseline.rows.iter().find(|row| row.code == "1000").unwrap();
        assert_eq!(cash.debits, cash.credits, "posted net is unchanged");
        assert_eq!(
            cash.debits_pending, cash.credits_pending,
            "pending net is unchanged"
        );
        let first = f
            .book
            .draft(
                &fa_policy::Capability::embedded(fgdb_types::VId(1), &["read"]).unwrap(),
                FIRST,
            )
            .unwrap()
            .unwrap()
            .unwrap();
        let second = f
            .book
            .draft(
                &fa_policy::Capability::embedded(fgdb_types::VId(1), &["read"]).unwrap(),
                SECOND,
            )
            .unwrap()
            .unwrap()
            .unwrap();
        let refusal = f
            .book
            .execute_reviewed_close_run(
                RUN,
                executor(),
                "An old net balance is insufficient",
                &certified.certificate,
                None,
            )
            .unwrap()
            .unwrap_err();
        assert_eq!(
            (refusal.code, refusal.exit),
            (
                fa_journal::refusal::code::PLAN_INVALIDATED,
                fa_journal::exit::CONFLICT,
            ),
            "{refusal}"
        );
        assert!(refusal.fix.contains("close dry-run"));
        assert_eq!(f.book.head().unwrap(), head);
        assert_eq!(
            f.book
                .trial_balance(&reader, &[PERIOD.into()])
                .unwrap()
                .unwrap(),
            baseline
        );
        assert_eq!(
            f.book
                .draft(
                    &fa_policy::Capability::embedded(fgdb_types::VId(1), &["read"]).unwrap(),
                    FIRST,
                )
                .unwrap()
                .unwrap()
                .unwrap(),
            first
        );
        assert_eq!(
            f.book
                .draft(
                    &fa_policy::Capability::embedded(fgdb_types::VId(1), &["read"]).unwrap(),
                    SECOND,
                )
                .unwrap()
                .unwrap()
                .unwrap(),
            second
        );
        assert_eq!(
            f.book
                .replay_close_run_rehearsal(REVIEWER, &producer(), &certified.certificate)
                .unwrap()
                .unwrap(),
            certified.report,
            "a stale execution review remains valid historical evidence"
        );
        let current = f
            .book
            .certify_close_run_rehearsal(REVIEWER, &producer(), RUN)
            .unwrap()
            .unwrap();
        f.book
            .retain_close_run_rehearsal(REVIEWER, &producer(), &current.certificate)
            .unwrap()
            .unwrap();
        let execution = f
            .book
            .execute_reviewed_close_run(
                RUN,
                executor(),
                "Execute the newly reviewed baseline",
                &current.certificate,
                None,
            )
            .unwrap()
            .unwrap();
        assert!(execution.run.complete);
        assert_eq!(execution.completed.len(), 2);
    }
}

#[test]
fn reviewed_close_execution_requires_new_reviews_after_partial_and_complete_progress() {
    let mut f = Fixture::new(Some(-1_000));
    f.start(600, 400, false);
    let original = f
        .book
        .certify_close_run_rehearsal(REVIEWER, &producer(), RUN)
        .unwrap()
        .unwrap();
    f.execute("z-first");
    let partial_at = f.book.head().unwrap();
    let refusal = f
        .book
        .execute_reviewed_close_run(
            RUN,
            executor(),
            "The original review predates a completion",
            &original.certificate,
            None,
        )
        .unwrap()
        .unwrap_err();
    assert_eq!(refusal.code, fa_journal::refusal::code::PLAN_INVALIDATED);
    assert_eq!(f.book.head().unwrap(), partial_at);

    let partial = f
        .book
        .certify_close_run_rehearsal(REVIEWER, &producer(), RUN)
        .unwrap()
        .unwrap();
    assert!(matches!(
        partial.report.tasks[0].outcome,
        CloseTaskRehearsalOutcome::AlreadyCompleted(_)
    ));
    f.book
        .retain_close_run_rehearsal(REVIEWER, &producer(), &partial.certificate)
        .unwrap()
        .unwrap();
    let retained_at = f.book.head().unwrap();
    let execution = f
        .book
        .execute_reviewed_close_run(
            RUN,
            executor(),
            "Resume the reviewed remaining work",
            &partial.certificate,
            None,
        )
        .unwrap()
        .unwrap();
    assert!(execution.run.complete);
    assert_eq!(execution.completed.len(), 1);
    assert_eq!(execution.completed[0].task, "a-second");
    assert_eq!(f.book.head().unwrap(), CommitSeq(retained_at.0 + 1));
    let complete_at = f.book.head().unwrap();
    let refusal = f
        .book
        .execute_reviewed_close_run(
            RUN,
            executor(),
            "Completion cannot bypass the selected review",
            &partial.certificate,
            None,
        )
        .unwrap()
        .unwrap_err();
    assert_eq!(refusal.code, fa_journal::refusal::code::PLAN_INVALIDATED);
    assert_eq!(f.book.head().unwrap(), complete_at);

    let complete = f
        .book
        .certify_close_run_rehearsal(REVIEWER, &producer(), RUN)
        .unwrap()
        .unwrap();
    assert!(complete.report.complete_on_trunk);
    f.book
        .retain_close_run_rehearsal(REVIEWER, &producer(), &complete.certificate)
        .unwrap()
        .unwrap();
    let complete_at = f.book.head().unwrap();
    let retry = f
        .book
        .execute_reviewed_close_run(
            RUN,
            executor(),
            "A current completed review returns the durable result",
            &complete.certificate,
            None,
        )
        .unwrap()
        .unwrap();
    assert_eq!(retry.run, execution.run);
    assert!(retry.completed.is_empty());
    assert!(retry.stop.is_none());
    assert_eq!(f.book.head().unwrap(), complete_at);
}

#[test]
fn reviewed_close_execution_preserves_native_approvals_and_receipt_only_freshness() {
    let mut f = Fixture::new(None);
    f.book
        .transition_period(
            PERIOD,
            PeriodTransition::Close,
            ADMIN,
            1,
            b"close-before-reviewed-lock",
            &cap(ADMIN, &["close"]),
        )
        .unwrap()
        .unwrap();
    f.book
        .start_close_run(
            executor(),
            RUN,
            PERIOD,
            vec![ReviewedCloseTask {
                id: "period".into(),
                depends_on: Vec::new(),
                action: ReviewedCloseAction::PeriodTransition(PeriodTransition::Lock),
            }],
            "Review the terminal lock",
        )
        .unwrap()
        .unwrap();
    let certified = f
        .book
        .certify_close_run_rehearsal(REVIEWER, &producer(), RUN)
        .unwrap()
        .unwrap();
    let plan = f
        .book
        .plan_close_task_transition(
            RUN,
            "period",
            &executor(),
            3,
            b"reviewed-lock",
            "Audit complete",
        )
        .unwrap()
        .unwrap();
    let digest = f.book.plan_digest(&plan).unwrap().unwrap();
    // Retention after native planning must not invalidate either review.
    f.book
        .retain_close_run_rehearsal(REVIEWER, &producer(), &certified.certificate)
        .unwrap()
        .unwrap();
    let mut input = fa::CloseRunTransition::Reviewed {
        task: "period".into(),
        plan: Box::new(plan),
        approvals: Vec::new(),
    };
    let before = f.book.head().unwrap();
    let missing = f
        .book
        .execute_reviewed_close_run(
            RUN,
            executor(),
            "A combined certificate supplies no approval",
            &certified.certificate,
            Some(input.clone()),
        )
        .unwrap()
        .unwrap();
    assert!(matches!(
        missing.stop,
        Some(fa::CloseRunStop::Refused { .. })
    ));
    assert!(missing.completed.is_empty());
    assert!(
        missing.run.reviews.is_empty(),
        "a failed native task cannot attach a review"
    );
    assert_eq!(f.book.head().unwrap(), before);
    let approval = f
        .book
        .approve(cap(ADMIN, &["approve"]), digest)
        .unwrap()
        .unwrap()
        .approval();
    let fa::CloseRunTransition::Reviewed { approvals, .. } = &mut input else {
        unreachable!();
    };
    approvals.push(approval);
    assert_eq!(
        f.book
            .close_run_rehearsal_status(REVIEWER, &cap(REVIEWER, &["read"]), &certified.certificate)
            .unwrap()
            .unwrap(),
        RehearsalCertificateStatus::Current {
            checked_at: f.book.head().unwrap()
        },
        "independent native approvals do not replace or invalidate the combined review",
    );
    let execution = f
        .book
        .execute_reviewed_close_run(
            RUN,
            executor(),
            "The same monetary review survives an independent approval",
            &certified.certificate,
            Some(input.clone()),
        )
        .unwrap()
        .unwrap();
    assert!(execution.run.complete);
    assert_eq!(execution.completed.len(), 1);
    let completed_at = f.book.head().unwrap();
    assert_eq!(
        f.book
            .close_run_rehearsal_status(REVIEWER, &cap(REVIEWER, &["read"]), &certified.certificate)
            .unwrap()
            .unwrap(),
        RehearsalCertificateStatus::Changed {
            checked_at: completed_at
        },
        "a transition completion is a changed receipt even with no monetary effect",
    );
    assert!(matches!(
        f.book
            .certificate_status(&cap(REVIEWER, &["read"]), certified.certificate.trunk())
            .unwrap()
            .unwrap(),
        fa::CertificateStatus::Current { .. }
    ));
    let refusal = f
        .book
        .execute_reviewed_close_run(
            RUN,
            executor(),
            "An unchanged trial balance cannot hide a changed receipt",
            &certified.certificate,
            Some(input.clone()),
        )
        .unwrap()
        .unwrap_err();
    assert_eq!(refusal.code, fa_journal::refusal::code::PLAN_INVALIDATED);
    assert_eq!(f.book.head().unwrap(), completed_at);
    let current = f
        .book
        .certify_close_run_rehearsal(REVIEWER, &producer(), RUN)
        .unwrap()
        .unwrap();
    f.book
        .retain_close_run_rehearsal(REVIEWER, &producer(), &current.certificate)
        .unwrap()
        .unwrap();
    let completed_at = f.book.head().unwrap();
    let retry = f
        .book
        .execute_reviewed_close_run(
            RUN,
            executor(),
            "Authenticate the exact original transition retry",
            &current.certificate,
            Some(input.clone()),
        )
        .unwrap()
        .unwrap();
    assert_eq!(retry.run, execution.run);
    assert!(retry.completed.is_empty());
    assert_eq!(f.book.head().unwrap(), completed_at);
    let fa::CloseRunTransition::Reviewed { plan, .. } = &mut input else {
        unreachable!();
    };
    plan.reason_code = 1;
    assert!(
        f.book
            .execute_reviewed_close_run(
                RUN,
                executor(),
                "A completed review cannot ignore a changed native plan",
                &current.certificate,
                Some(input),
            )
            .unwrap()
            .is_err()
    );
    assert_eq!(f.book.head().unwrap(), completed_at);
}

#[test]
fn reviewed_close_execution_replays_every_certificate_binding_before_publication() {
    let mut f = Fixture::new(None);
    f.start(1_000, 250, true);
    let certified = f
        .book
        .certify_close_run_rehearsal(REVIEWER, &producer(), RUN)
        .unwrap()
        .unwrap();
    let head = f.book.head().unwrap();
    for change in ["graph", "map", "output"] {
        let forged = rehashed(&certified.certificate, change);
        let refusal = f
            .book
            .execute_reviewed_close_run(
                RUN,
                executor(),
                "A valid container digest is not a reviewed close",
                &forged,
                None,
            )
            .unwrap()
            .unwrap_err();
        assert_eq!(refusal.code, fa::certificate::code::CERTIFICATE_INVALID);
        assert_eq!(f.book.head().unwrap(), head);
    }
    let forged = rehashed(&certified.certificate, "output");
    let denied = f
        .book
        .execute_reviewed_close_run(
            "unobserved-run",
            cap(REVIEWER, &["read"]),
            "Check authority before observing run or certificate",
            &forged,
            None,
        )
        .unwrap()
        .unwrap_err();
    assert!(denied.message.contains("close"), "{denied}");
    assert_eq!(f.book.head().unwrap(), head);

    f.book
        .start_close_run(
            executor(),
            "different-close",
            PERIOD,
            vec![ReviewedCloseTask {
                id: "period".into(),
                depends_on: Vec::new(),
                action: ReviewedCloseAction::PeriodTransition(PeriodTransition::SoftClose),
            }],
            "A distinct graph cannot consume the first graph's certificate",
        )
        .unwrap()
        .unwrap();
    let before_wrong_run = f.book.head().unwrap();
    let refusal = f
        .book
        .execute_reviewed_close_run(
            "different-close",
            executor(),
            "The explicit run must match the selected review",
            &certified.certificate,
            None,
        )
        .unwrap()
        .unwrap_err();
    assert_eq!(refusal.code, fa_journal::refusal::code::STRUCTURE);
    assert_eq!(f.book.head().unwrap(), before_wrong_run);
}

#[test]
fn reviewed_close_execution_rechecks_current_draft_membership_and_executor_authority() {
    let mut f = Fixture::new(None);
    f.start(1_000, 250, false);
    let certified = f
        .book
        .certify_close_run_rehearsal(REVIEWER, &producer(), RUN)
        .unwrap()
        .unwrap();
    f.plan(SECOND, 25, b"added-after-combined-review");
    let changed_at = f.book.head().unwrap();
    assert!(
        f.book
            .execute_reviewed_close_run(
                RUN,
                executor(),
                "A historical replay cannot admit changed current membership",
                &certified.certificate,
                None,
            )
            .unwrap()
            .is_err()
    );
    assert_eq!(f.book.head().unwrap(), changed_at);
    assert!(
        f.book
            .close_run_status(RUN, &executor())
            .unwrap()
            .unwrap()
            .unwrap()
            .tasks
            .iter()
            .all(|task| task.completion.is_none())
    );
    f.book
        .revoke_capability(
            cap(ADMIN, &["issue_capability"]),
            executor().commitment().unwrap(),
            day(),
            b"revoke-reviewed-close-executor",
            "The selected certificate cannot restore live authority",
        )
        .unwrap()
        .unwrap();
    let revoked_at = f.book.head().unwrap();
    let refusal = f
        .book
        .execute_reviewed_close_run(
            RUN,
            executor(),
            "Revocation precedes historical and current review checks",
            &certified.certificate,
            None,
        )
        .unwrap()
        .unwrap_err();
    assert_eq!(refusal.code, "FA-REF-023");
    assert_eq!(f.book.head().unwrap(), revoked_at);
}
