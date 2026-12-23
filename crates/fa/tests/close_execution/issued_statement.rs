//! Real report replay, source freshness and historical close receipts through
//! the public facade. Every issuance and monetary contribution is admitted by
//! the native kernel; no synthetic report certificate enters these tests.

use super::*;
use fa::certificate::code::CERTIFICATE_INVALID;
use fa::{
    CloseRunRehearsalCertificate, CloseTaskRehearsalOutcome, ReportCertificate, ReportOutput,
    Statement, StatementDefinition, StatementSelection,
};
use fa_journal::issuance::IssuanceRecord;
use fa_journal::refusal::code;
use fa_journal::{IssuedTo, PostRequest};

#[path = "issued_statement_package.rs"]
mod package;

fn source_proposal(
    f: &mut Fixture,
    key: &[u8],
    debit: &str,
    credit: &str,
    amount: i128,
) -> EntryPayload {
    let book_id = f.book.context().book_id;
    let legs = vec![
        LegPayload::simple(
            Side::Debit,
            account_vid(book_id, debit),
            Amount::new(f.usd, amount),
        ),
        LegPayload::simple(
            Side::Credit,
            account_vid(book_id, credit),
            Amount::new(f.usd, amount),
        ),
    ];
    EntryPayload {
        schema_minor: 0,
        book_id,
        branch_id: Id128::TRUNK,
        class: EntryClass::ORIGINAL,
        effective_date: day(),
        document_date: None,
        description: f
            .book
            .seal_text("Issued statement source contribution")
            .unwrap(),
        effective_period: None,
        unit_totals: EntryPayload::fold_unit_totals(&legs).unwrap(),
        legs,
        control: None,
        base_totals: None,
        idempotency_key: key.to_vec(),
        origin: EntryOrigin::Intent {
            intent_oid: Oid([231; 32]),
            intent_kind: 1,
        },
        principal_ref: ADMIN,
        session_ref: None,
        evidence: vec![f.evidence],
        supersession: Vec::new(),
        pending: None,
        external_ids: Vec::new(),
        extensions: Vec::new(),
        tags: Vec::new(),
    }
}

fn post(f: &mut Fixture, key: &[u8], debit: &str, credit: &str, amount: i128) {
    let proposal = source_proposal(f, key, debit, credit, amount);
    f.book
        .post(PostRequest {
            proposal,
            approvals: Vec::new(),
            capability: cap(ADMIN, &["read", "post"]),
            plan_certificate: None,
        })
        .unwrap()
        .unwrap();
}

fn issue(f: &mut Fixture) -> (IssuanceRecord, ReportCertificate, Statement) {
    issue_for(
        f,
        "income-statement",
        IssuedTo::Auditor,
        Vec::new(),
        b"issued-statement-auditor",
    )
}

fn issue_for(
    f: &mut Fixture,
    name: &str,
    audience: IssuedTo,
    comparative: Vec<String>,
    key: &[u8],
) -> (IssuanceRecord, ReportCertificate, Statement) {
    issue_approved(f, name, audience, comparative, key, |book, digest| {
        book.approve_with_key(cap(CLOSER, &["approve"]), digest)
    })
}

fn issue_approved(
    f: &mut Fixture,
    name: &str,
    audience: IssuedTo,
    comparative: Vec<String>,
    key: &[u8],
    approve: impl FnOnce(&mut Book, [u8; 32]) -> fa::Outcome<fa_journal::Approved>,
) -> (IssuanceRecord, ReportCertificate, Statement) {
    let certified = f
        .book
        .certify_statement(
            &cap(ADMIN, &["read"]),
            StatementSelection {
                definition: StatementDefinition::embedded(name).unwrap(),
                periods: vec![PERIOD.into()],
                comparative,
            },
            Some(book_head(&f.book)),
        )
        .unwrap()
        .unwrap();
    let retained = f
        .book
        .retain_certificate(
            ADMIN,
            &cap(ADMIN, &["read", "produce"]),
            &certified.certificate,
        )
        .unwrap()
        .unwrap();
    let controller = cap(ADMIN, &["read", "close"]);
    let plan = f
        .book
        .plan_statement_issuance(
            &controller,
            &retained.digest,
            Some(PERIOD),
            audience,
            None,
            day(),
            key,
        )
        .unwrap()
        .unwrap();
    let digest = plan.proposal_digest(f.book.context()).unwrap();
    let approval = approve(&mut f.book, digest).unwrap().unwrap().approval();
    let record = f
        .book
        .issue_statements(&controller, plan, vec![approval])
        .unwrap()
        .unwrap()
        .record;
    (record, certified.certificate, certified.statement)
}

#[test]
fn statement_package_pins_both_issuances_for_one_audience_before_period_close() {
    let mut f = Fixture::new(211);
    post(&mut f, b"package-source", "6000", "1000", 1_000);
    issue(&mut f);
    issue_for(
        &mut f,
        "balance-sheet",
        IssuedTo::Board,
        Vec::new(),
        b"board-bs",
    );

    let start = |f: &mut Fixture, capability: Capability| {
        f.book.start_statement_package_close(
            capability,
            "package",
            PERIOD,
            IssuedTo::Auditor,
            PeriodTransition::Close,
            "Auditor statements",
        )
    };
    let before = book_head(&f.book);
    assert_eq!(
        start(&mut f, cap(CLOSER, &["read"]))
            .unwrap()
            .unwrap_err()
            .exit,
        fa_journal::exit::SAFETY
    );
    assert_eq!(
        start(&mut f, closer()).unwrap().unwrap_err().code,
        code::NOT_ISSUED_TO
    );
    assert_eq!(book_head(&f.book), before);
    let (_, balance_certificate, _) = issue_for(
        &mut f,
        "balance-sheet",
        IssuedTo::Auditor,
        Vec::new(),
        b"auditor-bs",
    );
    let (_, income_certificate, _) = issue_for(
        &mut f,
        "income-statement",
        IssuedTo::Auditor,
        Vec::new(),
        b"auditor-is-reissued",
    );
    let original = start(&mut f, closer()).unwrap().unwrap();
    assert_eq!(original.body.tasks.len(), 3);
    use fa_model::CloseTaskBodyAction::{
        PeriodTransition as Transition, RequireCurrentStatementIssuance,
    };
    assert_eq!(
        original.body.tasks[0].action,
        RequireCurrentStatementIssuance { ordinal: 3 }
    );
    assert_eq!(original.body.tasks[1].action, Transition { to: 3 });
    assert_eq!(
        original.body.tasks[1].depends_on,
        ["balance-sheet", "income-statement"]
    );
    assert_eq!(
        original.body.tasks[2].action,
        RequireCurrentStatementIssuance { ordinal: 4 }
    );

    issue_for(
        &mut f,
        "income-statement",
        IssuedTo::Auditor,
        Vec::new(),
        b"after-opening",
    );
    let retry_at = book_head(&f.book);
    assert_eq!(
        start(&mut f, closer()).unwrap().unwrap().body,
        original.body
    );
    assert_eq!(book_head(&f.book), retry_at);

    let producer = cap(CLOSER, &["read", "produce"]);
    let review = f
        .book
        .certify_close_run_rehearsal(CLOSER, &producer, "package")
        .unwrap()
        .unwrap();
    f.book
        .retain_close_run_rehearsal(CLOSER, &producer, &review.certificate)
        .unwrap()
        .unwrap();
    let progress = f
        .book
        .execute_reviewed_close_run(
            "package",
            closer(),
            "verify package",
            &review.certificate,
            None,
        )
        .unwrap()
        .unwrap();
    assert_eq!(progress.completed.len(), 2);
    let auditor = cap(ADMIN, &["read"]);
    assert_eq!(
        f.book
            .completed_close_statements("package", IssuedTo::Auditor, None, &auditor)
            .unwrap()
            .unwrap_err()
            .code,
        code::PLAN_INVALIDATED,
    );
    assert!(
        matches!(progress.stop, Some(CloseRunStop::TransitionRequired { task, .. }) if task == "finish")
    );

    let plan = f
        .book
        .plan_close_task_transition(
            "package",
            "finish",
            &closer(),
            1,
            b"finish-statement-package",
            "Close under the two issued statements",
        )
        .unwrap()
        .unwrap();
    let remaining = f
        .book
        .certify_close_run_rehearsal(CLOSER, &producer, "package")
        .unwrap()
        .unwrap();
    f.book
        .retain_close_run_rehearsal(CLOSER, &producer, &remaining.certificate)
        .unwrap()
        .unwrap();
    let finished = f
        .book
        .execute_reviewed_close_run(
            "package",
            closer(),
            "Complete the statement package",
            &remaining.certificate,
            Some(CloseRunTransition::Reviewed {
                task: "finish".into(),
                plan: Box::new(plan),
                approvals: Vec::new(),
            }),
        )
        .unwrap()
        .unwrap();
    assert!(finished.run.complete);
    assert!(finished.stop.is_none());
    assert_eq!(finished.completed.len(), 1);
    assert_eq!(finished.completed[0].task, "finish");
    let period = f
        .book
        .periods(&fa_policy::Capability::embedded(fgdb_types::VId(1), &["read"]).unwrap())
        .unwrap()
        .unwrap()
        .into_iter()
        .find(|p| p.code == PERIOD)
        .unwrap();
    assert_eq!(period.state, fa_time::PeriodState::Closed);
    let package = f
        .book
        .completed_close_statements("package", IssuedTo::Auditor, None, &auditor)
        .unwrap()
        .unwrap();
    assert_eq!(package.run.reviews.len(), 2);
    assert_eq!(
        package.run.reviews[0].certificate,
        *review.certificate.digest()
    );
    assert_eq!(
        package.run.reviews[1].certificate,
        *remaining.certificate.digest()
    );
    assert_eq!(
        package.completed_at,
        finished.completed[0].receipt.recorded_at
    );
    let ordinals: Vec<_> = package
        .statements
        .iter()
        .zip([balance_certificate, income_certificate])
        .map(|(member, original)| {
            let checkpoint = &member.checkpoint;
            assert_eq!(checkpoint.known_at(), package.completed_at);
            assert_eq!(member.report.canonical_bytes().unwrap(), original.output);
            assert_eq!(member.output_digest, original.output_digest);
            let record = checkpoint.issuance();
            assert_eq!(record.issuance.certificate, original.digest);
            let task = package
                .run
                .tasks
                .iter()
                .find(|task| task.id == record.issuance.definition_name)
                .unwrap();
            assert_eq!(
                task.completion.as_ref().unwrap().effect,
                record.control_entry
            );
            record.issuance.ordinal
        })
        .collect();
    assert_eq!(ordinals, [3, 4]);
    let immutable = package.digest;
    for (audience, expected) in [(IssuedTo::Board, immutable), (IssuedTo::Auditor, [0; 32])] {
        assert_eq!(
            f.book
                .completed_close_statements("package", audience, Some(&expected), &auditor)
                .unwrap()
                .unwrap_err()
                .code,
            code::PLAN_INVALIDATED,
        );
    }
    assert_eq!(book_head(&f.book), package.completed_at);

    // A genuine later monetary contribution invalidates a HEAD checkpoint;
    // replaying the delivered package still selects its terminal prefix.
    f.book
        .transition_period(
            "FY2026-P02",
            PeriodTransition::Open,
            ADMIN,
            1,
            b"open-next-month",
            &cap(ADMIN, &["close"]),
        )
        .unwrap()
        .unwrap();
    let mut later = source_proposal(&mut f, b"later-february", "6000", "1000", 500);
    later.effective_date = DateDay::from_ymd(2026, 2, 15).unwrap();
    f.book
        .post(PostRequest {
            proposal: later,
            approvals: Vec::new(),
            capability: cap(ADMIN, &["read", "post"]),
            plan_certificate: None,
        })
        .unwrap()
        .unwrap();
    assert!(
        f.book
            .verify_statement_issuance_checkpoint(PERIOD, 3, None, &auditor)
            .unwrap()
            .is_err()
    );
    assert_eq!(
        f.book
            .completed_close_statements("package", IssuedTo::Auditor, Some(&immutable), &auditor)
            .unwrap()
            .unwrap(),
        package,
    );
}

#[test]
fn lost_statement_close_open_returns_its_original_receipt_after_source_drift() {
    let mut f = Fixture::new(213);
    issue(&mut f);
    issue_for(
        &mut f,
        "balance-sheet",
        IssuedTo::Auditor,
        Vec::new(),
        b"auditor-balance-sheet",
    );
    let start = |f: &mut Fixture, name: &str, description: &str| {
        f.book.start_statement_package_close(
            closer(),
            name,
            PERIOD,
            IssuedTo::Auditor,
            PeriodTransition::Close,
            description,
        )
    };
    let original = start(&mut f, "package", "auditor checklist")
        .unwrap()
        .unwrap();
    let definition = fa_journal::CloseRunDefinition {
        name: "one-issuance".into(),
        period: PERIOD.into(),
        tasks: vec![fa_journal::CloseTaskDefinition {
            id: "statement".into(),
            depends_on: Vec::new(),
            action: fa_journal::CloseTaskAction::RequireCurrentStatementIssuance { ordinal: 1 },
        }],
    };
    let explicit = f
        .book
        .create_close_run(&definition, &closer(), "one original issuance")
        .unwrap()
        .unwrap();

    post(&mut f, b"late-expense", "6000", "1000", 900);
    let after_post = book_head(&f.book);
    assert_eq!(
        start(&mut f, "package", "auditor checklist")
            .unwrap()
            .unwrap(),
        original
    );
    assert_eq!(
        f.book
            .create_close_run(&definition, &closer(), "one original issuance")
            .unwrap()
            .unwrap(),
        explicit
    );
    assert_eq!(
        start(&mut f, "package", "changed opening description")
            .unwrap()
            .unwrap_err()
            .code,
        code::IDEMPOTENCY_CONFLICT
    );
    assert_eq!(
        start(&mut f, "new-package", "auditor checklist")
            .unwrap()
            .unwrap_err()
            .code,
        code::PLAN_INVALIDATED
    );
    assert!(
        f.book
            .close_run_rehearsal(CLOSER, &closer(), "package")
            .unwrap()
            .is_err(),
        "old evidence cannot authorize a new close effect"
    );
    assert_eq!(book_head(&f.book), after_post);
}

#[test]
fn statement_package_refuses_mismatched_comparative_columns_without_opening_a_run() {
    let mut f = Fixture::new(212);
    issue(&mut f);
    issue_for(
        &mut f,
        "balance-sheet",
        IssuedTo::Auditor,
        vec!["FY2026-P02".into()],
        b"compare-bs",
    );
    let before = book_head(&f.book);
    let refused = f
        .book
        .start_statement_package_close(
            closer(),
            "package",
            PERIOD,
            IssuedTo::Auditor,
            PeriodTransition::Close,
            "Auditor statements",
        )
        .unwrap()
        .unwrap_err();
    assert_eq!(refused.code, code::NOT_REPORTED_IN);
    assert!(refused.message.contains("comparative"));
    assert_eq!(book_head(&f.book), before);
}

fn tasks(terminal: bool) -> Vec<ReviewedCloseTask> {
    let mut tasks = vec![task(
        "statement",
        &[],
        ReviewedCloseAction::RequireCurrentStatementIssuance { ordinal: 1 },
    )];
    if terminal {
        tasks.push(task(
            "finish",
            &["statement"],
            ReviewedCloseAction::PeriodTransition(PeriodTransition::Close),
        ));
    }
    tasks
}

fn cash_net(book: &Book) -> i128 {
    book.trial_balance(&cap(CLOSER, &["read"]), &[PERIOD.into()])
        .unwrap()
        .unwrap()
        .rows
        .iter()
        .filter(|row| row.code == "1000")
        .map(|row| row.debits - row.credits)
        .sum()
}

#[test]
fn issued_statement_close_requires_retained_review_and_resumes_after_reopen() {
    let nonce = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let directory =
        std::env::temp_dir().join(format!("fa-close-issued-{}-{nonce}", std::process::id()));
    std::fs::create_dir(&directory).unwrap();
    let seed = 231;
    let mut f = Fixture::at(seed, Some(&directory));
    post(&mut f, b"statement-source", "6000", "1000", 1_000);
    let (issuance, report_certificate, statement) = issue(&mut f);
    f.start("issued", tasks(true));
    let producer = cap(CLOSER, &["read", "produce"]);
    let basis = f
        .book
        .verify_statement_issuance_checkpoint(PERIOD, 1, None, &closer())
        .unwrap()
        .unwrap();
    assert_eq!(basis.issuance(), &issuance);
    let before = book_head(&f.book);
    assert_eq!(
        f.book
            .execute_close_task(
                "issued",
                "statement",
                closer(),
                "A real issuance alone is not a combined review",
                None,
                Vec::new(),
            )
            .unwrap()
            .unwrap_err()
            .code,
        code::PLAN_INVALIDATED
    );
    assert_eq!(book_head(&f.book), before);

    let original = f
        .book
        .certify_close_run_rehearsal(CLOSER, &producer, "issued")
        .unwrap()
        .unwrap();
    assert_eq!(book_head(&f.book), before, "rehearsal must publish nothing");
    let checked = original
        .report
        .tasks
        .iter()
        .find(|task| task.id == "statement")
        .unwrap();
    let CloseTaskRehearsalOutcome::CurrentStatementIssuance {
        ordinal,
        checked_at,
        issuance: recorded_issuance,
        certificate_digest,
        certified_at,
        source_digest,
    } = &checked.outcome
    else {
        panic!("real retained statement prerequisite");
    };
    assert_eq!(*ordinal, 1);
    assert_eq!(*checked_at, basis.known_at());
    assert_eq!(*recorded_issuance, issuance.vid);
    assert_eq!(*certificate_digest, issuance.issuance.certificate);
    assert_eq!(*certified_at, issuance.issuance.certified_at);
    assert_eq!(source_digest, basis.source_digest());
    assert_eq!(
        CloseRunRehearsalCertificate::decode(&original.certificate.canonical_bytes().unwrap())
            .unwrap(),
        original.certificate,
    );
    let unretained = f
        .book
        .execute_reviewed_close_task(
            "issued",
            "statement",
            closer(),
            "Unretained review",
            &original.certificate,
            None,
            Vec::new(),
        )
        .unwrap()
        .unwrap_err();
    assert_eq!(unretained.code, CERTIFICATE_INVALID);
    assert_eq!(unretained.exit, fa_journal::exit::VERIFICATION);
    assert!(
        unretained.message.contains("is not retained in this book"),
        "{unretained:?}"
    );
    assert_eq!(book_head(&f.book), before);

    f.book
        .retain_close_run_rehearsal(CLOSER, &producer, &original.certificate)
        .unwrap()
        .unwrap();
    let retained_at = book_head(&f.book);
    let completed = f
        .book
        .execute_reviewed_close_task(
            "issued",
            "statement",
            closer(),
            "Authenticate the issued statement",
            &original.certificate,
            None,
            Vec::new(),
        )
        .unwrap()
        .unwrap();
    assert_eq!(book_head(&f.book).0, retained_at.0 + 1);
    assert_eq!(completed.receipt.effect, issuance.control_entry);
    assert!(!completed.run.complete);
    let plan = f
        .book
        .plan_close_task_transition(
            "issued",
            "finish",
            &closer(),
            1,
            b"issued-final-close",
            "Close after issued statement",
        )
        .unwrap()
        .unwrap();
    let current = f
        .book
        .certify_close_run_rehearsal(CLOSER, &producer, "issued")
        .unwrap()
        .unwrap();
    f.book
        .retain_close_run_rehearsal(CLOSER, &producer, &current.certificate)
        .unwrap()
        .unwrap();
    let reopen_at = book_head(&f.book);
    drop(f);

    let mut book = Book::open_dir(
        &directory,
        BookKeys::for_development(seed),
        Entropy::deterministic(232),
    )
    .unwrap();
    assert_eq!(book_head(&book), reopen_at);
    let status = book
        .close_run_status("issued", &closer())
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(
        status
            .tasks
            .iter()
            .find(|task| task.id == "statement")
            .unwrap()
            .completion
            .as_ref(),
        Some(&completed.receipt),
    );
    let finished = book
        .execute_reviewed_close_run(
            "issued",
            closer(),
            "Finish the reviewed issued-statement close",
            &current.certificate,
            Some(CloseRunTransition::Reviewed {
                task: "finish".into(),
                plan: Box::new(plan),
                approvals: Vec::new(),
            }),
        )
        .unwrap()
        .unwrap();
    assert!(finished.run.complete);
    assert!(finished.stop.is_none());
    assert_eq!(finished.completed.len(), 1);
    assert_eq!(finished.completed[0].task, "finish");
    assert_eq!(
        book.verify_statement_issuance_checkpoint(PERIOD, 1, Some(basis.known_at()), &closer())
            .unwrap()
            .unwrap(),
        basis,
    );
    assert_eq!(
        book.replay_report(&producer, &report_certificate)
            .unwrap()
            .unwrap(),
        ReportOutput::Statement(Box::new(statement)),
    );
    assert_eq!(
        book.replay_close_run_rehearsal(CLOSER, &producer, &original.certificate)
            .unwrap()
            .unwrap(),
        original.report,
    );
    let complete_at = book_head(&book);
    let retry = book
        .execute_close_run("issued", closer(), "Already complete", None)
        .unwrap()
        .unwrap();
    assert!(retry.run.complete);
    assert!(retry.completed.is_empty());
    assert_eq!(book_head(&book), complete_at);
}

#[test]
fn zero_net_activity_invalidates_issued_statement_and_a_prepared_terminal_transition() {
    let mut f = Fixture::new(233);
    post(&mut f, b"statement-source", "6000", "1000", 1_000);
    issue(&mut f);
    f.start("issued", tasks(true));
    let producer = cap(CLOSER, &["read", "produce"]);
    let original = f
        .book
        .certify_close_run_rehearsal(CLOSER, &producer, "issued")
        .unwrap()
        .unwrap();
    f.book
        .retain_close_run_rehearsal(CLOSER, &producer, &original.certificate)
        .unwrap()
        .unwrap();
    let completed = f
        .book
        .execute_reviewed_close_task(
            "issued",
            "statement",
            closer(),
            "Original current issuance",
            &original.certificate,
            None,
            Vec::new(),
        )
        .unwrap()
        .unwrap();
    let plan = f
        .book
        .plan_close_task_transition(
            "issued",
            "finish",
            &closer(),
            1,
            b"before-zero-net",
            "Close original source",
        )
        .unwrap()
        .unwrap();
    let current = f
        .book
        .certify_close_run_rehearsal(CLOSER, &producer, "issued")
        .unwrap()
        .unwrap();
    f.book
        .retain_close_run_rehearsal(CLOSER, &producer, &current.certificate)
        .unwrap()
        .unwrap();
    let basis = f
        .book
        .verify_statement_issuance_checkpoint(PERIOD, 1, None, &closer())
        .unwrap()
        .unwrap();
    let net = cash_net(&f.book);
    post(&mut f, b"zero-net-new-contribution", "1000", "1000", 100);
    assert_eq!(
        cash_net(&f.book),
        net,
        "the monetary source changed even though the balance did not"
    );
    let before = book_head(&f.book);

    assert_eq!(
        f.book
            .verify_statement_issuance_checkpoint(PERIOD, 1, None, &closer())
            .unwrap()
            .unwrap_err()
            .code,
        code::PLAN_INVALIDATED
    );
    assert_eq!(
        f.book
            .verify_statement_issuance_checkpoint(PERIOD, 1, Some(basis.known_at()), &closer())
            .unwrap()
            .unwrap(),
        basis,
    );
    let auditor = cap(CLOSER, &["read"]).known_at_most(basis.known_at());
    assert_eq!(
        f.book
            .verify_statement_issuance_checkpoint(PERIOD, 1, Some(basis.known_at()), &auditor)
            .unwrap()
            .unwrap(),
        basis,
    );
    for (selection, capability) in [
        (Some(before), auditor),
        (None, cap(CLOSER, &["read"]).known_at_most(before)),
    ] {
        let refusal = f
            .book
            .verify_statement_issuance_checkpoint(PERIOD, 1, selection, &capability)
            .unwrap()
            .unwrap_err();
        assert_eq!(refusal.code, code::CAPABILITY);
    }
    assert_eq!(book_head(&f.book), before);
    assert!(
        f.book
            .certify_close_run_rehearsal(CLOSER, &producer, "issued")
            .unwrap()
            .is_err()
    );
    assert_eq!(
        f.book
            .execute_reviewed_close_task(
                "issued",
                "finish",
                closer(),
                "Cannot close changed source",
                &current.certificate,
                Some(plan),
                Vec::new(),
            )
            .unwrap()
            .unwrap_err()
            .code,
        code::PLAN_INVALIDATED
    );
    let status = f
        .book
        .close_run_status("issued", &closer())
        .unwrap()
        .unwrap()
        .unwrap();
    let opening_retry = |book: &mut Book, name, description| {
        book.start_close_run(closer(), name, PERIOD, tasks(true), description)
            .unwrap()
    };
    assert_eq!(
        opening_retry(&mut f.book, "issued", "Reviewed January close").unwrap(),
        status,
    );
    assert_eq!(
        opening_retry(&mut f.book, "issued", "Different opening description")
            .unwrap_err()
            .code,
        code::IDEMPOTENCY_CONFLICT,
    );
    assert_eq!(
        opening_retry(&mut f.book, "new-run", "Reviewed January close")
            .unwrap_err()
            .code,
        code::PLAN_INVALIDATED,
    );
    assert_eq!(book_head(&f.book), before);
    assert!(!status.complete);
    assert_eq!(
        status
            .tasks
            .iter()
            .find(|task| task.id == "statement")
            .unwrap()
            .completion
            .as_ref(),
        Some(&completed.receipt),
    );
    assert!(
        status
            .tasks
            .iter()
            .find(|task| task.id == "finish")
            .unwrap()
            .completion
            .is_none()
    );
    assert_eq!(
        f.book
            .replay_close_run_rehearsal(CLOSER, &producer, &original.certificate)
            .unwrap()
            .unwrap(),
        original.report,
    );
    assert_eq!(
        book_head(&f.book),
        before,
        "no refusal or historical replay may publish"
    );
}

#[test]
fn fully_completed_issuance_task_remains_rehearsable_after_later_monetary_activity() {
    let mut f = Fixture::new(234);
    post(&mut f, b"statement-source", "6000", "1000", 1_000);
    let (issuance, certificate, statement) = issue(&mut f);
    f.start("receipt", tasks(false));
    let producer = cap(CLOSER, &["read", "produce"]);
    let original = f
        .book
        .certify_close_run_rehearsal(CLOSER, &producer, "receipt")
        .unwrap()
        .unwrap();
    f.book
        .retain_close_run_rehearsal(CLOSER, &producer, &original.certificate)
        .unwrap()
        .unwrap();
    let completed = f
        .book
        .execute_reviewed_close_task(
            "receipt",
            "statement",
            closer(),
            "Record the original issuance prerequisite",
            &original.certificate,
            None,
            Vec::new(),
        )
        .unwrap()
        .unwrap();
    assert!(completed.run.complete);
    assert_eq!(completed.receipt.effect, issuance.control_entry);
    post(&mut f, b"later-expense", "6000", "1000", 250);
    let before = book_head(&f.book);
    assert_eq!(
        f.book
            .verify_statement_issuance_checkpoint(PERIOD, 1, None, &closer())
            .unwrap()
            .unwrap_err()
            .code,
        code::PLAN_INVALIDATED
    );

    let now = f
        .book
        .certify_close_run_rehearsal(CLOSER, &producer, "receipt")
        .unwrap()
        .unwrap();
    assert!(now.report.complete_on_trunk);
    assert_eq!(now.report.tasks.len(), 1);
    assert!(now.report.tasks.iter().all(|task| matches!(
        &task.outcome,
        CloseTaskRehearsalOutcome::AlreadyCompleted(receipt) if receipt == &completed.receipt
    )));
    assert_eq!(
        f.book
            .replay_close_run_rehearsal(CLOSER, &producer, &original.certificate)
            .unwrap()
            .unwrap(),
        original.report,
    );
    assert_eq!(
        f.book
            .replay_close_run_rehearsal(CLOSER, &producer, &now.certificate)
            .unwrap()
            .unwrap(),
        now.report,
    );
    assert_eq!(
        f.book
            .replay_report(&producer, &certificate)
            .unwrap()
            .unwrap(),
        ReportOutput::Statement(Box::new(statement)),
    );
    let retry = f
        .book
        .execute_reviewed_close_task(
            "receipt",
            "statement",
            closer(),
            "Retry authentic original completion",
            &original.certificate,
            None,
            Vec::new(),
        )
        .unwrap()
        .unwrap();
    assert!(retry.already_recorded);
    assert_eq!(retry.receipt, completed.receipt);
    assert_eq!(book_head(&f.book), before);
}

#[test]
fn issued_statement_close_stays_current_after_controller_capability_rotation() {
    let mut f = Fixture::new(237);
    post(&mut f, b"statement-source", "6000", "1000", 1_000);
    let (issuance, _, _) = issue(&mut f);
    let original = f
        .book
        .verify_statement_issuance_checkpoint(PERIOD, 1, None, &closer())
        .unwrap()
        .unwrap();
    let controller = |key| {
        Capability::new(CLOSER, Profile::Human, &[Op::Read, Op::Close], ADMIN)
            .unwrap()
            .holder_bound(fa_policy::possession_digest(&[key; 32]))
    };
    let first = controller(1);
    let successor = controller(2);
    let steward = cap(ADMIN, &["read", "close", "issue_capability"]);
    f.book
        .issue_capability(
            steward.clone(),
            first.clone(),
            day(),
            b"first-controller-grant",
            "Grant authority to the first close controller",
        )
        .unwrap()
        .unwrap();
    let first_check = f
        .book
        .verify_statement_issuance_checkpoint(PERIOD, 1, None, &first)
        .unwrap()
        .unwrap();
    assert_eq!(first_check.source_digest(), original.source_digest());
    f.book
        .revoke_capability(
            steward.clone(),
            first.commitment().unwrap(),
            day(),
            b"revoke-first-controller",
            "Retire authority of the first close controller",
        )
        .unwrap()
        .unwrap();
    f.book
        .issue_capability(
            steward,
            successor.clone(),
            day(),
            b"successor-controller-grant",
            "Grant authority to the successor close controller",
        )
        .unwrap()
        .unwrap();
    let known_at = book_head(&f.book);
    let revoked = f
        .book
        .verify_statement_issuance_checkpoint(PERIOD, 1, Some(first_check.known_at()), &first)
        .unwrap()
        .unwrap_err();
    assert_eq!(revoked.code, fa_policy::denial::code::REVOKED);
    let current = f
        .book
        .verify_statement_issuance_checkpoint(PERIOD, 1, None, &successor)
        .unwrap()
        .unwrap();
    assert_eq!(current.known_at(), known_at);
    assert_eq!(current.issuance(), &issuance);
    assert_eq!(current.source_digest(), original.source_digest());

    let opened = f
        .book
        .start_close_run(
            successor.clone(),
            "authority-rotation",
            PERIOD,
            tasks(false),
            "Close after rotating controller authority",
        )
        .unwrap()
        .unwrap();
    assert_eq!(opened.opened_at.0, known_at.0 + 1);
    let rehearsal = f
        .book
        .close_run_rehearsal(CLOSER, &successor, "authority-rotation")
        .unwrap()
        .unwrap();
    assert!(matches!(
        &rehearsal.tasks[0].outcome,
        CloseTaskRehearsalOutcome::CurrentStatementIssuance {
            issuance: vid,
            source_digest,
            ..
        } if *vid == issuance.vid && source_digest == original.source_digest()
    ));
    assert_eq!(book_head(&f.book), opened.opened_at);
}

#[test]
fn issued_statement_close_stays_current_after_approver_key_rotation() {
    let mut f = Fixture::new(238);
    post(&mut f, b"signed-statement-source", "6000", "1000", 1_000);
    let first_seed = [72; 32];
    let first_key = fa::SigningKey::from_seed(&first_seed);
    let next_key = fa::SigningKey::from_seed(&[73; 32]);
    let approver = cap(CLOSER, &["approve"]);
    f.book
        .register_principal_key(
            approver.clone(),
            &first_key,
            None,
            day(),
            b"first-statement-signing-key",
            "Register the statement approver's signing key",
        )
        .unwrap()
        .unwrap();
    f.book
        .sign_with_principal_key(fa::SigningKey::from_seed(&first_seed));
    let (issuance, _, _) = issue_approved(
        &mut f,
        "income-statement",
        IssuedTo::Auditor,
        Vec::new(),
        b"issued-statement-auditor",
        |book, digest| book.approve(cap(CLOSER, &["approve"]), digest),
    );
    let original = f
        .book
        .verify_statement_issuance_checkpoint(PERIOD, 1, None, &closer())
        .unwrap()
        .unwrap();

    let rotation = f
        .book
        .register_principal_key(
            approver.clone(),
            &next_key,
            Some(&first_key),
            day(),
            b"rotate-statement-signing-key",
            "Rotate the statement approver's signing key",
        )
        .unwrap()
        .unwrap();
    let retirement = f
        .book
        .retire_principal_key(
            approver,
            &next_key,
            day(),
            b"retire-statement-signing-key",
            "Retire the approver's second signing key",
        )
        .unwrap()
        .unwrap();
    for (selector, expected) in [
        (Some(rotation.recorded_at), rotation.recorded_at),
        (None, retirement.recorded_at),
    ] {
        let checkpoint = f
            .book
            .verify_statement_issuance_checkpoint(PERIOD, 1, selector, &closer())
            .unwrap()
            .unwrap();
        assert_eq!(checkpoint.known_at(), expected);
        assert_eq!(checkpoint.issuance(), &issuance);
        assert_eq!(checkpoint.source_digest(), original.source_digest());
    }

    f.start("approver-key-rotation", tasks(false));
    let opened_at = book_head(&f.book);
    let rehearsal = f
        .book
        .close_run_rehearsal(CLOSER, &closer(), "approver-key-rotation")
        .unwrap()
        .unwrap();
    assert!(matches!(
        &rehearsal.tasks[0].outcome,
        CloseTaskRehearsalOutcome::CurrentStatementIssuance {
            issuance: vid,
            source_digest,
            ..
        } if *vid == issuance.vid && source_digest == original.source_digest()
    ));
    assert_eq!(book_head(&f.book), opened_at);
}

#[test]
fn unposted_recurring_lifecycle_keeps_an_issued_close_statement_current() {
    let mut f = Fixture::with_time_zone(239, None, Some(fa_journal::TimeZonePolicy::Utc));
    post(&mut f, b"january-expense", "6000", "1000", 1_000);
    let (issuance, _, _) = issue(&mut f);
    let original = f
        .book
        .verify_statement_issuance_checkpoint(PERIOD, 1, None, &closer())
        .unwrap()
        .unwrap();
    let cash = cash_net(&f.book);

    let mut template = source_proposal(&mut f, b"future-rent-template", "6000", "1000", 500);
    template.effective_date = DateDay::from_ymd(2026, 2, 15).unwrap();
    let scheduler = cap(ADMIN, &["read", "post"]);
    let plan = f
        .book
        .plan_recurring(
            &scheduler,
            fa::RecurringSpec {
                name: "future-rent".into(),
                template,
                every_months: 1,
                month_end: fa_time::MonthEndPolicy::ClampToMonthEnd,
                end: Some(DateDay::from_ymd(2026, 3, 15).unwrap()),
            },
        )
        .unwrap()
        .unwrap();
    let approval = f
        .book
        .approve_with_key(cap(CLOSER, &["approve"]), plan.proposal_digest().unwrap())
        .unwrap()
        .unwrap()
        .approval();
    let created = f
        .book
        .create_recurring(&scheduler, plan, vec![approval])
        .unwrap()
        .unwrap();
    let cancelled = f
        .book
        .cancel_recurring(&scheduler, "future-rent", "Future lease no longer needed")
        .unwrap()
        .unwrap();
    assert_eq!(created.schedule, cancelled.schedule);
    assert!(created.recorded_at < cancelled.recorded_at);
    for (selector, expected) in [
        (Some(created.recorded_at), created.recorded_at),
        (None, cancelled.recorded_at),
    ] {
        let checkpoint = f
            .book
            .verify_statement_issuance_checkpoint(PERIOD, 1, selector, &closer())
            .unwrap()
            .unwrap();
        assert_eq!(checkpoint.known_at(), expected);
        assert_eq!(checkpoint.issuance(), &issuance);
        assert_eq!(checkpoint.source_digest(), original.source_digest());
    }
    assert_eq!(cash_net(&f.book), cash);

    f.start("future-rent-cancelled", tasks(false));
    let opened_at = book_head(&f.book);
    let rehearsal = f
        .book
        .close_run_rehearsal(CLOSER, &closer(), "future-rent-cancelled")
        .unwrap()
        .unwrap();
    assert!(matches!(
        &rehearsal.tasks[0].outcome,
        CloseTaskRehearsalOutcome::CurrentStatementIssuance {
            issuance: vid,
            source_digest,
            ..
        } if *vid == issuance.vid && source_digest == original.source_digest()
    ));
    assert_eq!(book_head(&f.book), opened_at);
}

#[test]
fn combined_rehearsal_rejects_an_issuance_invalidated_by_a_hypothetical_draft() {
    let mut f = Fixture::new(235);
    post(&mut f, b"statement-source", "6000", "1000", 1_000);
    let draft = f.review("unposted-expense", PLANNER, 250);
    issue(&mut f);
    f.start(
        "combined",
        vec![
            task("post", &[], draft),
            task(
                "statement",
                &["post"],
                ReviewedCloseAction::RequireCurrentStatementIssuance { ordinal: 1 },
            ),
            task(
                "finish",
                &["statement"],
                ReviewedCloseAction::PeriodTransition(PeriodTransition::Close),
            ),
        ],
    );
    f.book
        .verify_statement_issuance_checkpoint(PERIOD, 1, None, &closer())
        .unwrap()
        .unwrap();
    let before = book_head(&f.book);
    let producer = cap(CLOSER, &["read", "produce"]);
    let balance = f
        .book
        .trial_balance(&producer, &[PERIOD.into()])
        .unwrap()
        .unwrap();
    let refusal = f
        .book
        .certify_close_run_rehearsal(CLOSER, &producer, "combined")
        .unwrap()
        .unwrap_err();
    assert!(refusal.message.contains("statement"), "{refusal:?}");
    assert_eq!(book_head(&f.book), before);
    assert_eq!(
        f.book
            .trial_balance(&producer, &[PERIOD.into()])
            .unwrap()
            .unwrap(),
        balance
    );
    let status = f
        .book
        .close_run_status("combined", &closer())
        .unwrap()
        .unwrap()
        .unwrap();
    assert!(status.tasks.iter().all(|task| task.completion.is_none()));
    assert!(status.reviews.is_empty());
    assert_eq!(
        f.book
            .draft(
                &fa_policy::Capability::embedded(fgdb_types::VId(1), &["read"]).unwrap(),
                "unposted-expense",
            )
            .unwrap()
            .unwrap()
            .unwrap()
            .state,
        fa_journal::DraftState::Open
    );
}
