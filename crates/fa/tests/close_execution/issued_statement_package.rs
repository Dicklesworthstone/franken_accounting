//! A company close cannot omit an active approved layout from an explicitly
//! complete statement package. These are real dual-control activations,
//! certified reports, issuances and native close receipts.

use super::*;
use fa::{CustomStatementDefinition, CustomStatementSelection};

fn activate(
    f: &mut Fixture,
    name: &str,
    version: u32,
    effective: DateDay,
) -> CustomStatementSelection {
    let mut definition = CustomStatementDefinition::from_builtin(
        &StatementDefinition::embedded("income-statement").unwrap(),
    );
    definition.name = name.into();
    definition.title = format!("{name} version {version}");
    definition.version = version;
    let capability = cap(ADMIN, &["rule_change"]);
    let plan = f
        .book
        .plan_statement_definition(
            &capability,
            definition,
            effective,
            format!("activate-{name}-{version}").as_bytes(),
        )
        .unwrap()
        .unwrap();
    let digest = plan.proposal_digest().unwrap();
    let approvals = [PLANNER, OTHER_PLANNER]
        .into_iter()
        .map(|principal| {
            f.book
                .approve(cap(principal, &["approve"]), digest)
                .unwrap()
                .unwrap()
                .approval()
        })
        .collect();
    let activated = f
        .book
        .activate_statement_definition(&capability, plan, approvals)
        .unwrap()
        .unwrap();
    CustomStatementSelection {
        definition: activated.definition,
        activation: activated.activation,
        activated_at: activated.recorded_at,
        functional: false,
        periods: vec![PERIOD.into()],
        comparative: Vec::new(),
        presentation: None,
    }
}

fn issue_custom(
    f: &mut Fixture,
    selection: CustomStatementSelection,
    audience: IssuedTo,
    key: &[u8],
) -> IssuanceRecord {
    let capability = cap(ADMIN, &["read", "produce", "close"]);
    let certified = if selection.functional {
        f.book
            .certify_functional_custom_statement(&capability, selection, None)
    } else {
        f.book
            .certify_custom_statement(&capability, selection, None)
    }
    .unwrap()
    .unwrap();
    let retained = f
        .book
        .retain_certificate(ADMIN, &capability, &certified.certificate)
        .unwrap()
        .unwrap();
    let plan = f
        .book
        .plan_statement_issuance(
            &capability,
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
    let approval = f
        .book
        .approve(cap(CLOSER, &["approve"]), digest)
        .unwrap()
        .unwrap()
        .approval();
    f.book
        .issue_statements(&capability, plan, vec![approval])
        .unwrap()
        .unwrap()
        .record
}

fn issue_builtins(f: &mut Fixture) {
    for name in ["balance-sheet", "income-statement"] {
        issue_for(f, name, IssuedTo::Auditor, Vec::new(), name.as_bytes());
    }
}

fn start(f: &mut Fixture, name: &str) -> fa::Outcome<fa_journal::close_run::CloseRunView> {
    f.book
        .start_statement_package_close_with_active_definitions(
            closer(),
            name,
            PERIOD,
            IssuedTo::Auditor,
            PeriodTransition::Close,
            "All approved January layouts",
        )
}

#[test]
fn complete_package_requires_active_company_issuances_and_executes_their_checks() {
    let mut f = Fixture::new(213);
    let selection = activate(
        &mut f,
        "company-income",
        1,
        DateDay::from_ymd(2026, 1, 1).unwrap(),
    );
    activate(
        &mut f,
        "next-month-income",
        1,
        DateDay::from_ymd(2026, 2, 1).unwrap(),
    );
    post(&mut f, b"company-expense", "6000", "1000", 1_023);
    issue_builtins(&mut f);
    issue_custom(&mut f, selection.clone(), IssuedTo::Board, b"board-company");
    let before = f.book.head().unwrap();
    let refusal = f
        .book
        .start_statement_package_close_with_active_definitions(
            cap(CLOSER, &["close"]),
            "package",
            PERIOD,
            IssuedTo::Auditor,
            PeriodTransition::Close,
            "All approved January layouts",
        )
        .unwrap()
        .unwrap_err();
    assert_eq!(refusal.exit, fa_journal::exit::SAFETY);
    let refusal = start(&mut f, "package").unwrap().unwrap_err();
    assert_eq!(refusal.code, code::NOT_ISSUED_TO);
    assert!(refusal.message.contains("company-income"));
    assert_eq!(f.book.head().unwrap(), before);
    assert!(
        f.book
            .close_run_status("package", &closer())
            .unwrap()
            .unwrap()
            .is_none()
    );

    let issued = issue_custom(
        &mut f,
        selection.clone(),
        IssuedTo::Auditor,
        b"auditor-company",
    );
    let opened = start(&mut f, "package").unwrap().unwrap();
    assert_eq!(opened.body.tasks.len(), 4);
    let custom = opened
        .body
        .tasks
        .iter()
        .find(|task| task.id == "definition:company-income")
        .unwrap();
    assert_eq!(
        custom.action,
        fa_model::CloseTaskBodyAction::RequireCurrentStatementIssuance {
            ordinal: issued.issuance.ordinal,
        }
    );
    let finish = opened
        .body
        .tasks
        .iter()
        .find(|task| task.id == "finish")
        .unwrap();
    assert_eq!(
        finish.depends_on,
        [
            "balance-sheet",
            "definition:company-income",
            "income-statement"
        ]
    );
    assert!(
        opened
            .body
            .tasks
            .iter()
            .all(|task| !task.id.contains("next-month"))
    );

    let producer = cap(CLOSER, &["read", "produce"]);
    let reviewed = f
        .book
        .certify_close_run_rehearsal(CLOSER, &producer, "package")
        .unwrap()
        .unwrap();
    f.book
        .retain_close_run_rehearsal(CLOSER, &producer, &reviewed.certificate)
        .unwrap()
        .unwrap();
    let progress = f
        .book
        .execute_reviewed_close_run(
            "package",
            closer(),
            "Verify every required issued statement",
            &reviewed.certificate,
            None,
        )
        .unwrap()
        .unwrap();
    assert_eq!(progress.completed.len(), 3);
    assert!(
        matches!(progress.stop, Some(CloseRunStop::TransitionRequired { task, .. }) if task == "finish")
    );

    issue_custom(&mut f, selection, IssuedTo::Auditor, b"later-company");
    activate(
        &mut f,
        "later-added-layout",
        1,
        DateDay::from_ymd(2026, 1, 1).unwrap(),
    );
    let after = f.book.head().unwrap();
    assert_eq!(start(&mut f, "package").unwrap().unwrap().body, opened.body);
    assert_eq!(f.book.head().unwrap(), after);
    f.book
        .replay_close_run_rehearsal(CLOSER, &producer, &reviewed.certificate)
        .unwrap()
        .unwrap();
}

#[test]
fn complete_package_refuses_old_versions_mixed_columns_and_basis_without_publication() {
    let mut f = Fixture::new(214);
    let old = activate(
        &mut f,
        "company-income",
        1,
        DateDay::from_ymd(2026, 1, 1).unwrap(),
    );
    issue_custom(&mut f, old, IssuedTo::Auditor, b"old-company");
    let selected = activate(
        &mut f,
        "company-income",
        2,
        DateDay::from_ymd(2026, 1, 20).unwrap(),
    );
    issue_builtins(&mut f);
    let before = f.book.head().unwrap();
    assert_eq!(
        start(&mut f, "old-version").unwrap().unwrap_err().code,
        code::NOT_ISSUED_TO
    );
    assert_eq!(f.book.head().unwrap(), before);

    let mut different_columns = selected.clone();
    different_columns.comparative = vec!["FY2026-P02".into()];
    issue_custom(
        &mut f,
        different_columns,
        IssuedTo::Auditor,
        b"different-columns",
    );
    let before = f.book.head().unwrap();
    assert_eq!(
        start(&mut f, "different-columns")
            .unwrap()
            .unwrap_err()
            .code,
        code::NOT_REPORTED_IN
    );
    assert_eq!(f.book.head().unwrap(), before);

    let mut functional = selected.clone();
    functional.functional = true;
    issue_custom(&mut f, functional, IssuedTo::Auditor, b"different-basis");
    let before = f.book.head().unwrap();
    assert_eq!(
        start(&mut f, "different-basis").unwrap().unwrap_err().code,
        code::NOT_REPORTED_IN
    );
    assert_eq!(f.book.head().unwrap(), before);

    issue_custom(&mut f, selected, IssuedTo::Auditor, b"correct-company");
    let opened = start(&mut f, "correct").unwrap().unwrap();
    assert_eq!(opened.body.tasks.len(), 4);
    post(&mut f, b"late-expense", "6000", "1000", 100);
    post(&mut f, b"offsetting-expense", "1000", "6000", 100);
    let before = f.book.head().unwrap();
    assert_eq!(
        start(&mut f, "stale").unwrap().unwrap_err().code,
        code::PLAN_INVALIDATED
    );
    assert_eq!(f.book.head().unwrap(), before);
    assert_eq!(start(&mut f, "correct").unwrap().unwrap().body, opened.body);
    assert_eq!(f.book.head().unwrap(), before);
}

#[test]
fn complete_package_refuses_over_bound_definition_inventory_without_omitting_a_layout() {
    let mut f = Fixture::new(215);
    let maximum = fa_model::limits::MAX_CLOSE_RUN_TASKS;
    for n in 0..maximum - 2 {
        activate(
            &mut f,
            &format!("company-{n:03}"),
            1,
            DateDay::from_ymd(2026, 1, 1).unwrap(),
        );
    }
    let before = f.book.head().unwrap();
    let refusal = start(&mut f, "over-bound").unwrap().unwrap_err();
    assert!(
        refusal
            .message
            .contains(&format!("max_close_run_tasks={maximum}"))
    );
    assert!(refusal.message.contains(&format!("{} tasks", maximum + 1)));
    assert_eq!(f.book.head().unwrap(), before);
    assert!(
        f.book
            .close_run_status("over-bound", &closer())
            .unwrap()
            .unwrap()
            .is_none()
    );
}
