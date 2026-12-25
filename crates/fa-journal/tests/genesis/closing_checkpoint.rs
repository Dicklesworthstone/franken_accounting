//! A verified fiscal-year checkpoint is a native close task, not a mutable
//! green label. Terminal publication consumes the same authenticated basis.

use super::*;
use fa_journal::close_run::{
    CloseRunDefinition, CloseRunView, CloseTaskAction, CloseTaskDefinition, CloseTaskRecorded,
    CloseTaskRequest, close_run_status, create_close_run, execute_close_task,
    plan_close_task_transition,
};
use fa_journal::refusal::code;
use fgdb_types::CommitSeq;

fn authority() -> Capability {
    Capability::embedded(PRINCIPAL, &["read", "close"]).unwrap()
}

fn declaration(h: &Harness, name: &str) -> CloseRunDefinition {
    CloseRunDefinition {
        name: name.into(),
        period: h.march.clone(),
        tasks: vec![
            CloseTaskDefinition {
                id: "verify".into(),
                depends_on: Vec::new(),
                action: CloseTaskAction::VerifyYearEndClose { fiscal_year: 2026 },
            },
            CloseTaskDefinition {
                id: "finish".into(),
                depends_on: vec!["verify".into()],
                action: CloseTaskAction::PeriodTransition(PeriodTransition::Close),
            },
        ],
    }
}

fn start(h: &mut Harness, definition: &CloseRunDefinition) -> Result<CloseRunView, Refusal> {
    let ctx = h.ctx();
    let description = h.statement("Verified fiscal-year close graph", 131);
    h.runtime
        .block_on(create_close_run(
            &mut h.db,
            &ctx,
            &h.book,
            definition,
            &authority(),
            description,
        ))
        .unwrap()
}

fn task_request(h: &Harness) -> CloseTaskRequest {
    CloseTaskRequest {
        capability: authority(),
        description: h.statement("Execute verified close task", 132),
        transition_plan: None,
        approvals: Vec::new(),
        review: None,
    }
}

fn step(
    h: &mut Harness,
    name: &str,
    task: &str,
    request: CloseTaskRequest,
) -> Result<CloseTaskRecorded, Refusal> {
    let ctx = h.ctx();
    h.runtime
        .block_on(execute_close_task(
            &mut h.db, &ctx, &h.book, name, task, request,
        ))
        .unwrap()
}

fn status(h: &Harness, name: &str) -> CloseRunView {
    close_run_status(&h.db, &h.ctx(), &h.book, name, &authority())
        .unwrap()
        .unwrap()
        .unwrap()
}

fn plan(h: &Harness, name: &str) -> Result<TransitionPlan, Refusal> {
    plan_close_task_transition(
        &h.db,
        &h.ctx(),
        &h.book,
        name,
        "finish",
        &authority(),
        1,
        name.as_bytes(),
        h.statement("Reviewed terminal transition", 133),
    )
    .unwrap()
}

fn close(h: &mut Harness, key: &[u8]) -> EntryRef {
    let prepared = year_end_close_prepare(h);
    let proposal = year_end_close_proposal(h, &prepared, key);
    h.post(h.request(proposal, &["read", "post", "close"]))
        .unwrap()
        .entry_ref()
}

fn closed_fixture() -> Harness {
    let (mut h, _) = year_end_close_fixture();
    h.post(h.request(h.invoice(20_000, b"checkpoint-source"), &["post"]))
        .unwrap();
    close(&mut h, b"checkpoint-closing");
    h
}

#[test]
fn closing_checkpoint_requires_a_real_current_close_and_publishes_atomically() {
    let (mut h, _) = year_end_close_fixture();
    let definition = declaration(&h, "year-end");
    start(&mut h, &definition).unwrap();
    h.post(h.request(h.invoice(20_000, b"checkpoint-source"), &["post"]))
        .unwrap();
    let before = h.db.frontier().unwrap();
    let request = task_request(&h);
    assert!(step(&mut h, "year-end", "verify", request).is_err());
    assert_eq!(h.db.frontier().unwrap(), before);
    assert!(
        status(&h, "year-end")
            .tasks
            .iter()
            .all(|task| task.completion.is_none())
    );

    let closing = close(&mut h, b"checkpoint-closing");
    let before = h.db.frontier().unwrap();
    let verified = fa_journal::closing::verify_year_end_close_checkpoint(
        &h.db,
        &h.ctx(),
        &h.book,
        &authority(),
        2026,
        None,
    )
    .unwrap()
    .unwrap();
    assert_eq!(verified.latest_close().unwrap().entry_ref, closing);
    assert!(
        !year_end_close_verify(&h, None).residuals.is_empty(),
        "valid zero-valued cells remain useful public report rows"
    );
    let request = task_request(&h);
    let completed = step(&mut h, "year-end", "verify", request).unwrap();
    assert_eq!(completed.receipt.recorded_at, CommitSeq(before.0 + 1));
    assert_eq!(completed.receipt.effect, closing.vid);
    let (receipt, seq) = read_entry(&h.db, completed.receipt.record)
        .unwrap()
        .unwrap();
    assert_eq!(seq, completed.receipt.recorded_at);
    let Some(ControlPayload::LifecycleTransition { proof_refs, .. }) = receipt.proposal.control
    else {
        panic!("native completion lifecycle");
    };
    assert_eq!(
        proof_refs,
        vec![
            fa_model::TypedRef::Vertex(closing.vid),
            fa_model::TypedRef::Object(Oid(*verified.source_digest())),
        ]
    );
    let request = task_request(&h);
    assert_eq!(
        step(&mut h, "year-end", "verify", request).unwrap().receipt,
        completed.receipt
    );
    assert_eq!(h.db.frontier().unwrap(), completed.receipt.recorded_at);

    // Unrelated approval metadata advances history without changing the
    // fiscal-year basis. The terminal transaction still admits this receipt.
    h.approve_transition([135; 32]);
    let terminal = plan(&h, "year-end").unwrap();
    let mut request = task_request(&h);
    request.transition_plan = Some(terminal);
    let finished = step(&mut h, "year-end", "finish", request).unwrap();
    assert!(finished.run.complete);
    assert_eq!(
        PeriodRow::decode(
            &h.db
                .vertex(period_vid(&h.book.calendar.id, &h.march))
                .unwrap()
                .unwrap()
        )
        .unwrap()
        .state,
        PeriodState::Closed
    );

    // Later activity elsewhere in the same year does not erase the original
    // completed run or turn its authenticated verification receipt corrupt.
    let april = h.april.clone();
    h.transition(&april, PeriodTransition::Open, b"checkpoint-open-april")
        .unwrap();
    let mut late = h.invoice(500, b"checkpoint-later-april");
    late.effective_date = DateDay::from_ymd(2026, 4, 15).unwrap();
    h.post(h.request(late, &["post"])).unwrap();
    assert!(year_end_close_verify(&h, None).needs_reclose);
    assert!(status(&h, "year-end").complete);
    let before = h.db.frontier().unwrap();
    let request = task_request(&h);
    assert_eq!(
        step(&mut h, "year-end", "verify", request).unwrap().receipt,
        completed.receipt
    );
    assert_eq!(h.db.frontier().unwrap(), before);
}

/// An account opened with a balance limit, open the whole year.
fn limited_account(
    h: &mut Harness,
    code: &str,
    account_type: fa_model::AccountType,
    lower: Option<i128>,
    upper: Option<i128>,
    scope: LimitScope,
) -> VId {
    let ctx = h.ctx();
    let day = DateDay::from_ymd(2026, 1, 1).unwrap();
    let spec = AccountSpec {
        code: code.into(),
        name: format!("Limited {code}"),
        account_type: account_type.0,
        normal_balance: u8::from(account_type != fa_model::AccountType::EXPENSE),
        is_leaf: true,
        unit_policy: UnitPolicy::Single(h.usd),
        parent_code: None,
        limit: Some(BalanceLimit {
            lower,
            upper,
            scope,
        }),
    };
    let description = h.statement("Open a balance-limited account", 141);
    h.runtime
        .block_on(open_account(
            &mut h.db,
            &ctx,
            &h.book,
            &spec,
            day,
            None,
            PRINCIPAL,
            day,
            format!("open-limited-{code}").as_bytes(),
            description,
            &Capability::embedded(PRINCIPAL, &["schema_change", "read"]).unwrap(),
        ))
        .unwrap()
        .unwrap()
        .account_vid
}

fn spend(h: &mut Harness, account: VId, cents: i128, key: &[u8]) -> Result<Posted, Refusal> {
    let legs = vec![
        LegPayload::simple(Side::Debit, account, Amount::new(h.usd, cents)),
        LegPayload::simple(Side::Credit, h.cash, Amount::new(h.usd, cents)),
    ];
    h.post(h.request(h.proposal(legs, key, EntryClass::ORIGINAL), &["post"]))
}

fn limit_cell(h: &Harness, account: VId, period: Option<&str>) -> LimitCell {
    let vid = fa_journal::limit::cell_vid(account, period);
    let row = h.db.vertex(vid).unwrap().unwrap();
    LimitCell::decode_bound(&row, account, period).unwrap()
}

fn prepare_limited(h: &Harness) -> Result<fa_journal::closing::PreparedYearEndClose, Refusal> {
    fa_journal::closing::prepare_year_end_close(
        &h.db,
        &h.ctx(),
        &h.book,
        &Capability::embedded(PRINCIPAL, &["read", "post", "close"]).unwrap(),
        &fa_journal::closing::YearEndCloseRequest {
            fiscal_year: 2026,
            closing_period: "FY2026-CLOSE".into(),
        },
    )
    .unwrap()
}

/// A budget cap on travel and a covenant on retained earnings hold for the
/// close as for any entry (plan §5.5): it moves their cells, and they still
/// bind afterwards.
#[test]
fn balance_limited_accounts_close_and_their_limits_still_bind() {
    let (mut h, _) = year_end_close_fixture();
    let earnings = limited_account(
        &mut h,
        "3100",
        fa_model::AccountType::EQUITY,
        Some(0),
        None,
        LimitScope::Lifetime,
    );
    let travel = limited_account(
        &mut h,
        "6100",
        fa_model::AccountType::EXPENSE,
        None,
        Some(500),
        LimitScope::Period,
    );
    let routes = [
        (h.rent, earnings),
        (h.revenue, earnings),
        (travel, earnings),
    ]
    .into();
    year_end_close_routes(&mut h, routes, b"limited-routes");
    h.post(h.request(h.invoice(20_000, b"limited-sale"), &["post"]))
        .unwrap();
    spend(&mut h, travel, 300, b"limited-travel").unwrap();
    assert_eq!(
        spend(&mut h, travel, 201, b"over-budget").unwrap_err().code,
        code::AVAILABILITY_UPPER
    );

    close(&mut h, b"limited-close");
    let at = h.db.frontier().unwrap();
    assert_eq!(year_end_close_net(&h, travel, at), 0);
    assert_eq!(year_end_close_net(&h, earnings, at), -19_700);
    let march = h.march.clone();
    let moved = |cell: LimitCell| (cell.debits_posted, cell.credits_posted);
    assert_eq!(moved(limit_cell(&h, travel, Some(&march))), (300, 0));
    assert_eq!(
        moved(limit_cell(&h, travel, Some("FY2026-CLOSE"))),
        (0, 300)
    );
    // One equity leg for each nominal account: the travel out, the revenue in.
    assert_eq!(moved(limit_cell(&h, earnings, None)), (300, 20_000));
    assert!(year_end_close_verify(&h, None).is_green());

    // March still has 200 of its budget; earnings pay out what they hold.
    assert_eq!(
        spend(&mut h, travel, 201, b"still-over-budget")
            .unwrap_err()
            .code,
        code::AVAILABILITY_UPPER
    );
    assert_eq!(
        spend(&mut h, earnings, 19_701, b"dividend-over")
            .unwrap_err()
            .code,
        code::AVAILABILITY_LOWER
    );
    spend(&mut h, travel, 200, b"rest-of-budget").unwrap();
    assert!(year_end_close_verify(&h, None).needs_reclose);
    close(&mut h, b"limited-reclose");
    assert_eq!(moved(limit_cell(&h, earnings, None)), (500, 20_000));
    assert!(year_end_close_verify(&h, None).is_green());
}

/// The close moves the whole balance or nothing, so a limit it would break is
/// reported while it is prepared, before anyone signs. Checking an existing
/// year never depends on a limit.
#[test]
fn a_close_that_breaks_a_limit_is_refused_while_it_is_prepared() {
    // A loss against a covenant.
    let (mut h, _) = year_end_close_fixture();
    let earnings = limited_account(
        &mut h,
        "3100",
        fa_model::AccountType::EQUITY,
        Some(0),
        None,
        LimitScope::Lifetime,
    );
    let routes = [(h.rent, earnings), (h.revenue, earnings)].into();
    year_end_close_routes(&mut h, routes, b"covenant-routes");
    h.post(h.request(
        h.proposal(h.rent_legs(700), b"loss", EntryClass::ORIGINAL),
        &["post"],
    ))
    .unwrap();
    let before = h.db.frontier().unwrap();
    let refusal = prepare_limited(&h).unwrap_err();
    assert_eq!(refusal.code, code::AVAILABILITY_LOWER);
    assert!(
        refusal
            .message
            .starts_with("year-end close: account `3100`"),
        "{}",
        refusal.message
    );
    assert!(
        refusal.fix.contains("`fa chart limit clear 3100 "),
        "{}",
        refusal.fix
    );
    assert_eq!(h.db.frontier().unwrap(), before);
    assert!(year_end_close_verify(&h, None).needs_reclose);

    // Every month's floor holds, but the closing period gives up the year.
    let (mut h, equity) = year_end_close_fixture();
    let fees = limited_account(
        &mut h,
        "6200",
        fa_model::AccountType::EXPENSE,
        Some(0),
        None,
        LimitScope::Period,
    );
    let routes = [(h.rent, equity), (h.revenue, equity), (fees, equity)].into();
    year_end_close_routes(&mut h, routes, b"floor-routes");
    spend(&mut h, fees, 40, b"fees").unwrap();
    let refusal = prepare_limited(&h).unwrap_err();
    assert_eq!(refusal.code, code::AVAILABILITY_LOWER);
    assert!(
        refusal
            .message
            .starts_with("year-end close: account `6200` in period `FY2026-CLOSE`"),
        "{}",
        refusal.message
    );
}

/// A dormant company, or a first year with nothing but paid-in capital: the
/// close publishes no entry, so neither the verification nor the checklist may
/// ask for one. Activity that arrives later still makes the receipt stale.
#[test]
fn a_year_with_nothing_to_close_is_verified_without_a_closing_entry() {
    let (mut h, _) = year_end_close_fixture();
    assert!(year_end_close_prepare(&h).is_noop());
    let checked = year_end_close_verify(&h, None);
    assert!(checked.is_green() && !checked.needs_reclose);
    assert_eq!(
        (checked.latest_close, checked.nominal_zero_at_close),
        (None, None)
    );
    let definition = declaration(&h, "dormant");
    start(&mut h, &definition).unwrap();
    let request = task_request(&h);
    let completed = step(&mut h, "dormant", "verify", request).unwrap();
    assert_eq!(completed.receipt.effect, fa_journal::rows::book_root());

    let late = h
        .post(h.request(h.invoice(700, b"dormant-first-sale"), &["post"]))
        .unwrap();
    assert!(!year_end_close_verify(&h, None).is_green());
    assert_eq!(
        plan(&h, "dormant").unwrap_err().code,
        fa_journal::refusal::code::PLAN_INVALIDATED
    );
    let verified = status(&h, "dormant")
        .tasks
        .into_iter()
        .find(|task| task.id == "verify")
        .unwrap();
    assert_eq!(
        verified.completion.as_ref(),
        Some(&completed.receipt),
        "the receipt still reproduces at its own prefix"
    );

    // Reversed in full, the year has nothing to close once more.
    h.post(h.request(
        h.reversal_of_entry(late.entry_ref(), b"dormant-undo"),
        &["post"],
    ))
    .unwrap();
    assert!(year_end_close_prepare(&h).is_noop());
    let definition = declaration(&h, "dormant-again");
    start(&mut h, &definition).unwrap();
    let request = task_request(&h);
    step(&mut h, "dormant-again", "verify", request).unwrap();
    let mut request = task_request(&h);
    request.transition_plan = Some(plan(&h, "dormant-again").unwrap());
    assert!(
        step(&mut h, "dormant-again", "finish", request)
            .unwrap()
            .run
            .complete
    );
}

#[test]
fn closing_checkpoint_blocks_terminal_planning_and_publication_after_offsetting_sources() {
    for offset in [false, true] {
        let mut h = closed_fixture();
        let definition = declaration(&h, "stale");
        start(&mut h, &definition).unwrap();
        let request = task_request(&h);
        let original = step(&mut h, "stale", "verify", request).unwrap();
        let late = h
            .post(h.request(h.invoice(123, b"checkpoint-late"), &["post"]))
            .unwrap();
        if offset {
            h.post(h.request(
                h.reversal_of_entry(late.entry_ref(), b"checkpoint-offset"),
                &["post"],
            ))
            .unwrap();
        }
        let verification = year_end_close_verify(&h, None);
        assert!(verification.is_green(), "the original close remains valid");
        assert_eq!(verification.needs_reclose, !offset);
        let before = h.db.frontier().unwrap();
        assert_eq!(
            plan(&h, "stale").unwrap_err().code,
            fa_journal::refusal::code::PLAN_INVALIDATED
        );

        // A newly prepared ordinary native period plan is valid on this
        // changed source, but cannot bypass the close task's atomic check.
        let native_plan = fa_journal::period::plan_transition(
            &h.db,
            &h.book,
            &h.march,
            PeriodTransition::Close,
            PRINCIPAL,
            1,
            b"ordinary-native-close",
            h.statement("Current native period plan", 134),
        )
        .unwrap()
        .unwrap();
        let mut request = task_request(&h);
        request.transition_plan = Some(native_plan);
        let refusal = step(&mut h, "stale", "finish", request).unwrap_err();
        assert_eq!(refusal.code, fa_journal::refusal::code::PLAN_INVALIDATED);
        assert!(refusal.message.contains("stale completion"));
        assert_eq!(h.db.frontier().unwrap(), before);
        let view = status(&h, "stale");
        assert!(!view.complete);
        assert_eq!(
            view.tasks
                .iter()
                .find(|task| task.id == "verify")
                .unwrap()
                .completion
                .as_ref(),
            Some(&original.receipt)
        );
        assert!(
            view.tasks
                .iter()
                .find(|task| task.id == "finish")
                .unwrap()
                .completion
                .is_none()
        );
        assert_eq!(
            PeriodRow::decode(
                &h.db
                    .vertex(period_vid(&h.book.calendar.id, &h.march))
                    .unwrap()
                    .unwrap()
            )
            .unwrap()
            .state,
            PeriodState::Open
        );

        // Offset activity needs a fresh source check even when no delta
        // reclose is necessary; a nonzero delta first needs its native close.
        if !offset {
            let definition = declaration(&h, "unclosed");
            start(&mut h, &definition).unwrap();
            let request = task_request(&h);
            let at = h.db.frontier().unwrap();
            assert!(step(&mut h, "unclosed", "verify", request).is_err());
            assert_eq!(h.db.frontier().unwrap(), at);
            close(&mut h, b"checkpoint-delta-close");
        }
        let definition = declaration(&h, "fresh");
        start(&mut h, &definition).unwrap();
        let request = task_request(&h);
        step(&mut h, "fresh", "verify", request).unwrap();
        let mut request = task_request(&h);
        request.transition_plan = Some(plan(&h, "fresh").unwrap());
        assert!(
            step(&mut h, "fresh", "finish", request)
                .unwrap()
                .run
                .complete
        );
        assert!(
            !status(&h, "stale").complete,
            "original graph and receipt remain immutable"
        );
    }
}

#[test]
fn closing_checkpoint_rejects_wrong_year_authority_and_tampered_evidence() {
    let mut h = closed_fixture();
    let mut wrong = declaration(&h, "wrong-year");
    wrong.tasks[0].action = CloseTaskAction::VerifyYearEndClose { fiscal_year: 2027 };
    let before = h.db.frontier().unwrap();
    assert!(start(&mut h, &wrong).is_err());
    assert_eq!(h.db.frontier().unwrap(), before);
    let definition = declaration(&h, "tamper");
    start(&mut h, &definition).unwrap();
    let before = h.db.frontier().unwrap();
    let mut request = task_request(&h);
    request.capability = Capability::embedded(PRINCIPAL, &["read"]).unwrap();
    assert!(step(&mut h, "tamper", "verify", request).is_err());
    assert_eq!(h.db.frontier().unwrap(), before);
    let request = task_request(&h);
    let completed = step(&mut h, "tamper", "verify", request).unwrap();
    let row = h.db.vertex(completed.receipt.record).unwrap().unwrap();
    let payload = fa_journal::rows::prop(&row, property::FA_PAYLOAD)
        .unwrap()
        .clone();
    let mut corruption = fgdb::WriteBatch::new(relation::IN_CASE);
    corruption.set_vertex_property(
        completed.receipt.record,
        property::FA_PAYLOAD,
        Some(CanonicalScalar::bytes(vec![0]).unwrap()),
    );
    h.write_raw(corruption);
    assert!(close_run_status(&h.db, &h.ctx(), &h.book, "tamper", &authority()).is_err());
    let mut restoration = fgdb::WriteBatch::new(relation::IN_CASE);
    restoration.set_vertex_property(
        completed.receipt.record,
        property::FA_PAYLOAD,
        Some(payload),
    );
    h.write_raw(restoration);
    assert!(close_run_status(&h.db, &h.ctx(), &h.book, "tamper", &authority()).is_err());
}
