use super::certificates_migration::{
    certificate_migration_fixture, certificate_open_run, certificate_stage_chunk,
    certificate_transition_run,
};
use super::*;

fn book_head(book: &Book) -> fgdb_types::CommitSeq {
    let cap = fa_policy::Capability::embedded(fgdb_types::VId(1), &["read"]).unwrap();
    book.head(&cap).unwrap().unwrap()
}

/// `fa-zc5w` acceptance test: sync `Book` reads take `&Cx`, `&Capability`, and
/// a plan §4.8 `Coordinate`, enforce capability caveats before storage
/// observation, resolve `SystemSelector::AsOfTime` strictly from journaled
/// `TimeEvidence`, refuse non-trunk coordinates, and observe cancellation on
/// long trial balances.
#[test]
fn sync_reads_require_capability_and_context() {
    use crate::{Coordinate, EffectiveSelector};

    let rt = RuntimeBuilder::new().build().unwrap();
    let live_cx = rt.request_cx_with_budget(Budget::INFINITE);

    let mut book = Book::create_memory(
        BookKeys::for_development(0x5c),
        BookSpec {
            book_id: Id128([0x5c; 16]),
            name: "API conformance book".into(),
            base_unit: fa_money::UnitRegistry::with_defaults()
                .lookup("USD")
                .unwrap(),
            calendar: FiscalCalendar::monthly("api-conformance", 1, 1).unwrap(),
            time_zone_policy: None,
            entities: Vec::new(),
            opening_date: None,
        },
        Entropy::deterministic(0x5c),
    )
    .unwrap();
    let usd = book.context().units.lookup("USD").unwrap();
    let principal = VId(71);
    let schema = Capability::embedded(
        principal,
        &["schema_change", "close", "read", "post", "witness"],
    )
    .unwrap();
    let read_cap = Capability::embedded(principal, &["read"]).unwrap();
    let no_read_cap = Capability::embedded(principal, &["post"]).unwrap();
    let jan_10 = DateDay::from_ymd(2026, 1, 10).unwrap();
    let feb_15 = DateDay::from_ymd(2026, 2, 15).unwrap();
    let mar_20 = DateDay::from_ymd(2026, 3, 20).unwrap();

    book.install_chart(
        &[
            AccountSpec {
                code: "1000".into(),
                name: "Cash".into(),
                account_type: fa_model::AccountType::ASSET.0,
                normal_balance: 0,
                is_leaf: true,
                unit_policy: UnitPolicy::Single(usd),
                parent_code: None,
                limit: None,
            },
            AccountSpec {
                code: "4000".into(),
                name: "Revenue".into(),
                account_type: fa_model::AccountType::REVENUE.0,
                normal_balance: 1,
                is_leaf: true,
                unit_policy: UnitPolicy::Single(usd),
                parent_code: None,
                limit: None,
            },
        ],
        principal,
        DateDay::from_ymd(2026, 1, 1).unwrap(),
        b"zc5w-chart",
        &schema,
    )
    .unwrap()
    .unwrap();
    book.create_periods(2026, principal, &schema)
        .unwrap()
        .unwrap();
    for p in ["FY2026-P01", "FY2026-P02", "FY2026-P03"] {
        book.transition_period(
            p,
            fa_time::PeriodTransition::Open,
            principal,
            1,
            format!("open-{p}").as_bytes(),
            &schema,
        )
        .unwrap()
        .unwrap();
    }
    let doc = fa_journal::Document {
        book_id: book.context().book_id,
        kind: 1,
        mime: "text/plain".into(),
        grade: 3,
        retrieved_by: principal,
        bytes: b"invoice evidence".to_vec(),
    };
    book.add_document(&doc).unwrap().unwrap();
    let ev = doc.evidence_ref(1);

    let cash = account_vid(book.context().book_id, "1000");
    let rev = account_vid(book.context().book_id, "4000");
    let post_entry = |book: &mut Book, day: DateDay, amount: i128, key: &[u8]| -> VId {
        let legs = vec![
            LegPayload::simple(Side::Debit, cash, Amount::new(usd, amount)),
            LegPayload::simple(Side::Credit, rev, Amount::new(usd, amount)),
        ];
        let proposal = EntryPayload {
            schema_minor: fa_model::entry::SCHEMA_MINOR,
            book_id: book.context().book_id,
            branch_id: Id128::TRUNK,
            class: EntryClass::ORIGINAL,
            effective_date: day,
            document_date: Some(day),
            description: book.seal_text("zc5w entry").unwrap(),
            effective_period: None,
            unit_totals: EntryPayload::fold_unit_totals(&legs).unwrap(),
            legs,
            control: None,
            base_totals: None,
            idempotency_key: key.to_vec(),
            origin: EntryOrigin::Intent {
                intent_oid: Oid([0x5c; 32]),
                intent_kind: 1,
            },
            principal_ref: principal,
            session_ref: None,
            evidence: vec![ev],
            supersession: Vec::new(),
            pending: None,
            external_ids: Vec::new(),
            tags: Vec::new(),
            extensions: Vec::new(),
        };
        book.post(fa_journal::PostRequest {
            proposal,
            approvals: Vec::new(),
            plan_certificate: None,
            capability: schema.clone(),
        })
        .unwrap()
        .unwrap()
        .entry_ref()
        .vid
    };

    // Post across Jan, Feb, and Mar with retained TimeEvidence ticks bracketing Jan
    // from Feb+Mar so AsOfTime resolves the [tick0, tick1) bucket strictly before Feb.
    let tick0_ns: u64 = 1_768_003_200_000_000_000; // 2026-01-10T00:00:00Z
    rt.block_on(book.record_tick(&live_cx, tick0_ns, true, &schema))
        .unwrap()
        .unwrap();
    let e_jan = post_entry(&mut book, jan_10, 10_000, b"zc5w-jan");
    let seq_after_jan = book_head(&book);
    let tick1_ns: u64 = 1_768_521_600_000_000_000; // 2026-01-16T00:00:00Z
    rt.block_on(book.record_tick(&live_cx, tick1_ns, true, &schema))
        .unwrap()
        .unwrap();
    let _e_feb = post_entry(&mut book, feb_15, 25_000, b"zc5w-feb");
    let _e_mar = post_entry(&mut book, mar_20, 40_000, b"zc5w-mar");
    // Extra postings to ensure a genuinely multi-entry trial balance fold.
    for i in 0..20i128 {
        let key = format!("zc5w-extra-{i}");
        post_entry(&mut book, mar_20, 100 + i, key.as_bytes());
    }
    let tick2_ns = tick1_ns + 86_400_000_000_000 * 60;
    rt.block_on(book.record_tick(&live_cx, tick2_ns, true, &schema))
        .unwrap()
        .unwrap();

    // 1. Positive reads across EffectiveSelector & SystemSelector variants.
    let tb_period = book
        .trial_balance_at_coordinate(&live_cx, &read_cap, &Coordinate::period("FY2026-P02"))
        .unwrap()
        .unwrap();
    assert_eq!(
        tb_period
            .rows
            .iter()
            .find(|r| r.code == "1000")
            .unwrap()
            .debits,
        35_000
    );

    let tb_activity = book
        .trial_balance_at_coordinate(
            &live_cx,
            &read_cap,
            &Coordinate::trunk_head(EffectiveSelector::Activity(vec!["FY2026-P02".into()])),
        )
        .unwrap()
        .unwrap();
    assert!(tb_activity.activity);
    assert_eq!(
        tb_activity
            .rows
            .iter()
            .find(|r| r.code == "1000")
            .unwrap()
            .debits,
        25_000
    );

    let tb_range = book
        .trial_balance_at_coordinate(
            &live_cx,
            &read_cap,
            &Coordinate::trunk_head(EffectiveSelector::Range {
                start: DateDay::from_ymd(2026, 2, 1).unwrap(),
                end: DateDay::from_ymd(2026, 3, 1).unwrap(),
            }),
        )
        .unwrap()
        .unwrap();
    assert!(tb_range.activity);
    assert_eq!(
        tb_range
            .rows
            .iter()
            .find(|r| r.code == "1000")
            .unwrap()
            .debits,
        25_000
    );

    let tb_ytd = book
        .trial_balance_at_coordinate(
            &live_cx,
            &read_cap,
            &Coordinate::trunk_head(EffectiveSelector::YearToDate(
                DateDay::from_ymd(2026, 2, 28).unwrap(),
            )),
        )
        .unwrap()
        .unwrap();
    assert_eq!(
        tb_ytd
            .rows
            .iter()
            .find(|r| r.code == "1000")
            .unwrap()
            .debits,
        35_000
    );

    let tb_as_of_seq = book
        .trial_balance_at_coordinate(
            &live_cx,
            &read_cap,
            &Coordinate::at_seq(
                seq_after_jan,
                EffectiveSelector::Period("FY2026-P03".into()),
            ),
        )
        .unwrap()
        .unwrap();
    assert_eq!(
        tb_as_of_seq
            .rows
            .iter()
            .find(|r| r.code == "1000")
            .unwrap()
            .debits,
        10_000
    );

    // AsOfTime resolves strictly from retained TimeEvidence ticks: an instant in
    // [tick0, tick1) resolves to tick1.recorded_at - 1 (seq_after_jan), and an
    // instant before the first retained tick refuses with FA-REF-151.
    let tb_as_of_time = book
        .trial_balance_at_coordinate(
            &live_cx,
            &read_cap,
            &Coordinate::as_of_time(tick0_ns, EffectiveSelector::Period("FY2026-P03".into())),
        )
        .unwrap()
        .unwrap();
    assert_eq!(tb_as_of_time.known_at, seq_after_jan);
    assert_eq!(
        tb_as_of_time
            .rows
            .iter()
            .find(|r| r.code == "1000")
            .unwrap()
            .debits,
        10_000
    );
    let pre_tick_err = book
        .trial_balance_at_coordinate(
            &live_cx,
            &read_cap,
            &Coordinate::as_of_time(tick0_ns - 1, EffectiveSelector::Period("FY2026-P03".into())),
        )
        .unwrap()
        .expect_err("instant before first retained TimeEvidence tick must refuse");
    assert_eq!(pre_tick_err.code, fa_journal::temporal::INSTANT_UNAVAILABLE);

    // Default coordinate (trunk@head, All) covers all posted periods.
    let tb_all = book
        .trial_balance_at_coordinate(&live_cx, &read_cap, &Coordinate::default())
        .unwrap()
        .unwrap();
    let expected_all: i128 = 10_000 + 25_000 + 40_000 + (0..20i128).map(|i| 100 + i).sum::<i128>();
    assert_eq!(
        tb_all
            .rows
            .iter()
            .find(|r| r.code == "1000")
            .unwrap()
            .debits,
        expected_all
    );

    // Explain balance and entry reads at Coordinate.
    let explained = book
        .explain_balance_at_coordinate(&live_cx, &read_cap, cash, &Coordinate::period("FY2026-P01"))
        .unwrap()
        .unwrap();
    assert_eq!(explained.cells[0].debits, 10_000);
    let (entry, _) = book
        .read_entry_at_coordinate(&live_cx, &read_cap, e_jan, &Coordinate::default())
        .unwrap()
        .unwrap()
        .expect("entry present");
    assert_eq!(entry.proposal.effective_date, jan_10);

    // 2. Doctrine 8 refusals BEFORE observation: missing read op, non-trunk branch,
    //    and out-of-scope effective caveat.
    let no_read_err = book
        .trial_balance_at_coordinate(&live_cx, &no_read_cap, &Coordinate::period("FY2026-P01"))
        .unwrap()
        .expect_err("capability without read op must be refused");
    assert_eq!(no_read_err.exit, fa_journal::exit::SAFETY);

    let non_trunk_err = book
        .trial_balance_at_coordinate(
            &live_cx,
            &read_cap,
            &Coordinate::period("FY2026-P01").on_branch(Id128([9; 16])),
        )
        .unwrap()
        .expect_err("non-trunk coordinate must refuse explicitly");
    assert_eq!(
        non_trunk_err.code,
        fa_journal::refusal::code::CLASS_NOT_IMPLEMENTED
    );

    let jan_only = Capability::embedded(principal, &["read"])
        .unwrap()
        .effective_through(DateDay::from_ymd(2026, 1, 31).unwrap());
    let oos_err = book
        .trial_balance_at_coordinate(&live_cx, &jan_only, &Coordinate::period("FY2026-P02"))
        .unwrap()
        .expect_err("period beyond effective caveat must refuse before observation");
    assert_eq!(oos_err.exit, fa_journal::exit::SAFETY);

    // Choosing HEAD differs from selecting the same sequence explicitly.
    let head = book_head(&book);
    let pinned = read_cap.clone().known_at_most(head);
    let fixed_jan = Coordinate::at_seq(head, EffectiveSelector::Period("FY2026-P01".into()));
    let pinned_scope = book
        .read_scope_in(&live_cx, principal, &pinned)
        .unwrap()
        .unwrap();
    assert_eq!(
        book.trial_balance_at_coordinate(&live_cx, &pinned, &fixed_jan)
            .unwrap()
            .unwrap()
            .known_at,
        head
    );
    assert_eq!(
        book.explain_balance_at_coordinate(&live_cx, &pinned, cash, &fixed_jan)
            .unwrap()
            .unwrap()
            .cells[0]
            .debits,
        10_000
    );
    assert!(
        book.read_entry_at_coordinate(
            &live_cx,
            &pinned,
            e_jan,
            &Coordinate::at_seq(head, EffectiveSelector::All)
        )
        .unwrap()
        .unwrap()
        .is_some()
    );
    let latest_jan = Coordinate::period("FY2026-P01");
    for outcome in [
        book.trial_balance_at_coordinate(&live_cx, &pinned, &latest_jan)
            .unwrap()
            .map(|_| ()),
        book.explain_balance_at_coordinate(&live_cx, &pinned, cash, &latest_jan)
            .unwrap()
            .map(|_| ()),
        book.read_entry_at_coordinate(&live_cx, &pinned, e_jan, &Coordinate::default())
            .unwrap()
            .map(|_| ()),
        pinned_scope
            .trial_balance_at(&["FY2026-P01".into()], None)
            .unwrap()
            .map(|_| ()),
        pinned_scope.admit_as_of(jan_10, None).unwrap().map(|_| ()),
        pinned_scope
            .period_at("FY2026-P01", None)
            .unwrap()
            .map(|_| ()),
        pinned_scope.read_entry(e_jan, None).unwrap().map(|_| ()),
        pinned_scope
            .trial_balance_at_coordinate(&Coordinate::at_seq(
                CommitSeq(head.0 + 1),
                EffectiveSelector::Period("FY2026-P01".into()),
            ))
            .unwrap()
            .map(|_| ()),
    ] {
        let refusal =
            outcome.expect_err("a historical-only reader must select an allowed sequence");
        assert!(refusal.message.contains("`known_at` caveat"), "{refusal:?}");
    }

    let january_activity = EffectiveSelector::Activity(vec!["FY2026-P01".into()]);
    let period_only = read_cap.clone().for_periods(&["FY2026-P01"]).unwrap();
    let activity = book
        .trial_balance_at_coordinate(
            &live_cx,
            &period_only,
            &Coordinate::trunk_head(january_activity.clone()),
        )
        .unwrap()
        .unwrap();
    let historic_activity = book
        .trial_balance_at_coordinate(
            &live_cx,
            &period_only.known_at_most(head),
            &Coordinate::at_seq(head, january_activity),
        )
        .unwrap()
        .unwrap();
    assert_eq!(historic_activity, activity);

    // 3. Cancellation on caller `&Cx` is genuinely observed on sync reads!
    let cancelled_cx = rt.request_cx_with_budget(Budget::INFINITE);
    cancelled_cx.set_cancel_requested(true);
    assert!(
        matches!(
            book.trial_balance_at_coordinate(
                &cancelled_cx,
                &read_cap,
                &Coordinate::period("FY2026-P03")
            ),
            Err(BookError::Context(_))
        ),
        "pre-cancelled Cx must abort trial_balance_at_coordinate with BookError::Context"
    );
    assert!(
        matches!(
            book.explain_balance_at_coordinate(
                &cancelled_cx,
                &read_cap,
                cash,
                &Coordinate::period("FY2026-P01")
            ),
            Err(BookError::Context(_))
        ),
        "pre-cancelled Cx must abort explain_balance_at_coordinate with BookError::Context"
    );
    assert!(
        matches!(
            book.read_entry_at_coordinate(&cancelled_cx, &read_cap, e_jan, &Coordinate::default()),
            Err(BookError::Context(_))
        ),
        "pre-cancelled Cx must abort read_entry_at_coordinate with BookError::Context"
    );

    // Mid-scope cancellation: open ReadScope while live, then cancel Cx before
    // running a literal TB fold; the fold must abort with BookError::Context.
    let mid_cx = rt.request_cx_with_budget(Budget::INFINITE);
    let scope = book
        .read_scope_in(&mid_cx, principal, &jan_only)
        .unwrap()
        .unwrap();
    mid_cx.set_cancel_requested(true);
    assert!(
        matches!(
            scope.trial_balance_at_coordinate(&Coordinate::period("FY2026-P01")),
            Err(BookError::Context(_))
        ),
        "cancelling Cx after ReadScope admission must abort the literal trial balance fold"
    );
    assert!(
        matches!(
            scope.explain_balance_at_coordinate(cash, &Coordinate::period("FY2026-P01")),
            Err(BookError::Context(_))
        ),
        "cancelling Cx after ReadScope admission must abort explain_balance_at_coordinate"
    );

    // 4. Context-accepting constructors & replay scope honor cancellation BEFORE
    //    touching storage/filesystem.
    let spec_copy = book.spec(&read_cap).unwrap().unwrap();
    assert!(
        matches!(
            Book::create_memory_in(
                &cancelled_cx,
                BookKeys::for_development(0x5d),
                spec_copy.clone(),
                Entropy::deterministic(0x5d),
            ),
            Err(BookError::Context(_))
        ),
        "pre-cancelled Cx must abort Book::create_memory_in before genesis"
    );
    assert!(
        matches!(
            Book::open_dir_in(
                &cancelled_cx,
                std::path::Path::new("/nonexistent-zc5w-book"),
                BookKeys::for_development(0x5d),
                Entropy::deterministic(0x5d),
            ),
            Err(BookError::Context(_))
        ),
        "pre-cancelled Cx must abort Book::open_dir_in before filesystem inspection"
    );
    let replay = Book::create_memory_in(
        &live_cx,
        BookKeys::for_development(0x5d),
        spec_copy,
        Entropy::deterministic(0x5d),
    )
    .unwrap();
    assert!(
        matches!(
            book.read_scope_for_replay_in(&cancelled_cx, &replay, principal, &read_cap),
            Err(BookError::Context(_))
        ),
        "pre-cancelled Cx must abort Book::read_scope_for_replay_in"
    );

    // 5. EffectiveSelector::All rejects future CommitSeq without scanning.
    let head = book_head(&book);
    assert!(
        matches!(
            book.trial_balance_at_coordinate(
                &live_cx,
                &read_cap,
                &Coordinate::at_seq(CommitSeq(head.0 + 99), EffectiveSelector::All),
            ),
            Err(BookError::Registers(
                fa_registers::RegisterError::InvalidSelection(ref msg)
            )) if msg.contains("beyond book head")
        ),
        "EffectiveSelector::All must reject a future CommitSeq as InvalidSelection"
    );

    // 6. Migrated whole-book reads enforce read capability before observation.
    assert_eq!(
        book.productions(&no_read_cap).unwrap().unwrap_err().exit,
        fa_journal::exit::SAFETY
    );
    assert!(book.productions(&read_cap).unwrap().unwrap().is_empty());
    assert_eq!(
        book.scenarios(&no_read_cap).unwrap().unwrap_err().exit,
        fa_journal::exit::SAFETY
    );
    assert!(book.scenarios(&read_cap).unwrap().unwrap().is_empty());
    assert_eq!(
        book.active_retention_policies(&no_read_cap)
            .unwrap()
            .unwrap_err()
            .exit,
        fa_journal::exit::SAFETY
    );
    assert!(
        book.active_retention_policies(&read_cap)
            .unwrap()
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        book.uncorrected_misstatements(&no_read_cap, "FY2026")
            .unwrap()
            .unwrap_err()
            .exit,
        fa_journal::exit::SAFETY
    );
    assert!(
        book.uncorrected_misstatements(&read_cap, "FY2026")
            .unwrap()
            .unwrap()
            .is_none()
    );
    assert_eq!(
        book.check_checkpoint_cadence(&no_read_cap, 100, None)
            .unwrap()
            .unwrap_err()
            .exit,
        fa_journal::exit::SAFETY
    );
    assert!(
        book.check_checkpoint_cadence(&read_cap, 100, None)
            .unwrap()
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        book.uncorrected_by_line("FY2026", "income-statement", "balance-sheet", &no_read_cap)
            .unwrap()
            .unwrap_err()
            .exit,
        fa_journal::exit::SAFETY
    );
    assert!(
        book.uncorrected_by_line("FY2026", "income-statement", "balance-sheet", &read_cap)
            .unwrap()
            .unwrap()
            .is_none()
    );
    assert_eq!(
        book.latest_tick_with(&live_cx, &no_read_cap)
            .unwrap()
            .unwrap_err()
            .exit,
        fa_journal::exit::SAFETY
    );
    assert!(matches!(
        book.latest_tick_with(&cancelled_cx, &read_cap),
        Err(BookError::Context(_))
    ));
    assert!(
        book.latest_tick_with(&live_cx, &read_cap)
            .unwrap()
            .unwrap()
            .is_some()
    );
    assert_eq!(
        book.corroborated_tick_at_with(&live_cx, &no_read_cap, head)
            .unwrap()
            .unwrap_err()
            .exit,
        fa_journal::exit::SAFETY
    );
    assert!(matches!(
        book.corroborated_tick_at_with(&cancelled_cx, &read_cap, head),
        Err(BookError::Context(_))
    ));
    assert!(
        book.corroborated_tick_at_with(&live_cx, &read_cap, head)
            .unwrap()
            .unwrap()
            .is_some()
    );
    assert_eq!(
        book.fold_periods(&no_read_cap, &["FY2026-P01"])
            .unwrap()
            .unwrap_err()
            .exit,
        fa_journal::exit::SAFETY
    );
    assert_eq!(
        book.fold_periods(&jan_only, &["FY2026-P02"])
            .unwrap()
            .unwrap_err()
            .exit,
        fa_journal::exit::SAFETY
    );
    assert_eq!(
        book.fold_periods(&jan_only, &["FY2026-P01"])
            .unwrap()
            .unwrap()
            .len(),
        1
    );
    assert_eq!(
        book.unmatched_bank_lines(&no_read_cap)
            .unwrap()
            .unwrap_err()
            .exit,
        fa_journal::exit::SAFETY
    );
    assert_eq!(book.unmatched_bank_lines(&read_cap).unwrap().unwrap().0, 0);
    assert_eq!(
        book.statement_issuances(&no_read_cap, None)
            .unwrap()
            .unwrap_err()
            .exit,
        fa_journal::exit::SAFETY
    );
    assert!(
        book.statement_issuances(&read_cap, None)
            .unwrap()
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        book.legal_hold(&no_read_cap, VId(0x999))
            .unwrap()
            .unwrap_err()
            .exit,
        fa_journal::exit::SAFETY
    );
    assert!(
        book.legal_hold(&read_cap, VId(0x999))
            .unwrap()
            .unwrap()
            .is_none()
    );
    assert_eq!(
        book.legal_holds_on(&no_read_cap, e_jan)
            .unwrap()
            .unwrap_err()
            .exit,
        fa_journal::exit::SAFETY
    );
    assert!(
        book.legal_holds_on(&read_cap, e_jan)
            .unwrap()
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        book.document_bates_ranges(&no_read_cap, &doc.oid())
            .unwrap()
            .unwrap_err()
            .exit,
        fa_journal::exit::SAFETY
    );
    assert!(
        book.document_bates_ranges(&read_cap, &doc.oid())
            .unwrap()
            .unwrap()
            .is_empty()
    );
    let diff_sel = crate::TrialBalanceSelection::Periods(vec!["FY2026-P01".into()]);
    assert_eq!(
        book.ledger_diff(&no_read_cap, &diff_sel, seq_after_jan, Some(head))
            .unwrap()
            .unwrap_err()
            .exit,
        fa_journal::exit::SAFETY
    );
    assert_eq!(
        book.ledger_diff(&read_cap, &diff_sel, seq_after_jan, Some(head))
            .unwrap()
            .unwrap()
            .to,
        head
    );
    assert_eq!(
        book.verify_sweep_index(&no_read_cap)
            .unwrap()
            .unwrap_err()
            .exit,
        fa_journal::exit::SAFETY
    );
    assert!(
        book.verify_sweep_index(&read_cap)
            .unwrap()
            .unwrap()
            .is_green()
    );
    assert_eq!(
        book.read_run(&no_read_cap, VId(0x999))
            .unwrap()
            .unwrap_err()
            .exit,
        fa_journal::exit::SAFETY
    );
    assert!(
        book.read_run(&read_cap, VId(0x999))
            .unwrap()
            .unwrap()
            .is_none()
    );
    assert_eq!(
        book.case(&no_read_cap, 1).unwrap().unwrap_err().exit,
        fa_journal::exit::SAFETY
    );
    assert!(book.case(&read_cap, 1).unwrap().unwrap().is_none());
    assert_eq!(
        book.cases(&no_read_cap).unwrap().unwrap_err().exit,
        fa_journal::exit::SAFETY
    );
    assert!(book.cases(&read_cap).unwrap().unwrap().is_empty());
    assert_eq!(
        book.case_manifest(&no_read_cap, 1)
            .unwrap()
            .unwrap_err()
            .exit,
        fa_journal::exit::SAFETY
    );
    assert_eq!(
        book.case_manifest(&read_cap, 1).unwrap().unwrap_err().code,
        fa_journal::refusal::code::CASE_UNKNOWN
    );
    assert_eq!(
        book.checkpoints(&no_read_cap).unwrap().unwrap_err().exit,
        fa_journal::exit::SAFETY
    );
    assert!(book.checkpoints(&read_cap).unwrap().unwrap().is_empty());
    assert_eq!(
        book.originally_reported(&no_read_cap, "FY2026-P01")
            .unwrap()
            .unwrap_err()
            .exit,
        fa_journal::exit::SAFETY
    );
    assert_eq!(
        book.originally_reported(&jan_only, "FY2026-P02")
            .unwrap()
            .unwrap_err()
            .exit,
        fa_journal::exit::SAFETY
    );
    assert_eq!(
        book.originally_reported(&jan_only, "FY2026-P01")
            .unwrap()
            .unwrap_err()
            .code,
        fa_journal::refusal::code::NOT_ORIGINALLY_REPORTED
    );
    assert_eq!(
        book.issued_to(&no_read_cap, "FY2026-P01", fa_journal::IssuedTo::Auditor)
            .unwrap()
            .unwrap_err()
            .exit,
        fa_journal::exit::SAFETY
    );
    assert_eq!(
        book.issued_to(&jan_only, "FY2026-P02", fa_journal::IssuedTo::Auditor)
            .unwrap()
            .unwrap_err()
            .exit,
        fa_journal::exit::SAFETY
    );
    assert_eq!(
        book.verify_schedules(&no_read_cap)
            .unwrap()
            .unwrap_err()
            .exit,
        fa_journal::exit::SAFETY
    );
    assert!(
        book.verify_schedules(&read_cap)
            .unwrap()
            .unwrap()
            .is_green()
    );
    let p01 = vec!["FY2026-P01".to_string()];
    let p02 = vec!["FY2026-P02".to_string()];
    assert_eq!(
        book.trial_balance_served(&no_read_cap, &p01)
            .unwrap()
            .unwrap_err()
            .exit,
        fa_journal::exit::SAFETY
    );
    assert_eq!(
        book.trial_balance_served(&jan_only, &p02)
            .unwrap()
            .unwrap_err()
            .exit,
        fa_journal::exit::SAFETY
    );
    assert!(book.trial_balance_served(&jan_only, &p01).unwrap().is_ok());
    assert_eq!(
        book.period_activity_served(&no_read_cap, &p01)
            .unwrap()
            .unwrap_err()
            .exit,
        fa_journal::exit::SAFETY
    );
    assert_eq!(
        book.period_activity_served(&jan_only, &p02)
            .unwrap()
            .unwrap_err()
            .exit,
        fa_journal::exit::SAFETY
    );
    assert!(
        book.period_activity_served(&jan_only, &p01)
            .unwrap()
            .is_ok()
    );
    // register_principal_key refuses missing approve op before observing existing keys.
    let signing_key = fa_notary::SigningKey::from_seed(&[0x5e; 32]);
    assert_eq!(
        book.register_principal_key(
            no_read_cap.clone(),
            &signing_key,
            None,
            jan_10,
            b"zc5w-key-refused",
            "unauthorized key registration",
        )
        .unwrap()
        .unwrap_err()
        .exit,
        fa_journal::exit::SAFETY
    );

    // Wave 8 migrated Book reads & pre-observation admission checks:
    assert_eq!(
        book.admit_statement_issuance(&no_read_cap)
            .unwrap()
            .unwrap_err()
            .exit,
        fa_journal::exit::SAFETY
    );
    let close_cap = Capability::embedded(principal, &["close"]).unwrap();
    assert!(book.admit_statement_issuance(&close_cap).unwrap().is_ok());

    assert_eq!(
        book.plan_legal_hold_release(&read_cap, VId(0x999), principal, jan_10, b"rel-denied")
            .unwrap()
            .unwrap_err()
            .exit,
        fa_journal::exit::SAFETY
    );
    assert_eq!(
        book.events(&no_read_cap, None).unwrap().unwrap_err().exit,
        fa_journal::exit::SAFETY
    );
    assert!(book.events(&read_cap, None).unwrap().unwrap().is_empty());
    assert_eq!(
        book.migration_source_manifest(&no_read_cap, VId(0x999), None)
            .unwrap()
            .unwrap_err()
            .exit,
        fa_journal::exit::SAFETY
    );
    assert!(
        book.migration_source_manifest(&read_cap, VId(0x999), None)
            .unwrap()
            .unwrap()
            .is_none()
    );
    assert_eq!(
        book.custody_chain(&no_read_cap, &doc.oid())
            .unwrap()
            .unwrap_err()
            .exit,
        fa_journal::exit::SAFETY
    );
    assert_eq!(
        book.custody_chain(&read_cap, &doc.oid())
            .unwrap()
            .unwrap()
            .len(),
        1
    );
    let feb_10 = DateDay::from_ymd(2026, 2, 10).unwrap();
    let jan_only_date = Capability::embedded(principal, &["read"])
        .unwrap()
        .effective_through(DateDay::from_ymd(2026, 1, 31).unwrap());
    assert_eq!(
        book.format_journal(&no_read_cap, jan_10, None)
            .unwrap()
            .unwrap_err()
            .exit,
        fa_journal::exit::SAFETY
    );
    assert_eq!(
        book.format_journal(&jan_only_date, feb_10, None)
            .unwrap()
            .unwrap_err()
            .exit,
        fa_journal::exit::SAFETY
    );
    assert!(
        book.format_journal(&jan_only_date, jan_10, None)
            .unwrap()
            .is_ok()
    );
    let cert_p02 = book
        .certify_trial_balance(
            &read_cap,
            crate::TrialBalanceSelection::Periods(p02.clone()),
            None,
        )
        .unwrap()
        .unwrap()
        .certificate;
    assert_eq!(
        book.replay_trial_balance(&no_read_cap, &cert_p02)
            .unwrap()
            .unwrap_err()
            .exit,
        fa_journal::exit::SAFETY
    );
    assert_eq!(
        book.replay_trial_balance(&jan_only, &cert_p02)
            .unwrap()
            .unwrap_err()
            .exit,
        fa_journal::exit::SAFETY
    );
    assert!(
        book.replay_trial_balance(&read_cap, &cert_p02)
            .unwrap()
            .is_ok()
    );
    assert_eq!(
        book.access_log(&no_read_cap, CommitSeq(0))
            .unwrap()
            .unwrap_err()
            .exit,
        fa_journal::exit::SAFETY
    );
    assert!(book.access_log(&read_cap, CommitSeq(0)).unwrap().is_ok());
    assert_eq!(
        book.verify_fx_conversions(&no_read_cap, None)
            .unwrap()
            .unwrap_err()
            .exit,
        fa_journal::exit::SAFETY
    );
    assert!(
        book.verify_fx_conversions(&read_cap, None)
            .unwrap()
            .unwrap()
            .is_green()
    );
    assert_eq!(
        book.verify_periods(&no_read_cap, None)
            .unwrap()
            .unwrap_err()
            .exit,
        fa_journal::exit::SAFETY
    );
    assert!(
        book.verify_periods(&read_cap, None)
            .unwrap()
            .unwrap()
            .is_green()
    );
    assert_eq!(
        book.period_activity(&no_read_cap, &p01, None)
            .unwrap()
            .unwrap_err()
            .exit,
        fa_journal::exit::SAFETY
    );
    assert_eq!(
        book.period_activity(&jan_only, &p02, None)
            .unwrap()
            .unwrap_err()
            .exit,
        fa_journal::exit::SAFETY
    );
    assert!(book.period_activity(&jan_only, &p01, None).unwrap().is_ok());

    // Wave 9 migrated Book reads & instant-certificate upper-tick frontier enforcement:
    assert_eq!(
        book.latest_tick(&no_read_cap).unwrap().unwrap_err().exit,
        fa_journal::exit::SAFETY
    );
    assert_eq!(
        book.latest_tick(&jan_only).unwrap().unwrap_err().exit,
        fa_journal::exit::SAFETY
    );
    let prev_tick = book
        .latest_tick(&read_cap)
        .unwrap()
        .unwrap()
        .expect("earlier instant-coordinate test recorded a tick");
    assert_eq!(
        Some(prev_tick),
        book.latest_tick_with(&live_cx, &read_cap).unwrap().unwrap()
    );

    assert_eq!(
        book.certificate_status(&no_read_cap, &cert_p02)
            .unwrap()
            .unwrap_err()
            .exit,
        fa_journal::exit::SAFETY
    );
    assert_eq!(
        book.certificate_status(&jan_only, &cert_p02)
            .unwrap()
            .unwrap_err()
            .exit,
        fa_journal::exit::SAFETY
    );
    assert!(
        book.certificate_status(&read_cap, &cert_p02)
            .unwrap()
            .is_ok()
    );

    let tb_before = book_head(&book);
    let pinned_tb_cap = read_cap.clone().known_at_most(CommitSeq(tb_before.0 - 1));
    assert_eq!(
        book.trial_balance(&no_read_cap, &p01)
            .unwrap()
            .unwrap_err()
            .exit,
        fa_journal::exit::SAFETY
    );
    assert_eq!(
        book.trial_balance(&jan_only, &p02)
            .unwrap()
            .unwrap_err()
            .exit,
        fa_journal::exit::SAFETY
    );
    assert_eq!(
        book.trial_balance_at(&pinned_tb_cap, &p01, None)
            .unwrap()
            .unwrap_err()
            .exit,
        fa_journal::exit::SAFETY
    );
    assert!(
        book.trial_balance_at(&pinned_tb_cap, &p01, Some(CommitSeq(tb_before.0 - 1)))
            .unwrap()
            .is_ok()
    );
    assert!(book.trial_balance(&jan_only, &p01).unwrap().is_ok());

    // Instant-certificate replay observes TimeEvidence ticks up to
    // `time_selection.resolution.frontier` (> `known_at`), so a token pinned
    // only to `known_at` must be refused before replaying the upper bracket.
    let base_ns = prev_tick.observed_utc_ns + 1_000;
    certificate_tick(&mut book, base_ns + 100, true);
    certificate_tick(&mut book, base_ns + 110, true);
    let instant_cert = book
        .certify_trial_balance_at_instant(
            &read_cap,
            crate::TrialBalanceSelection::AsOf(jan_10),
            base_ns + 105,
        )
        .unwrap()
        .unwrap()
        .certificate;
    let instant_frontier = CommitSeq(
        instant_cert
            .time_selection
            .as_ref()
            .unwrap()
            .resolution
            .frontier,
    );
    assert!(
        instant_cert.known_at < instant_frontier,
        "instant certificate upper tick must sit beyond report known_at"
    );
    let pinned_to_known_at = read_cap.clone().known_at_most(instant_cert.known_at);
    assert_eq!(
        book.replay_trial_balance(&pinned_to_known_at, &instant_cert)
            .unwrap()
            .unwrap_err()
            .exit,
        fa_journal::exit::SAFETY,
        "replay_trial_balance must not observe upper-bracket TimeEvidence beyond known_at_pin"
    );
    let pinned_to_frontier = read_cap.clone().known_at_most(instant_frontier);
    assert!(
        book.replay_trial_balance(&pinned_to_frontier, &instant_cert)
            .unwrap()
            .is_ok()
    );

    // Wave 10 migrated Book::balance_as_of & kernel revocation pre-observation checks:
    assert_eq!(
        book.balance_as_of(&no_read_cap, jan_10, None)
            .unwrap()
            .unwrap_err()
            .exit,
        fa_journal::exit::SAFETY
    );
    let p01_periods_only = Capability::embedded(principal, &["read"])
        .unwrap()
        .for_periods(&["FY2026-P01"])
        .unwrap();
    assert_eq!(
        book.balance_as_of(&p01_periods_only, jan_10, None)
            .unwrap()
            .unwrap_err()
            .exit,
        fa_journal::exit::SAFETY,
        "balance_as_of spans from inception and must refuse periods-scoped capabilities"
    );
    assert_eq!(
        book.balance_as_of(&jan_only_date, feb_10, None)
            .unwrap()
            .unwrap_err()
            .exit,
        fa_journal::exit::SAFETY,
        "balance_as_of must refuse effective dates beyond the effective caveat"
    );
    assert_eq!(
        book.balance_as_of(&pinned_tb_cap, jan_10, None)
            .unwrap()
            .unwrap_err()
            .exit,
        fa_journal::exit::SAFETY,
        "balance_as_of at HEAD must refuse known_at-pinned capabilities"
    );
    assert!(
        book.balance_as_of(&jan_only_date, jan_10, None)
            .unwrap()
            .is_ok()
    );
    assert!(book.balance_as_of(&read_cap, feb_10, None).unwrap().is_ok());

    // Kernel revocation/expiry pre-observation checks (Wave 10):
    // A revoked or expired capability must fail with exit::SAFETY BEFORE
    // record_confirmation probes book.units (UNIT_UNREGISTERED exit 3), BEFORE
    // record_representation / record_manual_assertion unseal under book.seal_key
    // or disclose book.book_id, and before register_principal_key / transition_period.
    let issuer = Capability::embedded(
        VId(910),
        &["issue_capability", "produce", "approve", "close", "post"],
    )
    .unwrap();
    let holder = VId(911);
    let revocable = fa_policy::Capability::new(
        holder,
        fa_policy::Profile::Human,
        &[
            fa_policy::Op::Produce,
            fa_policy::Op::Approve,
            fa_policy::Op::Close,
            fa_policy::Op::Post,
        ],
        issuer.holder(),
    )
    .unwrap()
    .for_books(&[book.context().book_id])
    .unwrap()
    .holder_bound(fa_policy::possession_digest(&[0x91; 32]));
    book.issue_capability(
        issuer.clone(),
        revocable.clone(),
        jan_10,
        b"wave10-issue-revocable",
        "Wave 10 revocation pre-observation check",
    )
    .unwrap()
    .unwrap();
    book.revoke_capability(
        issuer,
        revocable.commitment().unwrap(),
        jan_10,
        b"wave10-revoke-revocable",
        "Revoke Wave 10 capability",
    )
    .unwrap()
    .unwrap();
    let expired_produce = Capability::embedded(holder, &["produce"])
        .unwrap()
        .expiring_at(book_head(&book));
    let probe_doc = Oid([0x93; 32]);
    let signing_key = fa_notary::SigningKey::from_seed(&[0x92; 32]);
    let bogus_unit = Amount::new(fa_money::UnitId(999_999), 100);
    let conf_revoked = book
        .record_confirmation(&revocable, &probe_doc, VId(912), bogus_unit, jan_10)
        .unwrap()
        .unwrap_err();
    assert_eq!(
        (conf_revoked.code, conf_revoked.exit),
        ("FA-REF-023", fa_journal::exit::SAFETY),
        "revoked capability must fail BEFORE book.units oracle"
    );
    let conf_expired = book
        .record_confirmation(&expired_produce, &probe_doc, VId(912), bogus_unit, jan_10)
        .unwrap()
        .unwrap_err();
    assert_eq!(
        (conf_expired.code, conf_expired.exit),
        ("FA-REF-014", fa_journal::exit::SAFETY),
        "expired capability must fail BEFORE book.units oracle"
    );
    let rep_revoked = book
        .record_representation(&revocable, &probe_doc, &[], jan_10)
        .unwrap()
        .unwrap_err();
    assert_eq!(
        (rep_revoked.code, rep_revoked.exit),
        ("FA-REF-023", fa_journal::exit::SAFETY),
        "revoked capability must fail BEFORE checking claims/seal_key"
    );
    let wrong_book_proposal = EntryPayload {
        schema_minor: 0,
        book_id: Id128([0xde; 16]),
        branch_id: Id128::TRUNK,
        class: EntryClass::ORIGINAL,
        effective_date: jan_10,
        document_date: None,
        description: book.seal_text("probe").unwrap(),
        effective_period: None,
        unit_totals: Vec::new(),
        legs: Vec::new(),
        control: None,
        base_totals: None,
        idempotency_key: b"wave10-manual-probe".to_vec(),
        origin: EntryOrigin::Intent {
            intent_oid: Oid([0x94; 32]),
            intent_kind: 1,
        },
        principal_ref: holder,
        session_ref: None,
        evidence: Vec::new(),
        supersession: Vec::new(),
        pending: None,
        external_ids: Vec::new(),
        extensions: Vec::new(),
        tags: Vec::new(),
    };
    let manual_revoked = book
        .record_manual_assertion(&revocable, &wrong_book_proposal, 9_999, "   ")
        .unwrap()
        .unwrap_err();
    assert_eq!(
        (manual_revoked.code, manual_revoked.exit),
        ("FA-REF-023", fa_journal::exit::SAFETY),
        "revoked capability must fail BEFORE unsealing statement or disclosing book_id"
    );
    let key_revoked = book
        .register_principal_key(
            revocable.clone(),
            &signing_key,
            None,
            jan_10,
            b"wave10-revoked-key",
            "Revoked principal key registration",
        )
        .unwrap()
        .unwrap_err();
    assert_eq!(
        (key_revoked.code, key_revoked.exit),
        ("FA-REF-023", fa_journal::exit::SAFETY)
    );
    let period_revoked = book
        .transition_period(
            "FY2026-P01",
            PeriodTransition::SoftClose,
            holder,
            1,
            b"wave10-revoked-period",
            &revocable,
        )
        .unwrap()
        .unwrap_err();
    assert_eq!(
        (period_revoked.code, period_revoked.exit),
        ("FA-REF-023", fa_journal::exit::SAFETY)
    );

    // Wave 11 migrated Book reads & issue/revoke pre-observation revocation checks:
    // 1. verify_accumulator requires whole-book Read.
    for denied in [&no_read_cap, &jan_only, &p01_periods_only, &pinned_tb_cap] {
        assert_eq!(
            book.verify_accumulator(denied).unwrap().unwrap_err().exit,
            fa_journal::exit::SAFETY
        );
    }
    assert!(
        book.verify_accumulator(&read_cap)
            .unwrap()
            .unwrap()
            .is_green()
    );

    // 2. principal_keys admits whole-book Read or self-registration Approve.
    let holder_approve = Capability::embedded(holder, &["approve"]).unwrap();
    let other_approve = Capability::embedded(VId(919), &["approve"]).unwrap();
    assert_eq!(
        book.principal_keys(&no_read_cap, holder)
            .unwrap()
            .unwrap_err()
            .exit,
        fa_journal::exit::SAFETY
    );
    assert_eq!(
        book.principal_keys(&other_approve, holder)
            .unwrap()
            .unwrap_err()
            .exit,
        fa_journal::exit::SAFETY
    );
    assert_eq!(
        book.principal_keys(&revocable, holder)
            .unwrap()
            .unwrap_err()
            .code,
        "FA-REF-023"
    );
    assert!(book.principal_keys(&read_cap, holder).unwrap().is_ok());
    assert!(
        book.principal_keys(&holder_approve, holder)
            .unwrap()
            .is_ok()
    );

    // 3. assertion_holds admits whole-book Read or trunk Reconcile.
    let reconciler = Capability::embedded(holder, &["reconcile"]).unwrap();
    assert_eq!(
        book.assertion_holds(&no_read_cap, VId(999))
            .unwrap()
            .unwrap_err()
            .exit,
        fa_journal::exit::SAFETY
    );
    assert_eq!(
        book.assertion_holds(&jan_only, VId(999))
            .unwrap()
            .unwrap_err()
            .exit,
        fa_journal::exit::SAFETY
    );
    assert!(book.assertion_holds(&read_cap, VId(999)).unwrap().is_ok());
    assert!(book.assertion_holds(&reconciler, VId(999)).unwrap().is_ok());

    // 4. production, engagement, engagements admit whole-book Read or trunk Produce.
    let producer_only = Capability::embedded(holder, &["produce"]).unwrap();
    for denied in [&no_read_cap, &jan_only, &p01_periods_only] {
        assert_eq!(
            book.production(denied, "M1").unwrap().unwrap_err().exit,
            fa_journal::exit::SAFETY
        );
        assert_eq!(
            book.engagement(denied, "E1").unwrap().unwrap_err().exit,
            fa_journal::exit::SAFETY
        );
        assert_eq!(
            book.engagements(denied).unwrap().unwrap_err().exit,
            fa_journal::exit::SAFETY
        );
    }
    assert_eq!(
        book.production(&revocable, "M1").unwrap().unwrap_err().code,
        "FA-REF-023"
    );
    assert_eq!(
        book.engagement(&revocable, "E1").unwrap().unwrap_err().code,
        "FA-REF-023"
    );
    assert_eq!(
        book.engagements(&revocable).unwrap().unwrap_err().code,
        "FA-REF-023"
    );
    assert!(book.production(&read_cap, "M1").unwrap().is_ok());
    assert!(book.production(&producer_only, "M1").unwrap().is_ok());
    assert!(book.engagement(&read_cap, "E1").unwrap().is_ok());
    assert!(book.engagement(&producer_only, "E1").unwrap().is_ok());
    assert!(book.engagements(&read_cap).unwrap().is_ok());
    assert!(book.engagements(&producer_only).unwrap().is_ok());

    // 5. Revoked `issue_capability` token must refuse with FA-REF-023 BEFORE
    //    empty-idempotency-key or unbound-issued-capability STRUCTURE checks.
    let root_issuer = Capability::embedded(VId(920), &["issue_capability", "read"]).unwrap();
    let revocable_issuer = fa_policy::Capability::new(
        VId(921),
        fa_policy::Profile::Human,
        &[fa_policy::Op::IssueCapability, fa_policy::Op::Read],
        root_issuer.holder(),
    )
    .unwrap()
    .for_books(&[book.context().book_id])
    .unwrap()
    .holder_bound(fa_policy::possession_digest(&[0x95; 32]));
    book.issue_capability(
        root_issuer.clone(),
        revocable_issuer.clone(),
        jan_10,
        b"wave11-issue-revocable-issuer",
        "Issue revocable issuer for Wave 11 check",
    )
    .unwrap()
    .unwrap();
    book.revoke_capability(
        root_issuer,
        revocable_issuer.commitment().unwrap(),
        jan_10,
        b"wave11-revoke-revocable-issuer",
        "Revoke issuer for Wave 11 check",
    )
    .unwrap()
    .unwrap();
    let revoke_err = book
        .revoke_capability(
            revocable_issuer.clone(),
            [0xaa; 32],
            jan_10,
            b"",
            "empty key must not shadow FA-REF-023",
        )
        .unwrap()
        .unwrap_err();
    assert_eq!(
        (revoke_err.code, revoke_err.exit),
        ("FA-REF-023", fa_journal::exit::SAFETY),
        "revoked issuer must fail revoke_capability BEFORE empty-key STRUCTURE check"
    );
    let unbound_child = fa_policy::Capability::new(
        VId(922),
        fa_policy::Profile::Human,
        &[fa_policy::Op::Read],
        VId(999),
    )
    .unwrap();
    let issue_err = book
        .issue_capability(
            revocable_issuer.clone(),
            unbound_child,
            jan_10,
            b"",
            "bad child must not shadow FA-REF-023",
        )
        .unwrap()
        .unwrap_err();
    assert_eq!(
        (issue_err.code, issue_err.exit),
        ("FA-REF-023", fa_journal::exit::SAFETY),
        "revoked issuer must fail issue_capability BEFORE child STRUCTURE check"
    );

    // 6. Wave 12 capability ratchet: `Book::evaluate_register_equals` and
    //    `Book::assertion_holds` enforce Read or whole-book trunk Reconcile
    //    (refusing missing op, Agent, scoped Reconcile, and revoked tokens).
    let eval_cell = fa_registers::EntityCellKey {
        account: cash,
        unit_id: usd.0,
        period: "FY2026-P01".into(),
        entity: None,
    };
    let agent_reconcile = fa_policy::Capability::new(
        VId(923),
        fa_policy::Profile::Agent,
        &[fa_policy::Op::Reconcile],
        principal,
    )
    .unwrap();
    let scoped_reconcile = Capability::embedded(principal, &["reconcile"])
        .unwrap()
        .for_periods(&["FY2026-P01"])
        .unwrap();
    let reconcile_only = Capability::embedded(principal, &["reconcile"]).unwrap();
    let reconcile_issuer =
        Capability::embedded(VId(924), &["issue_capability", "reconcile"]).unwrap();
    let revocable_reconcile = fa_policy::Capability::new(
        VId(925),
        fa_policy::Profile::Human,
        &[fa_policy::Op::Reconcile],
        reconcile_issuer.holder(),
    )
    .unwrap()
    .for_books(&[book.context().book_id])
    .unwrap()
    .holder_bound(fa_policy::possession_digest(&[0x96; 32]));
    book.issue_capability(
        reconcile_issuer.clone(),
        revocable_reconcile.clone(),
        jan_10,
        b"wave12-issue-revocable-reconcile",
        "Issue revocable reconciler for Wave 12 check",
    )
    .unwrap()
    .unwrap();
    book.revoke_capability(
        reconcile_issuer,
        revocable_reconcile.commitment().unwrap(),
        jan_10,
        b"wave12-revoke-revocable-reconcile",
        "Revoke reconciler for Wave 12 check",
    )
    .unwrap()
    .unwrap();
    for denied in [
        &no_read_cap,
        &p01_periods_only,
        &agent_reconcile,
        &scoped_reconcile,
    ] {
        assert_eq!(
            book.evaluate_register_equals(denied, &eval_cell, None)
                .unwrap()
                .unwrap_err()
                .exit,
            fa_journal::exit::SAFETY,
            "evaluate_register_equals must refuse unauthorized or scoped capability"
        );
        assert_eq!(
            book.assertion_holds(denied, VId(0xdead))
                .unwrap()
                .unwrap_err()
                .exit,
            fa_journal::exit::SAFETY,
            "assertion_holds must refuse unauthorized or scoped capability"
        );
    }
    for revoked_cap in [&revocable_issuer, &revocable_reconcile] {
        assert_eq!(
            book.evaluate_register_equals(revoked_cap, &eval_cell, None)
                .unwrap()
                .unwrap_err()
                .code,
            "FA-REF-023",
            "evaluate_register_equals must return FA-REF-023 for revoked Read or Reconcile"
        );
        assert_eq!(
            book.assertion_holds(revoked_cap, VId(0xdead))
                .unwrap()
                .unwrap_err()
                .code,
            "FA-REF-023",
            "assertion_holds must return FA-REF-023 for revoked Read or Reconcile"
        );
    }
    let eval_by_read = book
        .evaluate_register_equals(&read_cap, &eval_cell, None)
        .unwrap()
        .unwrap();
    let eval_by_reconcile = book
        .evaluate_register_equals(&reconcile_only, &eval_cell, None)
        .unwrap()
        .unwrap();
    assert_eq!(eval_by_read, eval_by_reconcile);
    assert_eq!(eval_by_read.amount.mantissa, 10_000);

    // 7. Maintained-register fast path also observes caller Cx cancellation.
    let maintain = Capability::embedded(principal, &["read", "verify", "maintain"]).unwrap();
    book.advance_registers(principal, &maintain, "FY2026-P01")
        .unwrap()
        .unwrap();
    let maint_cx = rt.request_cx_with_budget(Budget::INFINITE);
    let maint_scope = book
        .read_scope_in(&maint_cx, principal, &read_cap)
        .unwrap()
        .unwrap();
    let (tb_served, served) = maint_scope
        .trial_balance_served(&["FY2026-P01".into()])
        .unwrap()
        .unwrap();
    assert!(matches!(served, fa_registers::Served::Maintained(_)));
    assert_eq!(
        tb_served
            .rows
            .iter()
            .find(|r| r.code == "1000")
            .unwrap()
            .debits,
        10_000
    );
    maint_cx.set_cancel_requested(true);
    assert!(
        matches!(
            maint_scope.trial_balance_at_coordinate(&Coordinate::period("FY2026-P01")),
            Err(BookError::Context(_))
        ),
        "cancelling Cx must abort maintained-register trial_balance_at_coordinate"
    );
}

#[test]
fn zset_bitemporal_projection_matches_full_snapshot_refold_and_scales_incrementally() {
    let book_id = Id128([0x88; 16]);
    let mut book = Book::create_memory(
        BookKeys::for_development(0x88),
        BookSpec {
            book_id,
            name: "Z-set projection equivalence book".into(),
            base_unit: fa_money::UnitRegistry::with_defaults()
                .lookup("USD")
                .unwrap(),
            calendar: FiscalCalendar::monthly("zset-eq", 1, 1).unwrap(),
            time_zone_policy: None,
            entities: Vec::new(),
            opening_date: None,
        },
        Entropy::deterministic(0x88),
    )
    .unwrap();
    let usd = book.context().units.lookup("USD").unwrap();
    let principal = VId(880);
    let schema = Capability::embedded(
        principal,
        &["schema_change", "close", "read", "post", "witness"],
    )
    .unwrap();
    let post_cap = Capability::embedded(principal, &["post"]).unwrap();
    let jan_01 = DateDay::from_ymd(2026, 1, 1).unwrap();
    let jan_15 = DateDay::from_ymd(2026, 1, 15).unwrap();
    let jan_20 = DateDay::from_ymd(2026, 1, 20).unwrap();
    let feb_15 = DateDay::from_ymd(2026, 2, 15).unwrap();
    let feb_20 = DateDay::from_ymd(2026, 2, 20).unwrap();

    book.install_chart(
        &[
            AccountSpec {
                code: "1000".into(),
                name: "Cash".into(),
                account_type: fa_model::AccountType::ASSET.0,
                normal_balance: 0,
                is_leaf: true,
                unit_policy: UnitPolicy::Single(usd),
                parent_code: None,
                limit: None,
            },
            AccountSpec {
                code: "4000".into(),
                name: "Revenue".into(),
                account_type: fa_model::AccountType::REVENUE.0,
                normal_balance: 1,
                is_leaf: true,
                unit_policy: UnitPolicy::Single(usd),
                parent_code: None,
                limit: None,
            },
        ],
        principal,
        jan_01,
        b"zset-chart",
        &schema,
    )
    .unwrap()
    .unwrap();
    book.create_periods(2026, principal, &schema)
        .unwrap()
        .unwrap();
    for p in ["FY2026-P01", "FY2026-P02"] {
        book.transition_period(
            p,
            fa_time::PeriodTransition::Open,
            principal,
            1,
            format!("open-{p}").as_bytes(),
            &schema,
        )
        .unwrap()
        .unwrap();
    }
    let doc = fa_journal::Document {
        book_id,
        kind: 1,
        mime: "text/plain".into(),
        grade: 3,
        retrieved_by: principal,
        bytes: b"zset projection source".to_vec(),
    };
    book.add_document(&doc).unwrap().unwrap();
    let ev = doc.evidence_ref(1);

    // Record two real REA parties and a valid-time CONTROLS edge `[2026-01-15, 2026-02-15)`.
    let holdco = book
        .create_party(
            &fa_model::PartySpec {
                code: "HOLDCO".into(),
                kind: fa_model::PartyKind::RelatedEntity,
                name: book.seal_text("HoldCo LLC").unwrap(),
                identifiers: Vec::new(),
                external_ids: Vec::new(),
            },
            principal,
            jan_01,
            b"zset-party-holdco",
            &schema,
        )
        .unwrap()
        .unwrap()
        .target_vid;
    let opco = book
        .create_party(
            &fa_model::PartySpec {
                code: "OPCO".into(),
                kind: fa_model::PartyKind::RelatedEntity,
                name: book.seal_text("OpCo Inc").unwrap(),
                identifiers: Vec::new(),
                external_ids: Vec::new(),
            },
            principal,
            jan_01,
            b"zset-party-opco",
            &schema,
        )
        .unwrap()
        .unwrap()
        .target_vid;
    book.record_relationship(
        &fa_model::RelationshipSpec {
            from: holdco,
            to: opco,
            kind: fa_model::RelationshipKind::Controls,
            basis: "majority_voting_control".into(),
            valid_from: jan_15,
            valid_to: Some(feb_15),
        },
        principal,
        jan_15,
        b"zset-controls-edge",
        &schema,
    )
    .unwrap()
    .unwrap();

    let cash = account_vid(book_id, "1000");
    let rev = account_vid(book_id, "4000");
    let post_batch = |book: &mut Book, start: u32, count: u32, day: DateDay| {
        for i in start..(start + count) {
            let amount = i128::from(i + 1) * 100;
            let legs = vec![
                LegPayload::simple(Side::Debit, cash, Amount::new(usd, amount)),
                LegPayload::simple(Side::Credit, rev, Amount::new(usd, amount)),
            ];
            let proposal = EntryPayload {
                schema_minor: fa_model::entry::SCHEMA_MINOR,
                book_id,
                branch_id: Id128::TRUNK,
                class: EntryClass::ORIGINAL,
                effective_date: day,
                document_date: Some(day),
                description: book.seal_text(&format!("zset sale {i}")).unwrap(),
                effective_period: None,
                unit_totals: EntryPayload::fold_unit_totals(&legs).unwrap(),
                legs,
                control: None,
                base_totals: None,
                idempotency_key: format!("zset-sale-{i}").into_bytes(),
                origin: EntryOrigin::Intent {
                    intent_oid: Oid([0x88; 32]),
                    intent_kind: 1,
                },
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
                capability: post_cap.clone(),
            })
            .unwrap()
            .unwrap();
        }
    };

    // Batch 1: 40 entries in January (> 2 Fenwick chunks of size 16).
    post_batch(&mut book, 0, 40, jan_20);
    let seq_batch1 = book_head(&book);

    let read_cap = Capability::embedded(principal, &["read"]).unwrap();
    let scoped_read_cap = Capability::embedded(principal, &["read"])
        .unwrap()
        .for_periods(&["FY2026-P01"])
        .unwrap();

    let mut index = fa_registers::BitemporalProjectionIndex::new(book_id);
    // Doctrine #8: period-scoped capability must be refused before observing whole-book projection.
    assert_eq!(
        book.advance_projection_index(&scoped_read_cap, &mut index, None)
            .unwrap()
            .unwrap_err()
            .exit,
        fa_journal::exit::SAFETY
    );
    let work1 = book
        .advance_projection_index(&read_cap, &mut index, None)
        .unwrap()
        .unwrap();
    assert_eq!(index.watermark(), seq_batch1);
    assert!(work1.delta_commits_ingested >= 40);

    // Exact bit-for-bit equivalence: incremental index == rebuild_from_db == full Snapshot::read refold.
    let slice1 = book
        .verify_projection_index(&read_cap, &index, Some(seq_batch1), None, None)
        .unwrap()
        .unwrap();
    assert!(
        slice1.work.fenwick_blocks_read <= 4,
        "expected O(log N) Fenwick blocks, saw {}",
        slice1.work.fenwick_blocks_read
    );
    assert!(slice1.work.tail_deltas_read < fa_registers::FENWICK_CHUNK_SIZE as u64);

    // Historical CONTROLS edge semantics preserved: active on Jan 20, inactive on Feb 20.
    let (controls_jan, _) =
        Book::query_projection_controls(&index, Id128::TRUNK, seq_batch1, jan_20).unwrap();
    assert_eq!(controls_jan.len(), 1);
    assert_eq!(controls_jan[0].from, holdco);
    assert_eq!(controls_jan[0].to, opco);
    assert_eq!(controls_jan[0].rel_kind, fa_registers::REL_KIND_CONTROLS);

    let (controls_feb, _) =
        Book::query_projection_controls(&index, Id128::TRUNK, seq_batch1, feb_20).unwrap();
    assert!(controls_feb.is_empty());

    // Batch 2: 20 more entries in February; incremental advance ingests ONLY the 20 new commits!
    post_batch(&mut book, 40, 20, feb_20);
    let seq_batch2 = book_head(&book);
    let work2 = book
        .advance_projection_index(&read_cap, &mut index, None)
        .unwrap()
        .unwrap();
    assert_eq!(
        work2.delta_commits_ingested, 20,
        "incremental delta_since must ingest only the 20 new commits, not full history"
    );
    assert_eq!(work2.entries_decoded, 20);

    // Both historical seq_batch1 and current seq_batch2 match independent full Snapshot refolds,
    // including effective-date range filtering (February only).
    let slice_hist = book
        .verify_projection_index(&read_cap, &index, Some(seq_batch1), None, None)
        .unwrap()
        .unwrap();
    assert_eq!(slice_hist.digest, slice1.digest);
    let slice_head = book
        .verify_projection_index(&read_cap, &index, Some(seq_batch2), None, None)
        .unwrap()
        .unwrap();
    assert_ne!(slice_head.digest, slice1.digest);
    let slice_feb_only = book
        .verify_projection_index(
            &read_cap,
            &index,
            Some(seq_batch2),
            Some(feb_15),
            Some(feb_20),
        )
        .unwrap()
        .unwrap();
    assert_eq!(
        slice_feb_only.zset.weight_of(&fa_registers::ProjectionKey {
            book_id,
            branch_id: Id128::TRUNK,
            effective_date: feb_20,
            kind: fa_registers::ProjectionKind::AccountPostingIncidence {
                account: cash,
                unit_id: usd.0,
            },
        }),
        20
    );

    // Deterministic rebuild equals incrementally maintained index byte-for-byte (FA-INV-04).
    let rebuilt = book
        .rebuild_projection_index(&read_cap, Some(seq_batch2))
        .unwrap()
        .unwrap();
    let rebuilt_slice = rebuilt
        .query_at(Id128::TRUNK, seq_batch2, None, None)
        .unwrap();
    assert_eq!(rebuilt_slice.digest, slice_head.digest);

    // Negative control: mutating the derived index is caught by verify_projection_index.
    let mut poisoned = fa_registers::BitemporalProjectionIndex::new(book_id);
    let mut fake_delta = fa_registers::ZSet::new();
    fake_delta
        .add_weight(
            fa_registers::ProjectionKey {
                book_id,
                branch_id: Id128::TRUNK,
                effective_date: jan_20,
                kind: fa_registers::ProjectionKind::AccountPostingIncidence {
                    account: cash,
                    unit_id: usd.0,
                },
            },
            999,
        )
        .unwrap();
    poisoned
        .append_commit_delta(seq_batch2, 1, fake_delta)
        .unwrap();
    assert!(
        book.verify_projection_index(&read_cap, &poisoned, Some(seq_batch2), None, None)
            .is_err(),
        "poisoned derived Z-set projection must fail verification against full refold"
    );
}

#[test]
fn zset_bitemporal_projection_honors_migration_activation_abandonment_and_window_bounds() {
    use fa_journal::migration::kind;

    let read_cap = Capability::embedded(VId(1), &["read"]).unwrap();

    // 1. OpeningOnly: staged chunk is invisible until FINALIZE, stays invisible on ABANDON,
    // and historical known_at queries before FINALIZE remain invisible after FINALIZE (FA-INV-07).
    for outcome in [kind::ABANDON, kind::FINALIZE] {
        let (mut book, usd, evidence, body) = certificate_migration_fixture(false);
        let cash = account_vid(body.book_id, "1000");
        let run = certificate_open_run(&mut book, evidence, &body);
        certificate_stage_chunk(&mut book, evidence, &body, "FY2026-OPEN", body.opening_date);
        let seq_staged = book_head(&book);

        let mut inc_index = fa_registers::BitemporalProjectionIndex::new(body.book_id);
        book.advance_projection_index(&read_cap, &mut inc_index, None)
            .unwrap()
            .unwrap();
        let staged_slice = book
            .verify_projection_index(&read_cap, &inc_index, Some(seq_staged), None, None)
            .unwrap()
            .unwrap();
        let cash_key = fa_registers::ProjectionKey {
            book_id: body.book_id,
            branch_id: Id128::TRUNK,
            effective_date: body.opening_date,
            kind: fa_registers::ProjectionKind::AccountPostingIncidence {
                account: cash,
                unit_id: usd.0,
            },
        };
        assert_eq!(
            staged_slice.zset.weight_of(&cash_key),
            0,
            "staged migration chunk must be invisible before finalization"
        );

        // Also start a rebuilt index at seq_staged so we prove rebuild -> advance continuity.
        let mut rebuilt_then_advanced = book
            .rebuild_projection_index(&read_cap, Some(seq_staged))
            .unwrap()
            .unwrap();

        // Future CommitSeq must be refused cleanly without mutating watermark.
        let future_seq = CommitSeq(seq_staged.0 + 999);
        assert!(
            book.advance_projection_index(&read_cap, &mut inc_index, Some(future_seq))
                .is_err(),
            "future CommitSeq must be refused"
        );
        assert_eq!(inc_index.watermark(), seq_staged);

        // Inverted effective-date window must yield an empty Z-set on both paths.
        let inverted = book
            .verify_projection_index(
                &read_cap,
                &inc_index,
                Some(seq_staged),
                Some(DateDay::from_ymd(2026, 2, 1).unwrap()),
                Some(DateDay::from_ymd(2026, 1, 1).unwrap()),
            )
            .unwrap()
            .unwrap();
        assert_eq!(inverted.zset.support_len(), 0);

        // Transition the migration run (FINALIZE or ABANDON) and advance both indexes.
        certificate_transition_run(&mut book, run, outcome);
        let seq_after = book_head(&book);
        book.advance_projection_index(&read_cap, &mut inc_index, None)
            .unwrap()
            .unwrap();
        book.advance_projection_index(&read_cap, &mut rebuilt_then_advanced, None)
            .unwrap()
            .unwrap();

        let after_inc = book
            .verify_projection_index(&read_cap, &inc_index, Some(seq_after), None, None)
            .unwrap()
            .unwrap();
        let after_rebuilt_adv = book
            .verify_projection_index(
                &read_cap,
                &rebuilt_then_advanced,
                Some(seq_after),
                None,
                None,
            )
            .unwrap()
            .unwrap();
        assert_eq!(after_inc.digest, after_rebuilt_adv.digest);

        // Fresh full rebuild at seq_after must match byte-for-byte.
        let fresh_rebuilt = book
            .rebuild_projection_index(&read_cap, Some(seq_after))
            .unwrap()
            .unwrap();
        let after_fresh = fresh_rebuilt
            .query_at(Id128::TRUNK, seq_after, None, None)
            .unwrap();
        assert_eq!(after_inc.digest, after_fresh.digest);

        let expected_weight = if outcome == kind::FINALIZE { 1 } else { 0 };
        assert_eq!(after_inc.zset.weight_of(&cash_key), expected_weight);

        // Historical query at seq_staged MUST remain invisible even after FINALIZE.
        let hist_before_finalize = book
            .verify_projection_index(&read_cap, &inc_index, Some(seq_staged), None, None)
            .unwrap()
            .unwrap();
        assert_eq!(hist_before_finalize.zset.weight_of(&cash_key), 0);
    }

    // 2. Non-sole FullDetail (Ruling 3675 F3): pre-opening chunk stays invisible even after
    // FINALIZE while opening-day chunk becomes visible, matching Snapshot::read bit-for-bit.
    let (mut book, usd, evidence, body) = certificate_migration_fixture(true);
    let cash = account_vid(body.book_id, "1000");
    let pre_opening = DateDay::from_ymd(2025, 12, 15).unwrap();
    let run = certificate_open_run(&mut book, evidence, &body);
    certificate_stage_chunk(&mut book, evidence, &body, "FY2026-OPEN", body.opening_date);
    certificate_stage_chunk(&mut book, evidence, &body, "FY2025-P12", pre_opening);
    certificate_transition_run(&mut book, run, kind::FINALIZE);
    let seq_final = book_head(&book);

    let mut full_detail_index = fa_registers::BitemporalProjectionIndex::new(body.book_id);
    book.advance_projection_index(&read_cap, &mut full_detail_index, None)
        .unwrap()
        .unwrap();
    let verified = book
        .verify_projection_index(&read_cap, &full_detail_index, Some(seq_final), None, None)
        .unwrap()
        .unwrap();
    let pre_key = fa_registers::ProjectionKey {
        book_id: body.book_id,
        branch_id: Id128::TRUNK,
        effective_date: pre_opening,
        kind: fa_registers::ProjectionKind::AccountPostingIncidence {
            account: cash,
            unit_id: usd.0,
        },
    };
    let open_key = fa_registers::ProjectionKey {
        book_id: body.book_id,
        branch_id: Id128::TRUNK,
        effective_date: body.opening_date,
        kind: fa_registers::ProjectionKind::AccountPostingIncidence {
            account: cash,
            unit_id: usd.0,
        },
    };
    assert_eq!(
        verified.zset.weight_of(&pre_key),
        0,
        "pre-opening non-sole FullDetail chunk must remain excluded after FINALIZE"
    );
    assert_eq!(
        verified.zset.weight_of(&open_key),
        1,
        "opening-day FullDetail chunk must activate on FINALIZE"
    );
    let rebuilt_full = book
        .rebuild_projection_index(&read_cap, Some(seq_final))
        .unwrap()
        .unwrap();
    assert_eq!(
        rebuilt_full
            .query_at(Id128::TRUNK, seq_final, None, None)
            .unwrap()
            .digest,
        verified.digest
    );
}

/// `fa-zc5w` Doctrine 8 regression covering all 13 newly capability-gated
/// `Book` read methods removed from `LEGACY_UNSCOPED_BOOK_READS`: missing
/// `Op::Read` (`FA-REF-011`), account-scoped caveats (`FA-REF-023`), and
/// `known_at` ceiling caveats on coordinate-aware reads are refused before
/// observing book state, while full `Op::Read` succeeds on every method.
#[test]
fn doctrine_8_gates_all_thirteen_migrated_book_reads() {
    let (mut book, _unit, _day, entry_vid) = certified_fixture();
    let head = book_head(&book);
    assert!(head > CommitSeq(1));
    let principal = VId(71);
    let read_cap = Capability::embedded(principal, &["read"]).unwrap();
    let no_read_cap = Capability::embedded(principal, &["post"]).unwrap();
    let scoped_cap = Capability::embedded(principal, &["read"])
        .unwrap()
        .for_accounts(&["1000"])
        .unwrap();
    let capped_seq_cap = Capability::embedded(principal, &["read"])
        .unwrap()
        .known_at_most(CommitSeq(1));

    let cash = account_vid(book.context().book_id, "1000");
    let event_vid = fa_model::event_vid(book.context().book_id, "EV-NONE");
    let zero_commitment = [0u8; 32];
    let clean_scores = [10i128, 20, 30, 40, 50, 60, 70, 80, 90, 100];
    let labeled = [(10i128, false), (120, true)];
    let candidates = [50i128, 100];

    // 1. Missing Op::Read -> FA-REF-011 before storage observation on all 13 methods.
    assert_eq!(
        book.issued_capabilities(&no_read_cap)
            .unwrap()
            .unwrap_err()
            .code,
        "FA-REF-011"
    );
    assert_eq!(
        book.issued_capability(&no_read_cap, &zero_commitment)
            .unwrap()
            .unwrap_err()
            .code,
        "FA-REF-011"
    );
    assert_eq!(
        book.drafts(&no_read_cap).unwrap().unwrap_err().code,
        "FA-REF-011"
    );
    assert_eq!(
        book.calibrate_procedure_threshold(
            &no_read_cap,
            "jet.round_amounts",
            "round_power",
            &clean_scores,
            &labeled,
            &candidates,
            1000,
            500,
            None,
        )
        .unwrap()
        .unwrap_err()
        .code,
        "FA-REF-011"
    );
    assert_eq!(
        book.verify_retention_policies(&no_read_cap)
            .unwrap()
            .unwrap_err()
            .code,
        "FA-REF-011"
    );
    assert_eq!(
        book.verify_registers_each(&no_read_cap, &["FY2026-P03"])
            .unwrap()
            .unwrap_err()
            .code,
        "FA-REF-011"
    );
    assert_eq!(
        book.verify_entities(&no_read_cap, "FY2026-P03")
            .unwrap()
            .unwrap_err()
            .code,
        "FA-REF-011"
    );
    assert_eq!(
        book.verify_entities_each(&no_read_cap, &["FY2026-P03"])
            .unwrap()
            .unwrap_err()
            .code,
        "FA-REF-011"
    );
    assert_eq!(
        book.read_event(&no_read_cap, event_vid, None)
            .unwrap()
            .unwrap_err()
            .code,
        "FA-REF-011"
    );
    assert_eq!(
        book.superseded_by(&no_read_cap, entry_vid)
            .unwrap()
            .unwrap_err()
            .code,
        "FA-REF-011"
    );
    assert_eq!(
        book.explain_entry_evidence(&no_read_cap, entry_vid)
            .unwrap()
            .unwrap_err()
            .code,
        "FA-REF-011"
    );
    assert_eq!(
        book.verify_availability(&no_read_cap)
            .unwrap()
            .unwrap_err()
            .code,
        "FA-REF-011"
    );
    assert_eq!(
        book.verify_search(&no_read_cap, None, &[])
            .unwrap()
            .unwrap_err()
            .code,
        "FA-REF-011"
    );
    assert_eq!(
        book.flow_of_funds_exhibit(&no_read_cap, cash, entry_vid, None, None)
            .unwrap()
            .unwrap_err()
            .code,
        "FA-REF-011"
    );

    // 2. Account-scoped caveat -> FA-REF-011 (OutOfScope) before storage observation on all 13 methods.
    assert_eq!(
        book.issued_capabilities(&scoped_cap)
            .unwrap()
            .unwrap_err()
            .code,
        "FA-REF-011"
    );
    assert_eq!(
        book.issued_capability(&scoped_cap, &zero_commitment)
            .unwrap()
            .unwrap_err()
            .code,
        "FA-REF-011"
    );
    assert_eq!(
        book.drafts(&scoped_cap).unwrap().unwrap_err().code,
        "FA-REF-011"
    );
    assert_eq!(
        book.calibrate_procedure_threshold(
            &scoped_cap,
            "jet.round_amounts",
            "round_power",
            &clean_scores,
            &labeled,
            &candidates,
            1000,
            500,
            None,
        )
        .unwrap()
        .unwrap_err()
        .code,
        "FA-REF-011"
    );
    assert_eq!(
        book.verify_retention_policies(&scoped_cap)
            .unwrap()
            .unwrap_err()
            .code,
        "FA-REF-011"
    );
    assert_eq!(
        book.verify_registers_each(&scoped_cap, &["FY2026-P03"])
            .unwrap()
            .unwrap_err()
            .code,
        "FA-REF-011"
    );
    assert_eq!(
        book.verify_entities(&scoped_cap, "FY2026-P03")
            .unwrap()
            .unwrap_err()
            .code,
        "FA-REF-011"
    );
    assert_eq!(
        book.verify_entities_each(&scoped_cap, &["FY2026-P03"])
            .unwrap()
            .unwrap_err()
            .code,
        "FA-REF-011"
    );
    assert_eq!(
        book.read_event(&scoped_cap, event_vid, None)
            .unwrap()
            .unwrap_err()
            .code,
        "FA-REF-011"
    );
    assert_eq!(
        book.superseded_by(&scoped_cap, entry_vid)
            .unwrap()
            .unwrap_err()
            .code,
        "FA-REF-011"
    );
    assert_eq!(
        book.explain_entry_evidence(&scoped_cap, entry_vid)
            .unwrap()
            .unwrap_err()
            .code,
        "FA-REF-011"
    );
    assert_eq!(
        book.verify_availability(&scoped_cap)
            .unwrap()
            .unwrap_err()
            .code,
        "FA-REF-011"
    );
    assert_eq!(
        book.verify_search(&scoped_cap, None, &[])
            .unwrap()
            .unwrap_err()
            .code,
        "FA-REF-011"
    );
    assert_eq!(
        book.flow_of_funds_exhibit(&scoped_cap, cash, entry_vid, None, None)
            .unwrap()
            .unwrap_err()
            .code,
        "FA-REF-011"
    );

    // 3. known_at ceiling caveat on coordinate-aware reads -> FA-REF-011 (OutOfScope).
    assert_eq!(
        book.read_event(&capped_seq_cap, event_vid, Some(head))
            .unwrap()
            .unwrap_err()
            .code,
        "FA-REF-011"
    );
    assert_eq!(
        book.verify_search(&capped_seq_cap, Some(head), &[])
            .unwrap()
            .unwrap_err()
            .code,
        "FA-REF-011"
    );
    assert_eq!(
        book.flow_of_funds_exhibit(&capped_seq_cap, cash, entry_vid, Some(head), None)
            .unwrap()
            .unwrap_err()
            .code,
        "FA-REF-011"
    );

    // 4. Positive: whole-book Op::Read succeeds on all 13 methods.
    assert!(
        book.issued_capabilities(&read_cap)
            .unwrap()
            .unwrap()
            .is_empty()
    );
    assert!(
        book.issued_capability(&read_cap, &zero_commitment)
            .unwrap()
            .unwrap()
            .is_none()
    );
    assert!(book.drafts(&read_cap).unwrap().unwrap().is_empty());
    let cal = book
        .calibrate_procedure_threshold(
            &read_cap,
            "jet.round_amounts",
            "round_power",
            &clean_scores,
            &labeled,
            &candidates,
            1000,
            500,
            None,
        )
        .unwrap()
        .unwrap();
    assert_eq!(cal.procedure_id, "jet.round_amounts");
    assert!(
        book.verify_retention_policies(&read_cap)
            .unwrap()
            .unwrap()
            .is_green()
    );
    let regs = book
        .verify_registers_each(&read_cap, &["FY2026-P03"])
        .unwrap()
        .unwrap();
    assert_eq!(regs.len(), 1);
    assert!(regs[0].as_ref().unwrap().is_green());
    assert!(
        book.verify_entities(&read_cap, "FY2026-P03")
            .unwrap()
            .unwrap()
            .is_green()
    );
    assert!(
        book.read_event(&read_cap, event_vid, Some(head))
            .unwrap()
            .unwrap()
            .is_none()
    );
    assert!(
        book.superseded_by(&read_cap, entry_vid)
            .unwrap()
            .unwrap()
            .is_empty()
    );
    assert!(
        book.explain_entry_evidence(&read_cap, entry_vid)
            .unwrap()
            .unwrap()
            .is_some()
    );
    assert!(
        book.verify_availability(&read_cap)
            .unwrap()
            .unwrap()
            .drift
            .is_empty()
    );
    assert!(
        book.verify_search(&read_cap, Some(head), &[])
            .unwrap()
            .unwrap()
            .entries
            >= 1
    );
    let exhibit = book
        .flow_of_funds_exhibit(&read_cap, cash, entry_vid, Some(head), None)
        .unwrap()
        .unwrap();
    assert_eq!(exhibit.known_at, head.0);
}

/// `fa-zc5w` Doctrine 8 regression covering all 10 newly capability-gated
/// `Book` read/plan methods removed from `LEGACY_UNSCOPED_BOOK_READS` in
/// Mission 48 (42 -> 32): missing `Op::Read`, missing `Op::Migrate`,
/// account/period scope caveats, and `known_at_most` frontier caveats are
/// refused before observing book state, while authorized capabilities succeed.
#[test]
fn doctrine_8_gates_all_ten_mission_48_migrated_book_reads() {
    let (mut book, _usd, day, entry_vid) = certified_fixture();
    let principal = VId(71);
    let schema_cap = Capability::embedded(principal, &["schema_change"]).unwrap();
    book.open_account(
        &AccountSpec {
            code: "1400".into(),
            name: "Lots".into(),
            account_type: 1,
            normal_balance: 0,
            is_leaf: true,
            unit_policy: UnitPolicy::AnyUnit,
            parent_code: None,
            limit: None,
        },
        day,
        None,
        principal,
        day,
        b"m48-open-lots",
        &schema_cap,
    )
    .unwrap()
    .unwrap();
    let base_ns = 1_773_532_800_000_000_000u64;
    certificate_tick(&mut book, base_ns + 100, true);
    let upper_tick = certificate_tick(&mut book, base_ns + 110, true);
    let head = book_head(&book);
    assert!(head > CommitSeq(1));

    let read_cap = Capability::embedded(principal, &["read"]).unwrap();
    let mig_cap = Capability::embedded(principal, &["read", "migrate"]).unwrap();
    let no_read_cap = Capability::embedded(principal, &["post"]).unwrap();
    let mig_no_read_cap = Capability::embedded(principal, &["migrate"]).unwrap();
    let account_scoped_cap = Capability::embedded(principal, &["read"])
        .unwrap()
        .for_accounts(&["1000"])
        .unwrap();
    let p03_only_cap = Capability::embedded(principal, &["read"])
        .unwrap()
        .for_periods(&["FY2026-P03"])
        .unwrap();
    let p04_only_cap = Capability::embedded(principal, &["read"])
        .unwrap()
        .for_periods(&["FY2026-P04"])
        .unwrap();
    let capped_seq_cap = Capability::embedded(principal, &["read"])
        .unwrap()
        .known_at_most(CommitSeq(1));
    let before_upper_cap = Capability::embedded(principal, &["read"])
        .unwrap()
        .known_at_most(CommitSeq(upper_tick.recorded_at.0 - 1));

    let lot_account = account_vid(book.context().book_id, "1400");
    let buckets = crate::AgingBuckets::thirty_day();
    let tb_p03 = crate::TrialBalanceSelection::Periods(vec!["FY2026-P03".into()]);
    let stmt_p03 = crate::StatementSelection {
        definition: fa_statements::StatementDefinition::embedded("income-statement").unwrap(),
        periods: vec!["FY2026-P03".into()],
        comparative: Vec::new(),
    };

    // Real open migration run to exercise migration_run, migration_tie_out,
    // and plan_migration_transition both negatively and positively.
    let (mut mig_book, _mig_usd, mig_ev, mig_body) = certificate_migration_fixture(false);
    let run_vid = certificate_open_run(&mut mig_book, mig_ev, &mig_body);
    let mig_head = book_head(&mig_book);
    let run_row = mig_book
        .migration_run(&read_cap, run_vid, Some(mig_head))
        .unwrap()
        .unwrap()
        .expect("opened migration run");

    // 1. Missing Op::Read (and missing Op::Migrate on plan_migration_transition) -> FA-REF-011.
    assert_eq!(
        book.explain_entry_lineage(&no_read_cap, entry_vid, None)
            .unwrap()
            .unwrap_err()
            .code,
        "FA-REF-011"
    );
    assert_eq!(
        book.period_transitions(&no_read_cap, "FY2026-P03")
            .unwrap()
            .unwrap_err()
            .code,
        "FA-REF-011"
    );
    assert_eq!(
        book.lots(&no_read_cap, lot_account, None, None)
            .unwrap()
            .unwrap_err()
            .code,
        "FA-REF-011"
    );
    assert_eq!(
        book.open_items_as_of(&no_read_cap, None, day, None)
            .unwrap()
            .unwrap_err()
            .code,
        "FA-REF-011"
    );
    assert_eq!(
        book.due_date_aging(&no_read_cap, None, day, None, &buckets)
            .unwrap()
            .unwrap_err()
            .code,
        "FA-REF-011"
    );
    assert_eq!(
        mig_book
            .migration_run(&no_read_cap, run_vid, None)
            .unwrap()
            .unwrap_err()
            .code,
        "FA-REF-011"
    );
    assert_eq!(
        mig_book
            .migration_tie_out(&no_read_cap, &run_row, None)
            .unwrap()
            .unwrap_err()
            .code,
        "FA-REF-011"
    );
    for denied in [&no_read_cap, &read_cap, &mig_no_read_cap] {
        assert_eq!(
            mig_book
                .plan_migration_transition(
                    denied,
                    run_vid,
                    fa_journal::migration::kind::ABANDON,
                    principal,
                    b"m48-abandon-denied",
                    mig_book.seal_text("denied").unwrap(),
                )
                .unwrap()
                .unwrap_err()
                .code,
            "FA-REF-011"
        );
    }
    assert_eq!(
        book.certify_statement_at_instant(&no_read_cap, stmt_p03.clone(), base_ns + 105)
            .unwrap()
            .unwrap_err()
            .code,
        "FA-REF-011"
    );
    assert_eq!(
        book.certify_trial_balance_at_instant(&no_read_cap, tb_p03.clone(), base_ns + 105)
            .unwrap()
            .unwrap_err()
            .code,
        "FA-REF-011"
    );

    // 2. Scope & known_at frontier caveats -> FA-REF-011 before storage observation.
    assert_eq!(
        book.explain_entry_lineage(&account_scoped_cap, entry_vid, None)
            .unwrap()
            .unwrap_err()
            .code,
        "FA-REF-011"
    );
    assert_eq!(
        book.explain_entry_lineage(&capped_seq_cap, entry_vid, Some(head))
            .unwrap()
            .unwrap_err()
            .code,
        "FA-REF-011"
    );
    assert_eq!(
        book.period_transitions(&p04_only_cap, "FY2026-P03")
            .unwrap()
            .unwrap_err()
            .code,
        "FA-REF-011"
    );
    assert_eq!(
        book.lots(&account_scoped_cap, lot_account, None, None)
            .unwrap()
            .unwrap_err()
            .code,
        "FA-REF-011"
    );
    assert_eq!(
        book.lots(&capped_seq_cap, lot_account, None, Some(head))
            .unwrap()
            .unwrap_err()
            .code,
        "FA-REF-011"
    );
    assert_eq!(
        book.open_items_as_of(&p04_only_cap, None, day, None)
            .unwrap()
            .unwrap_err()
            .code,
        "FA-REF-011"
    );
    assert_eq!(
        book.open_items_as_of(&capped_seq_cap, None, day, Some(head))
            .unwrap()
            .unwrap_err()
            .code,
        "FA-REF-011"
    );
    assert_eq!(
        book.due_date_aging(&p04_only_cap, None, day, None, &buckets)
            .unwrap()
            .unwrap_err()
            .code,
        "FA-REF-011"
    );
    assert_eq!(
        book.due_date_aging(&capped_seq_cap, None, day, Some(head), &buckets)
            .unwrap()
            .unwrap_err()
            .code,
        "FA-REF-011"
    );
    assert_eq!(
        mig_book
            .migration_run(&account_scoped_cap, run_vid, None)
            .unwrap()
            .unwrap_err()
            .code,
        "FA-REF-011"
    );
    assert_eq!(
        mig_book
            .migration_run(&capped_seq_cap, run_vid, Some(mig_head))
            .unwrap()
            .unwrap_err()
            .code,
        "FA-REF-011"
    );
    assert_eq!(
        mig_book
            .migration_tie_out(&account_scoped_cap, &run_row, None)
            .unwrap()
            .unwrap_err()
            .code,
        "FA-REF-011"
    );
    assert_eq!(
        mig_book
            .migration_tie_out(&capped_seq_cap, &run_row, Some(mig_head))
            .unwrap()
            .unwrap_err()
            .code,
        "FA-REF-011"
    );
    assert_eq!(
        book.certify_statement_at_instant(&p04_only_cap, stmt_p03.clone(), base_ns + 105)
            .unwrap()
            .unwrap_err()
            .code,
        "FA-REF-011"
    );
    assert_eq!(
        book.certify_statement_at_instant(&before_upper_cap, stmt_p03.clone(), base_ns + 105)
            .unwrap()
            .unwrap_err()
            .code,
        "FA-REF-011"
    );
    assert_eq!(
        book.certify_trial_balance_at_instant(&p04_only_cap, tb_p03.clone(), base_ns + 105)
            .unwrap()
            .unwrap_err()
            .code,
        "FA-REF-011"
    );
    assert_eq!(
        book.certify_trial_balance_at_instant(&before_upper_cap, tb_p03.clone(), base_ns + 105)
            .unwrap()
            .unwrap_err()
            .code,
        "FA-REF-011"
    );

    // 3. Positive: authorized whole-book AND period-scoped reads succeed across all 10 methods.
    assert!(
        book.explain_entry_lineage(&read_cap, entry_vid, Some(head))
            .unwrap()
            .unwrap()
            .is_some()
    );
    assert!(
        !book
            .period_transitions(&p03_only_cap, "FY2026-P03")
            .unwrap()
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        book.lots(&read_cap, lot_account, None, Some(head))
            .unwrap()
            .unwrap()
            .known_at,
        head
    );
    assert_eq!(
        book.open_items_as_of(&read_cap, None, day, Some(head))
            .unwrap()
            .unwrap()
            .known_at,
        head
    );
    assert_eq!(
        book.due_date_aging(&read_cap, None, day, Some(head), &buckets)
            .unwrap()
            .unwrap()
            .known_at,
        head
    );
    assert_eq!(
        mig_book
            .migration_tie_out(&read_cap, &run_row, Some(mig_head))
            .unwrap()
            .unwrap()
            .chunks
            .len(),
        0
    );
    let abandon_plan = mig_book
        .plan_migration_transition(
            &mig_cap,
            run_vid,
            fa_journal::migration::kind::ABANDON,
            principal,
            b"m48-abandon-ok",
            mig_book.seal_text("abandon m48 run").unwrap(),
        )
        .unwrap()
        .unwrap();
    assert!(abandon_plan.control.is_some());
    assert!(
        book.certify_statement_at_instant(&p03_only_cap, stmt_p03, base_ns + 105)
            .unwrap()
            .is_ok()
    );
    // Stock trial balance through P03 reaches earlier periods (P01/P02/OPEN),
    // so p03_only_cap is refused, while Activity(P03) succeeds for p03_only_cap
    // and stock Periods(P03) succeeds for whole-book read_cap.
    assert_eq!(
        book.certify_trial_balance_at_instant(&p03_only_cap, tb_p03.clone(), base_ns + 105)
            .unwrap()
            .unwrap_err()
            .code,
        "FA-REF-011"
    );
    let tb_activity_p03 = crate::TrialBalanceSelection::Activity(vec!["FY2026-P03".into()]);
    assert!(
        book.certify_trial_balance_at_instant(&p03_only_cap, tb_activity_p03, base_ns + 105)
            .unwrap()
            .is_ok()
    );
    assert!(
        book.certify_trial_balance_at_instant(&read_cap, tb_p03, base_ns + 105)
            .unwrap()
            .is_ok()
    );
}

#[test]
fn doctrine_8_gates_all_seven_mission_49_migrated_book_reads() {
    let (mut book, _usd, day, _entry_vid) = certified_fixture();
    let principal = VId(1);
    let other_principal = VId(2);
    let cash = account_vid(book.context().book_id, "1000");

    // Record two corroborated TimeEvidence ticks around a post so
    // `certify_report_at_instant` exercises upper-bracket frontier admission.
    let base_ns = fa_time::UtcInstant::parse("2026-03-15T00:00:00Z")
        .unwrap()
        .unix_ns();
    let _lower = certificate_tick(&mut book, base_ns + 100, true);
    let before_upper = book_head(&book);
    let _upper = certificate_tick(&mut book, base_ns + 110, true);
    let head = book_head(&book);

    let no_read_cap = Capability::embedded(principal, &["post"]).unwrap();
    let read_cap = Capability::embedded(principal, &["read"]).unwrap();
    let close_cap = Capability::embedded(principal, &["close"]).unwrap();
    let agent_read_cap = Capability::new(
        principal,
        fa_policy::Profile::Agent,
        &[fa_policy::Op::Read],
        principal,
    )
    .unwrap();
    let agent_post_cap = Capability::new(
        principal,
        fa_policy::Profile::Agent,
        &[fa_policy::Op::Post],
        principal,
    )
    .unwrap();
    let account_scoped_cap = Capability::embedded(principal, &["read"])
        .unwrap()
        .for_accounts(&["1000"])
        .unwrap();
    let p03_only_cap = Capability::embedded(principal, &["read"])
        .unwrap()
        .for_periods(&["FY2026-P03"])
        .unwrap();
    let p04_only_cap = Capability::embedded(principal, &["read"])
        .unwrap()
        .for_periods(&["FY2026-P04"])
        .unwrap();
    let p04_close_cap = Capability::embedded(principal, &["close"])
        .unwrap()
        .for_periods(&["FY2026-P04"])
        .unwrap();
    let original_only_read_cap = Capability::embedded(principal, &["read"])
        .unwrap()
        .for_classes(&[fa_model::EntryClass::ORIGINAL])
        .unwrap();
    let capped_seq_cap = Capability::embedded(principal, &["read"])
        .unwrap()
        .known_at_most(CommitSeq(head.0.saturating_sub(1)));
    let before_upper_cap = Capability::embedded(principal, &["read"])
        .unwrap()
        .known_at_most(before_upper);

    let buckets = crate::AgingBuckets::thirty_day();
    let proc = fa_lantern::jet::RoundAmounts::new().unwrap();
    let explain_p03 = crate::ReportSelection::ExplainBalance {
        account: cash,
        period: "FY2026-P03".into(),
    };
    let open_items_sel = crate::ReportSelection::OpenItems {
        account: Some(cash),
    };

    // 1. Missing required op -> FA-REF-011 before storage observation on all 7 methods.
    assert_eq!(
        book.verify_open_items(&no_read_cap)
            .unwrap()
            .unwrap_err()
            .code,
        "FA-REF-011"
    );
    assert_eq!(
        book.verify_projections(&no_read_cap, None)
            .unwrap()
            .unwrap_err()
            .code,
        "FA-REF-011"
    );
    assert_eq!(
        book.run_procedure(&no_read_cap, &proc, None, None, None)
            .unwrap()
            .unwrap_err()
            .code,
        "FA-REF-011"
    );
    assert_eq!(
        book.effective_date_aging(&no_read_cap, None, day, None, &buckets)
            .unwrap()
            .unwrap_err()
            .code,
        "FA-REF-011"
    );
    assert_eq!(
        book.open_items_report(&no_read_cap, None, None)
            .unwrap()
            .unwrap_err()
            .code,
        "FA-REF-011"
    );
    assert_eq!(
        book.certify_report_at_instant(&no_read_cap, explain_p03.clone(), base_ns + 105)
            .unwrap()
            .unwrap_err()
            .code,
        "FA-REF-011"
    );
    assert_eq!(
        book.plan_transition(
            &no_read_cap,
            "FY2026-P03",
            PeriodTransition::SoftClose,
            principal,
            1,
            b"m49-no-op",
        )
        .unwrap()
        .unwrap_err()
        .code,
        "FA-REF-011"
    );

    // 2. Scope, class, holder, profile, and frontier caveats -> refused before observation.
    assert_eq!(
        book.verify_open_items(&account_scoped_cap)
            .unwrap()
            .unwrap_err()
            .code,
        "FA-REF-011"
    );
    assert_eq!(
        book.verify_projections(&account_scoped_cap, None)
            .unwrap()
            .unwrap_err()
            .code,
        "FA-REF-011"
    );
    assert_eq!(
        book.verify_projections(&capped_seq_cap, Some(head))
            .unwrap()
            .unwrap_err()
            .code,
        "FA-REF-011"
    );
    assert_eq!(
        book.run_procedure(&account_scoped_cap, &proc, None, None, None)
            .unwrap()
            .unwrap_err()
            .code,
        "FA-REF-011"
    );
    assert_eq!(
        book.run_procedure(&capped_seq_cap, &proc, Some(head), None, None)
            .unwrap()
            .unwrap_err()
            .code,
        "FA-REF-011"
    );
    assert_eq!(
        book.effective_date_aging(&p04_only_cap, None, day, None, &buckets)
            .unwrap()
            .unwrap_err()
            .code,
        "FA-REF-011"
    );
    assert_eq!(
        book.effective_date_aging(&capped_seq_cap, None, day, Some(head), &buckets)
            .unwrap()
            .unwrap_err()
            .code,
        "FA-REF-011"
    );
    assert_eq!(
        book.open_items_report(&account_scoped_cap, Some(cash), None)
            .unwrap()
            .unwrap_err()
            .code,
        "FA-REF-011"
    );
    assert_eq!(
        book.open_items_report(&capped_seq_cap, None, Some(head))
            .unwrap()
            .unwrap_err()
            .code,
        "FA-REF-011"
    );
    assert_eq!(
        book.certify_report_at_instant(&p04_only_cap, explain_p03.clone(), base_ns + 105)
            .unwrap()
            .unwrap_err()
            .code,
        "FA-REF-011"
    );
    assert_eq!(
        book.certify_report_at_instant(&before_upper_cap, explain_p03.clone(), base_ns + 105)
            .unwrap()
            .unwrap_err()
            .code,
        "FA-REF-011"
    );
    assert_eq!(
        book.certify_report_at_instant(&p03_only_cap, open_items_sel.clone(), base_ns + 105)
            .unwrap()
            .unwrap_err()
            .code,
        "FA-REF-011"
    );
    assert_eq!(
        book.plan_transition(
            &close_cap,
            "FY2026-P03",
            PeriodTransition::SoftClose,
            other_principal,
            1,
            b"m49-wrong-holder",
        )
        .unwrap()
        .unwrap_err()
        .code,
        "FA-REF-011"
    );
    assert_eq!(
        book.plan_transition(
            &p04_close_cap,
            "FY2026-P03",
            PeriodTransition::SoftClose,
            principal,
            1,
            b"m49-wrong-period",
        )
        .unwrap()
        .unwrap_err()
        .code,
        "FA-REF-011"
    );
    assert_eq!(
        book.plan_transition(
            &original_only_read_cap,
            "FY2026-P03",
            PeriodTransition::SoftClose,
            principal,
            1,
            b"m49-wrong-class",
        )
        .unwrap()
        .unwrap_err()
        .code,
        "FA-REF-011"
    );
    assert_eq!(
        book.plan_transition(
            &capped_seq_cap,
            "FY2026-P03",
            PeriodTransition::SoftClose,
            principal,
            1,
            b"m49-capped-head",
        )
        .unwrap()
        .unwrap_err()
        .code,
        "FA-REF-011"
    );
    assert_eq!(
        book.plan_transition(
            &agent_post_cap,
            "FY2026-P03",
            PeriodTransition::SoftClose,
            principal,
            1,
            b"m49-agent-post",
        )
        .unwrap()
        .unwrap_err()
        .code,
        "FA-REF-013"
    );

    // 3. Positive: authorized calls succeed across all 7 methods (including both
    // direct transition authority and read-only human/agent preview on plan_transition).
    assert!(
        book.verify_open_items(&read_cap)
            .unwrap()
            .unwrap()
            .is_green()
    );
    assert!(
        book.verify_projections(&read_cap, Some(head))
            .unwrap()
            .unwrap()
            .is_green()
    );
    assert_eq!(
        book.run_procedure(&read_cap, &proc, Some(head), None, None)
            .unwrap()
            .unwrap()
            .coordinate
            .known_at,
        head
    );
    assert_eq!(
        book.effective_date_aging(&read_cap, None, day, Some(head), &buckets)
            .unwrap()
            .unwrap()
            .known_at,
        head
    );
    assert_eq!(
        book.open_items_report(&read_cap, Some(cash), Some(head))
            .unwrap()
            .unwrap()
            .known_at,
        head
    );
    assert!(
        book.certify_report_at_instant(&p03_only_cap, explain_p03, base_ns + 105)
            .unwrap()
            .is_ok()
    );
    assert!(
        book.certify_report_at_instant(&read_cap, open_items_sel, base_ns + 105)
            .unwrap()
            .is_ok()
    );
    assert!(
        book.plan_transition(
            &close_cap,
            "FY2026-P03",
            PeriodTransition::SoftClose,
            principal,
            1,
            b"m49-close-ok",
        )
        .unwrap()
        .is_ok()
    );
    assert!(
        book.plan_transition(
            &p03_only_cap,
            "FY2026-P03",
            PeriodTransition::SoftClose,
            principal,
            1,
            b"m49-read-preview-ok",
        )
        .unwrap()
        .is_ok()
    );
    assert!(
        book.plan_transition(
            &agent_read_cap,
            "FY2026-P03",
            PeriodTransition::SoftClose,
            principal,
            1,
            b"m49-agent-read-ok",
        )
        .unwrap()
        .is_ok()
    );
}

#[test]
fn doctrine_8_gates_all_six_mission_50_migrated_book_reads() {
    let (mut book, _, _day, _) = certified_fixture();
    let principal = VId(1);
    let cash = account_vid(book.context().book_id, "1000");

    let base_ns = fa_time::UtcInstant::parse("2026-03-15T00:00:00Z")
        .unwrap()
        .unix_ns();
    certificate_tick(&mut book, base_ns + 100, true);
    let read_cap = Capability::embedded(principal, &["read"]).unwrap();
    let producer_cap = Capability::embedded(principal, &["read", "produce"]).unwrap();

    let income_sel = crate::StatementSelection {
        definition: crate::StatementDefinition::embedded("income-statement").unwrap(),
        periods: vec!["FY2026-P03".into()],
        comparative: Vec::new(),
    };
    let balance_sel = crate::StatementSelection {
        definition: crate::StatementDefinition::embedded("balance-sheet").unwrap(),
        periods: vec!["FY2026-P03".into()],
        comparative: Vec::new(),
    };
    let certified_income = book
        .certify_statement(&read_cap, income_sel.clone(), None)
        .unwrap()
        .unwrap();
    let retained = book
        .retain_certificate(principal, &producer_cap, &certified_income.certificate)
        .unwrap()
        .unwrap();
    let head = book_head(&book);

    let no_read_cap = Capability::embedded(principal, &["post"]).unwrap();
    let p03_only_cap = read_cap.clone().for_periods(&["FY2026-P03"]).unwrap();
    let p04_only_cap = read_cap.clone().for_periods(&["FY2026-P04"]).unwrap();
    let account_scoped_cap = read_cap.clone().for_accounts(&["1000"]).unwrap();
    let capped_seq_cap = read_cap.clone().known_at_most(CommitSeq(head.0 - 1));

    // 1. Missing Read op -> FA-REF-011 across all 6 migrated methods.
    assert_eq!(
        book.explain_balance(&no_read_cap, cash, "FY2026-P03", None)
            .unwrap()
            .unwrap_err()
            .code,
        "FA-REF-011"
    );
    assert_eq!(
        book.search(&no_read_cap, "rent", None, &[], None)
            .unwrap()
            .unwrap_err()
            .code,
        "FA-REF-011"
    );
    assert_eq!(
        book.certify_statement(&no_read_cap, income_sel.clone(), None)
            .unwrap()
            .unwrap_err()
            .code,
        "FA-REF-011"
    );
    assert_eq!(
        book.resolve_known_at_instant(&no_read_cap, base_ns + 105)
            .unwrap()
            .unwrap_err()
            .code,
        "FA-REF-011"
    );
    assert_eq!(
        book.read_certificate(&no_read_cap, &retained.digest)
            .unwrap()
            .unwrap_err()
            .code,
        "FA-REF-011"
    );
    assert_eq!(
        book.documents(&no_read_cap, None)
            .unwrap()
            .unwrap_err()
            .code,
        "FA-REF-011"
    );

    // 2. Scope & frontier caveats -> FA-REF-011 before storage observation.
    assert_eq!(
        book.explain_balance(&p04_only_cap, cash, "FY2026-P03", None)
            .unwrap()
            .unwrap_err()
            .code,
        "FA-REF-011"
    );
    assert_eq!(
        book.explain_balance(&capped_seq_cap, cash, "FY2026-P03", Some(head))
            .unwrap()
            .unwrap_err()
            .code,
        "FA-REF-011"
    );
    assert_eq!(
        book.search(&account_scoped_cap, "rent", None, &[], None)
            .unwrap()
            .unwrap_err()
            .code,
        "FA-REF-011"
    );
    assert_eq!(
        book.search(&capped_seq_cap, "rent", Some(head), &[], None)
            .unwrap()
            .unwrap_err()
            .code,
        "FA-REF-011"
    );
    assert_eq!(
        book.certify_statement(&p04_only_cap, income_sel.clone(), None)
            .unwrap()
            .unwrap_err()
            .code,
        "FA-REF-011"
    );
    assert_eq!(
        book.certify_statement(&p03_only_cap, balance_sel.clone(), None)
            .unwrap()
            .unwrap_err()
            .code,
        "FA-REF-011",
        "stock balance-sheet runs from inception and must refuse periods-scoped capabilities"
    );
    assert_eq!(
        book.certify_statement(&capped_seq_cap, income_sel.clone(), Some(head))
            .unwrap()
            .unwrap_err()
            .code,
        "FA-REF-011"
    );
    assert_eq!(
        book.resolve_known_at_instant(&p03_only_cap, base_ns + 105)
            .unwrap()
            .unwrap_err()
            .code,
        "FA-REF-011"
    );
    assert_eq!(
        book.resolve_known_at_instant(&capped_seq_cap, base_ns + 105)
            .unwrap()
            .unwrap_err()
            .code,
        "FA-REF-011"
    );
    assert_eq!(
        book.read_certificate(&p03_only_cap, &retained.digest)
            .unwrap()
            .unwrap_err()
            .code,
        "FA-REF-011"
    );
    assert_eq!(
        book.read_certificate(&capped_seq_cap, &retained.digest)
            .unwrap()
            .unwrap_err()
            .code,
        "FA-REF-011"
    );
    assert_eq!(
        book.documents(&account_scoped_cap, None)
            .unwrap()
            .unwrap_err()
            .code,
        "FA-REF-011"
    );
    assert_eq!(
        book.documents(&capped_seq_cap, Some(head))
            .unwrap()
            .unwrap_err()
            .code,
        "FA-REF-011"
    );

    // 3. Positive: authorized calls succeed across all 6 methods (including
    // period-scoped activity reads on explain_balance and income-statement).
    assert_eq!(
        book.explain_balance(&p03_only_cap, cash, "FY2026-P03", Some(head))
            .unwrap()
            .unwrap()
            .known_at,
        head
    );
    assert!(
        !book
            .search(&read_cap, "rent", Some(head), &[], None)
            .unwrap()
            .unwrap()
            .hits
            .is_empty()
    );
    assert_eq!(
        book.certify_statement(&p03_only_cap, income_sel, Some(head))
            .unwrap()
            .unwrap()
            .certificate
            .known_at,
        head
    );
    assert_eq!(
        book.certify_statement(&read_cap, balance_sel, Some(head))
            .unwrap()
            .unwrap()
            .certificate
            .known_at,
        head
    );
    assert_eq!(
        book.resolve_known_at_instant(&read_cap, base_ns + 105)
            .unwrap()
            .unwrap()
            .resolution
            .resolved_seq,
        head.0
    );
    assert_eq!(
        book.read_certificate(&read_cap, &retained.digest)
            .unwrap()
            .unwrap(),
        certified_income.certificate
    );
    assert!(
        !book
            .documents(&read_cap, Some(head))
            .unwrap()
            .unwrap()
            .is_empty()
    );
}

#[test]
fn doctrine_8_gates_all_seven_mission_51_migrated_book_reads() {
    let (mut book, _usd, _day, _entry_vid) = certified_fixture();
    let principal = VId(1);
    let cash = account_vid(book.context().book_id, "1000");

    let base_ns = fa_time::UtcInstant::parse("2026-03-15T00:00:00Z")
        .unwrap()
        .unix_ns();
    let before_tick = book_head(&book);
    let _tick = certificate_tick(&mut book, base_ns + 100, true);
    let head = book_head(&book);
    assert!(head > before_tick);

    let no_read_cap = Capability::embedded(principal, &["post"]).unwrap();
    let read_cap = Capability::embedded(principal, &["read"]).unwrap();
    let account_scoped_cap = Capability::embedded(principal, &["read"])
        .unwrap()
        .for_accounts(&["1000"])
        .unwrap();
    let p03_only_cap = Capability::embedded(principal, &["read"])
        .unwrap()
        .for_periods(&["FY2026-P03"])
        .unwrap();
    let p04_only_cap = Capability::embedded(principal, &["read"])
        .unwrap()
        .for_periods(&["FY2026-P04"])
        .unwrap();
    let capped_seq_cap = Capability::embedded(principal, &["read"])
        .unwrap()
        .known_at_most(before_tick);

    let fa_query::Selection::Native(native) =
        fa_query::rewrite("MATCH (l:Leg) RETURN COUNT(*) AS legs")
            .unwrap()
            .selection
    else {
        panic!("expected native query selection");
    };

    // 1. Missing `read` op -> FA-REF-011 before storage observation on all 7 methods.
    assert_eq!(
        book.corroborated_tick_at(&no_read_cap, head)
            .unwrap()
            .unwrap_err()
            .code,
        "FA-REF-011"
    );
    assert_eq!(
        book.due_holds(&no_read_cap).unwrap().unwrap_err().code,
        "FA-REF-011"
    );
    assert_eq!(
        book.due_reversals(&no_read_cap).unwrap().unwrap_err().code,
        "FA-REF-011"
    );
    assert_eq!(
        book.open_items(&no_read_cap, Some(cash), None)
            .unwrap()
            .unwrap_err()
            .code,
        "FA-REF-011"
    );
    assert_eq!(
        book.query_native(&no_read_cap, &native, head, None)
            .unwrap()
            .unwrap_err()
            .code,
        "FA-REF-011"
    );
    assert_eq!(
        book.has_delta_since(&no_read_cap, CommitSeq(0))
            .unwrap()
            .unwrap_err()
            .code,
        "FA-REF-011"
    );
    assert_eq!(
        book.verify_registers(&no_read_cap, "FY2026-P03")
            .unwrap()
            .unwrap_err()
            .code,
        "FA-REF-011"
    );

    // 2. Scope / frontier caveats enforced pre-observation.
    assert_eq!(
        book.corroborated_tick_at(&capped_seq_cap, head)
            .unwrap()
            .unwrap_err()
            .code,
        "FA-REF-011",
        "corroborated_tick_at must refuse sequences beyond known_at_most"
    );
    assert_eq!(
        book.due_holds(&p03_only_cap).unwrap().unwrap_err().code,
        "FA-REF-011"
    );
    assert_eq!(
        book.due_holds(&capped_seq_cap).unwrap().unwrap_err().code,
        "FA-REF-011"
    );
    assert_eq!(
        book.due_reversals(&p03_only_cap).unwrap().unwrap_err().code,
        "FA-REF-011"
    );
    assert_eq!(
        book.due_reversals(&capped_seq_cap)
            .unwrap()
            .unwrap_err()
            .code,
        "FA-REF-011"
    );
    assert_eq!(
        book.open_items(&account_scoped_cap, Some(cash), Some(head))
            .unwrap()
            .unwrap_err()
            .code,
        "FA-REF-011"
    );
    assert_eq!(
        book.open_items(&p03_only_cap, Some(cash), Some(head))
            .unwrap()
            .unwrap_err()
            .code,
        "FA-REF-011"
    );
    assert_eq!(
        book.open_items(&capped_seq_cap, Some(cash), Some(head))
            .unwrap()
            .unwrap_err()
            .code,
        "FA-REF-011"
    );
    assert_eq!(
        book.query_native(&account_scoped_cap, &native, head, None)
            .unwrap()
            .unwrap_err()
            .code,
        "FA-REF-011"
    );
    assert_eq!(
        book.query_native(&p03_only_cap, &native, head, None)
            .unwrap()
            .unwrap_err()
            .code,
        "FA-REF-011"
    );
    assert_eq!(
        book.query_native(&capped_seq_cap, &native, head, None)
            .unwrap()
            .unwrap_err()
            .code,
        "FA-REF-011"
    );
    assert_eq!(
        book.has_delta_since(&p03_only_cap, CommitSeq(0))
            .unwrap()
            .unwrap_err()
            .code,
        "FA-REF-011"
    );
    assert_eq!(
        book.has_delta_since(&capped_seq_cap, CommitSeq(0))
            .unwrap()
            .unwrap_err()
            .code,
        "FA-REF-011"
    );
    assert_eq!(
        book.verify_registers(&p04_only_cap, "FY2026-P03")
            .unwrap()
            .unwrap_err()
            .code,
        "FA-REF-011"
    );
    assert_eq!(
        book.verify_registers(&capped_seq_cap, "FY2026-P03")
            .unwrap()
            .unwrap_err()
            .code,
        "FA-REF-011"
    );

    // 3. Positive: authorized calls succeed across all 7 methods.
    assert!(
        book.corroborated_tick_at(&read_cap, head)
            .unwrap()
            .unwrap()
            .is_some()
    );
    assert!(
        book.corroborated_tick_at(&p03_only_cap, head)
            .unwrap()
            .unwrap()
            .is_some(),
        "book-scoped TimeEvidence ticks remain readable by period-scoped readers"
    );
    assert!(
        book.corroborated_tick_at(&capped_seq_cap, before_tick)
            .unwrap()
            .unwrap()
            .is_none()
    );
    assert!(book.due_holds(&read_cap).unwrap().unwrap().is_empty());
    assert!(book.due_reversals(&read_cap).unwrap().unwrap().is_empty());
    assert!(
        !book
            .open_items(&read_cap, Some(cash), Some(head))
            .unwrap()
            .unwrap()
            .is_empty()
    );
    assert!(
        !book
            .query_native(&read_cap, &native, head, None)
            .unwrap()
            .unwrap()
            .rows
            .is_empty()
    );
    assert!(
        !book
            .query_native(&capped_seq_cap, &native, before_tick, None)
            .unwrap()
            .unwrap()
            .rows
            .is_empty()
    );
    assert!(
        book.has_delta_since(&read_cap, CommitSeq(0))
            .unwrap()
            .unwrap()
    );
    assert!(
        book.verify_registers(&p03_only_cap, "FY2026-P03")
            .unwrap()
            .is_ok()
    );
    assert!(
        book.verify_registers(&read_cap, "FY2026-P03")
            .unwrap()
            .is_ok()
    );
}

#[test]
fn doctrine_8_gates_all_five_mission_52_migrated_book_reads() {
    let (mut book, _usd, _day, _entry_vid) = certified_fixture();
    let principal = VId(1);
    let cash = account_vid(book.context().book_id, "1000");

    let base_ns = fa_time::UtcInstant::parse("2026-03-15T00:00:00Z")
        .unwrap()
        .unix_ns();
    let _lower = certificate_tick(&mut book, base_ns + 100, true);
    let before_upper = book_head(&book);
    let _upper = certificate_tick(&mut book, base_ns + 110, true);
    let head = book_head(&book);
    assert!(head > before_upper);

    let no_read_cap = Capability::embedded(principal, &["post"]).unwrap();
    let read_cap = Capability::embedded(principal, &["read"]).unwrap();
    let p03_only_cap = Capability::embedded(principal, &["read"])
        .unwrap()
        .for_periods(&["FY2026-P03"])
        .unwrap();
    let p04_only_cap = Capability::embedded(principal, &["read"])
        .unwrap()
        .for_periods(&["FY2026-P04"])
        .unwrap();
    let capped_seq_cap = Capability::embedded(principal, &["read"])
        .unwrap()
        .known_at_most(CommitSeq(head.0.saturating_sub(1)));
    let before_upper_cap = Capability::embedded(principal, &["read"])
        .unwrap()
        .known_at_most(before_upper);

    let income_sel = crate::StatementSelection {
        definition: fa_statements::StatementDefinition::embedded("income-statement").unwrap(),
        periods: vec!["FY2026-P03".into()],
        comparative: Vec::new(),
    };
    let balance_sel = crate::StatementSelection {
        definition: fa_statements::StatementDefinition::embedded("balance-sheet").unwrap(),
        periods: vec!["FY2026-P03".into()],
        comparative: Vec::new(),
    };
    let tb_stock_p03 = crate::TrialBalanceSelection::Periods(vec!["FY2026-P03".into()]);
    let tb_activity_p03 = crate::TrialBalanceSelection::Activity(vec!["FY2026-P03".into()]);
    let explain_p03 = crate::ReportSelection::ExplainBalance {
        account: cash,
        period: "FY2026-P03".into(),
    };
    let open_items_sel = crate::ReportSelection::OpenItems {
        account: Some(cash),
    };

    let income_cert = book
        .certify_report(
            &read_cap,
            crate::ReportSelection::Statement(Box::new(income_sel.clone())),
            Some(head),
        )
        .unwrap()
        .unwrap()
        .certificate;
    let instant_cert = book
        .certify_report_at_instant(&read_cap, explain_p03.clone(), base_ns + 105)
        .unwrap()
        .unwrap()
        .certificate;
    assert!(
        instant_cert
            .time_selection
            .as_ref()
            .is_some_and(|t| CommitSeq(t.resolution.frontier) > before_upper),
        "instant certificate must carry an upper-bracket frontier past before_upper"
    );

    // 1. Missing `read` op -> FA-REF-011 before storage observation on all 5 methods.
    assert_eq!(
        book.fold_period(&no_read_cap, "FY2026-P03")
            .unwrap()
            .unwrap_err()
            .code,
        "FA-REF-011"
    );
    assert_eq!(
        book.statement(&no_read_cap, income_sel.clone(), Some(head))
            .unwrap()
            .unwrap_err()
            .code,
        "FA-REF-011"
    );
    assert_eq!(
        book.certify_trial_balance(&no_read_cap, tb_activity_p03.clone(), Some(head))
            .unwrap()
            .unwrap_err()
            .code,
        "FA-REF-011"
    );
    assert_eq!(
        book.certify_report(&no_read_cap, explain_p03.clone(), Some(head))
            .unwrap()
            .unwrap_err()
            .code,
        "FA-REF-011"
    );
    assert_eq!(
        book.replay_report(&no_read_cap, &income_cert)
            .unwrap()
            .unwrap_err()
            .code,
        "FA-REF-011"
    );

    // 2. Scope / frontier caveats enforced pre-observation.
    assert_eq!(
        book.fold_period(&p04_only_cap, "FY2026-P03")
            .unwrap()
            .unwrap_err()
            .code,
        "FA-REF-011"
    );
    assert_eq!(
        book.fold_period(&capped_seq_cap, "FY2026-P03")
            .unwrap()
            .unwrap_err()
            .code,
        "FA-REF-011"
    );
    assert_eq!(
        book.statement(&p04_only_cap, income_sel.clone(), Some(head))
            .unwrap()
            .unwrap_err()
            .code,
        "FA-REF-011"
    );
    assert_eq!(
        book.statement(&p03_only_cap, balance_sel.clone(), Some(head))
            .unwrap()
            .unwrap_err()
            .code,
        "FA-REF-011",
        "stock balance-sheet runs from inception and must refuse periods-scoped capabilities"
    );
    assert_eq!(
        book.statement(&capped_seq_cap, income_sel.clone(), Some(head))
            .unwrap()
            .unwrap_err()
            .code,
        "FA-REF-011"
    );
    assert_eq!(
        book.certify_trial_balance(&p03_only_cap, tb_stock_p03.clone(), Some(head))
            .unwrap()
            .unwrap_err()
            .code,
        "FA-REF-011"
    );
    assert_eq!(
        book.certify_trial_balance(&capped_seq_cap, tb_activity_p03.clone(), Some(head))
            .unwrap()
            .unwrap_err()
            .code,
        "FA-REF-011"
    );
    assert_eq!(
        book.certify_report(&p03_only_cap, open_items_sel.clone(), Some(head))
            .unwrap()
            .unwrap_err()
            .code,
        "FA-REF-011"
    );
    assert_eq!(
        book.certify_report(&capped_seq_cap, explain_p03.clone(), Some(head))
            .unwrap()
            .unwrap_err()
            .code,
        "FA-REF-011"
    );
    assert_eq!(
        book.replay_report(&p04_only_cap, &income_cert)
            .unwrap()
            .unwrap_err()
            .code,
        "FA-REF-011"
    );
    assert_eq!(
        book.replay_report(&capped_seq_cap, &income_cert)
            .unwrap()
            .unwrap_err()
            .code,
        "FA-REF-011"
    );
    assert_eq!(
        book.replay_report(&before_upper_cap, &instant_cert)
            .unwrap()
            .unwrap_err()
            .code,
        "FA-REF-011",
        "replay_report must enforce known_at_most against the upper-bracket time_selection frontier"
    );

    // 3. Positive: authorized calls succeed across all 5 methods.
    assert!(
        !book
            .fold_period(&p03_only_cap, "FY2026-P03")
            .unwrap()
            .unwrap()
            .cells
            .is_empty()
    );
    assert!(
        !book
            .fold_period(&read_cap, "FY2026-P03")
            .unwrap()
            .unwrap()
            .cells
            .is_empty()
    );
    assert_eq!(
        book.statement(&p03_only_cap, income_sel, Some(head))
            .unwrap()
            .unwrap()
            .known_at,
        head.0
    );
    assert_eq!(
        book.statement(&read_cap, balance_sel, Some(head))
            .unwrap()
            .unwrap()
            .known_at,
        head.0
    );
    assert_eq!(
        book.certify_trial_balance(&p03_only_cap, tb_activity_p03, Some(head))
            .unwrap()
            .unwrap()
            .certificate
            .known_at,
        head
    );
    assert_eq!(
        book.certify_trial_balance(&read_cap, tb_stock_p03, Some(head))
            .unwrap()
            .unwrap()
            .certificate
            .known_at,
        head
    );
    assert_eq!(
        book.certify_report(&p03_only_cap, explain_p03, Some(head))
            .unwrap()
            .unwrap()
            .certificate
            .known_at,
        head
    );
    assert_eq!(
        book.certify_report(&read_cap, open_items_sel, Some(head))
            .unwrap()
            .unwrap()
            .certificate
            .known_at,
        head
    );
    assert!(
        book.replay_report(&p03_only_cap, &income_cert)
            .unwrap()
            .is_ok()
    );
    assert!(
        book.replay_report(&read_cap, &instant_cert)
            .unwrap()
            .is_ok()
    );
}

#[test]
fn doctrine_8_gates_all_five_mission_53_migrated_book_reads() {
    let book_id = Id128([0x53; 16]);
    let mut book = Book::create_memory(
        BookKeys::for_development(0x53),
        BookSpec {
            book_id,
            name: "Mission 53 Doctrine 8 book".into(),
            base_unit: fa_money::UnitRegistry::with_defaults()
                .lookup("USD")
                .unwrap(),
            calendar: FiscalCalendar::monthly("m53", 1, 1).unwrap(),
            time_zone_policy: None,
            entities: Vec::new(),
            opening_date: Some(DateDay::from_ymd(2026, 1, 1).unwrap()),
        },
        Entropy::deterministic(0x53),
    )
    .unwrap();
    let usd = book.base_unit();
    let principal = VId(53);
    let admin = Capability::embedded(
        principal,
        &["schema_change", "close", "read", "post", "issue_capability"],
    )
    .unwrap();
    let day = DateDay::from_ymd(2026, 3, 15).unwrap();
    book.install_chart(
        &[
            AccountSpec {
                code: "1000".into(),
                name: "Cash".into(),
                account_type: fa_model::AccountType::ASSET.0,
                normal_balance: 0,
                is_leaf: true,
                unit_policy: UnitPolicy::Single(usd),
                parent_code: None,
                limit: None,
            },
            AccountSpec {
                code: "4000".into(),
                name: "Revenue".into(),
                account_type: fa_model::AccountType::REVENUE.0,
                normal_balance: 1,
                is_leaf: true,
                unit_policy: UnitPolicy::Single(usd),
                parent_code: None,
                limit: None,
            },
        ],
        principal,
        DateDay::from_ymd(2026, 1, 1).unwrap(),
        b"m53-chart",
        &admin,
    )
    .unwrap()
    .unwrap();
    book.create_periods(2026, principal, &admin)
        .unwrap()
        .unwrap();
    book.transition_period(
        "FY2026-P03",
        fa_time::PeriodTransition::Open,
        principal,
        1,
        b"m53-open-p03",
        &admin,
    )
    .unwrap()
    .unwrap();
    let earlier_seq = book.head(&admin).unwrap().unwrap();
    book.open_draft(admin.clone(), "m53-draft", day, "Mission 53 draft")
        .unwrap()
        .unwrap();
    let head = book_head(&book);
    assert!(head > earlier_seq);

    let read_cap = Capability::embedded(principal, &["read"]).unwrap();
    let no_read_cap = Capability::embedded(principal, &["post"]).unwrap();
    let p03_only_cap = read_cap.clone().for_periods(&["FY2026-P03"]).unwrap();
    let capped_seq_cap = read_cap.clone().known_at_most(earlier_seq);
    let own_draft_cap = read_cap
        .clone()
        .on_branch(fa_model::draft_branch(book_id, "m53-draft"))
        .unwrap();

    // 1. Missing `read` op -> FA-REF-011 before storage observation on all 5 methods.
    assert_eq!(
        book.spec(&no_read_cap).unwrap().unwrap_err().code,
        "FA-REF-011"
    );
    assert_eq!(
        book.periods(&no_read_cap).unwrap().unwrap_err().code,
        "FA-REF-011"
    );
    assert_eq!(
        book.accounts(&no_read_cap).unwrap().unwrap_err().code,
        "FA-REF-011"
    );
    assert_eq!(
        book.rea_snapshot(&no_read_cap, None)
            .unwrap()
            .unwrap_err()
            .code,
        "FA-REF-011"
    );
    assert_eq!(
        book.draft(&no_read_cap, "m53-draft")
            .unwrap()
            .unwrap_err()
            .code,
        "FA-REF-011"
    );

    // 2. Scope / frontier caveats enforced pre-observation.
    assert_eq!(
        book.periods(&p03_only_cap).unwrap().unwrap_err().code,
        "FA-REF-011"
    );
    assert_eq!(
        book.accounts(&p03_only_cap).unwrap().unwrap_err().code,
        "FA-REF-011"
    );
    assert_eq!(
        book.rea_snapshot(&p03_only_cap, None)
            .unwrap()
            .unwrap_err()
            .code,
        "FA-REF-011"
    );
    assert_eq!(
        book.draft(&p03_only_cap, "m53-draft")
            .unwrap()
            .unwrap_err()
            .code,
        "FA-REF-011"
    );
    // Capped known_at_most refuses HEAD reads on all 5 methods.
    assert_eq!(
        book.spec(&capped_seq_cap).unwrap().unwrap_err().code,
        "FA-REF-011"
    );
    assert_eq!(
        book.periods(&capped_seq_cap).unwrap().unwrap_err().code,
        "FA-REF-011"
    );
    assert_eq!(
        book.accounts(&capped_seq_cap).unwrap().unwrap_err().code,
        "FA-REF-011"
    );
    assert_eq!(
        book.rea_snapshot(&capped_seq_cap, None)
            .unwrap()
            .unwrap_err()
            .code,
        "FA-REF-011"
    );
    assert_eq!(
        book.draft(&capped_seq_cap, "m53-draft")
            .unwrap()
            .unwrap_err()
            .code,
        "FA-REF-011"
    );
    // Branch-confined draft reader cannot read a different draft.
    assert_eq!(
        book.draft(&own_draft_cap, "other-draft")
            .unwrap()
            .unwrap_err()
            .code,
        "FA-REF-011"
    );

    // 3. Positive: authorized calls succeed across all 5 methods and ReadScope.
    assert_eq!(book.spec(&read_cap).unwrap().unwrap().book_id, book_id);
    assert_eq!(
        book.spec(&p03_only_cap).unwrap().unwrap().opening_date,
        Some(DateDay::from_ymd(2026, 1, 1).unwrap()),
        "book-scoped genesis spec admits period-scoped readers at HEAD"
    );
    assert!(!book.periods(&read_cap).unwrap().unwrap().is_empty());
    assert_eq!(book.accounts(&read_cap).unwrap().unwrap().len(), 2);
    assert_eq!(
        book.rea_snapshot(&read_cap, None)
            .unwrap()
            .unwrap()
            .known_at,
        head
    );
    assert_eq!(
        book.rea_snapshot(&capped_seq_cap, Some(earlier_seq))
            .unwrap()
            .unwrap()
            .known_at,
        earlier_seq
    );
    assert!(
        book.draft(&read_cap, "m53-draft")
            .unwrap()
            .unwrap()
            .is_some()
    );
    assert!(
        book.draft(&own_draft_cap, "m53-draft")
            .unwrap()
            .unwrap()
            .is_some()
    );
    let scope = book.read_scope(principal, &read_cap).unwrap().unwrap();
    assert_eq!(scope.spec().unwrap().unwrap().book_id, book_id);
    // A pinned reader gets the specification at its own coordinate, where a
    // statement needs the calendar, and still nothing at the head or past it.
    let pinned = book
        .read_scope(principal, &capped_seq_cap)
        .unwrap()
        .unwrap();
    assert_eq!(
        pinned.genesis_spec_at(Some(earlier_seq)).unwrap().unwrap(),
        scope.spec().unwrap().unwrap()
    );
    for beyond in [None, Some(head)] {
        assert_eq!(
            pinned.genesis_spec_at(beyond).unwrap().unwrap_err().code,
            "FA-REF-011"
        );
    }
    // A reader of one period needs the calendar of an earlier state as well,
    // which the whole-book reading refuses.
    let one_period = book.read_scope(principal, &p03_only_cap).unwrap().unwrap();
    assert_eq!(
        one_period
            .genesis_spec_at(Some(earlier_seq))
            .unwrap()
            .unwrap()
            .book_id,
        book_id
    );
    assert_eq!(
        one_period
            .spec_at(Some(earlier_seq))
            .unwrap()
            .unwrap_err()
            .code,
        "FA-REF-011"
    );
    assert!(!scope.periods().unwrap().unwrap().is_empty());
    assert_eq!(scope.accounts().unwrap().unwrap().len(), 2);
    assert_eq!(
        scope.rea_snapshot(Some(head)).unwrap().unwrap().known_at,
        head
    );
}

#[test]
fn doctrine_8_gates_mission_54_read_entry() {
    let units = fa_money::UnitRegistry::embedded().unwrap();
    let usd = units.lookup("USD").unwrap();
    let calendar = FiscalCalendar::monthly("cal", 1, 1).unwrap();
    let book_id = Id128([0x54; 16]);
    let principal = VId(1);
    let day = DateDay::from_ymd(2026, 3, 15).unwrap();
    let spec = BookSpec {
        book_id,
        name: "Mission 54 Doctrine 8".into(),
        base_unit: usd,
        calendar,
        time_zone_policy: None,
        entities: Vec::new(),
        opening_date: Some(DateDay::from_ymd(2026, 1, 1).unwrap()),
    };
    let mut book = Book::create_memory(
        BookKeys::for_development(0x54),
        spec,
        Entropy::deterministic(0x54),
    )
    .unwrap();
    let admin = Capability::embedded(
        principal,
        &["schema_change", "close", "reopen", "post", "read"],
    )
    .unwrap();
    book.install_chart(
        &[
            AccountSpec {
                code: "1000".into(),
                name: "Cash".into(),
                account_type: fa_model::AccountType::ASSET.0,
                normal_balance: 0,
                is_leaf: true,
                unit_policy: UnitPolicy::Single(usd),
                parent_code: None,
                limit: None,
            },
            AccountSpec {
                code: "4000".into(),
                name: "Revenue".into(),
                account_type: fa_model::AccountType::REVENUE.0,
                normal_balance: 1,
                is_leaf: true,
                unit_policy: UnitPolicy::Single(usd),
                parent_code: None,
                limit: None,
            },
        ],
        principal,
        DateDay::from_ymd(2026, 1, 1).unwrap(),
        b"m54-chart",
        &admin,
    )
    .unwrap()
    .unwrap();
    book.create_periods(2026, principal, &admin)
        .unwrap()
        .unwrap();
    let opened = book
        .transition_period(
            "FY2026-P03",
            fa_time::PeriodTransition::Open,
            principal,
            1,
            b"m54-open-p03",
            &admin,
        )
        .unwrap()
        .unwrap();
    let earlier_seq = book.head(&admin).unwrap().unwrap();
    let doc = fa_journal::Document {
        book_id,
        kind: 1,
        mime: "text/plain".into(),
        grade: 3,
        retrieved_by: principal,
        bytes: b"mission 54 invoice".to_vec(),
    };
    book.add_document(&doc).unwrap().unwrap();
    let cash = account_vid(book_id, "1000");
    let rev = account_vid(book_id, "4000");
    let legs = vec![
        LegPayload::simple(Side::Debit, cash, Amount::new(usd, 10_000)),
        LegPayload::simple(Side::Credit, rev, Amount::new(usd, 10_000)),
    ];
    let proposal = EntryPayload {
        schema_minor: fa_model::entry::SCHEMA_MINOR,
        book_id,
        branch_id: Id128::TRUNK,
        class: EntryClass::ORIGINAL,
        effective_date: day,
        document_date: Some(day),
        description: book.seal_text("m54 sale").unwrap(),
        effective_period: None,
        unit_totals: EntryPayload::fold_unit_totals(&legs).unwrap(),
        legs,
        control: None,
        base_totals: None,
        idempotency_key: b"m54-sale".to_vec(),
        origin: EntryOrigin::Intent {
            intent_oid: Oid([0x54; 32]),
            intent_kind: 1,
        },
        principal_ref: principal,
        session_ref: None,
        evidence: vec![doc.evidence_ref(1)],
        supersession: Vec::new(),
        pending: None,
        external_ids: Vec::new(),
        tags: Vec::new(),
        extensions: Vec::new(),
    };
    let posted = book
        .post(fa_journal::PostRequest {
            proposal,
            approvals: Vec::new(),
            plan_certificate: None,
            capability: admin.clone(),
        })
        .unwrap()
        .unwrap();
    let entry_vid = posted.entry_ref().vid;
    let entry_digest = posted.entry_ref().entry_digest;
    let draft_branch = fa_model::draft_branch(book_id, "m54-draft");

    let read_cap = Capability::embedded(principal, &["read"]).unwrap();
    let post_only_cap = Capability::embedded(principal, &["post"]).unwrap();
    let close_only_cap = Capability::embedded(principal, &["close"]).unwrap();
    let p03_read_cap = read_cap.clone().for_periods(&["FY2026-P03"]).unwrap();
    let acct_read_cap = read_cap.clone().for_accounts(&["1000"]).unwrap();
    let capped_read_cap = read_cap.clone().known_at_most(earlier_seq);
    let draft_read_cap = read_cap.clone().on_branch(draft_branch).unwrap();
    let draft_post_cap = post_only_cap.clone().on_branch(draft_branch).unwrap();
    let capped_post_cap = post_only_cap.clone().known_at_most(earlier_seq);
    let narrow_acct_post_cap = post_only_cap.clone().for_accounts(&["1000"]).unwrap();
    let other_period_post_cap = post_only_cap.clone().for_periods(&["FY2026-P02"]).unwrap();

    // 1. Book::read_entry refuses missing `read`, scope caveats, historical pin, and branch confinement.
    for denied in [
        &post_only_cap,
        &p03_read_cap,
        &acct_read_cap,
        &capped_read_cap,
        &draft_read_cap,
    ] {
        assert_eq!(
            book.read_entry(denied, entry_vid)
                .unwrap()
                .unwrap_err()
                .code,
            "FA-REF-011"
        );
    }
    let (entry, recorded_at) = book
        .read_entry(&read_cap, entry_vid)
        .unwrap()
        .unwrap()
        .expect("whole-book reader observes entry");
    assert_eq!(entry.entry_digest, entry_digest);
    assert_eq!(recorded_at, posted.recorded_at());

    // 2. Book::read_posting_target enforces Op::Post, trunk/HEAD, and metadata scope before decode.
    for denied in [&read_cap, &draft_post_cap, &capped_post_cap] {
        assert_eq!(
            book.read_posting_target(denied, entry_vid)
                .unwrap()
                .unwrap_err()
                .code,
            "FA-REF-011"
        );
    }
    assert!(
        book.read_posting_target(&narrow_acct_post_cap, entry_vid)
            .unwrap()
            .unwrap()
            .is_none(),
        "out-of-account posting target must look absent without decoding"
    );
    assert!(
        book.read_posting_target(&other_period_post_cap, entry_vid)
            .unwrap()
            .unwrap()
            .is_none(),
        "out-of-period posting target must look absent without decoding"
    );
    let target = book
        .read_posting_target(&post_only_cap, entry_vid)
        .unwrap()
        .unwrap()
        .expect("Post-only trunk capability resolves in-scope target without Read");
    assert_eq!(target.entry_digest, entry_digest);

    // 3. Book::period_control_record enforces Close/Reopen authority and rejects non-control vids.
    assert_eq!(
        book.period_control_record(&read_cap, fa_time::PeriodTransition::Open, &opened)
            .unwrap()
            .unwrap_err()
            .code,
        "FA-REF-011"
    );
    let (ctrl_digest, ctrl_seq) = book
        .period_control_record(&close_only_cap, fa_time::PeriodTransition::Open, &opened)
        .unwrap()
        .unwrap();
    let (ctrl_entry, expected_seq) = book
        .read_entry(&read_cap, opened.control_entry)
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(ctrl_digest, ctrl_entry.entry_digest);
    assert_eq!(ctrl_seq, expected_seq);

    // Planted negative: a fabricated Transitioned pointing at a monetary entry is rejected.
    let mut forged = opened.clone();
    forged.control_entry = entry_vid;
    assert!(
        book.period_control_record(&close_only_cap, fa_time::PeriodTransition::Open, &forged)
            .is_err(),
        "period_control_record must reject non-PeriodControl targets"
    );
}

#[test]
fn doctrine_8_gates_mission_55_head() {
    let book_id = Id128([0x55; 16]);
    let other_book_id = Id128([0x56; 16]);
    let units = fa_money::UnitRegistry::embedded().expect("units");
    let usd = units.lookup("USD").expect("USD");
    let cal = FiscalCalendar::monthly("m55-cal", 1, 1).unwrap();
    let spec = BookSpec {
        book_id,
        name: "Mission 55 Head".into(),
        base_unit: usd,
        calendar: cal,
        time_zone_policy: None,
        entities: Vec::new(),
        opening_date: Some(DateDay::from_ymd(2026, 1, 1).unwrap()),
    };
    let mut book = Book::create_memory(
        BookKeys::for_development(0x55),
        spec,
        Entropy::deterministic(0x55),
    )
    .unwrap();
    let principal = VId(77);
    let issuer =
        Capability::embedded(principal, &["issue_capability", "read", "schema_change"]).unwrap();
    let read_cap = Capability::embedded(principal, &["read"]).unwrap();
    let post_only = Capability::embedded(principal, &["post"]).unwrap();
    let initial_head = book.head(&read_cap).unwrap().unwrap();
    assert_eq!(
        book.head(&post_only).unwrap().unwrap(),
        initial_head,
        "valid current write capability observes book head without Op::Read"
    );

    // 1. Wrong book caveat is refused before storage.
    let wrong_book = read_cap.clone().for_books(&[other_book_id]).unwrap();
    assert_eq!(
        book.head(&wrong_book).unwrap().unwrap_err().code,
        "FA-REF-011"
    );

    // 2. Historical known_at_most pin is refused on Book::head, while
    //    is_future_recorded_seq admits at-or-below pin and refuses above pin.
    let pinned = read_cap.clone().known_at_most(initial_head);
    assert_eq!(book.head(&pinned).unwrap().unwrap_err().code, "FA-REF-011");
    assert!(
        !book
            .is_future_recorded_seq(&pinned, initial_head)
            .unwrap()
            .unwrap(),
        "pin <= head is admitted and not future"
    );
    assert_eq!(
        book.is_future_recorded_seq(&pinned, CommitSeq(initial_head.0 + 1))
            .unwrap()
            .unwrap_err()
            .code,
        "FA-REF-011"
    );
    assert_eq!(
        book.admit_proof_cutoff(&pinned).unwrap().unwrap(),
        Some(initial_head)
    );
    assert_eq!(book.admit_proof_cutoff(&read_cap).unwrap().unwrap(), None);

    // 3. Unissued holder-bound capability is refused.
    let unissued = Capability::new(
        VId(88),
        fa_policy::Profile::Human,
        &[fa_policy::Op::Read],
        principal,
    )
    .unwrap()
    .holder_bound([0xAA; 32]);
    assert_eq!(
        book.head(&unissued).unwrap().unwrap_err().code,
        "FA-REF-156"
    );

    // 4. Issued holder-bound capability succeeds while current, refuses when revoked,
    //    and refuses once head reaches expires_at.
    let issued_cap = Capability::new(
        VId(89),
        fa_policy::Profile::Human,
        &[fa_policy::Op::Read],
        principal,
    )
    .unwrap()
    .holder_bound([0xBB; 32]);
    let issued = book
        .issue_capability(
            issuer.clone(),
            issued_cap.clone(),
            DateDay::from_ymd(2026, 1, 1).unwrap(),
            b"m55-issue-active",
            "mission 55 issued reader",
        )
        .unwrap()
        .unwrap();
    assert_eq!(book.head(&issued_cap).unwrap().unwrap(), issued.recorded_at);
    let revoked = book
        .revoke_capability(
            issuer.clone(),
            issued_cap.commitment().unwrap(),
            DateDay::from_ymd(2026, 1, 2).unwrap(),
            b"m55-revoke-active",
            "mission 55 revoke reader",
        )
        .unwrap()
        .unwrap();
    assert!(revoked.recorded_at > issued.recorded_at);
    assert_eq!(
        book.head(&issued_cap).unwrap().unwrap_err().code,
        "FA-REF-023"
    );

    let expired_at = book.head(&read_cap).unwrap().unwrap();
    let expired = read_cap.clone().expiring_at(expired_at);
    assert_eq!(book.head(&expired).unwrap().unwrap_err().code, "FA-REF-014");
}
