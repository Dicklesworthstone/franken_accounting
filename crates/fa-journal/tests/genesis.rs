//! The Genesis behaviours of bead fa-op5, against the real in-memory
//! substrate: a balanced entry commits with its mirrors and edges in one
//! transaction; an unbalanced one is refused (exit 3, FA-REF-001); a post
//! into a Closed period is refused (exit 7, the matrix cell cited) while a
//! Reversal under `post_closed` is admitted; an identical retry is the
//! recorded outcome and a changed one is a conflict (exit 6); a period
//! transition is a control record with no legs (fa-bvx); unsupported classes
//! are refused rather than admitted; the two-phase pair (fa-rqe, plan §5.4)
//! reserves, posts a sub-vector or voids, exactly once per pending entry.

#![forbid(unsafe_code)]

#[path = "genesis/harness.rs"]
mod harness;
use fa_journal::refusal::code;
use fa_model::symbols::label;
use fgdb::WriteBatch;
use fgdb_types::CommitSeq;
use harness::*;

#[path = "genesis/dimension_constraints.rs"]
mod dimension_constraint_tests;
#[path = "genesis/external_subledger.rs"]
mod external_subledger_tests;
#[path = "genesis/subledger.rs"]
mod subledger_tests;

#[test]
fn balanced_entry_commits_with_mirrors_and_edges_in_one_transaction() {
    let mut h = harness();
    let proposal = h.proposal(h.rent_legs(120_000), b"inv-1", EntryClass::ORIGINAL);
    let expected = proposal.clone().seal(Vec::new(), None).unwrap();
    let posted = h.post(h.request(proposal, &["post"])).expect("admitted");
    assert!(
        matches!(posted, Posted::Committed { .. }),
        "expected a fresh commit, got {posted:?}"
    );
    let entry_ref = posted.entry_ref();
    let recorded_at = posted.recorded_at();
    assert_eq!(posted.period(), Some(h.march.as_str()));
    assert_eq!(entry_ref.entry_digest, expected.entry_digest);
    // Recorded time is the substrate's commit sequence, not anything we supplied.
    let (back, created_at) = read_entry(&h.db, entry_ref.vid)
        .unwrap()
        .expect("entry row");
    assert_eq!(back, expected);
    assert_eq!(created_at, recorded_at);
    for (i, leg) in expected.proposal.legs.iter().enumerate() {
        let row =
            h.db.vertex(leg_vid(entry_ref.vid, i as u16))
                .unwrap()
                .expect("leg row");
        let side = fa_journal::rows::prop(&row, property::SIDE);
        assert_eq!(
            side,
            Some(&CanonicalScalar::Int(if leg.side == Side::Debit {
                0
            } else {
                1
            }))
        );
        assert!(matches!(
            fa_journal::rows::prop(&row, property::AMOUNT),
            Some(CanonicalScalar::Decimal(_))
        ));
        assert!(
            h.db.edge(edge_id(relation::HAS_LEG, entry_ref.vid, row.vid))
                .unwrap()
                .is_some()
        );
        assert!(
            h.db.edge(edge_id(relation::POSTS_TO, row.vid, leg.account_ref))
                .unwrap()
                .is_some()
        );
    }
    assert!(
        h.db.edge(edge_id(
            relation::IN_PERIOD,
            entry_ref.vid,
            period_vid("cal", &h.march)
        ))
        .unwrap()
        .is_some()
    );
    assert!(h.db.vertex(book_root()).unwrap().is_some());
    assert_eq!(
        fa_journal::genesis::read_book_spec(&h.db)
            .unwrap()
            .map(|s| s.name),
        Some("Test Co".to_string())
    );
}

#[test]
fn unbalanced_entry_is_refused_with_exit_3_and_nothing_written() {
    let mut h = harness();
    let legs = vec![
        LegPayload::simple(Side::Debit, h.rent, Amount::new(h.usd, 120_000)),
        LegPayload::simple(Side::Credit, h.cash, Amount::new(h.usd, 119_999)),
    ];
    let proposal = h.proposal(legs, b"inv-2", EntryClass::ORIGINAL);
    let r = h.post(h.request(proposal, &["post"])).unwrap_err();
    assert_eq!((r.code, r.exit), ("FA-REF-001", exit::REFUSAL));
    assert!(r.message.contains("USD"), "{}", r.message);
    // Rendered at the unit's scale: the one-cent gap, never "1 USD".
    assert!(r.fix.contains("credit leg of 0.01 USD"), "{}", r.fix);
    assert!(
        r.message
            .contains("debits 1200.00 USD ≠ credits 1199.99 USD (difference 0.01 USD)"),
        "{}",
        r.message
    );
    let vid = fa_model::entry_vid(h.book.book_id, &PRINCIPAL.0.to_le_bytes(), b"inv-2");
    assert!(h.db.vertex(vid).unwrap().is_none());
}

#[test]
fn closed_period_refuses_originals_and_admits_an_exact_reversal_under_post_closed() {
    let mut h = harness();
    let march = h.march.clone();
    let original = h
        .post(h.request(
            h.proposal(h.rent_legs(5_000), b"orig", EntryClass::ORIGINAL),
            &["post"],
        ))
        .expect("admitted")
        .entry_ref();
    h.transition(&march, PeriodTransition::SoftClose, b"sc")
        .expect("soft close");
    let t = h
        .transition(&march, PeriodTransition::Close, b"c")
        .expect("close");
    assert_eq!(
        (t.from, t.to),
        (PeriodState::SoftClosed, PeriodState::Closed)
    );

    let late = h.proposal(h.rent_legs(5_000), b"late-1", EntryClass::ORIGINAL);
    let r = h
        .post(h.request(late, &["post", "post_closed"]))
        .unwrap_err();
    assert_eq!((r.code, r.exit), ("FA-REF-010", exit::SAFETY));
    assert!(
        r.cite.contains("Original") && r.cite.contains("Closed"),
        "{}",
        r.cite
    );
    // The fix names exactly the posted classes the matrix admits here
    // (fa-l93 D8), each with the op its cell requires.
    assert_eq!(
        r.fix,
        "keep the entry's true effective date; never re-date it to escape the period law: a Closed period admits Adjusting (with `post_closed` and 1 approval), Closing (with `close` and 1 approval), Reclassification (with `post_closed` and 1 approval), Reversal (with `post_closed`); `fa period list --json` shows each period's state; any other entry needs a restatement case: open one with `fa case open --kind Restatement --periods FY2026-P03`, then `fa case determine <case>`, `fa case rehearse <case>` and `fa case approve <case>`; the approved case posts its correction with `fa case post <case>`, or reopens the period for ordinary entries with `fa period reopen FY2026-P03 --to open --reason <name> --case <case> --plan-out <file>`"
    );

    // Reversal in a Closed period: needs post_closed.
    let reversal = h.reversal_of(original, 5_000, b"rev-1");
    let r = h.post(h.request(reversal.clone(), &["post"])).unwrap_err();
    assert_eq!((r.code, r.exit), ("FA-REF-011", exit::SAFETY));
    assert!(r.message.contains("post_closed"), "{}", r.message);
    let posted = h
        .post(h.request(reversal.clone(), &["post", "post_closed"]))
        .expect("admitted");
    assert!(matches!(posted, Posted::Committed { .. }));
    assert_eq!(
        posted.entry_ref().vid,
        reversal_vid(original.vid),
        "identity derived from the target"
    );
    assert!(
        h.db.edge(edge_id(
            relation::SUPERSEDES,
            posted.entry_ref().vid,
            original.vid
        ))
        .unwrap()
        .is_some()
    );

    // The identical reversal again: recorded. A different reversal of the same target: conflict.
    let again = h
        .post(h.request(reversal, &["post", "post_closed"]))
        .expect("recorded");
    assert!(matches!(again, Posted::AlreadyRecorded { .. }));
    let other = h.reversal_of(original, 5_000, b"rev-2");
    let r = h
        .post(h.request(other, &["post", "post_closed"]))
        .unwrap_err();
    assert_eq!((r.code, r.exit), ("FA-REF-052", exit::CONFLICT));
}

#[test]
fn reversal_law_requires_a_witnessed_target_and_the_exact_side_swap() {
    let mut h = harness();
    let original = h
        .post(h.request(
            h.proposal(h.rent_legs(700), b"o", EntryClass::ORIGINAL),
            &["post"],
        ))
        .expect("admitted")
        .entry_ref();
    // Wrong amount: not the side-swap.
    let r = h
        .post(h.request(h.reversal_of(original, 701, b"r1"), &["post"]))
        .unwrap_err();
    assert_eq!((r.code, r.exit), ("FA-REF-051", exit::REFUSAL));
    // Stale handle: digest mismatch.
    let stale = EntryRef {
        vid: original.vid,
        entry_digest: [0; 32],
    };
    let r = h
        .post(h.request(h.reversal_of(stale, 700, b"r2"), &["post"]))
        .unwrap_err();
    assert_eq!((r.code, r.exit), ("FA-REF-050", exit::REFUSAL));
    // No target at all.
    let mut none = h.reversal_of(original, 700, b"r3");
    none.supersession.clear();
    let r = h.post(h.request(none, &["post"])).unwrap_err();
    assert_eq!((r.code, r.exit), ("FA-REF-050", exit::REFUSAL));
    // Unknown target.
    let ghost = EntryRef {
        vid: VId(123_456),
        entry_digest: [0; 32],
    };
    let r = h
        .post(h.request(h.reversal_of(ghost, 700, b"r4"), &["post"]))
        .unwrap_err();
    assert_eq!((r.code, r.exit), ("FA-REF-050", exit::REFUSAL));
    // The exact swap posts, and the fold nets the pair to zero.
    let posted = h
        .post(h.request(h.reversal_of(original, 700, b"r5"), &["post"]))
        .expect("admitted");
    assert!(matches!(posted, Posted::Committed { .. }));
}

#[test]
fn reversals_cannot_precede_the_target_period_but_may_use_an_earlier_day_in_it() {
    let mut h = harness();
    h.transition("FY2026-P04", PeriodTransition::Open, b"open-april-order")
        .unwrap();
    h.transition("FY2026-P05", PeriodTransition::Open, b"open-may-order")
        .unwrap();
    for (index, date) in ["2026-04-01", "2026-05-01"].into_iter().enumerate() {
        let mut original = h.proposal(
            h.rent_legs(700),
            format!("ordered-original-{index}").as_bytes(),
            EntryClass::ORIGINAL,
        );
        original.effective_date = DateDay::parse("2026-04-15").unwrap();
        let target = h.post(h.request(original, &["post"])).unwrap().entry_ref();
        let mut reversal =
            h.reversal_of(target, 700, format!("ordered-reversal-{index}").as_bytes());
        reversal.effective_date = DateDay::parse("2026-03-31").unwrap();
        let head = h.db.frontier().unwrap();
        let refusal = h.post(h.request(reversal.clone(), &["post"])).unwrap_err();
        assert_eq!((refusal.code, refusal.exit), ("FA-REF-053", exit::REFUSAL));
        assert!(refusal.fix.contains("FY2026-P04"));
        assert_eq!(
            h.db.frontier().unwrap(),
            head,
            "an invalid reversal wrote nothing"
        );
        reversal.effective_date = DateDay::parse(date).unwrap();
        let posted = h.post(h.request(reversal, &["post"])).unwrap();
        assert!(matches!(posted, Posted::Committed { .. }), "{date}");
    }
}

#[test]
fn special_period_classes_and_reversal_order_are_enforced_even_on_shared_dates() {
    let mut h = harness();
    h.transition("FY2026-P12", PeriodTransition::Open, b"open-december-order")
        .unwrap();
    for (code, day) in [
        ("FY2026-OPEN", "2026-01-01"),
        ("FY2026-A1", "2026-12-31"),
        ("FY2026-CLOSE", "2026-12-31"),
    ] {
        h.transition(code, PeriodTransition::Open, code.as_bytes())
            .unwrap();
        for class in [EntryClass::ORIGINAL, EntryClass::PENDING] {
            let key = format!("special-{code}-{}", class.0);
            let mut proposal = if class == EntryClass::PENDING {
                h.pending(h.rent_legs(50), key.as_bytes())
            } else {
                h.proposal(h.rent_legs(50), key.as_bytes(), class)
            };
            proposal.effective_date = DateDay::parse(day).unwrap();
            proposal.effective_period = Some(fa_model::PeriodRef {
                calendar: "cal".into(),
                code: code.into(),
            });
            let head = h.db.frontier().unwrap();
            let refusal = h.post(h.request(proposal, &["post"])).unwrap_err();
            assert_eq!((refusal.code, refusal.exit), ("FA-REF-010", exit::SAFETY));
            assert!(refusal.message.contains(code));
            assert_eq!(h.db.frontier().unwrap(), head);
        }
        let mut adjusting = h.proposal(
            h.rent_legs(50),
            format!("adjust-{code}").as_bytes(),
            EntryClass::ADJUSTING,
        );
        adjusting.effective_date = DateDay::parse(day).unwrap();
        adjusting.effective_period = Some(fa_model::PeriodRef {
            calendar: "cal".into(),
            code: code.into(),
        });
        let original = h.post(h.request(adjusting, &["post"])).unwrap().entry_ref();
        if code == "FY2026-OPEN" {
            h.transition("FY2026-P01", PeriodTransition::Open, b"open-january-order")
                .unwrap();
            let mut reversal = h.reversal_of(original, 50, b"reverse-opening-in-normal");
            reversal.effective_date = DateDay::parse("2026-01-02").unwrap();
            assert!(matches!(
                h.post(h.request(reversal, &["post"])).unwrap(),
                Posted::Committed { .. }
            ));
        }
        if code == "FY2026-A1" {
            // P12 and A1 share December 31; calendar ordinal, not date,
            // prevents the reversal from predating the adjusting entry.
            let mut reversal = h.reversal_of(original, 50, b"shared-day-reversal");
            reversal.effective_date = DateDay::parse("2026-12-31").unwrap();
            let head = h.db.frontier().unwrap();
            let refusal = h.post(h.request(reversal.clone(), &["post"])).unwrap_err();
            assert_eq!(refusal.code, "FA-REF-053");
            assert_eq!(h.db.frontier().unwrap(), head);
            reversal.effective_period = Some(fa_model::PeriodRef {
                calendar: "cal".into(),
                code: code.into(),
            });
            assert_eq!(
                h.post(h.request(reversal.clone(), &["post"]))
                    .unwrap_err()
                    .code,
                "FA-REF-010"
            );
            let ctx = h.ctx();
            h.runtime
                .block_on(create_periods(
                    &mut h.db,
                    &ctx,
                    &h.book,
                    2027,
                    PRINCIPAL,
                    fa_model::Erasable::seal(
                        &"periods".to_string(),
                        None,
                        &h.book.seal_key,
                        [1; 32],
                        [2; 24],
                    ),
                    &fa_journal::Capability::embedded(PRINCIPAL, &["schema_change"]).unwrap(),
                ))
                .unwrap()
                .unwrap();
            h.transition(
                "FY2027-P01",
                PeriodTransition::Open,
                b"open-next-year-order",
            )
            .unwrap();
            reversal.effective_date = DateDay::parse("2027-01-01").unwrap();
            reversal.effective_period = None;
            assert!(matches!(
                h.post(h.request(reversal, &["post"])).unwrap(),
                Posted::Committed { .. }
            ));
        }
    }
}

#[test]
fn corrections_require_registered_reasons_and_other_requires_particulars() {
    let mut h = harness();
    let original = h
        .post(h.request(
            h.proposal(h.rent_legs(80), b"reason-original", EntryClass::ORIGINAL),
            &["post"],
        ))
        .unwrap()
        .entry_ref();
    let before = read_entry(&h.db, original.vid).unwrap().unwrap();
    let mut reversal = h.reversal_of(original, 80, b"reason-reversal");
    // 12 is ScheduledAccrualReversal: reserved for the kernel's own scheduled
    // reversal, never a manual reason (fa-cvg).
    for reason in [0, 12, u16::MAX] {
        reversal.supersession[0].reason_code = reason;
        let head = h.db.frontier().unwrap();
        let refusal = h.post(h.request(reversal.clone(), &["post"])).unwrap_err();
        assert_eq!((refusal.code, refusal.exit), ("FA-REF-054", exit::REFUSAL));
        assert!(refusal.fix.contains("WrongAccount"));
        assert_eq!(h.db.frontier().unwrap(), head);
    }
    reversal.supersession[0].reason_code = 11;
    reversal.description = Erasable::seal(
        &" \t\n".to_string(),
        None,
        &h.book.seal_key,
        [11; 32],
        [12; 24],
    );
    assert_eq!(
        h.post(h.request(reversal.clone(), &["post"]))
            .unwrap_err()
            .code,
        "FA-REF-054"
    );
    reversal.description = Erasable::seal(
        &"Customer withdrew the order before fulfilment".to_string(),
        None,
        &h.book.seal_key,
        [13; 32],
        [14; 24],
    );
    let posted = h.post(h.request(reversal.clone(), &["post"])).unwrap();
    assert_eq!(
        read_entry(&h.db, posted.entry_ref().vid)
            .unwrap()
            .unwrap()
            .0
            .proposal
            .supersession[0]
            .reason_code,
        11
    );
    assert_eq!(
        read_entry(&h.db, original.vid).unwrap().unwrap(),
        before,
        "the original is immutable"
    );
    let head = h.db.frontier().unwrap();
    assert!(matches!(
        h.post(h.request(reversal.clone(), &["post"])).unwrap(),
        Posted::AlreadyRecorded { .. }
    ));
    reversal.supersession[0].reason_code = 2;
    assert_eq!(
        h.post(h.request(reversal, &["post"])).unwrap_err().code,
        "FA-REF-052"
    );
    assert_eq!(
        h.db.frontier().unwrap(),
        head,
        "retry and changed reason wrote nothing"
    );
}

#[test]
fn a_period_never_opened_refuses_with_the_open_fix() {
    let mut h = harness();
    let mut proposal = h.proposal(h.rent_legs(100), b"apr-1", EntryClass::ORIGINAL);
    proposal.effective_date = DateDay::from_ymd(2026, 4, 2).unwrap();
    let r = h.post(h.request(proposal, &["post"])).unwrap_err();
    assert_eq!(r.code, "FA-REF-010");
    assert!(r.cite.contains("Future"), "{}", r.cite);
    assert!(
        r.fix.contains(&format!("fa period open {}", h.april)),
        "{}",
        r.fix
    );
}

#[test]
fn identical_retry_is_recorded_and_a_changed_retry_is_a_conflict() {
    let mut h = harness();
    let p = h.proposal(h.rent_legs(100), b"dup", EntryClass::ORIGINAL);
    let first = h.post(h.request(p.clone(), &["post"])).expect("first");
    assert!(matches!(first, Posted::Committed { .. }), "{first:?}");
    // Same bytes: the recorded outcome, nothing new written.
    let second = h.post(h.request(p, &["post"])).expect("second");
    assert!(
        matches!(second, Posted::AlreadyRecorded { .. }),
        "{second:?}"
    );
    assert_eq!(first.entry_ref(), second.entry_ref());
    assert_eq!(first.recorded_at(), second.recorded_at());
    // Same key, different amount: a conflict, exit 6, and the journal is unchanged.
    let changed = h.proposal(h.rent_legs(999), b"dup", EntryClass::ORIGINAL);
    let r = h.post(h.request(changed, &["post"])).unwrap_err();
    assert_eq!((r.code, r.exit), ("FA-REF-032", exit::CONFLICT));
    assert!(
        r.message
            .contains(&format!("{:032x}", first.entry_ref().vid.0)),
        "{}",
        r.message
    );
    let (back, _) = read_entry(&h.db, first.entry_ref().vid)
        .unwrap()
        .expect("row");
    assert_eq!(
        back.proposal.legs[0].amount.mantissa, 100,
        "the first intent's amount is what was recorded"
    );
}

#[test]
fn summary_account_unknown_account_and_unit_policy_are_refused() {
    let mut h = harness();
    let legs = vec![
        LegPayload::simple(Side::Debit, h.assets, Amount::new(h.usd, 100)),
        LegPayload::simple(Side::Credit, h.cash, Amount::new(h.usd, 100)),
    ];
    let r = h
        .post(h.request(h.proposal(legs, b"s1", EntryClass::ORIGINAL), &["post"]))
        .unwrap_err();
    assert_eq!((r.code, r.exit), ("FA-REF-002", exit::REFUSAL));

    let legs = vec![
        LegPayload::simple(Side::Debit, VId(424242), Amount::new(h.usd, 100)),
        LegPayload::simple(Side::Credit, h.cash, Amount::new(h.usd, 100)),
    ];
    let r = h
        .post(h.request(h.proposal(legs, b"s2", EntryClass::ORIGINAL), &["post"]))
        .unwrap_err();
    assert_eq!((r.code, r.exit), ("FA-REF-004", exit::REFUSAL));

    let eur = h.book.units.lookup("EUR").unwrap();
    let legs = vec![
        LegPayload::simple(Side::Debit, h.rent, Amount::new(eur, 100)),
        LegPayload::simple(Side::Credit, h.cash, Amount::new(eur, 100)),
    ];
    let r = h
        .post(h.request(h.proposal(legs, b"s3", EntryClass::ORIGINAL), &["post"]))
        .unwrap_err();
    assert_eq!((r.code, r.exit), ("FA-REF-003", exit::REFUSAL));
    assert!(r.message.contains("EUR"), "{}", r.message);
}

/// fa-ih4: lawful requests ahead of the book's setup are typed refusals,
/// never `KernelError::Corrupt` (exit 5): a date in a fiscal year nobody
/// created, and a raw unit id no registered unit version carries on an
/// account whose policy admits any unit. Nothing is written either way.
#[test]
fn uncreated_periods_and_unregistered_units_are_refused_not_corrupt() {
    let mut h = harness();
    let head = h.db.frontier().unwrap();

    let mut ahead = h.proposal(h.rent_legs(100), b"ahead", EntryClass::ORIGINAL);
    ahead.effective_date = DateDay::from_ymd(2028, 2, 10).unwrap();
    let r = h.post(h.request(ahead, &["post"])).unwrap_err();
    assert_eq!((r.code, r.exit), ("FA-REF-021", exit::SAFETY), "{r}");
    assert!(r.message.contains("FY2028-P02"), "{r}");
    assert_eq!(
        r.fix,
        "fa period create --fiscal-year 2028, then fa period open FY2028-P02"
    );
    assert_eq!(h.db.frontier().unwrap(), head);

    let any_unit = |code: &str| AccountSpec {
        code: code.into(),
        name: format!("Clearing {code}"),
        account_type: 1,
        normal_balance: 0,
        is_leaf: true,
        unit_policy: UnitPolicy::AnyUnit,
        parent_code: None,
        limit: None,
    };
    let ctx = h.ctx();
    let day = h.day();
    h.runtime
        .block_on(install_chart(
            &mut h.db,
            &ctx,
            &h.book,
            &[any_unit("9100"), any_unit("9200")],
            PRINCIPAL,
            day,
            b"chart-any-unit",
            Erasable::seal(
                &"clearing".to_string(),
                None,
                &h.book.seal_key,
                [7; 32],
                [8; 24],
            ),
            &Capability::embedded(PRINCIPAL, &["schema_change"]).unwrap(),
        ))
        .expect("kernel")
        .expect("the clearing accounts install");
    let head = h.db.frontier().unwrap();
    let unregistered = UnitId(4242);
    assert!(h.book.units.get(unregistered).is_none());
    let (debit, credit) = (
        account_vid(h.book.book_id, "9100"),
        account_vid(h.book.book_id, "9200"),
    );
    let legs = vec![
        LegPayload::simple(Side::Debit, debit, Amount::new(unregistered, 100)),
        LegPayload::simple(Side::Credit, credit, Amount::new(unregistered, 100)),
    ];
    let r = h
        .post(h.request(
            h.proposal(legs, b"raw-unit", EntryClass::ORIGINAL),
            &["post"],
        ))
        .unwrap_err();
    assert_eq!((r.code, r.exit), ("FA-REF-154", exit::REFUSAL), "{r}");
    assert!(r.message.contains("unit id 4242"), "{r}");
    assert_eq!(h.db.frontier().unwrap(), head);

    // The same accounts accept a registered unit of any kind.
    let legs = vec![
        LegPayload::simple(Side::Debit, debit, Amount::new(h.usd, 100)),
        LegPayload::simple(Side::Credit, credit, Amount::new(h.usd, 100)),
    ];
    assert!(matches!(
        h.post(h.request(
            h.proposal(legs, b"usd-clearing", EntryClass::ORIGINAL),
            &["post"]
        ))
        .unwrap(),
        Posted::Committed { .. }
    ));

    // fa-l93 D9: a leg naming a live vertex that is not an Account (here
    // the book root) is the unknown-account refusal, not a corrupt row.
    let head = h.db.frontier().unwrap();
    let legs = vec![
        LegPayload::simple(Side::Debit, book_root(), Amount::new(h.usd, 100)),
        LegPayload::simple(Side::Credit, h.cash, Amount::new(h.usd, 100)),
    ];
    let r = h
        .post(h.request(
            h.proposal(legs, b"not-an-account", EntryClass::ORIGINAL),
            &["post"],
        ))
        .unwrap_err();
    assert_eq!((r.code, r.exit), ("FA-REF-004", exit::REFUSAL), "{r}");
    assert!(r.message.contains("not an account"), "{r}");
    assert_eq!(h.db.frontier().unwrap(), head);
}

#[test]
fn control_classes_unsupported_classes_and_structure_errors_are_refused_by_kind() {
    let mut h = harness();
    let mut p = h.proposal(Vec::new(), b"ctl", EntryClass::PERIOD_CONTROL);
    p.control = Some(ControlPayload::TimeTick {
        observed_utc_ns: 1,
        source: 0,
        monotonic_ok: true,
    });
    let r = h.post(h.request(p, &["post"])).unwrap_err();
    assert_eq!((r.code, r.exit), ("FA-REF-101", exit::USAGE));

    let one_leg = h.proposal(
        vec![LegPayload::simple(
            Side::Debit,
            h.rent,
            Amount::new(h.usd, 1),
        )],
        b"one",
        EntryClass::ORIGINAL,
    );
    let r = h.post(h.request(one_leg, &["post"])).unwrap_err();
    assert_eq!((r.code, r.exit), ("FA-REF-100", exit::USAGE));

    // A Replacement posts only paired with its Reversal in one batch
    // (FA-INV-08.replacement-paired); alone it is refused.
    let r = h
        .post(h.request(
            h.proposal(h.rent_legs(1), b"cls", EntryClass::REPLACEMENT),
            &["post", "post_closed", "restate", "migrate"],
        ))
        .unwrap_err();
    assert_eq!((r.code, r.exit), ("FA-REF-160", exit::REFUSAL), "{r}");
    assert!(r.message.contains("paired Reversal"), "{r}");
    assert!(r.fix.contains("fa reverse <target vid>"), "{r}");
    // A registered class this slice does not enforce is refused, naming its bead.
    let r = h
        .post(h.request(
            h.proposal(h.rent_legs(1), b"cls", EntryClass::CLOSING),
            &["post", "post_closed", "restate", "migrate"],
        ))
        .unwrap_err();
    assert_eq!((r.code, r.exit), ("FA-REF-102", exit::REFUSAL), "{r}");
    assert!(
        r.fix.contains("fa-") || r.fix.contains("plan §"),
        "{}",
        r.fix
    );
    // A PriorPeriodAdjustment is a restatement case's entry (fa-75j4): alone,
    // or claiming a case on any path but the case's own Post, it is refused,
    // and no other class may claim a case.
    let claim = CaseMember {
        ordinal: 1,
        plan: VId(9),
    }
    .canonical_bytes()
    .unwrap();
    let mut claimed = h.proposal(
        h.rent_legs(1),
        b"ppa-claimed",
        EntryClass::PRIOR_PERIOD_ADJUSTMENT,
    );
    claimed.schema_minor = fa_model::entry::SCHEMA_MINOR;
    claimed.extensions = vec![(fa_model::entry::CASE_MEMBER_EXTENSION, claim.clone())];
    let mut stray = h.proposal(h.rent_legs(1), b"stray-claim", EntryClass::ORIGINAL);
    stray.schema_minor = fa_model::entry::SCHEMA_MINOR;
    stray.extensions = vec![(fa_model::entry::CASE_MEMBER_EXTENSION, claim)];
    let alone = h.proposal(h.rent_legs(1), b"ppa", EntryClass::PRIOR_PERIOD_ADJUSTMENT);
    // A Revision, too, posts only as its Revision case's entry (slice 4b),
    // and a Restatement only as its Restatement case's (fa-651f).
    let revision = h.proposal(h.rent_legs(1), b"revision", EntryClass::REVISION);
    let restatement = h.proposal(h.rent_legs(1), b"restatement", EntryClass::RESTATEMENT);
    for (proposal, says) in [
        (alone, "posted only in its case's batch"),
        (revision, "posted only in its case's batch"),
        (restatement, "posted only in its case's batch"),
        (claimed, "posted only in its case's batch"),
        (stray, "only a case-bound entry names a case"),
    ] {
        let r = h
            .post(h.request(proposal, &["post", "restate"]))
            .unwrap_err();
        assert_eq!((r.code, r.exit), ("FA-REF-178", exit::REFUSAL), "{r}");
        assert!(r.message.contains(says), "{r}");
        assert!(r.fix.contains("fa case post"), "{r}");
    }
    // Migration is enforced (fa-xo0): an entry naming no run is outside the
    // run law, refused before any read.
    let r = h
        .post(h.request(
            h.proposal(h.rent_legs(1), b"mig", EntryClass::MIGRATION),
            &["post", "migrate"],
        ))
        .unwrap_err();
    assert_eq!((r.code, r.exit), ("FA-REF-132", exit::REFUSAL), "{r}");
    assert!(r.cite.contains("plan §8.6"), "{}", r.cite);
    // Adjusting is a plain posting class and is admitted.
    let posted = h
        .post(h.request(
            h.proposal(h.rent_legs(2), b"adj", EntryClass::ADJUSTING),
            &["post"],
        ))
        .expect("admitted");
    assert!(matches!(posted, Posted::Committed { .. }));
}

#[test]
fn period_transition_is_a_control_record_with_no_legs_and_moves_the_state_mirror() {
    let mut h = harness();
    let april = h.april.clone();
    let t = h
        .transition(&april, PeriodTransition::Open, b"open-april")
        .expect("opens");
    assert_eq!((t.from, t.to), (PeriodState::Future, PeriodState::Open));
    let (entry, created_at) = read_entry(&h.db, t.control_entry)
        .unwrap()
        .expect("control entry");
    assert_eq!(created_at, t.recorded_at);
    assert!(entry.proposal.legs.is_empty());
    assert_eq!(entry.proposal.class, EntryClass::PERIOD_CONTROL);
    assert!(matches!(
        entry.proposal.control,
        Some(ControlPayload::PeriodTransition { from, to, ref period_ref, .. }) if from == PeriodState::Future.tag() && to == PeriodState::Open.tag() && period_ref.code == april
    ));
    assert_eq!(h.period_state(&april), PeriodState::Open);
    assert_eq!(
        fa_journal::genesis::list_periods(&h.db)
            .unwrap()
            .iter()
            .filter(|p| p.state == PeriodState::Open)
            .count(),
        2
    );

    let r = h
        .transition(&april, PeriodTransition::Lock, b"lock-april")
        .unwrap_err();
    assert_eq!((r.code, r.exit), ("FA-REF-040", exit::SAFETY));
    assert_eq!(h.period_state(&april), PeriodState::Open);
    let r = h
        .transition("FY2031-P01", PeriodTransition::Open, b"nope")
        .unwrap_err();
    assert_eq!((r.code, r.exit), ("FA-REF-021", exit::SAFETY));
}

#[test]
fn equivalence_is_plaintext_level_and_never_crosses_principals() {
    let mut h = harness();
    let p = h.proposal(h.rent_legs(300), b"salted", EntryClass::ORIGINAL);
    let first = h.post(h.request(p.clone(), &["post"])).expect("first");
    // Same content, freshly sealed description (different salt and nonce):
    // the prepared bytes differ, the semantic transcript does not → recorded.
    let mut resealed = p.clone();
    resealed.description = Erasable::seal(
        &"March rent".to_string(),
        None,
        &h.book.seal_key,
        [9; 32],
        [8; 24],
    );
    assert_ne!(
        resealed.proposal_digest().unwrap(),
        p.proposal_digest().unwrap()
    );
    let again = h.post(h.request(resealed, &["post"])).expect("recorded");
    assert!(matches!(again, Posted::AlreadyRecorded { .. }), "{again:?}");
    assert_eq!(again.entry_ref(), first.entry_ref());
    // A different description under the same key: conflict.
    let mut other = p.clone();
    other.description = Erasable::seal(
        &"Not rent".to_string(),
        None,
        &h.book.seal_key,
        [9; 32],
        [8; 24],
    );
    let r = h.post(h.request(other, &["post"])).unwrap_err();
    assert_eq!((r.code, r.exit), ("FA-REF-032", exit::CONFLICT));
    // Another principal reversing an already-reversed target is a conflict
    // even with identical content: no equality oracle across principals.
    let original = first.entry_ref();
    let rev = h.reversal_of(original, 300, b"r-a");
    h.post(h.request(rev.clone(), &["post"])).expect("reversal");
    let mut foreign = rev.clone();
    foreign.principal_ref = VId(99);
    let req = h.request(foreign, &["post"]);
    let r = h.post(req).unwrap_err();
    assert_eq!((r.code, r.exit), ("FA-REF-052", exit::CONFLICT));
}

#[test]
fn a_hold_reserves_and_its_one_resolution_posts_a_sub_vector_drawn_leg_by_leg() {
    let mut h = harness();
    // Reserve 80.00: Dr rent / Cr cash. Nothing is posted; the legs exist
    // as reserved legs with their account edges, in March.
    let hold = h
        .post(h.request(h.pending(h.rent_legs(8_000), b"hold-1"), &["post"]))
        .expect("admitted");
    let (hold_ref, period) = committed(&hold).expect("a fresh hold commits");
    assert_eq!(period, h.march);
    let (stored, _) = read_entry(&h.db, hold_ref.vid).unwrap().expect("hold row");
    assert_eq!(stored.proposal.class, EntryClass::PENDING);
    for ordinal in 0..2u16 {
        assert!(
            h.db.vertex(leg_vid(hold_ref.vid, ordinal))
                .unwrap()
                .is_some()
        );
    }

    // The sub-vector law: wrong ordinal, wrong account, more than reserved,
    // and an unbalanced sub-vector are refused by kind; nothing is written.
    let sixty = h.rent_legs(6_000);
    let r = h
        .post(h.request(
            h.resolution_posts(hold_ref, sixty.clone(), vec![0, 5], b"res-bad-1"),
            &["post"],
        ))
        .unwrap_err();
    assert_eq!((r.code, r.exit), ("FA-REF-061", exit::REFUSAL));
    let swapped_accounts = vec![
        LegPayload::simple(Side::Debit, h.cash, Amount::new(h.usd, 6_000)),
        LegPayload::simple(Side::Credit, h.rent, Amount::new(h.usd, 6_000)),
    ];
    let r = h
        .post(h.request(
            h.resolution_posts(hold_ref, swapped_accounts, vec![0, 1], b"res-bad-2"),
            &["post"],
        ))
        .unwrap_err();
    assert_eq!((r.code, r.exit), ("FA-REF-061", exit::REFUSAL));
    let r = h
        .post(h.request(
            h.resolution_posts(hold_ref, h.rent_legs(8_001), vec![0, 1], b"res-bad-3"),
            &["post"],
        ))
        .unwrap_err();
    assert_eq!((r.code, r.exit), ("FA-REF-061", exit::REFUSAL));
    assert!(
        r.message.contains("80.01 USD") && r.message.contains("80.00 USD"),
        "{}",
        r.message
    );
    let unbalanced = vec![
        LegPayload::simple(Side::Debit, h.rent, Amount::new(h.usd, 6_000)),
        LegPayload::simple(Side::Credit, h.cash, Amount::new(h.usd, 5_000)),
    ];
    let r = h
        .post(h.request(
            h.resolution_posts(hold_ref, unbalanced, vec![0, 1], b"res-bad-4"),
            &["post"],
        ))
        .unwrap_err();
    assert_eq!((r.code, r.exit), ("FA-REF-001", exit::REFUSAL));
    assert!(h.db.vertex(resolution_vid(hold_ref.vid)).unwrap().is_none());

    // Only a pending entry is resolved: an Original is FA-REF-060.
    let original = h
        .post(h.request(
            h.proposal(h.rent_legs(100), b"orig", EntryClass::ORIGINAL),
            &["post"],
        ))
        .expect("admitted")
        .entry_ref();
    let r = h
        .post(h.request(
            h.resolution_posts(original, h.rent_legs(100), vec![0, 1], b"res-bad-5"),
            &["post"],
        ))
        .unwrap_err();
    assert_eq!((r.code, r.exit), ("FA-REF-060", exit::REFUSAL));
    let stale = EntryRef {
        vid: hold_ref.vid,
        entry_digest: [0; 32],
    };
    let r = h
        .post(h.request(h.resolution_voids(stale, b"res-bad-6"), &["post"]))
        .unwrap_err();
    assert_eq!((r.code, r.exit), ("FA-REF-060", exit::REFUSAL));

    // Post 60.00 of the 80.00 hold. The identity is derived from the hold.
    let posts = h.resolution_posts(hold_ref, sixty, vec![0, 1], b"res-1");
    let resolved = h
        .post(h.request(posts.clone(), &["post"]))
        .expect("admitted");
    let (res_ref, period) = committed(&resolved).expect("the first resolution commits");
    assert_eq!(res_ref.vid, resolution_vid(hold_ref.vid));
    assert_eq!(period, h.march);
    let edge =
        h.db.edge(edge_id(relation::RESOLVES, res_ref.vid, hold_ref.vid))
            .unwrap()
            .expect("RESOLVES edge");
    assert!(
        edge.props.iter().any(|(k, v)| *k == property::DISPOSITION
            && fa_journal::rows::exact_scalar(v) == Some(&CanonicalScalar::Int(0))),
        "{:?}",
        edge.props
    );
    for ordinal in 0..2u16 {
        let lvid = leg_vid(res_ref.vid, ordinal);
        assert!(h.db.vertex(lvid).unwrap().is_some());
        assert!(
            h.db.edge(edge_id(relation::HAS_LEG, res_ref.vid, lvid))
                .unwrap()
                .is_some()
        );
    }

    // Exactly one resolution per hold: the identical retry is the recorded
    // outcome; a void, a second posting, and another principal's identical
    // resolution are conflicts (exit 6) that write nothing.
    let again = h
        .post(h.request(posts.clone(), &["post"]))
        .expect("recorded");
    assert_eq!(again.entry_ref(), res_ref);
    assert!(matches!(again, Posted::AlreadyRecorded { .. }));
    let r = h
        .post(h.request(h.resolution_voids(hold_ref, b"res-2"), &["post"]))
        .unwrap_err();
    assert_eq!((r.code, r.exit), ("FA-REF-062", exit::CONFLICT));
    let r = h
        .post(h.request(
            h.resolution_posts(hold_ref, h.rent_legs(2_000), vec![0, 1], b"res-3"),
            &["post"],
        ))
        .unwrap_err();
    assert_eq!((r.code, r.exit), ("FA-REF-062", exit::CONFLICT));
    let mut other = posts;
    other.principal_ref = VId(8);
    let r = h.post(h.request(other, &["post"])).unwrap_err();
    assert_eq!((r.code, r.exit), ("FA-REF-062", exit::CONFLICT));
}

#[test]
fn releases_stay_admissible_after_close_and_lock_while_posts_follow_the_matrix() {
    let mut h = harness();
    let hold_a = h
        .post(h.request(h.pending(h.rent_legs(500), b"hold-a"), &["post"]))
        .expect("admitted")
        .entry_ref();
    let hold_b = h
        .post(h.request(h.pending(h.rent_legs(700), b"hold-b"), &["post"]))
        .expect("admitted")
        .entry_ref();
    h.transition(&h.march.clone(), PeriodTransition::SoftClose, b"sc")
        .expect("soft-closes");
    h.transition(&h.march.clone(), PeriodTransition::Close, b"c")
        .expect("closes");
    // Closed: a new hold is refused; Posts needs post_closed; Voids admits.
    let r = h
        .post(h.request(h.pending(h.rent_legs(1), b"hold-c"), &["post"]))
        .unwrap_err();
    assert_eq!((r.code, r.exit), ("FA-REF-010", exit::SAFETY));
    let r = h
        .post(h.request(
            h.resolution_posts(hold_a, h.rent_legs(500), vec![0, 1], b"ra"),
            &["post"],
        ))
        .unwrap_err();
    assert_eq!((r.code, r.exit), ("FA-REF-011", exit::SAFETY));
    assert!(r.cite.contains("Resolution(Posts)"), "{}", r.cite);
    let posted = h
        .post(h.request(
            h.resolution_posts(hold_a, h.rent_legs(500), vec![0, 1], b"ra"),
            &["post", "post_closed"],
        ))
        .expect("admitted with post_closed");
    assert!(matches!(posted, Posted::Committed { .. }));
    // Locked: Posts is refused outright and the fix names Voids; Voids admits
    // without any extra capability (plan §5.4: a hold never becomes
    // unreleasable because its period closed).
    h.transition(&h.march.clone(), PeriodTransition::Lock, b"l")
        .expect("locks");
    let r = h
        .post(h.request(
            h.resolution_posts(hold_b, h.rent_legs(700), vec![0, 1], b"rb"),
            &["post", "post_closed"],
        ))
        .unwrap_err();
    assert_eq!((r.code, r.exit), ("FA-REF-010", exit::SAFETY));
    assert!(r.fix.contains("Voids"), "{}", r.fix);
    let voided = h
        .post(h.request(h.resolution_voids(hold_b, b"rb"), &["post"]))
        .expect("a release admits in Locked");
    let (void_ref, _) = committed(&voided).expect("a release in Locked commits");
    assert_eq!(void_ref.vid, resolution_vid(hold_b.vid));
    let (stored, _) = read_entry(&h.db, void_ref.vid).unwrap().expect("void row");
    assert!(stored.proposal.legs.is_empty());
    assert_eq!(
        stored.proposal.control,
        Some(ControlPayload::ReservationRelease)
    );
    let edge =
        h.db.edge(edge_id(relation::RESOLVES, void_ref.vid, hold_b.vid))
            .unwrap()
            .expect("RESOLVES edge");
    assert!(edge.props.iter().any(|(k, v)| *k == property::DISPOSITION
        && fa_journal::rows::exact_scalar(v) == Some(&CanonicalScalar::Int(1))));
}

#[test]
fn a_foreign_book_or_branch_coordinate_is_refused_before_any_read() {
    let mut h = harness();
    let frontier = h.db.frontier().unwrap();
    let mut other_book = h.proposal(h.rent_legs(5), b"ob", EntryClass::ORIGINAL);
    other_book.book_id = Id128([0xee; 16]);
    let r = h.post(h.request(other_book, &["post"])).unwrap_err();
    assert_eq!((r.code, r.exit), ("FA-REF-103", exit::USAGE));
    let mut branch = h.proposal(h.rent_legs(5), b"br", EntryClass::ORIGINAL);
    branch.branch_id = Id128([1; 16]);
    let r = h.post(h.request(branch, &["post"])).unwrap_err();
    assert_eq!((r.code, r.exit), ("FA-REF-103", exit::USAGE));
    assert_eq!(h.db.frontier().unwrap(), frontier, "refusals write nothing");
    let posted = h
        .post(h.request(
            h.proposal(h.rent_legs(5), b"ok", EntryClass::ORIGINAL),
            &["post"],
        ))
        .expect("the right coordinate posts");
    assert!(matches!(posted, Posted::Committed { .. }));
}

#[test]
fn reversal_targets_are_posted_entries_and_non_entries_are_typed_refusals() {
    let mut h = harness();
    let hold = h
        .post(h.request(h.pending(h.rent_legs(900), b"hold"), &["post"]))
        .expect("admitted")
        .entry_ref();
    let frontier = h.db.frontier().unwrap();
    // A hold posted nothing: reversing it is refused and the fix names Voids.
    let r = h
        .post(h.request(h.reversal_of(hold, 900, b"rev-hold"), &["post"]))
        .unwrap_err();
    assert_eq!((r.code, r.exit), ("FA-REF-050", exit::REFUSAL));
    assert!(r.fix.contains("Voids"), "{}", r.fix);
    // No day takes it back, so a month that is not open yet or not created
    // sends nobody to open or create one first (fa-ir9f).
    for (year, month, code) in [(2026, 12, "FA-REF-010"), (2027, 1, "FA-REF-021")] {
        let mut later = h.reversal_of(hold, 900, b"rev-hold");
        later.effective_date = DateDay::from_ymd(year, month, 15).unwrap();
        let r = h.post(h.request(later, &["post"])).unwrap_err();
        assert_eq!((r.code, r.exit), (code, exit::SAFETY), "{r}");
        assert!(
            r.fix.starts_with("no other day helps: ")
                && r.fix.contains("Voids")
                && !r.fix.contains("fa period "),
            "{r}"
        );
    }
    // An account vertex is not an entry: typed refusal, never a corruption
    // error, for both laws.
    let not_an_entry = EntryRef {
        vid: h.cash,
        entry_digest: [7; 32],
    };
    let r = h
        .post(h.request(h.reversal_of(not_an_entry, 1, b"rev-acct"), &["post"]))
        .unwrap_err();
    assert_eq!((r.code, r.exit), ("FA-REF-050", exit::REFUSAL));
    let r = h
        .post(h.request(h.resolution_voids(not_an_entry, b"res-acct"), &["post"]))
        .unwrap_err();
    assert_eq!((r.code, r.exit), ("FA-REF-060", exit::REFUSAL));
    assert_eq!(h.db.frontier().unwrap(), frontier, "refusals write nothing");

    // Resolution(Posts) is a posted entry: its exact side-swap reverses the
    // posted sub-vector (and recreates no reservation — a Reversal has no
    // pending block at all).
    let posted = h
        .post(h.request(
            h.resolution_posts(hold, h.rent_legs(600), vec![0, 1], b"res"),
            &["post"],
        ))
        .expect("admitted")
        .entry_ref();
    let reversed = h
        .post(h.request(h.reversal_of(posted, 600, b"rev-res"), &["post"]))
        .expect("a posted sub-vector reverses");
    let (rev_ref, _) = committed(&reversed).expect("commits");
    let (stored, _) = read_entry(&h.db, rev_ref.vid).unwrap().expect("row");
    assert!(stored.proposal.pending.is_none());
    assert_eq!(stored.proposal.legs.len(), 2);
    // A release posted nothing and is final.
    let hold_2 = h
        .post(h.request(h.pending(h.rent_legs(50), b"hold-2"), &["post"]))
        .expect("admitted")
        .entry_ref();
    let void_ref = h
        .post(h.request(h.resolution_voids(hold_2, b"void-2"), &["post"]))
        .expect("admitted")
        .entry_ref();
    let r = h
        .post(h.request(h.reversal_of(void_ref, 50, b"rev-void"), &["post"]))
        .unwrap_err();
    assert_eq!((r.code, r.exit), ("FA-REF-050", exit::REFUSAL));
}

#[test]
fn unchecked_base_totals_are_refused_before_publication() {
    let mut h = harness();
    let frontier = h.db.frontier().unwrap();
    let native = h.proposal(
        h.rent_legs(10),
        b"unchecked-fx-totals",
        EntryClass::ORIGINAL,
    );
    // Even balanced claimed totals are unsupported without a registered FX
    // law and witnessed rate documents. None of these claims has leg values.
    for (debits, credits) in [(10, 10), (10, 11), (-1, -1)] {
        let mut proposal = native.clone();
        proposal.base_totals = Some(fa_model::BaseTotals {
            unit_id: h.usd.0,
            debits,
            credits,
            fx_law_oid: Oid([0x91; 32]),
            rate_doc_oids: vec![Oid([0x92; 32])],
            residual: Some(fa_model::Residual {
                leg_ordinal: 0,
                amount: Amount::new(h.usd, 1),
            }),
        });
        proposal.validate().expect("structurally encodable claim");
        let refusal = h.post(h.request(proposal, &["post"])).unwrap_err();
        assert_eq!((refusal.code, refusal.exit), ("FA-REF-102", exit::REFUSAL));
        assert!(refusal.message.contains("base_totals"), "{refusal}");
        assert!(refusal.fix.contains("fa-p7r"), "{refusal}");
        assert_eq!(
            h.db.frontier().unwrap(),
            frontier,
            "no unchecked FX publication"
        );
    }
    // Refusing an unsupported valuation must neither disable ordinary native
    // posting nor consume its idempotency key.
    let posted = h
        .post(h.request(native.clone(), &["post"]))
        .expect("native post");
    let (entry_ref, _) = committed(&posted).expect("fresh native commit");
    let (stored, _) = read_entry(&h.db, entry_ref.vid).unwrap().unwrap();
    assert_eq!(stored.proposal, native);
}

#[test]
fn unverified_plan_and_origin_claims_are_refused_without_consuming_identity() {
    let mut h = harness();
    let frontier = h.db.frontier().unwrap();
    let native = h.proposal(
        h.rent_legs(10),
        b"unverified-provenance",
        EntryClass::ORIGINAL,
    );
    let origins = [
        (
            "Sweep",
            EntryOrigin::Sweep {
                sweep_kind: 1,
                tick_evidence_oid: Oid([0x74; 32]),
            },
        ),
        (
            "Schedule",
            EntryOrigin::Schedule {
                schedule_ref: VId(0x75),
                trigger: fa_model::ScheduleTrigger::Sweep {
                    tick_ref: VId(0x76),
                },
            },
        ),
        (
            "Control",
            EntryOrigin::Control {
                control_kind: fa_model::ControlKind::TIME_TICK,
                spec_body_digest: [0x77; 32],
            },
        ),
    ];
    for (name, origin) in origins {
        let mut proposal = native.clone();
        proposal.origin = origin;
        proposal
            .validate()
            .expect("the claim is structurally encodable");
        let refusal = h.post(h.request(proposal, &["post"])).unwrap_err();
        assert_eq!((refusal.code, refusal.exit), ("FA-REF-102", exit::REFUSAL));
        assert!(
            refusal.message.contains(&format!("entry.origin.{name}")),
            "{refusal}"
        );
        assert!(refusal.cite.contains("FA-INV-05"), "{refusal}");
        assert!(!refusal.fix.is_empty(), "{refusal}");
        assert_eq!(h.db.frontier().unwrap(), frontier, "{name}: no publication");
    }
    // A claimed Rule origin is verified rather than refused as minted-only
    // (fa-c34 slice 4): event closure runs first, so a claim citing an event
    // this book never recorded is refused under FA-INV-05's event closure,
    // before the rule version or its re-derivation is consulted.
    let mut claimed = native.clone();
    claimed.origin = EntryOrigin::Rule {
        rule_version_oid: Oid([0x71; 32]),
        event_ref: VId(0x72),
        inputs_digest: [0x73; 32],
    };
    claimed
        .validate()
        .expect("the claim is structurally encodable");
    let refusal = h.post(h.request(claimed, &["post"])).unwrap_err();
    assert_eq!((refusal.code, refusal.exit), ("FA-REF-080", exit::REFUSAL));
    assert!(
        refusal.message.contains("does not exist in this book"),
        "{refusal}"
    );
    assert!(refusal.cite.contains("FA-INV-05"), "{refusal}");
    assert_eq!(h.db.frontier().unwrap(), frontier, "Rule: no publication");
    let mut certified = h.request(native.clone(), &["post"]);
    certified.plan_certificate = Some(Oid([0x78; 32]));
    let refusal = h.post(certified).unwrap_err();
    assert_eq!((refusal.code, refusal.exit), ("FA-REF-102", exit::REFUSAL));
    assert!(refusal.message.contains("plan_certificate"), "{refusal}");
    assert!(refusal.fix.contains("fa-we7"), "{refusal}");
    assert_eq!(
        h.db.frontier().unwrap(),
        frontier,
        "no unchecked certificate"
    );

    let accepted = h
        .post(h.request(native.clone(), &["post"]))
        .expect("authored intent");
    let (entry_ref, _) = committed(&accepted).expect("identity was not consumed");
    let (stored, _) = read_entry(&h.db, entry_ref.vid).unwrap().unwrap();
    assert_eq!(stored.proposal, native);
    assert_eq!(stored.plan_certificate, None);
    assert!(matches!(
        h.post(h.request(native, &["post"])).unwrap(),
        Posted::AlreadyRecorded { .. }
    ));
}

#[test]
fn rich_leg_fields_without_a_law_are_refused_not_admitted() {
    let mut h = harness();
    let frontier = h.db.frontier().unwrap();
    let base = h.proposal(h.rent_legs(10), b"rich", EntryClass::ORIGINAL);
    let mut converted = base.clone();
    converted.legs[0].base_amount = Some(Amount::new(h.usd, 10));
    let mut entity = base.clone();
    let mut tagged = base.clone();
    // A dimension outside the registered set has no posting law.
    let mut dimensioned = base;
    dimensioned.legs[0].dimension_set = vec![(u32::MAX, VId(99))];
    for (what, p) in [("base_amount", converted), ("dimension_set", dimensioned)] {
        let r = h.post(h.request(p, &["post"])).unwrap_err();
        assert_eq!((r.code, r.exit), ("FA-REF-102", exit::REFUSAL), "{what}");
        assert!(r.message.contains(what), "{what}: {}", r.message);
    }
    // A registered kind's law: a cost center value the book never created
    // is refused, naming the dimension.
    tagged.legs[0].dimension_set = vec![(2, VId(99))];
    let r = h.post(h.request(tagged, &["post"])).unwrap_err();
    assert_eq!((r.code, r.exit), ("FA-REF-100", exit::USAGE), "{r}");
    assert!(r.message.contains("names a cost center value"), "{r}");
    // This book declares no legal entities, so a leg naming one is refused.
    entity.legs[0].dimension_set = vec![(fa_model::LEGAL_ENTITY_DIMENSION, VId(99))];
    let r = h.post(h.request(entity, &["post"])).unwrap_err();
    assert_eq!((r.code, r.exit), ("FA-REF-104", exit::REFUSAL), "{r}");
    assert!(r.message.contains("declares no legal entities"), "{r}");
    assert_eq!(h.db.frontier().unwrap(), frontier, "refusals write nothing");
}

#[test]
fn prepared_receipts_compete_for_the_same_open_amount_in_both_commit_orders() {
    // Two real substrate transactions retain the same application witness.
    // This enumerates these two commit orders, not a lab/DPOR campaign.
    let prepare = |h: &mut Harness, proposal: EntryPayload| {
        let ctx = h.ctx();
        let request = h.request(proposal, &["post"]);
        match prepare_post(&mut h.db, &ctx, &h.book, request)
            .expect("prepare kernel")
            .expect("receipt admitted at its basis")
        {
            PostPreparation::Ready(prepared) => Some(prepared),
            PostPreparation::AlreadyRecorded(_) => None,
        }
        .expect("a distinct receipt must be fresh")
    };
    let commit = |h: &mut Harness, prepared: Box<PreparedPost>| {
        let ctx = h.ctx();
        let db = &mut h.db;
        h.runtime
            .block_on(async move { prepared.commit(db, &ctx).await })
            .expect("commit kernel")
    };
    for winner_index in [0, 1] {
        let mut h = harness();
        let usd = h.usd;
        let invoice = h
            .post(h.request(h.invoice(10_000, b"race-invoice"), &["post"]))
            .expect("invoice committed")
            .entry_ref();
        let basis = h.db.frontier().unwrap();
        let keys: [&[u8]; 2] = [b"race-receipt-a", b"race-receipt-b"];
        let proposals = keys.map(|key| h.receipt(6_000, vec![settle(invoice, 0, usd, 6_000)], key));
        let identities = keys.map(|key| entry_vid(h.book.book_id, &PRINCIPAL.0.to_le_bytes(), key));
        assert_ne!(identities[0], identities[1]);

        // Preparation checks the complete target reference, not just its vid.
        let mut stale = proposals[0].clone();
        stale.legs[1].settles[0].target.entry_digest[0] ^= 1;
        let request = h.request(stale, &["post"]);
        let ctx = h.ctx();
        let refused = prepare_post(&mut h.db, &ctx, &h.book, request)
            .expect("stale-reference kernel")
            .unwrap_err();
        assert_eq!((refused.code, refused.exit), ("FA-REF-070", exit::REFUSAL));
        assert_eq!(h.db.frontier().unwrap(), basis);

        let first = prepare(&mut h, proposals[0].clone());
        let second = prepare(&mut h, proposals[1].clone());
        assert_eq!(first.basis(), basis);
        assert_eq!(second.basis(), basis);
        assert_eq!(
            h.db.frontier().unwrap(),
            basis,
            "preparation publishes nothing"
        );
        assert_eq!(h.applied_to(invoice.vid, 0), 0);
        for vid in identities {
            assert!(read_entry(&h.db, vid).unwrap().is_none());
        }
        let (winner, loser) = if winner_index == 0 {
            (first, second)
        } else {
            (second, first)
        };
        let loser_index = 1 - winner_index;
        let won = commit(&mut h, winner).expect("first prepared receipt commits");
        assert!(matches!(won, Posted::Committed { .. }));
        assert_eq!(won.entry_ref().vid, identities[winner_index]);
        let after_winner = h.db.frontier().unwrap();
        assert_eq!(after_winner.0, basis.0 + 1);
        assert_eq!(won.recorded_at(), after_winner);
        assert_eq!(h.applied_to(invoice.vid, 0), 6_000);

        let refused = commit(&mut h, loser).expect_err("stale application witness conflicts");
        assert_eq!((refused.code, refused.exit), ("FA-REF-030", exit::CONFLICT));
        assert_eq!(h.db.frontier().unwrap(), after_winner, "no second commit");
        assert_eq!(h.applied_to(invoice.vid, 0), 6_000, "no double application");
        let loser_vid = identities[loser_index];
        assert!(read_entry(&h.db, loser_vid).unwrap().is_none());
        for ordinal in [0, 1] {
            assert!(h.db.vertex(leg_vid(loser_vid, ordinal)).unwrap().is_none());
        }
        assert!(
            h.db.edge(edge_id(
                relation::SETTLES,
                leg_vid(loser_vid, 1),
                leg_vid(invoice.vid, 0),
            ))
            .unwrap()
            .is_none()
        );
        let (stored, recorded_at) = read_entry(&h.db, won.entry_ref().vid)
            .unwrap()
            .expect("winning entry");
        assert_eq!(stored.entry_digest, won.entry_ref().entry_digest);
        assert_eq!(recorded_at, after_winner);
        assert_eq!(
            stored.proposal.legs[1].settles,
            vec![settle(invoice, 0, usd, 6_000)]
        );
        let edge =
            h.db.edge(edge_id(
                relation::SETTLES,
                leg_vid(won.entry_ref().vid, 1),
                leg_vid(invoice.vid, 0),
            ))
            .unwrap()
            .expect("winning settlement edge");
        assert!(edge.props.iter().any(|(key, value)| {
            *key == property::AMOUNT_BYTES
                && fa_journal::rows::exact_scalar(value)
                    == Some(&CanonicalScalar::bytes(6_000i128.to_le_bytes().to_vec()).unwrap())
        }));

        let again = h
            .post(h.request(proposals[winner_index].clone(), &["post"]))
            .expect("winner retry is already recorded");
        assert!(matches!(again, Posted::AlreadyRecorded { .. }));
        assert_eq!(again.entry_ref(), won.entry_ref());
        assert_eq!(again.recorded_at(), won.recorded_at());
        assert_eq!(h.db.frontier().unwrap(), after_winner);
        assert_eq!(h.applied_to(invoice.vid, 0), 6_000);

        let refused = h
            .post(h.request(proposals[loser_index].clone(), &["post"]))
            .expect_err("a fresh 60 receipt exceeds the remaining 40");
        assert_eq!((refused.code, refused.exit), ("FA-REF-072", exit::REFUSAL));
        assert!(
            refused.message.contains("only 40.00 USD is open"),
            "{}",
            refused.message
        );
        assert!(
            refused.fix.contains("apply at most 40.00 USD"),
            "the fix names an amount that can be pasted back: {}",
            refused.fix
        );
        assert_eq!(h.db.frontier().unwrap(), after_winner);
        assert_eq!(h.applied_to(invoice.vid, 0), 6_000);

        // The failed receipt's key was never consumed, so its corrected
        // 40 receipt can commit and settle the invoice exactly once.
        let remainder = h.receipt(
            4_000,
            vec![settle(invoice, 0, usd, 4_000)],
            keys[loser_index],
        );
        let completed = h
            .post(h.request(remainder, &["post"]))
            .expect("remaining 40 commits");
        assert!(matches!(completed, Posted::Committed { .. }));
        assert_eq!(completed.entry_ref().vid, loser_vid);
        assert_eq!(completed.recorded_at().0, after_winner.0 + 1);
        assert_eq!(h.db.frontier().unwrap(), completed.recorded_at());
        assert_eq!(h.applied_to(invoice.vid, 0), 10_000);
    }
}

#[test]
fn applications_settle_open_items_within_the_open_amount_and_reversal_undoes_them() {
    let mut h = harness();
    let usd = h.usd;
    let invoice = h
        .post(h.request(h.invoice(50_000, b"inv-1"), &["post"]))
        .expect("admitted")
        .entry_ref();
    assert_eq!(h.applied_to(invoice.vid, 0), 0);

    // Structure (decided from the payload, nothing written): applying more
    // than the leg carries, a non-positive amount, the same target twice, a
    // Reversal with settles, a hold with settles.
    let frontier = h.db.frontier().unwrap();
    let r = h
        .post(h.request(
            h.receipt(100, vec![settle(invoice, 0, usd, 101)], b"r-over-leg"),
            &["post"],
        ))
        .unwrap_err();
    assert_eq!((r.code, r.exit), ("FA-REF-071", exit::REFUSAL));
    let r = h
        .post(h.request(
            h.receipt(100, vec![settle(invoice, 0, usd, 0)], b"r-zero"),
            &["post"],
        ))
        .unwrap_err();
    assert_eq!((r.code, r.exit), ("FA-REF-071", exit::REFUSAL));
    let r = h
        .post(h.request(
            h.receipt(
                100,
                vec![settle(invoice, 0, usd, 50), settle(invoice, 0, usd, 50)],
                b"r-twice",
            ),
            &["post"],
        ))
        .unwrap_err();
    assert_eq!((r.code, r.exit), ("FA-REF-071", exit::REFUSAL));
    let mut hold = h.pending(h.rent_legs(100), b"hold-settles");
    hold.legs[1].settles = vec![settle(invoice, 0, usd, 1)];
    let r = h.post(h.request(hold, &["post"])).unwrap_err();
    // A hold applies nothing until it posts (fa-0hs4.10): the settlement
    // law refuses it and names where applications belong.
    assert_eq!((r.code, r.exit), ("FA-REF-071", exit::REFUSAL), "{r}");
    assert!(r.message.contains("carries no settles"), "{r}");
    assert!(r.fix.contains("fa post-reserve"), "{r}");
    assert_eq!(h.db.frontier().unwrap(), frontier);

    // Target and shape against the witnessed invoice: unknown entry, an
    // account vertex, a stale handle, the revenue leg (other account), the
    // same side, a leg ordinal that does not exist, a hold as target.
    let ghost = EntryRef {
        vid: VId(424_242),
        entry_digest: [0; 32],
    };
    let r = h
        .post(h.request(
            h.receipt(100, vec![settle(ghost, 0, usd, 100)], b"r-ghost"),
            &["post"],
        ))
        .unwrap_err();
    assert_eq!((r.code, r.exit), ("FA-REF-070", exit::REFUSAL));
    let not_an_entry = EntryRef {
        vid: h.receivable,
        entry_digest: [0; 32],
    };
    let r = h
        .post(h.request(
            h.receipt(100, vec![settle(not_an_entry, 0, usd, 100)], b"r-acct"),
            &["post"],
        ))
        .unwrap_err();
    assert_eq!((r.code, r.exit), ("FA-REF-070", exit::REFUSAL));
    let stale = EntryRef {
        vid: invoice.vid,
        entry_digest: [9; 32],
    };
    let r = h
        .post(h.request(
            h.receipt(100, vec![settle(stale, 0, usd, 100)], b"r-stale"),
            &["post"],
        ))
        .unwrap_err();
    assert_eq!((r.code, r.exit), ("FA-REF-070", exit::REFUSAL));
    let r = h
        .post(h.request(
            h.receipt(100, vec![settle(invoice, 1, usd, 100)], b"r-revenue"),
            &["post"],
        ))
        .unwrap_err();
    assert_eq!((r.code, r.exit), ("FA-REF-071", exit::REFUSAL));
    let r = h
        .post(h.request(
            h.receipt(100, vec![settle(invoice, 2, usd, 100)], b"r-ordinal"),
            &["post"],
        ))
        .unwrap_err();
    assert_eq!((r.code, r.exit), ("FA-REF-071", exit::REFUSAL));
    let mut same_side = h.invoice(100, b"inv-same-side");
    same_side.legs[0].settles = vec![settle(invoice, 0, usd, 100)];
    let r = h.post(h.request(same_side, &["post"])).unwrap_err();
    assert_eq!((r.code, r.exit), ("FA-REF-071", exit::REFUSAL));
    let hold = h
        .post(h.request(h.pending(h.rent_legs(100), b"hold"), &["post"]))
        .expect("admitted")
        .entry_ref();
    let r = h
        .post(h.request(
            h.receipt(100, vec![settle(hold, 1, usd, 100)], b"r-hold"),
            &["post"],
        ))
        .unwrap_err();
    assert_eq!((r.code, r.exit), ("FA-REF-070", exit::REFUSAL));
    assert_eq!(h.applied_to(invoice.vid, 0), 0);

    // 300.00 of the 500.00 invoice is received: SETTLES edge, applied mirror.
    let receipt_1 = h
        .post(h.request(
            h.receipt(30_000, vec![settle(invoice, 0, usd, 30_000)], b"rcpt-1"),
            &["post"],
        ))
        .expect("admitted")
        .entry_ref();
    assert_eq!(h.applied_to(invoice.vid, 0), 30_000);
    let edge =
        h.db.edge(edge_id(
            relation::SETTLES,
            leg_vid(receipt_1.vid, 1),
            leg_vid(invoice.vid, 0),
        ))
        .unwrap()
        .expect("SETTLES edge");
    assert!(edge.props.iter().any(|(k, v)| {
        *k == property::AMOUNT_BYTES
            && fa_journal::rows::exact_scalar(v)
                == Some(&CanonicalScalar::bytes(30_000i128.to_le_bytes().to_vec()).unwrap())
    }));

    // Over-application names the open amount; the identical retry is recorded.
    let r = h
        .post(h.request(
            h.receipt(25_000, vec![settle(invoice, 0, usd, 25_000)], b"rcpt-2"),
            &["post"],
        ))
        .unwrap_err();
    assert_eq!((r.code, r.exit), ("FA-REF-072", exit::REFUSAL));
    assert!(
        r.message.contains("but only 200.00 USD is open"),
        "{}",
        r.message
    );
    assert_eq!(h.applied_to(invoice.vid, 0), 30_000);
    let again = h
        .post(h.request(
            h.receipt(30_000, vec![settle(invoice, 0, usd, 30_000)], b"rcpt-1"),
            &["post"],
        ))
        .expect("recorded");
    assert!(matches!(again, Posted::AlreadyRecorded { .. }));
    assert_eq!(h.applied_to(invoice.vid, 0), 30_000);

    // The invoice cannot be reversed while a receipt is applied to it.
    let r = h
        .post(h.request(h.reversal_of_entry(invoice, b"rev-inv-live"), &["post"]))
        .unwrap_err();
    assert_eq!((r.code, r.exit), ("FA-REF-073", exit::REFUSAL));

    // Reversing the receipt undoes its application exactly: UNSETTLES edge,
    // applied back to zero, and the second receipt now fits.
    let rev_1 = h
        .post(h.request(h.reversal_of_entry(receipt_1, b"rev-rcpt-1"), &["post"]))
        .expect("admitted")
        .entry_ref();
    assert_eq!(h.applied_to(invoice.vid, 0), 0);
    assert!(
        h.db.edge(edge_id(
            relation::UNSETTLES,
            leg_vid(rev_1.vid, 1),
            leg_vid(invoice.vid, 0)
        ))
        .unwrap()
        .is_some()
    );
    let (stored, _) = read_entry(&h.db, rev_1.vid).unwrap().expect("row");
    assert!(stored.proposal.legs.iter().all(|l| l.settles.is_empty()));
    let receipt_2 = h
        .post(h.request(
            h.receipt(25_000, vec![settle(invoice, 0, usd, 25_000)], b"rcpt-2"),
            &["post"],
        ))
        .expect("admitted")
        .entry_ref();
    assert_eq!(h.applied_to(invoice.vid, 0), 25_000);
    // Reapplication is supported, but the second receipt already consumed
    // 250.00: restoring 300.00 would exceed the remaining 250.00 capacity.
    let before_restore = h.db.frontier().unwrap();
    let before_restore_rows = h.db.vertices().unwrap();
    let r = h
        .post(h.request(h.reversal_of_entry(rev_1, b"rev-rev-1"), &["post"]))
        .unwrap_err();
    assert_eq!((r.code, r.exit), ("FA-REF-072", exit::REFUSAL));
    assert!(r.message.contains("requires 300.00 USD"), "{r}");
    assert!(r.message.contains("only 250.00 USD is open"), "{r}");
    assert_eq!(h.applied_to(invoice.vid, 0), 25_000);
    assert_eq!(h.db.frontier().unwrap(), before_restore);
    assert_eq!(h.db.vertices().unwrap(), before_restore_rows);
    // Once the last receipt is reversed, the invoice itself can be reversed,
    // and nothing can be applied to a reversed entry.
    h.post(h.request(h.reversal_of_entry(receipt_2, b"rev-rcpt-2"), &["post"]))
        .expect("admitted");
    assert_eq!(h.applied_to(invoice.vid, 0), 0);
    h.post(h.request(h.reversal_of_entry(invoice, b"rev-inv"), &["post"]))
        .expect("admitted");
    let r = h
        .post(h.request(
            h.receipt(100, vec![settle(invoice, 0, usd, 100)], b"r-reversed"),
            &["post"],
        ))
        .unwrap_err();
    assert_eq!((r.code, r.exit), ("FA-REF-070", exit::REFUSAL));
}

#[test]
fn settles_on_a_class_that_takes_none_names_the_classes_that_apply() {
    let mut h = harness();
    let usd = h.usd;
    let invoice = h
        .post(h.request(h.invoice(50_000, b"inv-s0uy"), &["post"]))
        .expect("admitted")
        .entry_ref();
    // A Reclassification moves amounts and applies none (fa-s0uy): its fix
    // names the classes that apply and the commands that post them, not the
    // Reversal and hold that refuse settles too.
    let mut moved = h.receipt(100, vec![settle(invoice, 0, usd, 100)], b"reclass-settles");
    moved.class = EntryClass::RECLASSIFICATION;
    moved.supersession = vec![Supersession {
        target: invoice,
        kind: SupersessionKind::Reclassifies,
        reason_code: 1,
    }];
    let frontier = h.db.frontier().unwrap();
    let r = h.post(h.request(moved, &["post"])).unwrap_err();
    assert_eq!((r.code, r.exit), ("FA-REF-102", exit::REFUSAL), "{r}");
    assert!(
        r.message
            .contains("an Original, an Adjusting or a Replacement entry"),
        "{r}"
    );
    for command in [
        "fa post --intent <file>",
        "fa replace <vid> --reason <name> --intent <corrected.json>",
        "fa resolve --intent <res.json>",
    ] {
        assert!(r.fix.contains(command), "{command}: {r}");
    }
    assert!(
        !r.fix.contains("for now") && !r.fix.contains("Pending"),
        "{r}"
    );
    assert_eq!(h.db.frontier().unwrap(), frontier);
    assert_eq!(h.applied_to(invoice.vid, 0), 0);
}

#[test]
fn a_supersession_on_an_original_names_the_correcting_commands() {
    let mut h = harness();
    let invoice = h
        .post(h.request(h.invoice(50_000, b"inv-superseded"), &["post"]))
        .expect("admitted")
        .entry_ref();
    let frontier = h.db.frontier().unwrap();
    // An entry that is not a correcting class supersedes nothing (fa-s0uy):
    // the fix names the commands that correct an entry.
    for (class, key) in [
        (EntryClass::ORIGINAL, b"original-supersedes".as_slice()),
        (EntryClass::ADJUSTING, b"adjusting-supersedes".as_slice()),
    ] {
        let mut proposal = h.proposal(h.rent_legs(10), key, class);
        proposal.supersession = vec![Supersession {
            target: invoice,
            kind: SupersessionKind::Reverses,
            reason_code: 1,
        }];
        let r = h.post(h.request(proposal, &["post"])).unwrap_err();
        assert_eq!(
            (r.code, r.exit),
            ("FA-REF-102", exit::REFUSAL),
            "{class:?}: {r}"
        );
        assert!(
            r.message.contains(
                "only a Reversal, a Replacement, a Reclassification, a Revision or a Restatement"
            ),
            "{class:?}: {r}"
        );
        for command in [
            "fa reverse <vid> --reason <name>",
            "fa replace <vid> --reason <name> --intent <corrected.json>",
            "fa reclass <vid> --from <account> --to <account> --amount <amount> --reason <name>",
            "fa case post <case>",
        ] {
            assert!(r.fix.contains(command), "{class:?} {command}: {r}");
        }
        assert!(!r.fix.contains("for now"), "{class:?}: {r}");
    }
    assert_eq!(h.db.frontier().unwrap(), frontier);
}

#[test]
fn a_reversal_chain_of_any_length_keeps_liveness_by_parity_and_settles_the_revived_original() {
    let mut h = harness();
    let usd = h.usd;
    let original = h
        .post(h.request(h.invoice(100, b"inv-chain"), &["post"]))
        .expect("admitted")
        .entry_ref();
    // Sixty-six successive reversals, each targeting the previous entry.
    let mut tip = original;
    for i in 0..66u32 {
        tip = h
            .post(h.request(
                h.reversal_of_entry(tip, format!("rev-{i}").as_bytes()),
                &["post"],
            ))
            .expect("every reversal of a reversal is admitted")
            .entry_ref();
    }
    // Even parity: the original is live again, so a receipt may settle it
    // (witnessed applied mirror becomes 1).
    let receipt = h
        .post(h.request(
            h.receipt(1, vec![settle(original, 0, usd, 1)], b"rcpt-after-66"),
            &["post"],
        ))
        .expect("the revived original is an open item");
    assert!(matches!(receipt, Posted::Committed { .. }));
    assert_eq!(h.applied_to(original.vid, 0), 1);
    // A 67th reversal (odd parity) would reverse the original again while
    // `receipt` is still applied against it, stranding the application: refused
    // with FA-REF-073 until the applying receipt is reversed first.
    let receipt_ref = receipt.entry_ref();
    let r67_refused = h
        .post(h.request(h.reversal_of_entry(tip, b"rev-66"), &["post"]))
        .unwrap_err();
    assert_eq!(
        (r67_refused.code, r67_refused.exit),
        ("FA-REF-073", exit::REFUSAL)
    );
    assert!(
        r67_refused
            .message
            .contains(&format!("{:032x}", original.vid.0)),
        "refusal names the ancestor carrying the live application: {}",
        r67_refused.message
    );
    let rev_receipt = h.post(h.request(
        h.reversal_of_entry(receipt_ref, b"rev-rcpt-after-66"),
        &["post"],
    ));
    assert!(rev_receipt.is_ok(), "{rev_receipt:?}");
    assert_eq!(h.applied_to(original.vid, 0), 0);
    let r67 = h.post(h.request(h.reversal_of_entry(tip, b"rev-66"), &["post"]));
    assert!(r67.is_ok(), "{r67:?}");
    let r = h
        .post(h.request(
            h.receipt(1, vec![settle(original, 0, usd, 1)], b"rcpt-after-67"),
            &["post"],
        ))
        .unwrap_err();
    assert_eq!((r.code, r.exit), ("FA-REF-070", exit::REFUSAL));
}

// ---------------------------------------------------------------------------
// Evidence minimum at commit (fa-lp6, FA-INV-05 `evidence-minimum`)
// ---------------------------------------------------------------------------

#[test]
fn an_entry_below_its_evidence_minimum_is_refused_and_a_cited_document_is_linked() {
    let mut h = harness();
    let mut bare = h.proposal(h.rent_legs(50_000), b"ev-bare", EntryClass::ORIGINAL);
    bare.evidence.clear();
    let evid = entry_vid(h.book.book_id, &PRINCIPAL.0.to_le_bytes(), b"ev-bare");

    // No citation: refused, naming the registry row and the intake command.
    let r = h.post(h.request(bare.clone(), &["post"])).unwrap_err();
    assert_eq!((r.code, r.exit), ("FA-REF-080", exit::REFUSAL), "{r}");
    assert!(r.cite.contains("class = \"Original\""), "{}", r.cite);
    assert!(r.fix.contains("fa document add"), "{}", r.fix);

    // A citation of a document the book does not hold.
    let ghost = h.document(INVOICE, HUMAN_UPLOAD, b"an invoice nobody recorded");
    let mut p = bare.clone();
    p.evidence = vec![ghost.evidence_ref(ROLE_SOURCE)];
    let r = h.post(h.request(p, &["post"])).unwrap_err();
    assert_eq!((r.code, r.exit), ("FA-REF-081", exit::REFUSAL), "{r}");

    // A citation under a commitment that is not the document's.
    let mut wrong = h.evidence[0];
    wrong.doc_commit = [0; 32];
    let mut p = bare.clone();
    p.evidence = vec![wrong];
    let r = h.post(h.request(p, &["post"])).unwrap_err();
    assert_eq!((r.code, r.exit), ("FA-REF-082", exit::REFUSAL), "{r}");

    // A second citation of a held document under a wrong commitment is
    // refused even when the first citation is right (review D1): every
    // citation's commitment is checked, not one per document.
    let good = h.evidence[0];
    assert!(
        good.doc_commit < [0xff; 32],
        "the forged citation sorts second"
    );
    for role in [good.role, 2] {
        let forged = EvidenceRef {
            doc_commit: [0xff; 32],
            role,
            ..good
        };
        let mut p = bare.clone();
        p.evidence = vec![good, forged];
        let r = h.post(h.request(p, &["post"])).unwrap_err();
        assert_eq!(
            (r.code, r.exit),
            ("FA-REF-082", exit::REFUSAL),
            "role {role}: {r}"
        );
    }

    // An unregistered role is a structural error.
    let mut odd = h.evidence[0];
    odd.role = 99;
    let mut p = bare.clone();
    p.evidence = vec![odd];
    let r = h.post(h.request(p, &["post"])).unwrap_err();
    assert_eq!((r.code, r.exit), ("FA-REF-100", exit::USAGE), "{r}");

    // Every refusal left the book unchanged.
    assert!(h.db.vertex(evid).unwrap().is_none());

    // Cited (one document in two roles, a second document): committed, one
    // EVIDENCED_BY edge per distinct document, the citations carried exactly.
    let support = h.document(RECEIPT, AGENT_UPLOAD, b"bank receipt for the rent");
    h.add_document(&support).expect("admitted");
    let source = h.evidence[0];
    let mut also = source;
    also.role = 2;
    let mut cites = vec![source, also, support.evidence_ref(2)];
    cites.sort();
    let mut p = bare.clone();
    p.evidence = cites.clone();
    let entry = h
        .post(h.request(p, &["post"]))
        .expect("admitted")
        .entry_ref()
        .vid;
    assert_eq!(entry, evid);
    for d in [
        document_vid(&source.document_oid),
        document_vid(&support.oid()),
    ] {
        assert!(
            h.db.edge(edge_id(relation::EVIDENCED_BY, entry, d))
                .unwrap()
                .is_some(),
            "EVIDENCED_BY to {d:?}"
        );
    }
    let (back, _) = read_entry(&h.db, entry).unwrap().expect("entry row");
    assert_eq!(back.proposal.evidence, cites);
}

#[test]
fn target_classes_rest_on_their_target_while_a_hold_needs_its_own_document() {
    let mut h = harness();
    let original = h
        .post(h.request(h.invoice(700, b"ev-inv"), &["post"]))
        .expect("admitted")
        .entry_ref();
    // A reversal's closure is the reversed entry: no document of its own.
    let mut rev = h.reversal_of_entry(original, b"ev-rev");
    rev.evidence.clear();
    let r = h.post(h.request(rev, &["post"]));
    assert!(r.is_ok(), "{r:?}");

    // A hold is the claim its resolution posts: it carries the document.
    let mut hold = h.pending(h.rent_legs(900), b"ev-hold");
    hold.evidence.clear();
    let r = h.post(h.request(hold, &["post"])).unwrap_err();
    assert_eq!((r.code, r.exit), ("FA-REF-080", exit::REFUSAL), "{r}");
    assert!(r.cite.contains("class = \"Pending\""), "{}", r.cite);
    let pending = h
        .post(h.request(h.pending(h.rent_legs(900), b"ev-hold"), &["post"]))
        .expect("reserves")
        .entry_ref();
    // Its resolution posts on the hold's closure, citing nothing.
    let mut res = h.resolution_posts(pending, h.rent_legs(900), vec![0, 1], b"ev-res");
    res.evidence.clear();
    let r = h.post(h.request(res, &["post"]));
    assert!(r.is_ok(), "{r:?}");

    // An Adjusting entry, like an Original, needs its document.
    let mut adj = h.proposal(h.rent_legs(10), b"ev-adj", EntryClass::ADJUSTING);
    adj.evidence.clear();
    let r = h.post(h.request(adj, &["post"])).unwrap_err();
    assert_eq!((r.code, r.exit), ("FA-REF-080", exit::REFUSAL), "{r}");
}

// ---------------------------------------------------------------------------
// Evidence attached after commit is a new object (fa-lp6, plan §9.2)
// ---------------------------------------------------------------------------

#[test]
fn evidence_attached_after_commit_is_a_new_object_and_the_entry_never_changes() {
    let mut h = harness();
    let posted = h
        .post(h.request(
            h.proposal(h.rent_legs(9_000), b"supp-target", EntryClass::ORIGINAL),
            &["post"],
        ))
        .expect("admitted");
    let target = posted.entry_ref();
    let (before, _) = read_entry(&h.db, target.vid).unwrap().expect("entry row");
    let receipt = h.document(RECEIPT, HUMAN_UPLOAD, b"bank receipt for supp-target");
    h.add_document(&receipt).expect("admitted");
    let mut docs = vec![receipt.evidence_ref(2), h.evidence[0]];
    docs.sort();
    let supp = SupplementalEvidence {
        book_id: h.book.book_id,
        entry_ref: target,
        documents: docs.clone(),
        attached_by: PRINCIPAL,
    };
    let attached = h.attach(&supp, &["post"]).expect("attached");
    assert!(!attached.already_recorded);
    assert!(attached.recorded_at > posted.recorded_at());

    // The entry is byte-for-byte what it was: its own evidence list is the
    // original one, and its digests still verify.
    let (after, _) = read_entry(&h.db, target.vid).unwrap().expect("entry row");
    assert_eq!(after, before);
    assert_eq!(after.proposal.evidence, h.evidence);
    // SUPPLEMENTS -> the entry; EVIDENCED_BY -> each distinct document.
    assert!(
        h.db.edge(edge_id(relation::SUPPLEMENTS, attached.vid, target.vid))
            .unwrap()
            .is_some()
    );
    for d in [
        document_vid(&receipt.oid()),
        document_vid(&h.evidence[0].document_oid),
    ] {
        assert!(
            h.db.edge(edge_id(relation::EVIDENCED_BY, attached.vid, d))
                .unwrap()
                .is_some()
        );
    }
    // It reads back verified, recorded at its own commit.
    assert_eq!(
        supplements_of(&h.db, &h.book, target.vid).unwrap(),
        vec![(supp.clone(), attached.recorded_at)]
    );
    // The same attachment again is the recorded outcome.
    let again = h.attach(&supp, &["post"]).expect("recorded");
    assert!(again.already_recorded);
    assert_eq!(
        (again.vid, again.recorded_at),
        (attached.vid, attached.recorded_at)
    );

    // Refusals write nothing.
    let with = |documents: Vec<fa_model::EvidenceRef>, entry_ref: EntryRef| SupplementalEvidence {
        book_id: h.book.book_id,
        entry_ref,
        documents,
        attached_by: VId(8),
    };
    let ghost = h.document(INVOICE, HUMAN_UPLOAD, b"never recorded");
    let mut wrong_commit = receipt.evidence_ref(2);
    wrong_commit.doc_commit = [0; 32];
    let mut wrong_digest = target;
    wrong_digest.entry_digest[0] ^= 1;
    let not_an_entry = EntryRef {
        vid: document_vid(&receipt.oid()),
        entry_digest: [0; 32],
    };
    let mut unsorted = docs.clone();
    unsorted.reverse();
    let post: &[&str] = &["post"];
    let none: &[&str] = &[];
    let cases: Vec<(&str, SupplementalEvidence, &[&str], &str, u8)> = vec![
        (
            "no post capability",
            with(docs.clone(), target),
            none,
            "FA-REF-011",
            exit::SAFETY,
        ),
        (
            "wrong entry digest",
            with(docs.clone(), wrong_digest),
            post,
            "FA-REF-087",
            exit::REFUSAL,
        ),
        (
            "unknown entry",
            with(
                docs.clone(),
                EntryRef {
                    vid: VId(0xdead),
                    entry_digest: [0; 32],
                },
            ),
            post,
            "FA-REF-087",
            exit::REFUSAL,
        ),
        (
            "a document is not an entry",
            with(docs.clone(), not_an_entry),
            post,
            "FA-REF-087",
            exit::REFUSAL,
        ),
        (
            "unknown document",
            with(vec![ghost.evidence_ref(1)], target),
            post,
            "FA-REF-081",
            exit::REFUSAL,
        ),
        (
            "wrong commitment",
            with(vec![wrong_commit], target),
            post,
            "FA-REF-082",
            exit::REFUSAL,
        ),
        (
            "no documents",
            with(Vec::new(), target),
            post,
            "FA-REF-100",
            exit::USAGE,
        ),
        (
            "unsorted documents",
            with(unsorted, target),
            post,
            "FA-REF-100",
            exit::USAGE,
        ),
    ];
    for (what, s, ops, code, exit_class) in cases {
        let r = h.attach(&s, ops).unwrap_err();
        assert_eq!((r.code, r.exit), (code, exit_class), "{what}: {r}");
    }
    assert_eq!(
        supplements_of(&h.db, &h.book, target.vid).unwrap().len(),
        1,
        "refused attachments wrote nothing"
    );
}

#[test]
fn a_document_without_a_complete_custody_chain_cannot_be_cited() {
    use fa_model::IntakeSource;
    let mut h = harness();

    // (a) A document with no receipt at all.
    let bare = h.document(INVOICE, HUMAN_UPLOAD, b"INVOICE 811 (no receipt)");
    h.write_document_raw(&bare, None);
    // (b) A chain whose length says 2 but whose link 1 was never written.
    let gap = h.document(INVOICE, HUMAN_UPLOAD, b"INVOICE 812 (missing link)");
    h.add_document(&gap).expect("admitted");
    h.set_custody_len(&gap.oid(), 2);
    // (c) A transfer that does not chain to the receipt.
    let unchained = h.document(INVOICE, HUMAN_UPLOAD, b"INVOICE 813 (unchained)");
    h.add_document(&unchained).expect("admitted");
    h.write_event_raw(&fa_journal::CustodyEvent {
        book_id: unchained.book_id,
        document_oid: unchained.oid(),
        index: 1,
        prev_digest: [0xab; 32],
        body: fa_journal::CustodyBody::Transfer {
            from: PRINCIPAL,
            to: REVIEWER,
        },
    });
    h.set_custody_len(&unchained.oid(), 2);
    // (d) A receipt from a connector this book does not register.
    let foreign = h.document(INVOICE, HUMAN_UPLOAD, b"INVOICE 814 (unregistered source)");
    h.write_document_raw(&foreign, Some(1));
    h.write_event_raw(&receipt_event(
        &foreign,
        IntakeSource::Connector {
            name: "bank-feed".into(),
            version: "1".into(),
        },
    ));
    // (e) A transfer recorded by a principal that did not hold it.
    let stolen = h.document(INVOICE, HUMAN_UPLOAD, b"INVOICE 815 (not the holder)");
    h.add_document(&stolen).expect("admitted");
    let receipt = receipt_event(
        &stolen,
        IntakeSource::Upload {
            principal: PRINCIPAL,
        },
    );
    h.write_event_raw(&fa_journal::CustodyEvent {
        index: 1,
        prev_digest: receipt.digest().unwrap(),
        body: fa_journal::CustodyBody::Transfer {
            from: OTHER_REVIEWER,
            to: REVIEWER,
        },
        ..receipt
    });
    h.set_custody_len(&stolen.oid(), 2);

    for (doc, key, link, why) in [
        (&bare, b"txf-bare" as &[u8], "link 0", "no ImportReceipt"),
        (&gap, b"txf-gap", "link 1", "is missing"),
        (&unchained, b"txf-unchained", "link 1", "does not chain"),
        (&foreign, b"txf-foreign", "link 0", "unregistered source"),
        (&stolen, b"txf-stolen", "link 1", "did not hold"),
    ] {
        let r = h.post_citing(doc, key).unwrap_err();
        eprintln!(
            "txf custody: citing a broken chain -> {} {}",
            r.code, r.message
        );
        assert_eq!((r.code, r.exit), ("FA-REF-114", exit::REFUSAL), "{r}");
        assert!(r.message.contains(link), "{}", r.message);
        assert!(r.message.contains(why), "{}", r.message);
        assert!(entry_absent(&h, key));
    }
    // An intact document beside them still posts.
    let intact = h.document(INVOICE, HUMAN_UPLOAD, b"INVOICE 816 (intact)");
    h.add_document(&intact).expect("admitted");
    assert!(matches!(
        h.post_citing(&intact, b"txf-intact"),
        Ok(Posted::Committed { .. })
    ));
}

#[test]
fn an_external_document_reads_back_verified_and_a_missing_or_changed_blob_is_refused() {
    let mut h = harness();
    let store = blob_store(&h, "blobs");
    let doc = h.document(
        INVOICE,
        HUMAN_UPLOAD,
        &b"INVOICE 990 (external storage fixture) ".repeat(200),
    );
    let added = h.add_external(&store, &doc).expect("recorded");
    eprintln!(
        "txf external: recorded {} ({} bytes) in store {} at {:?}",
        fa_journal::evidence::hex(&added.oid.0),
        added.size,
        store.id(),
        added.recorded_at
    );
    // The journal holds the commitment and the locator, not the bytes.
    let record = document_record(&h.db, &added.oid).unwrap().expect("held");
    assert_eq!(
        record.storage,
        Storage::External {
            store: 1,
            locator: fa_journal::blob::locator_of(&doc.doc_commit()),
        }
    );
    assert_eq!(
        (record.size, record.doc_commit),
        (added.size, doc.doc_commit())
    );
    // Read back byte-identically, the commitment recomputed from the bytes.
    assert_eq!(h.fetch(&store, &added.oid).unwrap(), Some(doc.clone()));
    // Without its store a read is a typed refusal naming the store, never null.
    let r = read_document(&h.db, &added.oid).unwrap().unwrap_err();
    eprintln!(
        "txf external: read without the store -> {} {}",
        r.code, r.message
    );
    assert_eq!((r.code, r.exit), ("FA-REF-116", exit::FOUNDATION), "{r}");
    // Citing it needs no bytes: the evidence law reads the record.
    assert!(matches!(
        h.post_citing(&doc, b"txf-external"),
        Ok(Posted::Committed { .. })
    ));
    // The same bytes again (inline or external) are the recorded outcome.
    assert!(h.add_document(&doc).expect("recorded").already_recorded);

    // A store that holds no such blob: exit 5, never a silent null.
    let empty = blob_store(&h, "elsewhere");
    let r = h.fetch(&empty, &added.oid).unwrap_err();
    eprintln!("txf external: a missing blob -> {} {}", r.code, r.message);
    assert_eq!((r.code, r.exit), ("FA-REF-116", exit::FOUNDATION), "{r}");
    // A blob whose bytes changed: drift, exit 8, never the changed bytes.
    let locator = fa_journal::blob::locator_of(&doc.doc_commit());
    let mut changed = doc.bytes.clone();
    changed[0] ^= 0x20;
    h.runtime
        .block_on(async { store.put(&h.ctx().commit(), &locator, &changed).await })
        .expect("overwrite the blob outside every law");
    let r = h.fetch(&store, &added.oid).unwrap_err();
    eprintln!("txf external: a changed blob -> {} {}", r.code, r.message);
    assert_eq!((r.code, r.exit), ("FA-REF-085", exit::VERIFICATION), "{r}");
    // A blob replaced by more bytes than the record names (WhiteCreek 3464):
    // drift, exit 8, and the store never reads past the recorded size + 1.
    let mut longer = doc.bytes.clone();
    longer.extend_from_slice(b" and then some more bytes than the record names");
    h.runtime
        .block_on(async { store.put(&h.ctx().commit(), &locator, &longer).await })
        .expect("overwrite the blob outside every law");
    let r = h.fetch(&store, &added.oid).unwrap_err();
    eprintln!(
        "txf external: an oversized blob -> {} {}",
        r.code, r.message
    );
    assert_eq!((r.code, r.exit), ("FA-REF-085", exit::VERIFICATION), "{r}");
    let read = h
        .runtime
        .block_on(async { store.get(&h.ctx().query(), &locator, 10).await })
        .expect("read")
        .expect("present");
    assert_eq!(read, longer[..11], "a read stops at limit + 1 bytes");
    // Restoring the right bytes restores the read.
    h.runtime
        .block_on(async { store.put(&h.ctx().commit(), &locator, &doc.bytes).await })
        .expect("restore");
    assert_eq!(h.fetch(&store, &added.oid).unwrap(), Some(doc));
}

#[test]
fn a_document_past_the_inline_bound_is_refused_inline_and_admitted_by_a_store() {
    let mut h = harness();
    let bound = 16 * 1024 * 1024;
    let big = h.document(INVOICE, HUMAN_UPLOAD, &vec![b'x'; bound + 1]);
    let r = h.add_document(&big).unwrap_err();
    eprintln!(
        "txf external: inline past the bound -> {} {}",
        r.code, r.message
    );
    assert_eq!(r.code, "FA-REF-083", "{r}");
    assert!(r.fix.contains("blob store"), "{}", r.fix);
    let store = blob_store(&h, "blobs");
    let added = h.add_external(&store, &big).expect("admitted by the store");
    assert_eq!(added.size, u64::try_from(bound + 1).unwrap());
    assert_eq!(h.fetch(&store, &added.oid).unwrap(), Some(big));
}

// ---------------------------------------------------------------------------
// Redacted views (fa-txf C2, plan §9.6): a privileged holder derives a view
// that proves itself against the document's commitment; a reader without
// `privileged` gets only the view, decided before any read of the bytes.
// ---------------------------------------------------------------------------

#[test]
fn a_privileged_holder_derives_the_view_a_reader_gets_in_place_of_the_bytes() {
    let mut h = harness();
    let store = blob_store(&h, "blobs");
    let account = b"ACCOUNT 0012-3456-7890";
    let mut bytes = b"STATEMENT OF ACCOUNT; HOLDER J. DOE; ".to_vec();
    bytes.extend_from_slice(account);
    bytes.extend(b"; ROUTING 021000021\n".repeat(200));
    bytes.extend(b"2026-03-03 RENT -450.00\n".repeat(300));
    let statement = h.document(BANK_STATEMENT, HUMAN_UPLOAD, &bytes);
    h.add_document(&statement).expect("admitted");
    let unviewed = h.document(BANK_STATEMENT, HUMAN_UPLOAD, b"STATEMENT 2 (no view yet)");
    h.add_document(&unviewed).expect("admitted");
    let invoice = h.document(
        INVOICE,
        HUMAN_UPLOAD,
        b"INVOICE 77 (no contract governs it)",
    );
    h.add_document(&invoice).expect("admitted");
    let counsel = Capability::embedded(PRINCIPAL, &["privileged"]).expect("privileged");
    let reader = Capability::embedded(VId(9), &["read"]).expect("read");
    let privileged_reader =
        Capability::embedded(VId(10), &["read", "privileged"]).expect("read, privileged");

    // Before any view exists, a plain reader is refused, never served bytes.
    let r = h.read_for(&reader, &store, statement.oid()).unwrap_err();
    eprintln!(
        "txf redaction: a read before derivation -> {} {}",
        r.code, r.message
    );
    assert_eq!((r.code, r.exit), ("FA-REF-142", exit::REFUSAL), "{r}");
    assert!(r.fix.contains("privileged"), "{}", r.fix);

    // Derivation needs `privileged`, a governed kind, a document of the book.
    let head = h.db.frontier().unwrap();
    for (what, cap, oid, want) in [
        ("a reader", &reader, statement.oid(), "FA-REF-011"),
        ("an ungoverned kind", &counsel, invoice.oid(), "FA-REF-100"),
        ("an unknown document", &counsel, Oid([3; 32]), "FA-REF-081"),
    ] {
        let r = h.derive_view(cap, &store, oid).unwrap_err();
        eprintln!(
            "txf redaction: derivation by {what} -> {} {}",
            r.code, r.message
        );
        assert_eq!(r.code, want, "{what}: {r}");
    }
    assert_eq!(h.db.frontier().unwrap(), head, "nothing written");

    let derived = h
        .derive_view(&counsel, &store, statement.oid())
        .expect("derived");
    eprintln!(
        "txf redaction: view {:032x} of {} under contract {}, view_commit {}",
        derived.view.0,
        fa_journal::evidence::hex(&statement.oid().0),
        derived.contract,
        fa_journal::evidence::hex(&derived.view_commit)
    );
    assert_eq!(
        (derived.view, derived.contract, derived.already_recorded),
        (
            redacted_view_vid(h.book.book_id, &statement.oid(), 1),
            1,
            false
        )
    );
    assert!(
        h.db.edge(edge_id(
            relation::REDACTS,
            derived.view,
            document_vid(&statement.oid())
        ))
        .unwrap()
        .is_some()
    );
    let again = h
        .derive_view(&counsel, &store, statement.oid())
        .expect("recorded");
    assert!(again.already_recorded);
    assert_eq!(
        (again.view, again.view_commit),
        (derived.view, derived.view_commit)
    );

    // The plain reader now gets the view: chunk 0 (the account block)
    // withheld, the rest disclosed, the commitment rebuilt from the view.
    let view = redacted(
        h.read_for(&reader, &store, statement.oid())
            .expect("a view"),
    )
    .expect("a redacted view, not the bytes");
    assert_eq!(view.verify(), Ok(()));
    assert_eq!(view.doc_commit, statement.doc_commit());
    assert!(matches!(view.chunks[0], ViewChunk::Withheld(_)));
    assert!(view.chunks.len() >= 3);
    let mut disclosed = 0;
    for (offset, chunk) in view.disclosed() {
        let o = usize::try_from(offset).unwrap();
        assert!(o >= 4096, "nothing of the account block is disclosed");
        assert_eq!(&statement.bytes[o..o + chunk.len()], chunk);
        disclosed += chunk.len();
    }
    assert_eq!(disclosed, statement.bytes.len() - 4096);
    let wire = view.canonical_bytes().unwrap();
    assert!(
        !wire.windows(account.len()).any(|w| w == account),
        "the account number never reaches the reader"
    );

    // A reader that reveals gets the verified bytes; an ungoverned kind is
    // read in full by anyone with `read`; no `read` is refused first.
    assert_eq!(
        h.read_for(&privileged_reader, &store, statement.oid()),
        Ok(DocumentRead::Full(statement.clone()))
    );
    assert_eq!(
        h.read_for(&reader, &store, invoice.oid()),
        Ok(DocumentRead::Full(invoice.clone()))
    );
    assert_eq!(
        h.read_for(&counsel, &store, statement.oid())
            .unwrap_err()
            .code,
        "FA-REF-011"
    );

    // A stored view is served only when it proves the commitment the book
    // recorded for the document, rebuilds it, and withholds exactly the
    // contract's chunks (WhiteCreek 3428); otherwise 143 (exit 8), never
    // served. Each forgery is planted at its target's view identity with a
    // recomputed view commitment.
    let foreign_target = h.document(BANK_STATEMENT, HUMAN_UPLOAD, b"STATEMENT 3 (target)");
    h.add_document(&foreign_target).expect("admitted");
    let mut leaky_bytes = b"ACCOUNT 9999-0000-1111; ".to_vec();
    leaky_bytes.extend(b"2026-03-05 FEE -12.00\n".repeat(250));
    let leaky = h.document(BANK_STATEMENT, HUMAN_UPLOAD, &leaky_bytes);
    h.add_document(&leaky).expect("admitted");
    // (1) A leaf changed: the view no longer rebuilds its commitment.
    let mut tampered = RedactedView::derive(&unviewed, 1, &[(0, 4096)]);
    if let ViewChunk::Withheld(leaf) = &mut tampered.chunks[0] {
        leaf[0] ^= 1;
    }
    // (2) A coherent view of other bytes, relabelled with the target's oid.
    let mut foreign = RedactedView::derive(
        &h.document(BANK_STATEMENT, HUMAN_UPLOAD, b"SOMEONE ELSE'S STATEMENT"),
        1,
        &[(0, 4096)],
    );
    foreign.original = foreign_target.oid();
    assert_eq!(foreign.verify(), Ok(()), "internally consistent");
    // (3) The genuine document with its privileged chunk disclosed.
    let disclosing = RedactedView::derive(&leaky, 1, &[]);
    assert_eq!(disclosing.verify(), Ok(()), "internally consistent");
    for (what, view, target) in [
        ("a changed leaf", tampered, unviewed.oid()),
        ("a foreign document's view", foreign, foreign_target.oid()),
        ("the privileged chunk disclosed", disclosing, leaky.oid()),
    ] {
        let mut batch = fgdb::WriteBatch::new(relation::REDACTS);
        batch.create_vertex(
            redacted_view_vid(h.book.book_id, &target, 1),
            vec![fa_model::symbols::label::REDACTED_VIEW],
            vec![
                (
                    property::FA_PAYLOAD,
                    CanonicalScalar::bytes(view.canonical_bytes().unwrap()).unwrap(),
                ),
                (
                    property::FA_DIGEST,
                    CanonicalScalar::bytes(view.view_commit().unwrap().to_vec()).unwrap(),
                ),
            ],
        );
        h.write_raw(batch);
        let r = h.read_for(&reader, &store, target).unwrap_err();
        eprintln!("txf redaction: {what} -> {} {}", r.code, r.message);
        assert_eq!(
            (r.code, r.exit),
            ("FA-REF-143", exit::VERIFICATION),
            "{what}: {r}"
        );
        // Derivation over a forged row refuses rather than overwrite it.
        let r = h.derive_view(&counsel, &store, target).unwrap_err();
        assert_eq!(r.code, "FA-REF-143", "{what}: {r}");
    }

    // A revoked capability learns nothing, not even whether a view exists:
    // 023 before any other read, for a reader and for a deriver alike.
    let deriver = Capability::embedded(VId(11), &["privileged"]).expect("privileged");
    for (n, revoked) in [(66u8, &reader), (67, &deriver)] {
        h.revoke(revoked, n);
    }
    let head = h.db.frontier().unwrap();
    let r = h.read_for(&reader, &store, statement.oid()).unwrap_err();
    assert_eq!(r.code, "FA-REF-023", "{r}");
    let r = h.derive_view(&deriver, &store, unviewed.oid()).unwrap_err();
    eprintln!(
        "txf redaction: a revoked deriver -> {} {}",
        r.code, r.message
    );
    assert_eq!(r.code, "FA-REF-023", "{r}");
    assert_eq!(h.db.frontier().unwrap(), head, "nothing written");
}

#[test]
fn projection_verification_covers_posted_pending_resolved_reversed_and_control_entries() {
    let mut h = harness();
    let empty = assert_leg_projections(&h);
    assert!(empty.entries_checked > 0, "the setup journals controls");
    assert_eq!((empty.legs_checked, empty.edges_checked), (0, 0));

    let invoice = h
        .post(h.request(h.invoice(1_200, b"projection-invoice"), &["post"]))
        .unwrap()
        .entry_ref();
    let first = assert_leg_projections(&h);
    assert_eq!((first.legs_checked, first.edges_checked), (2, 6));
    let unit = fa_model::unit_vid(h.book.book_id, "USD@v0");
    for ordinal in 0..2 {
        let lvid = leg_vid(invoice.vid, ordinal);
        let edge =
            h.db.edge(edge_id(relation::IN_UNIT, lvid, unit))
                .unwrap()
                .expect("a currency link is created with each leg");
        assert_eq!(edge.entry.src, lvid);
        assert_eq!(edge.entry.dst, unit);
        assert!(edge.props.is_empty());
        assert_eq!(
            h.db.vertex(lvid).unwrap().unwrap().created_at,
            h.db.vertex(invoice.vid).unwrap().unwrap().created_at,
            "payload and Leg are published by the same transaction"
        );
    }

    let receipt = h.receipt(
        500,
        vec![Settlement {
            target: invoice,
            ordinal: 0,
            amount: Amount::new(h.usd, 500),
        }],
        b"projection-receipt",
    );
    let receipt = h.post(h.request(receipt, &["post"])).unwrap().entry_ref();
    assert_eq!(h.applied_to(invoice.vid, 0), 500);
    assert_eq!(assert_leg_projections(&h).legs_checked, 4);

    let reversal = h.reversal_of_entry(receipt, b"projection-reversal");
    h.post(h.request(reversal, &["post"])).unwrap();
    assert_eq!(h.applied_to(invoice.vid, 0), 0);
    assert_eq!(assert_leg_projections(&h).legs_checked, 6);

    let pending = h.pending(h.rent_legs(900), b"projection-hold");
    let hold = h.post(h.request(pending, &["post"])).unwrap().entry_ref();
    assert_eq!(assert_leg_projections(&h).legs_checked, 8);
    let resolution =
        h.resolution_posts(hold, h.rent_legs(400), vec![0, 1], b"projection-resolution");
    h.post(h.request(resolution, &["post"])).unwrap();
    assert_eq!(assert_leg_projections(&h).legs_checked, 10);

    let pending = h.pending(h.rent_legs(700), b"projection-void-hold");
    let hold = h.post(h.request(pending, &["post"])).unwrap().entry_ref();
    let before_void = assert_leg_projections(&h);
    let void = h.resolution_voids(hold, b"projection-void");
    h.post(h.request(void, &["post"])).unwrap();
    let after_void = assert_leg_projections(&h);
    assert_eq!(after_void.entries_checked, before_void.entries_checked + 1);
    assert_eq!(after_void.legs_checked, before_void.legs_checked);
    assert_eq!(after_void.edges_checked, before_void.edges_checked);
}

#[test]
fn projection_verifier_detects_every_scalar_mirror_and_preserves_known_at() {
    let mut h = harness();
    let proposal = h.proposal(
        h.rent_legs(12_345),
        b"projection-mirrors",
        EntryClass::ORIGINAL,
    );
    let posted = h.post(h.request(proposal, &["post"])).unwrap();
    let entry = posted.entry_ref();
    let prefix = posted.recorded_at();
    let payload = read_entry(&h.db, entry.vid).unwrap().unwrap();
    assert_leg_projections(&h);
    let lvid = leg_vid(entry.vid, 0);
    let pristine = h.db.vertex(lvid).unwrap().unwrap();
    let cases = vec![
        (
            property::FA_EFFECTIVE_DAY,
            Some(CanonicalScalar::Int(i64::from(h.day().0) + 1)),
            "_fa_effective_day",
        ),
        (property::SIDE, Some(CanonicalScalar::Int(1)), "side"),
        (
            property::ACCOUNT_REF,
            Some(CanonicalScalar::bytes(h.cash.0.to_le_bytes().to_vec()).unwrap()),
            "account_ref",
        ),
        (
            property::UNIT_ID,
            Some(CanonicalScalar::Int(999)),
            "unit_id",
        ),
        (property::AMOUNT, Some(CanonicalScalar::Null), "amount"),
        (
            property::AMOUNT_BYTES,
            Some(CanonicalScalar::bytes(12_345_i128.to_le_bytes().to_vec()).unwrap()),
            "amount_bytes",
        ),
        (property::ORDINAL, Some(CanonicalScalar::Int(7)), "ordinal"),
        (property::AMOUNT, None, "amount"),
    ];
    for (key, value, field) in cases {
        let mut corrupt = fgdb::WriteBatch::new(relation::HAS_LEG);
        corrupt.set_vertex_property(lvid, key, value);
        h.write_raw(corrupt);
        let report = verify_projections(&h.db, &h.book, None).unwrap();
        assert!(!report.is_green(), "{field} was not detected");
        assert!(
            report.drift.iter().any(|message| {
                message.contains(&format!("{:032x}", lvid.0))
                    && message.contains(&format!("{field} mirror"))
            }),
            "{report:?}"
        );
        assert!(
            verify_projections(&h.db, &h.book, Some(prefix))
                .unwrap()
                .is_green(),
            "current drift must not contaminate the earlier snapshot"
        );
        assert_eq!(read_entry(&h.db, entry.vid).unwrap().unwrap(), payload);
        let mut restore = fgdb::WriteBatch::new(relation::HAS_LEG);
        restore.set_vertex_property(lvid, key, fa_journal::rows::prop(&pristine, key).cloned());
        h.write_raw(restore);
        assert_leg_projections(&h);
    }
}

#[test]
fn projection_verifier_checks_the_exact_wide_amount_fallback() {
    let mut h = harness();
    let proposal = h.proposal(
        h.rent_legs(i128::MAX),
        b"projection-wide",
        EntryClass::ORIGINAL,
    );
    let posted = h.post(h.request(proposal, &["post"])).unwrap();
    let lvid = leg_vid(posted.entry_ref().vid, 0);
    let row = h.db.vertex(lvid).unwrap().unwrap();
    // No decimal can hold this amount: the leg has no `amount` at all, and
    // `amount_bytes` carries it exactly.
    assert!(row.props.iter().all(|(key, _)| *key != property::AMOUNT));
    assert_eq!(fa_journal::rows::prop(&row, property::AMOUNT), None);
    assert_eq!(
        fa_journal::rows::bytes(&row, property::AMOUNT_BYTES, "wide amount").unwrap(),
        i128::MAX.to_le_bytes()
    );
    assert_leg_projections(&h);
    let mut missing = fgdb::WriteBatch::new(relation::HAS_LEG);
    missing.set_vertex_property(lvid, property::AMOUNT_BYTES, None);
    h.write_raw(missing);
    let report = verify_projections(&h.db, &h.book, None).unwrap();
    assert!(!report.is_green());
    assert!(
        report
            .drift
            .iter()
            .any(|message| message.contains("amount_bytes mirror")),
        "{report:?}"
    );
}

#[test]
fn projection_verifier_rejects_missing_extra_and_misdirected_topology() {
    use fa_model::symbols::label;
    use fgdb_types::EId;

    for plant in 0..7 {
        let mut h = harness();
        let p = h.proposal(
            h.rent_legs(100),
            b"projection-topology",
            EntryClass::ORIGINAL,
        );
        let posted = h.post(h.request(p, &["post"])).unwrap();
        let entry = posted.entry_ref().vid;
        let lvid = leg_vid(entry, 0);
        let mut corrupt = match plant {
            0 | 1 | 4 | 5 => fgdb::WriteBatch::new(relation::HAS_LEG),
            2 | 3 => fgdb::WriteBatch::new(relation::POSTS_TO),
            _ => fgdb::WriteBatch::new(relation::IN_UNIT),
        };
        match plant {
            0 => {
                corrupt.delete_edge(edge_id(relation::HAS_LEG, entry, lvid));
            }
            1 => {
                corrupt.set_edge_property(
                    edge_id(relation::HAS_LEG, entry, lvid),
                    property::ORDINAL,
                    Some(CanonicalScalar::Int(9)),
                );
            }
            2 => {
                corrupt.add_edge(
                    edge_id(relation::POSTS_TO, lvid, h.cash),
                    lvid,
                    h.cash,
                    vec![],
                );
            }
            3 => {
                corrupt.add_edge(EId(0xe17e), lvid, h.rent, vec![]);
            }
            4 => {
                let extra = VId(0x1e6);
                let props = scalar_props(&h.db.vertex(lvid).unwrap().unwrap().props).unwrap();
                corrupt.create_vertex(extra, vec![label::LEG], props);
                corrupt.add_edge(
                    edge_id(relation::HAS_LEG, entry, extra),
                    entry,
                    extra,
                    vec![(property::ORDINAL, CanonicalScalar::Int(2))],
                );
            }
            5 => {
                corrupt.set_vertex_label(lvid, label::LEG, false);
            }
            _ => {
                let unit = fa_model::unit_vid(h.book.book_id, "USD@v0");
                corrupt.delete_edge(edge_id(relation::IN_UNIT, lvid, unit));
            }
        }
        h.write_raw(corrupt);
        let report = verify_projections(&h.db, &h.book, None).unwrap();
        assert!(!report.is_green(), "topology plant {plant}: {report:?}");
        assert!(
            verify_projections(&h.db, &h.book, Some(posted.recorded_at()))
                .unwrap()
                .is_green()
        );
    }
}

#[test]
fn dimension_edges_are_published_with_legs_and_their_metadata_is_verified() {
    let mut h = harness_with_entities(vec![LegalEntitySpec {
        code: "co".into(),
        name: "Test legal entity".into(),
        functional_unit: UnitId(0),
    }]);
    let entity = fa_model::entity_value_vid(h.book.book_id, "co");
    let mut p = h.proposal(h.rent_legs(100), b"projection-entity", EntryClass::ORIGINAL);
    for leg in &mut p.legs {
        leg.dimension_set = vec![(fa_model::LEGAL_ENTITY_DIMENSION, entity)];
    }
    let posted = h.post(h.request(p, &["post"])).unwrap();
    let report = assert_leg_projections(&h);
    assert_eq!((report.legs_checked, report.edges_checked), (2, 8));
    let lvid = leg_vid(posted.entry_ref().vid, 0);
    let eid = edge_id(relation::FOR, lvid, entity);
    let edge = h.db.edge(eid).unwrap().expect("the dimension projection");
    assert_eq!(edge.entry.src, lvid);
    assert_eq!(edge.entry.dst, entity);
    assert_eq!(
        fa_journal::rows::scalar_props(&edge.props),
        Some(vec![(
            property::DIMENSION_ID,
            CanonicalScalar::Int(i64::from(fa_model::LEGAL_ENTITY_DIMENSION)),
        )])
    );
    let mut corrupt = fgdb::WriteBatch::new(relation::FOR);
    corrupt.set_edge_property(eid, property::DIMENSION_ID, Some(CanonicalScalar::Int(999)));
    h.write_raw(corrupt);
    let report = verify_projections(&h.db, &h.book, None).unwrap();
    assert!(!report.is_green());
    assert!(
        report
            .drift
            .iter()
            .any(|message| message.contains("FOR edge") && message.contains("properties")),
        "{report:?}"
    );
    assert!(
        verify_projections(&h.db, &h.book, Some(posted.recorded_at()))
            .unwrap()
            .is_green()
    );
}

#[test]
fn journaled_units_are_runtime_truth_and_binary_extensions_do_not_install_units() {
    let h = harness();
    let mut supported = h.book.units.clone();
    let extra = supported
        .register(fa_money::Unit {
            code: "FUTURE".into(),
            version: 0,
            scale: 4,
            kind: fa_money::UnitKind::Custom,
            rounding_default: fa_money::RoundingLaw::Floor,
        })
        .unwrap();
    let loaded = genesis::read_units(&h.db, h.book.book_id, &supported).unwrap();
    assert!(
        loaded.get(extra).is_none(),
        "binary additions must be journaled before use"
    );
    assert_eq!(
        loaded.iter().collect::<Vec<_>>(),
        h.book.units.iter().collect::<Vec<_>>()
    );
    for (id, unit) in loaded.iter() {
        let vid = fa_model::unit_vid(h.book.book_id, &format!("{}@v{}", unit.code, unit.version));
        let row = h.db.vertex(vid).unwrap().unwrap();
        let bytes = rows::bytes(&row, property::FA_PAYLOAD, "unit.payload").unwrap();
        let definition = fa_model::UnitDefinition::decode(&bytes).unwrap();
        assert_eq!(definition.id, id);
        assert_eq!(&definition.unit, unit);
    }
}

#[test]
fn unit_reconciliation_refuses_every_changed_historical_meaning() {
    let h = harness();
    for change in [
        "code", "version", "scale", "kind", "ISO", "rounding", "missing",
    ] {
        let mut supported = UnitRegistry::empty();
        for (id, unit) in h.book.units.iter() {
            if change == "missing" && id.0 + 1 == h.book.units.len() as u32 {
                continue;
            }
            let mut unit = unit.clone();
            if id == h.usd {
                match change {
                    "code" => unit.code = "CHANGED".into(),
                    "version" => unit.version = 1,
                    "scale" => unit.scale = 4,
                    "kind" => unit.kind = fa_money::UnitKind::Custom,
                    "ISO" => unit.kind = fa_money::UnitKind::Currency { iso4217: 978 },
                    "rounding" => unit.rounding_default = fa_money::RoundingLaw::HalfUp,
                    "missing" => {}
                    _ => unreachable!(),
                }
            }
            supported.register(unit).unwrap();
        }
        let before = h.db.frontier().unwrap();
        let error = genesis::read_units(&h.db, h.book.book_id, &supported)
            .unwrap_err()
            .to_string();
        let field = match change {
            "ISO" | "kind" => "kind/ISO",
            "rounding" => "default rounding law",
            "missing" => "unsupported unit",
            other => other,
        };
        assert!(error.contains(field), "{change}: {error}");
        assert_eq!(h.db.frontier().unwrap(), before);
    }
}

#[test]
fn unit_payload_and_table_commitment_damage_are_refused_without_repair() {
    for damage in [
        "truncated",
        "major",
        "minor",
        "missing_payload",
        "payload_type",
        "missing_table",
        "table_type",
        "table_digest",
        "last_membership",
        "replaced_commitment",
        "book_id",
        "code",
        "version",
        "id",
        "scale",
    ] {
        let mut h = harness();
        let uvid = fa_model::unit_vid(h.book.book_id, "USD@v0");
        let row = h.db.vertex(uvid).unwrap().unwrap();
        let mut payload = rows::bytes(&row, property::FA_PAYLOAD, "unit.payload").unwrap();
        let mut batch = fgdb::WriteBatch::new(relation::IN_BOOK);
        match damage {
            "truncated" | "major" | "minor" => {
                match damage {
                    "truncated" => {
                        payload.pop();
                    }
                    "major" => payload[4] = 2,
                    "minor" => payload[6] = 1,
                    _ => unreachable!(),
                }
                batch.set_vertex_property(
                    uvid,
                    property::FA_PAYLOAD,
                    Some(CanonicalScalar::bytes(payload).unwrap()),
                );
            }
            "missing_payload" => {
                batch.set_vertex_property(uvid, property::FA_PAYLOAD, None);
            }
            "payload_type" => {
                batch.set_vertex_property(
                    uvid,
                    property::FA_PAYLOAD,
                    Some(CanonicalScalar::Int(1)),
                );
            }
            "missing_table" => {
                batch.set_vertex_property(book_root(), property::UNIT_TABLE_DIGEST, None);
            }
            "table_type" => {
                batch.set_vertex_property(
                    book_root(),
                    property::UNIT_TABLE_DIGEST,
                    Some(CanonicalScalar::Int(1)),
                );
            }
            "table_digest" => {
                batch.set_vertex_property(
                    book_root(),
                    property::UNIT_TABLE_DIGEST,
                    Some(CanonicalScalar::bytes(vec![0; 32]).unwrap()),
                );
            }
            "last_membership" | "replaced_commitment" => {
                let (_, last) = h.book.units.iter().last().unwrap();
                let last_vid =
                    fa_model::unit_vid(h.book.book_id, &format!("{}@v{}", last.code, last.version));
                batch.delete_edge(edge_id(relation::IN_BOOK, last_vid, book_root()));
                if damage == "replaced_commitment" {
                    let mut shorter = UnitRegistry::empty();
                    for (id, unit) in h.book.units.iter().take(h.book.units.len() - 1) {
                        assert_eq!(shorter.register(unit.clone()).unwrap(), id);
                    }
                    let digest = fa_model::unit::unit_table_digest(&shorter).unwrap();
                    batch.set_vertex_property(
                        book_root(),
                        property::UNIT_TABLE_DIGEST,
                        Some(CanonicalScalar::bytes(digest.to_vec()).unwrap()),
                    );
                }
            }
            "book_id" => {
                batch.set_vertex_property(
                    uvid,
                    property::BOOK_ID,
                    Some(CanonicalScalar::bytes(vec![0xff; 16]).unwrap()),
                );
            }
            "code" => {
                batch.set_vertex_property(
                    uvid,
                    property::CODE,
                    Some(CanonicalScalar::ucs_basic_text("CHANGED").unwrap()),
                );
            }
            "version" => {
                batch.set_vertex_property(uvid, property::VERSION, Some(CanonicalScalar::Int(1)));
            }
            "id" => {
                batch.set_vertex_property(uvid, property::UNIT_ID, Some(CanonicalScalar::Int(99)));
            }
            "scale" => {
                batch.set_vertex_property(uvid, property::SCALE, Some(CanonicalScalar::Int(4)));
            }
            _ => unreachable!(),
        }
        h.write_raw(batch);
        let before = h.db.frontier().unwrap();
        let error = genesis::read_units(&h.db, h.book.book_id, &h.book.units)
            .unwrap_err()
            .to_string();
        if damage.starts_with("missing") {
            assert!(error.contains("pre-payload"), "{damage}: {error}");
            assert!(error.contains("no backfill"), "{damage}: {error}");
        } else if damage == "replaced_commitment" {
            assert!(error.contains("genesis commitment"), "{damage}: {error}");
        } else {
            assert!(error.contains("unit"), "{damage}: {error}");
        }
        assert_eq!(
            h.db.frontier().unwrap(),
            before,
            "{damage} must not repair silently"
        );
    }
}

#[test]
fn period_state_mirror_refolds_from_journaled_period_control_transitions() {
    let mut h = harness();
    // In `harness()`, March (`h.march`) was already opened at setup (1 transition).
    let at_open = h.db.frontier().unwrap();
    let v_open = verify_periods(&h.db, &h.book, None).unwrap();
    assert!(v_open.is_green(), "{:?}", v_open.drift);
    assert_eq!(v_open.known_at, at_open);
    assert_eq!(v_open.transitions_checked, 1);
    let march_open = v_open
        .periods
        .iter()
        .find(|p| p.code == h.march)
        .expect("march row");
    assert_eq!(march_open.born_state, PeriodState::Future);
    assert_eq!(march_open.stored_state, Some(PeriodState::Open));
    assert_eq!(march_open.refolded_state, PeriodState::Open);
    assert_eq!(march_open.transitions, 1);
    assert!(march_open.green);

    // Move April through Open -> SoftClose -> Reopen(Open) -> Close -> Lock.
    let april = h.april.clone();
    let t1 = h
        .transition(&april, PeriodTransition::Open, b"p-apr-open")
        .unwrap();
    let t2 = h
        .transition(&april, PeriodTransition::SoftClose, b"p-apr-soft")
        .unwrap();
    let t3 = h
        .transition(
            &april,
            PeriodTransition::Reopen {
                to: PeriodState::Open,
            },
            b"p-apr-reopen",
        )
        .unwrap();
    let t4 = h
        .transition(&april, PeriodTransition::Close, b"p-apr-close")
        .unwrap();
    let t5 = h
        .transition(&april, PeriodTransition::Lock, b"p-apr-lock")
        .unwrap();

    let v_head = verify_periods(&h.db, &h.book, None).unwrap();
    assert!(v_head.is_green(), "{:?}", v_head.drift);
    assert_eq!(v_head.transitions_checked, 6);
    let apr_head = v_head
        .periods
        .iter()
        .find(|p| p.code == april)
        .expect("april row");
    assert_eq!(apr_head.born_state, PeriodState::Future);
    assert_eq!(apr_head.stored_state, Some(PeriodState::Locked));
    assert_eq!(apr_head.refolded_state, PeriodState::Locked);
    assert_eq!(apr_head.transitions, 5);
    assert!(apr_head.green);

    // Historical known_at prefixes refold the exact intermediate states.
    for (seq, expected_state, expected_count) in [
        (at_open, PeriodState::Future, 0usize),
        (t1.recorded_at, PeriodState::Open, 1),
        (t2.recorded_at, PeriodState::SoftClosed, 2),
        (t3.recorded_at, PeriodState::Open, 3),
        (t4.recorded_at, PeriodState::Closed, 4),
        (t5.recorded_at, PeriodState::Locked, 5),
    ] {
        let v_at = verify_periods(&h.db, &h.book, Some(seq)).unwrap();
        assert!(v_at.is_green(), "at {}: {:?}", seq.0, v_at.drift);
        let row = v_at
            .periods
            .iter()
            .find(|p| p.code == april)
            .expect("april row at seq");
        assert_eq!(row.stored_state, Some(expected_state));
        assert_eq!(row.refolded_state, expected_state);
        assert_eq!(row.transitions, expected_count);
    }
}

/// A harness whose April was opened and then took `last`.
fn april_after(last: PeriodTransition) -> Harness {
    let mut h = harness();
    let april = h.april.clone();
    h.transition(&april, PeriodTransition::Open, b"apr-open")
        .unwrap();
    h.transition(&april, last, b"apr-last").unwrap();
    h
}

/// Write a key record past the kernel: the last one `holder` registered, as
/// `edit` changes it.
fn plant_key(
    h: &mut Harness,
    holder: VId,
    edit: impl FnOnce(&mut fa_journal::principal_key::PrincipalKey),
) {
    use fa_journal::principal_key::{
        SCHEMA_CHANGE_PRINCIPAL_KEY, principal_key_vid, read_principal_keys,
    };
    let held = read_principal_keys(&h.db, &h.book, holder)
        .unwrap()
        .pop()
        .expect("the holder's key");
    let (record, _) = read_entry(&h.db, held.control_entry).unwrap().unwrap();
    let mut key = held.key;
    edit(&mut key);
    let mut proposal = record.proposal;
    proposal.principal_ref = key.principal;
    proposal.idempotency_key = b"planted-key".to_vec();
    proposal.control = Some(ControlPayload::SchemaChange {
        kind: SCHEMA_CHANGE_PRINCIPAL_KEY,
        canonical_bytes: key.canonical_bytes().unwrap(),
    });
    let planted = proposal.seal(Vec::new(), None).unwrap();
    let mut batch = WriteBatch::new(relation::IN_BOOK);
    batch.create_vertex(
        principal_key_vid(h.book.book_id, key.principal, key.generation),
        vec![label::ENTRY],
        fa_model::entry_mirrors(&planted).unwrap(),
    );
    h.write_raw(batch);
}

/// The verifier finds exactly one thing wrong: what `entry` did to April was
/// not authorized by its approvals, because of `reason`. The projections are
/// right all the same, so a read that only needs them goes on.
fn assert_unauthorized(h: &Harness, entry: VId, step: &str, reason: &str, fault: &str) {
    let projections = verify_periods(&h.db, &h.book, None).unwrap();
    assert!(projections.is_green(), "{fault}: {:?}", projections.drift);
    let drift = periods_and_approvals(h, None).0.drift;
    let finding = format!(
        "period transition entry {:032x} takes `{}` {step}, and the approvals recorded with it do not authorize that: ",
        entry.0, h.april
    );
    assert!(
        drift.len() == 1 && drift[0].starts_with(&finding) && drift[0].contains(reason),
        "{fault}: {drift:#?}"
    );
}

/// The verifier judges a lock's approvals as its commit does (fa-ifea): a
/// lock written past the kernel is drift that says why, whatever stands in
/// its approval's place, and the book before it stays green.
#[test]
fn verify_periods_reads_the_approvals_of_a_lock() {
    use fa_model::ApprovalRef;
    type Cite = fn(&mut Harness, [u8; 32]) -> Vec<ApprovalRef>;
    const STEP: &str = "Closed -> Locked";

    // A lawful lock is green, and stays so when its approver later takes a new
    // key or loses the capability. The fixture's capabilities are built into
    // the program, so the journal does not hold the one behind the approval.
    let mut h = april_after(PeriodTransition::Close);
    let april = h.april.clone();
    h.transition(&april, PeriodTransition::Lock, b"lock")
        .unwrap();
    let judged = ApprovalsJudged {
        checked: 1,
        unissued: 1,
        ..ApprovalsJudged::default()
    };
    for later in ["nothing", "a new key", "a revoked capability"] {
        match later {
            "a new key" => {
                let ctx = h.ctx();
                let rotation =
                    signed_approval::register_key(&mut h.db, &ctx, &h.book, APPROVER, [77; 32]);
                h.runtime.block_on(rotation).unwrap().unwrap();
            }
            "a revoked capability" => {
                h.revoke(&Capability::embedded(APPROVER, &["approve"]).unwrap(), 1);
            }
            _ => {}
        }
        let (lawful, approvals) = periods_and_approvals(&h, None);
        assert!(lawful.is_green(), "{later}: {:?}", lawful.drift);
        assert_eq!(approvals, judged, "{later}");
    }

    let faults: [(&str, Cite, &str); 9] = [
        (
            "no approval",
            |_, _| Vec::new(),
            "requires 1 approval(s); 0 valid approval(s) supplied",
        ),
        (
            "an approval of another proposal",
            |h, _| vec![h.approve_digest(APPROVER, [11; 32]).unwrap()],
            "approval 0 binds a different proposal digest",
        ),
        (
            "the same, cited as this one's",
            |h, digest| {
                vec![ApprovalRef {
                    approved_digest: digest,
                    ..h.approve_digest(APPROVER, [11; 32]).unwrap()
                }]
            },
            "approval 0 binds a different proposal digest",
        ),
        (
            "an approval nobody recorded",
            |_, digest| {
                vec![ApprovalRef {
                    approval_vid: VId(0x51),
                    approved_digest: digest,
                }]
            },
            "which is not a recorded approval of this book",
        ),
        (
            "a signature nobody gave",
            |h, digest| {
                // Approving something else registers the approver's key.
                h.approve_digest(APPROVER, [11; 32]).unwrap();
                vec![h.forged_approval(APPROVER, digest)]
            },
            "the signature is not the current key's signature of this approval's digest",
        ),
        (
            "no signature, from an approver with a key",
            |h, digest| {
                h.approve_digest(APPROVER, [11; 32]).unwrap();
                vec![h.historical_approval(APPROVER, digest)]
            },
            "has a registered signing key, so its approval must be signed",
        ),
        (
            "a signature by a key the approver never endorsed",
            |h, digest| {
                h.approve_digest(APPROVER, [11; 32]).unwrap();
                plant_key(h, APPROVER, |key| {
                    key.generation = 1;
                    key.public_key = [66; 32];
                    key.possession =
                        signed_approval::fixture_signature(&key.public_key, &key.message());
                    key.endorsement = Some([0; 64]);
                });
                vec![h.approve_digest(APPROVER, digest).unwrap()]
            },
            "the endorsement is not the current key's signature",
        ),
        (
            "the preparer's own approval",
            |h, digest| vec![h.approve_digest(PRINCIPAL, digest).unwrap()],
            "prepared this entry and cannot approve it",
        ),
        (
            "an approver with the preparer's key",
            |h, digest| {
                let approval = h.approve_digest(APPROVER, digest).unwrap();
                plant_key(h, APPROVER, |key| key.principal = PRINCIPAL);
                vec![approval]
            },
            "has registered the same signing key as principal",
        ),
    ];
    for (fault, cite, reason) in faults {
        let mut h = april_after(PeriodTransition::Close);
        let april = h.april.clone();
        let before = h.db.frontier().unwrap();
        let entry = write_transition_citing(
            &mut h,
            &april,
            PeriodTransition::Lock,
            b"forged",
            None,
            cite,
        );
        assert_unauthorized(&h, entry, STEP, reason, fault);
        let (prefix, _) = periods_and_approvals(&h, Some(before));
        assert!(prefix.is_green(), "{fault}: {:?}", prefix.drift);
    }

    // An approval recorded after the lock was not there to authorize it.
    let mut h = april_after(PeriodTransition::Close);
    let april = h.april.clone();
    let mut wanted = [0; 32];
    let entry = write_transition_citing(
        &mut h,
        &april,
        PeriodTransition::Lock,
        b"forged",
        None,
        |h, digest| {
            wanted = digest;
            let epoch = fa_journal::policy::security_policy_epoch(&h.db).unwrap();
            vec![ApprovalRef {
                approval_vid: fa_journal::policy::approval_vid(
                    h.book.book_id,
                    APPROVER,
                    &digest,
                    epoch,
                ),
                approved_digest: digest,
            }]
        },
    );
    let late = h.approve_digest(APPROVER, wanted).unwrap();
    let (locked, _) = read_entry(&h.db, entry).unwrap().unwrap();
    assert_eq!(locked.approvals, [late]);
    let reason = "which is not a recorded approval of this book";
    assert_unauthorized(&h, entry, STEP, reason, "an approval recorded later");

    // Books hold unsigned approvals from before their approver had a key: one
    // is counted, and no fault of the lock, also when the key came before it.
    let mut h = april_after(PeriodTransition::Close);
    let april = h.april.clone();
    write_transition_citing(
        &mut h,
        &april,
        PeriodTransition::Lock,
        b"unsigned",
        None,
        |h, digest| {
            let approval = h.historical_approval(APPROVER, digest);
            h.approve_digest(APPROVER, [11; 32]).unwrap();
            vec![approval]
        },
    );
    let (old, approvals) = periods_and_approvals(&h, None);
    assert!(old.is_green(), "{:?}", old.drift);
    let unsigned = 1;
    assert_eq!(approvals, ApprovalsJudged { unsigned, ..judged });
}

/// The same for a reopen, and an approval that was rewritten or removed after
/// the reopen it authorized no longer shows that anyone approved.
#[test]
fn verify_periods_reads_the_approvals_of_a_reopen() {
    const TO_OPEN: PeriodTransition = PeriodTransition::Reopen {
        to: PeriodState::Open,
    };
    const STEP: &str = "SoftClosed -> Open";

    let mut h = april_after(PeriodTransition::SoftClose);
    let april = h.april.clone();
    let entry = write_transition_raw(&mut h, &april, TO_OPEN, b"forged", None);
    let reason = "requires 1 approval(s); 0 valid approval(s) supplied";
    assert_unauthorized(&h, entry, STEP, reason, "no approval");

    let mut h = april_after(PeriodTransition::SoftClose);
    let april = h.april.clone();
    let entry = write_transition_citing(&mut h, &april, TO_OPEN, b"forged", None, |h, digest| {
        vec![h.approve_digest(APPROVER, digest).unwrap(); 2]
    });
    let reason = "approves more than once";
    assert_unauthorized(&h, entry, STEP, reason, "one approval cited twice");

    for (fault, reason) in [
        ("rewritten", "is not its immutable creation record"),
        ("removed", "which is not a recorded approval of this book"),
    ] {
        let mut h = april_after(PeriodTransition::SoftClose);
        let april = h.april.clone();
        let reopened = h.transition(&april, TO_OPEN, b"reopen").unwrap();
        let (entry, _) = read_entry(&h.db, reopened.control_entry).unwrap().unwrap();
        let approval = entry.approvals[0].approval_vid;
        let mut batch = WriteBatch::new(relation::IN_BOOK);
        if fault == "removed" {
            batch.delete_vertex(approval);
        } else {
            batch.set_vertex_property(
                approval,
                property::FA_DIGEST,
                Some(CanonicalScalar::bytes(vec![9; 32]).unwrap()),
            );
        }
        h.write_raw(batch);
        assert_unauthorized(&h, reopened.control_entry, STEP, reason, fault);
        let (prefix, approvals) = periods_and_approvals(&h, Some(reopened.recorded_at));
        assert!(prefix.is_green(), "{fault}: {:?}", prefix.drift);
        assert_eq!(approvals.checked, 1, "{fault}");
    }
}

/// A period control does not record the profile its preparer acted under, so
/// the verifier judges its approvals without it. That is only right while no
/// period rule asks for more, or for someone else, when an agent prepared it.
#[test]
fn no_period_rule_depends_on_the_preparers_profile() {
    let steward = fa_journal::policy::steward().unwrap();
    let mut rules = 0;
    for rule in steward
        .sod
        .rules
        .iter()
        .filter(|rule| rule.key.class == "PeriodControl")
    {
        let asks = &rule.requirement;
        assert_eq!(asks.approver_profiles, ["Human"], "{}", rule.name);
        assert!(
            asks.agent_prepared_human_approvers <= asks.approvers,
            "{}",
            rule.name
        );
        rules += 1;
    }
    assert_eq!(rules, 8, "every legal period transition has its own rule");
}

/// The verifier judges the approvals of an ordinary entry as its commit does
/// (fa-dgmi), in the state its month had then: an adjusting entry written past
/// the kernel into a Closed month is drift that says why.
#[test]
fn verify_entry_approvals_names_an_adjusting_entry_without_its_approver() {
    use fa_model::ApprovalRef;
    type Cite = fn(&mut Harness, [u8; 32]) -> Vec<ApprovalRef>;
    let closed_march = || {
        let mut h = harness();
        let march = h.march.clone();
        h.transition(&march, PeriodTransition::Close, b"mar-close")
            .unwrap();
        h
    };

    // While its month is Open an adjusting entry needs no approver, and that
    // the month closed since changes nothing. In a Closed one it needs one.
    let mut h = harness();
    let march = h.march.clone();
    let early = h.proposal(h.rent_legs(100), b"early", EntryClass::ADJUSTING);
    h.post(h.request(early, &["post"])).unwrap();
    h.transition(&march, PeriodTransition::Close, b"mar-close")
        .unwrap();
    let late = h.proposal(h.rent_legs(200), b"late", EntryClass::ADJUSTING);
    let approval = h
        .approve_digest(APPROVER, late.proposal_digest().unwrap())
        .unwrap();
    let mut request = h.request(late, &["post", "post_closed"]);
    request.approvals = vec![approval];
    h.post(request).unwrap();
    let lawful = entry_approvals(&h, None);
    assert!(lawful.is_green(), "{:?}", lawful.drift);
    assert_eq!(
        lawful.approvals,
        ApprovalsJudged {
            checked: 1,
            unissued: 1,
            ..ApprovalsJudged::default()
        }
    );
    // Every entry is looked at, except the transitions `verify periods` judges.
    let others =
        h.db.vertices()
            .unwrap()
            .into_iter()
            .filter(|row| row.labels.contains(&label::ENTRY))
            .map(|row| read_entry(&h.db, row.vid).unwrap().unwrap().0)
            .filter(|entry| entry.proposal.class != EntryClass::PERIOD_CONTROL)
            .count();
    assert_eq!(lawful.entries_checked, others);

    let faults: [(Cite, &str); 4] = [
        (
            |_, _| Vec::new(),
            "requires 1 approval(s); 0 valid approval(s) supplied",
        ),
        (
            |h, _| vec![h.approve_digest(APPROVER, [11; 32]).unwrap()],
            "approval 0 binds a different proposal digest",
        ),
        (
            |h, digest| {
                // Approving something else registers the approver's key.
                h.approve_digest(APPROVER, [11; 32]).unwrap();
                vec![h.forged_approval(APPROVER, digest)]
            },
            "the signature is not the current key's signature of this approval's digest",
        ),
        (
            |h, digest| vec![h.approve_digest(PRINCIPAL, digest).unwrap()],
            "prepared this entry and cannot approve it",
        ),
    ];
    for (cite, reason) in faults {
        let mut h = closed_march();
        let proposal = h.proposal(h.rent_legs(100), b"forged", EntryClass::ADJUSTING);
        let entry = write_entry_citing(&mut h, proposal, cite);
        assert_unapproved(&h, entry, "Adjusting", reason);
    }

    // What the month did not admit then, no approval makes good, and neither
    // does a month that is open again.
    let mut h = closed_march();
    let proposal = h.proposal(h.rent_legs(100), b"forged", EntryClass::ORIGINAL);
    let entry = write_entry_citing(&mut h, proposal, |h, digest| {
        vec![h.approve_digest(APPROVER, digest).unwrap()]
    });
    let reason =
        format!("`{march}` was Closed then, and admits no Original entry with any approvals");
    assert_unapproved(&h, entry, "Original", &reason);
    let to = PeriodState::Open;
    write_transition_raw(
        &mut h,
        &march,
        PeriodTransition::Reopen { to },
        b"again",
        None,
    );
    assert_unapproved(&h, entry, "Original", &reason);
}

/// A changed account limit takes a second person, though no row of
/// `sod_policy.toml` says so: the verifier asks for the approval that the
/// commit asked for (fa-dgmi).
#[test]
fn verify_entry_approvals_names_a_limit_change_without_its_approver() {
    use fa_journal::limit::{
        AccountLimitChangeRequest, AccountLimitChangeSpec, BalanceLimit, LimitScope,
        limit_change_proposal, record_account_limit_change,
    };
    let change = |h: &Harness, upper: i128| {
        let reason = "the board set a ceiling".to_string();
        let limit = |upper| BalanceLimit {
            lower: None,
            upper: Some(upper),
            scope: LimitScope::Lifetime,
        };
        let spec = AccountLimitChangeSpec {
            account: h.cash,
            old_limit: (upper != 1_000_000).then(|| limit(1_000_000)),
            new_limit: Some(limit(upper)),
            effective_from_period: None,
            allow_existing_breach: false,
            reason: reason.clone(),
        };
        let description = Erasable::seal(&reason, None, &h.book.seal_key, [5; 32], [6; 24]);
        let key = upper.to_string().into_bytes();
        let proposal = limit_change_proposal(
            &h.book,
            &spec,
            PRINCIPAL,
            &key,
            Vec::new(),
            description.clone(),
        )
        .unwrap();
        (spec, key, description, proposal)
    };

    let mut h = harness();
    let (spec, key, description, proposal) = change(&h, 1_000_000);
    let approval = h
        .approve_digest(APPROVER, proposal.proposal_digest().unwrap())
        .unwrap();
    let ctx = h.ctx();
    let request = AccountLimitChangeRequest {
        spec,
        principal: PRINCIPAL,
        key: &key,
        description,
        evidence: Vec::new(),
        approvals: vec![approval],
        capability: Capability::embedded(PRINCIPAL, &["schema_change"]).unwrap(),
    };
    h.runtime
        .block_on(record_account_limit_change(
            &mut h.db, &ctx, &h.book, request,
        ))
        .unwrap()
        .unwrap();
    let lawful = entry_approvals(&h, None);
    assert!(lawful.is_green(), "{:?}", lawful.drift);
    assert_eq!(lawful.approvals.checked, 1);

    let (.., proposal) = change(&h, 2_000_000);
    let entry = write_entry_citing(&mut h, proposal, |_, _| Vec::new());
    let reason = "requires 1 approval(s); 0 valid approval(s) supplied";
    assert_unapproved(&h, entry, "SchemaControl", reason);
}

/// What the journal does not record is counted, neither passed over nor held
/// against the entry (fa-dgmi).
#[test]
fn verify_entry_approvals_says_what_the_journal_cannot_show() {
    // An exact Reversal in a Closed month needs an approver only if an agent
    // prepared it, and an entry does not say which profile its preparer had.
    // With an approver it is in order either way.
    let mut h = harness();
    let march = h.march.clone();
    let rents = [(5_000, b"rent-1"), (6_000, b"rent-2")].map(|(cents, key)| {
        let proposal = h.proposal(h.rent_legs(cents), key, EntryClass::ORIGINAL);
        let posted = h.post(h.request(proposal, &["post"])).unwrap();
        (posted.entry_ref(), cents)
    });
    h.transition(&march, PeriodTransition::Close, b"mar-close")
        .unwrap();
    for (approved, (target, cents)) in rents.into_iter().enumerate() {
        let reversal = h.reversal_of(target, cents, &[b'u', approved as u8]);
        let digest = reversal.proposal_digest().unwrap();
        let mut request = h.request(reversal, &["post", "post_closed"]);
        if approved == 1 {
            request.approvals = vec![h.approve_digest(APPROVER, digest).unwrap()];
        }
        h.post(request).unwrap();
        let found = entry_approvals(&h, None);
        assert!(found.is_green(), "{:?}", found.drift);
        assert_eq!(
            found.approvals,
            ApprovalsJudged {
                checked: approved,
                unsigned: 0,
                unissued: approved,
                preparer_unknown: 1,
            }
        );
    }

    // Books hold unsigned approvals from before their approver had a key.
    let mut h = harness();
    h.transition(&march, PeriodTransition::Close, b"mar-close")
        .unwrap();
    let proposal = h.proposal(h.rent_legs(100), b"unsigned", EntryClass::ADJUSTING);
    write_entry_citing(&mut h, proposal, |h, digest| {
        let approval = h.historical_approval(APPROVER, digest);
        h.approve_digest(APPROVER, [11; 32]).unwrap();
        vec![approval]
    });
    let found = entry_approvals(&h, None);
    assert!(found.is_green(), "{:?}", found.drift);
    assert_eq!(
        found.approvals,
        ApprovalsJudged {
            checked: 1,
            unsigned: 1,
            unissued: 1,
            preparer_unknown: 0,
        }
    );
}

#[test]
fn period_verification_detects_planted_state_and_topology_drift_without_mutation() {
    for plant in [
        "wrong-state",
        "missing-state",
        "missing-in-period",
        "missing-in-book",
        "misdated-control",
    ] {
        let mut h = harness();
        let clean_seq = h.db.frontier().unwrap();
        let pvid = period_vid(&h.book.calendar.id, &h.march);
        let transitions = period_transitions(&h.db, &h.book, &h.march).unwrap();
        assert_eq!(transitions.len(), 1);
        let evid = transitions[0].entry_vid;

        match plant {
            "wrong-state" => {
                let mut batch = fgdb::WriteBatch::new(relation::IN_BOOK);
                batch.set_vertex_property(
                    pvid,
                    property::STATE,
                    Some(CanonicalScalar::Int(i64::from(PeriodState::Locked.tag()))),
                );
                h.write_raw(batch);
            }
            "missing-state" => {
                let mut batch = fgdb::WriteBatch::new(relation::IN_BOOK);
                batch.set_vertex_property(pvid, property::STATE, None);
                h.write_raw(batch);
            }
            "missing-in-period" => {
                let mut batch = fgdb::WriteBatch::new(relation::IN_PERIOD);
                batch.delete_edge(edge_id(relation::IN_PERIOD, evid, pvid));
                h.write_raw(batch);
            }
            "missing-in-book" => {
                let mut batch = fgdb::WriteBatch::new(relation::IN_BOOK);
                batch.delete_edge(edge_id(relation::IN_BOOK, pvid, book_root()));
                h.write_raw(batch);
            }
            "misdated-control" => {
                // March's Open control, re-sealed one day later (still inside
                // March) with every mirror rewritten to match, so only the
                // period law's date (fa-87r) can tell it apart.
                let (entry, _) = read_entry(&h.db, evid).unwrap().expect("control entry");
                let mut proposal = entry.proposal.clone();
                assert_eq!(proposal.effective_date, transitions[0].effective_date);
                proposal.effective_date = DateDay(proposal.effective_date.0 + 1);
                let misdated = proposal.seal(entry.approvals.clone(), None).unwrap();
                let mut batch = fgdb::WriteBatch::new(relation::IN_PERIOD);
                for (key, value) in fa_model::entry_mirrors(&misdated).unwrap() {
                    batch.set_vertex_property(evid, key, Some(value));
                }
                h.write_raw(batch);
            }
            _ => unreachable!(),
        }

        let damaged_seq = h.db.frontier().unwrap();
        let v = verify_periods(&h.db, &h.book, None).unwrap();
        assert!(!v.is_green(), "{plant}: expected drift");
        assert_eq!(
            h.db.frontier().unwrap(),
            damaged_seq,
            "{plant}: verify_periods must not mutate the book"
        );
        match plant {
            "wrong-state" => {
                let row = v.periods.iter().find(|p| p.code == h.march).unwrap();
                assert_eq!(row.stored_state, Some(PeriodState::Locked));
                assert_eq!(row.refolded_state, PeriodState::Open);
                assert!(!row.green);
                assert!(
                    v.drift.iter().any(|d| d.contains(&h.march)
                        && d.contains("Locked")
                        && d.contains("Open")),
                    "{:?}",
                    v.drift
                );
            }
            "missing-state" => {
                let row = v.periods.iter().find(|p| p.code == h.march).unwrap();
                assert_eq!(row.stored_state, None);
                assert_eq!(row.refolded_state, PeriodState::Open);
                assert!(!row.green);
                assert!(
                    v.drift
                        .iter()
                        .any(|d| d.contains(&h.march) && d.contains("missing/corrupt")),
                    "{:?}",
                    v.drift
                );
            }
            "missing-in-period" => {
                assert!(
                    v.drift
                        .iter()
                        .any(|d| d.contains("IN_PERIOD") && d.contains(&h.march)),
                    "{:?}",
                    v.drift
                );
            }
            "missing-in-book" => {
                assert!(
                    v.drift
                        .iter()
                        .any(|d| d.contains("IN_BOOK") && d.contains(&h.march)),
                    "{:?}",
                    v.drift
                );
            }
            "misdated-control" => {
                assert_eq!(v.drift.len(), 1, "{:?}", v.drift);
                assert!(
                    v.drift[0].contains("period law dates")
                        && v.drift[0].contains(&h.march)
                        && v.drift[0].contains("2026-03-02")
                        && v.drift[0].contains("2026-03-01"),
                    "{:?}",
                    v.drift
                );
            }
            _ => unreachable!(),
        }

        // The earlier committed prefix before the planted drift remains green.
        let v_clean = verify_periods(&h.db, &h.book, Some(clean_seq)).unwrap();
        assert!(v_clean.is_green(), "{plant}: {:?}", v_clean.drift);
    }
}

#[test]
fn instant_before_book_genesis_and_non_increasing_ticks_are_refused() {
    use fa_journal::genesis::BookSpec;
    use fa_journal::sweep::{SOURCE_DAEMON_CLOCK, TickRequest, latest_tick, record_tick};
    use fa_policy::Capability;
    use fa_time::UtcInstant;

    let mut h = harness();
    let march_15 = UtcInstant::parse("2026-03-15T12:00:00Z").unwrap().unix_ns();
    let first = h.tick(march_15, b"tick-1", 1);
    assert_eq!(latest_tick(&h.db).unwrap(), Some(first.tick));

    // Equal or decreasing ticks are refused with FA-REF-094 (TICK_ORDER) and
    // never move the book's latest tick or append a commit.
    let head_before = h.db.frontier().unwrap();
    for (bad_ns, key, nonce) in [
        (march_15, &b"tick-equal"[..], 2u8),
        (march_15 - 1, &b"tick-rollback"[..], 3u8),
    ] {
        let ctx = h.ctx();
        let req = TickRequest {
            observed_utc_ns: bad_ns,
            source: SOURCE_DAEMON_CLOCK,
            monotonic_ok: true,
            principal_ref: PRINCIPAL,
            capability: Capability::embedded(PRINCIPAL, &["witness"]).expect("witness"),
            idempotency_key: key.to_vec(),
            description: h.statement("bad-tick", nonce),
        };
        let refusal = h
            .runtime
            .block_on(record_tick(&mut h.db, &ctx, &h.book, req))
            .expect("kernel")
            .expect_err("non-increasing tick must be refused");
        assert_eq!(
            (refusal.code, refusal.exit),
            ("FA-REF-094", exit::REFUSAL),
            "{refusal}"
        );
        // Both times as dates, and a way to sweep until the clock catches up.
        for time in [bad_ns, march_15] {
            let time = UtcInstant::from_unix_ns(time).to_string();
            assert!(refusal.message.contains(&time), "{refusal}");
        }
        assert!(refusal.fix.contains("fa sweep now --no-tick"), "{refusal}");
        let record = format!("{:032x}", first.tick.entry.0);
        assert!(!refusal.message.contains(&record), "{refusal}");
        assert!(
            refusal
                .location()
                .contains(&("clock_record", record.into())),
            "{refusal:?}"
        );
        assert_eq!(h.db.frontier().unwrap(), head_before);
        assert_eq!(latest_tick(&h.db).unwrap(), Some(first.tick));
    }

    // On a book with an opening_date (migration genesis), any instant before
    // the book's migration genesis is refused with BeforeBookGenesis (FA-REF-151)
    // rather than reconstructing legacy known-at.
    let mut spec = fa_journal::genesis::read_book_spec(&h.db)
        .unwrap()
        .expect("book spec");
    spec.opening_date = Some(DateDay::from_ymd(2026, 4, 1).unwrap());
    let mut batch = fgdb::WriteBatch::new(relation::IN_BOOK);
    batch.set_vertex_property(
        book_root(),
        property::FA_PAYLOAD,
        Some(CanonicalScalar::bytes(BookSpec::canonical_bytes(&spec).unwrap()).unwrap()),
    );
    h.write_raw(batch);
    let april_tick = UtcInstant::parse("2026-04-02T00:00:00Z").unwrap().unix_ns();
    let second = h.tick(april_tick, b"tick-2", 4);

    let legacy_instant = UtcInstant::parse("2025-12-31T23:59:59Z").unwrap().unix_ns();
    let refusal = resolve_instant_at(&h.db, &h.ctx().query(), &h.book, legacy_instant, None)
        .expect("kernel")
        .expect_err("legacy instant before opening_date must be refused");
    assert_eq!(
        (refusal.code, refusal.exit),
        ("FA-REF-151", exit::REFUSAL),
        "{refusal}"
    );
    assert!(
        refusal.message.contains("BeforeBookGenesis"),
        "expected BeforeBookGenesis in refusal message: {refusal}"
    );
    assert!(refusal.cite.contains("§8.6"), "{refusal}");

    // An instant at or after the migration genesis and retained tick resolves cleanly.
    let resolved = resolve_instant_at(&h.db, &h.ctx().query(), &h.book, april_tick + 50, None)
        .expect("kernel")
        .expect("resolved after migration genesis");
    assert_eq!(resolved.lower_entry, second.entry_ref.vid);
}

#[test]
fn memo_off_balance_and_statistical_legs_obey_fa_inv_01_memo() {
    use fa_model::AccountType;
    let mut h = harness();
    let usd = h.book.units.lookup("USD").unwrap();
    let each = h.book.units.lookup("EACH").unwrap();
    let hour = h.book.units.lookup("HOUR").unwrap();

    let extra_accounts = [
        AccountSpec {
            code: "8510".into(),
            name: "OffBalanceCommitment".into(),
            account_type: AccountType::OFF_BALANCE.0,
            normal_balance: 0,
            is_leaf: true,
            unit_policy: UnitPolicy::AnyUnit,
            parent_code: None,
            limit: None,
        },
        AccountSpec {
            code: "8520".into(),
            name: "OffBalanceCounter".into(),
            account_type: AccountType::OFF_BALANCE.0,
            normal_balance: 1,
            is_leaf: true,
            unit_policy: UnitPolicy::AnyUnit,
            parent_code: None,
            limit: None,
        },
        AccountSpec {
            code: "9100".into(),
            name: "Headcount".into(),
            account_type: AccountType::STATISTICAL.0,
            normal_balance: 0,
            is_leaf: true,
            unit_policy: UnitPolicy::Single(each),
            parent_code: None,
            limit: None,
        },
        AccountSpec {
            code: "9200".into(),
            name: "BillableHours".into(),
            account_type: AccountType::STATISTICAL.0,
            normal_balance: 0,
            is_leaf: true,
            unit_policy: UnitPolicy::Single(hour),
            parent_code: None,
            limit: None,
        },
        AccountSpec {
            code: "1990".into(),
            name: "AssetEach".into(),
            account_type: AccountType::ASSET.0,
            normal_balance: 0,
            is_leaf: true,
            unit_policy: UnitPolicy::AnyUnit,
            parent_code: None,
            limit: None,
        },
    ];
    {
        let desc = h.statement("install-memo-offbal-stat", 91);
        let ctx = h.ctx();
        let db = &mut h.db;
        let book = &h.book;
        h.runtime
            .block_on(async move {
                install_chart(
                    db,
                    &ctx,
                    book,
                    &extra_accounts,
                    PRINCIPAL,
                    DateDay::from_ymd(2026, 3, 15).unwrap(),
                    b"install-memo-offbal-stat",
                    desc,
                    &Capability::embedded(PRINCIPAL, &["schema_change"]).unwrap(),
                )
                .await
            })
            .expect("kernel")
            .expect("installed");
    }

    let vid = |h: &Harness, code: &str| account_vid(h.book.book_id, code);

    // 1. Single-leg entry in USD on Statistical account is refused at structure (FA-REF-100).
    let bad_usd = h.proposal(
        vec![LegPayload::simple(
            Side::Debit,
            vid(&h, "9100"),
            Amount::new(usd, 10),
        )],
        b"bad-usd-1leg",
        EntryClass::ORIGINAL,
    );
    let r = h.post(h.request(bad_usd, &["post"])).unwrap_err();
    assert_eq!((r.code, r.exit), ("FA-REF-100", exit::USAGE), "{r}");

    // 2. Single-leg entry in EACH on Asset or OffBalance is refused at Step 6 (FA-REF-001).
    for (key, acct) in [
        (&b"bad-each-asset"[..], "1990"),
        (&b"bad-each-offbal"[..], "8510"),
    ] {
        let p = h.proposal(
            vec![LegPayload::simple(
                Side::Debit,
                vid(&h, acct),
                Amount::new(each, 10),
            )],
            key,
            EntryClass::ORIGINAL,
        );
        let r = h.post(h.request(p, &["post"])).unwrap_err();
        assert_eq!((r.code, r.exit), ("FA-REF-001", exit::REFUSAL), "{r}");
    }

    // 3. Balanced OffBalance entry in USD posts cleanly; cross-class Asset + OffBalance fails FA-REF-001.
    let cross = h.proposal(
        vec![
            LegPayload::simple(Side::Debit, h.cash, Amount::new(usd, 5_000)),
            LegPayload::simple(Side::Credit, vid(&h, "8520"), Amount::new(usd, 5_000)),
        ],
        b"bad-cross-asset-offbal",
        EntryClass::ORIGINAL,
    );
    let r = h.post(h.request(cross, &["post"])).unwrap_err();
    assert_eq!((r.code, r.exit), ("FA-REF-001", exit::REFUSAL), "{r}");

    let offbal_ok = h.proposal(
        vec![
            LegPayload::simple(Side::Debit, vid(&h, "8510"), Amount::new(usd, 50_000)),
            LegPayload::simple(Side::Credit, vid(&h, "8520"), Amount::new(usd, 50_000)),
        ],
        b"ok-offbal-commitment",
        EntryClass::ORIGINAL,
    );
    assert!(h.post(h.request(offbal_ok, &["post"])).is_ok());

    // 4. Single-leg Statistical entry in EACH posts cleanly, and its 1-leg Reversal succeeds.
    let stat_ok = h.proposal(
        vec![LegPayload::simple(
            Side::Debit,
            vid(&h, "9100"),
            Amount::new(each, 17),
        )],
        b"ok-stat-headcount",
        EntryClass::ORIGINAL,
    );
    let posted_stat = h
        .post(h.request(stat_ok, &["post"]))
        .expect("single-sided statistical post");
    let rev_stat = h.reversal_of_entry(posted_stat.entry_ref(), b"rev-stat-headcount");
    assert_eq!(rev_stat.legs.len(), 1);
    assert_eq!(rev_stat.legs[0].side, Side::Credit);
    let reversed = h
        .post(h.request(rev_stat, &["post"]))
        .expect("single-sided statistical reversal");
    assert!(matches!(reversed, Posted::Committed { .. }));
}

#[test]
fn replacement_pair_commits_reversal_and_replacement_in_one_batch_and_explains_net_lineage() {
    let mut h = harness();
    let original = h
        .post(h.request(
            h.proposal(
                h.rent_legs(10_000),
                b"orig-to-replace",
                EntryClass::ORIGINAL,
            ),
            &["post"],
        ))
        .expect("original post")
        .entry_ref();

    let rev_proposal = h.reversal_of(original, 10_000, b"pair-rev");
    let mut rep_proposal = h.proposal(
        vec![
            LegPayload::simple(Side::Debit, h.rent, Amount::new(h.usd, 12_500)),
            LegPayload::simple(Side::Credit, h.cash, Amount::new(h.usd, 12_500)),
        ],
        b"pair-rep",
        EntryClass::REPLACEMENT,
    );
    rep_proposal.supersession = vec![Supersession {
        target: original,
        kind: SupersessionKind::Replaces,
        reason_code: 1,
    }];

    let rev_req = h.request(rev_proposal, &["post"]);
    let rep_req = h.request(rep_proposal, &["post"]);
    let ctx = h.ctx();
    let (rev_posted, rep_posted) = h
        .runtime
        .block_on(fa_journal::post::post_replacement_pair(
            &mut h.db, &ctx, &h.book, rev_req, rep_req, None,
        ))
        .expect("kernel")
        .expect("paired replacement committed");

    // Both entries committed in the exact same transaction at the same CommitSeq.
    assert_eq!(rev_posted.recorded_at(), rep_posted.recorded_at());
    assert!(matches!(rev_posted, Posted::Committed { .. }));
    assert!(matches!(rep_posted, Posted::Committed { .. }));

    // Lineage explanation folds the 3 entries (Original + Reversal + Replacement)
    // to the Replacement's net legs (+12_500 rent, -12_500 cash).
    let lineage = fa_journal::post::explain_entry_lineage(&h.db, &h.book, original.vid, None)
        .expect("explain lineage")
        .expect("found");
    assert_eq!(lineage.root_vid, original.vid);
    assert_eq!(lineage.replaced_by, Some(rep_posted.entry_ref().vid));
    assert!(!lineage.fully_reversed);
    assert_eq!(lineage.entries.len(), 3);
    let net: std::collections::BTreeMap<VId, i128> = lineage
        .net_positions
        .iter()
        .map(|p| (p.account_ref, p.net_debit))
        .collect();
    assert_eq!(net.get(&h.rent), Some(&12_500));
    assert_eq!(net.get(&h.cash), Some(&-12_500));
}

#[test]
fn unpaired_or_mismatched_replacement_is_refused_without_mutating_book() {
    let mut h = harness();
    let original = h
        .post(h.request(
            h.proposal(h.rent_legs(10_000), b"orig-unpaired", EntryClass::ORIGINAL),
            &["post"],
        ))
        .expect("original post")
        .entry_ref();

    let mut rep_only = h.proposal(
        vec![
            LegPayload::simple(Side::Debit, h.rent, Amount::new(h.usd, 12_500)),
            LegPayload::simple(Side::Credit, h.cash, Amount::new(h.usd, 12_500)),
        ],
        b"unpaired-rep",
        EntryClass::REPLACEMENT,
    );
    rep_only.supersession = vec![Supersession {
        target: original,
        kind: SupersessionKind::Replaces,
        reason_code: 1,
    }];

    // 1. Standalone single-entry post of a Replacement with Replaces supersession is refused.
    let before = h.db.frontier().unwrap();
    let r = h
        .post(h.request(rep_only.clone(), &["post"]))
        .expect_err("unpaired replacement must be refused");
    assert_eq!((r.code, r.exit), ("FA-REF-160", exit::REFUSAL), "{r}");
    assert!(
        r.cite.contains("FA-INV-08.replacement-paired"),
        "{}",
        r.cite
    );
    assert_eq!(h.db.frontier().unwrap(), before);

    // 2. Paired batch where Replacement legs are identical to Original is refused.
    let rev_proposal = h.reversal_of(original, 10_000, b"pair-rev-ident");
    let mut ident_rep = h.proposal(
        h.rent_legs(10_000),
        b"pair-rep-ident",
        EntryClass::REPLACEMENT,
    );
    ident_rep.supersession = vec![Supersession {
        target: original,
        kind: SupersessionKind::Replaces,
        reason_code: 1,
    }];
    let rev_req = h.request(rev_proposal, &["post"]);
    let rep_req = h.request(ident_rep, &["post"]);
    let ctx = h.ctx();
    let r = h
        .runtime
        .block_on(fa_journal::post::post_replacement_pair(
            &mut h.db, &ctx, &h.book, rev_req, rep_req, None,
        ))
        .expect("kernel")
        .expect_err("identical replacement legs must be refused");
    assert_eq!((r.code, r.exit), ("FA-REF-051", exit::REFUSAL), "{r}");
    assert_eq!(h.db.frontier().unwrap(), before);
}

#[test]
fn account_lifecycle_open_close_promote_and_historical_chart_replay_match_oracle() {
    let mut h = harness();
    let mut oracle = fa_reference::Oracle::new(h.book.calendar.clone());
    oracle.create_periods(2026);
    oracle.transition(&h.march, PeriodTransition::Open).unwrap();
    oracle.add_account(fa_reference::Account {
        code: "1".into(),
        is_leaf: false,
        unit: Some(h.usd.0),
    });
    oracle.add_account(fa_reference::Account {
        code: "1000".into(),
        is_leaf: true,
        unit: Some(h.usd.0),
    });
    oracle.add_account(fa_reference::Account {
        code: "6000".into(),
        is_leaf: true,
        unit: Some(h.usd.0),
    });

    let cap = Capability::embedded(PRINCIPAL, &["schema_change", "post"]).expect("ops");
    let ctx = h.ctx();
    let seal_key = h.book.seal_key.clone();
    let seal = move |s: &str| Erasable::seal(&s.to_string(), None, &seal_key, [5; 32], [6; 24]);
    let mar10 = DateDay::from_ymd(2026, 3, 10).unwrap();
    let mar12 = DateDay::from_ymd(2026, 3, 12).unwrap();
    let mar15 = DateDay::from_ymd(2026, 3, 15).unwrap();
    let mar20 = DateDay::from_ymd(2026, 3, 20).unwrap();

    // 1. Open leaf account 6200 on 2026-03-10.
    let spec_6200 = AccountSpec {
        code: "6200".into(),
        name: "Utilities".into(),
        account_type: 5,
        normal_balance: 0,
        is_leaf: true,
        unit_policy: UnitPolicy::Single(h.usd),
        parent_code: None,
        limit: None,
    };
    let desc_open_6200 = seal("open 6200");
    let opened_6200 = h
        .runtime
        .block_on(fa_journal::open_account(
            &mut h.db,
            &ctx,
            &h.book,
            &spec_6200,
            mar10,
            None,
            PRINCIPAL,
            mar10,
            b"open-6200",
            desc_open_6200.clone(),
            &cap,
        ))
        .unwrap()
        .expect("open 6200");
    assert!(!opened_6200.already_recorded);
    oracle
        .open_account(
            fa_reference::Account {
                code: "6200".into(),
                is_leaf: true,
                unit: Some(h.usd.0),
            },
            None,
            mar10,
            None,
        )
        .unwrap();

    // Idempotent retry returns already_recorded = true.
    let retry_6200 = h
        .runtime
        .block_on(fa_journal::open_account(
            &mut h.db,
            &ctx,
            &h.book,
            &spec_6200,
            mar10,
            None,
            PRINCIPAL,
            mar10,
            b"open-6200",
            desc_open_6200,
            &cap,
        ))
        .unwrap()
        .expect("idempotent retry");
    assert!(retry_6200.already_recorded);
    assert_eq!(retry_6200.recorded_at, opened_6200.recorded_at);

    // 2. Post to 6200 on 2026-03-10.
    let mut p1 = h.proposal(
        vec![
            LegPayload::simple(
                Side::Debit,
                opened_6200.account_vid,
                Amount::new(h.usd, 3_000),
            ),
            LegPayload::simple(Side::Credit, h.cash, Amount::new(h.usd, 3_000)),
        ],
        b"post-6200-mar10",
        EntryClass::ORIGINAL,
    );
    p1.effective_date = mar10;
    h.post(h.request(p1, &["post"])).expect("post on mar10");
    assert_eq!(
        oracle.post(&fa_reference::Intent {
            class: "Original".into(),
            date: mar10,
            discriminator: None,
            legs: vec![
                fa_reference::Leg {
                    side: fa_reference::Side::Debit,
                    account: "6200".into(),
                    unit: h.usd.0,
                    mantissa: 3_000,
                    entity: None,
                },
                fa_reference::Leg {
                    side: fa_reference::Side::Credit,
                    account: "1000".into(),
                    unit: h.usd.0,
                    mantissa: 3_000,
                    entity: None,
                },
            ],
            reverses: None,
            supersession_reason: 0,
            resolves: None,
            settles: vec![],
            ops: vec!["post".into()],
            approvals: 0,
            key: b"post-6200-mar10".to_vec(),
        }),
        fa_reference::Verdict::Posted {
            index: 0,
            period: h.march.clone(),
        }
    );

    // 3. Promote 6200 to a summary on 2026-03-15, then open child leaf 6200.01 under 6200.
    let seq_before_promote = h.db.frontier().unwrap();
    let promoted = h
        .runtime
        .block_on(fa_journal::promote_to_summary(
            &mut h.db,
            &ctx,
            &h.book,
            "6200",
            mar15,
            PRINCIPAL,
            mar15,
            b"promote-6200",
            seal("promote 6200"),
            &cap,
        ))
        .unwrap()
        .expect("promote 6200");
    assert!(!promoted.already_recorded);
    oracle.promote_to_summary("6200", mar15).unwrap();

    let spec_6200_child = AccountSpec {
        code: "6200.01".into(),
        name: "Electric".into(),
        account_type: 5,
        normal_balance: 0,
        is_leaf: true,
        unit_policy: UnitPolicy::Single(h.usd),
        parent_code: Some("6200".into()),
        limit: None,
    };
    let opened_child = h
        .runtime
        .block_on(fa_journal::open_account(
            &mut h.db,
            &ctx,
            &h.book,
            &spec_6200_child,
            mar15,
            None,
            PRINCIPAL,
            mar15,
            b"open-6200-01",
            seal("open 6200.01"),
            &cap,
        ))
        .unwrap()
        .expect("open child under promoted summary");
    oracle
        .open_account(
            fa_reference::Account {
                code: "6200.01".into(),
                is_leaf: true,
                unit: Some(h.usd.0),
            },
            Some("6200"),
            mar15,
            None,
        )
        .unwrap();

    // 4. Open leaf 6300 on 2026-03-10, post and reverse to zero balance on 2026-03-12, and close on 2026-03-20.
    let spec_6300 = AccountSpec {
        code: "6300".into(),
        name: "Temp Clearing".into(),
        account_type: 5,
        normal_balance: 0,
        is_leaf: true,
        unit_policy: UnitPolicy::Single(h.usd),
        parent_code: None,
        limit: None,
    };
    let opened_6300 = h
        .runtime
        .block_on(fa_journal::open_account(
            &mut h.db,
            &ctx,
            &h.book,
            &spec_6300,
            mar10,
            None,
            PRINCIPAL,
            mar10,
            b"open-6300",
            seal("open 6300"),
            &cap,
        ))
        .unwrap()
        .expect("open 6300");
    oracle
        .open_account(
            fa_reference::Account {
                code: "6300".into(),
                is_leaf: true,
                unit: Some(h.usd.0),
            },
            None,
            mar10,
            None,
        )
        .unwrap();

    let mut p_clear = h.proposal(
        vec![
            LegPayload::simple(
                Side::Debit,
                opened_6300.account_vid,
                Amount::new(h.usd, 1_500),
            ),
            LegPayload::simple(Side::Credit, h.cash, Amount::new(h.usd, 1_500)),
        ],
        b"post-6300-dr",
        EntryClass::ORIGINAL,
    );
    p_clear.effective_date = mar12;
    let posted_clear = h.post(h.request(p_clear, &["post"])).expect("post 6300 dr");
    let (clear_ref, _) = committed(&posted_clear).expect("fresh commit");
    let mut p_rev = h.reversal_of_entry(clear_ref, b"post-6300-rev");
    p_rev.effective_date = mar12;
    h.post(h.request(p_rev, &["post"])).expect("reverse 6300");

    let closed_6300 = h
        .runtime
        .block_on(fa_journal::close_account(
            &mut h.db,
            &ctx,
            &h.book,
            "6300",
            mar20,
            PRINCIPAL,
            mar20,
            b"close-6300",
            seal("close 6300"),
            &cap,
        ))
        .unwrap()
        .expect("close 6300");
    assert!(!closed_6300.already_recorded);
    oracle.close_account("6300", mar20).unwrap();

    // 5. Historical chart replay (`chart::read_at`) at both pre-promote and head frontiers.
    let snap_before =
        fa_journal::chart::read_at(&h.db, &h.book, seq_before_promote).expect("snap before");
    assert!(snap_before.accounts()[&opened_6200.account_vid].is_leaf);
    assert_eq!(
        snap_before.account_effectivity(opened_6200.account_vid),
        Some(fa_journal::AccountEffectivity {
            opened: Some(mar10),
            closed: None,
            promoted_on: None,
        })
    );

    let head = h.db.frontier().unwrap();
    let snap_head = fa_journal::chart::read_at(&h.db, &h.book, head).expect("snap head");
    assert!(!snap_head.accounts()[&opened_6200.account_vid].is_leaf);
    assert_eq!(
        snap_head.account_effectivity(opened_6200.account_vid),
        Some(fa_journal::AccountEffectivity {
            opened: Some(mar10),
            closed: None,
            promoted_on: Some(mar15),
        })
    );
    assert_eq!(
        snap_head
            .leaves_under(opened_6200.account_vid)
            .expect("leaves under 6200"),
        std::collections::BTreeSet::from([opened_child.account_vid])
    );
    assert_eq!(
        snap_head.account_effectivity(opened_6300.account_vid),
        Some(fa_journal::AccountEffectivity {
            opened: Some(mar10),
            closed: Some(mar20),
            promoted_on: None,
        })
    );
}

/// fa-r8zg.51: an account opened with the wrong normal side takes the other one
/// as a journaled schema change, but only while nothing recorded rests on it.
#[test]
fn a_wrong_normal_side_is_corrected_until_something_rests_on_it() {
    let mut h = harness();
    let ctx = h.ctx();
    let day = h.day();
    let cap = Capability::embedded(PRINCIPAL, &["read", "schema_change", "post"]).expect("ops");
    let open = |h: &mut Harness, code: &str, limit: Option<BalanceLimit>| {
        let spec = AccountSpec {
            code: code.into(),
            name: "Accumulated depreciation".into(),
            account_type: 1,
            normal_balance: 0,
            is_leaf: true,
            unit_policy: UnitPolicy::Single(h.usd),
            parent_code: Some("1".into()),
            limit,
        };
        let description = h.statement("open a contra account", 1);
        let key = format!("open-{code}");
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
                key.as_bytes(),
                description,
                &cap,
            ))
            .unwrap()
            .expect("the account opens")
    };
    let correct = |h: &mut Harness, code: &str, side: Side, key: &str, cap: &Capability| {
        let description = h.statement("correct a side", 2);
        h.runtime
            .block_on(correct_account_side(
                &mut h.db,
                &ctx,
                &h.book,
                code,
                side,
                PRINCIPAL,
                day,
                key.as_bytes(),
                description,
                cap,
            ))
            .unwrap()
    };
    let refused = |h: &mut Harness, code: &str, side: Side, cap: &Capability| {
        let head = h.db.frontier().unwrap();
        let refusal = correct(h, code, side, "refused", cap).unwrap_err();
        assert_eq!(h.db.frontier().unwrap(), head, "{refusal}");
        refusal
    };

    let account = open(&mut h, "1590", None).account_vid;
    let before = h.db.frontier().unwrap();
    let first = correct(&mut h, "1590", Side::Credit, "to-credit", &cap).expect("nothing posted");
    assert_eq!(first.account_vid, account);
    let chart = |h: &Harness, at| fa_journal::chart::read_at(&h.db, &h.book, at).unwrap();
    assert_eq!(chart(&h, before).accounts()[&account].normal_balance, 0);
    assert_eq!(chart(&h, before).side_corrections(account), 0);
    let after = chart(&h, first.recorded_at);
    assert_eq!(after.accounts()[&account].normal_balance, 1);
    assert_eq!(after.accounts()[&account].created_at, first.recorded_at);
    assert_eq!(after.side_corrections(account), 1);

    // The side it has already, and an account the book does not have.
    let same = refused(&mut h, "1590", Side::Credit, &cap);
    assert_eq!((same.code, same.exit), (code::STRUCTURE, exit::USAGE));
    let absent = refused(&mut h, "1591", Side::Credit, &cap);
    assert_eq!(absent.code, code::UNKNOWN_ACCOUNT);
    let unauthorized = Capability::embedded(PRINCIPAL, &["read", "post"]).unwrap();
    let denied = refused(&mut h, "1590", Side::Debit, &unauthorized);
    assert_eq!((denied.code, denied.exit), ("FA-REF-011", exit::SAFETY));

    // A second mistake is a second control, and the count tells them apart.
    correct(&mut h, "1590", Side::Debit, "back", &cap).expect("still nothing posted");
    let last = correct(&mut h, "1590", Side::Credit, "again", &cap).expect("still nothing posted");
    assert_eq!(chart(&h, last.recorded_at).side_corrections(account), 3);
    let retried = correct(&mut h, "1590", Side::Credit, "again", &cap).expect("an exact retry");
    assert!(retried.already_recorded);
    assert_eq!(retried.recorded_at, last.recorded_at);

    // Bounds are stated in the normal side: turning it would change the limit.
    let floor = BalanceLimit {
        lower: Some(0),
        upper: None,
        scope: LimitScope::Lifetime,
    };
    open(&mut h, "1592", Some(floor));
    let limited = refused(&mut h, "1592", Side::Credit, &cap);
    assert_eq!(
        (limited.code, limited.exit),
        (code::SIDE_IN_USE, exit::REFUSAL)
    );
    assert!(
        limited.fix.contains("`fa chart limit clear 1592 "),
        "{limited}"
    );

    // One posting is enough, and its reversal does not take it back: the
    // reversed entry stays in the register of the account.
    let charge = h.proposal(
        vec![
            LegPayload::simple(Side::Debit, h.rent, Amount::new(h.usd, 400)),
            LegPayload::simple(Side::Credit, account, Amount::new(h.usd, 400)),
        ],
        b"charge",
        EntryClass::ORIGINAL,
    );
    let posted = h.post(h.request(charge, &["post"])).unwrap();
    let (charge, _) = committed(&posted).expect("fresh commit");
    let used = refused(&mut h, "1590", Side::Debit, &cap);
    assert_eq!((used.code, used.exit), (code::SIDE_IN_USE, exit::REFUSAL));
    let first = vec![(
        "entry",
        fa_journal::Locus::Text(format!("{:032x}", charge.vid.0)),
    )];
    assert!(
        used.message
            .ends_with(": an entry of 2026-03-15 posts to it"),
        "{used}"
    );
    assert_eq!(used.detail.as_ref().unwrap().at, first);
    assert!(
        used.fix.contains("`fa reclass <vid> --from 1590 "),
        "{used}"
    );
    let reversal = h.reversal_of_entry(charge, b"charge-back");
    h.post(h.request(reversal, &["post"])).unwrap();
    let used = refused(&mut h, "1590", Side::Debit, &cap);
    assert!(
        used.message
            .ends_with(": 2 entries post to it, the first recorded one of 2026-03-15"),
        "{used}"
    );
    assert_eq!(used.detail.as_ref().unwrap().at, first);
    // The retry of the recorded correction is still its recorded outcome.
    assert!(
        correct(&mut h, "1590", Side::Credit, "again", &cap)
            .expect("an exact retry")
            .already_recorded
    );
}

#[test]
fn posting_outside_account_effective_interval_or_invalid_close_and_promote_is_refused() {
    let mut h = harness();
    let mut oracle = fa_reference::Oracle::new(h.book.calendar.clone());
    oracle.create_periods(2026);
    oracle.transition(&h.march, PeriodTransition::Open).unwrap();
    oracle.add_account(fa_reference::Account {
        code: "1000".into(),
        is_leaf: true,
        unit: Some(h.usd.0),
    });

    let cap = Capability::embedded(PRINCIPAL, &["schema_change", "post"]).expect("ops");
    let ctx = h.ctx();
    let seal_key = h.book.seal_key.clone();
    let seal = move |s: &str| Erasable::seal(&s.to_string(), None, &seal_key, [5; 32], [6; 24]);
    let mar05 = DateDay::from_ymd(2026, 3, 5).unwrap();
    let mar10 = DateDay::from_ymd(2026, 3, 10).unwrap();
    let mar12 = DateDay::from_ymd(2026, 3, 12).unwrap();
    let mar15 = DateDay::from_ymd(2026, 3, 15).unwrap();
    let mar20 = DateDay::from_ymd(2026, 3, 20).unwrap();
    let mar25 = DateDay::from_ymd(2026, 3, 25).unwrap();

    // Open account 6400 with half-open interval [2026-03-10, 2026-03-20).
    let spec_6400 = AccountSpec {
        code: "6400".into(),
        name: "Seasonal Account".into(),
        account_type: 5,
        normal_balance: 0,
        is_leaf: true,
        unit_policy: UnitPolicy::Single(h.usd),
        parent_code: None,
        limit: None,
    };
    let opened_6400 = h
        .runtime
        .block_on(fa_journal::open_account(
            &mut h.db,
            &ctx,
            &h.book,
            &spec_6400,
            mar10,
            Some(mar20),
            PRINCIPAL,
            mar10,
            b"open-6400",
            seal("open 6400"),
            &cap,
        ))
        .unwrap()
        .expect("open 6400");
    oracle
        .open_account(
            fa_reference::Account {
                code: "6400".into(),
                is_leaf: true,
                unit: Some(h.usd.0),
            },
            None,
            mar10,
            Some(mar20),
        )
        .unwrap();

    // 1. Posting before opened (mar05 < mar10) is refused with FA-REF-002 in both kernel and oracle.
    let before = h.db.frontier().unwrap();
    let mut p_early = h.proposal(
        vec![
            LegPayload::simple(
                Side::Debit,
                opened_6400.account_vid,
                Amount::new(h.usd, 500),
            ),
            LegPayload::simple(Side::Credit, h.cash, Amount::new(h.usd, 500)),
        ],
        b"post-6400-early",
        EntryClass::ORIGINAL,
    );
    p_early.effective_date = mar05;
    let r_early = h
        .post(h.request(p_early, &["post"]))
        .expect_err("posting before opened must be refused");
    assert_eq!((r_early.code, r_early.exit), ("FA-REF-002", exit::REFUSAL));
    assert!(r_early.cite.contains("FA-INV-01.account-effective"));
    assert_eq!(h.db.frontier().unwrap(), before);
    assert_eq!(
        oracle.post(&fa_reference::Intent {
            class: "Original".into(),
            date: mar05,
            discriminator: None,
            legs: vec![
                fa_reference::Leg {
                    side: fa_reference::Side::Debit,
                    account: "6400".into(),
                    unit: h.usd.0,
                    mantissa: 500,
                    entity: None,
                },
                fa_reference::Leg {
                    side: fa_reference::Side::Credit,
                    account: "1000".into(),
                    unit: h.usd.0,
                    mantissa: 500,
                    entity: None,
                },
            ],
            reverses: None,
            supersession_reason: 0,
            resolves: None,
            settles: vec![],
            ops: vec!["post".into()],
            approvals: 0,
            key: b"post-6400-early".to_vec(),
        }),
        fa_reference::Verdict::Refused { code: "FA-REF-002" }
    );

    // 2. Posting at or after closed (mar20 and mar25) is refused with FA-REF-002 in both kernel and oracle.
    for (day, key) in [
        (mar20, &b"post-6400-at-close"[..]),
        (mar25, &b"post-6400-after"[..]),
    ] {
        let mut p_late = h.proposal(
            vec![
                LegPayload::simple(
                    Side::Debit,
                    opened_6400.account_vid,
                    Amount::new(h.usd, 500),
                ),
                LegPayload::simple(Side::Credit, h.cash, Amount::new(h.usd, 500)),
            ],
            key,
            EntryClass::ORIGINAL,
        );
        p_late.effective_date = day;
        let r_late = h
            .post(h.request(p_late, &["post"]))
            .expect_err("posting at/after closed must be refused");
        assert_eq!((r_late.code, r_late.exit), ("FA-REF-002", exit::REFUSAL));
        assert_eq!(h.db.frontier().unwrap(), before);
        assert_eq!(
            oracle.post(&fa_reference::Intent {
                class: "Original".into(),
                date: day,
                discriminator: None,
                legs: vec![
                    fa_reference::Leg {
                        side: fa_reference::Side::Debit,
                        account: "6400".into(),
                        unit: h.usd.0,
                        mantissa: 500,
                        entity: None,
                    },
                    fa_reference::Leg {
                        side: fa_reference::Side::Credit,
                        account: "1000".into(),
                        unit: h.usd.0,
                        mantissa: 500,
                        entity: None,
                    },
                ],
                reverses: None,
                supersession_reason: 0,
                resolves: None,
                settles: vec![],
                ops: vec!["post".into()],
                approvals: 0,
                key: key.to_vec(),
            }),
            fa_reference::Verdict::Refused { code: "FA-REF-002" }
        );
    }

    // 3. Posting inside [mar10, mar20) on mar15 succeeds; then attempting to promote_to_summary
    //    on mar12 (< mar15) is refused naming the blocking entry VId.
    let mut p_ok = h.proposal(
        vec![
            LegPayload::simple(
                Side::Debit,
                opened_6400.account_vid,
                Amount::new(h.usd, 500),
            ),
            LegPayload::simple(Side::Credit, h.cash, Amount::new(h.usd, 500)),
        ],
        b"post-6400-ok",
        EntryClass::ORIGINAL,
    );
    p_ok.effective_date = mar15;
    let posted_ok = h.post(h.request(p_ok, &["post"])).expect("post on mar15");
    let (ok_ref, _) = committed(&posted_ok).expect("fresh commit");
    let r_prom = h
        .runtime
        .block_on(fa_journal::promote_to_summary(
            &mut h.db,
            &ctx,
            &h.book,
            "6400",
            mar12,
            PRINCIPAL,
            mar15,
            b"bad-promote-6400",
            seal("bad promote"),
            &cap,
        ))
        .unwrap()
        .expect_err("promote before latest posting must be refused");
    assert_eq!((r_prom.code, r_prom.exit), ("FA-REF-002", exit::REFUSAL));
    assert!(r_prom.message.contains(&format!("{:032x}", ok_ref.vid.0)));

    // 4. Attempting to close_account on 6000 while it has a non-zero balance is refused.
    let mut p_rent = h.proposal(h.rent_legs(1_000), b"rent-nonzero", EntryClass::ORIGINAL);
    p_rent.effective_date = mar10;
    h.post(h.request(p_rent, &["post"])).expect("post rent");
    let r_close = h
        .runtime
        .block_on(fa_journal::close_account(
            &mut h.db,
            &ctx,
            &h.book,
            "6000",
            mar20,
            PRINCIPAL,
            mar20,
            b"bad-close-6000",
            seal("bad close"),
            &cap,
        ))
        .unwrap()
        .expect_err("closing non-zero account must be refused");
    assert_eq!((r_close.code, r_close.exit), ("FA-REF-002", exit::REFUSAL));
    assert_eq!(
        r_close.message,
        "cannot close account `6000`: it has a non-zero posted balance of 10.00 USD (debits minus credits)"
    );
}

/// fa-wbwd (plan §4.3, §5.6): an account that became a summary keeps the
/// entries it has. Nobody can choose it for a new leg, but an exact reversal
/// and the resolution of a hold still reach it, in the kernel and in the
/// reference model alike, and the year-end close takes its balance.
#[test]
fn a_promoted_account_takes_only_the_legs_its_earlier_entries_dictate() {
    use fa_reference::Side::{Credit, Debit};
    use fa_reference::Verdict;

    let (mut h, equity) = year_end_close_fixture();
    let day = h.day();
    let mut oracle = fa_reference::Oracle::new(h.book.calendar.clone());
    oracle.create_periods(2026);
    oracle.transition(&h.march, PeriodTransition::Open).unwrap();
    for account in ["1000", "6000"] {
        oracle.add_account(fa_reference::Account {
            code: account.into(),
            is_leaf: true,
            unit: Some(h.usd.0),
        });
    }
    let usd = h.usd.0;
    let intent = |class: &str, legs: [(fa_reference::Side, &str); 2], amount: i128, key: &str| {
        fa_reference::Intent {
            class: class.into(),
            date: day,
            discriminator: None,
            legs: legs
                .into_iter()
                .map(|(side, account)| fa_reference::Leg {
                    side,
                    account: account.into(),
                    unit: usd,
                    mantissa: amount,
                    entity: None,
                })
                .collect(),
            reverses: None,
            supersession_reason: 0,
            resolves: None,
            settles: vec![],
            ops: vec!["post".into()],
            approvals: 0,
            key: key.as_bytes().to_vec(),
        }
    };
    let rent = [(Debit, "6000"), (Credit, "1000")];

    // Before the promotion: one entry to undo, one to keep, and a hold.
    let to_undo = h
        .post(h.request(
            h.proposal(h.rent_legs(500), b"to-undo", EntryClass::ORIGINAL),
            &["post"],
        ))
        .unwrap();
    let kept = h
        .post(h.request(
            h.proposal(h.rent_legs(700), b"kept", EntryClass::ORIGINAL),
            &["post"],
        ))
        .unwrap();
    let hold = h
        .post(h.request(h.pending(h.rent_legs(200), b"hold"), &["post"]))
        .unwrap();
    for (index, (class, amount, key)) in [
        ("Original", 500, "to-undo"),
        ("Original", 700, "kept"),
        ("Pending", 200, "hold"),
    ]
    .into_iter()
    .enumerate()
    {
        assert_eq!(
            oracle.post(&intent(class, rent, amount, key)),
            Verdict::Posted {
                index,
                period: h.march.clone(),
            }
        );
    }

    let ctx = h.ctx();
    let description = h.statement("Rent becomes a heading", 93);
    let schema = Capability::embedded(PRINCIPAL, &["schema_change"]).unwrap();
    h.runtime
        .block_on(fa_journal::promote_to_summary(
            &mut h.db,
            &ctx,
            &h.book,
            "6000",
            day,
            PRINCIPAL,
            day,
            b"promote-rent",
            description,
            &schema,
        ))
        .unwrap()
        .unwrap();
    oracle.promote_to_summary("6000", day).unwrap();
    // A complete closing map recorded afterwards may still name it.
    let routes = [(h.rent, equity), (h.revenue, equity)].into();
    year_end_close_routes(&mut h, routes, b"routes-after-promotion");

    // Every class that chooses its accounts is refused.
    let head = h.db.frontier().unwrap();
    let mut moved = h.proposal(
        vec![
            LegPayload::simple(Side::Credit, h.rent, Amount::new(h.usd, 100)),
            LegPayload::simple(Side::Debit, h.receivable, Amount::new(h.usd, 100)),
        ],
        b"move-rent",
        EntryClass::RECLASSIFICATION,
    );
    moved.supersession = vec![Supersession {
        target: kept.entry_ref(),
        kind: SupersessionKind::Reclassifies,
        reason_code: 1,
    }];
    for proposal in [
        h.proposal(h.rent_legs(10), b"new-rent", EntryClass::ORIGINAL),
        h.proposal(h.rent_legs(10), b"accrued-rent", EntryClass::ADJUSTING),
        h.pending(h.rent_legs(10), b"held-rent"),
        moved,
    ] {
        let class = proposal.class;
        let refusal = h.post(h.request(proposal, &["post"])).unwrap_err();
        assert_eq!(
            (refusal.code, refusal.exit),
            (code::NOT_A_LEAF, exit::REFUSAL),
            "{class:?}: {refusal}"
        );
    }
    assert_eq!(h.db.frontier().unwrap(), head);
    for (class, key) in [
        ("Original", "new-rent"),
        ("Adjusting", "accrued-rent"),
        ("Pending", "held-rent"),
    ] {
        assert_eq!(
            oracle.post(&intent(class, rent, 10, key)),
            Verdict::Refused {
                code: code::NOT_A_LEAF
            },
            "{class}"
        );
    }

    // An exact reversal and the posting of the hold are dictated.
    h.post(h.request(h.reversal_of_entry(to_undo.entry_ref(), b"undo"), &["post"]))
        .expect("an entry made before the promotion can be reversed");
    let mut undo = intent("Reversal", [(Credit, "6000"), (Debit, "1000")], 500, "undo");
    undo.reverses = Some(0);
    undo.supersession_reason = 1;
    assert!(matches!(
        oracle.post(&undo),
        Verdict::Posted { index: 3, .. }
    ));
    h.post(h.request(
        h.resolution_posts(
            hold.entry_ref(),
            h.rent_legs(200),
            vec![0, 1],
            b"settle-hold",
        ),
        &["post"],
    ))
    .expect("a hold made before the promotion can be resolved");
    let mut settle = intent("Resolution", rent, 200, "settle-hold");
    settle.resolves = Some(fa_reference::Resolve {
        target: 2,
        posts: Some(vec![0, 1]),
    });
    assert!(matches!(
        oracle.post(&settle),
        Verdict::Posted { index: 4, .. }
    ));

    // The year closes the 900 the account kept, and again after a late
    // reversal took 700 of it away.
    let close = |h: &mut Harness, key: &[u8]| {
        let prepared = year_end_close_prepare(h);
        let proposal = year_end_close_proposal(h, &prepared, key);
        h.post(h.request(proposal, &["read", "post", "close"]))
            .expect("the year closes")
            .recorded_at()
    };
    let at = close(&mut h, b"close-year");
    assert_eq!(year_end_close_net(&h, h.rent, at), 0);
    assert_eq!(year_end_close_net(&h, equity, at), 900);
    h.post(h.request(
        h.reversal_of_entry(kept.entry_ref(), b"undo-kept"),
        &["post"],
    ))
    .expect("a second old entry can be reversed after the close");
    assert!(year_end_close_verify(&h, None).needs_reclose);
    let at = close(&mut h, b"reclose-year");
    assert_eq!(year_end_close_net(&h, h.rent, at), 0);
    assert_eq!(year_end_close_net(&h, equity, at), 200);
    let verified = year_end_close_verify(&h, None);
    assert!(verified.is_green());
    assert!(!verified.needs_reclose);
}

/// fa-lgtf (plan §4.3): an expense account opened with its end declared
/// takes no leg dated from that day on, an exact reversal included. The
/// year-end close still takes its balance, and a map made then may name it.
#[test]
fn an_account_past_its_end_takes_only_its_own_year_end_close() {
    let (mut h, equity) = year_end_close_fixture();
    let ctx = h.ctx();
    let opened = DateDay::from_ymd(2026, 1, 1).unwrap();
    let end = h.day().succ().unwrap();
    let booth = AccountSpec {
        code: "6970".into(),
        name: "Trade fair booth".into(),
        account_type: fa_model::AccountType::EXPENSE.0,
        normal_balance: 0,
        is_leaf: true,
        unit_policy: UnitPolicy::Single(h.usd),
        parent_code: None,
        limit: None,
    };
    let description = h.statement("Used until the fair is over", 94);
    let schema = Capability::embedded(PRINCIPAL, &["schema_change"]).unwrap();
    let booth = h
        .runtime
        .block_on(fa_journal::open_account(
            &mut h.db,
            &ctx,
            &h.book,
            &booth,
            opened,
            Some(end),
            PRINCIPAL,
            opened,
            b"open-booth",
            description,
            &schema,
        ))
        .unwrap()
        .unwrap()
        .account_vid;
    let paid = |h: &Harness, cents: i128| {
        vec![
            LegPayload::simple(Side::Debit, booth, Amount::new(h.usd, cents)),
            LegPayload::simple(Side::Credit, h.cash, Amount::new(h.usd, cents)),
        ]
    };
    let fair = h
        .post(h.request(
            h.proposal(paid(&h, 12_800), b"fair", EntryClass::ORIGINAL),
            &["post"],
        ))
        .expect("the account is open on the day before its end");

    let head = h.db.frontier().unwrap();
    for mut proposal in [
        h.proposal(paid(&h, 10), b"late-fair", EntryClass::ORIGINAL),
        h.proposal(paid(&h, 10), b"accrued-fair", EntryClass::ADJUSTING),
        h.pending(paid(&h, 10), b"held-fair"),
        h.reversal_of_entry(fair.entry_ref(), b"undo-fair"),
    ] {
        let class = proposal.class;
        proposal.effective_date = end;
        let refusal = h.post(h.request(proposal, &["post"])).unwrap_err();
        assert_eq!(
            (refusal.code, refusal.exit),
            (code::NOT_A_LEAF, exit::REFUSAL),
            "{class:?}: {refusal}"
        );
    }
    assert_eq!(h.db.frontier().unwrap(), head);

    // The map in force does not name it. The refusal prints the map that does.
    let capability = Capability::embedded(PRINCIPAL, &["read", "post", "close"]).unwrap();
    let refusal = fa_journal::closing::prepare_year_end_close(
        &h.db,
        &h.ctx(),
        &h.book,
        &capability,
        &fa_journal::closing::YearEndCloseRequest {
            fiscal_year: 2026,
            closing_period: "FY2026-CLOSE".into(),
        },
    )
    .unwrap()
    .unwrap_err();
    assert!(refusal.fix.contains(" --route 6970:3000"), "{refusal}");
    let routes = [(h.rent, equity), (h.revenue, equity), (booth, equity)].into();
    year_end_close_routes(&mut h, routes, b"routes-with-booth");

    let close = |h: &mut Harness, key: &[u8]| {
        let prepared = year_end_close_prepare(h);
        let proposal = year_end_close_proposal(h, &prepared, key);
        h.post(h.request(proposal, &["read", "post", "close"]))
            .expect("the year closes")
            .recorded_at()
    };
    let at = close(&mut h, b"close-year");
    assert_eq!(year_end_close_net(&h, booth, at), 0);
    assert_eq!(year_end_close_net(&h, equity, at), 12_800);

    // A bill found later belongs to a day on which the account was open.
    h.post(h.request(
        h.proposal(paid(&h, 200), b"found-later", EntryClass::ORIGINAL),
        &["post"],
    ))
    .expect("a day before the end still takes an entry");
    assert!(year_end_close_verify(&h, None).needs_reclose);
    let at = close(&mut h, b"reclose-year");
    assert_eq!(year_end_close_net(&h, booth, at), 0);
    assert_eq!(year_end_close_net(&h, equity, at), 13_000);
    let verified = year_end_close_verify(&h, None);
    assert!(verified.is_green());
    assert!(!verified.needs_reclose);
}

/// fa-s7x: the planted negatives. A refused intent never enters the draft;
/// only the owner plans into it; the owner never promotes it; an unknown
/// draft is FA-REF-157; a period closed after planning refuses the
/// promotion with the period law and leaves the draft open; a revoked
/// planner's capability refuses it with FA-REF-023; a discarded draft is
/// closed. Nothing of a refused promotion reaches trunk.
#[test]
fn draft_promotion_re_admits_every_intent_and_refuses_without_partial_effect() {
    let mut h = harness();
    let agent = h.agent_capability();
    h.open_draft(agent.clone(), "neg").expect("open");
    let basis = h.db.frontier().unwrap();
    let mut unbalanced = h.agent_rent(100, b"neg-unbalanced");
    unbalanced.legs[1] = LegPayload::simple(Side::Credit, h.cash, Amount::new(h.usd, 99));
    unbalanced.unit_totals = EntryPayload::fold_unit_totals(&unbalanced.legs).unwrap();
    let r = h.plan_draft(agent.clone(), "neg", unbalanced).unwrap_err();
    assert_eq!(r.exit, exit::REFUSAL, "{r}");
    assert_eq!(
        h.db.frontier().unwrap(),
        basis,
        "a refused intent is not journaled"
    );
    assert!(h.draft("neg").intents.is_empty());

    let human = Capability::embedded(PRINCIPAL, &["post"]).unwrap();
    let r = h
        .plan_draft(
            human.clone(),
            "neg",
            h.proposal(h.rent_legs(10), b"neg-human", EntryClass::ORIGINAL),
        )
        .unwrap_err();
    assert_eq!(
        (r.code, r.exit),
        ("FA-REF-011", exit::SAFETY),
        "only the owner plans: {r}"
    );
    let r = h
        .plan_draft(agent.clone(), "nope", h.agent_rent(10, b"neg-nope"))
        .unwrap_err();
    assert_eq!((r.code, r.exit), ("FA-REF-157", exit::REFUSAL), "{r}");

    // A Human's own draft: holding approve does not let the owner promote it.
    let owner = Capability::embedded(APPROVER, &["post", "approve"]).unwrap();
    h.open_draft(owner.clone(), "mine")
        .expect("a Human opens a draft");
    let mut own = h.proposal(h.rent_legs(10), b"mine-1", EntryClass::ORIGINAL);
    own.principal_ref = APPROVER;
    h.plan_draft(owner.clone(), "mine", own).expect("planned");
    let r = h.promote(owner, "mine").unwrap_err();
    assert_eq!(
        (r.code, r.exit),
        ("FA-REF-008", exit::SAFETY),
        "self-promotion: {r}"
    );

    // Trunk moves after planning: March closes. The promotion re-admits
    // every intent against current trunk and refuses; the draft stays open.
    let planned = h.agent_rent(2_000, b"neg-march");
    let planned_ref = h.member_ref(&planned);
    h.plan_draft(agent.clone(), "neg", planned)
        .expect("planned while March is open");
    let march = h.march.clone();
    h.transition(&march, PeriodTransition::SoftClose, b"neg-sc")
        .expect("soft close");
    h.transition(&march, PeriodTransition::Close, b"neg-c")
        .expect("close");
    let before = h.db.frontier().unwrap();
    let r = h.promote(h.approver_capability(), "neg").unwrap_err();
    eprintln!("promotion after close: {} {}", r.code, r.message);
    assert_eq!((r.code, r.exit), ("FA-REF-010", exit::SAFETY), "{r}");
    assert!(r.message.contains("batch member 0"), "{r}");
    assert_eq!(h.db.frontier().unwrap(), before, "nothing was recorded");
    assert!(read_entry(&h.db, planned_ref.vid).unwrap().is_none());
    assert_eq!(h.draft("neg").state, DraftState::Open);

    // A revoked planner: its capability no longer admits the intent.
    h.open_draft(agent.clone(), "revoked").expect("open");
    let april = h.agent_rent(700, b"neg-revoked");
    let mut april = april;
    april.effective_date = DateDay::from_ymd(2026, 4, 2).unwrap();
    let april_code = h.april.clone();
    h.transition(&april_code, PeriodTransition::Open, b"neg-open-april")
        .expect("open April");
    h.plan_draft(agent.clone(), "revoked", april)
        .expect("planned");
    h.revoke(&agent, 31);
    let r = h.promote(h.approver_capability(), "revoked").unwrap_err();
    assert_eq!((r.code, r.exit), ("FA-REF-023", exit::SAFETY), "{r}");
    assert_eq!(h.draft("revoked").state, DraftState::Open);

    // Discard: the owner closes it; a closed draft never promotes.
    let r = h.discard(agent.clone(), "revoked").unwrap_err();
    assert_eq!(r.code, "FA-REF-023", "a revoked owner cannot discard: {r}");
    let discarder = Capability::embedded(APPROVER, &["post", "approve"]).unwrap();
    let discarded = h
        .discard(discarder.clone(), "neg")
        .expect("a reviewer discards");
    assert!(!discarded.already_recorded);
    assert!(h.discard(discarder, "neg").expect("retry").already_recorded);
    let r = h.promote(h.approver_capability(), "neg").unwrap_err();
    assert_eq!(r.code, "FA-REF-158", "{r}");
    let view = h.draft("neg");
    assert_eq!(view.state, DraftState::Discarded);
    assert_eq!(view.closed.expect("Discard record").by, APPROVER);
}

#[test]
fn year_end_close_first_delta_zero_and_historical_verification() {
    let (mut h, equity) = year_end_close_fixture();
    h.post(h.request(h.invoice(20_000, b"year-income"), &["post"]))
        .unwrap();
    h.post(h.request(
        h.proposal(h.rent_legs(7_000), b"year-expense", EntryClass::ORIGINAL),
        &["post"],
    ))
    .unwrap();
    let before = h.db.frontier().unwrap();
    let prepared = year_end_close_prepare(&h);
    assert_eq!(h.db.frontier().unwrap(), before, "prepare is read-only");
    assert_eq!(prepared.legs().len(), 4);
    assert_eq!(
        prepared.closing_date(),
        DateDay::from_ymd(2026, 12, 31).unwrap()
    );
    let proposal = year_end_close_proposal(&h, &prepared, b"year-close-1");
    let cap = Capability::embedded(PRINCIPAL, &["read", "post", "close"]).unwrap();
    let plan = h
        .post_plan(h.request(proposal.clone(), &["read", "post", "close"]))
        .unwrap();
    assert_eq!(
        h.db.frontier().unwrap(),
        before,
        "planning publishes nothing"
    );
    let first = h.publish_plan(plan, &cap).unwrap();
    assert_eq!(
        first.recorded_at().0,
        before.0 + 1,
        "one native publication"
    );
    let first_at = first.recorded_at();
    assert_eq!(year_end_close_net(&h, h.rent, first_at), 0);
    assert_eq!(year_end_close_net(&h, h.revenue, first_at), 0);
    assert_eq!(year_end_close_net(&h, equity, first_at), -13_000);
    let retry = h
        .post(h.request(proposal, &["read", "post", "close"]))
        .unwrap();
    assert!(matches!(retry, Posted::AlreadyRecorded { .. }));
    assert_eq!(retry.entry_ref(), first.entry_ref());
    assert_eq!(h.db.frontier().unwrap(), first_at);
    let first_check = year_end_close_verify(&h, None);
    assert!(first_check.is_green());
    assert!(!first_check.needs_reclose);

    // Later backdated nominal activity leaves the historical close valid;
    // the next mechanical close transfers exactly the additional balance.
    h.post(h.request(h.invoice(3_000, b"late-income"), &["post"]))
        .unwrap();
    let historical = year_end_close_verify(&h, Some(first_at));
    assert!(historical.is_green());
    assert!(!historical.needs_reclose);
    let current = year_end_close_verify(&h, None);
    assert!(current.is_green());
    assert!(current.needs_reclose);
    let delta = year_end_close_prepare(&h);
    assert_eq!(delta.legs().len(), 2);
    assert!(
        delta
            .residuals()
            .iter()
            .any(|r| r.account == h.rent && r.net == 0)
    );
    assert!(
        delta
            .residuals()
            .iter()
            .any(|r| r.account == h.revenue && r.net == -3_000)
    );
    let second = h
        .post(h.request(
            year_end_close_proposal(&h, &delta, b"year-close-2"),
            &["read", "post", "close"],
        ))
        .unwrap();
    assert_eq!(year_end_close_net(&h, h.rent, second.recorded_at()), 0);
    assert_eq!(year_end_close_net(&h, h.revenue, second.recorded_at()), 0);
    assert_eq!(
        year_end_close_net(&h, equity, second.recorded_at()),
        -16_000
    );
    assert_eq!(year_end_close_net(&h, equity, first_at), -13_000);
    let head = h.db.frontier().unwrap();
    let noop = year_end_close_prepare(&h);
    assert!(noop.is_noop());
    assert!(noop.legs().is_empty());
    assert!(noop.residuals().iter().all(|r| r.net == 0));
    let empty = h.proposal(Vec::new(), b"zero-close", EntryClass::CLOSING);
    assert!(
        noop.proposal(empty).is_err(),
        "zero delta cannot become an empty entry"
    );
    assert_eq!(h.db.frontier().unwrap(), head);
    assert!(!year_end_close_verify(&h, None).needs_reclose);
}

#[test]
fn year_end_close_balanced_forgery_and_raw_closing_are_refused() {
    let (mut h, _) = year_end_close_fixture();
    h.post(h.request(h.invoice(20_000, b"forgery-income"), &["post"]))
        .unwrap();
    h.post(h.request(
        h.proposal(h.rent_legs(7_000), b"forgery-expense", EntryClass::ORIGINAL),
        &["post"],
    ))
    .unwrap();
    let prepared = year_end_close_prepare(&h);
    let good = year_end_close_proposal(&h, &prepared, b"forged-close");
    let before = h.db.frontier().unwrap();
    let mut raw = good.clone();
    raw.extensions.clear();
    raw.schema_minor = 0;
    let refused = h
        .post(h.request(raw, &["read", "post", "close"]))
        .unwrap_err();
    assert_eq!(refused.code, "FA-REF-102");
    assert_eq!(h.db.frontier().unwrap(), before);

    // Removing a complete balanced account/destination pair still balances;
    // only full-source recomputation detects the omitted nominal account.
    let mut omitted = good.clone();
    omitted.legs.drain(0..2);
    omitted.unit_totals = EntryPayload::fold_unit_totals(&omitted.legs).unwrap();
    omitted.validate().unwrap();
    let refused = h
        .post(h.request(omitted, &["read", "post", "close"]))
        .unwrap_err();
    assert_eq!((refused.code, refused.exit), ("FA-REF-034", exit::CONFLICT));
    assert_eq!(h.db.frontier().unwrap(), before);
    h.post(h.request(good, &["read", "post", "close"])).unwrap();
}

#[test]
fn year_end_close_native_preparation_cannot_miss_an_appended_contribution() {
    let (mut h, _) = year_end_close_fixture();
    h.post(h.request(h.invoice(20_000, b"race-income"), &["post"]))
        .unwrap();
    let calculation = year_end_close_prepare(&h);
    let proposal = year_end_close_proposal(&h, &calculation, b"race-close");
    let entry = entry_vid(h.book.book_id, &PRINCIPAL.0.to_le_bytes(), b"race-close");
    let request = h.request(proposal, &["read", "post", "close"]);
    let ctx = h.ctx();
    let ready = match prepare_post(&mut h.db, &ctx, &h.book, request)
        .unwrap()
        .unwrap()
    {
        PostPreparation::Ready(ready) => ready,
        PostPreparation::AlreadyRecorded(_) => panic!("a new close must be fresh"),
    };
    h.post(h.request(h.invoice(99, b"racing-income"), &["post"]))
        .unwrap();
    let head = h.db.frontier().unwrap();
    let refused = h
        .runtime
        .block_on(ready.commit(&mut h.db, &ctx))
        .unwrap()
        .unwrap_err();
    assert_eq!((refused.code, refused.exit), ("FA-REF-034", exit::CONFLICT));
    assert_eq!(h.db.frontier().unwrap(), head);
    assert!(read_entry(&h.db, entry).unwrap().is_none());
    assert_eq!(year_end_close_net(&h, h.revenue, head), -20_099);
}

#[test]
fn durable_refusal_reopens_fragmented_seals_and_binds_approvals_and_private_text() {
    let mut h = harness();
    let ctx = h.ctx();
    let mut legs = Vec::new();
    for i in 0..12u8 {
        let mut leg = LegPayload::simple(Side::Debit, h.rent, Amount::new(h.usd, 100));
        leg.memo = Some(Erasable::seal(
            &"private allocation ".repeat(20),
            None,
            &h.book.seal_key,
            [10 + i; 32],
            [40 + i; 24],
        ));
        legs.push(leg);
    }
    legs.push(LegPayload::simple(
        Side::Credit,
        h.cash,
        Amount::new(h.usd, 1199),
    ));
    let proposal = h.proposal(legs, b"fragmented-refusal", EntryClass::ORIGINAL);
    let original = h.request(proposal, &["post"]);
    let outcome = h
        .runtime
        .block_on(post_recording_refusal(
            &mut h.db,
            &ctx,
            &h.book,
            original.clone(),
        ))
        .unwrap()
        .unwrap();
    let PostOutcome::Refused {
        outcome,
        recorded_at,
        ..
    } = outcome
    else {
        panic!("unbalanced request must not post");
    };
    let root = h.db.vertex(outcome).unwrap().unwrap();
    assert!(matches!(
        fa_journal::rows::prop(&root, property::FA_PAYLOAD),
        Some(CanonicalScalar::Bytes(b)) if fa_journal::object::is_payload_for(
            fa_journal::object::ObjectKind::RefusalOutcome,
            b.as_slice(),
        )
    ));
    let mut retry = original.clone();
    retry.proposal.description = Erasable::seal(
        &"March rent".to_owned(),
        None,
        &h.book.seal_key,
        [61; 32],
        [62; 24],
    );
    retry.proposal.legs[0].memo = Some(Erasable::seal(
        &"private allocation ".repeat(20),
        None,
        &h.book.seal_key,
        [63; 32],
        [64; 24],
    ));
    assert_ne!(
        retry.proposal.proposal_digest().unwrap(),
        original.proposal.proposal_digest().unwrap()
    );
    assert_eq!(h.post(retry.clone()).unwrap_err().code, "FA-REF-001");
    let mut altered = retry.clone();
    altered.proposal.description = Erasable::seal(
        &"April rent".to_owned(),
        None,
        &h.book.seal_key,
        [65; 32],
        [66; 24],
    );
    assert_eq!(
        h.post(altered).unwrap_err().code,
        code::IDEMPOTENCY_CONFLICT
    );
    let mut changed_memo = retry.clone();
    changed_memo.proposal.legs[0].memo = None;
    assert_eq!(
        h.post(changed_memo).unwrap_err().code,
        code::IDEMPOTENCY_CONFLICT
    );
    retry.approvals.push(fa_model::ApprovalRef {
        approval_vid: VId(7),
        approved_digest: retry.proposal.proposal_digest().unwrap(),
    });
    assert_eq!(h.post(retry).unwrap_err().code, code::IDEMPOTENCY_CONFLICT);
    let mut unavailable = original.clone();
    unavailable.proposal.description = Erasable::seal(
        &"March rent".to_owned(),
        None,
        &fa_model::SealKey([21; 32]),
        [67; 32],
        [68; 24],
    );
    assert_eq!(
        h.post(unavailable).unwrap_err().code,
        code::IDEMPOTENCY_CONFLICT
    );
    assert_eq!(h.db.frontier().unwrap(), recorded_at);
    assert!(verify_projections(&h.db, &h.book, None).unwrap().is_green());
}

#[test]
fn durable_refusal_minor_zero_allows_exact_bytes_only() {
    let mut h = harness();
    let ctx = h.ctx();
    let key = b"old-refusal";
    let proposal = h.proposal(h.rent_legs(300), key, EntryClass::ORIGINAL);
    let prepared = proposal
        .clone()
        .seal(vec![], None)
        .unwrap()
        .encode()
        .unwrap();
    let digest = fa_model::domain_digest(b"fa:posting-request:v1", &[&prepared]);
    let ovid = fa_model::intent_outcome_vid(h.book.book_id, &PRINCIPAL.0.to_le_bytes(), key);
    let mut w = fa_model::Writer::new();
    w.fixed(b"FA-REFUSAL-OUTCOME\0")
        .u16(1)
        .u16(0)
        .fixed(&h.book.book_id.0)
        .u128(PRINCIPAL.0)
        .fixed(&digest)
        .str("FA-REF-010")
        .u8(exit::SAFETY)
        .str("period not open")
        .str("plan §7")
        .str("open the period");
    let mut batch = WriteBatch::new(relation::IN_BOOK);
    batch.create_vertex(
        ovid,
        vec![label::INTENT_OUTCOME],
        vec![(
            property::FA_PAYLOAD,
            CanonicalScalar::bytes(w.finish().unwrap()).unwrap(),
        )],
    );
    h.runtime
        .block_on(h.db.write(&ctx.commit(), batch))
        .unwrap();
    let before = h.db.frontier().unwrap();
    assert_eq!(
        h.post(h.request(proposal.clone(), &["post"]))
            .unwrap_err()
            .code,
        "FA-REF-010"
    );
    let mut resealed = proposal;
    resealed.description = Erasable::seal(
        &"March rent".to_owned(),
        None,
        &h.book.seal_key,
        [81; 32],
        [82; 24],
    );
    assert_eq!(
        h.post(h.request(resealed, &["post"])).unwrap_err().code,
        code::IDEMPOTENCY_CONFLICT
    );
    assert_eq!(h.db.frontier().unwrap(), before);
}

#[test]
fn durable_refusal_records_once_replays_identically_after_period_open_and_conflicts_on_change() {
    let mut h = harness();
    let ctx = h.ctx();
    let unbalanced_legs = vec![
        LegPayload::simple(Side::Debit, h.rent, Amount::new(h.usd, 12_000)),
        LegPayload::simple(Side::Credit, h.cash, Amount::new(h.usd, 11_900)),
    ];
    let unbalanced = h.proposal(unbalanced_legs, b"dur-unbal-1", EntryClass::ORIGINAL);
    let req = h.request(unbalanced, &["post"]);
    let ovid =
        fa_model::intent_outcome_vid(h.book.book_id, &PRINCIPAL.0.to_le_bytes(), b"dur-unbal-1");
    let before = h.db.frontier().unwrap();

    let first = h
        .runtime
        .block_on(post_recording_refusal(
            &mut h.db,
            &ctx,
            &h.book,
            req.clone(),
        ))
        .unwrap()
        .unwrap();
    let (first_refusal, first_seq) = match first {
        PostOutcome::Refused {
            refusal,
            outcome,
            recorded_at,
            already_recorded,
        } => {
            assert!(!already_recorded);
            assert_eq!(outcome, ovid);
            assert_eq!((refusal.code, refusal.exit), ("FA-REF-001", exit::REFUSAL));
            assert!(recorded_at > before);
            (refusal, recorded_at)
        }
        other => panic!("expected recorded durable refusal, got {other:?}"),
    };
    assert!(
        h.db.vertex(entry_vid(
            h.book.book_id,
            &PRINCIPAL.0.to_le_bytes(),
            b"dur-unbal-1",
        ))
        .unwrap()
        .is_none(),
        "a durable refusal must never create an Entry vertex"
    );
    let (stored, stored_seq) = read_durable_refusal(&h.db, &ctx.query(), ovid)
        .unwrap()
        .expect("durable refusal stored");
    assert_eq!(stored_seq, first_seq);
    assert_eq!(stored.refusal_code, "FA-REF-001");
    assert_eq!(stored.exit, exit::REFUSAL);
    assert!(verify_projections(&h.db, &h.book, None).unwrap().is_green());

    // Exact retry returns the same durable refusal without advancing the book.
    let head_after_first = h.db.frontier().unwrap();
    let retry = h
        .runtime
        .block_on(post_recording_refusal(&mut h.db, &ctx, &h.book, req))
        .unwrap()
        .unwrap();
    match retry {
        PostOutcome::Refused {
            refusal,
            outcome,
            recorded_at,
            already_recorded,
        } => {
            assert!(already_recorded);
            assert_eq!(outcome, ovid);
            assert_eq!(recorded_at, first_seq);
            assert_eq!(refusal.code, first_refusal.code);
            assert_eq!(refusal.message, first_refusal.message);
        }
        other => panic!("expected idempotent durable refusal retry, got {other:?}"),
    }
    assert_eq!(h.db.frontier().unwrap(), head_after_first);

    // Differing request on the same key conflicts (FA-REF-032) without disclosing the refusal.
    let fixed = h.proposal(h.rent_legs(12_000), b"dur-unbal-1", EntryClass::ORIGINAL);
    let corrected = h.request(fixed, &["post"]);
    let conflict = h
        .runtime
        .block_on(post_recording_refusal(
            &mut h.db,
            &ctx,
            &h.book,
            corrected.clone(),
        ))
        .unwrap()
        .unwrap_err();
    assert_eq!(
        (conflict.code, conflict.exit),
        (code::IDEMPOTENCY_CONFLICT, exit::CONFLICT)
    );
    assert_eq!(h.db.frontier().unwrap(), head_after_first);
    let plain_conflict = h.post(corrected).unwrap_err();
    assert_eq!(
        (plain_conflict.code, plain_conflict.exit),
        (code::IDEMPOTENCY_CONFLICT, exit::CONFLICT)
    );

    // Period-law durable refusal in a Future period stays bound to its key even
    // after the period opens, across both post_recording_refusal and plain post.
    let mut april_prop = h.proposal(h.rent_legs(5_000), b"dur-future-1", EntryClass::ORIGINAL);
    april_prop.effective_date = DateDay::from_ymd(2026, 4, 10).unwrap();
    let april_req = h.request(april_prop.clone(), &["post"]);
    let period_refusal = h
        .runtime
        .block_on(post_recording_refusal(
            &mut h.db,
            &ctx,
            &h.book,
            april_req.clone(),
        ))
        .unwrap()
        .unwrap();
    let april_seq = match period_refusal {
        PostOutcome::Refused {
            refusal,
            recorded_at,
            already_recorded,
            ..
        } => {
            assert!(!already_recorded);
            assert_eq!((refusal.code, refusal.exit), ("FA-REF-010", exit::SAFETY));
            recorded_at
        }
        other => panic!("expected durable FA-REF-010 refusal, got {other:?}"),
    };
    h.transition("FY2026-P04", PeriodTransition::Open, b"open-apr")
        .expect("open April");
    let head_after_open = h.db.frontier().unwrap();
    let plain_retry = h.post(april_req.clone()).unwrap_err();
    assert_eq!(
        (plain_retry.code, plain_retry.exit),
        ("FA-REF-010", exit::SAFETY)
    );
    let rec_retry = h
        .runtime
        .block_on(post_recording_refusal(&mut h.db, &ctx, &h.book, april_req))
        .unwrap()
        .unwrap();
    assert!(matches!(
        rec_retry,
        PostOutcome::Refused {
            recorded_at,
            already_recorded: true,
            ..
        } if recorded_at == april_seq
    ));
    assert_eq!(h.db.frontier().unwrap(), head_after_open);

    // A fresh key posts normally into the newly opened period.
    let mut fresh_april = april_prop;
    fresh_april.idempotency_key = b"dur-future-2".to_vec();
    let fresh_req = h.request(fresh_april, &["post"]);
    let committed = h
        .runtime
        .block_on(post_recording_refusal(&mut h.db, &ctx, &h.book, fresh_req))
        .unwrap()
        .unwrap();
    assert!(matches!(
        committed,
        PostOutcome::Committed(Posted::Committed { .. })
    ));
}

#[test]
fn non_durable_and_unauthorized_refusals_never_record_or_disclose_outcomes() {
    let mut h = harness();
    let ctx = h.ctx();
    let unbalanced_legs = vec![
        LegPayload::simple(Side::Debit, h.rent, Amount::new(h.usd, 5_000)),
        LegPayload::simple(Side::Credit, h.cash, Amount::new(h.usd, 4_900)),
    ];
    let prop = h.proposal(unbalanced_legs, b"unauth-dur-1", EntryClass::ORIGINAL);
    let ovid =
        fa_model::intent_outcome_vid(h.book.book_id, &PRINCIPAL.0.to_le_bytes(), b"unauth-dur-1");
    let before = h.db.frontier().unwrap();

    // 1. Missing op (FA-REF-011), Agent profile (FA-REF-013), and expired capability (FA-REF-014)
    //    must NEVER record an IntentOutcome.
    let no_post = h.request(prop.clone(), &["read"]);
    let r = h
        .runtime
        .block_on(post_recording_refusal(&mut h.db, &ctx, &h.book, no_post))
        .unwrap()
        .unwrap_err();
    assert_eq!((r.code, r.exit), ("FA-REF-011", exit::SAFETY));
    assert_eq!(h.db.frontier().unwrap(), before);
    assert!(h.db.vertex(ovid).unwrap().is_none());

    let mut agent_req = h.request(prop.clone(), &["post"]);
    agent_req.capability = Capability::new(
        PRINCIPAL,
        fa_policy::Profile::Agent,
        &[fa_policy::Op::Post],
        REVIEWER,
    )
    .unwrap();
    let r = h
        .runtime
        .block_on(post_recording_refusal(&mut h.db, &ctx, &h.book, agent_req))
        .unwrap()
        .unwrap_err();
    assert_eq!((r.code, r.exit), ("FA-REF-013", exit::SAFETY));
    assert_eq!(h.db.frontier().unwrap(), before);
    assert!(h.db.vertex(ovid).unwrap().is_none());

    let mut expired_req = h.request(prop.clone(), &["post"]);
    expired_req.capability = expired_req.capability.expiring_at(CommitSeq(0));
    let r = h
        .runtime
        .block_on(post_recording_refusal(
            &mut h.db,
            &ctx,
            &h.book,
            expired_req,
        ))
        .unwrap()
        .unwrap_err();
    assert_eq!((r.code, r.exit), ("FA-REF-014", exit::SAFETY));
    assert_eq!(h.db.frontier().unwrap(), before);
    assert!(h.db.vertex(ovid).unwrap().is_none());

    // A charge needs Read as well as Post. Its denial must be independent
    // of a different request already occupying the same key.
    let mut charge = h.proposal(h.rent_legs(100), b"unauth-dur-1", EntryClass::ADJUSTING);
    charge
        .set_asset_charge_basis(&fa_model::AssetChargeBasis {
            schedule: EntryRef {
                vid: VId(41),
                entry_digest: [6; 32],
            },
            through_period: fa_model::PeriodRef {
                calendar: h.book.calendar.id.clone(),
                code: h.march.clone(),
            },
            known_at: before,
        })
        .unwrap();
    let missing_read = h.post(h.request(charge.clone(), &["post"])).unwrap_err();
    assert_eq!(
        (missing_read.code, missing_read.exit),
        ("FA-REF-011", exit::SAFETY)
    );
    assert_eq!(h.db.frontier().unwrap(), before);

    // 2. Now record a legitimate durable refusal, then confirm an unauthorized
    //    caller retrying the same key is refused BEFORE observing the recorded refusal.
    let authorized = h.request(prop.clone(), &["post"]);
    let recorded = h
        .runtime
        .block_on(post_recording_refusal(&mut h.db, &ctx, &h.book, authorized))
        .unwrap()
        .unwrap();
    assert!(matches!(recorded, PostOutcome::Refused { .. }));
    let head = h.db.frontier().unwrap();

    let occupied = h.post(h.request(charge, &["post"])).unwrap_err();
    assert_eq!(occupied.code, missing_read.code);
    assert_eq!(occupied.exit, missing_read.exit);
    assert_eq!(occupied.message, missing_read.message);
    let read_only = h.request(prop, &["read"]);
    let unauth_retry = h
        .runtime
        .block_on(post_recording_refusal(&mut h.db, &ctx, &h.book, read_only))
        .unwrap()
        .unwrap_err();
    assert_eq!(
        (unauth_retry.code, unauth_retry.exit),
        ("FA-REF-011", exit::SAFETY)
    );
    assert_eq!(h.db.frontier().unwrap(), head);
}

#[test]
fn competing_refusal_never_overwrites_committed_outcome_and_tampered_refusal_is_detected() {
    let mut h = harness();
    let ctx = h.ctx();
    let valid = h.proposal(h.rent_legs(8_000), b"winner-key-1", EntryClass::ORIGINAL);
    let posted = h.post(h.request(valid, &["post"])).unwrap();
    let winner_ref = posted.entry_ref();
    let head_after_win = h.db.frontier().unwrap();

    // A competing unbalanced request reusing the committed key must conflict
    // (FA-REF-032) and leave the winning entry and IntentOutcome untouched.
    let unbalanced_legs = vec![
        LegPayload::simple(Side::Debit, h.rent, Amount::new(h.usd, 8_000)),
        LegPayload::simple(Side::Credit, h.cash, Amount::new(h.usd, 7_900)),
    ];
    let competing = h.proposal(unbalanced_legs, b"winner-key-1", EntryClass::ORIGINAL);
    let competing_req = h.request(competing, &["post"]);
    let conflict = h
        .runtime
        .block_on(post_recording_refusal(
            &mut h.db,
            &ctx,
            &h.book,
            competing_req,
        ))
        .unwrap()
        .unwrap_err();
    assert_eq!(
        (conflict.code, conflict.exit),
        (code::IDEMPOTENCY_CONFLICT, exit::CONFLICT)
    );
    assert_eq!(h.db.frontier().unwrap(), head_after_win);
    assert!(read_entry(&h.db, winner_ref.vid).unwrap().is_some());

    // Planted negative: a forged non-durable RefusalClaim vertex is caught by verify_projections.
    let mut w = fa_model::Writer::new();
    w.fixed(b"FA-REFUSAL-OUTCOME\0")
        .u16(1)
        .u16(0)
        .fixed(&h.book.book_id.0)
        .u128(PRINCIPAL.0)
        .fixed(&[0x44; 32])
        .str("FA-REF-011")
        .u8(exit::SAFETY)
        .str("forged unauthorized refusal")
        .str("plan §14.2")
        .str("never admissible");
    let forged_bytes = w.finish().unwrap();
    let forged_vid = fa_model::intent_outcome_vid(
        h.book.book_id,
        &PRINCIPAL.0.to_le_bytes(),
        b"forged-refusal",
    );
    let mut batch = WriteBatch::new(relation::IN_BOOK);
    batch.create_vertex(
        forged_vid,
        vec![label::INTENT_OUTCOME],
        vec![(
            property::FA_PAYLOAD,
            CanonicalScalar::bytes(forged_bytes).unwrap(),
        )],
    );
    h.runtime
        .block_on(h.db.write(&ctx.commit(), batch))
        .unwrap();
    let report = verify_projections(&h.db, &h.book, None).unwrap();
    assert!(
        !report.is_green(),
        "forged non-durable refusal outcome must fail verify_projections"
    );
    assert!(
        report
            .drift
            .iter()
            .any(|line| line.contains("non-durable code `FA-REF-011`")),
        "unexpected drift: {:?}",
        report.drift
    );
}

#[test]
fn book_controls_do_not_require_or_fabricate_a_posting_period() {
    use fa_model::{EntryScope, PeriodRef, SCHEMA_MAJOR_SCOPE_AWARE};

    let runtime = RuntimeBuilder::new().build().expect("runtime");
    let root = runtime.request_cx_with_budget(Budget::INFINITE);
    let ctx = PurposeContexts::narrow_runtime_root(&root);
    let keys = DatabaseKeys::new(
        [0x61; 32],
        DatabaseSecurityNamespaceId([0x62; 32]),
        [0x63; 32],
    );
    let mut db = runtime
        .block_on(Database::open_memory(&ctx.commit(), keys))
        .expect("open fresh book");
    let units = UnitRegistry::with_defaults();
    let usd = units.lookup("USD").unwrap();
    let book_id = Id128([0x41; 16]);
    let calendar = FiscalCalendar::monthly("cal-fresh", 1, 1).unwrap();
    let spec = BookSpec {
        book_id,
        name: "Fresh Scope-Aware Co".into(),
        base_unit: usd,
        calendar: calendar.clone(),
        time_zone_policy: Some(TimeZonePolicy::Utc),
        entities: Vec::new(),
        opening_date: None,
    };
    let symbols = SymbolTable::compiled();
    runtime
        .block_on(create_book(&mut db, &ctx, &spec, &units, &symbols))
        .expect("create_book");
    let book = BookContext {
        book_id,
        calendar,
        units,
        seal_key: SealKey([0x22; 32]),
        symbols,
    };

    // 1. Fresh book starts with ZERO periods.
    assert!(
        fa_journal::genesis::list_periods(&db).unwrap().is_empty(),
        "fresh book must have zero periods before Book-scoped controls commit"
    );

    let schema_cap = Capability::embedded(PRINCIPAL, &["schema_change"]).unwrap();
    let chart = vec![
        AccountSpec {
            code: "1000".into(),
            name: "Cash".into(),
            account_type: 1,
            normal_balance: 0,
            is_leaf: true,
            unit_policy: UnitPolicy::Single(usd),
            parent_code: None,
            limit: None,
        },
        AccountSpec {
            code: "6000".into(),
            name: "Rent".into(),
            account_type: 5,
            normal_balance: 0,
            is_leaf: true,
            unit_policy: UnitPolicy::Single(usd),
            parent_code: None,
            limit: None,
        },
    ];
    let seal_text = |text: &str, salt: u8| {
        Erasable::seal(
            &text.to_string(),
            None,
            &book.seal_key,
            [salt; 32],
            [salt.wrapping_add(1); 24],
        )
    };

    // Book scope never confers schema_change as a universal permission:
    // post-only, period-scoped, or account-scoped tokens refuse before writing.
    let before_chart = db.frontier().unwrap();
    for bad_cap in [
        Capability::embedded(PRINCIPAL, &["post"]).unwrap(),
        schema_cap.clone().for_periods(&["FY2026-P01"]).unwrap(),
        schema_cap.clone().for_accounts(&["1000"]).unwrap(),
    ] {
        let refused = runtime
            .block_on(install_chart_undated(
                &mut db,
                &ctx,
                &book,
                &chart,
                PRINCIPAL,
                b"fresh-chart-v2",
                seal_text("fresh undated chart", 11),
                &bad_cap,
            ))
            .unwrap()
            .unwrap_err();
        assert_eq!(refused.exit, exit::SAFETY);
        assert_eq!(db.frontier().unwrap(), before_chart);
    }

    // 2. Chart installs as an undated v2 Book-scoped control BEFORE any period exists.
    let installed = runtime
        .block_on(install_chart_undated(
            &mut db,
            &ctx,
            &book,
            &chart,
            PRINCIPAL,
            b"fresh-chart-v2",
            seal_text("fresh undated chart", 11),
            &schema_cap,
        ))
        .unwrap()
        .expect("undated Book-scoped chart installs with zero periods");
    assert_eq!(installed.accounts, 2);
    assert!(
        fa_journal::genesis::list_periods(&db).unwrap().is_empty(),
        "installing a chart must not fabricate any posting period"
    );

    let chart_row = db.vertex(installed.control_entry).unwrap().unwrap();
    let (chart_entry, _) = read_entry(&db, installed.control_entry).unwrap().unwrap();
    assert_eq!(chart_entry.schema_major(), SCHEMA_MAJOR_SCOPE_AWARE);
    assert_eq!(chart_entry.scope().unwrap(), EntryScope::Book);
    assert_eq!(chart_entry.posting_date(), None);
    assert_eq!(chart_entry.proposal.effective_period, None);
    assert_eq!(
        chart_entry.proposal_bytes().unwrap()[38],
        0,
        "v2 Book-scoped chart install writes 0u8 (no fabricated date bytes) at opt(DateDay)"
    );
    assert!(
        fa_journal::rows::prop(&chart_row, property::FA_EFFECTIVE_DAY).is_none(),
        "v2 Book-scoped chart install must omit _fa_effective_day mirror"
    );

    // Retry with resealed ciphertext is idempotent; conflicting chart content refuses.
    let retried = runtime
        .block_on(install_chart_undated(
            &mut db,
            &ctx,
            &book,
            &chart,
            PRINCIPAL,
            b"fresh-chart-v2",
            seal_text("fresh undated chart", 19),
            &schema_cap,
        ))
        .unwrap()
        .expect("idempotent retry of undated chart install");
    assert_eq!(retried, installed);
    let mut conflicting_chart = chart.clone();
    conflicting_chart[0].name = "Different Cash".into();
    let conflict = runtime
        .block_on(install_chart_undated(
            &mut db,
            &ctx,
            &book,
            &conflicting_chart,
            PRINCIPAL,
            b"fresh-chart-v2",
            seal_text("fresh undated chart", 23),
            &schema_cap,
        ))
        .unwrap()
        .unwrap_err();
    assert_eq!(
        (conflict.code, conflict.exit),
        (code::IDEMPOTENCY_CONFLICT, exit::CONFLICT)
    );

    // 3. Fiscal-year period birth commits as an undated v2 Book-scoped control
    //    before any posting period is open.
    let (creation_seq, created_periods) = runtime
        .block_on(create_periods(
            &mut db,
            &ctx,
            &book,
            2026,
            PRINCIPAL,
            seal_text("create FY2026", 31),
            &schema_cap,
        ))
        .unwrap()
        .expect("create_periods commits as undated v2 control");
    assert!(!created_periods.is_empty());
    let creation_vid = fa_journal::period_creation::creation_vid(&book, 2026);
    let creation_row = db.vertex(creation_vid).unwrap().unwrap();
    let (creation_entry, _) = read_entry(&db, creation_vid).unwrap().unwrap();
    assert_eq!(creation_entry.schema_major(), SCHEMA_MAJOR_SCOPE_AWARE);
    assert_eq!(creation_entry.scope().unwrap(), EntryScope::Book);
    assert_eq!(creation_entry.posting_date(), None);
    assert_eq!(creation_entry.proposal.effective_period, None);
    assert_eq!(
        creation_entry.proposal_bytes().unwrap()[38],
        0,
        "v2 Book-scoped period creation writes 0u8 (no fabricated date bytes)"
    );
    assert!(
        fa_journal::rows::prop(&creation_row, property::FA_EFFECTIVE_DAY).is_none(),
        "v2 Book-scoped period creation must omit _fa_effective_day mirror"
    );

    // 4. Control-only book verifies green and respects scoped reads.
    assert!(verify_projections(&db, &book, None).unwrap().is_green());
    assert!(verify_periods(&db, &book, None).unwrap().is_green());
    let snapshot = fa_journal::chart::read_at(&db, &book, creation_seq).unwrap();
    assert_eq!(snapshot.accounts().len(), 2);

    let read_schema = Capability::embedded(PRINCIPAL, &["read"])
        .unwrap()
        .on_branch(Id128::TRUNK)
        .unwrap()
        .for_classes(&[EntryClass::SCHEMA_CONTROL])
        .unwrap();
    for ctrl_vid in [installed.control_entry, creation_vid] {
        let got = fa_journal::policy::read_entry_scoped_at_head(
            &mut db,
            &ctx,
            &book,
            PRINCIPAL,
            &read_schema,
            ctrl_vid,
        )
        .unwrap()
        .unwrap();
        assert!(
            got.is_some(),
            "whole-book class-scoped reader observes undated control"
        );

        let date_bounded = read_schema
            .clone()
            .effective_through(DateDay::from_ymd(2026, 12, 31).unwrap());
        let period_bounded = read_schema.clone().for_periods(&["FY2026-P01"]).unwrap();
        let account_bounded = Capability::embedded(PRINCIPAL, &["read"])
            .unwrap()
            .for_accounts(&["1000"])
            .unwrap();
        for filtered in [&date_bounded, &period_bounded, &account_bounded] {
            let hidden = fa_journal::policy::read_entry_scoped_at_head(
                &mut db, &ctx, &book, PRINCIPAL, filtered, ctrl_vid,
            )
            .unwrap()
            .unwrap();
            assert!(
                hidden.is_none(),
                "date/period/account-scoped read must not turn undated Book control into a matched row"
            );
        }
    }

    // 5. Monetary entry without a posting date is refused at v2 sealing, and posting
    //    into an unopened Future period is refused without moving the frontier.
    let cash_vid = account_vid(book_id, "1000");
    let rent_vid = account_vid(book_id, "6000");
    let monetary_legs = vec![
        LegPayload::simple(Side::Debit, rent_vid, Amount::new(usd, 500)),
        LegPayload::simple(Side::Credit, cash_vid, Amount::new(usd, 500)),
    ];
    let monetary_proposal = EntryPayload {
        schema_minor: 0,
        book_id,
        branch_id: Id128::TRUNK,
        class: EntryClass::ORIGINAL,
        effective_date: DateDay::from_ymd(2026, 3, 15).unwrap(),
        document_date: None,
        description: seal_text("monetary entry", 41),
        effective_period: None,
        unit_totals: EntryPayload::fold_unit_totals(&monetary_legs).unwrap(),
        legs: monetary_legs,
        control: None,
        base_totals: None,
        idempotency_key: b"monetary-before-open".to_vec(),
        origin: EntryOrigin::Intent {
            intent_kind: 1,
            intent_oid: Oid([0x55; 32]),
        },
        principal_ref: PRINCIPAL,
        session_ref: None,
        evidence: Vec::new(),
        supersession: Vec::new(),
        pending: None,
        external_ids: Vec::new(),
        tags: Vec::new(),
        extensions: Vec::new(),
    };
    assert!(
        monetary_proposal
            .clone()
            .seal_v2(None, Vec::new(), None)
            .is_err(),
        "ordinary monetary entry without a posting date must be refused in v2"
    );

    let head_before_post = db.frontier().unwrap();
    let post_refusal = runtime
        .block_on(post(
            &mut db,
            &ctx,
            &book,
            PostRequest {
                proposal: monetary_proposal,
                approvals: Vec::new(),
                plan_certificate: None,
                capability: Capability::embedded(PRINCIPAL, &["post"]).unwrap(),
            },
        ))
        .unwrap()
        .unwrap_err();
    assert_eq!(post_refusal.code, fa_journal::refusal::code::PERIOD_LAW);
    assert_eq!(post_refusal.exit, exit::SAFETY);
    assert_eq!(db.frontier().unwrap(), head_before_post);

    // 6. Registry-driven scope admission rejects Book controls with posting
    //    date/period, PeriodTransition without required date/period, mismatched
    //    classes, and unsupported ErasureCut.
    let day = DateDay::from_ymd(2026, 3, 15).unwrap();
    let period_ref = PeriodRef {
        calendar: book.calendar.id.clone(),
        code: "FY2026-P03".into(),
    };
    let schema_ctrl = ControlPayload::SchemaChange {
        kind: 1,
        canonical_bytes: vec![1],
    };
    assert_eq!(
        fa_journal::policy::validate_control_scope(
            EntryClass::SCHEMA_CONTROL,
            &schema_ctrl,
            None,
            None,
        )
        .unwrap(),
        fa_registry::ControlScope::Book
    );
    assert!(
        fa_journal::policy::validate_control_scope(
            EntryClass::SCHEMA_CONTROL,
            &schema_ctrl,
            Some(day),
            None,
        )
        .is_err(),
        "Book control with posting date must be refused"
    );
    assert!(
        fa_journal::policy::validate_control_scope(
            EntryClass::SCHEMA_CONTROL,
            &schema_ctrl,
            None,
            Some(&period_ref),
        )
        .is_err(),
        "Book control with effective_period must be refused"
    );
    assert!(
        fa_journal::policy::validate_control_scope(
            EntryClass::PERIOD_CONTROL,
            &schema_ctrl,
            None,
            None,
        )
        .is_err(),
        "Book control under PeriodControl class must be refused"
    );
    let transition_ctrl = ControlPayload::PeriodTransition {
        period_ref: period_ref.clone(),
        from: PeriodState::Future.tag(),
        to: PeriodState::Open.tag(),
        reason_code: 0,
        case_ref: None,
    };
    assert_eq!(
        fa_journal::policy::validate_control_scope(
            EntryClass::PERIOD_CONTROL,
            &transition_ctrl,
            Some(day),
            Some(&period_ref),
        )
        .unwrap(),
        fa_registry::ControlScope::Period
    );
    assert!(
        fa_journal::policy::validate_control_scope(
            EntryClass::PERIOD_CONTROL,
            &transition_ctrl,
            None,
            Some(&period_ref),
        )
        .is_err(),
        "PeriodTransition without posting date must be refused"
    );
    assert!(
        fa_journal::policy::validate_control_scope(
            EntryClass::PERIOD_CONTROL,
            &transition_ctrl,
            Some(day),
            None,
        )
        .is_err(),
        "PeriodTransition without effective_period must be refused"
    );
    assert!(
        fa_journal::policy::validate_control_scope(
            EntryClass::SCHEMA_CONTROL,
            &transition_ctrl,
            Some(day),
            Some(&period_ref),
        )
        .is_err(),
        "PeriodTransition under SchemaControl must be refused"
    );
    assert_eq!(
        fa_journal::policy::validate_control_scope(
            EntryClass::RESOLUTION,
            &ControlPayload::ReservationRelease,
            Some(day),
            None,
        )
        .unwrap(),
        fa_registry::ControlScope::DispositionDependent
    );
    let erasure_ctrl = ControlPayload::ErasureCut {
        subject_ref: VId(99),
        field_digests: vec![[0xbb; 32]],
    };
    assert!(
        fa_journal::policy::validate_control_scope(
            EntryClass::HOLD_CONTROL,
            &erasure_ctrl,
            None,
            None,
        )
        .is_err(),
        "unsupported ErasureCut must be refused"
    );

    // 7. Planted negative: injecting a rogue _fa_effective_day mirror onto an
    //    undated Book control is detected as mirror drift.
    let mut tamper = WriteBatch::new(relation::IN_BOOK);
    tamper.set_vertex_property(
        creation_vid,
        property::FA_EFFECTIVE_DAY,
        Some(CanonicalScalar::Int(i64::from(day.0))),
    );
    runtime
        .block_on(db.write(&ctx.commit(), tamper))
        .expect("plant mirror tamper");
    assert!(
        fa_journal::period_creation::births_at(&db, &book, db.frontier().unwrap()).is_err(),
        "rogue _fa_effective_day mirror on undated v2 period creation must fail births_at"
    );
    let verification = verify_periods(&db, &book, None).unwrap();
    assert!(
        !verification.drift.is_empty()
            && verification
                .drift
                .iter()
                .any(|d| d.contains("control mirrors disagree")),
        "rogue _fa_effective_day mirror on undated v2 period creation must fail verify_periods with mirror drift, got: {:?}",
        verification.drift
    );
}
