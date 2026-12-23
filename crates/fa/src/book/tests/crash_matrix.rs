//! Crash-point recovery matrices for posts, approved cases, soft close, and register advance.

use super::*;

/// The runs of the post's crash-point matrix above, one per
/// `commit_crash_cases` case; FA-ART-LAB-02 reuses them.
pub(super) fn post_crash_matrix() -> Vec<CrashObservation> {
    use fgdb::CrashPoint;
    let mut runs = Vec::new();
    for (case, (point, expected)) in (0u8..).zip(commit_crash_cases()) {
        let seed = 700 + u64::from(case);
        runs.push(under_lab(seed, move |root| async move {
            let cx = PurposeContexts::narrow_runtime_root(&root);
            let PreparedFixture {
                mut book,
                vfs,
                request,
                march,
                usd,
                ..
            } = prepared_fixture(&root, seed).await;
            let book_id = book.context().book_id;
            let before = journal_entries(&book, &cx);
            let prepared = prepare_fixture_post(&mut book, &cx, request.clone());
            let outcome = prepared.commit_with_crash(&mut book.db, &cx, point).await;
            // A crash point this publication's write path never passes (a
            // parent directory that needs no sync, say) leaves an ordinary
            // commit; one it passes fails the publication. Either way, a
            // completed publication must survive the crash below.
            let published = matches!(outcome, Ok(Ok(_)));
            if point.is_none() || matches!(point, Some(CrashPoint::BeforeCapsule)) {
                assert_eq!(published, point.is_none(), "{point:?}: {outcome:?}");
            }
            drop(book);
            cx.commit()
                .with_restriction_async(vfs.crash())
                .await
                .unwrap();
            let mut book = AsyncBook::open_with_vfs(
                &cx,
                vfs.clone(),
                Path::new("./prepared-book"),
                BookKeys::for_development(0x69),
                Entropy::deterministic(seed),
            )
            .await
            .unwrap_or_else(|e| panic!("{point:?}: reopen after the crash: {e:?}"));
            let after = journal_entries(&book, &cx);
            assert!(
                before.iter().all(|e| after.contains(e)),
                "{point:?}: the earlier journal changed"
            );
            let committed = match after.len().checked_sub(before.len()) {
                Some(0) => false,
                Some(1) => true,
                other => panic!("{point:?}: {other:?} new entries"),
            };
            if published {
                assert!(committed, "{point:?}: a completed publication was lost");
            } else if let Some(expected) = expected {
                assert_eq!(committed, expected, "{point:?}");
            }
            let fold = book
                .advance_registers(&cx, VId(1), &maintenance_capability(VId(1)), &march)
                .await
                .unwrap()
                .unwrap()
                .fold;
            if committed {
                assert_rent_cells(&fold, book_id, usd, false);
            } else {
                assert!(fold.cells.is_empty(), "{point:?}: {fold:?}");
            }
            assert!(
                book.verify_registers(&cx, &march).unwrap().is_green(),
                "{point:?}"
            );
            assert_journal_verifies(&book, &cx, point);
            let retried = book.post(&cx, request).await.unwrap().unwrap();
            assert_eq!(
                matches!(retried, Posted::AlreadyRecorded { .. }),
                committed,
                "{point:?}: {retried:?}"
            );
            assert_eq!(journal_entries(&book, &cx).len(), before.len() + 1);
            let fold = book
                .advance_registers(&cx, VId(1), &maintenance_capability(VId(1)), &march)
                .await
                .unwrap()
                .unwrap()
                .fold;
            assert_rent_cells(&fold, book_id, usd, false);
            assert!(
                book.verify_registers(&cx, &march).unwrap().is_green(),
                "{point:?}"
            );
            assert_journal_verifies(&book, &cx, point);
            CrashObservation {
                barrier: "post",
                case,
                seed,
                kept: committed,
                head: book.head(&cx).unwrap(),
                fold_digest: fold.fold_digest,
            }
        }));
    }
    runs
}

/// An Approved restatement case on the prepared lab book, for the Post's
/// crash-point matrix. A PriorPeriodAdjustment case over February posts one
/// plain March entry the planner (VId 4) planned in its scenario; two
/// Humans (VIds 2, 3) approve its manifest, and VId 1 opens, rehearses and
/// will post it.
/// The rehearsal names a retained trial-balance certificate. That is all the
/// journal's Rehearse record requires: its certificate is a retained
/// CERTIFICATE vertex. The facade's `Book::rehearse_case` is what demands a
/// replayed scenario diff, and it runs only on the sync book. This matrix
/// judges the Post's one publication, not the rehearsal.
struct ApprovedCase {
    book: LabBook,
    vfs: FaultVfs<MemVfs>,
    march: String,
    usd: fa_money::UnitId,
    poster: Capability,
    date: DateDay,
}

async fn approved_case(root: &Cx, seed: u64) -> ApprovedCase {
    let cx = PurposeContexts::narrow_runtime_root(root);
    let PreparedFixture {
        mut book,
        vfs,
        request,
        march,
        usd,
        ..
    } = prepared_fixture(root, seed).await;
    let book_id = book.context().book_id;
    let date = DateDay::from_ymd(2026, 3, 15).unwrap();
    let restate = Capability::embedded(VId(1), &["restate", "read", "produce"]).unwrap();
    let planner_vid = VId(4);
    let planner = Capability::embedded(planner_vid, &["post", "read"]).unwrap();
    let mut documents = Vec::new();
    for bytes in [
        &b"Adjustment memo: a February receipt was never recorded"[..],
        &b"Controller's determination: correct February in March"[..],
    ] {
        let document = fa_journal::Document {
            book_id,
            kind: 1,
            mime: "text/plain".into(),
            grade: 3,
            retrieved_by: VId(1),
            bytes: bytes.to_vec(),
        };
        book.add_document(&cx, &document).await.unwrap().unwrap();
        documents.push(document.oid());
    }
    let mut documents = documents.into_iter();
    let (narrative, authority) = (documents.next().unwrap(), documents.next().unwrap());
    // A prior-period adjustment corrects February through retained earnings
    // (FA-REF-202): an Equity leaf holding that role takes the credit.
    let schema = Capability::embedded(VId(1), &["schema_change"]).unwrap();
    book.open_account(
        &cx,
        &AccountSpec {
            code: "3000".into(),
            name: "Retained earnings".into(),
            account_type: fa_model::AccountType::EQUITY.0,
            normal_balance: 1,
            is_leaf: true,
            unit_policy: UnitPolicy::Single(usd),
            parent_code: None,
            limit: None,
        },
        date,
        None,
        VId(1),
        date,
        b"crash-retained-earnings",
        &schema,
    )
    .await
    .unwrap()
    .unwrap();
    book.record_account_role(
        &cx,
        &crate::account_role::AccountRoleSpec {
            account: account_vid(book_id, "3000"),
            role: "retained_earnings".into(),
            assigned: true,
        },
        VId(1),
        b"crash-retained-earnings-role",
        &schema,
    )
    .await
    .unwrap()
    .unwrap();
    book.open_case(
        &cx,
        restate.clone(),
        fa_journal::CaseKind::PriorPeriodAdjustment,
        vec!["FY2026-P02".into()],
        Some(narrative),
        Some(fa_journal::Determination {
            day: DateDay::from_ymd(2026, 3, 10).unwrap(),
            authority,
        }),
        date,
        b"crash-case",
    )
    .await
    .unwrap()
    .unwrap();
    let fork_at = book.head(&cx).unwrap();
    book.open_scenario(
        &cx,
        planner.clone(),
        "adjusted",
        fa_journal::ScenarioFork::default(),
        date,
        "The unrecorded February receipt",
    )
    .await
    .unwrap()
    .unwrap();
    let legs = vec![
        LegPayload::simple(
            Side::Debit,
            account_vid(book_id, "1000"),
            Amount::new(usd, 50_000),
        ),
        LegPayload::simple(
            Side::Credit,
            account_vid(book_id, "3000"),
            Amount::new(usd, 50_000),
        ),
    ];
    let mut planned = EntryPayload {
        schema_minor: fa_model::entry::SCHEMA_MINOR,
        principal_ref: planner_vid,
        description: book.seal_text(&cx, "the February receipt").unwrap(),
        unit_totals: EntryPayload::fold_unit_totals(&legs).unwrap(),
        legs,
        idempotency_key: b"crash-case-receipt".to_vec(),
        ..request.proposal.clone()
    };
    planned
        .with_prior_period_adjustment(&fa_model::PeriodRef {
            calendar: book.context().calendar.id.clone(),
            code: "FY2026-P02".into(),
        })
        .unwrap();
    let plan = book
        .record_scenario_intent(
            &cx,
            planner,
            "adjusted",
            fa_intents::PostIntent::new(planned, Vec::new()).unwrap(),
        )
        .await
        .unwrap()
        .unwrap()
        .control_entry;
    let certified = book
        .certify_trial_balance(
            &cx,
            crate::TrialBalanceSelection::Periods(vec!["FY2026-P02".into(), march.clone()]),
            None,
        )
        .unwrap()
        .unwrap();
    let retained = book
        .retain_certificate(&cx, VId(1), &restate, &certified.certificate)
        .await
        .unwrap()
        .unwrap();
    book.rehearse_case(
        &cx,
        restate.clone(),
        1,
        fa_journal::Rehearsal {
            scenario: "adjusted".into(),
            certificate: retained.digest,
            fork_at,
            // A prior-period adjustment reviews the corrected period and
            // its posting effect in March (FA-REF-177).
            periods: vec!["FY2026-P02".into(), march.clone()],
            intents: vec![plan],
        },
        date,
        b"crash-rehearsal",
    )
    .await
    .unwrap()
    .unwrap();
    let digest = book
        .case_manifest(&cx, 1)
        .unwrap()
        .unwrap()
        .digest()
        .unwrap();
    let mut approvals = Vec::new();
    for who in [2, 3] {
        let approved = book
            .approve_with_key(
                &cx,
                Capability::embedded(VId(who), &["approve"]).unwrap(),
                digest,
            )
            .await
            .unwrap()
            .unwrap();
        approvals.push(approved.approval().approval_vid);
    }
    book.approve_case(&cx, restate, 1, approvals, date, b"crash-dual")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        book.case(&cx, 1).unwrap().unwrap().state,
        fa_journal::CaseState::Approved
    );
    ApprovedCase {
        book,
        vfs,
        march,
        usd,
        poster: Capability::embedded(VId(1), &["restate", "post", "read"]).unwrap(),
        date,
    }
}

/// fa-75j4 acceptance ("crash between approval and post recovers to
/// all-or-nothing"), on the fa-0fl harness: an Approved case's Post, its
/// entry, its Post record and the case's Approved → Posted compare-and-set
/// in one publication, crashes at each of the substrate's seven commit
/// crash points. The fault VFS then loses every unsynced byte and the book
/// reopens. Then:
/// - Either the case is Posted with its entry and Post record both
///   journaled, or it is still Approved with neither, never a partial Post.
/// - A crash before the commit marker keeps nothing; the control keeps it.
/// - March's cells fold exactly what survived and verify.
/// - The retried Post is the recorded case exactly when the crash kept it,
///   and leaves the case Posted with its two entries either way.
#[test]
fn a_case_post_crashed_at_every_commit_point_is_posted_or_still_approved_after_reopen() {
    case_post_crash_matrix();
}

fn case_post_crash_matrix() -> Vec<CrashObservation> {
    use fa_journal::CaseState;
    use fgdb::CrashPoint;
    let mut runs = Vec::new();
    for (case, (point, expected)) in (0u8..).zip(commit_crash_cases()) {
        let seed = 1300 + u64::from(case);
        runs.push(under_lab(seed, move |root| async move {
            let cx = PurposeContexts::narrow_runtime_root(&root);
            let ApprovedCase {
                mut book,
                vfs,
                march,
                usd,
                poster,
                date,
            } = approved_case(&root, seed).await;
            let book_id = book.context().book_id;
            let before = journal_entries(&book, &cx);
            let outcome = book
                .post_case_with_crash(&cx, poster.clone(), 1, date, b"crash-post", point)
                .await;
            // A crash point this publication's write path never passes leaves
            // an ordinary commit; one it passes fails the publication.
            // Either way, a completed publication must survive the crash.
            let published = matches!(outcome, Ok(Ok(_)));
            if point.is_none() || matches!(point, Some(CrashPoint::BeforeCapsule)) {
                assert_eq!(published, point.is_none(), "{point:?}: {outcome:?}");
            }
            drop(book);
            cx.commit()
                .with_restriction_async(vfs.crash())
                .await
                .unwrap();
            let mut book = AsyncBook::open_with_vfs(
                &cx,
                vfs.clone(),
                Path::new("./prepared-book"),
                BookKeys::for_development(0x69),
                Entropy::deterministic(seed),
            )
            .await
            .unwrap_or_else(|e| panic!("{point:?}: reopen after the crash: {e:?}"));
            let after = journal_entries(&book, &cx);
            assert!(
                before.iter().all(|e| after.contains(e)),
                "{point:?}: the earlier journal changed"
            );
            let state = book.case(&cx, 1).unwrap().unwrap().state;
            // The case's entry and its Post record are its two new entries.
            let kept = match (after.len().checked_sub(before.len()), state) {
                (Some(0), CaseState::Approved) => false,
                (Some(2), CaseState::Posted) => true,
                (new, state) => {
                    panic!("{point:?}: a partial Post: {new:?} new entries, case {state:?}")
                }
            };
            if published {
                assert!(kept, "{point:?}: a completed publication was lost");
            } else if let Some(expected) = expected {
                assert_eq!(kept, expected, "{point:?}");
            }
            let receipt_cell = |fold: &Fold| {
                fold.cells.iter().any(|cell| {
                    cell.key.account == account_vid(book_id, "1000")
                        && cell.key.unit_id == usd.0
                        && cell.debits == 50_000
                })
            };
            let retained_earnings_cell = |fold: &Fold| {
                fold.cells.iter().any(|cell| {
                    cell.key.account == account_vid(book_id, "3000")
                        && cell.key.unit_id == usd.0
                        && cell.credits == 50_000
                })
            };
            let current_expense_cell = |fold: &Fold| {
                fold.cells.iter().any(|cell| {
                    cell.key.account == account_vid(book_id, "6000")
                        && (cell.debits != 0 || cell.credits != 0)
                })
            };
            let fold = book
                .advance_registers(&cx, VId(1), &maintenance_capability(VId(1)), &march)
                .await
                .unwrap()
                .unwrap()
                .fold;
            assert_eq!(receipt_cell(&fold), kept, "{point:?}: {fold:?}");
            assert_eq!(retained_earnings_cell(&fold), kept, "{point:?}: {fold:?}");
            assert!(!current_expense_cell(&fold), "{point:?}: {fold:?}");
            assert!(
                book.verify_registers(&cx, &march).unwrap().is_green(),
                "{point:?}"
            );
            assert_journal_verifies(&book, &cx, point);
            let retried = book
                .post_case(&cx, poster, 1, date, b"crash-post")
                .await
                .unwrap()
                .unwrap();
            assert_eq!(retried.already_recorded, kept, "{point:?}");
            assert_eq!(retried.case.state, CaseState::Posted, "{point:?}");
            assert_eq!(journal_entries(&book, &cx).len(), before.len() + 2);
            let fold = book
                .advance_registers(&cx, VId(1), &maintenance_capability(VId(1)), &march)
                .await
                .unwrap()
                .unwrap()
                .fold;
            assert!(receipt_cell(&fold), "{point:?}: {fold:?}");
            assert!(retained_earnings_cell(&fold), "{point:?}: {fold:?}");
            assert!(!current_expense_cell(&fold), "{point:?}: {fold:?}");
            assert!(
                book.verify_registers(&cx, &march).unwrap().is_green(),
                "{point:?}"
            );
            assert_journal_verifies(&book, &cx, point);
            CrashObservation {
                barrier: "case_post",
                case,
                seed,
                kept,
                head: book.head(&cx).unwrap(),
                fold_digest: fold.fold_digest,
            }
        }));
    }
    runs
}

#[test]
fn a_soft_close_crashed_at_every_commit_point_is_whole_or_absent_after_reopen() {
    soft_close_crash_matrix();
}

/// The runs of the soft close's crash-point matrix above, one per
/// `commit_crash_cases` case; FA-ART-LAB-02 reuses them.
pub(super) fn soft_close_crash_matrix() -> Vec<CrashObservation> {
    use fgdb::CrashPoint;
    let mut runs = Vec::new();
    for (case, (point, expected)) in (0u8..).zip(commit_crash_cases()) {
        let seed = 800 + u64::from(case);
        runs.push(under_lab(seed, move |root| async move {
            let cx = PurposeContexts::narrow_runtime_root(&root);
            let PreparedFixture {
                mut book,
                vfs,
                request,
                march,
                ..
            } = prepared_fixture(&root, seed).await;
            let close = Capability::embedded(VId(1), &["close"]).unwrap();
            let before = book.period_transitions(&cx, &march).unwrap().len();
            assert_eq!(period_state(&book, &cx, &march), fa_time::PeriodState::Open);
            let prepared = prepare_fixture_transition(
                &mut book,
                &cx,
                &march,
                PeriodTransition::SoftClose,
                &close,
            );
            let outcome = prepared.commit_with_crash(&mut book.db, &cx, point).await;
            // A crash point this publication's write path never passes (a
            // parent directory that needs no sync, say) leaves an ordinary
            // commit; one it passes fails the publication. Either way, a
            // completed publication must survive the crash below.
            let published = matches!(outcome, Ok(Ok(_)));
            if point.is_none() || matches!(point, Some(CrashPoint::BeforeCapsule)) {
                assert_eq!(published, point.is_none(), "{point:?}: {outcome:?}");
            }
            drop(book);
            cx.commit()
                .with_restriction_async(vfs.crash())
                .await
                .unwrap();
            let mut book = AsyncBook::open_with_vfs(
                &cx,
                vfs.clone(),
                Path::new("./prepared-book"),
                BookKeys::for_development(0x69),
                Entropy::deterministic(seed),
            )
            .await
            .unwrap_or_else(|e| panic!("{point:?}: reopen after the crash: {e:?}"));
            let closed = match book
                .period_transitions(&cx, &march)
                .unwrap()
                .len()
                .checked_sub(before)
            {
                Some(0) => false,
                Some(1) => true,
                other => panic!("{point:?}: {other:?} new transitions"),
            };
            if published {
                assert!(closed, "{point:?}: a completed publication was lost");
            } else if let Some(expected) = expected {
                assert_eq!(closed, expected, "{point:?}");
            }
            assert_eq!(
                period_state(&book, &cx, &march),
                if closed {
                    fa_time::PeriodState::SoftClosed
                } else {
                    fa_time::PeriodState::Open
                },
                "{point:?}: the period state and its journaled transitions disagree"
            );
            assert_journal_verifies(&book, &cx, point);
            let retried = prepare_fixture_transition(
                &mut book,
                &cx,
                &march,
                PeriodTransition::SoftClose,
                &close,
            )
            .commit(&mut book.db, &cx)
            .await
            .unwrap()
            .unwrap();
            assert_eq!(retried.already_recorded, closed, "{point:?}");
            assert_eq!(
                period_state(&book, &cx, &march),
                fa_time::PeriodState::SoftClosed
            );
            assert_eq!(
                book.period_transitions(&cx, &march).unwrap().len(),
                before + 1
            );
            let refusal = book.post(&cx, request).await.unwrap().unwrap_err();
            // The soft-closed period admits an Original entry only under
            // post_softclosed, which the fixture's capability lacks.
            assert_eq!((refusal.code, refusal.exit), ("FA-REF-011", 7), "{point:?}");
            // Nothing reached March: its fold is empty.
            let fold = book
                .advance_registers(&cx, VId(1), &maintenance_capability(VId(1)), &march)
                .await
                .unwrap()
                .unwrap()
                .fold;
            assert!(fold.cells.is_empty(), "{point:?}: {fold:?}");
            assert_journal_verifies(&book, &cx, point);
            CrashObservation {
                barrier: "soft_close",
                case,
                seed,
                kept: closed,
                head: book.head(&cx).unwrap(),
                fold_digest: fold.fold_digest,
            }
        }));
    }
    runs
}

/// The runs of the register maintainer's crash-point matrix above, one per
/// `commit_crash_cases` case; FA-ART-LAB-02 reuses them.
pub(super) fn register_advance_crash_matrix() -> Vec<CrashObservation> {
    use fgdb::CrashPoint;
    let mut runs = Vec::new();
    for (case, (point, expected)) in (0u8..).zip(commit_crash_cases()) {
        let seed = 1000 + u64::from(case);
        runs.push(under_lab(seed, move |root| async move {
            let cx = PurposeContexts::narrow_runtime_root(&root);
            let PreparedFixture {
                mut book,
                vfs,
                request,
                march,
                usd,
                ..
            } = prepared_fixture(&root, seed).await;
            let book_id = book.context().book_id;
            let context = book.context().clone();
            let mut second = request.clone();
            second.proposal.idempotency_key = b"prepared-rent-2".to_vec();
            second.proposal.description = book.seal_text(&cx, "second March rent").unwrap();
            book.post(&cx, request).await.unwrap().unwrap();
            book.advance_registers(&cx, VId(1), &maintenance_capability(VId(1)), &march)
                .await
                .unwrap()
                .unwrap();
            let old = fa_registers::maintainer::cursor(&book.db, &context, &march).unwrap();
            assert!(old.is_some(), "the first advance publishes a cursor");
            book.post(&cx, second.clone()).await.unwrap().unwrap();
            let journal = journal_entries(&book, &cx);
            let new = book.db.frontier().unwrap();
            let outcome = fa_registers::maintainer::advance_with_crash(
                &mut book.db,
                &cx,
                &context,
                &march,
                point,
            )
            .await;
            // A crash point this publication's write path never passes leaves
            // an ordinary commit; one it passes fails the publication. Either
            // way, a completed publication must survive the crash below.
            let published = outcome.is_ok();
            if point.is_none() || matches!(point, Some(CrashPoint::BeforeCapsule)) {
                assert_eq!(published, point.is_none(), "{point:?}: {outcome:?}");
            }
            drop(book);
            cx.commit()
                .with_restriction_async(vfs.crash())
                .await
                .unwrap();
            let mut book = AsyncBook::open_with_vfs(
                &cx,
                vfs.clone(),
                Path::new("./prepared-book"),
                BookKeys::for_development(0x69),
                Entropy::deterministic(seed),
            )
            .await
            .unwrap_or_else(|e| panic!("{point:?}: reopen after the crash: {e:?}"));
            assert!(
                journal_entries(&book, &cx) == journal,
                "{point:?}: a crashed advance changed the journal"
            );
            let cursor = fa_registers::maintainer::cursor(&book.db, &context, &march).unwrap();
            let moved = if cursor == old {
                false
            } else if cursor == Some(new) {
                true
            } else {
                panic!("{point:?}: cursor {cursor:?} is neither {old:?} nor {new:?}")
            };
            if published {
                assert!(moved, "{point:?}: a completed publication was lost");
            } else if let Some(expected) = expected {
                assert_eq!(moved, expected, "{point:?}");
            }
            assert!(
                book.verify_registers(&cx, &march).unwrap().is_green(),
                "{point:?}: the {} state does not verify",
                if moved { "new" } else { "old" }
            );
            let fold = book
                .advance_registers(&cx, VId(1), &maintenance_capability(VId(1)), &march)
                .await
                .unwrap()
                .unwrap()
                .fold;
            assert_eq!(fold.entries, 2, "{point:?}: {fold:?}");
            let cell = |code: &str| {
                fold.cells
                    .iter()
                    .find(|c| c.key.account == account_vid(book_id, code) && c.key.unit_id == usd.0)
                    .map(|c| (c.debits, c.credits, c.entry_count))
            };
            assert_eq!(cell("6000"), Some((300_000, 0, 2)), "{point:?}");
            assert_eq!(cell("1000"), Some((0, 300_000, 2)), "{point:?}");
            assert_eq!(
                fa_registers::maintainer::cursor(&book.db, &context, &march).unwrap(),
                Some(new),
                "{point:?}: the fresh advance publishes the cursor at the second post"
            );
            assert!(
                book.verify_registers(&cx, &march).unwrap().is_green(),
                "{point:?}"
            );
            assert_journal_verifies(&book, &cx, point);
            CrashObservation {
                barrier: "register_advance",
                case,
                seed,
                kept: moved,
                head: book.head(&cx).unwrap(),
                fold_digest: fold.fold_digest,
            }
        }));
    }
    runs
}
