//! Lab expiry-sweep, void-vs-sweep, and Genesis lab/live equivalence tests (FA-ART-LAB-03 / FA-ART-LAB-04).

use super::*;

/// Three timed holds in March, due: the anchor tick, three `Pending` posts
/// with a 5 ns timeout, then a corroborated tick 10 ns later, under which a
/// sweep may expire them as the book's `System` principal.
struct TimedHolds {
    fixture: PreparedFixture,
    holds: Vec<fa_model::EntryRef>,
    sweeper: Capability,
}

async fn timed_holds(root: &Cx, seed: u64) -> TimedHolds {
    let cx = PurposeContexts::narrow_runtime_root(root);
    let mut fixture = prepared_fixture(root, seed).await;
    let witness = Capability::embedded(VId(1), &["witness"]).unwrap();
    let system = fa_journal::rows::system_principal(fixture.book.context().book_id);
    let sweeper = Capability::new(
        system,
        fa_policy::Profile::System,
        &[fa_policy::Op::Post],
        system,
    )
    .unwrap();
    let march_ns =
        u64::try_from(DateDay::from_ymd(2026, 3, 15).unwrap().0).unwrap() * 86_400_000_000_000;
    fixture
        .book
        .record_tick(&cx, march_ns, true, &witness)
        .await
        .unwrap()
        .unwrap();
    let mut holds = Vec::new();
    for i in 0..3 {
        let mut hold = fixture.request.clone();
        hold.proposal.class = EntryClass::PENDING;
        hold.proposal.idempotency_key = format!("timed-hold-{i}").into_bytes();
        hold.proposal.pending = Some(fa_model::Pending {
            timeout_ns: Some(5),
            resolution_of: None,
            disposition: None,
        });
        let posted = fixture.book.post(&cx, hold).await.unwrap().unwrap();
        holds.push(posted.entry_ref());
    }
    fixture
        .book
        .record_tick(&cx, march_ns + 10, true, &witness)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(fixture.book.due_holds(&cx).unwrap().len(), 3);
    TimedHolds {
        fixture,
        holds,
        sweeper,
    }
}

/// How many of `holds` have their one resolution (plan §5.4: a pending
/// entry's resolution identity is derived from it).
fn resolved(book: &LabBook, holds: &[fa_model::EntryRef]) -> usize {
    holds
        .iter()
        .filter(|hold| {
            book.db
                .vertex(fa_journal::rows::resolution_vid(hold.vid))
                .unwrap()
                .is_some()
        })
        .count()
}

/// fa-0fl, the crash-point matrix for the expiry sweep (plan §5.4,
/// scoreboard G2-04): three timed holds are due, and the sweep's one batch
/// publication crashes at each of the substrate's seven commit crash points;
/// the fault VFS then loses every unsynced byte and the book reopens. All
/// three holds are expired (three `Expires` resolutions and the batch's
/// `SweepControl` entry) or none is, never a partial batch; registers,
/// projections and periods verify either way; a completed publication
/// survives; and a rerun of the sweep expires exactly what the crash left
/// due, so every hold ends resolved exactly once. A crash before the commit
/// marker expires nothing; the control expires all three.
#[test]
fn an_expiry_sweep_crashed_at_every_commit_point_expires_all_or_none_after_reopen() {
    expiry_sweep_crash_matrix();
}

/// The runs of the expiry sweep's crash-point matrix above, one per
/// `commit_crash_cases` case; FA-ART-LAB-03 reuses them.
fn expiry_sweep_crash_matrix() -> Vec<CrashObservation> {
    use fgdb::CrashPoint;
    let mut runs = Vec::new();
    for (case, (point, expected)) in (0u8..).zip(commit_crash_cases()) {
        let seed = 1100 + u64::from(case);
        runs.push(under_lab(seed, move |root| async move {
            let cx = PurposeContexts::narrow_runtime_root(&root);
            let TimedHolds {
                fixture:
                    PreparedFixture {
                        mut book,
                        vfs,
                        march,
                        ..
                    },
                holds,
                sweeper,
            } = timed_holds(&root, seed).await;
            let before = journal_entries(&book, &cx);
            let outcome = book.sweep_expiry_with_crash(&cx, &sweeper, 3, point).await;
            // A crash point this publication's write path never passes leaves
            // an ordinary commit; one it passes fails the publication. Either
            // way, a completed publication must survive the crash below.
            let published = matches!(outcome, Ok(Ok(Some(_))));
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
            let expired = match (resolved(&book, &holds), book.due_holds(&cx).unwrap().len()) {
                (0, 3) => false,
                (3, 0) => true,
                other => {
                    panic!("{point:?}: {other:?} (resolved, still due) of the batch's 3 holds")
                }
            };
            if published {
                assert!(expired, "{point:?}: a completed publication was lost");
            } else if let Some(expected) = expected {
                assert_eq!(expired, expected, "{point:?}");
            }
            assert_eq!(
                after.len() - before.len(),
                if expired { 4 } else { 0 },
                "{point:?}: three resolutions and the SweepControl entry, or nothing"
            );
            let fold = book
                .advance_registers(&cx, VId(1), &maintenance_capability(VId(1)), &march)
                .await
                .unwrap()
                .unwrap()
                .fold;
            assert_eq!(
                fold.pending.is_empty(),
                expired,
                "{point:?}: March's reservations are released exactly when its holds expired: {fold:?}"
            );
            assert!(
                book.verify_registers(&cx, &march).unwrap().is_green(),
                "{point:?}"
            );
            assert_journal_verifies(&book, &cx, point);
            let rerun = book.sweep_expiry(&cx, &sweeper, 3).await.unwrap().unwrap();
            assert_eq!(
                rerun.map(|batch| batch.expired.len()),
                if expired { None } else { Some(3) },
                "{point:?}: the rerun expires exactly what the crash left due"
            );
            assert!(book.due_holds(&cx).unwrap().is_empty(), "{point:?}");
            assert_eq!(resolved(&book, &holds), 3, "{point:?}");
            assert_eq!(journal_entries(&book, &cx).len(), before.len() + 4);
            let fold = book
                .advance_registers(&cx, VId(1), &maintenance_capability(VId(1)), &march)
                .await
                .unwrap()
                .unwrap()
                .fold;
            assert!(fold.pending.is_empty(), "{point:?}: {fold:?}");
            assert!(
                book.verify_registers(&cx, &march).unwrap().is_green(),
                "{point:?}"
            );
            assert_journal_verifies(&book, &cx, point);
            CrashObservation {
                barrier: "expiry_sweep",
                case,
                seed,
                kept: expired,
                head: book.head(&cx).unwrap(),
                fold_digest: fold.fold_digest,
            }
        }));
    }
    runs
}

/// fa-0fl, a manual void racing the expiry sweep (plan §5.4, FA-INV-08: a
/// pending entry is resolved at most once). The void of the first of three
/// due holds is prepared while the hold is live, and the two commits land
/// in both orders. When the void commits first, the sweep expires only the
/// other two, and the void's retry is its recorded outcome. When the sweep
/// commits first it expires all three; the prepared void's witness of the
/// hold has moved, so its commit is a conflict that writes nothing
/// (FA-REF-030, exit 6), and the re-plan its fix names finds the hold
/// already resolved (FA-REF-062, exit 6). Either way every hold has exactly
/// one resolution, the winner's, and registers, projections and periods
/// verify.
#[test]
fn a_manual_void_and_the_expiry_sweep_resolve_each_hold_exactly_once_in_both_orders() {
    void_and_sweep_orders();
}

/// The runs of the void-vs-sweep orders above (case 0: the void commits
/// first; case 1: the sweep does); FA-ART-LAB-03 reuses them.
fn void_and_sweep_orders() -> Vec<CrashObservation> {
    (0u8..2)
        .map(|case| {
            let seed = 1200 + u64::from(case);
            under_lab(seed, move |root| async move {
                let cx = PurposeContexts::narrow_runtime_root(&root);
                let TimedHolds {
                    fixture:
                        PreparedFixture {
                            mut book,
                            request,
                            march,
                            ..
                        },
                    holds,
                    sweeper,
                } = timed_holds(&root, seed).await;
                let mut void = request.clone();
                void.proposal.class = EntryClass::RESOLUTION;
                void.proposal.idempotency_key = b"manual-void".to_vec();
                void.proposal.description = book
                    .seal_text(&cx, "manual void of the first timed hold")
                    .unwrap();
                void.proposal.legs = Vec::new();
                void.proposal.unit_totals = Vec::new();
                void.proposal.control = Some(fa_model::ControlPayload::ReservationRelease);
                void.proposal.pending = Some(fa_model::Pending {
                    timeout_ns: None,
                    resolution_of: Some(holds[0]),
                    disposition: Some(fa_model::Disposition::Voids),
                });
                let prepared = prepare_fixture_post(&mut book, &cx, void.clone());
                let void_first = case == 0;
                let before = journal_entries(&book, &cx);
                let (voided, swept) = if void_first {
                    let voided = prepared.commit(&mut book.db, &cx).await.unwrap();
                    let swept = book.sweep_expiry(&cx, &sweeper, 3).await.unwrap().unwrap();
                    (voided, swept)
                } else {
                    let swept = book.sweep_expiry(&cx, &sweeper, 3).await.unwrap().unwrap();
                    let voided = prepared.commit(&mut book.db, &cx).await.unwrap();
                    (voided, swept)
                };
                let swept = swept.expect("due holds remain for the sweep");
                let expired: Vec<_> = swept.expired.iter().map(|(hold, _)| *hold).collect();
                if void_first {
                    assert!(matches!(voided, Ok(Posted::Committed { .. })), "{voided:?}");
                    assert_eq!(expired, holds[1..], "the sweep skips the voided hold");
                } else {
                    // The void's plan read the hold before the sweep resolved
                    // it, so its witness moved: a conflict that writes nothing.
                    let refusal = voided.unwrap_err();
                    assert_eq!(
                        (refusal.code, refusal.exit),
                        ("FA-REF-030", 6),
                        "{refusal:?}"
                    );
                    assert_eq!(expired, holds, "the sweep expires all three");
                }
                // The retry its refusal names: the recorded void, or a re-plan
                // that finds the hold already resolved by the sweep.
                let retried = book.post(&cx, void).await.unwrap();
                if void_first {
                    assert!(
                        matches!(retried, Ok(Posted::AlreadyRecorded { .. })),
                        "{retried:?}"
                    );
                } else {
                    let refusal = retried.unwrap_err();
                    assert_eq!(
                        (refusal.code, refusal.exit),
                        ("FA-REF-062", 6),
                        "{refusal:?}"
                    );
                }
                assert_eq!(
                    journal_entries(&book, &cx).len(),
                    before.len() + 4,
                    "three resolutions and the SweepControl entry, whoever won"
                );
                let first = book
                    .read_entry(&cx, fa_journal::rows::resolution_vid(holds[0].vid))
                    .unwrap()
                    .expect("the first hold's one resolution")
                    .0;
                let disposition = first.proposal.pending.and_then(|p| p.disposition);
                assert_eq!(
                    matches!(disposition, Some(fa_model::Disposition::Voids)),
                    void_first,
                    "{disposition:?}"
                );
                assert_eq!(resolved(&book, &holds), 3);
                assert!(book.due_holds(&cx).unwrap().is_empty());
                let fold = book
                    .advance_registers(&cx, VId(1), &maintenance_capability(VId(1)), &march)
                    .await
                    .unwrap()
                    .unwrap()
                    .fold;
                assert!(fold.pending.is_empty(), "{fold:?}");
                assert!(book.verify_registers(&cx, &march).unwrap().is_green());
                assert_journal_verifies(&book, &cx, None);
                CrashObservation {
                    barrier: "void_vs_sweep",
                    case,
                    seed,
                    kept: void_first,
                    head: book.head(&cx).unwrap(),
                    fold_digest: fold.fold_digest,
                }
            })
        })
        .collect()
}

/// Body for pinned `book::tests::two_phase_holds_expire_exactly_once_under_lab_as_fa_art_lab_03`.
pub(super) fn run_two_phase_holds_expire_exactly_once_under_lab_as_fa_art_lab_03() {
    let runs: Vec<CrashObservation> = [expiry_sweep_crash_matrix(), void_and_sweep_orders()]
        .into_iter()
        .flatten()
        .collect();
    assert_lab_campaign(
        "FA-ART-LAB-03",
        b"fa:lab-seeds:two-phase-expiry:v1",
        b"fa:lab-witness:two-phase-expiry:v1",
        &runs,
        &["expiry_sweep", "void_vs_sweep"],
    );
}

/// One Genesis run's durable results, independent of the runtime and
/// filesystem it ran on: the head after the idempotent retry, BLAKE3 of the
/// replayed trial balance's canonical bytes and of its certificate's, and
/// March's fold digest.
#[derive(Clone, Debug, PartialEq, Eq)]
struct GenesisOutcome {
    head: CommitSeq,
    tb_blake3: [u8; 32],
    certificate_blake3: [u8; 32],
    fold_digest: [u8; 32],
}

/// What a Genesis run's first half hands its reopened second half.
struct GenesisBeforeCrash {
    rent: PostRequest,
    rent_ref: fa_model::EntryRef,
    march: String,
    fold: Fold,
    certified: crate::CertifiedTrialBalance,
}

const GENESIS_KEYS: u8 = 0x47;

/// Plan §19's Genesis slice (scoreboard GEN-01 … GEN-05 and GEN-07 …
/// GEN-10) on the runtime and filesystem the caller supplies, up to the
/// crash. The book is dropped on return.
async fn genesis_until_crash<V: Vfs + Clone>(
    cx: &PurposeContexts,
    vfs: V,
    dir: &Path,
    seed: u64,
) -> GenesisBeforeCrash {
    let book_id = Id128([GENESIS_KEYS; 16]);
    let (spec, usd) = spec(book_id);
    // GEN-01: create a book.
    let mut book = AsyncBook::create_with_vfs(
        cx,
        vfs,
        dir,
        BookKeys::for_development(GENESIS_KEYS),
        spec,
        Entropy::deterministic(seed),
    )
    .await
    .expect("GEN-01: create the book");
    let principal = VId(1);
    let schema = Capability::embedded(principal, &["schema_change"]).unwrap();
    let close = Capability::embedded(principal, &["close"]).unwrap();
    // GEN-02: the chart and calendar, as journaled schema effects.
    book.install_chart(
        cx,
        &chart(usd),
        principal,
        DateDay::from_ymd(2026, 2, 1).unwrap(),
        b"genesis-chart",
        &schema,
    )
    .await
    .unwrap()
    .unwrap();
    let (_, periods) = book
        .create_periods(cx, 2026, principal, &schema)
        .await
        .unwrap()
        .unwrap();
    let period = |day: DateDay| {
        periods
            .iter()
            .find(|p| p.kind == PeriodKind::Normal && p.contains(day))
            .expect("a normal period")
            .code
            .clone()
    };
    let february_day = DateDay::from_ymd(2026, 2, 15).unwrap();
    let march_day = DateDay::from_ymd(2026, 3, 15).unwrap();
    let (february, march) = (period(february_day), period(march_day));
    for (code, key) in [
        (&february, &b"open-february"[..]),
        (&march, &b"open-march"[..]),
    ] {
        book.transition_period(cx, code, PeriodTransition::Open, principal, 1, key, &close)
            .await
            .unwrap()
            .unwrap();
    }
    let document = fa_journal::Document {
        book_id,
        kind: 1,
        mime: "text/plain".into(),
        grade: 3,
        retrieved_by: principal,
        bytes: b"Invoices: February and March rent, USD 1500.00 each".to_vec(),
    };
    book.add_document(cx, &document).await.unwrap().unwrap();
    let evidence = document.evidence_ref(1);
    let poster = Capability::embedded(principal, &["post"]).unwrap();
    // A rent entry: `debit` cents to 6000, `credit` cents from 1000.
    let request = |description, day: DateDay, key: &[u8], debit: i128, credit: i128| {
        let legs = vec![
            LegPayload::simple(
                Side::Debit,
                account_vid(book_id, "6000"),
                Amount::new(usd, debit),
            ),
            LegPayload::simple(
                Side::Credit,
                account_vid(book_id, "1000"),
                Amount::new(usd, credit),
            ),
        ];
        PostRequest {
            proposal: EntryPayload {
                schema_minor: 0,
                book_id,
                branch_id: Id128::TRUNK,
                class: EntryClass::ORIGINAL,
                effective_date: day,
                document_date: None,
                description,
                effective_period: None,
                unit_totals: EntryPayload::fold_unit_totals(&legs).unwrap(),
                legs,
                control: None,
                base_totals: None,
                idempotency_key: key.to_vec(),
                origin: EntryOrigin::Intent {
                    intent_oid: Oid([1; 32]),
                    intent_kind: 1,
                },
                principal_ref: principal,
                session_ref: None,
                evidence: vec![evidence],
                supersession: Vec::new(),
                pending: None,
                external_ids: Vec::new(),
                extensions: Vec::new(),
                tags: Vec::new(),
            },
            approvals: Vec::new(),
            plan_certificate: None,
            capability: poster.clone(),
        }
    };
    // February's rent, then February soft-closed and closed: GEN-10's
    // Closed period.
    let description = book.seal_text(cx, "February rent").unwrap();
    book.post(
        cx,
        request(
            description,
            february_day,
            b"genesis-february-rent",
            150_000,
            150_000,
        ),
    )
    .await
    .unwrap()
    .unwrap();
    for (transition, key) in [
        (PeriodTransition::SoftClose, &b"soft-close-february"[..]),
        (PeriodTransition::Close, &b"close-february"[..]),
    ] {
        book.transition_period(cx, &february, transition, principal, 1, key, &close)
            .await
            .unwrap()
            .unwrap();
    }
    // GEN-03: a balanced two-leg entry through admit, resolve, laws, plan
    // and commit.
    let description = book.seal_text(cx, "March rent").unwrap();
    let rent = request(
        description,
        march_day,
        b"genesis-march-rent",
        150_000,
        150_000,
    );
    let posted = book.post(cx, rent.clone()).await.unwrap().unwrap();
    assert!(
        matches!(posted, Posted::Committed { .. }),
        "GEN-03: {posted:?}"
    );
    let head = book.head(cx).unwrap();
    // GEN-09: an unbalanced proposal is refused with exit 3 and the
    // per-unit imbalance, and nothing is written.
    let description = book.seal_text(cx, "unbalanced rent").unwrap();
    let refusal = book
        .post(
            cx,
            request(
                description,
                march_day,
                b"genesis-unbalanced",
                120_000,
                119_999,
            ),
        )
        .await
        .unwrap()
        .expect_err("GEN-09: an unbalanced proposal posted");
    assert_eq!(
        (refusal.code, refusal.exit),
        ("FA-REF-001", fa_journal::exit::REFUSAL),
        "GEN-09: {refusal:?}"
    );
    assert!(
        refusal
            .message
            .contains("debits 1200.00 USD ≠ credits 1199.99 USD (difference 0.01 USD)"),
        "GEN-09: {}",
        refusal.message
    );
    assert_eq!(book.head(cx).unwrap(), head, "GEN-09 wrote");
    // GEN-10: an Original into the Closed period is refused with exit 7 and
    // its matrix cell, even under `post_closed`, and nothing is written.
    let description = book.seal_text(cx, "late February rent").unwrap();
    let mut late = request(description, february_day, b"genesis-late", 150_000, 150_000);
    late.capability = Capability::embedded(principal, &["post", "post_closed"]).unwrap();
    let refusal = book
        .post(cx, late)
        .await
        .unwrap()
        .expect_err("GEN-10: an Original posted into a Closed period");
    assert_eq!(
        (refusal.code, refusal.exit),
        ("FA-REF-010", fa_journal::exit::SAFETY),
        "GEN-10: {refusal:?}"
    );
    assert!(
        refusal.cite.contains("Original") && refusal.cite.contains("Closed"),
        "GEN-10: {}",
        refusal.cite
    );
    assert_eq!(book.head(cx).unwrap(), head, "GEN-10 wrote");
    // GEN-04: the derived legs exist and equal the payload.
    let projections = book.verify_projections(cx, None).unwrap();
    assert!(projections.is_green(), "GEN-04: {projections:?}");
    assert_eq!(projections.legs_checked, 4, "GEN-04: {projections:?}");
    // GEN-05: the register maintainer advances and balance = fold.
    let maintainer = maintenance_capability(principal);
    book.advance_registers(cx, principal, &maintainer, &february)
        .await
        .unwrap()
        .unwrap();
    let fold = book
        .advance_registers(cx, principal, &maintainer, &march)
        .await
        .unwrap()
        .unwrap()
        .fold;
    assert_rent_cells(&fold, book_id, usd, false);
    assert_eq!(fold, book.fold_period(cx, &march).unwrap(), "GEN-05");
    // GEN-07: the certified trial balance.
    let certified = book
        .certify_trial_balance(
            cx,
            crate::TrialBalanceSelection::Periods(vec![february.clone(), march.clone()]),
            None,
        )
        .unwrap()
        .unwrap();
    assert!(
        certified.report.is_balanced(),
        "GEN-07: {:?}",
        certified.report
    );
    // GEN-08: `verify registers` is green.
    for code in [&february, &march] {
        assert!(
            book.verify_registers(cx, code).unwrap().is_green(),
            "GEN-08: {code}"
        );
    }
    GenesisBeforeCrash {
        rent,
        rent_ref: posted.entry_ref(),
        march,
        fold,
        certified,
    }
}

/// The Genesis slice's GEN-06 recovery and GEN-11 on the reopened book:
/// the entry is whole, its retry is recorded once, registers and
/// projections verify, and the trial balance's certificate replays to the
/// same bytes.
async fn genesis_after_reopen<V: Vfs + Clone>(
    cx: &PurposeContexts,
    vfs: V,
    dir: &Path,
    seed: u64,
    before: GenesisBeforeCrash,
) -> GenesisOutcome {
    let mut book = AsyncBook::open_with_vfs(
        cx,
        vfs,
        dir,
        BookKeys::for_development(GENESIS_KEYS),
        Entropy::deterministic(seed),
    )
    .await
    .expect("GEN-06: reopen after the crash");
    let (entry, _) = book
        .read_entry(cx, before.rent_ref.vid)
        .unwrap()
        .expect("GEN-06: the committed entry survived");
    assert_eq!(entry.entry_digest, before.rent_ref.entry_digest, "GEN-06");
    assert_eq!(
        book.fold_period(cx, &before.march).unwrap(),
        before.fold,
        "GEN-06"
    );
    let head = book.head(cx).unwrap();
    let retried = book.post(cx, before.rent).await.unwrap().unwrap();
    assert!(
        matches!(retried, Posted::AlreadyRecorded { .. }),
        "GEN-06: {retried:?}"
    );
    assert_eq!(book.head(cx).unwrap(), head, "the idempotent retry wrote");
    assert!(
        book.verify_registers(cx, &before.march).unwrap().is_green(),
        "GEN-08 after the reopen"
    );
    assert!(
        book.verify_projections(cx, None).unwrap().is_green(),
        "GEN-04 after the reopen"
    );
    // GEN-11: the certificate replays to the trial balance's bytes.
    let replayed = book
        .replay_trial_balance(cx, &before.certified.certificate)
        .unwrap()
        .unwrap();
    let bytes = replayed.canonical_bytes().unwrap();
    assert_eq!(
        bytes,
        before.certified.report.canonical_bytes().unwrap(),
        "GEN-11"
    );
    GenesisOutcome {
        head,
        tb_blake3: fa_model::domain_digest(b"fa:lab-genesis:trial-balance:v1", &[&bytes]),
        certificate_blake3: fa_model::domain_digest(
            b"fa:lab-genesis:certificate:v1",
            &[&before.certified.certificate.canonical_bytes().unwrap()],
        ),
        fold_digest: before.fold.fold_digest,
    }
}

/// One Genesis run under the lab runtime over a fault VFS: seeded sync
/// latency, and a crash that loses every directory entry no sync fenced.
/// Returns its outcome and its trace fingerprint.
fn genesis_under_lab(seed: u64) -> (GenesisOutcome, u64) {
    let (outcome, trace) = lab_outcome_and_trace(seed, move |root| async move {
        let cx = PurposeContexts::narrow_runtime_root(&root);
        let backing = cx.commit().with_restriction(MemVfs::new).unwrap();
        let vfs = FaultVfs::with_clock(
            backing,
            FaultPlan {
                seed,
                latency: Trigger::PerMille(500),
                latency_micros: 1 + seed % 7,
                dirent_loss: Trigger::Always,
                ..FaultPlan::faultless()
            },
            root,
        );
        let dir = Path::new("./genesis-book");
        let before = genesis_until_crash(&cx, vfs.clone(), dir, seed).await;
        cx.commit()
            .with_restriction_async(vfs.crash())
            .await
            .unwrap();
        genesis_after_reopen(&cx, vfs, dir, seed, before).await
    });
    (
        outcome.expect("join lab task").expect("task finished"),
        trace,
    )
}

/// The same Genesis run live: the production runtime over the host
/// filesystem, in a fresh temporary directory. A live run cannot lose
/// power, so its crash is a process restart: the handle is dropped and the
/// book reopens from disk.
fn genesis_live(seed: u64) -> GenesisOutcome {
    let runtime = RuntimeBuilder::new().build().unwrap();
    let root = runtime.request_cx_with_budget(Budget::INFINITE);
    let cx = PurposeContexts::narrow_runtime_root(&root);
    let suffix = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "fa-genesis-live-{}-{seed}-{suffix}",
        std::process::id()
    ));
    let before = runtime.block_on(genesis_until_crash(&cx, UnixVfs::new(), &dir, seed));
    let outcome = runtime.block_on(genesis_after_reopen(
        &cx,
        UnixVfs::new(),
        &dir,
        seed,
        before,
    ));
    std::fs::remove_dir_all(&dir).unwrap();
    outcome
}

/// Body for pinned `book::tests::genesis_slice_is_green_under_lab_and_live_as_fa_art_lab_04`.
pub(super) fn run_genesis_slice_is_green_under_lab_and_live_as_fa_art_lab_04() {
    use fa_registry::evidence_artifacts::LabCampaignWitness;
    use std::collections::BTreeSet;

    let mut runs = Vec::new();
    let mut traces = BTreeSet::new();
    for seed in 1..=32 {
        let (outcome, trace) = genesis_under_lab(seed);
        if seed == 1 {
            assert_eq!(
                genesis_under_lab(seed),
                (outcome.clone(), trace),
                "a rerun lab seed must be the same run"
            );
        }
        traces.insert(trace);
        runs.push(("lab", seed, outcome));
    }
    for seed in 1..=4 {
        let live = genesis_live(seed);
        let lab = runs
            .iter()
            .find(|(mode, s, _)| *mode == "lab" && *s == seed)
            .map(|(_, _, outcome)| outcome.clone())
            .expect("the lab ran this seed");
        assert_eq!(live, lab, "seed {seed}: live and lab disagree");
        runs.push(("live", seed, live));
    }

    let hex = |bytes: &[u8]| bytes.iter().map(|b| format!("{b:02x}")).collect::<String>();
    let mut seeds = b"fa:lab-seeds:genesis-lab-and-live:v1".to_vec();
    seeds.extend_from_slice(&u32::try_from(runs.len()).unwrap().to_le_bytes());
    for (mode, seed, _) in &runs {
        seeds.push(u8::try_from(mode.len()).unwrap());
        seeds.extend_from_slice(mode.as_bytes());
        seeds.extend_from_slice(&seed.to_le_bytes());
    }
    assert_lab_witness(
        "FA-ART-LAB-04",
        LabCampaignWitness {
            seed_manifest_sha256: hex(&fa_docket::intake::sha256(&seeds)),
            schedule_count: u64::try_from(runs.len()).unwrap(),
            explored_interleavings: u64::try_from(traces.len()).unwrap(),
            certificate_hashes_blake3: runs
                .iter()
                .map(|(mode, seed, outcome)| {
                    hex(&fa_model::domain_digest(
                        b"fa:lab-witness:genesis-lab-and-live:v1",
                        &[
                            mode.as_bytes(),
                            &seed.to_le_bytes(),
                            &outcome.head.0.to_le_bytes(),
                            &outcome.tb_blake3,
                            &outcome.certificate_blake3,
                            &outcome.fold_digest,
                        ],
                    ))
                })
                .collect(),
        },
    );
}

/// Crash-point matrix for durable refusal `IntentOutcome` publication (plan §5.9,
/// FA-INV-09.intent-outcome, bead fa-nl7, scoreboard G1-04): an authorized
/// unbalanced posting (`FA-REF-001`, classified `durable_outcome = true`)
/// crashes at each of the substrate's seven commit crash points, loses every
/// unsynced byte, and reopens. The `IntentOutcome` vertex is whole or absent
/// with zero `Entry` vertices created; identical retry returns the recorded
/// refusal without advancing the head; differing content on the same key
/// conflicts (`FA-REF-032`) without overwriting the refusal; and a non-durable
/// unauthorized refusal (`FA-REF-011`) never writes an outcome.
fn durable_refusal_crash_matrix() -> Vec<CrashObservation> {
    use fa_journal::refusal::{code, exit};
    use fgdb::CrashPoint;

    let mut runs = Vec::new();
    for (case, (point, expected)) in (0u8..).zip(commit_crash_cases()) {
        let seed = 1_100 + u64::from(case);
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
            let before = journal_entries(&book, &cx);

            let mut unbalanced = request.clone();
            unbalanced.proposal.idempotency_key = b"crash-durable-refusal".to_vec();
            unbalanced.proposal.legs[1].amount = Amount::new(usd, 119_900);
            unbalanced.proposal.unit_totals =
                EntryPayload::fold_unit_totals(&unbalanced.proposal.legs).unwrap();
            let expected_ovid = fa_model::intent_outcome_vid(
                book_id,
                &unbalanced.proposal.principal_ref.0.to_le_bytes(),
                &unbalanced.proposal.idempotency_key,
            );

            let outcome = fa_journal::post_recording_refusal_with_crash(
                &mut book.db,
                &cx,
                &context,
                unbalanced.clone(),
                point,
            )
            .await;
            let acknowledged = match &outcome {
                Ok(Ok(fa_journal::PostOutcome::Refused {
                    refusal,
                    outcome: vid,
                    recorded_at,
                    already_recorded,
                })) => {
                    assert!(!already_recorded, "{point:?}");
                    assert_eq!(*vid, expected_ovid, "{point:?}");
                    assert_eq!(
                        (refusal.code, refusal.exit),
                        (code::UNBALANCED, exit::REFUSAL)
                    );
                    Some(*recorded_at)
                }
                Ok(Ok(fa_journal::PostOutcome::Committed(_))) => {
                    panic!("{point:?}: unbalanced request must never commit")
                }
                _ => None,
            };
            let published = acknowledged.is_some();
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
            .unwrap_or_else(|e| panic!("{point:?}: reopen after crash: {e:?}"));
            let after = journal_entries(&book, &cx);
            assert_eq!(
                after, before,
                "{point:?}: durable refusal must add zero entries"
            );
            let retained =
                fa_journal::read_durable_refusal(&book.db, &cx.query(), expected_ovid).unwrap();
            let kept = retained.is_some();
            if published {
                assert!(kept, "{point:?}: completed refusal publication was lost");
            } else if let Some(expected) = expected {
                assert_eq!(kept, expected, "{point:?}");
            }
            if let Some((stored, stored_at)) = &retained {
                assert_eq!(stored.refusal_code, code::UNBALANCED, "{point:?}");
                assert_eq!(stored.exit, exit::REFUSAL, "{point:?}");
                if let Some(ack_at) = acknowledged {
                    assert_eq!(*stored_at, ack_at, "{point:?}");
                }
            }
            assert_journal_verifies(&book, &cx, point);

            // Identical retry records the durable refusal if lost, or returns it
            // idempotently without writing if kept.
            let before_retry = book.head(&cx).unwrap();
            let retried =
                fa_journal::post_recording_refusal(&mut book.db, &cx, &context, unbalanced.clone())
                    .await
                    .unwrap()
                    .unwrap();
            let first_seq = match retried {
                fa_journal::PostOutcome::Refused {
                    refusal,
                    outcome: vid,
                    recorded_at,
                    already_recorded,
                } => {
                    assert_eq!(already_recorded, kept, "{point:?}");
                    assert_eq!(vid, expected_ovid, "{point:?}");
                    assert_eq!(
                        (refusal.code, refusal.exit),
                        (code::UNBALANCED, exit::REFUSAL)
                    );
                    if kept {
                        assert_eq!(
                            book.head(&cx).unwrap(),
                            before_retry,
                            "{point:?}: retry wrote"
                        );
                    }
                    recorded_at
                }
                other => panic!("{point:?}: expected Refused, got {other:?}"),
            };
            let settled_head = book.head(&cx).unwrap();

            // A second identical retry never advances the frontier.
            let again =
                fa_journal::post_recording_refusal(&mut book.db, &cx, &context, unbalanced.clone())
                    .await
                    .unwrap()
                    .unwrap();
            assert!(
                matches!(
                    again,
                    fa_journal::PostOutcome::Refused {
                        recorded_at,
                        already_recorded: true,
                        ..
                    } if recorded_at == first_seq
                ),
                "{point:?}: {again:?}"
            );
            assert_eq!(book.head(&cx).unwrap(), settled_head, "{point:?}");

            // Differing (even balanced!) content on the refused key conflicts (FA-REF-032).
            let mut differing = request.clone();
            differing.proposal.idempotency_key = b"crash-durable-refusal".to_vec();
            let conflict =
                fa_journal::post_recording_refusal(&mut book.db, &cx, &context, differing)
                    .await
                    .unwrap()
                    .unwrap_err();
            assert_eq!(
                (conflict.code, conflict.exit),
                (code::IDEMPOTENCY_CONFLICT, exit::CONFLICT),
                "{point:?}: {conflict}"
            );
            assert_eq!(book.head(&cx).unwrap(), settled_head, "{point:?}");

            // Non-durable unauthorized failure never writes an IntentOutcome.
            let mut unauth = unbalanced;
            unauth.proposal.idempotency_key = b"crash-nondurable-unauth".to_vec();
            unauth.capability = Capability::embedded(VId(1), &["read"]).unwrap();
            let denied = fa_journal::post_recording_refusal(&mut book.db, &cx, &context, unauth)
                .await
                .unwrap()
                .unwrap_err();
            assert_eq!(
                (denied.code, denied.exit),
                (code::CAPABILITY, exit::SAFETY),
                "{point:?}: {denied}"
            );
            assert_eq!(book.head(&cx).unwrap(), settled_head, "{point:?}");

            let fold = book
                .advance_registers(&cx, VId(1), &maintenance_capability(VId(1)), &march)
                .await
                .unwrap()
                .unwrap()
                .fold;
            assert_eq!(fold.entries, 0, "{point:?}");
            assert!(
                book.verify_registers(&cx, &march).unwrap().is_green(),
                "{point:?}"
            );
            assert_journal_verifies(&book, &cx, point);

            CrashObservation {
                barrier: "durable_refusal",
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

/// fa-nl7, scoreboard G1-04 ("idempotency and batches under crash"): single
/// posts, 3-member atomic batches, and durable refusal outcomes each crash at
/// every substrate commit crash point, lose unsynced bytes, and recover with
/// exact idempotency retry, conflict exclusion, and zero-write non-durable
/// refusals. Recomputes and verifies `FA-ART-LAB-05`.
#[test]
fn idempotency_and_batches_under_crash_as_fa_art_lab_05() {
    let runs: Vec<CrashObservation> = [
        crash_matrix::post_crash_matrix(),
        batch_crash_matrix(),
        durable_refusal_crash_matrix(),
    ]
    .into_iter()
    .flatten()
    .collect();
    assert_lab_campaign(
        "FA-ART-LAB-05",
        b"fa:lab-seeds:idempotency-batches-crash:v1",
        b"fa:lab-witness:idempotency-batches-crash:v1",
        &runs,
        &["batch", "durable_refusal", "post"],
    );
}
