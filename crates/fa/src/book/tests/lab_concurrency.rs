//! Lab concurrency, witness conflict, capability expiry/revocation, timing, and cancellation tests.

use super::*;

fn drive_prepared_lab(runtime: &mut LabRuntime) {
    let advanced = runtime.run_with_auto_advance();
    assert!(
        matches!(advanced.termination, AutoAdvanceTermination::Quiescent),
        "prepared transaction lab must finish: {advanced:?}"
    );
    let report = runtime.report();
    assert!(report.lab_test_passed(), "prepared lab oracles: {report:?}");
}

/// One explored schedule of [`prepared_post_close_race`]: its seed, which
/// side won, and the book it left (the head after the serial follow-ups and
/// the March fold's digest).
struct RaceObservation {
    seed: u64,
    post_won: bool,
    head: CommitSeq,
    fold_digest: [u8; 32],
}

/// Both original transactions survive the rendezvous. Only the database
/// handle is serialized; neither witness set is refreshed before commit.
fn prepared_post_close_race(runtime: &mut LabRuntime) -> RaceObservation {
    use asupersync::sync::{Barrier, Mutex, OwnedMutexGuard};
    use std::sync::Arc;

    let seed = runtime.config().seed;
    let region = runtime.state.create_root_region(Budget::INFINITE);
    let (setup, mut setup_handle) = runtime
        .state
        .create_task(region, Budget::INFINITE, async move {
            let root = Cx::current().unwrap();
            let fixture = prepared_fixture(&root, seed).await;
            let cx = PurposeContexts::narrow_runtime_root(&root);
            let basis = fixture.book.head(&cx).unwrap();
            let entries = journal_entries(&fixture.book, &cx).len();
            (fixture, basis, entries)
        })
        .unwrap();
    runtime.scheduler.lock().schedule(setup, 0);
    drive_prepared_lab(runtime);
    let (fixture, basis, entries) = setup_handle.try_join().unwrap().unwrap();
    let PreparedFixture {
        book,
        vfs,
        request,
        march,
        usd,
        ..
    } = fixture;
    let store_path = book.db.path().to_path_buf();
    let race_events_start = vfs.events().len();
    let shared = Arc::new(Mutex::new(book));
    let barrier = Arc::new(Barrier::new(2));
    let post_book = Arc::clone(&shared);
    let post_barrier = Arc::clone(&barrier);
    let retry = request.clone();
    let (post_task, mut post_handle) = runtime
        .state
        .create_task(region, Budget::INFINITE, async move {
            let root = Cx::current().unwrap();
            let cx = PurposeContexts::narrow_runtime_root(&root);
            let prepared = {
                let mut book = post_book.lock(&root).await.unwrap();
                prepare_fixture_post(&mut book, &cx, request)
            };
            let basis = prepared.basis();
            post_barrier.wait(&root).await.unwrap();
            asupersync::runtime::yield_now().await;
            let outcome = {
                let mut book = OwnedMutexGuard::lock(post_book, &root).await.unwrap();
                prepared.commit(&mut book.db, &cx).await.unwrap()
            };
            (basis, outcome)
        })
        .unwrap();
    let close_book = Arc::clone(&shared);
    let close_period = march.clone();
    let (close_task, mut close_handle) = runtime
        .state
        .create_task(region, Budget::INFINITE, async move {
            let root = Cx::current().unwrap();
            let cx = PurposeContexts::narrow_runtime_root(&root);
            let prepared = {
                let mut book = close_book.lock(&root).await.unwrap();
                prepare_fixture_transition(
                    &mut book,
                    &cx,
                    &close_period,
                    PeriodTransition::SoftClose,
                    &Capability::embedded(VId(1), &["close"]).unwrap(),
                )
            };
            let basis = prepared.basis();
            barrier.wait(&root).await.unwrap();
            asupersync::runtime::yield_now().await;
            let outcome = {
                let mut book = OwnedMutexGuard::lock(close_book, &root).await.unwrap();
                prepared.commit(&mut book.db, &cx).await.unwrap()
            };
            (basis, outcome)
        })
        .unwrap();
    {
        let mut scheduler = runtime.scheduler.lock();
        scheduler.schedule(post_task, 0);
        scheduler.schedule(close_task, 0);
    }
    drive_prepared_lab(runtime);
    assert!(vfs.events()[race_events_start..].iter().any(|event| {
        matches!(event.kind, FaultKind::Latency { .. }) && event.path.starts_with(&store_path)
    }));
    let (post_basis, post) = post_handle.try_join().unwrap().unwrap();
    let (close_basis, close) = close_handle.try_join().unwrap().unwrap();
    assert_eq!((post_basis, close_basis), (basis, basis));
    let post_won = match (&post, &close) {
        (Ok(Posted::Committed { recorded_at, .. }), Err(refusal)) => {
            assert_eq!(*recorded_at, CommitSeq(basis.0 + 1));
            assert_eq!((refusal.code, refusal.exit), ("FA-REF-030", 6));
            Some(true)
        }
        (Err(refusal), Ok(closed)) => {
            assert_eq!(closed.recorded_at, CommitSeq(basis.0 + 1));
            // The soft close moved March under the post (plan §7.3).
            assert_eq!((refusal.code, refusal.exit), ("FA-REF-186", 6));
            assert!(
                refusal.message.contains("was Open") && refusal.message.contains("now SoftClosed"),
                "{refusal}"
            );
            Some(false)
        }
        _ => None,
    };
    assert!(
        post_won.is_some(),
        "seed {seed}: expected one commit and one witness conflict: {:?}",
        (&post, &close)
    );
    let post_won = post_won.expect("the asserted outcome identifies one winner");
    let (verify, mut verify_handle) = runtime
        .state
        .create_task(region, Budget::INFINITE, async move {
            let root = Cx::current().unwrap();
            let cx = PurposeContexts::narrow_runtime_root(&root);
            let mut book = OwnedMutexGuard::lock(shared, &root).await.unwrap();
            assert_eq!(book.head(&cx).unwrap(), CommitSeq(basis.0 + 1));
            assert_eq!(journal_entries(&book, &cx).len(), entries + 1);
            let proposed_vid = fa_model::entry_vid(
                retry.proposal.book_id,
                &retry.proposal.principal_ref.0.to_le_bytes(),
                &retry.proposal.idempotency_key,
            );
            let stored = book.read_entry(&cx, proposed_vid).unwrap();
            assert_eq!(stored.is_some(), post_won);
            if let Some((entry, at)) = stored {
                assert_eq!(entry.proposal, retry.proposal);
                assert_eq!(at, CommitSeq(basis.0 + 1));
            }
            if post_won {
                let before = book.head(&cx).unwrap();
                assert!(matches!(
                    book.post(&cx, retry).await.unwrap().unwrap(),
                    Posted::AlreadyRecorded { .. }
                ));
                assert_eq!(book.head(&cx).unwrap(), before);
                // A new close after the posting is a legal serial history.
                let fresh = prepare_fixture_transition(
                    &mut book,
                    &cx,
                    &march,
                    PeriodTransition::SoftClose,
                    &Capability::embedded(VId(1), &["close"]).unwrap(),
                );
                fresh.commit(&mut book.db, &cx).await.unwrap().unwrap();
                assert_eq!(journal_entries(&book, &cx).len(), entries + 2);
            }
            assert_eq!(
                book.periods(&cx)
                    .unwrap()
                    .iter()
                    .find(|p| p.code == march)
                    .unwrap()
                    .state,
                fa_time::PeriodState::SoftClosed,
            );
            let fold = book
                .advance_registers(&cx, VId(1), &maintenance_capability(VId(1)), &march)
                .await
                .unwrap()
                .unwrap()
                .fold;
            if post_won {
                assert_rent_cells(&fold, book.context().book_id, usd, false);
                assert_eq!(fold.watermark, Some(CommitSeq(basis.0 + 1)));
            } else {
                assert_eq!(fold.entries, 0);
                assert!(fold.cells.is_empty() && fold.pending.is_empty());
                assert_eq!(fold.watermark, None);
            }
            assert_eq!(fold, book.fold_period(&cx, &march).unwrap());
            assert!(book.verify_registers(&cx, &march).unwrap().is_green());
            let head = book.head(&cx).unwrap();
            let scratch_path = cx
                .commit()
                .with_restriction_async(vfs.canonicalize(Path::new(".")))
                .await
                .unwrap()
                .join("race-replay");
            let scratch_db = Database::create_with_vfs(
                &cx.commit(),
                vfs.clone(),
                scratch_path.clone(),
                BookKeys::for_development(0x6a).inner,
            )
            .await
            .unwrap();
            let replay_events_start = vfs.events().len();
            let replay_reader = Capability::embedded(VId(1), &["read"]).unwrap();
            let (scratch, map) = book
                .replay_into(
                    &cx,
                    &replay_reader,
                    scratch_db,
                    &BookKeys::for_development(0x6a),
                    None,
                    Entropy::deterministic(seed + 100),
                )
                .await
                .unwrap()
                .unwrap();
            let verified = book
                .verify_replay(&cx, &replay_reader, &scratch, &map)
                .unwrap()
                .unwrap();
            assert!(!map.pairs.is_empty());
            assert_eq!(verified.pairs_checked, map.pairs.len());
            let replayed = scratch.fold_period(&cx, &march).unwrap();
            assert_eq!(replayed.cells, fold.cells);
            assert_eq!(replayed.pending, fold.pending);
            assert_eq!(replayed.entries, fold.entries);
            let source_entries = journal_entries(&book, &cx);
            let replay_entries = journal_entries(&scratch, &cx);
            assert_eq!(replay_entries.len(), source_entries.len());
            for ((source_vid, source, source_at), (replay_vid, replay, replay_at)) in
                source_entries.iter().zip(&replay_entries)
            {
                assert_eq!(replay_vid, source_vid);
                assert_eq!(replay, source);
                assert_eq!(
                    *replay_at,
                    map.pairs
                        .iter()
                        .find(|pair| pair.source_seq == *source_at)
                        .expect("every replayed entry has a mapped creating commit")
                        .scratch_seq,
                );
            }
            assert_eq!(
                replayed.watermark,
                fold.watermark.map(|at| {
                    map.pairs
                        .iter()
                        .find(|pair| pair.source_seq == at)
                        .expect("the contributing commit must be replayed")
                        .scratch_seq
                })
            );
            assert_eq!(book.head(&cx).unwrap(), head);
            let events = vfs.events();
            assert!(events[replay_events_start..].iter().any(|e| {
                matches!(e.kind, FaultKind::Latency { .. }) && e.path.starts_with(&scratch_path)
            }));
            (head, fold.fold_digest)
        })
        .unwrap();
    runtime.scheduler.lock().schedule(verify, 0);
    drive_prepared_lab(runtime);
    let (head, fold_digest) = verify_handle.try_join().unwrap().unwrap();
    RaceObservation {
        seed,
        post_won,
        head,
        fold_digest,
    }
}

#[test]
fn prepared_post_and_close_preserve_witnesses_under_16_lab_schedules() {
    use asupersync::lab::{ExplorerConfig, ScheduleExplorer};
    use std::cell::RefCell;

    // A bounded seed sweep, not exhaustive DPOR. Coverage is observed
    // from real commit outcomes, not inferred from the number of runs.
    let winners = RefCell::new(std::collections::BTreeSet::new());
    let mut explorer = ScheduleExplorer::new(
        ExplorerConfig::new(0, 16)
            .worker_count(2)
            .max_steps(100_000),
    );
    let report = explorer.explore(|runtime| {
        winners
            .borrow_mut()
            .insert(prepared_post_close_race(runtime).post_won);
    });
    assert!(!report.has_violations(), "{report:?}");
    assert_eq!(report.total_runs, 16);
    assert_eq!(
        winners.into_inner(),
        std::collections::BTreeSet::from([false, true])
    );
}

/// Body for pinned `book::tests::prepared_post_and_close_preserve_witnesses_under_dpor_guided_exploration`.
pub(super) fn run_prepared_post_and_close_preserve_witnesses_under_dpor_guided_exploration() {
    use asupersync::lab::{DporExplorer, ExplorerConfig};
    use fa_registry::evidence_artifacts::{ArtifactWitness, EvidenceArtifacts, LabCampaignWitness};
    use std::cell::RefCell;

    let observations = RefCell::new(Vec::new());
    let mut explorer = DporExplorer::new(
        ExplorerConfig::new(0, 32)
            .worker_count(2)
            .max_steps(100_000),
    );
    let report = explorer.explore(|runtime| {
        observations
            .borrow_mut()
            .push(prepared_post_close_race(runtime));
    });
    let coverage = explorer.dpor_coverage();
    assert!(!report.has_violations(), "{report:?}");
    assert!(coverage.total_races > 0, "{coverage:?}");
    let observations = observations.into_inner();
    assert_eq!(
        observations
            .iter()
            .map(|o| o.post_won)
            .collect::<std::collections::BTreeSet<_>>(),
        std::collections::BTreeSet::from([false, true]),
        "runs {} classes {}",
        report.total_runs,
        report.unique_classes
    );

    let hex = |bytes: &[u8]| bytes.iter().map(|b| format!("{b:02x}")).collect::<String>();
    let mut seeds = b"fa:lab-seeds:post-vs-close:v1".to_vec();
    seeds.extend_from_slice(&u32::try_from(observations.len()).unwrap().to_le_bytes());
    for o in &observations {
        seeds.extend_from_slice(&o.seed.to_le_bytes());
    }
    let witness = LabCampaignWitness {
        seed_manifest_sha256: hex(&fa_docket::intake::sha256(&seeds)),
        schedule_count: u64::try_from(report.total_runs).unwrap(),
        explored_interleavings: u64::try_from(report.unique_classes).unwrap(),
        certificate_hashes_blake3: observations
            .iter()
            .map(|o| {
                hex(&fa_model::domain_digest(
                    b"fa:lab-witness:post-vs-close:v1",
                    &[
                        &o.seed.to_le_bytes(),
                        &[u8::from(o.post_won)],
                        &o.head.0.to_le_bytes(),
                        &o.fold_digest,
                    ],
                ))
            })
            .collect(),
    };
    println!(
        "FA-ART-LAB-01 witness:\nseed_manifest_sha256 = \"{}\"\nschedule_count = {}\nexplored_interleavings = {}\ncertificate_hashes_blake3 = [{}]",
        witness.seed_manifest_sha256,
        witness.schedule_count,
        witness.explored_interleavings,
        witness
            .certificate_hashes_blake3
            .iter()
            .map(|h| format!("\"{h}\""))
            .collect::<Vec<_>>()
            .join(", ")
    );
    let ledger = EvidenceArtifacts::embedded().expect("evidence_artifacts.toml");
    let row = ledger.get("FA-ART-LAB-01").expect("FA-ART-LAB-01 row");
    assert_eq!(
        row.witness,
        ArtifactWitness::LabCampaign(witness),
        "FA-ART-LAB-01 is not what this exploration observed"
    );
}

async fn unrelated_document(book: &mut LabBook, cx: &PurposeContexts) {
    book.add_document(
        cx,
        &fa_journal::Document {
            book_id: book.context().book_id,
            kind: 1,
            mime: "text/plain".into(),
            grade: 3,
            retrieved_by: VId(1),
            bytes: b"A different invoice, unrelated to the prepared transaction".to_vec(),
        },
    )
    .await
    .unwrap()
    .unwrap();
}

#[test]
fn prepared_post_rechecks_its_capability_expiry_without_rejecting_unrelated_commits() {
    for expires_in in [1, 3] {
        under_lab(61 + expires_in, move |root| async move {
            let cx = PurposeContexts::narrow_runtime_root(&root);
            let mut fixture = prepared_fixture(&root, 61 + expires_in).await;
            let basis = fixture.book.head(&cx).unwrap();
            fixture.request.capability = fixture
                .request
                .capability
                .expiring_at(CommitSeq(basis.0 + expires_in));
            let prepared = prepare_fixture_post(&mut fixture.book, &cx, fixture.request);
            assert_eq!(prepared.basis(), basis);
            unrelated_document(&mut fixture.book, &cx).await;
            let before = fixture.book.head(&cx).unwrap();
            assert_eq!(before, CommitSeq(basis.0 + 1));
            let entries = journal_entries(&fixture.book, &cx);
            let result = prepared.commit(&mut fixture.book.db, &cx).await.unwrap();
            if expires_in == 1 {
                let refusal = result.unwrap_err();
                assert_eq!((refusal.code, refusal.exit), ("FA-REF-014", 7));
                assert_eq!(fixture.book.head(&cx).unwrap(), before);
                assert_eq!(journal_entries(&fixture.book, &cx), entries);
                assert!(
                    fixture
                        .book
                        .fold_period(&cx, &fixture.march)
                        .unwrap()
                        .cells
                        .is_empty()
                );
            } else {
                assert_eq!(result.unwrap().recorded_at(), CommitSeq(before.0 + 1));
                assert_eq!(journal_entries(&fixture.book, &cx).len(), entries.len() + 1);
                let fold = fixture
                    .book
                    .advance_registers(&cx, VId(1), &maintenance_capability(VId(1)), &fixture.march)
                    .await
                    .unwrap()
                    .unwrap()
                    .fold;
                assert_rent_cells(&fold, fixture.book.context().book_id, fixture.usd, false);
                assert!(
                    fixture
                        .book
                        .verify_registers(&cx, &fixture.march)
                        .unwrap()
                        .is_green()
                );
            }
        });
    }
}

#[test]
fn prepared_post_checks_capacity_against_intervening_financial_publications() {
    under_lab(65, |root| async move {
        let cx = PurposeContexts::narrow_runtime_root(&root);
        let mut fixture = prepared_fixture(&root, 65).await;
        let mut intervening = fixture.request.clone();
        intervening.proposal.idempotency_key = b"intervening-capacity-consumer".to_vec();
        for leg in &mut intervening.proposal.legs {
            leg.amount.mantissa = i128::MAX - 100_000;
        }
        intervening.proposal.unit_totals =
            EntryPayload::fold_unit_totals(&intervening.proposal.legs).unwrap();
        let prepared = prepare_fixture_post(&mut fixture.book, &cx, fixture.request);
        fixture.book.post(&cx, intervening).await.unwrap().unwrap();
        let head = fixture.book.head(&cx).unwrap();
        let rows = fixture.book.db.vertices().unwrap();
        let refusal = prepared
            .commit(&mut fixture.book.db, &cx)
            .await
            .unwrap()
            .unwrap_err();
        assert_eq!((refusal.code, refusal.exit), ("FA-REF-030", 6));
        assert!(
            refusal
                .message
                .contains(&format!("guarded prefix {}", head.0))
        );
        assert_eq!(fixture.book.head(&cx).unwrap(), head);
        assert_eq!(fixture.book.db.vertices().unwrap(), rows);
        let fold = fixture.book.fold_period(&cx, &fixture.march).unwrap();
        assert_eq!(fold.entries, 1);
        assert!(
            fold.cells
                .iter()
                .all(|cell| { cell.debits.max(cell.credits) == i128::MAX - 100_000 })
        );
    });
}

#[test]
fn prepared_transition_rechecks_its_capability_expiry_without_rejecting_unrelated_commits() {
    for expires_in in [1, 3] {
        under_lab(71 + expires_in, move |root| async move {
            let cx = PurposeContexts::narrow_runtime_root(&root);
            let mut fixture = prepared_fixture(&root, 71 + expires_in).await;
            let basis = fixture.book.head(&cx).unwrap();
            let capability = Capability::embedded(VId(1), &["close"])
                .unwrap()
                .expiring_at(CommitSeq(basis.0 + expires_in));
            let prepared = prepare_fixture_transition(
                &mut fixture.book,
                &cx,
                &fixture.march,
                PeriodTransition::SoftClose,
                &capability,
            );
            assert_eq!(prepared.basis(), basis);
            unrelated_document(&mut fixture.book, &cx).await;
            let before = fixture.book.head(&cx).unwrap();
            assert_eq!(before, CommitSeq(basis.0 + 1));
            let entries = journal_entries(&fixture.book, &cx);
            let result = prepared.commit(&mut fixture.book.db, &cx).await.unwrap();
            let expected_state = if expires_in == 1 {
                let refusal = result.unwrap_err();
                assert_eq!((refusal.code, refusal.exit), ("FA-REF-014", 7));
                assert_eq!(fixture.book.head(&cx).unwrap(), before);
                assert_eq!(journal_entries(&fixture.book, &cx), entries);
                fa_time::PeriodState::Open
            } else {
                assert_eq!(result.unwrap().recorded_at, CommitSeq(before.0 + 1));
                assert_eq!(journal_entries(&fixture.book, &cx).len(), entries.len() + 1);
                fa_time::PeriodState::SoftClosed
            };
            assert_eq!(
                fixture
                    .book
                    .periods(&cx)
                    .unwrap()
                    .iter()
                    .find(|p| p.code == fixture.march)
                    .unwrap()
                    .state,
                expected_state
            );
        });
    }
}

#[test]
fn prepared_post_and_transition_conflict_when_their_acting_capability_is_revoked() {
    under_lab(81, |root| async move {
        let cx = PurposeContexts::narrow_runtime_root(&root);
        let mut fixture = prepared_fixture(&root, 81).await;
        let capability = Capability::embedded(VId(1), &["post", "close"]).unwrap();
        fixture.request.capability = capability.clone();
        let request = fixture.request.clone();
        let basis = fixture.book.head(&cx).unwrap();
        let before_entries = journal_entries(&fixture.book, &cx);
        let post = prepare_fixture_post(&mut fixture.book, &cx, fixture.request);
        let transition = prepare_fixture_transition(
            &mut fixture.book,
            &cx,
            &fixture.march,
            PeriodTransition::SoftClose,
            &capability,
        );
        assert_eq!((post.basis(), transition.basis()), (basis, basis));
        let context = fixture.book.context().clone();
        let revocation = fa_journal::RevocationRequest {
            capability: Capability::embedded(VId(2), &["issue_capability"]).unwrap(),
            revoked: capability.commitment().unwrap(),
            effective_date: DateDay::from_ymd(2026, 3, 15).unwrap(),
            idempotency_key: b"revoke-prepared-actor".to_vec(),
            description: fixture
                .book
                .seal_text(&cx, "revoke prepared actor")
                .unwrap(),
        };
        let revoked =
            fa_journal::revoke_capability(&mut fixture.book.db, &cx, &context, revocation)
                .await
                .unwrap()
                .unwrap();
        assert!(!revoked.already_recorded);
        assert_eq!(revoked.recorded_at, CommitSeq(basis.0 + 1));
        let after_revocation = journal_entries(&fixture.book, &cx);
        assert_eq!(after_revocation.len(), before_entries.len() + 1);
        assert!(after_revocation.iter().any(|(vid, entry, at)| {
            *vid == revoked.control_entry
                && *at == revoked.recorded_at
                && entry.proposal.class == EntryClass::POLICY_CONTROL
        }));

        // Both preparations retain the original absent-revocation
        // witness. Neither may silently adopt authority from a new basis.
        let post_refusal = post
            .commit(&mut fixture.book.db, &cx)
            .await
            .unwrap()
            .unwrap_err();
        assert_eq!((post_refusal.code, post_refusal.exit), ("FA-REF-030", 6));
        assert_eq!(fixture.book.head(&cx).unwrap(), revoked.recorded_at);
        assert_eq!(journal_entries(&fixture.book, &cx), after_revocation);
        let transition_refusal = transition
            .commit(&mut fixture.book.db, &cx)
            .await
            .unwrap()
            .unwrap_err();
        assert_eq!(
            (transition_refusal.code, transition_refusal.exit),
            ("FA-REF-030", 6)
        );
        assert_eq!(fixture.book.head(&cx).unwrap(), revoked.recorded_at);
        assert_eq!(journal_entries(&fixture.book, &cx), after_revocation);

        // Fresh preparation observes the journaled revocation and names
        // that refusal, without appending either abandoned operation.
        let refusal = fa_journal::post::prepare_post(&mut fixture.book.db, &cx, &context, request)
            .unwrap()
            .unwrap_err();
        assert_eq!((refusal.code, refusal.exit), ("FA-REF-023", 7));
        assert_eq!(fixture.book.head(&cx).unwrap(), revoked.recorded_at);
        assert_eq!(journal_entries(&fixture.book, &cx), after_revocation);
        let description = fixture
            .book
            .seal_text(&cx, "fresh revoked transition")
            .unwrap();
        let refusal = fa_journal::period::prepare_transition(
            &mut fixture.book.db,
            &cx,
            &context,
            &fixture.march,
            PeriodTransition::SoftClose,
            VId(1),
            1,
            b"fresh-revoked-transition",
            description,
            &capability,
            &[],
        )
        .unwrap()
        .unwrap_err();
        assert_eq!((refusal.code, refusal.exit), ("FA-REF-023", 7));
        assert_eq!(fixture.book.head(&cx).unwrap(), revoked.recorded_at);
        assert_eq!(journal_entries(&fixture.book, &cx), after_revocation);
        assert_eq!(
            fixture
                .book
                .periods(&cx)
                .unwrap()
                .iter()
                .find(|p| p.code == fixture.march)
                .unwrap()
                .state,
            fa_time::PeriodState::Open
        );
        let fold = fixture.book.fold_period(&cx, &fixture.march).unwrap();
        assert_eq!(fold.entries, 0);
        assert!(fold.cells.is_empty() && fold.pending.is_empty());
    });
}

#[test]
fn prepared_open_conflicts_with_a_new_due_schedule_and_fresh_open_mints_once() {
    under_lab(83, |root| async move {
        let cx = PurposeContexts::narrow_runtime_root(&root);
        let mut fixture = prepared_fixture(&root, 83).await;
        let april_day = DateDay::from_ymd(2026, 4, 1).unwrap();
        let context = fixture.book.context().clone();
        let tick = fa_journal::TickRequest {
            observed_utc_ns: u64::try_from(april_day.0).unwrap() * 86_400_000_000_000,
            source: fa_journal::sweep::SOURCE_DAEMON_CLOCK,
            monotonic_ok: true,
            principal_ref: VId(1),
            capability: Capability::embedded(VId(1), &["witness"]).unwrap(),
            idempotency_key: b"april-tick".to_vec(),
            description: fixture.book.seal_text(&cx, "April begins").unwrap(),
        };
        fa_journal::record_tick(&mut fixture.book.db, &cx, &context, tick)
            .await
            .unwrap()
            .unwrap();
        // The fresh Open mints the due reversal, so the opener must also be
        // able to post it; a close-only Open is refused atomically.
        let capability = Capability::embedded(VId(1), &["close", "post"]).unwrap();
        let prepared = prepare_fixture_transition(
            &mut fixture.book,
            &cx,
            &fixture.april,
            PeriodTransition::Open,
            &capability,
        );
        let basis = prepared.basis();
        fixture.request.proposal.class = EntryClass::ADJUSTING;
        fixture.request.proposal =
            fa_journal::with_auto_reverse(fixture.request.proposal, april_day);
        let original = fixture
            .book
            .post(&cx, fixture.request)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(original.recorded_at(), CommitSeq(basis.0 + 1));
        let before = fixture.book.head(&cx).unwrap();
        let entries = journal_entries(&fixture.book, &cx);
        let refusal = prepared
            .commit(&mut fixture.book.db, &cx)
            .await
            .unwrap()
            .unwrap_err();
        assert_eq!((refusal.code, refusal.exit), ("FA-REF-030", 6));
        assert_eq!(fixture.book.head(&cx).unwrap(), before);
        assert_eq!(journal_entries(&fixture.book, &cx), entries);
        assert_eq!(
            fixture
                .book
                .periods(&cx)
                .unwrap()
                .iter()
                .find(|p| p.code == fixture.april)
                .unwrap()
                .state,
            fa_time::PeriodState::Future
        );
        // Opening the period also mints the due reversal. Close authority
        // alone must not authorize that posting or publish the transition.
        let description = fixture.book.seal_text(&cx, "close-only Open").unwrap();
        let refusal = fa_journal::period::prepare_transition(
            &mut fixture.book.db,
            &cx,
            &context,
            &fixture.april,
            PeriodTransition::Open,
            VId(1),
            1,
            b"close-only-open",
            description,
            &Capability::embedded(VId(1), &["close"]).unwrap(),
            &[],
        )
        .unwrap()
        .expect_err("a due reversal requires post authority");
        assert_eq!((refusal.code, refusal.exit), ("FA-REF-011", 7));
        assert_eq!(fixture.book.head(&cx).unwrap(), before);
        assert_eq!(journal_entries(&fixture.book, &cx), entries);
        assert_eq!(
            fixture
                .book
                .periods(&cx)
                .unwrap()
                .iter()
                .find(|p| p.code == fixture.april)
                .unwrap()
                .state,
            fa_time::PeriodState::Future
        );
        let fresh = prepare_fixture_transition(
            &mut fixture.book,
            &cx,
            &fixture.april,
            PeriodTransition::Open,
            &capability,
        );
        let opened = fresh
            .commit(&mut fixture.book.db, &cx)
            .await
            .unwrap()
            .unwrap();
        assert!(opened.blocked.is_empty());
        assert_eq!(opened.minted.len(), 1);
        assert_eq!(opened.minted[0].0, original.entry_ref());
        let (reversal, at) = fixture
            .book
            .read_entry(&cx, opened.minted[0].1.vid)
            .unwrap()
            .unwrap();
        assert_eq!(at, opened.recorded_at);
        assert_eq!(reversal.entry_digest, opened.minted[0].1.entry_digest);
        assert_eq!(reversal.proposal.class, EntryClass::REVERSAL);
        assert_eq!(reversal.proposal.effective_date, april_day);
        assert_eq!(reversal.proposal.supersession.len(), 1);
        assert_eq!(
            reversal.proposal.supersession[0].target,
            original.entry_ref()
        );
        assert_eq!(journal_entries(&fixture.book, &cx).len(), entries.len() + 2);
        for (period, reversed) in [(&fixture.march, false), (&fixture.april, true)] {
            let fold = fixture
                .book
                .advance_registers(&cx, VId(1), &maintenance_capability(VId(1)), period)
                .await
                .unwrap()
                .unwrap()
                .fold;
            assert_rent_cells(&fold, context.book_id, fixture.usd, reversed);
            assert_eq!(
                fold.watermark,
                Some(if reversed {
                    opened.recorded_at
                } else {
                    original.recorded_at()
                })
            );
            assert_eq!(fold, fixture.book.fold_period(&cx, period).unwrap());
            assert!(
                fixture
                    .book
                    .verify_registers(&cx, period)
                    .unwrap()
                    .is_green()
            );
        }
        let before = fixture.book.head(&cx).unwrap();
        assert!(
            fixture
                .book
                .transition_period(
                    &cx,
                    &fixture.april,
                    PeriodTransition::Open,
                    VId(1),
                    1,
                    b"second-open",
                    &capability,
                )
                .await
                .unwrap()
                .is_err()
        );
        assert_eq!(fixture.book.head(&cx).unwrap(), before);
        assert_eq!(
            journal_entries(&fixture.book, &cx)
                .iter()
                .filter(|(_, entry, _)| entry.proposal.class == EntryClass::REVERSAL)
                .count(),
            1
        );
    });
}

#[test]
fn denied_manual_sweep_does_not_advance_index_or_frontier() {
    use fa_journal::refusal::code;
    use fa_policy::{Op, Profile};

    let book_id = Id128([90; 16]);
    let (mut spec, _) = spec(book_id);
    spec.time_zone_policy = Some(fa_journal::TimeZonePolicy::Utc);
    let mut book = Book::create_memory(
        BookKeys::for_development(90),
        spec,
        Entropy::deterministic(90),
    )
    .unwrap();
    let runtime = asupersync::runtime::RuntimeBuilder::current_thread()
        .build()
        .unwrap();
    let cx = runtime.request_cx_with_budget(Budget::INFINITE);
    let witness = Capability::embedded(VId(1), &["witness"]).unwrap();
    let observed = fa_time::UtcInstant::parse("2026-03-15T12:00:00Z")
        .unwrap()
        .unix_ns();
    runtime
        .block_on(book.record_tick(&cx, observed, true, &witness))
        .unwrap()
        .unwrap();
    let system = fa_journal::rows::system_principal(book_id);
    let authorized = Capability::new(system, Profile::System, &[Op::Post], system).unwrap();
    let denied = Capability::new(VId(1), Profile::System, &[Op::Post], system).unwrap();
    let reader = Capability::embedded(VId(1), &["read"]).unwrap();
    let before = book.head(&reader).unwrap().unwrap();
    assert!(
        !book
            .verify_sweep_index(&reader)
            .unwrap()
            .unwrap()
            .index_present
    );
    assert_eq!(
        book.sweep_now(&denied, 16).unwrap().unwrap_err().code,
        code::CAPABILITY
    );
    assert_eq!(
        book.sweep_now(&authorized, 0).unwrap().unwrap_err().code,
        code::STRUCTURE
    );
    assert_eq!(book.head(&reader).unwrap().unwrap(), before);
    assert!(
        !book
            .verify_sweep_index(&reader)
            .unwrap()
            .unwrap()
            .index_present
    );

    // Advancing a cold index first would consume the only recorded frontier
    // at which this capability is current.
    let expiring = authorized.clone().expiring_at(CommitSeq(before.0 + 1));
    let outcome = book.sweep_now(&expiring, 16).unwrap().unwrap();
    assert_eq!(outcome, fa_journal::Swept::default());
    let index = book.verify_sweep_index(&reader).unwrap().unwrap();
    assert!(index.index_present && index.is_green());

    runtime
        .block_on(book.record_tick(&cx, observed + 1, false, &witness))
        .unwrap()
        .unwrap();
    let before = book.head(&reader).unwrap().unwrap();
    assert_eq!(
        book.sweep_now(&authorized, 16).unwrap().unwrap_err().code,
        code::TICK_UNCORROBORATED
    );
    assert_eq!(book.head(&reader).unwrap().unwrap(), before);
    assert_eq!(
        book.verify_sweep_index(&reader).unwrap().unwrap().through,
        index.through
    );
}

#[test]
fn manual_sweep_preserves_progress_at_executor_expiry_without_advancing_index() {
    use fa_policy::{Op, Profile};

    let (mut book, _, _, rent) = certified_fixture();
    let anchor = fa_time::UtcInstant::parse("2026-03-15T12:00:00Z")
        .unwrap()
        .unix_ns();
    certificate_tick(&mut book, anchor, true);
    let mut proposal = book
        .read_entry(&Capability::embedded(VId(1), &["read"]).unwrap(), rent)
        .unwrap()
        .unwrap()
        .unwrap()
        .0
        .proposal;
    proposal.class = EntryClass::PENDING;
    proposal.idempotency_key = b"finite-executor-hold".to_vec();
    proposal.pending = Some(fa_model::Pending {
        timeout_ns: Some(5),
        resolution_of: None,
        disposition: None,
    });
    let hold = book
        .post(PostRequest {
            proposal,
            approvals: Vec::new(),
            plan_certificate: None,
            capability: Capability::embedded(VId(1), &["post"]).unwrap(),
        })
        .unwrap()
        .unwrap()
        .entry_ref();
    certificate_tick(&mut book, anchor + 10, true);
    let system = fa_journal::rows::system_principal(book.context().book_id);
    let executor = Capability::new(system, Profile::System, &[Op::Post], system).unwrap();
    let reader = Capability::embedded(VId(1), &["read"]).unwrap();
    let stop_at = CommitSeq(book.head(&reader).unwrap().unwrap().0 + 1);
    let expiring = executor.clone().expiring_at(stop_at);
    assert!(
        !book
            .verify_sweep_index(&reader)
            .unwrap()
            .unwrap()
            .index_present
    );

    let (swept, index_through) = book
        .sweep_now_with_index_watermark(&expiring, 16)
        .unwrap()
        .unwrap();
    assert_eq!(index_through, None);
    let [batch] = swept.expiry.as_slice() else {
        panic!("expected one expiry batch: {swept:?}");
    };
    assert_eq!(batch.expired.len(), 1);
    assert_eq!(batch.expired[0].0, hold);
    assert_eq!(batch.recorded_at, stop_at);
    assert_eq!(
        swept.stopped.unwrap().code,
        fa_policy::denial::code::EXPIRED
    );
    assert_eq!(book.head(&reader).unwrap().unwrap(), stop_at);
    assert!(
        !book
            .verify_sweep_index(&reader)
            .unwrap()
            .unwrap()
            .index_present
    );

    let (swept, index_through) = book
        .sweep_now_with_index_watermark(&executor, 16)
        .unwrap()
        .unwrap();
    assert_eq!(swept, fa_journal::Swept::default());
    assert!(book.due_holds(&reader).unwrap().unwrap().is_empty());
    let index = book.verify_sweep_index(&reader).unwrap().unwrap();
    assert!(index.index_present && index.is_green());
    assert_eq!(index_through, index.through);
}

/// Declared ticks exercise committed-tick semantics in one lab runtime,
/// without asserting the accuracy of a physical clock.
#[test]
fn async_timing_adapters_expire_and_reverse_under_the_callers_fault_vfs() {
    under_lab(89, |root| async move {
        let cx = PurposeContexts::narrow_runtime_root(&root);
        let mut fixture = prepared_fixture(&root, 89).await;
        let store_path = fixture.book.db.path().to_path_buf();
        let book_id = fixture.book.context().book_id;
        let witness = Capability::embedded(VId(1), &["witness"]).unwrap();
        let system = fa_journal::rows::system_principal(book_id);
        let sweeper = Capability::new(
            system,
            fa_policy::Profile::System,
            &[fa_policy::Op::Post],
            system,
        )
        .unwrap();
        let march_day = DateDay::from_ymd(2026, 3, 15).unwrap();
        let april_day = DateDay::from_ymd(2026, 4, 1).unwrap();
        let march_ns = u64::try_from(march_day.0).unwrap() * 86_400_000_000_000;
        let april_ns = u64::try_from(april_day.0).unwrap() * 86_400_000_000_000;
        assert_eq!(fixture.book.latest_tick(&cx).unwrap(), None);
        let tick_events_start = fixture.vfs.events().len();
        let anchor = fixture
            .book
            .record_tick(&cx, march_ns, true, &witness)
            .await
            .unwrap()
            .unwrap();
        assert!(!anchor.already_recorded);
        assert_eq!(fixture.book.latest_tick(&cx).unwrap(), Some(anchor.tick));
        assert!(
            fixture.vfs.events()[tick_events_start..]
                .iter()
                .any(|event| {
                    matches!(event.kind, FaultKind::Latency { .. })
                        && event.path.starts_with(&store_path)
                })
        );

        let mut hold_request = fixture.request.clone();
        hold_request.proposal.class = EntryClass::PENDING;
        hold_request.proposal.idempotency_key = b"timing-hold".to_vec();
        hold_request.proposal.pending = Some(fa_model::Pending {
            timeout_ns: Some(5),
            resolution_of: None,
            disposition: None,
        });
        let hold = fixture.book.post(&cx, hold_request).await.unwrap().unwrap();
        fixture.request.proposal.class = EntryClass::ADJUSTING;
        fixture.request.proposal =
            fa_journal::with_auto_reverse(fixture.request.proposal, april_day);
        let adjustment = fixture
            .book
            .post(&cx, fixture.request)
            .await
            .unwrap()
            .unwrap();
        assert!(fixture.book.due_holds(&cx).unwrap().is_empty());
        assert!(fixture.book.due_reversals(&cx).unwrap().is_empty());

        let uncorroborated = fixture
            .book
            .record_tick(&cx, april_ns, false, &witness)
            .await
            .unwrap()
            .unwrap();
        assert!(!uncorroborated.already_recorded);
        assert_eq!(
            fixture.book.due_holds(&cx).unwrap(),
            vec![fa_journal::DueHold {
                hold: hold.entry_ref(),
                recorded_at: hold.recorded_at(),
                deadline_ns: march_ns + 5,
            }]
        );
        let due = fixture.book.due_reversals(&cx).unwrap();
        assert_eq!(due.len(), 1);
        assert_eq!(due[0].schedule.target, adjustment.entry_ref());
        assert!(matches!(
            due[0].status,
            fa_journal::ReversalStatus::Waiting { .. }
        ));
        let before = fixture.book.head(&cx).unwrap();
        let entries = journal_entries(&fixture.book, &cx);
        for refusal in [
            fixture
                .book
                .sweep_expiry(&cx, &sweeper, 1)
                .await
                .unwrap()
                .unwrap_err(),
            fixture
                .book
                .sweep_reversals(&cx, &sweeper, 1)
                .await
                .unwrap()
                .unwrap_err(),
            fixture
                .book
                .sweep(&cx, &sweeper, 1)
                .await
                .unwrap()
                .unwrap_err(),
        ] {
            assert_eq!((refusal.code, refusal.exit), ("FA-REF-144", 3));
        }
        assert_eq!(fixture.book.head(&cx).unwrap(), before);
        assert_eq!(journal_entries(&fixture.book, &cx), entries);
        let opened = fixture
            .book
            .transition_period(
                &cx,
                &fixture.april,
                PeriodTransition::Open,
                VId(1),
                1,
                b"timing-open-april",
                &Capability::embedded(VId(1), &["close"]).unwrap(),
            )
            .await
            .unwrap()
            .unwrap();
        assert!(opened.minted.is_empty());

        let reached = fixture
            .book
            .record_tick(&cx, april_ns + 1, true, &witness)
            .await
            .unwrap()
            .unwrap();
        let before = fixture.book.head(&cx).unwrap();
        let repeated = fixture
            .book
            .record_tick(&cx, april_ns + 1, true, &witness)
            .await
            .unwrap()
            .unwrap();
        assert!(repeated.already_recorded);
        assert_eq!(repeated.entry_ref, reached.entry_ref);
        assert_eq!(repeated.recorded_at, reached.recorded_at);
        assert_eq!(fixture.book.head(&cx).unwrap(), before);
        let sweep_events_start = fixture.vfs.events().len();
        let swept = fixture.book.sweep(&cx, &sweeper, 1).await.unwrap().unwrap();
        assert!(
            fixture.vfs.events()[sweep_events_start..]
                .iter()
                .any(|event| {
                    matches!(event.kind, FaultKind::Latency { .. })
                        && event.path.starts_with(&store_path)
                })
        );
        assert_eq!(swept.expiry.len(), 1);
        assert_eq!(swept.reversals.len(), 1);
        assert_eq!(swept.expiry[0].tick, reached.tick);
        assert_eq!(swept.expiry[0].expired.len(), 1);
        assert_eq!(swept.expiry[0].expired[0].0, hold.entry_ref());
        assert_eq!(swept.expiry[0].remaining_due, 0);
        assert_eq!(swept.reversals[0].minted.len(), 1);
        assert_eq!(swept.reversals[0].minted[0].0, adjustment.entry_ref());
        assert!(swept.reversals[0].blocked.is_empty());
        assert_eq!(swept.reversals[0].remaining, 0);
        assert_eq!(swept.expiry[0].recorded_at, CommitSeq(before.0 + 1));
        assert_eq!(
            swept.reversals[0].recorded_at,
            Some(CommitSeq(before.0 + 2))
        );
        assert!(fixture.book.due_holds(&cx).unwrap().is_empty());
        assert!(fixture.book.due_reversals(&cx).unwrap().is_empty());
        let before = fixture.book.head(&cx).unwrap();
        assert_eq!(
            fixture.book.sweep(&cx, &sweeper, 1).await.unwrap().unwrap(),
            fa_journal::Swept::default()
        );
        assert_eq!(fixture.book.head(&cx).unwrap(), before);
        for (period, reversed, watermark) in [
            (&fixture.march, false, swept.expiry[0].recorded_at),
            (
                &fixture.april,
                true,
                swept.reversals[0].recorded_at.expect("recorded"),
            ),
        ] {
            let fold = fixture
                .book
                .advance_registers(&cx, VId(1), &maintenance_capability(VId(1)), period)
                .await
                .unwrap()
                .unwrap()
                .fold;
            assert_rent_cells(&fold, book_id, fixture.usd, reversed);
            assert_eq!(fold.watermark, Some(watermark));
            assert_eq!(fold, fixture.book.fold_period(&cx, period).unwrap());
            assert!(
                fixture
                    .book
                    .verify_registers(&cx, period)
                    .unwrap()
                    .is_green()
            );
        }
    });
}

#[test]
fn async_book_honors_caller_cancellation_before_reads_and_writes() {
    under_cancelled_lab(23, |root| async move {
        let cx = PurposeContexts::narrow_runtime_root(&root);
        let backing = cx.commit().with_restriction(MemVfs::new).unwrap();
        let vfs = FaultVfs::with_clock(
            backing,
            FaultPlan {
                latency: Trigger::Always,
                latency_micros: 1,
                ..FaultPlan::faultless()
            },
            root.clone(),
        );
        let (spec, _) = spec(Id128([0x62; 16]));
        let mut book = AsyncBook::create_with_vfs(
            &cx,
            vfs.clone(),
            Path::new("cancelled-book"),
            BookKeys::for_development(0x62),
            spec.clone(),
            Entropy::deterministic(23),
        )
        .await
        .unwrap();
        let witness = Capability::embedded(VId(1), &["witness"]).unwrap();
        let system = fa_journal::rows::system_principal(book.context().book_id);
        let sweeper = Capability::new(
            system,
            fa_policy::Profile::System,
            &[fa_policy::Op::Post],
            system,
        )
        .unwrap();
        // Real held evidence and an approved release ensure cancellation
        // prevents an otherwise admissible mutation, not merely a refusal.
        let counsel = Capability::embedded(VId(1), &["hold", "read", "privileged"]).unwrap();
        let day = DateDay::from_ymd(2026, 3, 20).unwrap();
        let order = fa_journal::Document {
            book_id: spec.book_id,
            kind: 15,
            mime: "text/plain".into(),
            grade: 3,
            retrieved_by: VId(1),
            bytes: b"PRESERVATION ORDER (lab fixture)".to_vec(),
        };
        let order = book.add_document(&cx, &order).await.unwrap().unwrap();
        let statement = fa_journal::Document {
            book_id: spec.book_id,
            kind: 5,
            mime: "text/plain".into(),
            grade: 3,
            retrieved_by: VId(1),
            bytes: b"ACCOUNT 0012-3456-7890 (lab fixture)\n".repeat(200),
        };
        let statement = book.add_document(&cx, &statement).await.unwrap().unwrap();
        let hold = book
            .place_legal_hold(
                &cx,
                &counsel,
                fa_journal::HoldReach::Subjects(vec![statement.vid]),
                &order.oid,
                b"lab-hold",
                day,
                "preserve evidence",
            )
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            book.legal_holds_on(&cx, statement.vid).unwrap(),
            vec![hold.hold]
        );
        assert!(book.legal_hold(&cx, hold.hold).unwrap().is_some());
        let release = book
            .plan_legal_hold_release(&cx, &counsel, hold.hold, VId(1), day, b"lab-release")
            .unwrap()
            .unwrap();
        let digest = book.legal_hold_release_digest(&release).unwrap();
        let approval = book
            .approve_with_key(
                &cx,
                Capability::embedded(VId(2), &["approve"]).unwrap(),
                digest,
            )
            .await
            .unwrap()
            .unwrap()
            .approval();
        let events = vfs.events().len();
        let head = book.head(&cx).unwrap();
        root.cancel_with(CancelKind::User, Some("caller cancelled"));
        assert!(matches!(book.head(&cx), Err(BookError::Context(_))));
        assert!(matches!(book.latest_tick(&cx), Err(BookError::Context(_))));
        assert!(matches!(book.due_holds(&cx), Err(BookError::Context(_))));
        assert!(matches!(
            book.due_reversals(&cx),
            Err(BookError::Context(_))
        ));
        assert!(matches!(
            book.record_tick(&cx, 1, true, &witness).await,
            Err(BookError::Context(_))
        ));
        assert!(matches!(
            book.sweep_expiry(&cx, &sweeper, 1).await,
            Err(BookError::Context(_))
        ));
        assert!(matches!(
            book.sweep_reversals(&cx, &sweeper, 1).await,
            Err(BookError::Context(_))
        ));
        assert!(matches!(
            book.sweep(&cx, &sweeper, 1).await,
            Err(BookError::Context(_))
        ));
        assert!(matches!(
            book.legal_hold(&cx, hold.hold),
            Err(BookError::Context(_))
        ));
        assert!(matches!(
            book.legal_holds_on(&cx, statement.vid),
            Err(BookError::Context(_))
        ));
        assert!(matches!(
            book.plan_legal_hold_release(
                &cx,
                &counsel,
                hold.hold,
                VId(1),
                day,
                b"cancelled-release"
            ),
            Err(BookError::Context(_))
        ));
        assert!(matches!(
            book.release_legal_hold(&cx, &release, &counsel, &[approval])
                .await,
            Err(BookError::Context(_))
        ));
        assert!(matches!(
            book.place_legal_hold(
                &cx,
                &counsel,
                fa_journal::HoldReach::Subjects(vec![statement.vid]),
                &order.oid,
                b"cancelled-hold",
                day,
                "cancelled hold",
            )
            .await,
            Err(BookError::Context(_))
        ));
        assert!(matches!(
            book.derive_redacted_view(&cx, &counsel, &statement.oid)
                .await,
            Err(BookError::Context(_))
        ));
        assert!(matches!(
            book.read_document_for(&cx, &counsel, &statement.oid).await,
            Err(BookError::Context(_))
        ));
        // Inspect directly only as the test oracle: the public read
        // path correctly refuses the cancelled caller above.
        assert_eq!(book.db.frontier().unwrap(), head);
        assert!(matches!(
            book.create_periods(
                &cx,
                2026,
                VId(1),
                &Capability::embedded(VId(1), &["schema_change"]).unwrap()
            )
            .await,
            Err(BookError::Context(_))
        ));
        assert!(matches!(
            book.seal_text(&cx, "cancelled"),
            Err(BookError::Context(_))
        ));
        assert!(matches!(
            AsyncBook::create_with_vfs(
                &cx,
                vfs.clone(),
                Path::new("must-not-create"),
                BookKeys::for_development(0x62),
                spec,
                Entropy::deterministic(23),
            )
            .await,
            Err(BookError::Context(_))
        ));
        assert_eq!(
            vfs.events().len(),
            events,
            "cancelled calls perform no syncs"
        );
    });
}

#[test]
fn async_book_database_creation_observes_injected_write_failure() {
    under_lab(29, |root| async move {
        let cx = PurposeContexts::narrow_runtime_root(&root);
        let backing = cx.commit().with_restriction(MemVfs::new).unwrap();
        let vfs = FaultVfs::new(
            backing,
            FaultPlan {
                write_enospc: Trigger::Always,
                ..FaultPlan::faultless()
            },
        );
        let (spec, _) = spec(Id128([0x63; 16]));
        assert!(
            AsyncBook::create_with_vfs(
                &cx,
                vfs.clone(),
                Path::new("enospc-book"),
                BookKeys::for_development(0x63),
                spec,
                Entropy::deterministic(29),
            )
            .await
            .is_err()
        );
        assert!(
            vfs.events()
                .iter()
                .any(|e| matches!(e.kind, FaultKind::WriteEnospc { .. }))
        );
    });
}

/// fa-7dw / FA-INV-10.access-log: an external-profile read commits its
/// immutable `AccessEvent` before protected bytes are observed or delivered.
/// - Under injected `FaultVfs` `WriteEnospc`, `record_access` fails before any
///   trial balance is returned and leaves the book frontier and access log
///   unchanged across reopen.
/// - A crash after `AccessEvent` publication and before byte delivery preserves
///   the pre-disclosure attempt record (`observed_at < recorded_at`: over-record,
///   never under-record), and a healthy retry commits a distinct second
///   `AccessEvent` before delivering the certified trial balance.
#[test]
fn access_event_enospc_blocks_read_and_crash_preserves_pre_disclosure_order() {
    use fa_model::AccountType;

    under_lab(37, |root| async move {
        let cx = PurposeContexts::narrow_runtime_root(&root);
        let backing = cx.commit().with_restriction(MemVfs::new).unwrap();
        let dir = Path::new("./access-enospc-book");
        let keys = BookKeys::for_development(0x7d);
        let (book_spec, usd) = spec(Id128([0x7d; 16]));
        let mut book = AsyncBook::create_with_vfs(
            &cx,
            backing.clone(),
            dir,
            keys.clone(),
            book_spec,
            Entropy::deterministic(37),
        )
        .await
        .unwrap();
        let owner = VId(1);
        let schema_cap = Capability::embedded(owner, &["schema_change", "post", "read"]).unwrap();
        let period_cap = Capability::embedded(owner, &["close"]).unwrap();
        book.install_chart(
            &cx,
            &[
                AccountSpec {
                    code: "1000".into(),
                    name: "Cash".into(),
                    account_type: AccountType::ASSET.0,
                    normal_balance: 0,
                    is_leaf: true,
                    unit_policy: UnitPolicy::AnyCurrency,
                    parent_code: None,
                    limit: None,
                },
                AccountSpec {
                    code: "4000".into(),
                    name: "Revenue".into(),
                    account_type: AccountType::REVENUE.0,
                    normal_balance: 1,
                    is_leaf: true,
                    unit_policy: UnitPolicy::AnyCurrency,
                    parent_code: None,
                    limit: None,
                },
            ],
            owner,
            DateDay::from_ymd(2026, 1, 1).unwrap(),
            b"access-chart",
            &schema_cap,
        )
        .await
        .unwrap()
        .unwrap();
        book.create_periods(&cx, 2026, owner, &schema_cap)
            .await
            .unwrap()
            .unwrap();
        book.transition_period(
            &cx,
            "FY2026-P03",
            PeriodTransition::Open,
            owner,
            1,
            b"open-mar",
            &period_cap,
        )
        .await
        .unwrap()
        .unwrap();
        let book_id = book.context().book_id;
        let receipt = fa_journal::Document {
            book_id,
            kind: 3, // Receipt
            mime: "text/plain".into(),
            grade: 3, // HumanUpload
            retrieved_by: owner,
            bytes: b"Receipt: March sale, USD 50.00".to_vec(),
        };
        book.add_document(&cx, &receipt).await.unwrap().unwrap();
        let mut proposal = EntryPayload {
            schema_minor: 0,
            book_id,
            branch_id: Id128::TRUNK,
            class: EntryClass::ORIGINAL,
            effective_date: DateDay::from_ymd(2026, 3, 10).unwrap(),
            document_date: None,
            effective_period: None,
            principal_ref: owner,
            session_ref: None,
            idempotency_key: b"access-sale-1".to_vec(),
            origin: EntryOrigin::Intent {
                intent_oid: Oid([1; 32]),
                intent_kind: 1,
            },
            description: book.seal_text(&cx, "March sale").unwrap(),
            legs: vec![
                LegPayload::simple(
                    Side::Debit,
                    account_vid(book_id, "1000"),
                    Amount::new(usd, 5_000),
                ),
                LegPayload::simple(
                    Side::Credit,
                    account_vid(book_id, "4000"),
                    Amount::new(usd, 5_000),
                ),
            ],
            unit_totals: Vec::new(),
            base_totals: None,
            evidence: vec![receipt.evidence_ref(1)],
            tags: Vec::new(),
            external_ids: Vec::new(),
            supersession: Vec::new(),
            pending: None,
            control: None,
            extensions: Vec::new(),
        };
        proposal.unit_totals = EntryPayload::fold_unit_totals(&proposal.legs).unwrap();
        book.post(
            &cx,
            PostRequest {
                proposal,
                approvals: Vec::new(),
                capability: schema_cap,
                plan_certificate: None,
            },
        )
        .await
        .unwrap()
        .unwrap();
        let baseline_head = book.head(&cx).unwrap();
        assert!(book.access_log(&cx, CommitSeq(0)).await.unwrap().is_empty());
        drop(book);

        let regulator = VId(99);
        let reg_cap = Capability::embedded(regulator, &["read"]).unwrap();
        let access_record = crate::access_log::AccessRecord {
            principal: regulator,
            principal_name: "regulator-1".into(),
            capability_commitment: reg_cap.commitment().unwrap(),
            ops: vec!["read".into()],
            command: "tb".into(),
            request_digest: crate::access_log::request_digest(&[
                "tb".into(),
                "--period".into(),
                "FY2026-P03".into(),
            ]),
        };

        // 1. Planted negative (ENOSPC): AccessEvent commit fails BEFORE any read bytes leave.
        let enospc_vfs = FaultVfs::new(
            backing.clone(),
            FaultPlan {
                write_enospc: Trigger::Always,
                ..FaultPlan::faultless()
            },
        );
        let mut enospc_book = AsyncBook::open_with_vfs(
            &cx,
            enospc_vfs.clone(),
            dir,
            keys.clone(),
            Entropy::deterministic(37),
        )
        .await
        .unwrap();
        let failed = enospc_book.record_access(&cx, &access_record).await;
        assert!(
            failed.is_err(),
            "ENOSPC must fail AccessEvent publication before any bytes are served"
        );
        assert!(
            enospc_vfs
                .events()
                .iter()
                .any(|e| matches!(e.kind, FaultKind::WriteEnospc { .. }))
        );
        drop(enospc_book);

        // Reopen cleanly: zero AccessEvents and unchanged frontier.
        let healthy_vfs = FaultVfs::with_clock(
            backing.clone(),
            FaultPlan {
                seed: 37,
                dirent_loss: Trigger::Always,
                ..FaultPlan::faultless()
            },
            root.clone(),
        );
        let mut book = AsyncBook::open_with_vfs(
            &cx,
            healthy_vfs.clone(),
            dir,
            keys.clone(),
            Entropy::deterministic(37),
        )
        .await
        .unwrap();
        assert_eq!(book.head(&cx).unwrap(), baseline_head);
        assert!(book.access_log(&cx, CommitSeq(0)).await.unwrap().is_empty());

        // 2. Crash between AccessEvent commit and byte delivery: pre-disclosure
        //    record survives reopen (over-recording, never under-recording).
        let recorded = book
            .record_access(&cx, &access_record)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(recorded.observed_at, baseline_head);
        assert!(recorded.recorded_at > recorded.observed_at);
        drop(book);
        cx.commit()
            .with_restriction_async(healthy_vfs.crash())
            .await
            .unwrap();

        let mut book = AsyncBook::open_with_vfs(
            &cx,
            healthy_vfs.clone(),
            dir,
            keys.clone(),
            Entropy::deterministic(37),
        )
        .await
        .unwrap();
        let after_crash = book.access_log(&cx, CommitSeq(0)).await.unwrap();
        assert_eq!(after_crash.len(), 1);
        assert_eq!(after_crash[0], recorded);

        // 3. Healthy retry records a distinct second AccessEvent before delivering the TB.
        let retry_record = book
            .record_access(&cx, &access_record)
            .await
            .unwrap()
            .unwrap();
        assert_ne!(retry_record.vid, recorded.vid);
        assert!(retry_record.recorded_at > recorded.recorded_at);
        assert_eq!(retry_record.observed_at, recorded.recorded_at);
        book.prepare_report_history(&cx, regulator, &reg_cap, Some(retry_record.observed_at))
            .await
            .unwrap()
            .unwrap();
        let tb = book
            .trial_balance_at(&cx, &["FY2026-P03".into()], Some(retry_record.observed_at))
            .unwrap();
        assert_eq!(tb.known_at, retry_record.observed_at);
        assert_eq!(tb.unit_totals.get(&usd.0), Some(&(5_000, 5_000)));
        assert_eq!(tb.rows.len(), 2);
        let final_log = book.access_log(&cx, CommitSeq(0)).await.unwrap();
        assert_eq!(final_log.len(), 2);
        assert_eq!(final_log[0].vid, recorded.vid);
        assert_eq!(final_log[1].vid, retry_record.vid);
    });
}
