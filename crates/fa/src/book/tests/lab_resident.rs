//! Lab lifecycle replay and resident plan/commit/batch/replacement/balancing tests.

use super::*;

/// A bounded lifecycle smoke test of the real facade, not the full
/// fa-0fl crash-point/DPOR campaign. Every filesystem sync is delayed by
/// the lab timer, and every unfenced directory entry is lost at crash.
fn lab_lifecycle(seed: u64) -> (Fold, [u8; 32], Vec<String>) {
    under_lab(seed, move |root| async move {
        let cx = PurposeContexts::narrow_runtime_root(&root);
        let backing = cx.commit().with_restriction(MemVfs::new).unwrap();
        let vfs = FaultVfs::with_clock(
            backing,
            FaultPlan {
                seed,
                latency: Trigger::Always,
                latency_micros: 7,
                dirent_loss: Trigger::Always,
                ..FaultPlan::faultless()
            },
            root,
        );
        let keys = BookKeys::for_development(0x61);
        let book_id = Id128([0x61; 16]);
        let (spec, usd) = spec(book_id);
        let dir = Path::new("nested/lab-book");
        let mut book = AsyncBook::create_with_vfs(
            &cx,
            vfs.clone(),
            dir,
            keys.clone(),
            spec,
            Entropy::deterministic(seed),
        )
        .await
        .expect("create under the caller's lab");
        let principal = VId(1);
        let day = DateDay::from_ymd(2026, 3, 15).unwrap();
        book.install_chart(
            &cx,
            &chart(usd),
            principal,
            day,
            b"chart",
            &fa_journal::Capability::embedded(principal, &["schema_change"]).unwrap(),
        )
        .await
        .unwrap()
        .unwrap();
        let (_, periods) = book
            .create_periods(
                &cx,
                2026,
                VId(1),
                &Capability::embedded(VId(1), &["schema_change"]).unwrap(),
            )
            .await
            .unwrap()
            .unwrap();
        let march = periods
            .iter()
            .find(|p| p.contains(day) && p.kind == PeriodKind::Normal)
            .unwrap()
            .code
            .clone();
        book.transition_period(
            &cx,
            &march,
            PeriodTransition::Open,
            principal,
            1,
            b"open",
            &Capability::embedded(principal, &["close"]).unwrap(),
        )
        .await
        .unwrap()
        .unwrap();
        let inline_bound = fa_registry::evidence_policy::EvidencePolicy::embedded()
            .unwrap()
            .max_document_bytes;
        let source = fa_journal::Document {
            book_id,
            kind: 1,
            mime: "application/octet-stream".into(),
            grade: 3,
            retrieved_by: principal,
            bytes: vec![0x61; usize::try_from(inline_bound).unwrap() + 1],
        };
        book.add_document(&cx, &source).await.unwrap().unwrap();
        let evidence = source.evidence_ref(1);
        let legs = vec![
            LegPayload::simple(
                Side::Debit,
                account_vid(book_id, "6000"),
                Amount::new(usd, 150_000),
            ),
            LegPayload::simple(
                Side::Credit,
                account_vid(book_id, "1000"),
                Amount::new(usd, 150_000),
            ),
        ];
        let proposal = EntryPayload {
            schema_minor: 0,
            book_id,
            branch_id: Id128::TRUNK,
            class: EntryClass::ORIGINAL,
            effective_date: day,
            document_date: None,
            description: book.seal_text(&cx, "lab rent").unwrap(),
            effective_period: None,
            unit_totals: EntryPayload::fold_unit_totals(&legs).unwrap(),
            legs,
            control: None,
            base_totals: None,
            idempotency_key: b"lab-rent".to_vec(),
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
        };
        let request = PostRequest {
            proposal,
            approvals: Vec::new(),
            plan_certificate: None,
            capability: Capability::embedded(principal, &["post"]).unwrap(),
        };
        let posted = book.post(&cx, request.clone()).await.unwrap().unwrap();
        let before = book
            .advance_registers(&cx, principal, &maintenance_capability(principal), &march)
            .await
            .unwrap()
            .unwrap()
            .fold;
        assert_eq!(before.entries, 1);
        assert_eq!(before.period, march);
        assert_eq!(before.watermark, Some(posted.recorded_at()));
        assert!(before.pending.is_empty());
        let mut expected_cells = vec![
            fa_registers::Cell {
                key: fa_registers::CellKey {
                    account: account_vid(book_id, "6000"),
                    unit_id: usd.0,
                    period: march.clone(),
                },
                debits: 150_000,
                credits: 0,
                entry_count: 1,
            },
            fa_registers::Cell {
                key: fa_registers::CellKey {
                    account: account_vid(book_id, "1000"),
                    unit_id: usd.0,
                    period: march.clone(),
                },
                debits: 0,
                credits: 150_000,
                entry_count: 1,
            },
        ];
        expected_cells.sort_by(|a, b| a.key.cmp(&b.key));
        assert_eq!(before.cells, expected_cells);
        assert_eq!(before, book.fold_period(&cx, &march).unwrap());
        assert!(book.verify_registers(&cx, &march).unwrap().is_green());
        assert!(
            book.trial_balance(&cx, std::slice::from_ref(&march))
                .unwrap()
                .is_balanced()
        );
        drop(book);
        cx.commit()
            .with_restriction_async(vfs.crash())
            .await
            .unwrap();
        let mut book =
            AsyncBook::open_with_vfs(&cx, vfs.clone(), dir, keys, Entropy::deterministic(seed))
                .await
                .expect("reopen after losing every unfenced name");
        let (entry, _) = book
            .read_entry(&cx, posted.entry_ref().vid)
            .unwrap()
            .unwrap();
        assert_eq!(entry.entry_digest, posted.entry_ref().entry_digest);
        assert_eq!(book.fold_period(&cx, &march).unwrap(), before);
        assert!(book.verify_registers(&cx, &march).unwrap().is_green());
        let reader = Capability::embedded(principal, &["read", "privileged"]).unwrap();
        let document = book
            .read_document_for(&cx, &reader, &evidence.document_oid)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(document, fa_journal::DocumentRead::Full(source.clone()));
        assert!(matches!(
            book.post(&cx, request).await.unwrap().unwrap(),
            Posted::AlreadyRecorded { .. }
        ));
        assert!(
            !book
                .advance_registers(&cx, principal, &maintenance_capability(principal), &march)
                .await
                .unwrap()
                .unwrap()
                .wrote
        );
        let source_head = book.head(&cx).unwrap();
        let scratch_path = cx
            .commit()
            .with_restriction_async(vfs.canonicalize(Path::new(".")))
            .await
            .unwrap()
            .join("scratch-store");
        let scratch_db = Database::create_with_vfs(
            &cx.commit(),
            vfs.clone(),
            scratch_path.clone(),
            BookKeys::for_development(0x63).inner,
        )
        .await
        .unwrap();
        let replay_events_start = vfs.events().len();
        let replay_reader = Capability::embedded(VId(1), &["read"]).unwrap();
        let (mut scratch, map) = book
            .replay_into(
                &cx,
                &replay_reader,
                scratch_db,
                &BookKeys::for_development(0x63),
                None,
                Entropy::deterministic(seed + 1),
            )
            .await
            .unwrap()
            .unwrap();
        let verified = book
            .verify_replay(&cx, &replay_reader, &scratch, &map)
            .unwrap()
            .unwrap();
        assert_eq!(verified.pairs_checked, map.pairs.len());
        assert_eq!(
            scratch.fold_period(&cx, &march).unwrap().cells,
            expected_cells
        );
        assert_eq!(
            scratch
                .read_document_for(&cx, &reader, &evidence.document_oid)
                .await
                .unwrap()
                .unwrap(),
            fa_journal::DocumentRead::Full(source)
        );
        assert_eq!(book.head(&cx).unwrap(), source_head);
        let events = vfs.events();
        assert!(events[replay_events_start..].iter().any(|e| {
            matches!(e.kind, FaultKind::Latency { .. }) && e.path.starts_with(&scratch_path)
        }));
        assert!(
            events
                .iter()
                .any(|e| matches!(e.kind, FaultKind::Latency { .. })
                    && e.path.to_string_lossy().contains("store"))
        );
        assert!(
            events
                .iter()
                .any(|e| matches!(e.kind, FaultKind::Latency { .. })
                    && e.path.to_string_lossy().contains("blobs"))
        );
        assert!(
            !events
                .iter()
                .any(|e| matches!(e.kind, FaultKind::DirentLoss { .. }))
        );
        // Staging filenames deliberately carry a process-local unique
        // counter; compare fault kinds and durable accounting outputs.
        (
            before,
            entry.entry_digest,
            events.iter().map(|e| format!("{:?}", e.kind)).collect(),
        )
    })
}

#[test]
fn async_book_runs_and_replays_under_the_callers_lab_and_fault_vfs() {
    assert_eq!(lab_lifecycle(19), lab_lifecycle(19));
}

#[test]
fn resident_plan_and_commit_carry_only_committed_history_and_match_cold_plans() {
    under_lab(0x6c31, move |root| async move {
        let cx = PurposeContexts::narrow_runtime_root(&root);
        let mut fixture = prepared_fixture(&root, 0x6c31).await;
        let capability = fixture.request.capability.clone();
        let context = fixture.book.context.clone();
        let mut suffix_rows = Vec::new();
        let amount = fa_model::limits::MAX_REGISTER_MANTISSA
            .checked_div(32)
            .unwrap();
        for index in 0..32u32 {
            let mut proposal = fixture.request.proposal.clone();
            proposal.idempotency_key = format!("resident-planned-{index:02}").into_bytes();
            for leg in &mut proposal.legs {
                leg.amount = Amount::new(fixture.usd, amount);
            }
            proposal.unit_totals = EntryPayload::fold_unit_totals(&proposal.legs).unwrap();
            let intent = fa_intents::PostIntent::new(proposal, Vec::new()).unwrap();
            let before = fixture.book.db.frontier().unwrap();
            // The literal path is live in this invocation, on the same book,
            // intent and frontier. Caching must not change the portable plan.
            let cold = fa_journal::plan_post_with_history(
                &mut fixture.book.db,
                &cx,
                &context,
                capability.clone(),
                intent.clone(),
                None,
            )
            .await
            .unwrap()
            .unwrap();
            let warm = if index.is_multiple_of(2) {
                fixture
                    .book
                    .plan(&cx, intent, &capability)
                    .unwrap()
                    .unwrap()
            } else {
                fixture
                    .book
                    .plan_with_history(&cx, intent, &capability)
                    .await
                    .unwrap()
                    .unwrap()
            };
            assert_eq!(
                warm.canonical_bytes().unwrap(),
                cold.canonical_bytes().unwrap()
            );
            assert_eq!(fixture.book.db.frontier().unwrap(), before);
            let reconciliation = fixture.book.carried.reconciliation().unwrap();
            let capacity = fixture.book.carried.capacity().unwrap();
            assert_eq!(reconciliation.verified_at(), before);
            assert_eq!(capacity.verified_at(), before);
            assert!(capacity.admitted_from_summary());
            if index > 0 {
                let rows = (
                    reconciliation
                        .carried_rows()
                        .expect("reconciliation suffix"),
                    capacity.carried_rows().expect("capacity suffix"),
                );
                assert!(rows.0 > 0 && rows.1 > 0);
                suffix_rows.push(rows);
            }
            if index == 15 {
                // A warm cache does not let a reader publish a writer's plan.
                let reader = Capability::embedded(capability.holder(), &["read"]).unwrap();
                let rows = fixture.book.db.vertices().unwrap();
                let refusal = fixture
                    .book
                    .commit_plan(&cx, warm.clone(), &reader)
                    .await
                    .unwrap()
                    .unwrap_err();
                assert_eq!(refusal.code, "FA-REF-011");
                assert_eq!(fixture.book.db.frontier().unwrap(), before);
                assert_eq!(fixture.book.db.vertices().unwrap(), rows);
            }
            let posted = fixture
                .book
                .commit_plan(&cx, warm.clone(), &capability)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(
                posted.entry_ref().entry_digest,
                warm.prepared_entry().entry_digest
            );
            // Planning already verified this prefix. Commit must reuse that
            // exact state rather than discarding it and rescanning the book.
            assert_eq!(
                fixture
                    .book
                    .carried
                    .reconciliation()
                    .unwrap()
                    .carried_rows(),
                Some(0)
            );
            assert_eq!(
                fixture.book.carried.capacity().unwrap().carried_rows(),
                Some(0)
            );
            assert!(
                fixture
                    .book
                    .carried
                    .capacity()
                    .unwrap()
                    .admitted_from_summary()
            );
            if index == 31 {
                let after = fixture.book.db.frontier().unwrap();
                let retry = fixture
                    .book
                    .commit_plan(&cx, warm, &capability)
                    .await
                    .unwrap()
                    .unwrap();
                assert_eq!(retry.entry_ref(), posted.entry_ref());
                assert_eq!(fixture.book.db.frontier().unwrap(), after);
            }
        }
        assert!(suffix_rows.windows(2).all(|pair| pair[0] == pair[1]));
        assert_eq!(suffix_rows.len(), 31);
        // Only 31 minor units remain after 32 exact committed additions.
        // Rehearsals must not consume capacity, and the cache must refuse
        // precisely where the live literal scan refuses the 33rd addition.
        let mut overflow = fixture.request.proposal.clone();
        overflow.idempotency_key = b"resident-planned-overflow".to_vec();
        for leg in &mut overflow.legs {
            leg.amount = Amount::new(fixture.usd, 32);
        }
        overflow.unit_totals = EntryPayload::fold_unit_totals(&overflow.legs).unwrap();
        let intent = fa_intents::PostIntent::new(overflow, Vec::new()).unwrap();
        let before = fixture.book.db.frontier().unwrap();
        let rows = fixture.book.db.vertices().unwrap();
        let cold = fa_journal::plan_post_with_history(
            &mut fixture.book.db,
            &cx,
            &context,
            capability.clone(),
            intent.clone(),
            None,
        )
        .await
        .unwrap()
        .unwrap_err();
        let warm = fixture
            .book
            .plan_with_history(&cx, intent, &capability)
            .await
            .unwrap()
            .unwrap_err();
        assert_eq!(cold.code, "FA-REF-198");
        assert_eq!(warm, cold);
        assert_eq!(fixture.book.db.frontier().unwrap(), before);
        assert_eq!(fixture.book.db.vertices().unwrap(), rows);
    });
}

#[test]
fn resident_batch_plans_match_cold_history_and_preserve_atomic_capacity() {
    under_lab(0x6c32, move |root| async move {
        let cx = PurposeContexts::narrow_runtime_root(&root);
        let mut fixture = prepared_fixture(&root, 0x6c32).await;
        let capability = fixture.request.capability.clone();
        let context = fixture.book.context.clone();
        let template = fixture.request.proposal.clone();
        let amount = fa_model::limits::MAX_REGISTER_MANTISSA
            .checked_div(32)
            .unwrap();
        let make_batch = |key: &str, amount| {
            let members = (0..2)
                .map(|ordinal| {
                    let mut proposal = template.clone();
                    proposal.idempotency_key = format!("{key}-{ordinal}").into_bytes();
                    for leg in &mut proposal.legs {
                        leg.amount = Amount::new(fixture.usd, amount);
                    }
                    proposal.unit_totals = EntryPayload::fold_unit_totals(&proposal.legs).unwrap();
                    fa_intents::PostIntent::new(proposal, Vec::new()).unwrap()
                })
                .collect();
            fa_intents::PostBatch::new(key.as_bytes().to_vec(), members).unwrap()
        };
        let mut suffix_rows = Vec::new();
        for index in 0..16u32 {
            let batch = make_batch(&format!("resident-batch-{index:02}"), amount);
            let before = fixture.book.db.frontier().unwrap();
            let cold = fa_journal::plan_batch_with_history(
                &mut fixture.book.db,
                &cx,
                &context,
                capability.clone(),
                batch.clone(),
                None,
            )
            .await
            .unwrap()
            .unwrap();
            let warm = if index.is_multiple_of(2) {
                fixture
                    .book
                    .plan_batch(&cx, batch, &capability)
                    .unwrap()
                    .unwrap()
            } else {
                fixture
                    .book
                    .plan_batch_with_history(&cx, batch, &capability)
                    .await
                    .unwrap()
                    .unwrap()
            };
            assert_eq!(
                warm.canonical_bytes().unwrap(),
                cold.canonical_bytes().unwrap()
            );
            assert_eq!(fixture.book.db.frontier().unwrap(), before);
            let reconciliation = fixture.book.carried.reconciliation().unwrap();
            let capacity = fixture.book.carried.capacity().unwrap();
            assert_eq!(reconciliation.verified_at(), before);
            assert_eq!(capacity.verified_at(), before);
            assert!(capacity.admitted_from_summary());
            if index > 0 {
                // Staging both members reuses this same verified prefix;
                // capacity extends once per batch, never by book size.
                assert_eq!(reconciliation.carried_rows(), Some(0));
                let rows = capacity.carried_rows().expect("batch capacity suffix");
                assert!(rows > 0);
                suffix_rows.push(rows);
            }
            if index == 7 {
                let reader = Capability::embedded(capability.holder(), &["read"]).unwrap();
                let rows = fixture.book.db.vertices().unwrap();
                let refusal = fixture
                    .book
                    .commit_batch_plan(&cx, warm.clone(), &reader)
                    .await
                    .unwrap()
                    .unwrap_err();
                assert_eq!(refusal.code, fa_journal::refusal::code::PLAN_INVALIDATED);
                assert_eq!(fixture.book.db.frontier().unwrap(), before);
                assert_eq!(fixture.book.db.vertices().unwrap(), rows);
            }
            let posted = fixture
                .book
                .commit_batch_plan(&cx, warm.clone(), &capability)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(posted.entries.len(), 2);
            for (reference, entry) in posted.entries.iter().zip(warm.prepared_entries()) {
                assert_eq!(reference.entry_digest, entry.entry_digest);
            }
            assert_eq!(
                fixture
                    .book
                    .carried
                    .reconciliation()
                    .unwrap()
                    .carried_rows(),
                Some(0)
            );
            assert_eq!(
                fixture.book.carried.capacity().unwrap().carried_rows(),
                Some(0)
            );
            assert!(
                fixture
                    .book
                    .carried
                    .capacity()
                    .unwrap()
                    .admitted_from_summary()
            );
            if index == 15 {
                let after = fixture.book.db.frontier().unwrap();
                let retry = fixture
                    .book
                    .commit_batch_plan(&cx, warm, &capability)
                    .await
                    .unwrap()
                    .unwrap();
                assert_eq!(retry.entries, posted.entries);
                assert!(retry.already_recorded);
                assert_eq!(fixture.book.db.frontier().unwrap(), after);
            }
        }
        assert_eq!(suffix_rows.len(), 15);
        assert!(suffix_rows.windows(2).all(|pair| pair[0] == pair[1]));
        // Each member of 16 minor units fits the remaining 31 units by itself.
        // Together they must be refused atomically by both paths.
        let overflow = make_batch("resident-batch-overflow", 16);
        let before = fixture.book.db.frontier().unwrap();
        let rows = fixture.book.db.vertices().unwrap();
        let cold = fa_journal::plan_batch_with_history(
            &mut fixture.book.db,
            &cx,
            &context,
            capability.clone(),
            overflow.clone(),
            None,
        )
        .await
        .unwrap()
        .unwrap_err();
        let warm = fixture
            .book
            .plan_batch_with_history(&cx, overflow, &capability)
            .await
            .unwrap()
            .unwrap_err();
        assert_eq!(cold.code, "FA-REF-198");
        assert_eq!(warm, cold);
        assert_eq!(fixture.book.db.frontier().unwrap(), before);
        assert_eq!(fixture.book.db.vertices().unwrap(), rows);
    });
}

#[test]
fn resident_replacement_history_matches_cold_plans_and_preserves_atomic_capacity() {
    under_lab(0x6c33, move |root| async move {
        let cx = PurposeContexts::narrow_runtime_root(&root);
        let mut fixture = prepared_fixture(&root, 0x6c33).await;
        let capability = fixture.request.capability.clone();
        let context = fixture.book.context.clone();
        let amount = fa_model::limits::MAX_REGISTER_MANTISSA
            .checked_div(32)
            .unwrap();
        let make_pair = |target, original: &EntryPayload, key: &str, corrected| {
            let mut reversal = original.clone();
            reversal.class = EntryClass::REVERSAL;
            reversal.idempotency_key = format!("{key}-reversal").into_bytes();
            reversal.supersession = vec![fa_model::Supersession {
                target,
                kind: fa_model::SupersessionKind::Reverses,
                reason_code: 1,
            }];
            for leg in &mut reversal.legs {
                leg.side = match leg.side {
                    Side::Debit => Side::Credit,
                    Side::Credit => Side::Debit,
                };
            }
            reversal.unit_totals = EntryPayload::fold_unit_totals(&reversal.legs).unwrap();
            let mut replacement = original.clone();
            replacement.class = EntryClass::REPLACEMENT;
            replacement.idempotency_key = format!("{key}-replacement").into_bytes();
            replacement.supersession = vec![fa_model::Supersession {
                target,
                kind: fa_model::SupersessionKind::Replaces,
                reason_code: 1,
            }];
            for leg in &mut replacement.legs {
                leg.amount = Amount::new(fixture.usd, corrected);
            }
            replacement.unit_totals = EntryPayload::fold_unit_totals(&replacement.legs).unwrap();
            (
                fa_intents::PostIntent::new(reversal, Vec::new()).unwrap(),
                fa_intents::PostIntent::new(replacement, Vec::new()).unwrap(),
            )
        };
        let request = |intent: &fa_intents::PostIntent| PostRequest {
            proposal: intent.proposal().clone(),
            approvals: Vec::new(),
            plan_certificate: None,
            capability: capability.clone(),
        };
        let mut suffix_rows = Vec::new();
        let mut last = None;
        for index in 0..16u32 {
            let mut original = fixture.request.clone();
            original.proposal.idempotency_key =
                format!("resident-correction-{index:02}-original").into_bytes();
            for leg in &mut original.proposal.legs {
                leg.amount = Amount::new(fixture.usd, amount);
            }
            original.proposal.unit_totals =
                EntryPayload::fold_unit_totals(&original.proposal.legs).unwrap();
            let target = fixture
                .book
                .post(&cx, original.clone())
                .await
                .unwrap()
                .unwrap()
                .entry_ref();
            let (reversal, replacement) = make_pair(
                target,
                &original.proposal,
                &format!("resident-correction-{index:02}"),
                amount.checked_add(1).unwrap(),
            );
            let before = fixture.book.db.frontier().unwrap();
            // The independent literal admission runs against this exact live
            // book and prefix; rehearsal cannot publish either member.
            let cold = fa_journal::plan_replacement_with_history(
                &mut fixture.book.db,
                &cx,
                &context,
                capability.clone(),
                reversal.clone(),
                replacement.clone(),
                None,
            )
            .await
            .unwrap()
            .unwrap();
            assert_eq!(fixture.book.db.frontier().unwrap(), before);
            let posted = if index < 4 {
                // No resident rehearsal prewarms these direct corrections.
                let posted = fixture
                    .book
                    .post_replacement_pair(&cx, request(&reversal), request(&replacement))
                    .await
                    .unwrap()
                    .unwrap();
                if index == 3 {
                    let after = fixture.book.db.frontier().unwrap();
                    let retry = fixture
                        .book
                        .post_replacement_pair(&cx, request(&reversal), request(&replacement))
                        .await
                        .unwrap()
                        .unwrap();
                    assert_eq!(retry.0.entry_ref(), posted.0.entry_ref());
                    assert_eq!(retry.1.entry_ref(), posted.1.entry_ref());
                    assert_eq!(fixture.book.db.frontier().unwrap(), after);
                }
                posted
            } else {
                let warm = if index.is_multiple_of(2) {
                    fixture
                        .book
                        .plan_replacement(&cx, reversal, replacement.clone(), &capability)
                        .unwrap()
                        .unwrap()
                } else {
                    fixture
                        .book
                        .plan_replacement_with_history(
                            &cx,
                            reversal,
                            replacement.clone(),
                            &capability,
                        )
                        .await
                        .unwrap()
                        .unwrap()
                };
                assert_eq!(
                    warm.canonical_bytes().unwrap(),
                    cold.canonical_bytes().unwrap()
                );
                assert_eq!(fixture.book.db.frontier().unwrap(), before);
                let rows = fixture
                    .book
                    .carried
                    .capacity()
                    .unwrap()
                    .carried_rows()
                    .unwrap();
                assert!(rows > 0);
                suffix_rows.push(rows);
                if index == 7 {
                    let reader = Capability::embedded(capability.holder(), &["read"]).unwrap();
                    let rows = fixture.book.db.vertices().unwrap();
                    let refusal = fixture
                        .book
                        .commit_replacement_plan(&cx, warm.clone(), &reader)
                        .await
                        .unwrap()
                        .unwrap_err();
                    assert_eq!(refusal.code, "FA-REF-011");
                    assert_eq!(fixture.book.db.frontier().unwrap(), before);
                    assert_eq!(fixture.book.db.vertices().unwrap(), rows);
                }
                let posted = fixture
                    .book
                    .commit_replacement_plan(&cx, warm.clone(), &capability)
                    .await
                    .unwrap()
                    .unwrap();
                if index == 15 {
                    let after = fixture.book.db.frontier().unwrap();
                    let retry = fixture
                        .book
                        .commit_replacement_plan(&cx, warm, &capability)
                        .await
                        .unwrap()
                        .unwrap();
                    assert_eq!(retry.0.entry_ref(), posted.0.entry_ref());
                    assert_eq!(retry.1.entry_ref(), posted.1.entry_ref());
                    assert_eq!(fixture.book.db.frontier().unwrap(), after);
                }
                posted
            };
            assert_eq!(posted.0.recorded_at(), posted.1.recorded_at());
            assert_eq!(
                posted.0.entry_ref().entry_digest,
                cold.reversal().prepared_entry().entry_digest
            );
            assert_eq!(
                posted.1.entry_ref().entry_digest,
                cold.replacement().prepared_entry().entry_digest
            );
            let reconciliation = fixture.book.carried.reconciliation().unwrap();
            let capacity = fixture.book.carried.capacity().unwrap();
            assert_eq!(reconciliation.verified_at(), before);
            assert_eq!(capacity.verified_at(), before);
            assert_eq!(reconciliation.carried_rows(), Some(0));
            assert_eq!(capacity.carried_rows(), Some(0));
            assert!(capacity.admitted_from_summary());
            last = Some((posted.1.entry_ref(), replacement.proposal().clone()));
        }
        assert_eq!(suffix_rows.len(), 12);
        assert!(suffix_rows.windows(2).all(|pair| pair[0] == pair[1]));
        // Sixteen original/replacement debits leave exactly 15 minor units.
        // The reversal fits, but its replacement of 16 must publish neither.
        let (target, original) = last.unwrap();
        let (reversal, replacement) =
            make_pair(target, &original, "resident-correction-overflow", 16);
        let before = fixture.book.db.frontier().unwrap();
        let rows = fixture.book.db.vertices().unwrap();
        let cold = fa_journal::plan_replacement_with_history(
            &mut fixture.book.db,
            &cx,
            &context,
            capability.clone(),
            reversal.clone(),
            replacement.clone(),
            None,
        )
        .await
        .unwrap()
        .unwrap_err();
        let warm = fixture
            .book
            .plan_replacement_with_history(&cx, reversal.clone(), replacement.clone(), &capability)
            .await
            .unwrap()
            .unwrap_err();
        assert_eq!(cold.code, "FA-REF-198");
        assert_eq!(warm, cold);
        let direct = fixture
            .book
            .post_replacement_pair(&cx, request(&reversal), request(&replacement))
            .await
            .unwrap()
            .unwrap_err();
        assert_eq!(direct, cold);
        assert_eq!(fixture.book.db.frontier().unwrap(), before);
        assert_eq!(fixture.book.db.vertices().unwrap(), rows);
        // The refused keys remain free: the exact fitting correction succeeds.
        let (reversal, replacement) =
            make_pair(target, &original, "resident-correction-overflow", 15);
        let plan = fixture
            .book
            .plan_replacement_with_history(&cx, reversal, replacement, &capability)
            .await
            .unwrap()
            .unwrap();
        let posted = fixture
            .book
            .commit_replacement_plan(&cx, plan, &capability)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(posted.0.recorded_at(), posted.1.recorded_at());
        assert_eq!(fixture.book.db.frontier().unwrap().0, before.0 + 1);
    });
}

#[test]
fn resident_balancing_history_matches_cold_plans_and_current_limit_cells() {
    under_lab(0x6c34, move |root| async move {
        let cx = PurposeContexts::narrow_runtime_root(&root);
        let mut fixture = prepared_fixture(&root, 0x6c34).await;
        let capability = fixture.request.capability.clone();
        let context = fixture.book.context.clone();
        let capped = account_vid(context.book_id, "1100");
        fixture
            .book
            .install_chart(
                &cx,
                &[AccountSpec {
                    code: "1100".into(),
                    name: "Capped cash".into(),
                    account_type: 1,
                    normal_balance: 0,
                    is_leaf: true,
                    unit_policy: UnitPolicy::Single(fixture.usd),
                    parent_code: None,
                    limit: Some(fa_journal::BalanceLimit {
                        lower: Some(0),
                        upper: Some(325),
                        scope: fa_journal::LimitScope::Lifetime,
                    }),
                }],
                capability.holder(),
                fixture.request.proposal.effective_date,
                b"resident-balancing-chart",
                &Capability::embedded(capability.holder(), &["schema_change"]).unwrap(),
            )
            .await
            .unwrap()
            .unwrap();
        let mut template = fixture.request.clone();
        template.proposal.legs[0].account_ref = capped;
        template.proposal.legs[1].account_ref = account_vid(context.book_id, "6000");
        let request = |key: &str, amount| {
            let mut request = template.clone();
            request.proposal.idempotency_key = key.as_bytes().to_vec();
            for leg in &mut request.proposal.legs {
                leg.amount = Amount::new(fixture.usd, amount);
            }
            request.proposal.unit_totals =
                EntryPayload::fold_unit_totals(&request.proposal.legs).unwrap();
            request
        };
        let mut suffix_rows = Vec::new();
        for index in 0..32u32 {
            let requested = if index == 31 { 100 } else { 10 };
            let expected = if index == 31 { 15 } else { 10 };
            let request = request(&format!("resident-balancing-{index:02}"), requested);
            let proposal = fa_journal::balancing_proposal(request.proposal.clone(), 0).unwrap();
            let intent = fa_intents::PostIntent::new(proposal, Vec::new()).unwrap();
            let before = fixture.book.db.frontier().unwrap();
            let cold = fa_journal::plan_post_with_history(
                &mut fixture.book.db,
                &cx,
                &context,
                capability.clone(),
                intent,
                None,
            )
            .await
            .unwrap()
            .unwrap();
            assert_eq!(fixture.book.db.frontier().unwrap(), before);
            if index == 15 {
                let mut denied = request.clone();
                denied.capability = Capability::embedded(capability.holder(), &["read"]).unwrap();
                let rows = fixture.book.db.vertices().unwrap();
                let old_prefix = (
                    fixture.book.carried.reconciliation().unwrap().verified_at(),
                    fixture.book.carried.capacity().unwrap().verified_at(),
                );
                let refusal = fixture
                    .book
                    .post_balancing(&cx, denied, 0)
                    .await
                    .unwrap()
                    .unwrap_err();
                assert_eq!(refusal.code, "FA-REF-011");
                assert_eq!(fixture.book.db.frontier().unwrap(), before);
                assert_eq!(fixture.book.db.vertices().unwrap(), rows);
                assert_eq!(
                    (
                        fixture.book.carried.reconciliation().unwrap().verified_at(),
                        fixture.book.carried.capacity().unwrap().verified_at(),
                    ),
                    old_prefix
                );
            }
            let balanced = fixture
                .book
                .post_balancing(&cx, request.clone(), 0)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(balanced.requested, requested);
            assert_eq!(balanced.moved, expected);
            assert_eq!(
                balanced.posted.entry_ref().entry_digest,
                cold.prepared_entry().entry_digest
            );
            let (entry, _) = fixture
                .book
                .read_entry(&cx, balanced.posted.entry_ref().vid)
                .unwrap()
                .unwrap();
            assert!(
                entry
                    .proposal
                    .legs
                    .iter()
                    .all(|leg| leg.amount.mantissa == expected)
            );
            let original_request = fa_journal::limit::request_form(&entry.proposal)
                .unwrap()
                .unwrap();
            assert!(
                original_request
                    .legs
                    .iter()
                    .all(|leg| leg.amount.mantissa == requested)
            );
            let reconciliation = fixture.book.carried.reconciliation().unwrap();
            let capacity = fixture.book.carried.capacity().unwrap();
            assert_eq!(reconciliation.verified_at(), before);
            assert_eq!(capacity.verified_at(), before);
            assert!(capacity.admitted_from_summary());
            if index > 0 {
                let rows = (
                    reconciliation.carried_rows().unwrap(),
                    capacity.carried_rows().unwrap(),
                );
                assert!(rows.0 > 0 && rows.1 > 0);
                suffix_rows.push(rows);
            }
            if index == 31 {
                // The full limit cannot change the recorded request's outcome.
                let after = fixture.book.db.frontier().unwrap();
                let retry = fixture
                    .book
                    .post_balancing(&cx, request.clone(), 0)
                    .await
                    .unwrap()
                    .unwrap();
                assert_eq!(retry.requested, 100);
                assert_eq!(retry.moved, 15);
                assert_eq!(retry.posted.entry_ref(), balanced.posted.entry_ref());
                assert_eq!(fixture.book.db.frontier().unwrap(), after);
                let mut changed = request;
                for leg in &mut changed.proposal.legs {
                    leg.amount = Amount::new(fixture.usd, 101);
                }
                changed.proposal.unit_totals =
                    EntryPayload::fold_unit_totals(&changed.proposal.legs).unwrap();
                let refusal = fixture
                    .book
                    .post_balancing(&cx, changed, 0)
                    .await
                    .unwrap()
                    .unwrap_err();
                assert_eq!(
                    refusal.code,
                    fa_journal::refusal::code::IDEMPOTENCY_CONFLICT
                );
                assert_eq!(fixture.book.db.frontier().unwrap(), after);
            }
        }
        assert_eq!(suffix_rows.len(), 31);
        assert!(suffix_rows.windows(2).all(|pair| pair[0] == pair[1]));
        let refused = request("resident-balancing-full", 1);
        let before = fixture.book.db.frontier().unwrap();
        let rows = fixture.book.db.vertices().unwrap();
        let proposal = fa_journal::balancing_proposal(refused.proposal.clone(), 0).unwrap();
        let cold = fa_journal::plan_post_with_history(
            &mut fixture.book.db,
            &cx,
            &context,
            capability.clone(),
            fa_intents::PostIntent::new(proposal, Vec::new()).unwrap(),
            None,
        )
        .await
        .unwrap()
        .unwrap_err();
        let warm = fixture
            .book
            .post_balancing(&cx, refused.clone(), 0)
            .await
            .unwrap()
            .unwrap_err();
        assert_eq!(cold.code, fa_journal::refusal::code::AVAILABILITY_UPPER);
        assert_eq!(warm, cold);
        assert_eq!(fixture.book.db.frontier().unwrap(), before);
        assert_eq!(fixture.book.db.vertices().unwrap(), rows);
        // Another admitted write changes the real limit cell. A previous
        // refusal must not consume the key or poison the carried summary.
        let mut release = request("resident-balancing-release", 1);
        for leg in &mut release.proposal.legs {
            leg.side = match leg.side {
                Side::Debit => Side::Credit,
                Side::Credit => Side::Debit,
            };
        }
        release.proposal.unit_totals =
            EntryPayload::fold_unit_totals(&release.proposal.legs).unwrap();
        fixture.book.post(&cx, release).await.unwrap().unwrap();
        let admitted = fixture
            .book
            .post_balancing(&cx, refused, 0)
            .await
            .unwrap()
            .unwrap();
        assert_eq!((admitted.requested, admitted.moved), (1, 1));
    });
}
