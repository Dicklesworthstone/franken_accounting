//! Registers prefix verification, served reports, multi-period rebuild, and due-date aging tests (`fa-r8zg.5`).
#![forbid(unsafe_code)]

#[path = "registers/harness.rs"]
mod harness;
use harness::*;

#[test]
fn class_filtered_activity_uses_payload_lineage_and_ignores_damaged_registers() {
    use fa_registers::{
        fold_period_functional, fold_period_functional_excluding_classes,
        verify_functional_fold_excluding_classes,
    };

    let mut h = harness();
    h.post_rent(100, b"ordinary-activity");
    let adjustment = h.commit(h.proposal(
        h.expense_legs(20),
        b"adjustment-activity",
        EntryClass::ADJUSTING,
    ));
    let before_reversal = h.db.frontier().unwrap();
    let mut target = adjustment.entry_ref();
    for key in [
        b"undo-adjustment".as_slice(),
        b"restore-adjustment".as_slice(),
    ] {
        let (original, _) = fa_journal::post::read_entry(&h.db, target.vid)
            .unwrap()
            .unwrap();
        let legs = original
            .proposal
            .legs
            .iter()
            .map(|leg| {
                LegPayload::simple(
                    if leg.side == Side::Debit {
                        Side::Credit
                    } else {
                        Side::Debit
                    },
                    leg.account_ref,
                    leg.amount,
                )
            })
            .collect();
        let mut reversal = h.proposal(legs, key, EntryClass::REVERSAL);
        reversal.supersession = vec![Supersession {
            target,
            kind: SupersessionKind::Reverses,
            reason_code: 1,
        }];
        target = h.commit(reversal).entry_ref();
    }
    h.hold(h.expense_legs(500), b"reservation-is-separate");
    let periods = [h.march.clone()];
    let ordinary = period_activity(&h.db, &h.book, &periods, None).unwrap();
    let unfiltered =
        period_activity_excluding_classes(&h.db, &h.book, &periods, None, &[]).unwrap();
    assert_eq!(
        ordinary, unfiltered,
        "ordinary activity has unchanged semantics"
    );
    let filtered =
        period_activity_excluding_classes(&h.db, &h.book, &periods, None, &[EntryClass::ADJUSTING])
            .unwrap();
    let expense = filtered
        .rows
        .iter()
        .find(|row| row.account == h.rent)
        .unwrap();
    assert_eq!((expense.debits, expense.credits), (100, 0));
    assert_eq!((expense.debits_pending, expense.credits_pending), (500, 0));
    assert_eq!(filtered.unit_totals[&h.usd.0], (100, 100));
    let historical = period_activity_excluding_classes(
        &h.db,
        &h.book,
        &periods,
        Some(before_reversal),
        &[EntryClass::ADJUSTING],
    )
    .unwrap();
    assert_eq!(historical.unit_totals[&h.usd.0], (100, 100));
    assert!(
        historical
            .pending_unit_totals
            .values()
            .all(|totals| *totals == (0, 0))
    );

    // XBRL's cumulative income uses this same lineage law through an as-of
    // cutoff, retaining separate pending columns and the historical pin.
    let through = DateDay::from_ymd(2026, 3, 31).unwrap();
    let cumulative = fa_registers::activity_as_of_excluding_classes(
        &h.db,
        &h.book,
        through,
        None,
        &[EntryClass::ADJUSTING],
    )
    .unwrap();
    assert!(cumulative.activity);
    assert_eq!(cumulative.effective_through, Some(through));
    assert_eq!(cumulative.rows, filtered.rows);
    assert_eq!(cumulative.unit_totals, filtered.unit_totals);
    assert_eq!(cumulative.pending_unit_totals, filtered.pending_unit_totals);
    let cumulative_before = fa_registers::activity_as_of_excluding_classes(
        &h.db,
        &h.book,
        through,
        Some(before_reversal),
        &[EntryClass::ADJUSTING],
    )
    .unwrap();
    assert_eq!(cumulative_before.rows, historical.rows);
    let too_early = fa_registers::activity_as_of_excluding_classes(
        &h.db,
        &h.book,
        DateDay::from_ymd(2026, 3, 14).unwrap(),
        None,
        &[EntryClass::ADJUSTING],
    )
    .unwrap();
    assert!(too_early.rows.is_empty());

    // Functional income must apply the same policy through both reversals;
    // filtering only the visible Reversal class would reintroduce the expense.
    let functional = fold_period_functional_excluding_classes(
        &h.db,
        &h.book,
        &h.march,
        None,
        &[EntryClass::ADJUSTING],
    )
    .unwrap();
    assert_eq!(functional.entries, 1);
    assert_eq!(functional.total_debits().unwrap(), 100);
    assert_eq!(functional.total_credits().unwrap(), 100);
    let expense = functional
        .cells
        .iter()
        .find(|cell| cell.key.account == h.rent)
        .unwrap();
    assert_eq!((expense.debits, expense.credits), (100, 0));
    let reserved = functional
        .pending
        .iter()
        .find(|cell| cell.key.account == h.rent)
        .unwrap();
    assert_eq!((reserved.debits, reserved.credits), (500, 0));
    verify_functional_fold_excluding_classes(
        &h.db,
        &h.book,
        &h.march,
        &[EntryClass::ADJUSTING],
        &functional,
    )
    .unwrap();
    let functional_history = fold_period_functional_excluding_classes(
        &h.db,
        &h.book,
        &h.march,
        Some(before_reversal),
        &[EntryClass::ADJUSTING],
    )
    .unwrap();
    assert_eq!(functional_history.cells, functional.cells);
    assert!(functional_history.pending.is_empty());

    let all = fold_period_functional(&h.db, &h.book, &h.march, None).unwrap();
    assert_eq!(
        fold_period_functional_excluding_classes(&h.db, &h.book, &h.march, None, &[]).unwrap(),
        all,
        "an empty policy preserves the legacy functional fold, including its digest"
    );
    let no_closing = fold_period_functional_excluding_classes(
        &h.db,
        &h.book,
        &h.march,
        None,
        &[EntryClass::CLOSING],
    )
    .unwrap();
    assert_eq!(no_closing.cells, all.cells);
    assert_ne!(no_closing.fold_digest, all.fold_digest);
    assert!(
        verify_functional_fold_excluding_classes(
            &h.db,
            &h.book,
            &h.march,
            &[EntryClass::CLOSING],
            &all,
        )
        .is_err(),
        "equal amounts cannot substitute for the requested accounting policy"
    );
    let no_adjustments_or_holds = fold_period_functional_excluding_classes(
        &h.db,
        &h.book,
        &h.march,
        None,
        &[
            EntryClass::PENDING,
            EntryClass::ADJUSTING,
            EntryClass::ADJUSTING,
        ],
    )
    .unwrap();
    assert!(no_adjustments_or_holds.pending.is_empty());
    assert_eq!(no_adjustments_or_holds.cells, functional.cells);
    verify_functional_fold_excluding_classes(
        &h.db,
        &h.book,
        &h.march,
        &[EntryClass::ADJUSTING, EntryClass::PENDING],
        &no_adjustments_or_holds,
    )
    .unwrap();

    let fold = h.materialize_march();
    let cell = fold
        .cells
        .iter()
        .find(|cell| cell.key.account == h.rent)
        .unwrap();
    let mut corrupt = WriteBatch::new(relation::IN_PERIOD);
    corrupt.set_vertex_property(
        register_vid(h.book.book_id, &cell.key),
        property::DEBITS_POSTED,
        Some(scalar_bytes(9_999i128.to_le_bytes().to_vec())),
    );
    h.write_derived(corrupt);
    h.assert_not_green("the planted register amount is detected");
    let after =
        period_activity_excluding_classes(&h.db, &h.book, &periods, None, &[EntryClass::ADJUSTING])
            .unwrap();
    assert_eq!(after.rows, filtered.rows);
    assert_eq!(after.unit_totals, filtered.unit_totals);
    assert_eq!(after.pending_unit_totals, filtered.pending_unit_totals);
    let functional_after = fold_period_functional_excluding_classes(
        &h.db,
        &h.book,
        &h.march,
        None,
        &[EntryClass::ADJUSTING],
    )
    .unwrap();
    assert_eq!(functional_after.cells, functional.cells);
    assert_eq!(functional_after.pending, functional.pending);
    assert_eq!(functional_after.fold_digest, functional.fold_digest);
}

#[test]
fn trial_balance_nets_to_zero_per_unit_and_names_accounts() {
    let mut h = harness();
    h.post_rent(1_000, b"r1");
    h.post_rent(250, b"r2");
    let tb = trial_balance(&h.db, &h.book, &[h.march.clone()]).unwrap();
    assert!(tb.is_balanced());
    assert_eq!(tb.unit_totals.get(&h.usd.0), Some(&(1_250, 1_250)));
    assert_eq!(tb.rows.len(), 2);
    assert_eq!(
        (
            tb.rows[0].code.as_str(),
            tb.rows[0].debits,
            tb.rows[0].credits
        ),
        ("1000", 0, 1_250)
    );
    assert_eq!(
        (
            tb.rows[1].code.as_str(),
            tb.rows[1].debits,
            tb.rows[1].credits
        ),
        ("6000", 1_250, 0)
    );
    assert!(tb.rows[0].account_type.is_stock() && tb.rows[1].account_type.is_flow());
}

#[test]
fn empty_period_verifies_and_rebuild_does_not_invent_cells_or_postings() {
    let mut h = harness();
    let before = h.db.frontier().unwrap();
    let v = verify_period(&h.db, &h.book, &h.march).unwrap();
    assert!(
        v.is_green(),
        "empty journal and empty stored set must agree: {v:?}"
    );
    assert_eq!(v.cells_checked, 0);
    assert_eq!(v.cache_status, CacheStatus::Uninitialized);
    assert_eq!(v.verified_through, None);
    let fold = h.materialize_march();
    assert!(fold.cells.is_empty());
    assert_eq!(fold.entries, 0);
    assert_eq!(fold.watermark, None);
    assert_eq!(h.db.frontier().unwrap(), before, "no empty rebuild write");
    let ctx = h.ctx();
    let advanced = h
        .runtime
        .block_on(fa_registers::advance(&mut h.db, &ctx, &h.book, &h.march))
        .unwrap();
    let v = verify_period(&h.db, &h.book, &h.march).unwrap();
    assert!(v.is_green() && !v.stale, "{v:?}");
    assert_eq!(v.cache_status, CacheStatus::Verified);
    assert_eq!(v.verified_through, Some(advanced.through));
    assert_eq!(v.lag_entries, 0);
    assert_eq!(advanced.fold.watermark, None);
    assert!(advanced.published_at > advanced.through);
    // The twin: a real Entry after publication creates lag, even though
    // the verified empty prefix still has no monetary watermark.
    h.post_rent(7, b"after-empty-advance");
    let v = verify_period(&h.db, &h.book, &h.march).unwrap();
    assert!(v.is_green() && v.stale, "{v:?}");
    assert_eq!(v.verified_through, Some(advanced.through));
    assert_eq!(v.lag_entries, 1);
}

#[test]
fn prefix_verification_checks_large_entry_fragments_without_counting_them_as_entries() {
    use fa_registers::functional_maintainer;

    let mut h = harness();
    let ctx = h.ctx();
    let legs: Vec<_> = (0..64).flat_map(|_| h.expense_legs(1)).collect();
    let initial_lag = verify_period(&h.db, &h.book, &h.march).unwrap().lag_entries;
    let posted = h.commit(h.proposal(legs.clone(), b"checked-large-entry", EntryClass::ORIGINAL));
    let fragment = h
        .db
        .vertices()
        .unwrap()
        .into_iter()
        .find(|row| {
            row.labels.contains(&label::ENTRY_FRAGMENT) && row.created_at == posted.recorded_at()
        })
        .expect("the posting has immutable payload fragments");
    let native = verify_period(&h.db, &h.book, &h.march).unwrap();
    let functional =
        functional_maintainer::verify(&h.db, &ctx.query(), &h.book, &h.march, None).unwrap();
    assert_eq!(native.lag_entries, initial_lag + 1);
    assert_eq!(functional.lag_entries, native.lag_entries);

    h.materialize_march();
    h.runtime
        .block_on(functional_maintainer::advance(
            &mut h.db, &ctx, &h.book, &h.march,
        ))
        .unwrap();
    h.commit(h.proposal(legs, b"unread-large-entry", EntryClass::ORIGINAL));
    let clean = h.db.frontier().unwrap();
    let native = verify_period(&h.db, &h.book, &h.march).unwrap();
    let functional =
        functional_maintainer::verify(&h.db, &ctx.query(), &h.book, &h.march, Some(clean)).unwrap();
    assert!(native.is_green() && native.stale, "{native:?}");
    assert!(
        functional.drift.is_empty() && functional.stale,
        "{functional:?}"
    );
    assert_eq!(native.lag_entries, 1);
    assert_eq!(functional.lag_entries, 1);

    let mut tamper = WriteBatch::new(relation::IN_BOOK);
    tamper.set_vertex_property(
        fragment.vid,
        property::FA_PAYLOAD,
        Some(scalar_bytes(vec![0xff])),
    );
    h.write_derived(tamper);
    let native = verify_period_with_context(&h.db, &ctx.query(), &h.book, &h.march).unwrap();
    let functional =
        functional_maintainer::verify(&h.db, &ctx.query(), &h.book, &h.march, None).unwrap();
    assert_eq!(native.cache_status, CacheStatus::Corrupt, "{native:?}");
    assert_eq!(native.verified_through, None);
    let expected = format!(
        "journal entry fragment {:032x} changed or disappeared",
        fragment.vid.0
    );
    assert!(
        native
            .projection_errors
            .iter()
            .any(|f| f.contains(&expected)),
        "{native:?}"
    );
    assert!(
        functional.drift.iter().any(|f| f.contains(&expected)),
        "{functional:?}"
    );
    assert_eq!(native.lag_entries, 1);
    assert_eq!(functional.lag_entries, 1);
    let earlier =
        functional_maintainer::verify(&h.db, &ctx.query(), &h.book, &h.march, Some(clean)).unwrap();
    assert!(earlier.drift.is_empty() && earlier.stale, "{earlier:?}");
    assert_eq!(earlier.lag_entries, 1);
}

/// fa-0hs4.5: a period that holds entries but was never materialized has no
/// cache to disagree with the journal. It is uninitialized lag, green and
/// stale, on both verification paths, never corruption. Materialized cells
/// that disagree with the refold are still corruption.
#[test]
fn an_unmaterialized_period_with_entries_is_stale_lag_not_corruption() {
    let mut h = harness();
    h.post_rent(1_000, b"never-materialized");
    let ctx = h.ctx();
    for v in [
        verify_period(&h.db, &h.book, &h.march).unwrap(),
        fa_registers::verify_period_with_context(&h.db, &ctx.query(), &h.book, &h.march).unwrap(),
    ] {
        assert!(v.is_green(), "an absent cache is not drift: {v:?}");
        assert_eq!(v.cache_status, CacheStatus::Uninitialized, "{v:?}");
        assert!(v.drift.is_empty() && v.pending_drift.is_empty(), "{v:?}");
        assert_eq!(v.cells_checked, 0, "{v:?}");
        assert_eq!(v.verified_through, None, "{v:?}");
        assert!(
            v.stale && v.lag_entries >= 1,
            "every entry is unread: {v:?}"
        );
    }

    // Planted negative: materialize, then tamper with a stored cell.
    let fold = h.materialize_march();
    assert_eq!(
        verify_period(&h.db, &h.book, &h.march)
            .unwrap()
            .cache_status,
        CacheStatus::Verified
    );
    let cash_key = fold
        .cells
        .iter()
        .find(|c| c.key.account == h.cash)
        .unwrap()
        .key
        .clone();
    let mut tamper = WriteBatch::new(relation::IN_PERIOD);
    tamper.set_vertex_property(
        register_vid(h.book.book_id, &cash_key),
        property::CREDITS_POSTED,
        Some(CanonicalScalar::bytes(7i128.to_le_bytes().to_vec()).unwrap()),
    );
    h.write_derived(tamper);
    for v in [
        verify_period(&h.db, &h.book, &h.march).unwrap(),
        fa_registers::verify_period_with_context(&h.db, &ctx.query(), &h.book, &h.march).unwrap(),
    ] {
        assert!(!v.is_green(), "{v:?}");
        assert_eq!(v.cache_status, CacheStatus::Corrupt, "{v:?}");
        assert_eq!(v.drift.len(), 1, "{v:?}");
    }
}

#[test]
fn a_missing_cache_header_cannot_certify_surviving_cells() {
    let mut h = harness();
    h.post_rent(17, b"missing-header");
    h.materialize_march();
    assert!(verify_period(&h.db, &h.book, &h.march).unwrap().is_green());
    let mut write = WriteBatch::new(relation::IN_PERIOD);
    write.delete_vertex(fa_registers::maintainer::state_vid(
        h.book.book_id,
        &h.march,
    ));
    h.write_derived(write);
    let v = verify_period(&h.db, &h.book, &h.march).unwrap();
    assert!(!v.is_green());
    assert_eq!(v.cache_status, CacheStatus::Corrupt);
    assert_eq!(v.verified_through, None);
    assert!(
        v.projection_errors
            .iter()
            .any(|error| error.contains("maintenance header"))
    );
}

#[test]
fn a_checksummed_cursor_before_period_creation_is_corruption() {
    let mut h = harness();
    let ctx = h.ctx();
    let initialized = h
        .runtime
        .block_on(fa_registers::advance(&mut h.db, &ctx, &h.book, &h.march))
        .unwrap();
    assert!(initialized.through.0 > 0);
    assert!(verify_period(&h.db, &h.book, &h.march).unwrap().is_green());
    let state = fa_registers::maintainer::state_vid(h.book.book_id, &h.march);
    let row = h.db.vertex(state).unwrap().unwrap();
    let mut payload = fa_journal::rows::bytes(&row, property::FA_PAYLOAD, "state").unwrap();
    assert_eq!(&payload[..4], b"FARS");
    assert_eq!(&payload[6..14], &initialized.through.0.to_le_bytes());
    payload[6..14].copy_from_slice(&0u64.to_le_bytes());
    let mut digest = fgdb_crypto::Hasher::new();
    digest.update(b"fa:register-state-payload:v1");
    digest.update(&h.book.book_id.0);
    digest.update(&(h.march.len() as u64).to_le_bytes());
    digest.update(h.march.as_bytes());
    digest.update(&payload);
    let mut write = WriteBatch::new(relation::IN_PERIOD);
    write.set_vertex_property(
        state,
        property::FA_PAYLOAD,
        Some(CanonicalScalar::bytes(payload).unwrap()),
    );
    write.set_vertex_property(
        state,
        property::FA_DIGEST,
        Some(CanonicalScalar::bytes(digest.finalize().0.to_vec()).unwrap()),
    );
    h.write_derived(write);
    let before = h.db.frontier().unwrap();
    let v = verify_period(&h.db, &h.book, &h.march).unwrap();
    assert!(!v.is_green());
    assert_eq!(v.cache_status, CacheStatus::Corrupt);
    assert_eq!(v.verified_through, None);
    assert!(
        v.projection_errors
            .iter()
            .any(|e| e.contains("cursor predates its period"))
    );
    assert!(matches!(
        h.runtime
            .block_on(fa_registers::advance(&mut h.db, &ctx, &h.book, &h.march)),
        Err(RegisterError::ProjectionDrift(_))
    ));
    assert_eq!(h.db.frontier().unwrap(), before);
    h.runtime
        .block_on(fa_registers::rebuild(&mut h.db, &ctx, &h.book, &h.march))
        .unwrap();
    let repaired = verify_period(&h.db, &h.book, &h.march).unwrap();
    assert!(repaired.is_green() && !repaired.stale);
}

#[test]
fn incremental_advance_detects_phantom_cell_and_missing_membership() {
    // 1. After a caught-up advance, planting a phantom REGISTER cell for the
    //    same period must invalidate load_for_advance's O(delta) fast path and
    //    surface ProjectionDrift (never silently keep the phantom cell).
    let mut h = harness();
    h.post_rent(1_000, b"adv-phantom-1");
    let ctx = h.ctx();
    let first = h
        .runtime
        .block_on(fa_registers::advance(&mut h.db, &ctx, &h.book, &h.march))
        .expect("initial advance");
    assert!(first.wrote);
    let _phantom = h.plant_zero_phantom(&first.fold, true);
    h.post_rent(500, b"adv-phantom-2");
    let err = h
        .runtime
        .block_on(fa_registers::advance(&mut h.db, &ctx, &h.book, &h.march))
        .expect_err("phantom register cell planted after caught-up advance must be detected");
    assert!(
        matches!(err, RegisterError::ProjectionDrift(_)),
        "expected ProjectionDrift, got {err:?}"
    );

    // 2. After a caught-up advance, deleting an active cell's IN_PERIOD edge
    //    must also invalidate load_for_advance's fast path (DeleteEdge in
    //    suffix) rather than skipping membership verification.
    let mut h2 = harness();
    h2.post_rent(1_000, b"adv-edge-1");
    let ctx2 = h2.ctx();
    let adv1 = h2
        .runtime
        .block_on(fa_registers::advance(
            &mut h2.db, &ctx2, &h2.book, &h2.march,
        ))
        .expect("initial advance 2");
    let pvid = period_vid(&h2.book.calendar.id, &h2.march);
    let cell_vid = register_vid(h2.book.book_id, &adv1.fold.cells[0].key);
    let mut del = WriteBatch::new(relation::IN_PERIOD);
    let mut deleted_any = false;
    for edge in h2.db.edges().unwrap() {
        if edge.entry.relation == relation::IN_PERIOD
            && edge.entry.src == cell_vid
            && edge.entry.dst == pvid
        {
            del.delete_edge(edge.entry.eid);
            deleted_any = true;
        }
    }
    assert!(deleted_any, "expected IN_PERIOD edge for materialized cell");
    h2.write_derived(del);
    h2.post_rent(250, b"adv-edge-2");
    let adv2_res = h2.runtime.block_on(fa_registers::advance(
        &mut h2.db, &ctx2, &h2.book, &h2.march,
    ));
    assert!(
        adv2_res.is_err()
            || verify_period(&h2.db, &h2.book, &h2.march)
                .unwrap()
                .is_green(),
        "deleted IN_PERIOD edge must either surface drift or repair cleanly: {adv2_res:?}"
    );
}

#[test]
fn a_register_linked_to_another_period_is_detected_and_unlinked() {
    // fa-rbs3: membership is looked up by source from one edge scan; a cell
    // also linked to another period must still be found by both verify and
    // materialize, and only that stray edge removed.
    let mut h = harness();
    h.post_rent(123, b"rent");
    let fold = h.materialize_march();
    let rvid = register_vid(h.book.book_id, &fold.cells[0].key);
    let march = period_vid(&h.book.calendar.id, &h.march);
    let april = period_vid(&h.book.calendar.id, "FY2026-P04");
    let stray = fa_journal::rows::edge_id(relation::IN_PERIOD, rvid, april);
    let mut batch = WriteBatch::new(relation::IN_PERIOD);
    batch.add_edge(stray, rvid, april, vec![]);
    h.write_derived(batch);
    h.assert_not_green("a register also linked to another period");
    assert_eq!(h.materialize_march(), fold);
    assert!(
        h.db.edge(stray).unwrap().is_none(),
        "the stray membership is removed"
    );
    assert!(
        h.db.in_neighbours(march, relation::IN_PERIOD)
            .unwrap()
            .contains(&rvid),
        "the period's own membership stays"
    );
}

#[test]
fn materialize_refuses_stale_or_modified_folds_without_writing() {
    let mut h = harness();
    h.post_rent(1_000, b"r1");
    let stale = h.materialize_march();
    h.post_rent(25, b"r2");
    let current = fold_period(&h.db, &h.book, &h.march).unwrap();
    let mut modified = current.clone();
    modified.cells[0].entry_count += 1;
    let ctx = h.ctx();
    for (fault, supplied) in [("stale", stale), ("modified", modified)] {
        let before = h.db.frontier().unwrap();
        let result = h
            .runtime
            .block_on(async { materialize(&mut h.db, &ctx, &h.book, &supplied).await });
        assert!(
            result.is_err(),
            "{fault} caller-supplied Fold was persisted"
        );
        assert_eq!(
            h.db.frontier().unwrap(),
            before,
            "{fault} rejection wrote state"
        );
        assert_eq!(fold_period(&h.db, &h.book, &h.march).unwrap(), current);
    }
    assert_eq!(h.materialize_march(), current);
}

/// Compare both served entry points with the independent literal selector at
/// the same snapshot. Topology damage must not change either report, and reads
/// never repair derived state or publish a new accounting coordinate.
fn assert_served_reports_match_payloads(
    h: &Harness,
    periods: &[String],
    at: CommitSeq,
    maintained: bool,
) {
    let before = h.db.frontier().unwrap();
    let stock = trial_balance_at(&h.db, &h.book, periods, Some(at)).unwrap();
    let activity = period_activity(&h.db, &h.book, periods, Some(at)).unwrap();
    let ctx = h.ctx();
    let answers = [
        (
            fa_registers::trial_balance_served_at(&h.db, &h.book, periods, Some(at)).unwrap(),
            &stock,
        ),
        (
            fa_registers::trial_balance_served_at_with_context(
                &h.db,
                &ctx.query(),
                &h.book,
                periods,
                Some(at),
            )
            .unwrap(),
            &stock,
        ),
        (
            fa_registers::period_activity_served_at(&h.db, &h.book, periods, Some(at)).unwrap(),
            &activity,
        ),
        (
            fa_registers::period_activity_served_at_with_context(
                &h.db,
                &ctx.query(),
                &h.book,
                periods,
                Some(at),
            )
            .unwrap(),
            &activity,
        ),
    ];
    for ((actual, served), expected) in answers {
        assert_eq!(
            actual.canonical_bytes().unwrap(),
            expected.canonical_bytes().unwrap(),
            "snapshot {}: {served:?}",
            at.0
        );
        assert_eq!(&actual, expected);
        assert_eq!(
            matches!(&served, fa_registers::Served::Maintained(_)),
            maintained,
            "snapshot {}: {served:?}",
            at.0
        );
    }
    assert_eq!(h.db.frontier().unwrap(), before, "reads never publish");
}

#[test]
fn served_reports_do_not_mistake_a_missing_entry_period_edge_for_an_empty_period() {
    for pending in [false, true] {
        let mut h = harness();
        let selection = vec![h.march.clone()];
        let empty_at = h.db.frontier().unwrap();
        assert!(
            trial_balance_at(&h.db, &h.book, &selection, Some(empty_at))
                .unwrap()
                .rows
                .is_empty()
        );
        assert_served_reports_match_payloads(&h, &selection, empty_at, true);

        let posted = if pending {
            let legs = h.expense_legs(12_345);
            h.hold(legs, b"unmaintained-hold")
        } else {
            h.post_rent(12_345, b"unmaintained-rent")
        };
        let evid = posted.entry_ref().vid;
        let entry_before = h.db.vertex(evid).unwrap().unwrap();
        let uncached_at = h.db.frontier().unwrap();
        let expected = trial_balance_at(&h.db, &h.book, &selection, Some(uncached_at)).unwrap();
        let totals = if pending {
            &expected.pending_unit_totals
        } else {
            &expected.unit_totals
        };
        assert_eq!(totals.get(&h.usd.0), Some(&(12_345, 12_345)));
        assert!(
            h.db.vertex(fa_registers::maintainer::state_vid(
                h.book.book_id,
                &h.march
            ))
            .unwrap()
            .is_none(),
            "the first posting has no maintained cells that could mask the defect"
        );
        assert_served_reports_match_payloads(&h, &selection, uncached_at, false);

        let pvid = period_vid(&h.book.calendar.id, &h.march);
        let edge =
            h.db.edges()
                .unwrap()
                .into_iter()
                .find(|edge| {
                    edge.entry.src == evid
                        && edge.entry.dst == pvid
                        && edge.entry.relation == relation::IN_PERIOD
                })
                .expect("the posted entry has its derived period edge");
        let mut damage = WriteBatch::new(relation::IN_PERIOD);
        damage.delete_edge(edge.entry.eid);
        h.write_derived(damage);
        let damaged_at = h.db.frontier().unwrap();
        assert!(
            !h.db
                .in_neighbours(pvid, relation::IN_PERIOD)
                .unwrap()
                .contains(&evid)
        );
        assert_eq!(h.db.vertex(evid).unwrap(), Some(entry_before));
        assert_served_reports_match_payloads(&h, &selection, damaged_at, false);

        // Future postings and damage do not turn a historically empty,
        // unmaintained period into a populated one.
        assert_served_reports_match_payloads(&h, &selection, empty_at, true);
        assert_served_reports_match_payloads(&h, &selection, uncached_at, false);
    }
}

#[test]
fn served_stock_includes_an_earlier_period_without_its_book_membership_edge() {
    let mut h = harness();
    h.post_rent(12_345, b"march-stock");
    h.materialize_march();
    let april = h.open_april();
    let mut proposal = h.proposal(h.expense_legs(678), b"april-activity", EntryClass::ORIGINAL);
    proposal.effective_date = DateDay::from_ymd(2026, 4, 15).unwrap();
    h.commit(proposal);
    h.materialize_period(&april);

    let selection = vec![april];
    let march_selection = vec![h.march.clone()];
    let intact_at = h.db.frontier().unwrap();
    let stock = trial_balance_at(&h.db, &h.book, &selection, Some(intact_at)).unwrap();
    let activity = period_activity(&h.db, &h.book, &selection, Some(intact_at)).unwrap();
    assert_eq!(stock.unit_totals.get(&h.usd.0), Some(&(13_023, 13_023)));
    assert_eq!(activity.unit_totals.get(&h.usd.0), Some(&(678, 678)));
    assert_served_reports_match_payloads(&h, &selection, intact_at, true);
    assert_served_reports_match_payloads(&h, &march_selection, intact_at, true);

    let pvid = period_vid(&h.book.calendar.id, &h.march);
    let period_before = h.db.vertex(pvid).unwrap().unwrap();
    let root = fa_journal::rows::book_root();
    let edge =
        h.db.edges()
            .unwrap()
            .into_iter()
            .find(|edge| {
                edge.entry.src == pvid
                    && edge.entry.dst == root
                    && edge.entry.relation == relation::IN_BOOK
            })
            .expect("March has a derived book membership edge");
    let mut damage = WriteBatch::new(relation::IN_BOOK);
    damage.delete_edge(edge.entry.eid);
    h.write_derived(damage);
    let damaged_at = h.db.frontier().unwrap();
    assert!(
        !h.db
            .in_neighbours(root, relation::IN_BOOK)
            .unwrap()
            .contains(&pvid)
    );
    assert_eq!(h.db.vertex(pvid).unwrap(), Some(period_before));

    // A stock selected through April still includes March. The explicit
    // period activity and the intact historical snapshots remain exact too.
    for at in [intact_at, damaged_at] {
        assert_served_reports_match_payloads(&h, &selection, at, true);
        assert_served_reports_match_payloads(&h, &march_selection, at, true);
    }
}

#[test]
fn served_reports_keep_intact_account_metadata_without_book_membership_edges() {
    let mut h = harness();
    h.post_rent(12_345, b"account-membership");
    h.materialize_march();
    let selection = vec![h.march.clone()];
    let intact_at = h.db.frontier().unwrap();
    assert_served_reports_match_payloads(&h, &selection, intact_at, true);

    let root = fa_journal::rows::book_root();
    let accounts_before = [h.cash, h.rent].map(|vid| h.db.vertex(vid).unwrap().unwrap());
    let edges = h.db.edges().unwrap();
    let mut damage = WriteBatch::new(relation::IN_BOOK);
    for account in &accounts_before {
        let edge = edges
            .iter()
            .find(|edge| {
                edge.entry.src == account.vid
                    && edge.entry.dst == root
                    && edge.entry.relation == relation::IN_BOOK
            })
            .expect("the account has a derived book membership edge");
        damage.delete_edge(edge.entry.eid);
    }
    h.write_derived(damage);
    let damaged_at = h.db.frontier().unwrap();
    let linked = h.db.in_neighbours(root, relation::IN_BOOK).unwrap();
    for account in accounts_before {
        assert!(!linked.contains(&account.vid));
        assert_eq!(h.db.vertex(account.vid).unwrap(), Some(account));
    }
    for at in [intact_at, damaged_at] {
        assert_served_reports_match_payloads(&h, &selection, at, true);
    }
}

#[test]
fn folding_periods_together_equals_folding_each_alone() {
    let mut h = harness();
    let april = h.open_april();
    let march = h.march.clone();
    h.post_rent(1_200, b"march-rent");
    let voided = h.hold(h.expense_legs(700), b"march-hold-voided");
    h.hold(h.expense_legs(900), b"march-hold-kept");
    let mut april_rent = h.proposal(h.expense_legs(300), b"april-rent", EntryClass::ORIGINAL);
    april_rent.effective_date = DateDay::from_ymd(2026, 4, 15).unwrap();
    let before_void = h.commit(april_rent).recorded_at();
    // An April void of a March hold moves March's fold from an April entry.
    let mut void = h.proposal(Vec::new(), b"april-void", EntryClass::RESOLUTION);
    void.effective_date = DateDay::from_ymd(2026, 4, 15).unwrap();
    void.control = Some(ControlPayload::ReservationRelease);
    void.pending = Some(Pending {
        timeout_ns: None,
        resolution_of: Some(voided.entry_ref()),
        disposition: Some(Disposition::Voids),
    });
    h.commit(void);
    for known_at in [None, Some(before_void)] {
        let alone: Vec<Fold> = [march.as_str(), april.as_str()]
            .iter()
            .map(|period| fold_period_at(&h.db, &h.book, period, known_at).unwrap())
            .collect();
        let together = fold_periods_at(&h.db, &h.book, &[&march, &april], known_at).unwrap();
        assert_eq!(together, alone, "known at {known_at:?}");
        // The request's order is kept, and a repeated code repeats its fold.
        let reordered =
            fold_periods_at(&h.db, &h.book, &[&april, &march, &april], known_at).unwrap();
        assert_eq!(
            reordered,
            vec![alone[1].clone(), alone[0].clone(), alone[1].clone()]
        );
    }
    let [m, a] =
        <[Fold; 2]>::try_from(fold_periods_at(&h.db, &h.book, &[&march, &april], None).unwrap())
            .unwrap();
    assert_cell(&m.cells, h.rent, (1_200, 0, 1));
    assert_cell(&m.pending, h.rent, (900, 0, 1));
    assert_cell(&a.cells, h.rent, (300, 0, 1));
    assert!(a.pending.is_empty());
    // A period the book does not declare is refused as a single fold refuses it.
    assert_eq!(
        format!(
            "{:?}",
            fold_periods_at(&h.db, &h.book, &[&march, "FY2099-P01"], None).unwrap_err()
        ),
        format!(
            "{:?}",
            fold_period_at(&h.db, &h.book, "FY2099-P01", None).unwrap_err()
        )
    );
    assert_eq!(
        fold_periods_at(&h.db, &h.book, &[], None).unwrap(),
        Vec::<Fold>::new()
    );
}

#[test]
fn verifying_periods_together_equals_verifying_each_alone() {
    let mut h = harness();
    let april = h.open_april();
    let march = h.march.clone();
    let unused = h
        .book
        .calendar
        .periods_for_year(2026)
        .unwrap()
        .into_iter()
        .find(|p| p.kind == PeriodKind::Normal && p.code != march && p.code != april)
        .unwrap()
        .code;
    // March is materialized and then posted to: green, stale by one entry.
    h.post_rent(1_000, b"march-1");
    h.materialize_march();
    h.post_rent(5, b"march-2");
    // April is materialized and one stored cell then rewritten: corrupt.
    let mut april_rent = h.proposal(h.expense_legs(300), b"april-1", EntryClass::ORIGINAL);
    april_rent.effective_date = DateDay::from_ymd(2026, 4, 15).unwrap();
    h.commit(april_rent);
    let april_fold = h.materialize_period(&april);
    let mut batch = WriteBatch::new(relation::IN_PERIOD);
    batch.set_vertex_property(
        register_vid(h.book.book_id, &april_fold.cells[0].key),
        property::DEBITS_POSTED,
        Some(CanonicalScalar::bytes(7i128.to_le_bytes().to_vec()).unwrap()),
    );
    let ctx = h.ctx();
    h.runtime
        .block_on(async { h.db.write(&ctx.commit(), batch).await })
        .expect("tamper write");
    let query = ctx.query();
    let periods = [march.as_str(), april.as_str(), unused.as_str()];
    let alone: Vec<Verification> = periods
        .iter()
        .map(|period| verify_period_with_context(&h.db, &query, &h.book, period).unwrap())
        .collect();
    assert!(alone[0].is_green() && alone[0].stale, "{:?}", alone[0]);
    // Lag is book-wide: March's second post and April's post.
    assert_eq!(alone[0].lag_entries, 2);
    assert_eq!(alone[1].cache_status, CacheStatus::Corrupt);
    assert_eq!(alone[1].drift.len(), 1);
    assert_eq!(alone[2].cache_status, CacheStatus::Uninitialized);
    let together: Vec<Verification> = verify_periods_with_context(&h.db, &query, &h.book, &periods)
        .into_iter()
        .map(Result::unwrap)
        .collect();
    assert_eq!(together, alone);
    let (counted, work) = verify_periods_with_context_counted(&h.db, &query, &h.book, &periods);
    assert_eq!(
        counted.into_iter().map(Result::unwrap).collect::<Vec<_>>(),
        alone
    );
    assert_eq!(work.vertex_scans, 1, "{work:?}");
    assert_eq!(work.edge_scans, 1, "{work:?}");
    // A period the book does not declare ends the results with the error
    // verifying it alone gives; the periods after it are not verified.
    let stopped =
        verify_periods_with_context(&h.db, &query, &h.book, &[&march, "FY2099-P01", &april]);
    assert_eq!(stopped.len(), 2);
    assert_eq!(stopped[0].as_ref().unwrap(), &alone[0]);
    assert_eq!(
        format!("{:?}", stopped[1].as_ref().unwrap_err()),
        format!(
            "{:?}",
            verify_period_with_context(&h.db, &query, &h.book, "FY2099-P01").unwrap_err()
        )
    );
}

#[test]
fn verifying_many_initialized_periods_scans_the_current_projection_once() {
    let mut h = harness();
    let april = h.open_april();
    h.post_rent(1_000, b"shared-scan-march");
    let mut entry = h.proposal(
        h.expense_legs(300),
        b"shared-scan-april",
        EntryClass::ORIGINAL,
    );
    entry.effective_date = DateDay::from_ymd(2026, 4, 15).unwrap();
    h.commit(entry);
    let periods: Vec<_> = h
        .book
        .calendar
        .periods_for_year(2026)
        .unwrap()
        .into_iter()
        .filter(|period| period.kind == PeriodKind::Normal)
        .map(|period| period.code)
        .collect();
    assert_eq!(periods.len(), 12);
    assert!(periods.contains(&h.march) && periods.contains(&april));
    let selected: Vec<_> = periods.iter().map(String::as_str).collect();
    let ctx = h.ctx();
    let query = ctx.query();
    // Initialize every header, including empty periods. Otherwise absent
    // headers would skip load(), concealing a per-initialized-period scan.
    for result in h
        .runtime
        .block_on(rebuild_periods(&mut h.db, &ctx, &h.book, &selected))
    {
        assert!(result.expect("initialize maintenance state").wrote);
    }
    let expected_vertices = h.db.vertices().unwrap().len();
    let expected_edges = h.db.edges().unwrap().len();
    let mut independent = Vec::new();
    let mut candidate_work = Vec::new();
    let mut independent_work = fa_registers::ProjectionReadWork::default();
    for period in &selected {
        let (results, work) =
            verify_periods_with_context_counted(&h.db, &query, &h.book, &[*period]);
        independent.extend(results.into_iter().map(Result::unwrap));
        independent_work.vertex_scans += work.vertex_scans;
        independent_work.vertices_read += work.vertices_read;
        independent_work.edge_scans += work.edge_scans;
        independent_work.edges_read += work.edges_read;
        independent_work.candidate_rows_examined += work.candidate_rows_examined;
        candidate_work.push(work.candidate_rows_examined);
    }
    assert!(
        independent
            .iter()
            .all(|result| { result.is_green() && result.cache_status == CacheStatus::Verified })
    );
    assert_eq!(independent_work.vertex_scans, selected.len());
    assert_eq!(independent_work.edge_scans, selected.len());
    for count in [1, 4, selected.len()] {
        let (results, work) =
            verify_periods_with_context_counted(&h.db, &query, &h.book, &selected[..count]);
        let actual: Vec<_> = results.into_iter().map(Result::unwrap).collect();
        assert_eq!(actual, independent[..count]);
        assert_eq!(work.vertex_scans, 1, "periods={count}: {work:?}");
        assert_eq!(work.edge_scans, 1, "periods={count}: {work:?}");
        assert_eq!(work.vertices_read, expected_vertices);
        assert_eq!(work.edges_read, expected_edges);
        assert_eq!(
            work.candidate_rows_examined,
            candidate_work[..count].iter().sum::<usize>()
        );
        eprintln!("register verification periods={count}: {work:?}");
    }
    assert_eq!(
        independent_work.vertices_read,
        expected_vertices * selected.len()
    );
    assert_eq!(independent_work.edges_read, expected_edges * selected.len());
    assert!(independent_work.candidate_rows_examined > 0);
    let (empty, work) = verify_periods_with_context_counted(&h.db, &query, &h.book, &[]);
    assert!(empty.is_empty());
    assert_eq!(work, fa_registers::ProjectionReadWork::default());
}

/// Proving a period refolds the journal at its cursor and at every retained
/// checkpoint. One read answers for all of those prefixes (fa-v2jx), and each
/// result is still the one verifying that period alone gives.
#[test]
fn verifying_many_checkpoints_reads_the_journal_once() {
    use fa_journal::op_witness;
    use fa_registers::{checkpoint, functional_maintainer};
    use std::collections::BTreeSet;

    let mut h = harness();
    let april = h.open_april();
    let march = h.march.clone();
    let periods = [march.as_str(), april.as_str()];
    let mut scans = Vec::new();
    for round in 1..=3u8 {
        let amount = i128::from(round) * 100;
        h.post_rent(amount, &[b'm', round]);
        let mut entry = h.proposal(h.expense_legs(amount), &[b'a', round], EntryClass::ORIGINAL);
        entry.effective_date = DateDay::from_ymd(2026, 4, 15).unwrap();
        h.commit(entry);
        let ctx = h.ctx();
        for period in periods {
            h.runtime
                .block_on(fa_registers::advance(&mut h.db, &ctx, &h.book, period))
                .expect("advance the registers");
            h.runtime
                .block_on(functional_maintainer::advance(
                    &mut h.db, &ctx, &h.book, period,
                ))
                .expect("advance the functional registers");
        }

        // Every advance ended at its own commit and kept a checkpoint.
        let query = ctx.query();
        let head = h.db.frontier().unwrap();
        let mut prefixes = BTreeSet::new();
        for period in periods {
            prefixes.extend(
                checkpoint::refolded_prefixes(&h.db, &query, &h.book, period, head).unwrap(),
            );
        }
        assert_eq!(prefixes.len(), 2 * usize::from(round), "{prefixes:?}");

        let census = op_witness::begin();
        fold_period(&h.db, &h.book, &march).unwrap();
        let one_read = census.finish();
        assert!(one_read.rows_hashed > 0, "{one_read:?}");

        let census = op_witness::begin();
        let together: Vec<Verification> =
            verify_periods_with_context(&h.db, &query, &h.book, &periods)
                .into_iter()
                .map(Result::unwrap)
                .collect();
        let work = census.finish();
        assert_eq!(work.rows_hashed, one_read.rows_hashed, "{work:?}");
        scans.push(work.vertex_scans);
        let alone: Vec<Verification> = periods
            .iter()
            .map(|period| verify_period_with_context(&h.db, &query, &h.book, period).unwrap())
            .collect();
        assert_eq!(together, alone);
        assert!(together.iter().all(|v| v.is_green() && !v.stale));

        let census = op_witness::begin();
        let functional =
            functional_maintainer::verify_each(&h.db, &query, &h.book, &periods, None).unwrap();
        let work = census.finish();
        assert_eq!(work.rows_hashed, one_read.rows_hashed, "{work:?}");
        for (period, verified) in periods.iter().zip(&functional) {
            assert!(verified.available && verified.is_green() && !verified.stale);
            assert_eq!(
                verified,
                &functional_maintainer::verify(&h.db, &query, &h.book, period, None).unwrap()
            );
        }
    }
    assert!(scans.iter().all(|count| *count == scans[0]), "{scans:?}");
}

/// A shared read does not hold what a later commit changed. March's register
/// ends before the damage and April's after it, so March's prefix has to be
/// read for itself, and the finding is the one March alone gives (fa-v2jx).
#[test]
fn a_changed_entry_is_still_found_when_periods_are_verified_together() {
    use fa_registers::functional_maintainer;

    for deleted in [false, true] {
        let mut h = harness();
        let april = h.open_april();
        let march = h.march.clone();
        let entry = h.post_rent(1_000, b"changed-1").entry_ref().vid;
        h.post_rent(5, b"changed-2");
        // Built anew each time: advancing refuses a journal that was changed.
        let rebuild = |h: &mut Harness, period: &str| {
            let ctx = h.ctx();
            h.runtime
                .block_on(fa_registers::rebuild(&mut h.db, &ctx, &h.book, period))
                .expect("rebuild the registers");
            h.runtime
                .block_on(functional_maintainer::rebuild(
                    &mut h.db, &ctx, &h.book, period,
                ))
                .expect("rebuild the functional registers");
        };
        rebuild(&mut h, &march);
        let mut damage = WriteBatch::new(relation::IN_PERIOD);
        if deleted {
            damage.delete_vertex(entry);
        } else {
            damage.set_vertex_property(entry, property::WATERMARK, Some(CanonicalScalar::Int(1)));
        }
        h.write_derived(damage);
        rebuild(&mut h, &april);

        let ctx = h.ctx();
        let query = ctx.query();
        let periods = [march.as_str(), april.as_str()];
        let alone: Vec<Verification> = periods
            .iter()
            .map(|period| verify_period_with_context(&h.db, &query, &h.book, period).unwrap())
            .collect();
        assert!(
            !alone[0].is_green() && alone[1].is_green(),
            "deleted={deleted}: {alone:?}"
        );
        let together: Vec<Verification> =
            verify_periods_with_context(&h.db, &query, &h.book, &periods)
                .into_iter()
                .map(Result::unwrap)
                .collect();
        assert_eq!(together, alone, "deleted={deleted}");

        let functional: Vec<_> = periods
            .iter()
            .map(|period| {
                functional_maintainer::verify(&h.db, &query, &h.book, period, None).unwrap()
            })
            .collect();
        assert!(!functional[0].is_green(), "deleted={deleted}");
        assert_eq!(
            functional_maintainer::verify_each(&h.db, &query, &h.book, &periods, None).unwrap(),
            functional,
            "deleted={deleted}"
        );
    }
}

#[test]
fn verifying_entities_of_many_periods_reads_the_journal_once() {
    use fa_journal::op_witness;
    use fa_registers::{EntityVerification, verify_entities, verify_entities_each};

    let mut h = harness();
    let april = h.open_april();
    h.post_rent(1_000, b"entities-march-1");
    h.post_rent(5, b"entities-march-2");
    let before_april = h.db.frontier().unwrap();
    let mut entry = h.proposal(h.expense_legs(300), b"entities-april", EntryClass::ORIGINAL);
    entry.effective_date = DateDay::from_ymd(2026, 4, 15).unwrap();
    h.commit(entry);
    let periods: Vec<String> = h
        .book
        .calendar
        .periods_for_year(2026)
        .unwrap()
        .into_iter()
        .filter(|period| period.kind == PeriodKind::Normal)
        .map(|period| period.code)
        .collect();
    assert_eq!(periods.len(), 12);
    let selected: Vec<&str> = periods.iter().map(String::as_str).collect();
    let ctx = h.ctx();
    let query = ctx.query();
    for (known_at, in_april) in [(None, 1), (Some(before_april), 0)] {
        let mut alone = Vec::new();
        for period in &selected {
            let census = op_witness::begin();
            let verified = verify_entities(&h.db, &h.book, period, known_at).unwrap();
            let work = census.finish();
            assert_eq!(work.vertex_scans, 1, "{period}: {work:?}");
            assert!(verified.is_green(), "{verified:?}");
            let expected = if *period == h.march {
                2
            } else if *period == april {
                in_april
            } else {
                0
            };
            assert_eq!(verified.entries_checked, expected, "{verified:?}");
            alone.push(verified);
        }
        for count in [1, 4, selected.len()] {
            let census = op_witness::begin();
            let results =
                verify_entities_each(&h.db, &query, &h.book, &selected[..count], known_at);
            let work = census.finish();
            let together: Vec<EntityVerification> =
                results.into_iter().map(Result::unwrap).collect();
            assert_eq!(together, alone[..count]);
            assert_eq!(work.vertex_scans, 1, "periods={count}: {work:?}");
            // The rent and the cash account, however many legs name them.
            let accounts = if count == 1 { 0 } else { 2 };
            assert_eq!(work.point_reads, accounts, "periods={count}: {work:?}");
        }
    }
    // A period the book does not declare ends the results with the error
    // verifying it alone gives; the periods after it are not verified.
    let stopped = verify_entities_each(
        &h.db,
        &query,
        &h.book,
        &[&h.march, "FY2099-P01", &april],
        None,
    );
    assert_eq!(stopped.len(), 2);
    assert_eq!(
        stopped[0].as_ref().unwrap(),
        &verify_entities(&h.db, &h.book, &h.march, None).unwrap()
    );
    assert_eq!(
        format!("{:?}", stopped[1].as_ref().unwrap_err()),
        format!(
            "{:?}",
            verify_entities(&h.db, &h.book, "FY2099-P01", None).unwrap_err()
        )
    );
    assert!(verify_entities_each(&h.db, &query, &h.book, &[], None).is_empty());
}

/// A book whose March cache is stale, whose April cache has one rewritten
/// cell and whose third period was never materialized; `entangled` also
/// links a March register to April, so both periods would write it.
fn rebuild_book(entangled: bool) -> (Harness, [String; 3]) {
    let mut h = harness();
    let april = h.open_april();
    let march = h.march.clone();
    let unused = h
        .book
        .calendar
        .periods_for_year(2026)
        .unwrap()
        .into_iter()
        .find(|p| p.kind == PeriodKind::Normal && p.code != march && p.code != april)
        .unwrap()
        .code;
    h.post_rent(1_000, b"march-1");
    let march_fold = h.materialize_march();
    h.post_rent(5, b"march-2");
    let mut april_rent = h.proposal(h.expense_legs(300), b"april-1", EntryClass::ORIGINAL);
    april_rent.effective_date = DateDay::from_ymd(2026, 4, 15).unwrap();
    h.commit(april_rent);
    let april_fold = h.materialize_period(&april);
    let mut batch = WriteBatch::new(relation::IN_PERIOD);
    batch.set_vertex_property(
        register_vid(h.book.book_id, &april_fold.cells[0].key),
        property::DEBITS_POSTED,
        Some(CanonicalScalar::bytes(7i128.to_le_bytes().to_vec()).unwrap()),
    );
    if entangled {
        let rvid = register_vid(h.book.book_id, &march_fold.cells[0].key);
        let april_vid = period_vid(&h.book.calendar.id, &april);
        batch.add_edge(
            edge_id(relation::IN_PERIOD, rvid, april_vid),
            rvid,
            april_vid,
            vec![],
        );
    }
    h.write_derived(batch);
    (h, [march, april, unused])
}

#[test]
fn a_one_pass_rebuild_equals_every_per_period_rebuild() {
    for entangled in [false, true] {
        let (mut alone, periods) = rebuild_book(entangled);
        let (mut together, _) = rebuild_book(entangled);
        let codes: Vec<&str> = periods.iter().map(String::as_str).collect();
        // The entangled book is the planted negative: sharing is refused,
        // and each period is rebuilt alone.
        assert_eq!(
            rebuild_reads_are_shared(&together.db, &together.book, &codes),
            !entangled
        );
        let ctx = alone.ctx();
        let each: Vec<Advance> = codes
            .iter()
            .map(|period| {
                alone
                    .runtime
                    .block_on(rebuild(&mut alone.db, &ctx, &alone.book, period))
                    .unwrap()
            })
            .collect();
        let ctx = together.ctx();
        let once: Vec<Advance> = together
            .runtime
            .block_on(rebuild_periods(
                &mut together.db,
                &ctx,
                &together.book,
                &codes,
            ))
            .into_iter()
            .map(Result::unwrap)
            .collect();
        assert_eq!(once, each, "entangled={entangled}");
        assert!(each.iter().all(|advance| advance.rebuilt && advance.wrote));
        // The books are the same graph afterwards, every period green.
        assert_eq!(
            together.db.frontier().unwrap(),
            alone.db.frontier().unwrap()
        );
        assert_eq!(
            together.db.vertices().unwrap(),
            alone.db.vertices().unwrap()
        );
        assert_eq!(together.db.edges().unwrap(), alone.db.edges().unwrap());
        for period in &codes {
            let verified = verify_period(&together.db, &together.book, period).unwrap();
            assert!(verified.is_green() && !verified.stale, "{verified:?}");
        }
    }

    // Materializing equals each period folded and materialized alone.
    let (mut alone, periods) = rebuild_book(false);
    let (mut together, _) = rebuild_book(false);
    let codes: Vec<&str> = periods.iter().map(String::as_str).collect();
    let ctx = alone.ctx();
    let each: Vec<(Fold, CommitSeq)> = codes
        .iter()
        .map(|period| {
            let fold = fold_period(&alone.db, &alone.book, period).unwrap();
            let seq = alone
                .runtime
                .block_on(materialize(&mut alone.db, &ctx, &alone.book, &fold))
                .unwrap();
            (fold, seq)
        })
        .collect();
    let ctx = together.ctx();
    let once: Vec<(Fold, CommitSeq)> = together
        .runtime
        .block_on(materialize_periods(
            &mut together.db,
            &ctx,
            &together.book,
            &codes,
        ))
        .into_iter()
        .map(Result::unwrap)
        .collect();
    assert_eq!(once, each);
    assert_eq!(
        together.db.vertices().unwrap(),
        alone.db.vertices().unwrap()
    );
    assert_eq!(together.db.edges().unwrap(), alone.db.edges().unwrap());

    // A period the book does not declare ends the results with the error
    // rebuilding it alone gives; the periods after it are not rebuilt.
    let (mut alone, periods) = rebuild_book(false);
    let (mut together, _) = rebuild_book(false);
    let codes = [periods[0].as_str(), "FY2099-P01", periods[1].as_str()];
    assert!(rebuild_reads_are_shared(
        &together.db,
        &together.book,
        &codes
    ));
    let ctx = alone.ctx();
    let first = alone
        .runtime
        .block_on(rebuild(&mut alone.db, &ctx, &alone.book, codes[0]))
        .unwrap();
    let undeclared = alone
        .runtime
        .block_on(rebuild(&mut alone.db, &ctx, &alone.book, codes[1]))
        .unwrap_err();
    let ctx = together.ctx();
    let stopped = together.runtime.block_on(rebuild_periods(
        &mut together.db,
        &ctx,
        &together.book,
        &codes,
    ));
    assert_eq!(stopped.len(), 2);
    assert_eq!(stopped[0].as_ref().unwrap(), &first);
    assert_eq!(
        format!("{:?}", stopped[1].as_ref().unwrap_err()),
        format!("{undeclared:?}")
    );
    assert_eq!(
        together.db.vertices().unwrap(),
        alone.db.vertices().unwrap()
    );
}

#[test]
fn materialize_deletes_the_same_membership_edges_as_the_full_scan() {
    let mut h = harness();
    let april = h.open_april();
    h.post_rent(123, b"rent");
    let march_fold = h.materialize_march();
    let mut april_rent = h.proposal(h.expense_legs(40), b"april-rent", EntryClass::ORIGINAL);
    april_rent.effective_date = DateDay::from_ymd(2026, 4, 15).unwrap();
    h.commit(april_rent);
    let april_fold = h.materialize_period(&april);
    let calendar = h.book.calendar.id.clone();
    let march = period_vid(&calendar, &h.march);
    let april_vid = period_vid(&calendar, &april);
    let january = period_vid(&calendar, "FY2026-P01");
    let rent = register_vid(h.book.book_id, &march_fold.cells[0].key);
    let april_cell = register_vid(h.book.book_id, &april_fold.cells[0].key);
    let phantom = VId(0x0fa0_7b53);
    // Stray memberships from a March cell, a phantom March register linked
    // to two periods, and an April cell also linked to March.
    let mut batch = WriteBatch::new(relation::IN_PERIOD);
    batch.create_vertex(
        phantom,
        vec![label::REGISTER],
        vec![(
            property::EFFECTIVE_PERIOD,
            fa_journal::rows::scalar_text("effective_period", &h.march).unwrap(),
        )],
    );
    for (src, dst) in [
        (rent, april_vid),
        (rent, january),
        (phantom, march),
        (phantom, april_vid),
        (april_cell, march),
    ] {
        batch.add_edge(edge_id(relation::IN_PERIOD, src, dst), src, dst, vec![]);
    }
    h.write_derived(batch);

    // The reference is the literal scan: every edge of the book, for every
    // register the March fold writes.
    let before = h.db.edges().unwrap();
    let expected: std::collections::BTreeSet<VId> = march_fold
        .cells
        .iter()
        .chain(&march_fold.pending)
        .map(|cell| register_vid(h.book.book_id, &cell.key))
        .collect();
    let linked: std::collections::BTreeSet<VId> = before
        .iter()
        .filter(|e| e.entry.relation == relation::IN_PERIOD && e.entry.dst == march)
        .map(|e| e.entry.src)
        .collect();
    let mut reference = std::collections::BTreeSet::new();
    for row in h.db.vertices().unwrap() {
        let named = matches!(
            fa_journal::rows::prop(&row, property::EFFECTIVE_PERIOD),
            Some(CanonicalScalar::Text(p)) if p.as_str() == h.march
        );
        if !(expected.contains(&row.vid)
            || (row.labels.contains(&label::REGISTER) && (linked.contains(&row.vid) || named)))
        {
            continue;
        }
        for edge in &before {
            if edge.entry.relation == relation::IN_PERIOD
                && edge.entry.src == row.vid
                && (!expected.contains(&row.vid) || edge.entry.dst != march)
            {
                reference.insert(edge.entry.eid);
            }
        }
    }
    assert_eq!(
        reference,
        [
            (rent, april_vid),
            (rent, january),
            (phantom, march),
            (phantom, april_vid),
            (april_cell, march),
        ]
        .into_iter()
        .map(|(src, dst)| edge_id(relation::IN_PERIOD, src, dst))
        .chain(
            before
                .iter()
                .filter(|e| e.entry.src == april_cell && e.entry.dst == april_vid)
                .map(|e| e.entry.eid)
        )
        .collect::<std::collections::BTreeSet<_>>(),
        "the planted strays, and the April cell's own membership once it is a stray March register"
    );

    assert_eq!(h.materialize_march(), march_fold);
    let after: std::collections::BTreeSet<_> =
        h.db.edges().unwrap().iter().map(|e| e.entry.eid).collect();
    let deleted: std::collections::BTreeSet<_> = before
        .iter()
        .map(|e| e.entry.eid)
        .filter(|eid| !after.contains(eid))
        .collect();
    assert_eq!(deleted, reference);
    assert!(
        h.db.in_neighbours(march, relation::IN_PERIOD)
            .unwrap()
            .contains(&rent),
        "the cell's own membership stays"
    );
}

/// A rent invoice effective `date` whose credit leg (ordinal 1) carries
/// `terms`, the leg's obligation maturity (extension 33).
fn invoice_with_terms(
    h: &mut Harness,
    cents: i128,
    key: &[u8],
    date: DateDay,
    terms: Option<(ObligationStatus, Vec<(DateDay, i128)>)>,
) -> Posted {
    let mut invoice = h.proposal(h.expense_legs(cents), key, EntryClass::ORIGINAL);
    invoice.effective_date = date;
    if let Some((status, installments)) = terms {
        // An extension block needs a minor that admits one (Appendix A
        // fa:entry:v1), as every product path that attaches terms writes.
        invoice.schema_minor = invoice.schema_minor.max(fa_model::entry::EXTENSIONS_MINOR);
        invoice.extensions.push(
            InlineObligationTerms::to_extension(&[InlineObligationTerms {
                ordinal: 1,
                status,
                installments: installments
                    .into_iter()
                    .map(|(due_date, amount)| ObligationInstallment { due_date, amount })
                    .collect(),
            }])
            .unwrap(),
        );
    }
    h.commit(invoice)
}

#[test]
fn due_date_aging_uses_journaled_maturity_terms() {
    let mut h = harness();
    h.open_april();
    let day = |m, d| DateDay::from_ymd(2026, m, d).unwrap();
    let buckets = AgingBuckets::thirty_day();
    // 600 due 03-31 and 400 due 04-30 on the invoice's credit leg.
    let invoice = invoice_with_terms(
        &mut h,
        1_000,
        b"invoice-terms",
        day(3, 1),
        Some((
            ObligationStatus::Contractual,
            vec![(day(3, 31), 600), (day(4, 30), 400)],
        )),
    );
    let invoice_vid = invoice.entry_ref().vid;
    let scheduled = |aging: &DueDateAging| -> Vec<(DateDay, i128, u64, usize)> {
        aging
            .items
            .iter()
            .map(|part| (part.due_date, part.open, part.days_past_due, part.bucket))
            .collect()
    };
    // On its due date an installment is 0 days past due; the day after, 1.
    let at_due = due_date_aging(&h.db, &h.book, None, day(3, 31), None, &buckets).unwrap();
    assert_eq!(
        scheduled(&at_due),
        [(day(3, 31), 600, 0, 0), (day(4, 30), 400, 0, 0)]
    );
    let next_day = due_date_aging(&h.db, &h.book, None, day(4, 1), None, &buckets).unwrap();
    assert_eq!(
        scheduled(&next_day),
        [(day(4, 30), 400, 0, 0), (day(3, 31), 600, 1, 1)]
    );
    // The debit leg carries no terms: listed, never aged.
    assert_eq!(next_day.unscheduled.len(), 1);
    assert_eq!(next_day.unscheduled[0].item.ordinal, 0);
    assert_eq!(next_day.unscheduled[0].reason, Unscheduled::NoTerms);
    assert!(
        next_day
            .items
            .iter()
            .all(|part| part.item.entry == invoice_vid)
    );

    // A 700 payment on 04-15 relieves the earliest installment first: the
    // 300 left of the second is all that remains, aged from 04-30.
    let mut payment = h.proposal(
        vec![
            LegPayload::simple(Side::Debit, h.cash, Amount::new(h.usd, 700)),
            LegPayload::simple(Side::Credit, h.rent, Amount::new(h.usd, 700)),
        ],
        b"payment",
        EntryClass::ORIGINAL,
    );
    payment.effective_date = day(4, 15);
    payment.legs[0].settles = vec![fa_model::Settlement {
        target: invoice.entry_ref(),
        ordinal: 1,
        amount: Amount::new(h.usd, 700),
    }];
    h.commit(payment);
    let paid = due_date_aging(&h.db, &h.book, None, day(5, 1), None, &buckets).unwrap();
    assert_eq!(scheduled(&paid), [(day(4, 30), 300, 1, 1)]);
    assert_eq!(paid.items[0].item.open, 300);
    // Before the payment's effective date the schedule is untouched.
    let before_payment = due_date_aging(&h.db, &h.book, None, day(4, 1), None, &buckets).unwrap();
    assert_eq!(scheduled(&before_payment), scheduled(&next_day));

    // A term recorded after the selected known-at does not change the
    // historical aging: the later invoice and its terms are absent.
    let known = h.db.frontier().unwrap();
    invoice_with_terms(
        &mut h,
        50,
        b"later-invoice",
        day(3, 2),
        Some((ObligationStatus::Contractual, vec![(day(3, 10), 50)])),
    );
    let historical =
        due_date_aging(&h.db, &h.book, None, day(5, 1), Some(known), &buckets).unwrap();
    assert_eq!(historical, paid);
    let current = due_date_aging(&h.db, &h.book, None, day(5, 1), None, &buckets).unwrap();
    assert_eq!(current.items.len(), 2, "{current:?}");

    // Scheduled and unscheduled amounts together are the whole open fold,
    // per account and unit, as effective-date aging reports it.
    let effective = effective_date_aging(&h.db, &h.book, None, day(5, 1), None, &buckets).unwrap();
    let mut whole: std::collections::BTreeMap<(VId, u32), (i128, i128)> =
        std::collections::BTreeMap::new();
    for total in current.totals.iter().chain(&current.unscheduled_totals) {
        let sums = whole.entry((total.account, total.unit_id)).or_default();
        sums.0 += total.amounts.debits;
        sums.1 += total.amounts.credits;
    }
    let expected: std::collections::BTreeMap<(VId, u32), (i128, i128)> = effective
        .totals
        .iter()
        .map(|t| {
            (
                (t.account, t.unit_id),
                (t.amounts.debits, t.amounts.credits),
            )
        })
        .collect();
    assert_eq!(whole, expected);
}

#[test]
fn items_without_terms_are_listed_not_defaulted() {
    let mut h = harness();
    let day = |m, d| DateDay::from_ymd(2026, m, d).unwrap();
    let plain = invoice_with_terms(&mut h, 100, b"plain", day(3, 1), None);
    let unknown = invoice_with_terms(
        &mut h,
        200,
        b"unknown-maturity",
        day(3, 2),
        Some((ObligationStatus::MissingMaturity, Vec::new())),
    );
    let disputed = invoice_with_terms(
        &mut h,
        300,
        b"disputed",
        day(3, 3),
        Some((
            ObligationStatus::Disputed { reason_code: 7 },
            vec![(day(3, 10), 300)],
        )),
    );
    let aging = due_date_aging(
        &h.db,
        &h.book,
        None,
        day(3, 31),
        None,
        &AgingBuckets::thirty_day(),
    )
    .unwrap();
    // Nothing is aged: no installment is contractual, and a disputed
    // schedule is not treated as due.
    assert!(aging.items.is_empty(), "{aging:?}");
    assert!(aging.cells.is_empty() && aging.totals.is_empty());
    let reasons: Vec<(VId, u16, Unscheduled)> = aging
        .unscheduled
        .iter()
        .map(|row| (row.item.entry, row.item.ordinal, row.reason))
        .collect();
    for (posted, credit_reason) in [
        (&plain, Unscheduled::NoTerms),
        (&unknown, Unscheduled::MissingMaturity),
        (&disputed, Unscheduled::Disputed { reason_code: 7 }),
    ] {
        let vid = posted.entry_ref().vid;
        assert!(
            reasons.contains(&(vid, 0, Unscheduled::NoTerms)),
            "{reasons:?}"
        );
        assert!(reasons.contains(&(vid, 1, credit_reason)), "{reasons:?}");
    }
    assert_eq!(aging.unscheduled.len(), 6);
    // Their open amounts are still reported, per account and unit.
    let credits: i128 = aging
        .unscheduled_totals
        .iter()
        .map(|t| t.amounts.credits)
        .sum();
    let debits: i128 = aging
        .unscheduled_totals
        .iter()
        .map(|t| t.amounts.debits)
        .sum();
    assert_eq!((debits, credits), (600, 600));
}

#[test]
fn receivable_due_dates_follow_partial_receipts_reversals_and_known_at() {
    let mut h = harness();
    h.open_april();
    let day = |m, d| DateDay::from_ymd(2026, m, d).unwrap();
    let ctx = h.ctx();
    let receivable = h
        .runtime
        .block_on(open_account(
            &mut h.db,
            &ctx,
            &h.book,
            &AccountSpec {
                code: "1200".into(),
                name: "Contractual receivable".into(),
                account_type: AccountType::ASSET.0,
                normal_balance: 0,
                is_leaf: true,
                unit_policy: UnitPolicy::Single(h.usd),
                parent_code: None,
                limit: None,
            },
            day(1, 1),
            None,
            PRINCIPAL,
            day(3, 1),
            b"open-receivable",
            Erasable::seal(
                &"Receivable with contractual terms".to_string(),
                None,
                &h.book.seal_key,
                [21; 32],
                [22; 24],
            ),
            &Capability::embedded(PRINCIPAL, &["schema_change"]).unwrap(),
        ))
        .unwrap()
        .unwrap()
        .account_vid;
    // A refundable advance: its receipt later settles the debit receivable.
    let mut invoice = h.proposal(
        vec![
            LegPayload::simple(Side::Debit, receivable, Amount::new(h.usd, 1_000)),
            LegPayload::simple(Side::Credit, h.cash, Amount::new(h.usd, 1_000)),
        ],
        b"receivable-terms",
        EntryClass::ORIGINAL,
    );
    invoice.effective_date = day(3, 1);
    invoice.schema_minor = fa_model::entry::EXTENSIONS_MINOR;
    invoice.extensions = vec![
        InlineObligationTerms::to_extension_for_legs(
            &[InlineObligationTerms {
                ordinal: 0,
                status: ObligationStatus::Contractual,
                installments: vec![
                    ObligationInstallment {
                        due_date: day(3, 31),
                        amount: 600,
                    },
                    ObligationInstallment {
                        due_date: day(4, 30),
                        amount: 400,
                    },
                ],
            }],
            &invoice.legs,
        )
        .unwrap(),
    ];
    let original = h.commit(invoice);
    let at_invoice = h.db.frontier().unwrap();
    let buckets = AgingBuckets::thirty_day();
    let age = |h: &Harness, cutoff, at| {
        due_date_aging(&h.db, &h.book, Some(receivable), cutoff, at, &buckets).unwrap()
    };
    let parts = |aging: &DueDateAging| -> Vec<(DateDay, i128, u64)> {
        aging
            .items
            .iter()
            .map(|part| (part.due_date, part.open, part.days_past_due))
            .collect()
    };
    let on_due = age(&h, day(3, 31), None);
    assert_eq!(parts(&on_due), [(day(3, 31), 600, 0), (day(4, 30), 400, 0)]);
    let next_day = age(&h, day(4, 1), None);
    assert_eq!(
        parts(&next_day),
        [(day(4, 30), 400, 0), (day(3, 31), 600, 1)]
    );
    assert!(next_day.unscheduled.is_empty());
    assert!(
        next_day
            .items
            .iter()
            .all(|part| part.item.side == Side::Debit)
    );

    let mut receipt = h.proposal(
        vec![
            LegPayload::simple(Side::Debit, h.cash, Amount::new(h.usd, 700)),
            LegPayload::simple(Side::Credit, receivable, Amount::new(h.usd, 700)),
        ],
        b"receivable-partial-receipt",
        EntryClass::ORIGINAL,
    );
    receipt.effective_date = day(4, 15);
    receipt.legs[1].settles = vec![fa_model::Settlement {
        target: original.entry_ref(),
        ordinal: 0,
        amount: Amount::new(h.usd, 700),
    }];
    let payment = h.commit(receipt);
    let at_payment = h.db.frontier().unwrap();
    let paid = age(&h, day(5, 1), None);
    assert_eq!(parts(&paid), [(day(4, 30), 300, 1)]);
    assert_eq!(paid.totals[0].amounts.debits, 300);
    assert_eq!(paid.totals[0].amounts.credits, 0);
    assert_eq!(parts(&age(&h, day(4, 1), None)), parts(&next_day));
    assert_eq!(
        parts(&age(&h, day(4, 1), Some(at_invoice))),
        parts(&next_day)
    );

    // Reversing a receipt reopens the exact original schedule; it does not
    // assign a fresh due date based on the receipt or the reversal's date.
    let mut reversal = h.proposal(
        vec![
            LegPayload::simple(Side::Credit, h.cash, Amount::new(h.usd, 700)),
            LegPayload::simple(Side::Debit, receivable, Amount::new(h.usd, 700)),
        ],
        b"reverse-receipt",
        EntryClass::REVERSAL,
    );
    reversal.effective_date = day(4, 16);
    reversal.supersession = vec![Supersession {
        target: payment.entry_ref(),
        kind: SupersessionKind::Reverses,
        reason_code: 1,
    }];
    h.commit(reversal);
    let reopened = age(&h, day(5, 1), None);
    assert_eq!(
        parts(&reopened),
        [(day(4, 30), 400, 1), (day(3, 31), 600, 31)]
    );
    assert_eq!(age(&h, day(5, 1), Some(at_payment)), paid);
    assert_eq!(parts(&age(&h, day(4, 15), None)), [(day(4, 30), 300, 0)]);
}

#[test]
fn due_date_aging_keeps_both_maturity_directions_and_unscheduled_receivables() {
    let mut h = harness();
    let day = |d| DateDay::from_ymd(2026, 3, d).unwrap();
    let mut both = h.proposal(
        h.expense_legs(100),
        b"both-maturity-sides",
        EntryClass::ORIGINAL,
    );
    both.schema_minor = fa_model::entry::EXTENSIONS_MINOR;
    both.extensions = vec![
        InlineObligationTerms::to_extension_for_legs(
            &[
                InlineObligationTerms {
                    ordinal: 0,
                    status: ObligationStatus::Contractual,
                    installments: vec![ObligationInstallment {
                        due_date: day(30),
                        amount: 100,
                    }],
                },
                InlineObligationTerms {
                    ordinal: 1,
                    status: ObligationStatus::Contractual,
                    installments: vec![ObligationInstallment {
                        due_date: day(20),
                        amount: 100,
                    }],
                },
            ],
            &both.legs,
        )
        .unwrap(),
    ];
    let posted = h.commit(both);
    for (key, status) in [
        (
            b"debit-unknown".as_slice(),
            ObligationStatus::MissingMaturity,
        ),
        (
            b"debit-disputed".as_slice(),
            ObligationStatus::Disputed { reason_code: 7 },
        ),
    ] {
        let mut unscheduled = h.proposal(h.expense_legs(200), key, EntryClass::ORIGINAL);
        unscheduled.schema_minor = fa_model::entry::EXTENSIONS_MINOR;
        unscheduled.extensions = vec![
            InlineObligationTerms::to_extension_for_legs(
                &[InlineObligationTerms {
                    ordinal: 0,
                    status,
                    installments: Vec::new(),
                }],
                &unscheduled.legs,
            )
            .unwrap(),
        ];
        h.commit(unscheduled);
    }
    let report = due_date_aging(
        &h.db,
        &h.book,
        None,
        day(31),
        None,
        &AgingBuckets::thirty_day(),
    )
    .unwrap();
    assert_eq!(report.items.len(), 2);
    for (ordinal, due, side, days) in [(0, day(30), Side::Debit, 1), (1, day(20), Side::Credit, 11)]
    {
        assert!(
            report
                .items
                .iter()
                .any(|part| part.item.entry == posted.entry_ref().vid
                    && part.item.ordinal == ordinal
                    && part.item.side == side
                    && part.due_date == due
                    && part.open == 100
                    && part.days_past_due == days)
        );
    }
    for reason in [
        Unscheduled::MissingMaturity,
        Unscheduled::Disputed { reason_code: 7 },
    ] {
        assert!(
            report
                .unscheduled
                .iter()
                .any(|item| item.item.side == Side::Debit
                    && item.item.open == 200
                    && item.reason == reason)
        );
    }
    assert_eq!(report.unscheduled.len(), 4);
    let effective = effective_date_aging(
        &h.db,
        &h.book,
        None,
        day(31),
        None,
        &AgingBuckets::thirty_day(),
    )
    .unwrap();
    for expected in &effective.totals {
        let amounts: Vec<_> = report
            .totals
            .iter()
            .chain(&report.unscheduled_totals)
            .filter(|total| total.account == expected.account && total.unit_id == expected.unit_id)
            .collect();
        assert_eq!(
            amounts
                .iter()
                .map(|total| total.amounts.debits)
                .sum::<i128>(),
            expected.amounts.debits
        );
        assert_eq!(
            amounts
                .iter()
                .map(|total| total.amounts.credits)
                .sum::<i128>(),
            expected.amounts.credits
        );
    }
}

#[test]
fn lifetime_limit_cell_rejects_spurious_or_malformed_effective_period() {
    let mut h = harness();
    let usd = h.usd;
    let spec = AccountSpec {
        code: "1120".into(),
        name: "Lifetime limited".into(),
        account_type: 1,
        normal_balance: 0,
        is_leaf: true,
        unit_policy: UnitPolicy::Single(usd),
        parent_code: None,
        limit: Some(BalanceLimit {
            lower: Some(0),
            upper: None,
            scope: LimitScope::Lifetime,
        }),
    };
    {
        let ctx = h.ctx();
        let db = &mut h.db;
        let book = &h.book;
        let day = DateDay::from_ymd(2026, 1, 1).unwrap();
        let description =
            Erasable::seal(&"chart".to_string(), None, &book.seal_key, [7; 32], [8; 24]);
        h.runtime
            .block_on(async move {
                install_chart(
                    db,
                    &ctx,
                    book,
                    &[spec],
                    PRINCIPAL,
                    day,
                    b"one-lifetime-limited",
                    description,
                    &Capability::embedded(PRINCIPAL, &["schema_change"]).unwrap(),
                )
                .await
            })
            .expect("kernel")
            .expect("installs");
    }
    let a = account_vid(h.book.book_id, "1120");
    let cell_a = limit_cell_vid(a);

    // Positive control: clean lifetime cell verifies green.
    let intact = fa_registers::verify_availability(&h.db, &h.book, None).unwrap();
    assert!(intact.is_green(), "{intact:?}");

    // Spurious effective_period on a lifetime cell is reported as drift.
    let mut batch = WriteBatch::new(relation::IN_BOOK);
    batch.set_vertex_property(
        cell_a,
        property::EFFECTIVE_PERIOD,
        Some(CanonicalScalar::ucs_basic_text(&h.march).unwrap()),
    );
    h.write_derived(batch);
    let spurious = fa_registers::verify_availability(&h.db, &h.book, None).unwrap();
    assert!(!spurious.is_green(), "{spurious:?}");
    assert_eq!(spurious.drift.len(), 1);
    assert_eq!(spurious.drift[0].account, a);
    assert_eq!(spurious.drift[0].period, None);
    assert_eq!(
        spurious.drift[0].stored_period.as_deref(),
        Some(h.march.as_str())
    );

    // Malformed non-text effective_period on a lifetime cell is also drift.
    let mut batch = WriteBatch::new(relation::IN_BOOK);
    batch.set_vertex_property(
        cell_a,
        property::EFFECTIVE_PERIOD,
        Some(CanonicalScalar::Int(7)),
    );
    h.write_derived(batch);
    let malformed = fa_registers::verify_availability(&h.db, &h.book, None).unwrap();
    assert!(!malformed.is_green(), "{malformed:?}");
    assert_eq!(malformed.drift.len(), 1);
    assert_eq!(malformed.drift[0].account, a);
    assert_eq!(malformed.drift[0].period, None);
    assert_eq!(malformed.drift[0].stored_period, None);

    // Clearing the spurious property restores a green check.
    let mut batch = WriteBatch::new(relation::IN_BOOK);
    batch.set_vertex_property(cell_a, property::EFFECTIVE_PERIOD, None);
    h.write_derived(batch);
    let restored = fa_registers::verify_availability(&h.db, &h.book, None).unwrap();
    assert!(restored.is_green(), "{restored:?}");
}

#[test]
fn check_register_equals_refuses_forged_as_of_effective() {
    let mut h = harness();
    h.post_rent(12_500, b"rent-for-claim");
    let cell = fa_registers::EntityCellKey {
        account: h.rent,
        unit_id: h.usd.0,
        period: h.march.clone(),
        entity: None,
    };
    let claim = fa_registers::register_equals(&h.db, &h.book, &cell, None).unwrap();
    assert!(fa_registers::check_register_equals(&h.db, &h.book, &claim).unwrap());

    let mut forged_date = claim.clone();
    forged_date.as_of_effective = DateDay(claim.as_of_effective.0 - 1);
    assert!(!fa_registers::check_register_equals(&h.db, &h.book, &forged_date).unwrap());

    let mut forged_amount = claim;
    forged_amount.amount = Amount::new(h.usd, forged_amount.amount.mantissa + 1);
    assert!(!fa_registers::check_register_equals(&h.db, &h.book, &forged_amount).unwrap());
}
