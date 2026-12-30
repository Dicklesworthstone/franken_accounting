//! Registers against the real in-memory substrate: the fold equals the posted
//! legs with the last commit as watermark; materialize-then-verify is green;
//! a tampered Register vertex is reported as drift (the journal wins); the
//! trial balance nets to zero per unit; control records contribute nothing.

#![forbid(unsafe_code)]

#[path = "registers/harness.rs"]
mod harness;
use harness::*;

#[path = "registers/open_item_history.rs"]
mod open_item_history;
#[path = "registers/report_history.rs"]
mod report_history;

#[test]
fn fold_equals_the_posted_legs_with_the_last_commit_as_watermark() {
    let mut h = harness();
    let empty = fold_period(&h.db, &h.book, &h.march).unwrap();
    assert!(
        empty.cells.is_empty() && empty.watermark.is_none() && empty.entries == 0,
        "the opening control record contributes nothing"
    );
    h.post_rent(1_000, b"r1");
    let p2 = h.post_rent(2_500, b"r2");
    let fold = fold_period(&h.db, &h.book, &h.march).unwrap();
    assert_eq!(fold.entries, 2);
    assert_eq!(fold.watermark, Some(p2.recorded_at()));
    assert_eq!(fold.cells.len(), 2);
    let cash = fold.cells.iter().find(|c| c.key.account == h.cash).unwrap();
    let rent = fold.cells.iter().find(|c| c.key.account == h.rent).unwrap();
    assert_eq!((cash.debits, cash.credits, cash.entry_count), (0, 3_500, 2));
    assert_eq!((rent.debits, rent.credits, rent.entry_count), (3_500, 0, 2));
    // Deterministic: the same journal folds to the same digest; a new post changes it.
    assert_eq!(
        fold.fold_digest,
        fold_period(&h.db, &h.book, &h.march).unwrap().fold_digest
    );
    h.post_rent(1, b"r3");
    assert_ne!(
        fold.fold_digest,
        fold_period(&h.db, &h.book, &h.march).unwrap().fold_digest
    );
}

/// The fold and the legs listed under it come from one reading of the
/// journal, so explaining costs what folding the period costs (fa-nud8).
#[test]
fn explaining_a_balance_reads_the_journal_once() {
    let mut h = harness();
    h.post_rent(1_000, b"r1");
    h.post_rent(2_500, b"r2");
    let census = op_witness::begin();
    let fold = fold_period(&h.db, &h.book, &h.march).unwrap();
    let folding = census.finish();
    assert!(folding.rows_hashed >= 2, "{folding:?}");
    let census = op_witness::begin();
    let explained = fa_registers::explain_balance(&h.db, &h.book, h.cash, &h.march, None).unwrap();
    let explaining = census.finish();
    assert_eq!(explaining.rows_hashed, folding.rows_hashed);
    assert_eq!(explaining.vertex_scans, folding.vertex_scans);
    assert_eq!(explained.fold_digest, fold.fold_digest);
    assert_eq!(explained.contributions.len(), 2);
    assert_cell(&explained.cells, h.cash, (0, 3_500, 2));
}

#[test]
fn materialize_then_verify_is_green_and_a_tampered_register_is_drift() {
    let mut h = harness();
    h.post_rent(1_000, b"r1");
    let fold = fold_period(&h.db, &h.book, &h.march).unwrap();
    let ctx = h.ctx();
    h.runtime
        .block_on(async { materialize(&mut h.db, &ctx, &h.book, &fold).await })
        .expect("materialize");
    let v = verify_period(&h.db, &h.book, &h.march).unwrap();
    assert!(v.is_green(), "{v:?}");
    assert_eq!(v.cells_checked, 2);
    assert_eq!(v.cache_status, CacheStatus::Verified);
    let basis = v.verified_through.expect("materialized prefix");
    assert!(
        basis < h.db.frontier().unwrap(),
        "publication is not an entry"
    );
    assert!(!v.stale);
    assert_eq!(v.lag_entries, 0);

    // A later post makes the cache stale without invalidating its checked prefix.
    h.post_rent(5, b"r2");
    let v = verify_period(&h.db, &h.book, &h.march).unwrap();
    assert!(v.is_green() && v.stale, "{v:?}");
    assert_eq!(v.verified_through, Some(basis));
    assert_eq!(v.lag_entries, 1);
    assert!(v.drift.is_empty());
    assert_eq!(v.refold_digest, fold.fold_digest);
    let fold = fold_period(&h.db, &h.book, &h.march).unwrap();
    h.runtime
        .block_on(async { materialize(&mut h.db, &ctx, &h.book, &fold).await })
        .expect("re-materialize");
    let current = verify_period(&h.db, &h.book, &h.march).unwrap();
    assert!(current.is_green() && !current.stale, "{current:?}");
    assert_eq!(current.lag_entries, 0);

    // Tamper with a stored register directly: drift names the cell with both values.
    let cash_key = fold
        .cells
        .iter()
        .find(|c| c.key.account == h.cash)
        .unwrap()
        .key
        .clone();
    let rvid = register_vid(h.book.book_id, &cash_key);
    let mut batch = WriteBatch::new(fa_model::symbols::relation::IN_PERIOD);
    batch.set_vertex_property(
        rvid,
        property::CREDITS_POSTED,
        Some(CanonicalScalar::bytes(999i128.to_le_bytes().to_vec()).unwrap()),
    );
    h.runtime
        .block_on(async { h.db.write(&ctx.commit(), batch).await })
        .expect("tamper write");
    let v = verify_period(&h.db, &h.book, &h.march).unwrap();
    assert!(!v.is_green());
    assert_eq!(v.cache_status, CacheStatus::Corrupt);
    assert_eq!(v.verified_through, None);
    assert_eq!(v.drift.len(), 1);
    assert_eq!(v.drift[0].key, cash_key);
    assert_eq!(v.drift[0].stored, Some((0, 999, 2)));
    assert_eq!(v.drift[0].refolded, (0, 1_005, 2));
}

#[test]
fn prefix_verification_refuses_rewritten_or_retired_journal_entries() {
    for mode in ["payload", "digest", "retire"] {
        let mut h = harness();
        let posted = h.post_rent(13, b"immutable-prefix");
        h.materialize_march();
        let before = verify_period(&h.db, &h.book, &h.march).unwrap();
        assert!(before.is_green() && !before.stale);
        let mut write = WriteBatch::new(relation::IN_PERIOD);
        match mode {
            "retire" => {
                write.set_vertex_label(posted.entry_ref().vid, label::ENTRY, false);
            }
            "digest" => {
                write.set_vertex_property(
                    posted.entry_ref().vid,
                    property::FA_DIGEST,
                    Some(CanonicalScalar::bytes(vec![0xaa; 32]).unwrap()),
                );
            }
            _ => {
                write.set_vertex_property(
                    posted.entry_ref().vid,
                    property::FA_PAYLOAD,
                    Some(CanonicalScalar::bytes(vec![0xff]).unwrap()),
                );
            }
        }
        h.write_derived(write);
        let v = verify_period(&h.db, &h.book, &h.march).unwrap();
        assert!(!v.is_green(), "mode={mode}: {v:?}");
        assert_eq!(v.cache_status, CacheStatus::Corrupt);
        assert_eq!(v.verified_through, None);
        assert!(
            v.projection_errors
                .iter()
                .any(|error| error.contains("changed or disappeared"))
        );
    }
}

#[test]
fn zero_phantom_cells_are_detected_and_rebuild_removes_them() {
    for (with_post, linked) in [(true, true), (true, false), (false, true), (false, false)] {
        let mut h = harness();
        if with_post {
            h.post_rent(1_000, b"real-rent");
        }
        let before = h.materialize_march();
        let phantom = h.plant_zero_phantom(&before, linked);
        assert!(h.db.vertex(phantom).unwrap().is_some());
        h.assert_not_green("zero-valued phantom with copied genuine fold digest");
        assert_eq!(fold_period(&h.db, &h.book, &h.march).unwrap(), before);
        assert_eq!(
            h.materialize_march(),
            before,
            "recovery preserves journal truth"
        );
        let pvid = period_vid(&h.book.calendar.id, &h.march);
        assert!(
            !h.db
                .in_neighbours(pvid, relation::IN_PERIOD)
                .unwrap()
                .contains(&phantom)
        );
        if let Some(row) = h.db.vertex(phantom).unwrap() {
            assert!(
                !row.labels.contains(&label::REGISTER),
                "phantom still a Register after rebuild"
            );
            assert!(
                fa_journal::rows::prop(&row, property::EFFECTIVE_PERIOD).is_none(),
                "phantom still attributed to a period"
            );
        }
        // A phantom cannot permanently spend a deterministic cell identity:
        // a later real posting must be able to materialize this exact key.
        let utility = account_vid(h.book.book_id, "7000");
        h.post_expense(utility, 42, b"first-real-utility");
        let recovered = h.materialize_march();
        let cell = recovered
            .cells
            .iter()
            .find(|c| c.key.account == utility)
            .unwrap();
        assert_eq!((cell.debits, cell.credits, cell.entry_count), (42, 0, 1));
        assert_eq!(register_vid(h.book.book_id, &cell.key), phantom);
        let stored = h.db.vertex(phantom).unwrap().unwrap();
        assert!(stored.labels.contains(&label::REGISTER));
        assert_eq!(
            fa_journal::rows::prop(&stored, property::DEBITS_POSTED),
            Some(&scalar_bytes(42i128.to_le_bytes().to_vec()))
        );
        assert_eq!(
            fa_journal::rows::prop(&stored, property::CREDITS_POSTED),
            Some(&scalar_bytes(0i128.to_le_bytes().to_vec()))
        );
        assert_eq!(
            fa_journal::rows::prop(&stored, property::ENTRY_COUNT),
            Some(&CanonicalScalar::Int(1))
        );
    }
}

#[test]
fn register_metadata_and_watermark_corruption_cannot_verify() {
    let mut h = harness();
    let first = h.post_rent(1_000, b"r1");
    h.post_rent(5, b"r2");
    let fold = h.materialize_march();
    let rvid = register_vid(h.book.book_id, &fold.cells[0].key);
    let cases = [
        (
            "wrong book",
            property::BOOK_ID,
            Some(scalar_bytes(vec![99; 16])),
        ),
        (
            "wrong account",
            property::ACCOUNT_REF,
            Some(scalar_bytes(
                account_vid(h.book.book_id, "7000").0.to_le_bytes().to_vec(),
            )),
        ),
        (
            "wrong unit",
            property::UNIT_ID,
            Some(CanonicalScalar::Int(i64::from(h.usd.0) + 1)),
        ),
        (
            "wrong period",
            property::EFFECTIVE_PERIOD,
            Some(CanonicalScalar::ucs_basic_text("FY2026-P99").unwrap()),
        ),
        (
            "stale watermark",
            property::WATERMARK,
            Some(CanonicalScalar::Int(
                i64::try_from(first.recorded_at().0).unwrap(),
            )),
        ),
        ("missing watermark", property::WATERMARK, None),
        (
            "malformed account",
            property::ACCOUNT_REF,
            Some(scalar_bytes(vec![1])),
        ),
        ("missing account", property::ACCOUNT_REF, None),
        ("missing digest", property::FA_FOLD_DIGEST, None),
        (
            "wrong digest",
            property::FA_FOLD_DIGEST,
            Some(scalar_bytes(vec![99; 32])),
        ),
    ];
    for (fault, property, value) in cases {
        let mut batch = WriteBatch::new(relation::IN_PERIOD);
        batch.set_vertex_property(rvid, property, value);
        h.write_derived(batch);
        h.assert_not_green(fault);
        assert_eq!(
            fold_period(&h.db, &h.book, &h.march).unwrap(),
            fold,
            "{fault} changed the journal"
        );
        assert_eq!(
            h.materialize_march(),
            fold,
            "{fault} rebuild changed the fold"
        );
    }
}

#[test]
fn missing_register_membership_is_detected_and_repaired() {
    for remove_label in [false, true] {
        let mut h = harness();
        h.post_rent(123, b"rent");
        // A nonempty journal never materialized has no cache to disagree with
        // it: uninitialized lag, never corruption (fa-0hs4.5; the corruption
        // negatives are an_unmaterialized_period_with_entries_is_stale_lag_not_corruption).
        let unmaterialized = verify_period(&h.db, &h.book, &h.march).unwrap();
        assert!(
            unmaterialized.is_green() && unmaterialized.stale,
            "{unmaterialized:?}"
        );
        assert_eq!(unmaterialized.cache_status, CacheStatus::Uninitialized);
        let fold = h.materialize_march();
        let rvid = register_vid(h.book.book_id, &fold.cells[0].key);
        let pvid = period_vid(&h.book.calendar.id, &h.march);
        let mut batch = WriteBatch::new(relation::IN_PERIOD);
        if remove_label {
            batch.set_vertex_label(rvid, label::REGISTER, false);
        } else {
            let edge =
                h.db.edges()
                    .unwrap()
                    .into_iter()
                    .find(|e| {
                        e.entry.src == rvid
                            && e.entry.dst == pvid
                            && e.entry.relation == relation::IN_PERIOD
                    })
                    .expect("materialized cell has its period membership");
            batch.delete_edge(edge.entry.eid);
        }
        h.write_derived(batch);
        h.assert_not_green("missing register label or period edge");
        assert_eq!(h.materialize_march(), fold);
        assert!(
            h.db.vertex(rvid)
                .unwrap()
                .unwrap()
                .labels
                .contains(&label::REGISTER)
        );
        assert!(
            h.db.in_neighbours(pvid, relation::IN_PERIOD)
                .unwrap()
                .contains(&rvid)
        );
    }
}

#[test]
fn recovery_refuses_to_rewrite_an_account_forged_as_a_register() {
    let mut h = harness();
    h.post_rent(250, b"rent");
    let fold = h.materialize_march();
    let rvid = h.cash;
    let mut batch = WriteBatch::new(relation::IN_PERIOD);
    batch.set_vertex_label(rvid, label::REGISTER, true);
    batch.set_vertex_property(
        rvid,
        property::EFFECTIVE_PERIOD,
        Some(CanonicalScalar::ucs_basic_text(&h.march).unwrap()),
    );
    h.write_derived(batch);
    h.assert_not_green("immutable Account forged as a Register");
    let before = h.db.frontier().unwrap();
    let row_before = h.db.vertex(rvid).unwrap().unwrap();
    let ctx = h.ctx();
    let result = h
        .runtime
        .block_on(async { materialize(&mut h.db, &ctx, &h.book, &fold).await });
    assert!(
        matches!(result, Err(RegisterError::Kernel(KernelError::Corrupt(_)))),
        "recovery must refuse ambiguous ownership: {result:?}"
    );
    assert_eq!(h.db.frontier().unwrap(), before, "refusal changed storage");
    let row_after = h.db.vertex(rvid).unwrap().unwrap();
    assert_eq!(row_after.labels, row_before.labels);
    assert_eq!(row_after.props, row_before.props);
    assert_eq!(fold_period(&h.db, &h.book, &h.march).unwrap(), fold);
}

#[test]
fn missing_entry_period_projection_does_not_hide_journal_contributions() {
    let mut h = harness();
    let posted = h.post_rent(12_345, b"rent");
    let fold = h.materialize_march();
    let evid = posted.entry_ref().vid;
    let row_before = h.db.vertex(evid).unwrap().unwrap();
    let pvid = period_vid(&h.book.calendar.id, &h.march);
    let edge = h
        .db
        .edges()
        .unwrap()
        .into_iter()
        .find(|e| {
            e.entry.src == evid && e.entry.dst == pvid && e.entry.relation == relation::IN_PERIOD
        })
        .expect("posted entry has a period projection");
    let mut batch = WriteBatch::new(relation::IN_PERIOD);
    batch.delete_edge(edge.entry.eid);
    h.write_derived(batch);
    assert!(
        !h.db
            .in_neighbours(pvid, relation::IN_PERIOD)
            .unwrap()
            .contains(&evid)
    );
    assert_eq!(h.db.vertex(evid).unwrap().unwrap().props, row_before.props);
    assert_eq!(fold_period(&h.db, &h.book, &h.march).unwrap(), fold);
    let verification = verify_period(&h.db, &h.book, &h.march).unwrap();
    assert!(
        verification.is_green(),
        "intact materialized cells still match the payload: {verification:?}"
    );
    assert_eq!(h.materialize_march(), fold);
}

#[test]
fn partial_post_releases_all_march_reservations_and_posts_only_in_april() {
    let mut h = harness();
    let april = h.open_april();
    let utilities = account_vid(h.book.book_id, "7000");
    let hold = h.hold(
        vec![
            LegPayload::simple(Side::Debit, h.rent, Amount::new(h.usd, 6_000)),
            LegPayload::simple(Side::Debit, utilities, Amount::new(h.usd, 4_000)),
            LegPayload::simple(Side::Credit, h.cash, Amount::new(h.usd, 10_000)),
        ],
        b"three-leg-hold",
    );
    let held = h.materialize_march();
    assert!(held.cells.is_empty(), "a hold posts nothing");
    assert_eq!(held.entries, 0);
    assert_eq!(held.watermark, Some(hold.recorded_at()));
    assert_eq!(held.pending.len(), 3);
    assert_cell(&held.pending, h.rent, (6_000, 0, 1));
    assert_cell(&held.pending, utilities, (4_000, 0, 1));
    assert_cell(&held.pending, h.cash, (0, 10_000, 1));
    let reserved_report = trial_balance(&h.db, &h.book, &[h.march.clone()]).unwrap();
    assert!(reserved_report.is_balanced());
    assert_eq!(reserved_report.unit_totals.get(&h.usd.0), Some(&(0, 0)));
    assert_eq!(
        reserved_report.pending_unit_totals.get(&h.usd.0),
        Some(&(10_000, 10_000))
    );
    for cell in &held.pending {
        let stored =
            h.db.vertex(register_vid(h.book.book_id, &cell.key))
                .unwrap()
                .unwrap();
        for (property, value) in [
            (property::DEBITS_POSTED, 0),
            (property::CREDITS_POSTED, 0),
            (property::DEBITS_PENDING, cell.debits),
            (property::CREDITS_PENDING, cell.credits),
        ] {
            assert_eq!(
                fa_journal::rows::prop(&stored, property),
                Some(&scalar_bytes(value.to_le_bytes().to_vec()))
            );
        }
        assert_eq!(
            fa_journal::rows::prop(&stored, property::PENDING_COUNT),
            Some(&CanonicalScalar::Int(1))
        );
        assert_eq!(
            fa_journal::rows::prop(&stored, property::ENTRY_COUNT),
            Some(&CanonicalScalar::Int(0))
        );
    }
    let original = h.db.vertex(hold.entry_ref().vid).unwrap().unwrap();
    // Select the Rent leg and Cash leg explicitly; the unposted Utilities
    // reservation must be released too, not left behind as a 4,000 hold.
    let mut proposal = h.proposal(
        h.expense_legs(6_000),
        b"partial-post-in-april",
        EntryClass::RESOLUTION,
    );
    proposal.effective_date = DateDay::from_ymd(2026, 4, 15).unwrap();
    proposal.pending = Some(Pending {
        timeout_ns: None,
        resolution_of: Some(hold.entry_ref()),
        disposition: Some(Disposition::Posts {
            source_ordinals: vec![0, 2],
        }),
    });
    let basis = verify_period(&h.db, &h.book, &h.march)
        .unwrap()
        .verified_through;
    let posted = h.commit(proposal);
    let stale = verify_period(&h.db, &h.book, &h.march).unwrap();
    assert!(stale.is_green() && stale.stale, "{stale:?}");
    assert_eq!(stale.verified_through, basis);
    assert_eq!(stale.lag_entries, 1);
    let released = h.materialize_march();
    let fresh = verify_period(&h.db, &h.book, &h.march).unwrap();
    assert!(fresh.is_green() && !fresh.stale, "{fresh:?}");
    assert!(released.pending.is_empty());
    assert!(released.cells.is_empty());
    assert_eq!(released.entries, 0);
    assert_eq!(released.watermark, Some(posted.recorded_at()));
    assert_ne!(released.fold_digest, held.fold_digest);
    let april_fold = h.materialize_period(&april);
    assert!(april_fold.pending.is_empty());
    assert_eq!(april_fold.entries, 1);
    assert_eq!(april_fold.cells.len(), 2);
    assert_eq!(april_fold.watermark, Some(posted.recorded_at()));
    assert_cell(&april_fold.cells, h.rent, (6_000, 0, 1));
    assert_cell(&april_fold.cells, h.cash, (0, 6_000, 1));
    assert_eq!(
        fold_period_at(&h.db, &h.book, &h.march, Some(hold.recorded_at())).unwrap(),
        held,
        "historical reservation survives a later resolution and rebuild"
    );
    let historical =
        trial_balance_at(&h.db, &h.book, &[h.march.clone()], Some(hold.recorded_at())).unwrap();
    assert_eq!(historical.rows, reserved_report.rows);
    assert_eq!(historical.known_at, hold.recorded_at());
    let posted_report = trial_balance(&h.db, &h.book, std::slice::from_ref(&april)).unwrap();
    assert!(posted_report.is_balanced());
    assert_eq!(
        posted_report.unit_totals.get(&h.usd.0),
        Some(&(6_000, 6_000))
    );
    assert!(
        posted_report
            .pending_unit_totals
            .values()
            .all(|amounts| *amounts == (0, 0)),
        "partial posting releases the whole original reservation"
    );
    let march_cutoff = balance_as_of(
        &h.db,
        &h.book,
        DateDay::from_ymd(2026, 3, 31).unwrap(),
        Some(posted.recorded_at()),
    )
    .unwrap();
    assert_eq!(march_cutoff.known_at, posted.recorded_at());
    assert!(
        march_cutoff.rows.is_empty(),
        "later-known release clears March's hold, but April's posting is after the cutoff"
    );
    assert!(march_cutoff.unit_totals.is_empty());
    assert!(march_cutoff.pending_unit_totals.is_empty());

    // A missing derived edge cannot turn an immutable resolution into an
    // outstanding hold again. Read HEAD after the actual edge removal.
    let resolution_edge =
        h.db.edges()
            .unwrap()
            .into_iter()
            .find(|edge| {
                edge.entry.src == posted.entry_ref().vid
                    && edge.entry.dst == hold.entry_ref().vid
                    && edge.entry.relation == relation::RESOLVES
            })
            .expect("resolution has a derived target edge");
    let mut batch = WriteBatch::new(relation::RESOLVES);
    batch.delete_edge(resolution_edge.entry.eid);
    h.write_derived(batch);
    assert!(
        !h.db
            .edges()
            .unwrap()
            .iter()
            .any(|edge| { edge.entry.eid == resolution_edge.entry.eid })
    );
    assert_eq!(fold_period(&h.db, &h.book, &h.march).unwrap(), released);
    assert_eq!(fold_period(&h.db, &h.book, &april).unwrap(), april_fold);
    let after_edge_loss = trial_balance(&h.db, &h.book, std::slice::from_ref(&april)).unwrap();
    assert_eq!(after_edge_loss.known_at, h.db.frontier().unwrap());
    assert_eq!(after_edge_loss.rows, posted_report.rows);
    assert_eq!(after_edge_loss.unit_totals, posted_report.unit_totals);
    assert_eq!(
        after_edge_loss.pending_unit_totals,
        posted_report.pending_unit_totals
    );
    assert!(verify_period(&h.db, &h.book, &h.march).unwrap().is_green());
    assert!(verify_period(&h.db, &h.book, &april).unwrap().is_green());
    assert_eq!(
        h.db.vertex(hold.entry_ref().vid).unwrap().unwrap().props,
        original.props,
        "resolving and rebuilding cannot mutate the pending entry"
    );
}

#[test]
fn april_void_releases_only_its_march_hold_and_never_posts() {
    let mut h = harness();
    let april = h.open_april();
    let first = h.hold(h.expense_legs(700), b"hold-to-void");
    let second = h.hold(h.expense_legs(900), b"hold-to-retain");
    let held = h.materialize_march();
    assert!(held.cells.is_empty());
    assert_eq!(held.entries, 0);
    assert_cell(&held.pending, h.rent, (1_600, 0, 2));
    assert_cell(&held.pending, h.cash, (0, 1_600, 2));

    for (target, key, remaining) in [
        (first.entry_ref(), b"void-first".as_slice(), 900),
        (second.entry_ref(), b"void-second".as_slice(), 0),
    ] {
        let mut proposal = h.proposal(Vec::new(), key, EntryClass::RESOLUTION);
        proposal.effective_date = DateDay::from_ymd(2026, 4, 15).unwrap();
        proposal.control = Some(ControlPayload::ReservationRelease);
        proposal.pending = Some(Pending {
            timeout_ns: None,
            resolution_of: Some(target),
            disposition: Some(Disposition::Voids),
        });
        let basis = verify_period(&h.db, &h.book, &h.march)
            .unwrap()
            .verified_through;
        let resolution = h.commit(proposal);
        let stale = verify_period(&h.db, &h.book, &h.march).unwrap();
        assert!(stale.is_green() && stale.stale, "{stale:?}");
        assert_eq!(stale.verified_through, basis);
        assert_eq!(stale.lag_entries, 1);
        let march = h.materialize_march();
        let fresh = verify_period(&h.db, &h.book, &h.march).unwrap();
        assert!(fresh.is_green() && !fresh.stale, "{fresh:?}");
        assert!(march.cells.is_empty());
        assert_eq!(march.entries, 0);
        assert_eq!(march.watermark, Some(resolution.recorded_at()));
        if remaining == 0 {
            assert!(march.pending.is_empty());
        } else {
            assert_eq!(march.pending.len(), 2);
            assert_cell(&march.pending, h.rent, (remaining, 0, 1));
            assert_cell(&march.pending, h.cash, (0, remaining, 1));
        }
        let april_fold = h.materialize_period(&april);
        assert!(april_fold.cells.is_empty());
        assert!(april_fold.pending.is_empty());
        assert_eq!(april_fold.entries, 0, "a void is never a posting");
        assert_eq!(
            fold_period_at(&h.db, &h.book, &h.march, Some(second.recorded_at())).unwrap(),
            held,
            "known-at before the void retains both original holds"
        );
    }
}

#[test]
fn pending_column_corruption_is_detected_and_rebuilt_from_the_journal() {
    let mut h = harness();
    h.post_rent(123, b"posted-rent");
    h.hold(h.expense_legs(700), b"rent-hold");
    let held = h.materialize_march();
    assert_cell(&held.cells, h.cash, (0, 123, 1));
    assert_cell(&held.pending, h.cash, (0, 700, 1));
    let key = held
        .pending
        .iter()
        .find(|cell| cell.key.account == h.cash)
        .unwrap()
        .key
        .clone();
    let rvid = register_vid(h.book.book_id, &key);
    for (property, forged) in [
        (
            property::DEBITS_PENDING,
            Some(scalar_bytes(1i128.to_le_bytes().to_vec())),
        ),
        (
            property::CREDITS_PENDING,
            Some(scalar_bytes(699i128.to_le_bytes().to_vec())),
        ),
        (property::PENDING_COUNT, Some(CanonicalScalar::Int(2))),
        (property::CREDITS_PENDING, None),
    ] {
        let mut batch = WriteBatch::new(relation::IN_PERIOD);
        batch.set_vertex_property(rvid, property, forged);
        h.write_derived(batch);
        h.assert_not_green("stored pending column diverges from immutable hold");
        assert_eq!(fold_period(&h.db, &h.book, &h.march).unwrap(), held);
        assert_eq!(h.materialize_march(), held);
        let stored = h.db.vertex(rvid).unwrap().unwrap();
        assert_eq!(
            fa_journal::rows::prop(&stored, property::DEBITS_PENDING),
            Some(&scalar_bytes(0i128.to_le_bytes().to_vec()))
        );
        assert_eq!(
            fa_journal::rows::prop(&stored, property::CREDITS_PENDING),
            Some(&scalar_bytes(700i128.to_le_bytes().to_vec()))
        );
        assert_eq!(
            fa_journal::rows::prop(&stored, property::PENDING_COUNT),
            Some(&CanonicalScalar::Int(1))
        );
        assert_eq!(
            fa_journal::rows::prop(&stored, property::CREDITS_POSTED),
            Some(&scalar_bytes(123i128.to_le_bytes().to_vec()))
        );
    }
}

/// Plan §5.4–5.5 at the kernel boundary: a limit is structural (one unit, a
/// leaf, lower ≤ upper, at least one bound), a limited account is born with
/// a zero LimitCell, and a breach names the bound, the net, the
/// reservations, and the exact amount that would be admissible.
#[test]
fn chart_limits_are_structural_and_breaches_name_the_admissible_amount() {
    let mut h = harness();
    let usd = h.usd;
    let install = |h: &mut Harness, spec: AccountSpec, key: &[u8]| {
        let ctx = h.ctx();
        let db = &mut h.db;
        let book = &h.book;
        let day = DateDay::from_ymd(2026, 1, 1).unwrap();
        let description =
            Erasable::seal(&"chart".to_string(), None, &book.seal_key, [5; 32], [6; 24]);
        h.runtime
            .block_on(async move {
                install_chart(
                    db,
                    &ctx,
                    book,
                    &[spec],
                    PRINCIPAL,
                    day,
                    key,
                    description,
                    &Capability::embedded(PRINCIPAL, &["schema_change"]).unwrap(),
                )
                .await
            })
            .expect("kernel")
    };
    let petty = |limit: Option<BalanceLimit>, policy: UnitPolicy, leaf: bool| AccountSpec {
        code: "1100".into(),
        name: "Petty cash".into(),
        account_type: 1,
        normal_balance: 0,
        is_leaf: leaf,
        unit_policy: policy,
        parent_code: None,
        limit,
    };
    let floor = |lower: Option<i128>, upper: Option<i128>| {
        Some(BalanceLimit {
            lower,
            upper,
            scope: LimitScope::Lifetime,
        })
    };
    for (n, bad) in [
        petty(floor(None, None), UnitPolicy::Single(usd), true),
        petty(floor(Some(10), Some(5)), UnitPolicy::Single(usd), true),
        petty(floor(Some(0), None), UnitPolicy::AnyUnit, true),
        petty(floor(Some(0), None), UnitPolicy::Single(usd), false),
    ]
    .into_iter()
    .enumerate()
    {
        let refused = install(&mut h, bad, format!("bad-{n}").as_bytes()).expect_err("structural");
        assert_eq!(
            (refused.code, refused.exit),
            ("FA-REF-100", exit::USAGE),
            "{refused}"
        );
    }
    let petty_vid = account_vid(h.book.book_id, "1100");
    assert!(
        h.db.vertex(petty_vid).unwrap().is_none(),
        "a refused chart writes nothing"
    );
    install(
        &mut h,
        petty(floor(Some(0), Some(50_000)), UnitPolicy::Single(usd), true),
        b"petty",
    )
    .expect("a well-formed limit installs");
    let row = h.db.vertex(petty_vid).unwrap().expect("account");
    assert_eq!(
        rows::AccountRow::decode(&row).unwrap().limit,
        Some(BalanceLimit {
            lower: Some(0),
            upper: Some(50_000),
            scope: LimitScope::Lifetime,
        })
    );
    let cell =
        h.db.vertex(limit_cell_vid(petty_vid))
            .unwrap()
            .expect("born with its cell");
    assert!(cell.labels.contains(&label::LIMIT_CELL));
    assert_eq!(LimitCell::decode(&cell).unwrap(), LimitCell::default());

    let mv = |h: &Harness, dr: VId, cr: VId, cents: i128| {
        vec![
            LegPayload::simple(Side::Debit, dr, Amount::new(h.usd, cents)),
            LegPayload::simple(Side::Credit, cr, Amount::new(h.usd, cents)),
        ]
    };
    let try_commit = |h: &mut Harness, proposal: EntryPayload| {
        let req = PostRequest {
            proposal,
            approvals: Vec::new(),
            plan_certificate: None,
            capability: Capability::embedded(PRINCIPAL, &["post"]).expect("post"),
        };
        let ctx = h.ctx();
        let db = &mut h.db;
        let book = &h.book;
        h.runtime
            .block_on(async move { post(db, &ctx, book, req).await })
            .expect("kernel")
    };
    // Fund 100 from cash (unlimited), then try to spend 101.
    let fund = h.proposal(
        mv(&h, petty_vid, h.cash, 100),
        b"fund",
        EntryClass::ORIGINAL,
    );
    assert!(matches!(
        try_commit(&mut h, fund),
        Ok(Posted::Committed { .. })
    ));
    let over = h.proposal(
        mv(&h, h.rent, petty_vid, 101),
        b"over",
        EntryClass::ORIGINAL,
    );
    let refused = try_commit(&mut h, over).expect_err("an overdraw is refused");
    assert_eq!((refused.code, refused.exit), ("FA-REF-090", exit::REFUSAL));
    assert!(
        refused.message.contains("`1100`") && refused.message.contains("net 1.00 USD"),
        "{refused}"
    );
    assert!(
        refused.message.contains("lower bound 0.00 USD"),
        "{refused}"
    );
    assert!(refused.fix.contains("at most 1.00 USD"), "{refused}");
    // A hold of 80 reserves: a posted 30 now has only 20 available.
    h.hold(mv(&h, h.rent, petty_vid, 80), b"hold");
    let thirty = h.proposal(
        mv(&h, h.rent, petty_vid, 30),
        b"thirty",
        EntryClass::ORIGINAL,
    );
    let refused = try_commit(&mut h, thirty).expect_err("the hold reserves");
    assert!(
        refused.message.contains("reserved outflows 0.80 USD"),
        "{refused}"
    );
    assert!(refused.fix.contains("at most 0.20 USD"), "{refused}");
    // The cap: 100 posted in; 49_901 more would exceed 50_000.
    let cap = h.proposal(
        mv(&h, petty_vid, h.cash, 49_901),
        b"cap",
        EntryClass::ORIGINAL,
    );
    let refused = try_commit(&mut h, cap).expect_err("over the cap");
    assert_eq!(refused.code, "FA-REF-091");
    assert!(refused.fix.contains("at most 499.00 USD"), "{refused}");
    let stored =
        LimitCell::decode(&h.db.vertex(limit_cell_vid(petty_vid)).unwrap().unwrap()).unwrap();
    assert_eq!(
        stored,
        LimitCell {
            debits_posted: 100,
            credits_posted: 0,
            debits_pending: 0,
            credits_pending: 80,
            generation: 2
        }
    );
    let verified = fa_registers::verify_availability(&h.db, &h.book, None).unwrap();
    assert!(verified.is_green(), "{verified:?}");
    assert_eq!(verified.accounts_checked, 1);
    assert_eq!(
        (verified.accounts[0].net, verified.accounts[0].pending_out),
        (100, 80)
    );
}

/// Review 3063: a LimitCell's `account_ref` is part of the witness. Two
/// limited accounts post and verify green (positive control); rebinding only
/// one cell's `account_ref` to the other account makes the verifier name both
/// accounts and the kernel refuse every post on the rebound account (fail
/// closed, as for the `applied` mirror), while the other limited account and
/// unlimited accounts keep posting. An absent `account_ref` is the same.
#[test]
fn a_limit_cell_rebound_to_another_account_fails_closed_and_verify_names_both() {
    let mut h = harness();
    let usd = h.usd;
    let floor = Some(BalanceLimit {
        lower: Some(0),
        upper: None,
        scope: LimitScope::Lifetime,
    });
    let spec = |code: &str| AccountSpec {
        code: code.into(),
        name: code.into(),
        account_type: 1,
        normal_balance: 0,
        is_leaf: true,
        unit_policy: UnitPolicy::Single(usd),
        parent_code: None,
        limit: floor,
    };
    let chart = [spec("1100"), spec("1110")];
    {
        let ctx = h.ctx();
        let db = &mut h.db;
        let book = &h.book;
        let day = DateDay::from_ymd(2026, 1, 1).unwrap();
        let description =
            Erasable::seal(&"chart".to_string(), None, &book.seal_key, [5; 32], [6; 24]);
        h.runtime
            .block_on(async move {
                install_chart(
                    db,
                    &ctx,
                    book,
                    &chart,
                    PRINCIPAL,
                    day,
                    b"two-limited",
                    description,
                    &Capability::embedded(PRINCIPAL, &["schema_change"]).unwrap(),
                )
                .await
            })
            .expect("kernel")
            .expect("installs");
    }
    let a = account_vid(h.book.book_id, "1100");
    let b = account_vid(h.book.book_id, "1110");
    let cash = h.cash;
    let post_raw = |h: &mut Harness, dr: VId, cr: VId, cents: i128, key: &[u8]| {
        let legs = vec![
            LegPayload::simple(Side::Debit, dr, Amount::new(h.usd, cents)),
            LegPayload::simple(Side::Credit, cr, Amount::new(h.usd, cents)),
        ];
        let req = PostRequest {
            proposal: h.proposal(legs, key, EntryClass::ORIGINAL),
            approvals: Vec::new(),
            plan_certificate: None,
            capability: Capability::embedded(PRINCIPAL, &["post"]).expect("post"),
        };
        let ctx = h.ctx();
        let db = &mut h.db;
        let book = &h.book;
        h.runtime
            .block_on(async move { post(db, &ctx, book, req).await })
    };
    // Positive control: both cells intact and bound; both accounts post.
    for (account, key) in [(a, b"fund-a" as &[u8]), (b, b"fund-b")] {
        assert!(matches!(
            post_raw(&mut h, account, cash, 100, key),
            Ok(Ok(Posted::Committed { .. }))
        ));
    }
    let intact = fa_registers::verify_availability(&h.db, &h.book, None).unwrap();
    assert!(intact.is_green(), "{intact:?}");
    assert_eq!(intact.accounts_checked, 2);

    // Rebind only 1100's cell to 1110: the sums stay exactly right.
    let cell_a = limit_cell_vid(a);
    let mut batch = WriteBatch::new(relation::IN_BOOK);
    batch.set_vertex_property(
        cell_a,
        property::ACCOUNT_REF,
        Some(scalar_bytes(b.0.to_le_bytes().to_vec())),
    );
    h.write_derived(batch);
    let rebound = fa_registers::verify_availability(&h.db, &h.book, None).unwrap();
    assert!(!rebound.is_green());
    assert_eq!(rebound.drift.len(), 1, "{rebound:?}");
    let d = &rebound.drift[0];
    assert_eq!((d.account, d.code.as_str()), (a, "1100"));
    assert_eq!(d.stored_account, Some(b));
    assert_eq!(d.stored_account_code.as_deref(), Some("1110"));
    assert_eq!(d.stored, Some(d.refolded), "only the binding was changed");
    let refused = post_raw(&mut h, a, cash, 1, b"fund-a-again");
    let other_hex = format!("{:032x}", b.0);
    assert!(
        matches!(&refused, Err(KernelError::Corrupt(m))
            if m.contains(&other_hex) && m.contains("fa verify availability")),
        "a rebound cell must fail closed: {refused:?}"
    );
    assert!(matches!(
        post_raw(&mut h, b, cash, 1, b"fund-b-again"),
        Ok(Ok(Posted::Committed { .. }))
    ));
    h.post_rent(5, b"unlimited-still-posts");

    // An absent binding is the same failure.
    let mut batch = WriteBatch::new(relation::IN_BOOK);
    batch.set_vertex_property(cell_a, property::ACCOUNT_REF, None);
    h.write_derived(batch);
    let unbound = fa_registers::verify_availability(&h.db, &h.book, None).unwrap();
    assert!(
        unbound
            .drift
            .iter()
            .any(|d| d.account == a && d.stored_account.is_none() && d.stored.is_some()),
        "{unbound:?}"
    );
    assert!(matches!(
        post_raw(&mut h, a, cash, 1, b"fund-a-unbound"),
        Err(KernelError::Corrupt(_))
    ));
}

#[test]
fn equal_sum_histories_with_different_leg_orders_have_distinct_fold_digests() {
    let mut a = harness();
    let mut b = harness();

    // Book A posts 100 then 50; Book B posts 50 then 100 under identical keys.
    let ctx_a = a.ctx();
    let ctx_b = b.ctx();
    a.post_rent(100, b"entry-1");
    a.runtime
        .block_on(fa_registers::advance(&mut a.db, &ctx_a, &a.book, &a.march))
        .expect("advance a step 1");
    a.post_rent(50, b"entry-2");
    let adv_a = a
        .runtime
        .block_on(fa_registers::advance(&mut a.db, &ctx_a, &a.book, &a.march))
        .expect("advance a step 2");

    b.post_rent(50, b"entry-1");
    b.runtime
        .block_on(fa_registers::advance(&mut b.db, &ctx_b, &b.book, &b.march))
        .expect("advance b step 1");
    b.post_rent(100, b"entry-2");
    let adv_b = b
        .runtime
        .block_on(fa_registers::advance(&mut b.db, &ctx_b, &b.book, &b.march))
        .expect("advance b step 2");

    let fold_a = fold_period(&a.db, &a.book, &a.march).unwrap();
    let fold_b = fold_period(&b.db, &b.book, &b.march).unwrap();
    assert_eq!(adv_a.fold, fold_a);
    assert_eq!(adv_b.fold, fold_b);
    assert_eq!(fold_a.cells, fold_b.cells, "both books sum to 150");
    assert_eq!(
        fold_a.watermark, fold_b.watermark,
        "same commit sequence watermark"
    );
    assert_eq!(fold_a.entries, fold_b.entries);
    assert_ne!(
        fold_a.fold_digest, fold_b.fold_digest,
        "100@seq1 + 50@seq2 vs 50@seq1 + 100@seq2 must have distinct fold digests"
    );

    let ent_a = fa_registers::fold_period_by_entity(&a.db, &a.book, &a.march, None).unwrap();
    let ent_b = fa_registers::fold_period_by_entity(&b.db, &b.book, &b.march, None).unwrap();
    assert_eq!(ent_a.cells, ent_b.cells);
    assert_eq!(ent_a.watermark, ent_b.watermark);
    assert_ne!(ent_a.fold_digest, ent_b.fold_digest);

    // Within a single entry, reordering leg ordinals also changes fold_digest
    // even though the summed cells and watermark are identical.
    let mut c = harness();
    let mut d = harness();
    let utilities = account_vid(c.book.book_id, "7000");
    c.commit(c.proposal(
        vec![
            LegPayload::simple(Side::Debit, c.rent, Amount::new(c.usd, 60)),
            LegPayload::simple(Side::Debit, utilities, Amount::new(c.usd, 40)),
            LegPayload::simple(Side::Credit, c.cash, Amount::new(c.usd, 100)),
        ],
        b"split-entry",
        EntryClass::ORIGINAL,
    ));
    d.commit(d.proposal(
        vec![
            LegPayload::simple(Side::Debit, utilities, Amount::new(d.usd, 40)),
            LegPayload::simple(Side::Debit, d.rent, Amount::new(d.usd, 60)),
            LegPayload::simple(Side::Credit, d.cash, Amount::new(d.usd, 100)),
        ],
        b"split-entry",
        EntryClass::ORIGINAL,
    ));
    let fold_c = fold_period(&c.db, &c.book, &c.march).unwrap();
    let fold_d = fold_period(&d.db, &d.book, &d.march).unwrap();
    assert_eq!(fold_c.cells, fold_d.cells);
    assert_eq!(fold_c.watermark, fold_d.watermark);
    assert_ne!(
        fold_c.fold_digest, fold_d.fold_digest,
        "leg ordinal order within an entry must be bound by fold_digest"
    );
}

#[test]
fn as_of_and_activity_semantics_across_all_account_types_and_memo_footing() {
    use std::collections::BTreeMap;

    let mut h = harness();
    let usd = h.usd;
    let dec_2025 = DateDay::from_ymd(2025, 12, 15).unwrap();
    let mar_2026 = DateDay::from_ymd(2026, 3, 15).unwrap();
    let end_mar_2026 = DateDay::from_ymd(2026, 3, 31).unwrap();

    // Create FY2025 periods and open FY2025-P12.
    let (_, fy2025) = {
        let ctx = h.ctx();
        let db = &mut h.db;
        let book = &h.book;
        h.runtime
            .block_on(async move {
                create_periods(
                    db,
                    &ctx,
                    book,
                    2025,
                    fgdb_types::VId(1),
                    fa_model::Erasable::seal(
                        &"periods".to_string(),
                        None,
                        &book.seal_key,
                        [1; 32],
                        [2; 24],
                    ),
                    &fa_journal::Capability::embedded(fgdb_types::VId(1), &["schema_change"])
                        .unwrap(),
                )
                .await
            })
            .expect("fy2025 created")
            .expect("admitted")
    };
    let p12_2025 = fy2025
        .iter()
        .find(|p| p.contains(dec_2025) && p.kind == PeriodKind::Normal)
        .unwrap()
        .code
        .clone();
    {
        let ctx = h.ctx();
        let db = &mut h.db;
        let book = &h.book;
        let desc = Erasable::seal(
            &"open-p12".to_string(),
            None,
            &book.seal_key,
            [11; 32],
            [12; 24],
        );
        let cap = Capability::embedded(PRINCIPAL, &["close"]).expect("close");
        let p12 = p12_2025.as_str();
        h.runtime
            .block_on(async move {
                transition_period(
                    db,
                    &ctx,
                    book,
                    p12,
                    PeriodTransition::Open,
                    PRINCIPAL,
                    1,
                    b"open-2025-p12",
                    desc,
                    &cap,
                    &[],
                )
                .await
            })
            .expect("kernel")
            .expect("opened 2025-p12");
    }

    // Install one leaf account per registered AccountType (1..=8) plus counter-accounts.
    let type_accounts: &[(&str, &str, u8, u8)] = &[
        ("1010", "AssetSample", 1, 0),
        ("2010", "LiabilitySample", 2, 1),
        ("3010", "EquitySample", 3, 1),
        ("4010", "RevenueSample", 4, 1),
        ("5010", "ExpenseSample", 5, 0),
        ("8010", "MemoGuarantee", 6, 0),
        ("8020", "MemoCounter", 6, 1),
        ("8510", "OffBalanceCommitment", 8, 0),
        ("8520", "OffBalanceCounter", 8, 1),
        ("9010", "StatHeadcount", 7, 0),
        ("9020", "StatCounter", 7, 1),
    ];
    let specs: Vec<AccountSpec> = type_accounts
        .iter()
        .map(|(code, name, tag, nb)| AccountSpec {
            code: (*code).into(),
            name: (*name).into(),
            account_type: *tag,
            normal_balance: *nb,
            is_leaf: true,
            unit_policy: UnitPolicy::Single(usd),
            parent_code: None,
            limit: None,
        })
        .collect();
    {
        let ctx = h.ctx();
        let db = &mut h.db;
        let book = &h.book;
        let desc = Erasable::seal(
            &"all-types".to_string(),
            None,
            &book.seal_key,
            [13; 32],
            [14; 24],
        );
        h.runtime
            .block_on(async move {
                install_chart(
                    db,
                    &ctx,
                    book,
                    &specs,
                    PRINCIPAL,
                    dec_2025,
                    b"install-all-types",
                    desc,
                    &Capability::embedded(PRINCIPAL, &["schema_change"]).unwrap(),
                )
                .await
            })
            .expect("kernel")
            .expect("installed");
    }

    let mut oracle = fa_reference::Oracle::new(h.book.calendar.clone());
    oracle.create_periods(2025);
    oracle.create_periods(2026);
    oracle
        .transition(&p12_2025, PeriodTransition::Open)
        .expect("oracle open 2025-p12");
    oracle
        .transition(&h.march, PeriodTransition::Open)
        .expect("oracle open 2026-p03");
    for (code, _, tag, _) in type_accounts {
        oracle.add_account(fa_reference::Account {
            code: (*code).into(),
            is_leaf: true,
            unit: Some(usd.0),
        });
        oracle.set_account_type(code, *tag);
    }

    let book_id = h.book.book_id;
    let vid = move |code: &str| account_vid(book_id, code);
    let post_dated = |h: &mut Harness,
                      oracle: &mut fa_reference::Oracle,
                      date: DateDay,
                      key: &[u8],
                      legs: &[(&str, Side, i128)]|
     -> (Result<Posted, Refusal>, fa_reference::Verdict) {
        let k_legs: Vec<LegPayload> = legs
            .iter()
            .map(|(c, side, m)| LegPayload::simple(*side, vid(c), Amount::new(usd, *m)))
            .collect();
        let mut proposal = h.proposal(k_legs, key, EntryClass::ORIGINAL);
        proposal.effective_date = date;
        let req = PostRequest {
            proposal,
            approvals: Vec::new(),
            plan_certificate: None,
            capability: Capability::embedded(PRINCIPAL, &["post"]).expect("post"),
        };
        let ctx = h.ctx();
        let db = &mut h.db;
        let book = &h.book;
        let k_res = h
            .runtime
            .block_on(async move { post(db, &ctx, book, req).await })
            .expect("kernel");
        let o_legs: Vec<fa_reference::Leg> = legs
            .iter()
            .map(|(c, side, m)| fa_reference::Leg {
                side: match side {
                    Side::Debit => fa_reference::Side::Debit,
                    Side::Credit => fa_reference::Side::Credit,
                },
                account: (*c).into(),
                unit: usd.0,
                entity: None,
                mantissa: *m,
            })
            .collect();
        let o_intent = fa_reference::Intent {
            class: "Original".into(),
            date,
            discriminator: None,
            legs: o_legs,
            ops: vec!["post".into()],
            approvals: 0,
            reverses: None,
            supersession_reason: 0,
            resolves: None,
            settles: Vec::new(),
            key: key.to_vec(),
        };
        let o_res = oracle.post(&o_intent);
        (k_res, o_res)
    };

    // Planted negatives: mixing a monetary leg with a Memo, OffBalance, or
    // Statistical leg in the same unit is refused FA-REF-001 by both kernel and oracle.
    let head_before = h.db.frontier().unwrap();
    for (bad_key, bad_legs) in [
        (
            b"mix-asset-memo" as &[u8],
            &[("1010", Side::Debit, 500), ("8020", Side::Credit, 500)][..],
        ),
        (
            b"mix-asset-offbal",
            &[("1010", Side::Debit, 500), ("8520", Side::Credit, 500)][..],
        ),
        (
            b"mix-rev-stat",
            &[("9010", Side::Debit, 300), ("4010", Side::Credit, 300)][..],
        ),
        (
            b"mix-offbal-stat",
            &[("8510", Side::Debit, 300), ("9020", Side::Credit, 300)][..],
        ),
    ] {
        let (k_res, o_res) = post_dated(&mut h, &mut oracle, mar_2026, bad_key, bad_legs);
        let err = k_res.expect_err("memo/off-balance/statistical leg must not cross-balance");
        assert_eq!((err.code, err.exit), ("FA-REF-001", exit::REFUSAL));
        assert_eq!(o_res, fa_reference::Verdict::Refused { code: "FA-REF-001" });
    }
    assert_eq!(h.db.frontier().unwrap(), head_before);

    // Post FY2025 activity across all 8 account types (unclosed prior year).
    for (key, legs) in [
        (
            b"fy25-stock" as &[u8],
            &[
                ("1010", Side::Debit, 1_000),
                ("2010", Side::Credit, 400),
                ("3010", Side::Credit, 600),
            ][..],
        ),
        (
            b"fy25-flow",
            &[
                ("1010", Side::Debit, 200),
                ("5010", Side::Debit, 300),
                ("4010", Side::Credit, 500),
            ][..],
        ),
        (
            b"fy25-memo",
            &[("8010", Side::Debit, 700), ("8020", Side::Credit, 700)][..],
        ),
        (
            b"fy25-offbal",
            &[("8510", Side::Debit, 950), ("8520", Side::Credit, 950)][..],
        ),
        (
            b"fy25-stat",
            &[("9010", Side::Debit, 42), ("9020", Side::Credit, 42)][..],
        ),
    ] {
        let (k_res, o_res) = post_dated(&mut h, &mut oracle, dec_2025, key, legs);
        assert!(matches!(k_res, Ok(Posted::Committed { .. })));
        assert!(matches!(o_res, fa_reference::Verdict::Posted { .. }));
    }

    // Post FY2026 activity across all 8 account types.
    for (key, legs) in [
        (
            b"fy26-stock" as &[u8],
            &[
                ("1010", Side::Debit, 250),
                ("2010", Side::Credit, 100),
                ("3010", Side::Credit, 150),
            ][..],
        ),
        (
            b"fy26-flow",
            &[
                ("1010", Side::Debit, 120),
                ("5010", Side::Debit, 80),
                ("4010", Side::Credit, 200),
            ][..],
        ),
        (
            b"fy26-memo",
            &[("8010", Side::Debit, 150), ("8020", Side::Credit, 150)][..],
        ),
        (
            b"fy26-offbal",
            &[("8510", Side::Debit, 225), ("8520", Side::Credit, 225)][..],
        ),
        (
            b"fy26-stat",
            &[("9010", Side::Debit, 8), ("9020", Side::Credit, 8)][..],
        ),
    ] {
        let (k_res, o_res) = post_dated(&mut h, &mut oracle, mar_2026, key, legs);
        assert!(matches!(k_res, Ok(Posted::Committed { .. })));
        assert!(matches!(o_res, fa_reference::Verdict::Posted { .. }));
    }

    // Also place one pending hold on monetary accounts and one on memo accounts in FY2026.
    h.hold(
        vec![
            LegPayload::simple(Side::Debit, vid("5010"), Amount::new(usd, 55)),
            LegPayload::simple(Side::Credit, vid("1010"), Amount::new(usd, 55)),
        ],
        b"hold-monetary",
    );
    h.hold(
        vec![
            LegPayload::simple(Side::Debit, vid("8010"), Amount::new(usd, 99)),
            LegPayload::simple(Side::Credit, vid("8020"), Amount::new(usd, 99)),
        ],
        b"hold-memo",
    );

    let as_of_tb = balance_as_of(&h.db, &h.book, end_mar_2026, None).expect("balance_as_of");
    let periods_tb =
        trial_balance_at(&h.db, &h.book, &[h.march.clone()], None).expect("trial_balance_at");
    assert_eq!(as_of_tb.rows, periods_tb.rows);
    assert_eq!(as_of_tb.unit_totals, periods_tb.unit_totals);
    assert_eq!(as_of_tb.pending_unit_totals, periods_tb.pending_unit_totals);
    assert!(as_of_tb.is_balanced());

    let oracle_stock = oracle.stock_known(end_mar_2026, oracle.known());
    let got_stock: BTreeMap<(String, u32), (i128, i128)> = as_of_tb
        .rows
        .iter()
        .map(|r| ((r.code.clone(), r.unit_id), (r.debits, r.credits)))
        .collect();
    let want_stock: BTreeMap<(String, u32), (i128, i128)> = oracle_stock
        .iter()
        .map(|(k, c)| {
            (
                k.clone(),
                (c.debits.to_i128().unwrap(), c.credits.to_i128().unwrap()),
            )
        })
        .collect();
    assert_eq!(
        got_stock, want_stock,
        "as-of TB rows match oracle ITD fold across all 8 account types"
    );
    assert_eq!(
        as_of_tb.unit_totals,
        oracle.trial_balance_totals(&oracle_stock),
        "monetary unit_totals exclude Memo (6), Statistical (7), and OffBalance (8) rows"
    );
    assert_eq!(
        as_of_tb.pending_unit_totals.get(&usd.0).copied(),
        Some((55, 55)),
        "pending_unit_totals include monetary holds (55) and exclude memo holds (99)"
    );

    let act_tb =
        period_activity(&h.db, &h.book, &[h.march.clone()], None).expect("period_activity");
    let oracle_act = oracle.activity_known(&[h.march.as_str()], oracle.known());
    let got_act: BTreeMap<(String, u32), (i128, i128)> = act_tb
        .rows
        .iter()
        .map(|r| ((r.code.clone(), r.unit_id), (r.debits, r.credits)))
        .collect();
    let want_act: BTreeMap<(String, u32), (i128, i128)> = oracle_act
        .iter()
        .map(|(k, c)| {
            (
                k.clone(),
                (c.debits.to_i128().unwrap(), c.credits.to_i128().unwrap()),
            )
        })
        .collect();
    assert_eq!(got_act, want_act);
    assert_eq!(act_tb.unit_totals, oracle.trial_balance_totals(&oracle_act));

    for (code, _, tag, _) in type_accounts {
        let stock_row = as_of_tb
            .rows
            .iter()
            .find(|r| r.code == *code)
            .expect("present in as_of_tb");
        let act_row = act_tb
            .rows
            .iter()
            .find(|r| r.code == *code)
            .expect("present in act_tb");
        assert_eq!(stock_row.account_type.0, *tag);
        assert!(
            stock_row.debits > act_row.debits || stock_row.credits > act_row.credits,
            "as-of folds inception-to-date (FY2025 + FY2026) for account {code} (type {tag})"
        );
        eprintln!(
            "fa-a57x account_type={}({}) is_memo={} selector=as-of:{} result=({},{}) selector=activity:{} result=({},{})",
            stock_row.account_type.name().unwrap_or("?"),
            tag,
            stock_row.account_type.is_memo(),
            end_mar_2026,
            stock_row.debits,
            stock_row.credits,
            h.march,
            act_row.debits,
            act_row.credits,
        );
    }
}

#[test]
fn memo_off_balance_and_single_sided_statistical_legs_obey_partition_and_footing_law() {
    use fa_model::AccountType;
    use fa_registers::verify_entities;

    let mut h = harness();
    let usd = h.book.units.lookup("USD").unwrap();
    let each = h.book.units.lookup("EACH").unwrap();
    let hour = h.book.units.lookup("HOUR").unwrap();
    let mar_2026 = DateDay::from_ymd(2026, 3, 15).unwrap();
    let end_mar_2026 = DateDay::from_ymd(2026, 3, 31).unwrap();

    let extra_accounts = [
        AccountSpec {
            code: "8100".into(),
            name: "MemoAsset".into(),
            account_type: AccountType::MEMO.0,
            normal_balance: 0,
            is_leaf: true,
            unit_policy: UnitPolicy::AnyUnit,
            parent_code: None,
            limit: None,
        },
        AccountSpec {
            code: "8200".into(),
            name: "MemoCounter".into(),
            account_type: AccountType::MEMO.0,
            normal_balance: 1,
            is_leaf: true,
            unit_policy: UnitPolicy::AnyUnit,
            parent_code: None,
            limit: None,
        },
        AccountSpec {
            code: "8510".into(),
            name: "LeaseCommitment".into(),
            account_type: AccountType::OFF_BALANCE.0,
            normal_balance: 0,
            is_leaf: true,
            unit_policy: UnitPolicy::AnyUnit,
            parent_code: None,
            limit: None,
        },
        AccountSpec {
            code: "8520".into(),
            name: "LeaseCommitmentCounter".into(),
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
            name: "InventoryUnitsAsset".into(),
            account_type: AccountType::ASSET.0,
            normal_balance: 0,
            is_leaf: true,
            unit_policy: UnitPolicy::AnyUnit,
            parent_code: None,
            limit: None,
        },
    ];
    {
        let ctx = h.ctx();
        let db = &mut h.db;
        let book = &h.book;
        let desc = Erasable::seal(
            &"memo-offbal-stat".to_string(),
            None,
            &book.seal_key,
            [21; 32],
            [22; 24],
        );
        h.runtime
            .block_on(async move {
                install_chart(
                    db,
                    &ctx,
                    book,
                    &extra_accounts,
                    PRINCIPAL,
                    mar_2026,
                    b"install-memo-offbal-stat",
                    desc,
                    &Capability::embedded(PRINCIPAL, &["schema_change"]).unwrap(),
                )
                .await
            })
            .expect("kernel")
            .expect("installed");
    }

    let mut oracle = fa_reference::Oracle::new(h.book.calendar.clone());
    oracle.create_periods(2026);
    oracle
        .transition(&h.march, PeriodTransition::Open)
        .expect("oracle open 2026-p03");
    for (code, tag, unit_opt) in [
        ("1000", AccountType::ASSET.0, Some(usd.0)),
        ("6000", AccountType::EXPENSE.0, Some(usd.0)),
        ("8100", AccountType::MEMO.0, None),
        ("8200", AccountType::MEMO.0, None),
        ("8510", AccountType::OFF_BALANCE.0, None),
        ("8520", AccountType::OFF_BALANCE.0, None),
        ("9100", AccountType::STATISTICAL.0, Some(each.0)),
        ("9200", AccountType::STATISTICAL.0, Some(hour.0)),
        ("1990", AccountType::ASSET.0, None),
    ] {
        oracle.add_account(fa_reference::Account {
            code: code.into(),
            is_leaf: true,
            unit: unit_opt,
        });
        oracle.set_account_type(code, tag);
    }

    let book_id = h.book.book_id;
    let vid = move |code: &str| account_vid(book_id, code);
    let post_both = |h: &mut Harness,
                     oracle: &mut fa_reference::Oracle,
                     key: &[u8],
                     legs: &[(&str, Side, fa_money::UnitId, i128)]|
     -> (Result<Posted, Refusal>, fa_reference::Verdict) {
        let k_legs: Vec<LegPayload> = legs
            .iter()
            .map(|(c, side, u, m)| LegPayload::simple(*side, vid(c), Amount::new(*u, *m)))
            .collect();
        let mut proposal = h.proposal(k_legs, key, EntryClass::ORIGINAL);
        proposal.effective_date = mar_2026;
        let req = PostRequest {
            proposal,
            approvals: Vec::new(),
            plan_certificate: None,
            capability: Capability::embedded(PRINCIPAL, &["post"]).expect("post"),
        };
        let ctx = h.ctx();
        let db = &mut h.db;
        let book = &h.book;
        let k_res = h
            .runtime
            .block_on(async move { post(db, &ctx, book, req).await })
            .expect("kernel");
        let o_legs: Vec<fa_reference::Leg> = legs
            .iter()
            .map(|(c, side, u, m)| fa_reference::Leg {
                side: match side {
                    Side::Debit => fa_reference::Side::Debit,
                    Side::Credit => fa_reference::Side::Credit,
                },
                account: (*c).into(),
                unit: u.0,
                entity: None,
                mantissa: *m,
            })
            .collect();
        let o_intent = fa_reference::Intent {
            class: "Original".into(),
            date: mar_2026,
            discriminator: None,
            legs: o_legs,
            ops: vec!["post".into()],
            approvals: 0,
            reverses: None,
            supersession_reason: 0,
            resolves: None,
            settles: Vec::new(),
            key: key.to_vec(),
        };
        let o_res = oracle.post(&o_intent);
        (k_res, o_res)
    };

    // 1. Single-sided statistical postings in EACH or HOUR on Statistical accounts succeed;
    //    single-sided postings in USD fail FA-REF-100; single-sided postings in EACH on
    //    Asset, Memo, or OffBalance fail FA-REF-001.
    for (bad_key, bad_legs, want_code, want_exit) in [
        (
            b"1leg-usd-stat" as &[u8],
            &[("9100", Side::Debit, usd, 10)][..],
            "FA-REF-100",
            exit::USAGE,
        ),
        (
            b"1leg-each-asset",
            &[("1990", Side::Debit, each, 10)][..],
            "FA-REF-001",
            exit::REFUSAL,
        ),
        (
            b"1leg-each-memo",
            &[("8100", Side::Debit, each, 10)][..],
            "FA-REF-001",
            exit::REFUSAL,
        ),
        (
            b"1leg-each-offbal",
            &[("8510", Side::Debit, each, 10)][..],
            "FA-REF-001",
            exit::REFUSAL,
        ),
        (
            b"2leg-each-asset-stat",
            &[
                ("1990", Side::Debit, each, 10),
                ("9100", Side::Credit, each, 10),
            ][..],
            "FA-REF-001",
            exit::REFUSAL,
        ),
    ] {
        let (k_res, o_res) = post_both(&mut h, &mut oracle, bad_key, bad_legs);
        let err = k_res.expect_err("expected refusal");
        assert_eq!((err.code, err.exit), (want_code, want_exit), "{err}");
        assert_eq!(
            o_res,
            fa_reference::Verdict::Refused { code: want_code },
            "key {:?}",
            std::str::from_utf8(bad_key)
        );
    }

    // 2. Post valid single-sided statistical entries (headcount in EACH, hours in HOUR),
    //    balanced OffBalance commitment in USD, and composite entry with monetary + OffBalance + Statistical.
    for (ok_key, ok_legs) in [
        (
            b"stat-headcount-1leg" as &[u8],
            &[("9100", Side::Debit, each, 42)][..],
        ),
        (
            b"stat-hours-1leg",
            &[("9200", Side::Debit, hour, 16_000)][..],
        ),
        (
            b"offbal-commitment",
            &[
                ("8510", Side::Debit, usd, 250_000),
                ("8520", Side::Credit, usd, 250_000),
            ][..],
        ),
        (
            b"composite-monetary-offbal-stat",
            &[
                ("6000", Side::Debit, usd, 100_000),
                ("1000", Side::Credit, usd, 100_000),
                ("8100", Side::Debit, usd, 50_000),
                ("8520", Side::Credit, usd, 50_000),
                ("9100", Side::Debit, each, 3),
            ][..],
        ),
    ] {
        let (k_res, o_res) = post_both(&mut h, &mut oracle, ok_key, ok_legs);
        assert!(matches!(k_res, Ok(Posted::Committed { .. })), "{k_res:?}");
        assert!(
            matches!(o_res, fa_reference::Verdict::Posted { .. }),
            "{o_res:?}"
        );
    }

    let tb = balance_as_of(&h.db, &h.book, end_mar_2026, None).expect("balance_as_of");
    assert!(
        tb.is_balanced(),
        "monetary trial balance must remain balanced"
    );
    assert_eq!(
        tb.unit_totals.get(&usd.0).copied(),
        Some((100_000, 100_000)),
        "monetary unit_totals include only 1000/6000 (100_000) and exclude Memo/OffBalance (300_000)"
    );
    assert_eq!(
        tb.unit_totals.get(&each.0),
        None,
        "statistical EACH rows do not enter monetary unit_totals"
    );
    let headcount_row = tb
        .rows
        .iter()
        .find(|r| r.code == "9100")
        .expect("9100 row present");
    assert_eq!(
        (
            headcount_row.debits,
            headcount_row.credits,
            headcount_row.unit_id
        ),
        (45, 0, each.0)
    );
    let hours_row = tb
        .rows
        .iter()
        .find(|r| r.code == "9200")
        .expect("9200 row present");
    assert_eq!(
        (hours_row.debits, hours_row.credits, hours_row.unit_id),
        (16_000, 0, hour.0)
    );
    let offbal_row = tb
        .rows
        .iter()
        .find(|r| r.code == "8510")
        .expect("8510 row present");
    assert_eq!(
        (
            offbal_row.debits,
            offbal_row.credits,
            offbal_row.account_type
        ),
        (250_000, 0, AccountType::OFF_BALANCE)
    );

    let entity_v = verify_entities(&h.db, &h.book, &h.march, None).expect("verify_entities");
    assert!(entity_v.is_green(), "findings: {:?}", entity_v.findings);
}

#[test]
fn fx_valuation_residual_revaluation_and_realized_fx_match_oracle_and_fold_functionally() {
    use fa_journal::{
        FxLawId, FxRateDocument, FxRatePurpose, add_document, plan_realized_fx_settlement,
        plan_revaluation, value_proposal,
    };
    use fa_money::RoundingLaw;
    use fa_money_rate::*;
    use fa_reference::fx::{
        OracleFunctionalEntry, OracleFxLeg, OracleRateQuote, OracleRealizedLeg,
        fold_functional_period, value_entity_legs, verify_realized_fx,
    };
    use fa_registers::{FunctionalCellKey, fold_period_functional, verify_functional_fold};

    mod fa_money_rate {
        pub use asupersync::Cx;
        pub use fa_money::rate::{ArithmeticBudget, BudgetLimits};
    }

    let mut h = harness();
    let usd = h.book.units.lookup("USD").unwrap();
    let eur = h.book.units.lookup("EUR").unwrap();
    let mar_05 = DateDay::from_ymd(2026, 3, 5).unwrap();
    let mar_10 = DateDay::from_ymd(2026, 3, 10).unwrap();
    let mar_25 = DateDay::from_ymd(2026, 3, 25).unwrap();
    let mar_28 = DateDay::from_ymd(2026, 3, 28).unwrap();

    let fx_accounts = vec![
        AccountSpec {
            code: "1210".into(),
            name: "AccountsReceivableEur".into(),
            account_type: AccountType::ASSET.0,
            normal_balance: 0,
            is_leaf: true,
            unit_policy: UnitPolicy::AnyCurrency,
            parent_code: None,
            limit: None,
        },
        AccountSpec {
            code: "4110".into(),
            name: "RevenueEur".into(),
            account_type: AccountType::REVENUE.0,
            normal_balance: 1,
            is_leaf: true,
            unit_policy: UnitPolicy::Single(eur),
            parent_code: None,
            limit: None,
        },
        AccountSpec {
            code: "2910".into(),
            name: "FxConversionClearing".into(),
            account_type: AccountType::LIABILITY.0,
            normal_balance: 1,
            is_leaf: true,
            unit_policy: UnitPolicy::AnyCurrency,
            parent_code: None,
            limit: None,
        },
        AccountSpec {
            code: "7110".into(),
            name: "RealizedFxGainLoss".into(),
            account_type: AccountType::REVENUE.0,
            normal_balance: 1,
            is_leaf: true,
            unit_policy: UnitPolicy::Single(usd),
            parent_code: None,
            limit: None,
        },
        AccountSpec {
            code: "7120".into(),
            name: "UnrealizedFxGainLoss".into(),
            account_type: AccountType::REVENUE.0,
            normal_balance: 1,
            is_leaf: true,
            unit_policy: UnitPolicy::Single(usd),
            parent_code: None,
            limit: None,
        },
    ];
    {
        let ctx = h.ctx();
        let db = &mut h.db;
        let book = &h.book;
        let desc = Erasable::seal(
            &"install-fx-chart".to_string(),
            None,
            &book.seal_key,
            [61; 32],
            [62; 24],
        );
        h.runtime
            .block_on(async move {
                install_chart(
                    db,
                    &ctx,
                    book,
                    &fx_accounts,
                    PRINCIPAL,
                    mar_05,
                    b"install-fx-chart",
                    desc,
                    &Capability::embedded(PRINCIPAL, &["schema_change"]).unwrap(),
                )
                .await
            })
            .unwrap()
            .unwrap();
    }

    let ar_eur = account_vid(h.book.book_id, "1210");
    let rev_eur = account_vid(h.book.book_id, "4110");
    let fx_conv = account_vid(h.book.book_id, "2910");
    let fx_realized = account_vid(h.book.book_id, "7110");
    let fx_unrealized = account_vid(h.book.book_id, "7120");
    let spec = fa_journal::genesis::read_book_spec(&h.db).unwrap().unwrap();

    let stripped = Cx::detached_cancel_context();
    let mut budget = ArithmeticBudget::new(&stripped, BudgetLimits::uniform(1_000_000, 0), 4096);

    // 1. SpotClose with rounding residual (Dr 0.03 EUR, Dr 0.03 EUR / Cr 0.06 EUR at 1/2 USD/EUR under HalfEven).
    let rate_half = FxRateDocument::new(
        FxRateTerms {
            base_unit: usd,
            quote_unit: eur,
            rate_num: 1,
            rate_den: 2,
            rounding: RoundingLaw::HalfEven,
        },
        mar_05,
        1_700_000_000_000_000_000,
        FxRatePurpose::SpotClose,
        "ECB",
    )
    .unwrap();
    {
        let doc = rate_half.document(h.book.book_id, PRINCIPAL, 3).unwrap();
        let ctx = h.ctx();
        let db = &mut h.db;
        let book = &h.book;
        h.runtime
            .block_on(async move { add_document(db, &ctx, book, &doc).await })
            .unwrap()
            .unwrap();
    }

    let mut raw_res = h.proposal(
        vec![
            LegPayload::simple(Side::Debit, ar_eur, Amount::new(eur, 3)),
            LegPayload::simple(Side::Debit, ar_eur, Amount::new(eur, 3)),
            LegPayload::simple(Side::Credit, rev_eur, Amount::new(eur, 6)),
        ],
        b"fx-spot-residual",
        EntryClass::ORIGINAL,
    );
    raw_res.effective_date = mar_05;
    let valued_res = value_proposal(
        &mut budget,
        raw_res,
        &spec,
        &h.book.units,
        FxLawId::SpotClose,
        std::slice::from_ref(&rate_half),
    )
    .unwrap();

    // Cross-check against independent reference oracle (`fa_reference::fx::value_entity_legs`).
    let mut oracle_rates = std::collections::BTreeMap::new();
    oracle_rates.insert(
        eur.0,
        OracleRateQuote {
            quote_unit: eur.0,
            quote_scale: 2,
            rate_num: 1,
            rate_den: 2,
            rounding_law: "HalfEven".into(),
        },
    );
    let oracle_val = value_entity_legs(
        &[
            OracleFxLeg {
                side: fa_reference::Side::Debit,
                account: ar_eur.0,
                unit: eur.0,
                mantissa: 3,
                entity: None,
            },
            OracleFxLeg {
                side: fa_reference::Side::Debit,
                account: ar_eur.0,
                unit: eur.0,
                mantissa: 3,
                entity: None,
            },
            OracleFxLeg {
                side: fa_reference::Side::Credit,
                account: rev_eur.0,
                unit: eur.0,
                mantissa: 6,
                entity: None,
            },
        ],
        usd.0,
        2,
        &oracle_rates,
    )
    .unwrap();
    let bt_res = valued_res.base_totals.as_ref().unwrap();
    assert_eq!(bt_res.debits, oracle_val.base_debits);
    assert_eq!(bt_res.credits, oracle_val.base_credits);
    assert_eq!((bt_res.debits, bt_res.credits), (4, 4));
    assert_eq!(
        bt_res.residual.map(|r| (r.leg_ordinal, r.amount.mantissa)),
        oracle_val.residual
    );
    assert_eq!(oracle_val.residual, Some((2, 1)));

    {
        let ctx = h.ctx();
        let db = &mut h.db;
        let book = &h.book;
        let req = PostRequest {
            proposal: valued_res.clone(),
            approvals: Vec::new(),
            plan_certificate: None,
            capability: Capability::embedded(PRINCIPAL, &["post"]).unwrap(),
        };
        h.runtime
            .block_on(async move { post(db, &ctx, book, req).await })
            .unwrap()
            .unwrap();
    }

    // 2. SpotClose invoice of 100.00 EUR at 1.10 USD/EUR (110.00 USD) on 2026-03-10.
    let rate_spot = FxRateDocument::new(
        FxRateTerms {
            base_unit: usd,
            quote_unit: eur,
            rate_num: 110,
            rate_den: 100,
            rounding: RoundingLaw::HalfEven,
        },
        mar_10,
        1_700_100_000_000_000_000,
        FxRatePurpose::SpotClose,
        "ECB",
    )
    .unwrap();
    {
        let doc = rate_spot.document(h.book.book_id, PRINCIPAL, 3).unwrap();
        let ctx = h.ctx();
        let db = &mut h.db;
        let book = &h.book;
        h.runtime
            .block_on(async move { add_document(db, &ctx, book, &doc).await })
            .unwrap()
            .unwrap();
    }
    let mut raw_inv = h.proposal(
        vec![
            LegPayload::simple(Side::Debit, ar_eur, Amount::new(eur, 10_000)),
            LegPayload::simple(Side::Credit, rev_eur, Amount::new(eur, 10_000)),
        ],
        b"fx-spot-100-eur",
        EntryClass::ORIGINAL,
    );
    raw_inv.effective_date = mar_10;
    let valued_inv = value_proposal(
        &mut budget,
        raw_inv,
        &spec,
        &h.book.units,
        FxLawId::SpotClose,
        std::slice::from_ref(&rate_spot),
    )
    .unwrap();
    {
        let ctx = h.ctx();
        let db = &mut h.db;
        let book = &h.book;
        let req = PostRequest {
            proposal: valued_inv.clone(),
            approvals: Vec::new(),
            plan_certificate: None,
            capability: Capability::embedded(PRINCIPAL, &["post"]).unwrap(),
        };
        h.runtime
            .block_on(async move { post(db, &ctx, book, req).await })
            .unwrap()
            .unwrap();
    }

    // 3. The pure calculator independently yields +5.00 USD. A fresh
    // posting cannot trust those caller-supplied exposure/carrying totals:
    // the native planner now requires a retained route and journal basis.
    let rate_close = FxRateDocument::new(
        FxRateTerms {
            base_unit: usd,
            quote_unit: eur,
            rate_num: 115,
            rate_den: 100,
            rounding: RoundingLaw::HalfEven,
        },
        mar_25,
        1_700_200_000_000_000_000,
        FxRatePurpose::PeriodClose,
        "ECB",
    )
    .unwrap();
    {
        let doc = rate_close.document(h.book.book_id, PRINCIPAL, 3).unwrap();
        let ctx = h.ctx();
        let db = &mut h.db;
        let book = &h.book;
        h.runtime
            .block_on(async move { add_document(db, &ctx, book, &doc).await })
            .unwrap()
            .unwrap();
    }
    let mut reval_tpl = h.proposal(Vec::new(), b"fx-reval-mar25", EntryClass::REVALUATION);
    reval_tpl.effective_date = mar_25;
    reval_tpl.evidence.clear();
    let reval_prop = plan_revaluation(
        &mut budget,
        reval_tpl,
        ar_eur,
        Side::Debit,
        Amount::new(eur, 10_000),
        Amount::new(usd, 11_000),
        fx_unrealized,
        &rate_close,
        Vec::new(),
        &h.book.units,
    )
    .unwrap();
    assert_eq!(reval_prop.base_totals.as_ref().unwrap().debits, 500);
    {
        let before = h.db.frontier().unwrap();
        let ctx = h.ctx();
        let db = &mut h.db;
        let book = &h.book;
        let req = PostRequest {
            proposal: reval_prop.clone(),
            approvals: Vec::new(),
            plan_certificate: None,
            capability: Capability::embedded(PRINCIPAL, &["read", "post"]).unwrap(),
        };
        let refusal = h
            .runtime
            .block_on(async move { post(db, &ctx, book, req).await })
            .unwrap()
            .unwrap_err();
        assert_eq!(
            refusal.code,
            fa_journal::refusal::code::CLASS_NOT_IMPLEMENTED
        );
        assert_eq!(h.db.frontier().unwrap(), before);
    }

    // 4. The refused adjustment leaves the invoice carried at 110.00 USD.
    // Settlement at 1.18 yields 118.00 USD cash and 8.00 USD realized gain.
    let rate_settle = FxRateDocument::new(
        FxRateTerms {
            base_unit: usd,
            quote_unit: eur,
            rate_num: 118,
            rate_den: 100,
            rounding: RoundingLaw::HalfEven,
        },
        mar_28,
        1_700_300_000_000_000_000,
        FxRatePurpose::Settlement,
        "ECB",
    )
    .unwrap();
    {
        let doc = rate_settle.document(h.book.book_id, PRINCIPAL, 3).unwrap();
        let ctx = h.ctx();
        let db = &mut h.db;
        let book = &h.book;
        h.runtime
            .block_on(async move { add_document(db, &ctx, book, &doc).await })
            .unwrap()
            .unwrap();
    }
    let mut settle_tpl = h.proposal(Vec::new(), b"fx-settle-mar28", EntryClass::ORIGINAL);
    settle_tpl.effective_date = mar_28;
    let mut settle_prop = plan_realized_fx_settlement(
        &mut budget,
        settle_tpl,
        ar_eur,
        Side::Credit,
        Amount::new(eur, 10_000),
        Amount::new(usd, 11_000),
        h.cash,
        fx_conv,
        fx_realized,
        &rate_settle,
        Vec::new(),
        &h.book.units,
    )
    .unwrap();
    let invoice_vid = fa_model::entry_vid(
        h.book.book_id,
        &PRINCIPAL.0.to_le_bytes(),
        b"fx-spot-100-eur",
    );
    let invoice_ref = fa_journal::post::read_entry(&h.db, invoice_vid)
        .unwrap()
        .unwrap()
        .0
        .entry_ref(invoice_vid);
    settle_prop.legs[0].settles = vec![fa_model::Settlement {
        target: invoice_ref,
        ordinal: 0,
        amount: Amount::new(eur, 10_000),
    }];

    // Verify realized FX entry against independent reference oracle (`FA-INV-01.realized-fx`).
    let to_oracle_legs = |p: &EntryPayload| -> Vec<OracleRealizedLeg> {
        p.legs
            .iter()
            .map(|l| OracleRealizedLeg {
                side: match l.side {
                    Side::Debit => fa_reference::Side::Debit,
                    Side::Credit => fa_reference::Side::Credit,
                },
                account: l.account_ref.0,
                unit: l.amount.unit.0,
                mantissa: l.amount.mantissa,
                base_unit: l.base_amount.unwrap().unit.0,
                base_mantissa: l.base_amount.unwrap().mantissa,
                entity: None,
            })
            .collect()
    };
    verify_realized_fx(
        &to_oracle_legs(&settle_prop),
        usd.0,
        2,
        eur.0,
        2,
        118,
        100,
        "HalfEven",
    )
    .expect("reference oracle verifies paired conversion realized FX entry");

    {
        let ctx = h.ctx();
        let db = &mut h.db;
        let book = &h.book;
        let req = PostRequest {
            proposal: settle_prop.clone(),
            approvals: Vec::new(),
            plan_certificate: None,
            capability: Capability::embedded(PRINCIPAL, &["read", "post"]).unwrap(),
        };
        h.runtime
            .block_on(async move { post(db, &ctx, book, req).await })
            .unwrap()
            .unwrap();
    }

    // 5. Functional-value register fold (`FA-INV-04.functional-fold`) and reference differential.
    let f_fold = fold_period_functional(&h.db, &h.book, &h.march, None).unwrap();
    verify_functional_fold(&h.db, &h.book, &h.march, &f_fold).unwrap();
    assert_eq!(
        f_fold.total_debits().unwrap(),
        f_fold.total_credits().unwrap()
    );

    // Paired conversion clearing account nets to 0 in functional currency!
    let conv_cell = f_fold
        .cell(&FunctionalCellKey {
            account: fx_conv,
            unit_id: usd.0,
            period: h.march.clone(),
            entity: None,
        })
        .unwrap();
    // Dr the 110.00 relief and the 8.00 gain, Cr the 118.00 of cash.
    assert_eq!(conv_cell.debits, 11_800);
    assert_eq!(conv_cell.credits, 11_800);
    assert_eq!(conv_cell.net(), Some(0));

    let oracle_entries = vec![
        OracleFunctionalEntry {
            period: h.march.clone(),
            is_pending: false,
            is_resolved: false,
            legs: to_oracle_legs(&valued_res),
        },
        OracleFunctionalEntry {
            period: h.march.clone(),
            is_pending: false,
            is_resolved: false,
            legs: to_oracle_legs(&valued_inv),
        },
        OracleFunctionalEntry {
            period: h.march.clone(),
            is_pending: false,
            is_resolved: false,
            legs: to_oracle_legs(&settle_prop),
        },
    ];
    let oracle_fold = fold_functional_period(&oracle_entries, usd.0, &h.march).unwrap();
    assert_eq!(f_fold.cells.len(), oracle_fold.len());
    for cell in &f_fold.cells {
        let key = (
            cell.key.account.0,
            cell.key.unit_id,
            cell.key.period.clone(),
            cell.key.entity.clone(),
        );
        assert_eq!(
            oracle_fold.get(&key).copied(),
            Some((cell.debits, cell.credits, cell.entry_count))
        );
    }
}

#[test]
fn fx_unbalanced_base_amounts_are_refused_without_mutating_book() {
    use asupersync::Cx;
    use fa_journal::{FxLawId, FxRateDocument, FxRatePurpose, add_document, exit, value_proposal};
    use fa_money::RoundingLaw;
    use fa_money::rate::{ArithmeticBudget, BudgetLimits};

    let mut h = harness();
    let usd = h.book.units.lookup("USD").unwrap();
    let eur = h.book.units.lookup("EUR").unwrap();
    let mar_05 = DateDay::from_ymd(2026, 3, 5).unwrap();
    let fx_accounts = vec![
        AccountSpec {
            code: "1210".into(),
            name: "AccountsReceivableEur".into(),
            account_type: AccountType::ASSET.0,
            normal_balance: 0,
            is_leaf: true,
            unit_policy: UnitPolicy::AnyCurrency,
            parent_code: None,
            limit: None,
        },
        AccountSpec {
            code: "4110".into(),
            name: "RevenueEur".into(),
            account_type: AccountType::REVENUE.0,
            normal_balance: 1,
            is_leaf: true,
            unit_policy: UnitPolicy::Single(eur),
            parent_code: None,
            limit: None,
        },
    ];
    {
        let ctx = h.ctx();
        let db = &mut h.db;
        let book = &h.book;
        let desc = Erasable::seal(
            &"install-fx-neg-base".to_string(),
            None,
            &book.seal_key,
            [71; 32],
            [72; 24],
        );
        h.runtime
            .block_on(async move {
                install_chart(
                    db,
                    &ctx,
                    book,
                    &fx_accounts,
                    PRINCIPAL,
                    mar_05,
                    b"install-fx-neg-base",
                    desc,
                    &Capability::embedded(PRINCIPAL, &["schema_change"]).unwrap(),
                )
                .await
            })
            .unwrap()
            .unwrap();
    }
    let ar_eur = account_vid(h.book.book_id, "1210");
    let rev_eur = account_vid(h.book.book_id, "4110");
    let spec = fa_journal::genesis::read_book_spec(&h.db).unwrap().unwrap();
    let stripped = Cx::detached_cancel_context();
    let mut budget = ArithmeticBudget::new(&stripped, BudgetLimits::uniform(1_000_000, 0), 4096);

    let rate_half = FxRateDocument::new(
        FxRateTerms {
            base_unit: usd,
            quote_unit: eur,
            rate_num: 1,
            rate_den: 2,
            rounding: RoundingLaw::HalfEven,
        },
        mar_05,
        1_700_000_000_000_000_000,
        FxRatePurpose::SpotClose,
        "ECB",
    )
    .unwrap();
    {
        let doc = rate_half.document(h.book.book_id, PRINCIPAL, 3).unwrap();
        let ctx = h.ctx();
        let db = &mut h.db;
        let book = &h.book;
        h.runtime
            .block_on(async move { add_document(db, &ctx, book, &doc).await })
            .unwrap()
            .unwrap();
    }

    let mut raw_res = h.proposal(
        vec![
            LegPayload::simple(Side::Debit, ar_eur, Amount::new(eur, 3)),
            LegPayload::simple(Side::Debit, ar_eur, Amount::new(eur, 3)),
            LegPayload::simple(Side::Credit, rev_eur, Amount::new(eur, 6)),
        ],
        b"fx-neg-base",
        EntryClass::ORIGINAL,
    );
    raw_res.effective_date = mar_05;
    let mut unbalanced_base = value_proposal(
        &mut budget,
        raw_res,
        &spec,
        &h.book.units,
        FxLawId::SpotClose,
        std::slice::from_ref(&rate_half),
    )
    .unwrap();

    let before = h.db.frontier().unwrap();
    unbalanced_base.legs[2].base_amount = Some(Amount::new(usd, 1));
    unbalanced_base.base_totals.as_mut().unwrap().credits = 1;
    unbalanced_base.base_totals.as_mut().unwrap().residual = None;
    {
        let ctx = h.ctx();
        let db = &mut h.db;
        let book = &h.book;
        let req = PostRequest {
            proposal: unbalanced_base,
            approvals: Vec::new(),
            plan_certificate: None,
            capability: Capability::embedded(PRINCIPAL, &["post"]).unwrap(),
        };
        let err = h
            .runtime
            .block_on(async move { post(db, &ctx, book, req).await })
            .unwrap()
            .unwrap_err();
        assert_eq!((err.code, err.exit), ("FA-REF-001", exit::REFUSAL));
    }
    assert_eq!(h.db.frontier().unwrap(), before);
}

#[test]
fn fx_wrong_or_excessive_base_residual_is_refused_without_mutating_book() {
    use asupersync::Cx;
    use fa_journal::{FxLawId, FxRateDocument, FxRatePurpose, add_document, exit, value_proposal};
    use fa_model::Residual;
    use fa_money::RoundingLaw;
    use fa_money::rate::{ArithmeticBudget, BudgetLimits};

    let mut h = harness();
    let usd = h.book.units.lookup("USD").unwrap();
    let eur = h.book.units.lookup("EUR").unwrap();
    let mar_05 = DateDay::from_ymd(2026, 3, 5).unwrap();
    let fx_accounts = vec![
        AccountSpec {
            code: "1210".into(),
            name: "AccountsReceivableEur".into(),
            account_type: AccountType::ASSET.0,
            normal_balance: 0,
            is_leaf: true,
            unit_policy: UnitPolicy::AnyCurrency,
            parent_code: None,
            limit: None,
        },
        AccountSpec {
            code: "4110".into(),
            name: "RevenueEur".into(),
            account_type: AccountType::REVENUE.0,
            normal_balance: 1,
            is_leaf: true,
            unit_policy: UnitPolicy::Single(eur),
            parent_code: None,
            limit: None,
        },
    ];
    {
        let ctx = h.ctx();
        let db = &mut h.db;
        let book = &h.book;
        let desc = Erasable::seal(
            &"install-fx-neg-res".to_string(),
            None,
            &book.seal_key,
            [73; 32],
            [74; 24],
        );
        h.runtime
            .block_on(async move {
                install_chart(
                    db,
                    &ctx,
                    book,
                    &fx_accounts,
                    PRINCIPAL,
                    mar_05,
                    b"install-fx-neg-res",
                    desc,
                    &Capability::embedded(PRINCIPAL, &["schema_change"]).unwrap(),
                )
                .await
            })
            .unwrap()
            .unwrap();
    }
    let ar_eur = account_vid(h.book.book_id, "1210");
    let rev_eur = account_vid(h.book.book_id, "4110");
    let spec = fa_journal::genesis::read_book_spec(&h.db).unwrap().unwrap();
    let stripped = Cx::detached_cancel_context();
    let mut budget = ArithmeticBudget::new(&stripped, BudgetLimits::uniform(1_000_000, 0), 4096);

    let rate_half = FxRateDocument::new(
        FxRateTerms {
            base_unit: usd,
            quote_unit: eur,
            rate_num: 1,
            rate_den: 2,
            rounding: RoundingLaw::HalfEven,
        },
        mar_05,
        1_700_000_000_000_000_000,
        FxRatePurpose::SpotClose,
        "ECB",
    )
    .unwrap();
    {
        let doc = rate_half.document(h.book.book_id, PRINCIPAL, 3).unwrap();
        let ctx = h.ctx();
        let db = &mut h.db;
        let book = &h.book;
        h.runtime
            .block_on(async move { add_document(db, &ctx, book, &doc).await })
            .unwrap()
            .unwrap();
    }

    let mut raw_res = h.proposal(
        vec![
            LegPayload::simple(Side::Debit, ar_eur, Amount::new(eur, 3)),
            LegPayload::simple(Side::Debit, ar_eur, Amount::new(eur, 3)),
            LegPayload::simple(Side::Credit, rev_eur, Amount::new(eur, 6)),
        ],
        b"fx-neg-res",
        EntryClass::ORIGINAL,
    );
    raw_res.effective_date = mar_05;
    let mut wrong_residual = value_proposal(
        &mut budget,
        raw_res,
        &spec,
        &h.book.units,
        FxLawId::SpotClose,
        std::slice::from_ref(&rate_half),
    )
    .unwrap();

    let before = h.db.frontier().unwrap();
    wrong_residual.base_totals.as_mut().unwrap().residual = Some(Residual {
        leg_ordinal: 0,
        amount: Amount::new(usd, 5),
    });
    {
        let ctx = h.ctx();
        let db = &mut h.db;
        let book = &h.book;
        let req = PostRequest {
            proposal: wrong_residual,
            approvals: Vec::new(),
            plan_certificate: None,
            capability: Capability::embedded(PRINCIPAL, &["post"]).unwrap(),
        };
        let err = h
            .runtime
            .block_on(async move { post(db, &ctx, book, req).await })
            .unwrap()
            .unwrap_err();
        assert_eq!((err.code, err.exit), ("FA-REF-001", exit::REFUSAL));
    }
    assert_eq!(h.db.frontier().unwrap(), before);
}

#[test]
fn fx_unpaired_realized_fx_settlement_is_refused_without_mutating_book() {
    use asupersync::Cx;
    use fa_journal::{
        FxRateDocument, FxRatePurpose, add_document, exit, plan_realized_fx_settlement,
    };
    use fa_money::RoundingLaw;
    use fa_money::rate::{ArithmeticBudget, BudgetLimits};
    use fa_reference::fx::{OracleRealizedLeg, verify_realized_fx};

    let mut h = harness();
    let usd = h.book.units.lookup("USD").unwrap();
    let eur = h.book.units.lookup("EUR").unwrap();
    let mar_05 = DateDay::from_ymd(2026, 3, 5).unwrap();
    let fx_accounts = vec![
        AccountSpec {
            code: "1210".into(),
            name: "AccountsReceivableEur".into(),
            account_type: AccountType::ASSET.0,
            normal_balance: 0,
            is_leaf: true,
            unit_policy: UnitPolicy::AnyCurrency,
            parent_code: None,
            limit: None,
        },
        AccountSpec {
            code: "2910".into(),
            name: "FxConversionClearing".into(),
            account_type: AccountType::LIABILITY.0,
            normal_balance: 1,
            is_leaf: true,
            unit_policy: UnitPolicy::AnyCurrency,
            parent_code: None,
            limit: None,
        },
        AccountSpec {
            code: "7110".into(),
            name: "RealizedFxGainLoss".into(),
            account_type: AccountType::REVENUE.0,
            normal_balance: 1,
            is_leaf: true,
            unit_policy: UnitPolicy::Single(usd),
            parent_code: None,
            limit: None,
        },
    ];
    {
        let ctx = h.ctx();
        let db = &mut h.db;
        let book = &h.book;
        let desc = Erasable::seal(
            &"install-fx-neg-settle".to_string(),
            None,
            &book.seal_key,
            [75; 32],
            [76; 24],
        );
        h.runtime
            .block_on(async move {
                install_chart(
                    db,
                    &ctx,
                    book,
                    &fx_accounts,
                    PRINCIPAL,
                    mar_05,
                    b"install-fx-neg-settle",
                    desc,
                    &Capability::embedded(PRINCIPAL, &["schema_change"]).unwrap(),
                )
                .await
            })
            .unwrap()
            .unwrap();
    }
    let ar_eur = account_vid(h.book.book_id, "1210");
    let fx_conv = account_vid(h.book.book_id, "2910");
    let fx_realized = account_vid(h.book.book_id, "7110");
    let stripped = Cx::detached_cancel_context();
    let mut budget = ArithmeticBudget::new(&stripped, BudgetLimits::uniform(1_000_000, 0), 4096);

    let rate_settle = FxRateDocument::new(
        FxRateTerms {
            base_unit: usd,
            quote_unit: eur,
            rate_num: 118,
            rate_den: 100,
            rounding: RoundingLaw::HalfEven,
        },
        mar_05,
        1_700_000_000_000_000_000,
        FxRatePurpose::Settlement,
        "ECB",
    )
    .unwrap();
    {
        let doc = rate_settle.document(h.book.book_id, PRINCIPAL, 3).unwrap();
        let ctx = h.ctx();
        let db = &mut h.db;
        let book = &h.book;
        h.runtime
            .block_on(async move { add_document(db, &ctx, book, &doc).await })
            .unwrap()
            .unwrap();
    }

    let before = h.db.frontier().unwrap();
    let mut settle_tpl = h.proposal(Vec::new(), b"fx-neg-settle", EntryClass::ORIGINAL);
    settle_tpl.effective_date = mar_05;
    let mut unpaired_settle = plan_realized_fx_settlement(
        &mut budget,
        settle_tpl,
        ar_eur,
        Side::Credit,
        Amount::new(eur, 10_000),
        Amount::new(usd, 11_000),
        h.cash,
        fx_conv,
        fx_realized,
        &rate_settle,
        Vec::new(),
        &h.book.units,
    )
    .unwrap();
    unpaired_settle.legs[1].account_ref = ar_eur;
    assert!(
        verify_realized_fx(
            &unpaired_settle
                .legs
                .iter()
                .map(|l| OracleRealizedLeg {
                    side: match l.side {
                        Side::Debit => fa_reference::Side::Debit,
                        Side::Credit => fa_reference::Side::Credit,
                    },
                    account: l.account_ref.0,
                    unit: l.amount.unit.0,
                    mantissa: l.amount.mantissa,
                    base_unit: l.base_amount.unwrap().unit.0,
                    base_mantissa: l.base_amount.unwrap().mantissa,
                    entity: None,
                })
                .collect::<Vec<_>>(),
            usd.0,
            2,
            eur.0,
            2,
            118,
            100,
            "HalfEven",
        )
        .is_err()
    );
    {
        let ctx = h.ctx();
        let db = &mut h.db;
        let book = &h.book;
        let req = PostRequest {
            proposal: unpaired_settle,
            approvals: Vec::new(),
            plan_certificate: None,
            capability: Capability::embedded(PRINCIPAL, &["read", "post"]).unwrap(),
        };
        let err = h
            .runtime
            .block_on(async move { post(db, &ctx, book, req).await })
            .unwrap()
            .unwrap_err();
        assert_eq!(
            (err.code, err.exit),
            (fa_journal::refusal::code::SETTLE_SHAPE, exit::REFUSAL)
        );
        // The vector's own shape check (its applied foreign leg first)
        // refuses it before the settlement's (7f075b7d2); both name the
        // missing applied foreign leg.
        assert!(
            err.message.contains("applied foreign leg"),
            "{}",
            err.message
        );
    }
    assert_eq!(h.db.frontier().unwrap(), before);
}

#[test]
fn fx_tampered_functional_fold_is_detected_by_verify_functional_fold() {
    use asupersync::Cx;
    use fa_journal::{FxLawId, FxRateDocument, FxRatePurpose, add_document, value_proposal};
    use fa_money::RoundingLaw;
    use fa_money::rate::{ArithmeticBudget, BudgetLimits};
    use fa_registers::{fold_period_functional, verify_functional_fold};

    let mut h = harness();
    let usd = h.book.units.lookup("USD").unwrap();
    let eur = h.book.units.lookup("EUR").unwrap();
    let mar_05 = DateDay::from_ymd(2026, 3, 5).unwrap();
    let fx_accounts = vec![
        AccountSpec {
            code: "1210".into(),
            name: "AccountsReceivableEur".into(),
            account_type: AccountType::ASSET.0,
            normal_balance: 0,
            is_leaf: true,
            unit_policy: UnitPolicy::AnyCurrency,
            parent_code: None,
            limit: None,
        },
        AccountSpec {
            code: "4110".into(),
            name: "RevenueEur".into(),
            account_type: AccountType::REVENUE.0,
            normal_balance: 1,
            is_leaf: true,
            unit_policy: UnitPolicy::Single(eur),
            parent_code: None,
            limit: None,
        },
    ];
    {
        let ctx = h.ctx();
        let db = &mut h.db;
        let book = &h.book;
        let desc = Erasable::seal(
            &"install-fx-neg-fold".to_string(),
            None,
            &book.seal_key,
            [77; 32],
            [78; 24],
        );
        h.runtime
            .block_on(async move {
                install_chart(
                    db,
                    &ctx,
                    book,
                    &fx_accounts,
                    PRINCIPAL,
                    mar_05,
                    b"install-fx-neg-fold",
                    desc,
                    &Capability::embedded(PRINCIPAL, &["schema_change"]).unwrap(),
                )
                .await
            })
            .unwrap()
            .unwrap();
    }
    let ar_eur = account_vid(h.book.book_id, "1210");
    let rev_eur = account_vid(h.book.book_id, "4110");
    let spec = fa_journal::genesis::read_book_spec(&h.db).unwrap().unwrap();
    let stripped = Cx::detached_cancel_context();
    let mut budget = ArithmeticBudget::new(&stripped, BudgetLimits::uniform(1_000_000, 0), 4096);

    let rate_half = FxRateDocument::new(
        FxRateTerms {
            base_unit: usd,
            quote_unit: eur,
            rate_num: 1,
            rate_den: 2,
            rounding: RoundingLaw::HalfEven,
        },
        mar_05,
        1_700_000_000_000_000_000,
        FxRatePurpose::SpotClose,
        "ECB",
    )
    .unwrap();
    {
        let doc = rate_half.document(h.book.book_id, PRINCIPAL, 3).unwrap();
        let ctx = h.ctx();
        let db = &mut h.db;
        let book = &h.book;
        h.runtime
            .block_on(async move { add_document(db, &ctx, book, &doc).await })
            .unwrap()
            .unwrap();
    }

    let mut raw_res = h.proposal(
        vec![
            LegPayload::simple(Side::Debit, ar_eur, Amount::new(eur, 3)),
            LegPayload::simple(Side::Debit, ar_eur, Amount::new(eur, 3)),
            LegPayload::simple(Side::Credit, rev_eur, Amount::new(eur, 6)),
        ],
        b"fx-neg-fold",
        EntryClass::ORIGINAL,
    );
    raw_res.effective_date = mar_05;
    let valid_res = value_proposal(
        &mut budget,
        raw_res,
        &spec,
        &h.book.units,
        FxLawId::SpotClose,
        std::slice::from_ref(&rate_half),
    )
    .unwrap();
    {
        let ctx = h.ctx();
        let db = &mut h.db;
        let book = &h.book;
        let req = PostRequest {
            proposal: valid_res,
            approvals: Vec::new(),
            plan_certificate: None,
            capability: Capability::embedded(PRINCIPAL, &["post"]).unwrap(),
        };
        h.runtime
            .block_on(async move { post(db, &ctx, book, req).await })
            .unwrap()
            .unwrap();
    }
    let mut f_fold = fold_period_functional(&h.db, &h.book, &h.march, None).unwrap();
    f_fold.cells[0].debits += 1;
    assert!(verify_functional_fold(&h.db, &h.book, &h.march, &f_fold).is_err());
}
