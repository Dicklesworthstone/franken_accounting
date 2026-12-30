//! The public authorized facade must reach the resident source memo only
//! after admitting its complete selected coordinate.

use super::*;
use crate::ReportSelection;
use fa_registers::{ReportHistoryWork, Served};

fn work(book: &Book) -> (Option<CommitSeq>, ReportHistoryWork) {
    with_store!(&book.store, core => {
        let memo = core.report_history.lock().unwrap();
        (memo.known_at(), memo.read_work())
    })
}

fn book_head(book: &Book) -> fgdb_types::CommitSeq {
    let cap = fa_policy::Capability::embedded(fgdb_types::VId(1), &["read"]).unwrap();
    book.head(&cap).unwrap().unwrap()
}

#[test]
fn resident_authorized_reports_share_history_and_keep_scoped_reads_literal() {
    let (mut book, usd, _, _) = certified_fixture();
    let principal = VId(1);
    let periods = vec!["FY2026-P03".to_string()];
    book.advance_registers(principal, &maintenance_capability(principal), &periods[0])
        .unwrap()
        .unwrap();
    assert_eq!(work(&book), (None, ReportHistoryWork::default()));
    let reader = Capability::embedded(principal, &["read"]).unwrap();
    let scoped = reader.clone().for_periods(&[&periods[0]]).unwrap();
    let restricted = book.read_scope(principal, &scoped).unwrap().unwrap();
    let (activity, served) = restricted
        .period_activity_served(&periods)
        .unwrap()
        .unwrap();
    assert_eq!(activity.unit_totals[&usd.0], (150_000, 150_000));
    assert!(matches!(served, Served::Literal(_)));
    assert_eq!(work(&book), (None, ReportHistoryWork::default()));

    let selected = book_head(&book);
    let whole = book.read_scope(principal, &reader).unwrap().unwrap();
    let (stock, served) = whole.trial_balance_served(&periods).unwrap().unwrap();
    assert!(matches!(served, Served::Maintained(_)));
    assert_eq!(stock.unit_totals[&usd.0], (150_000, 150_000));
    let (at, cold) = work(&book);
    assert_eq!(at, Some(selected));
    assert_eq!((cold.metadata_scans, cold.population_scans), (1, 1));
    assert_eq!(
        whole.period_activity_served(&periods).unwrap().unwrap().0,
        activity
    );
    assert_eq!(work(&book), (Some(selected), ReportHistoryWork::default()));

    // Scoped success and scoped refusal both leave the whole-book memo alone.
    assert_eq!(
        restricted
            .period_activity_served(&periods)
            .unwrap()
            .unwrap()
            .0,
        activity
    );
    assert!(restricted.trial_balance_served(&periods).unwrap().is_err());
    assert!(
        restricted
            .period_activity_served(&["FY2026-P04".into()])
            .unwrap()
            .is_err()
    );
    assert_eq!(work(&book), (Some(selected), ReportHistoryWork::default()));
    assert_eq!(book_head(&book), selected);
}

#[test]
fn resident_report_memo_contention_keeps_the_exact_nonblocking_read() {
    let (mut book, _, _, _) = certified_fixture();
    let principal = VId(1);
    let periods = vec!["FY2026-P03".to_string()];
    book.advance_registers(principal, &maintenance_capability(principal), &periods[0])
        .unwrap()
        .unwrap();
    let reader = Capability::embedded(principal, &["read"]).unwrap();
    let scope = book.read_scope(principal, &reader).unwrap().unwrap();
    let expected = scope.trial_balance_served(&periods).unwrap().unwrap();
    let held = with_store!(&book.store, core => core.report_history.lock().unwrap());
    assert_eq!(
        scope.trial_balance_served(&periods).unwrap().unwrap(),
        expected
    );
    let activity = scope.period_activity_served(&periods).unwrap().unwrap();
    assert_eq!(activity.0.unit_totals, expected.0.unit_totals);
    drop(held);
    assert_eq!(
        scope.trial_balance_served(&periods).unwrap().unwrap(),
        expected
    );
    assert_eq!(work(&book).1, ReportHistoryWork::default());
}

#[test]
fn civil_date_convenience_reads_reuse_history_and_keep_exact_frontiers() {
    let (mut book, usd, day, _) = certified_fixture();
    let principal = VId(1);
    let through = DateDay::from_ymd(2026, 3, 31).unwrap();
    book.advance_registers(principal, &maintenance_capability(principal), "FY2026-P03")
        .unwrap()
        .unwrap();
    let selected = book_head(&book);
    let purposes = book.purposes();
    let expected = with_store!(&book.store, core => core.query(&purposes, |db, context| {
        Ok(fa_registers::balance_as_of(db, context, through, Some(selected))?)
    }))
    .unwrap();
    let reader = Capability::embedded(principal, &["read"]).unwrap();
    assert_eq!(
        book.balance_as_of(&reader, through, None).unwrap().unwrap(),
        expected
    );
    let (at, cold) = work(&book);
    assert_eq!(at, Some(selected));
    assert_eq!((cold.metadata_scans, cold.population_scans), (1, 1));

    let scope = book.read_scope(principal, &reader).unwrap().unwrap();
    assert_eq!(
        scope.balance_as_of(through, None).unwrap().unwrap(),
        expected
    );
    assert_eq!(work(&book), (Some(selected), ReportHistoryWork::default()));

    // Both convenience routes remain exact without waiting for another
    // reader's optional memo, just like the explicit served API.
    let held = with_store!(&book.store, core => core.report_history.lock().unwrap());
    assert_eq!(
        book.balance_as_of(&reader, through, None).unwrap().unwrap(),
        expected
    );
    assert_eq!(
        scope.balance_as_of(through, None).unwrap().unwrap(),
        expected
    );
    drop(held);

    post_rent(
        &mut book,
        usd,
        principal,
        day,
        b"convenience-as-of-tail",
        150_000,
    )
    .unwrap()
    .unwrap();
    let head = book_head(&book);
    let current = book.balance_as_of(&reader, through, None).unwrap().unwrap();
    assert_eq!(current.known_at, head);
    assert_eq!(current.unit_totals[&usd.0], (300_000, 300_000));
    let (at, suffix) = work(&book);
    assert_eq!(at, Some(head));
    assert_eq!(
        (
            suffix.metadata_scans,
            suffix.population_scans,
            suffix.snapshot_rows
        ),
        (0, 0, 0)
    );
    assert_eq!(suffix.entries_decoded, 1);
    assert!(suffix.delta_rows > 0);

    assert_eq!(
        book.balance_as_of(&reader, through, Some(selected))
            .unwrap()
            .unwrap(),
        expected
    );
    assert_eq!(
        work(&book).0,
        Some(head),
        "historical reads do not evict the newer memo"
    );
    assert_eq!(book_head(&book), head, "reads never publish or repair");
}

#[test]
fn civil_date_convenience_caveats_precede_any_register_history_access() {
    let (mut book, usd, _, _) = certified_fixture();
    let principal = VId(1);
    let through = DateDay::from_ymd(2026, 3, 31).unwrap();
    book.advance_registers(principal, &maintenance_capability(principal), "FY2026-P03")
        .unwrap()
        .unwrap();
    let reader = Capability::embedded(principal, &["read"]).unwrap();
    let limited = reader.clone().effective_through(through);
    let restricted = book.read_scope(principal, &limited).unwrap().unwrap();
    let allowed = restricted.balance_as_of(through, None).unwrap().unwrap();
    assert_eq!(allowed.unit_totals[&usd.0], (150_000, 150_000));
    assert_eq!(work(&book), (None, ReportHistoryWork::default()));
    let refusal = restricted
        .balance_as_of(DateDay::from_ymd(2026, 4, 1).unwrap(), None)
        .unwrap()
        .unwrap_err();
    assert_eq!((refusal.code, refusal.exit), ("FA-REF-011", 7));
    assert_eq!(work(&book), (None, ReportHistoryWork::default()));

    // A later whole-book reader can populate the memo; the admitted narrow
    // convenience read must still leave even its work counters untouched.
    assert_eq!(
        book.balance_as_of(&reader, through, None).unwrap().unwrap(),
        allowed
    );
    let warmed = work(&book);
    assert_eq!(warmed.1.metadata_scans, 1);
    assert_eq!(
        restricted.balance_as_of(through, None).unwrap().unwrap(),
        allowed
    );
    assert_eq!(work(&book), warmed);
    let per_period = reader.for_periods(&["FY2026-P03"]).unwrap();
    assert!(
        book.read_scope(principal, &per_period)
            .unwrap()
            .unwrap()
            .balance_as_of(through, None)
            .unwrap()
            .is_err()
    );
    assert_eq!(work(&book), warmed);
}

/// The search for possible duplicates decodes an entry once and then puts it
/// aside unread. What it finds is what a book just opened finds (fa-r6ol).
#[test]
fn an_open_book_decodes_an_entry_once_for_the_duplicate_check() {
    let (mut book, usd, day, rent) = certified_fixture();
    let principal = VId(1);
    let reader = Capability::embedded(principal, &["read"]).unwrap();
    let source = fa_journal::Document {
        book_id: book.context().book_id,
        kind: 1,
        mime: "text/plain".into(),
        grade: 3,
        retrieved_by: principal,
        bytes: b"INVOICE (another tenant)".to_vec(),
    };
    let post = |book: &mut Book, cents: i128| {
        let key = format!("other-{cents}");
        post_rent_citing(
            book,
            usd,
            principal,
            day,
            key.as_bytes(),
            (cents, cents),
            &source,
        )
        .unwrap()
        .unwrap();
    };
    for cents in 1..=4 {
        post(&mut book, cents);
    }
    let (recorded, _) = book.read_entry(&reader, rent).unwrap().unwrap().unwrap();
    let mut again = recorded.proposal.clone();
    again.idempotency_key = b"rent-entered-again".to_vec();
    let mut unlike = again.clone();
    for leg in &mut unlike.legs {
        leg.amount = Amount::new(usd, 777);
    }
    // The entries found like `planned`, and how many were decoded to tell.
    let search = |book: &Book, planned: &EntryPayload| {
        let census = fa_journal::op_witness::begin();
        let similar = book.similar_members(&[planned], &reader, &[]);
        let decoded = census.finish().rows_hashed;
        let found: Vec<_> = similar.unwrap().unwrap();
        let nearest: Vec<_> = found.iter().filter_map(|found| found.nearest).collect();
        (nearest, decoded)
    };

    let (found, all) = search(&book, &again);
    assert_eq!(found, [rent]);
    assert!(
        all >= 5,
        "a book just opened decodes every entry near: {all}"
    );
    assert_eq!(search(&book, &unlike), (vec![], 0));
    // Only the entry that looks alike is read again, and compared exactly.
    assert_eq!(search(&book, &again), (vec![rent], 1));

    // An entry posted since is met once, a twin like any other.
    post(&mut book, 777);
    let (found, decoded) = search(&book, &unlike);
    assert_eq!((found.len(), decoded), (1, 1));
    assert_eq!(search(&book, &again), (vec![rent], 1));

    // While another search holds the memory, this one reads the book.
    let held = with_store!(&book.store, core => core.met_entries.lock().unwrap());
    assert_eq!(search(&book, &again), (vec![rent], all + 1));
    drop(held);

    // Whether the twin still stands is asked every time.
    let mut undo = recorded.proposal.clone();
    undo.class = EntryClass::REVERSAL;
    undo.idempotency_key = b"rent-reversed".to_vec();
    undo.description = book.seal_text("not our rent").unwrap();
    for leg in &mut undo.legs {
        leg.side = leg.side.flipped();
    }
    undo.unit_totals = EntryPayload::fold_unit_totals(&undo.legs).unwrap();
    undo.supersession = vec![fa_model::Supersession {
        target: fa_model::EntryRef {
            vid: rent,
            entry_digest: recorded.entry_digest,
        },
        kind: fa_model::SupersessionKind::Reverses,
        reason_code: 1,
    }];
    book.post(PostRequest {
        proposal: undo,
        approvals: Vec::new(),
        plan_certificate: None,
        capability: Capability::embedded(principal, &["read", "post"]).unwrap(),
    })
    .unwrap()
    .unwrap();
    assert!(search(&book, &again).0.is_empty());
}

/// How many more entries `read` decodes once three more are posted.
fn decodes_for_three_more_entries(read: impl Fn(&Book)) -> u64 {
    let (mut book, usd, day, _) = certified_fixture();
    let decoded = |book: &Book| {
        let census = fa_journal::op_witness::begin();
        read(book);
        census.finish().rows_hashed
    };
    let before = decoded(&book);
    for key in [b"further-1", b"further-2", b"further-3"] {
        post_rent(&mut book, usd, VId(1), day, key, 150_000)
            .unwrap()
            .unwrap();
    }
    decoded(&book) - before
}

/// The five parts of the check share one read (fa-1tod).
#[test]
fn verifying_projections_reads_the_journal_once() {
    let reader = Capability::embedded(VId(1), &["read"]).unwrap();
    let decoded = decodes_for_three_more_entries(|book| {
        let checked = book.verify_projections(&reader, None).unwrap().unwrap();
        assert!(checked.is_green(), "{:?}", checked.drift);
    });
    assert_eq!(decoded, 3);
}

/// `fa triage` asks for this number each time (fa-1tod). That imports are
/// still counted is `fa-cli`'s triage test.
#[test]
fn unmatched_bank_lines_decode_only_import_records() {
    let reader = Capability::embedded(VId(1), &["read"]).unwrap();
    let decoded = decodes_for_three_more_entries(|book| {
        let counted = book.unmatched_bank_lines(&reader).unwrap().unwrap();
        assert_eq!(counted, (0, None));
    });
    assert_eq!(decoded, 0);
}

/// Sharing one read hides no damage: each part that needs the entry still
/// says so in its own words, and the prefix before the damage stays green.
#[test]
fn every_part_of_the_projection_check_names_a_damaged_entry() {
    let (mut book, _, _, rent) = certified_fixture();
    let reader = Capability::embedded(VId(1), &["read"]).unwrap();
    let intact = book_head(&book);
    let mut damage = fgdb::WriteBatch::new(fa_model::symbols::relation::HAS_LEG);
    damage.set_vertex_property(
        rent,
        fa_model::symbols::property::FA_PAYLOAD,
        Some(fgdb_types::CanonicalScalar::bytes(b"not an entry".to_vec()).unwrap()),
    );
    let contexts = book.purposes();
    with_store!(&mut book.store, core => {
        book.runtime.block_on(core.db.write(&contexts.commit(), damage))
    })
    .unwrap();

    let found = book.verify_projections(&reader, None).unwrap().unwrap();
    for said in [
        format!("entry {:032x}: cannot verify projections without", rent.0),
        format!("entry {:032x}: cannot verify external feed", rent.0),
        "statement definitions: ".to_owned(),
        "cash-flow policies: ".to_owned(),
    ] {
        let lines = found.drift.iter().filter(|line| line.starts_with(&said));
        assert_eq!(lines.count(), 1, "{said}: {:?}", found.drift);
    }
    let before = book.verify_projections(&reader, Some(intact));
    assert!(before.unwrap().unwrap().is_green());
}

fn open_item_work(
    book: &Book,
) -> (
    Option<CommitSeq>,
    fa_registers::open_items::OpenItemReadWork,
) {
    with_store!(&book.store, core => {
        let memo = core.open_item_history.lock().unwrap();
        (memo.known_at(), memo.read_work())
    })
}

#[test]
fn resident_open_item_facade_preserves_admission_and_does_not_wait_for_its_memo() {
    let (book, _, _, _) = certified_fixture();
    let principal = VId(1);
    let reader = Capability::embedded(principal, &["read"]).unwrap();
    let scoped = reader.clone().for_periods(&["FY2026-P03"]).unwrap();
    let selection = ReportSelection::OpenItems { account: None };
    assert!(
        book.read_scope(principal, &scoped)
            .unwrap()
            .unwrap()
            .admit_report(&selection, None)
            .unwrap()
            .is_err()
    );
    assert_eq!(
        open_item_work(&book).0,
        None,
        "refused scoped reads cannot populate a whole-book memo"
    );

    let at = book
        .read_scope(principal, &reader)
        .unwrap()
        .unwrap()
        .admit_report(&selection, None)
        .unwrap()
        .unwrap();
    let expected = book
        .open_items_report(&reader, None, Some(at))
        .unwrap()
        .unwrap();
    assert_eq!(open_item_work(&book).0, Some(at));
    assert_eq!(open_item_work(&book).1.snapshot_reads, 1);
    assert_eq!(
        book.open_items(&reader, None, Some(at)).unwrap().unwrap(),
        expected.items
    );
    assert_eq!(open_item_work(&book).1.snapshot_reads, 0);
    assert_eq!(open_item_work(&book).1.entries_decoded, 0);

    let held = with_store!(&book.store, core => core.open_item_history.lock().unwrap());
    assert_eq!(
        book.open_items_report(&reader, None, Some(at))
            .unwrap()
            .unwrap(),
        expected
    );
    assert_eq!(
        book.open_items(&reader, None, Some(at)).unwrap().unwrap(),
        expected.items
    );
    drop(held);
    assert_eq!(
        book.open_items_report(&reader, None, Some(at))
            .unwrap()
            .unwrap(),
        expected
    );
    assert_eq!(open_item_work(&book).1.snapshot_reads, 0);
    assert_eq!(book_head(&book), at);
}

#[test]
fn resident_effective_open_item_facade_shares_aging_and_keeps_nonblocking_fallback() {
    let (book, _, _, _) = certified_fixture();
    let through = DateDay::from_ymd(2026, 3, 31).unwrap();
    let at = book_head(&book);
    let buckets = crate::AgingBuckets::thirty_day();
    let read_cap = Capability::embedded(VId(1), &["read"]).unwrap();
    let snapshot = book
        .open_items_as_of(&read_cap, None, through, Some(at))
        .unwrap()
        .unwrap();
    assert_eq!(open_item_work(&book).0, Some(at));
    assert_eq!(open_item_work(&book).1.snapshot_reads, 1);
    let literal = with_store!(&book.store, core => {
        fa_registers::open_items::aging::effective_date_aging(
            &core.db,
            core.context(),
            None,
            through,
            Some(at),
            &buckets,
        ).unwrap()
    });
    let aged = book
        .effective_date_aging(&read_cap, None, through, Some(at), &buckets)
        .unwrap()
        .unwrap();
    assert_eq!(aged, literal);
    assert_eq!(open_item_work(&book).1.snapshot_reads, 0);
    assert_eq!(open_item_work(&book).1.entries_decoded, 0);

    // A resident optimization may neither wait on another reader nor change
    // the observed amounts when its disposable memo is unavailable.
    let held = with_store!(&book.store, core => core.open_item_history.lock().unwrap());
    assert_eq!(
        book.open_items_as_of(&read_cap, None, through, Some(at))
            .unwrap()
            .unwrap(),
        snapshot
    );
    assert_eq!(
        book.effective_date_aging(&read_cap, None, through, Some(at), &buckets)
            .unwrap()
            .unwrap(),
        aged
    );
    drop(held);
    assert_eq!(
        book.effective_date_aging(&read_cap, None, through, Some(at), &buckets)
            .unwrap()
            .unwrap(),
        aged
    );
    assert_eq!(open_item_work(&book).1.snapshot_reads, 0);
    assert_eq!(book_head(&book), at);
}
