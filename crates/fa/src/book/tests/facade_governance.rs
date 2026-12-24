use super::*;

fn book_head(book: &Book) -> fgdb_types::CommitSeq {
    let cap = fa_policy::Capability::embedded(fgdb_types::VId(1), &["read"]).unwrap();
    book.head(&cap).unwrap().unwrap()
}

/// Plan §15.2 through the facade: the scratch book (its own runtime and
/// store) folds as the source does and verifies against its SeqMap; a
/// later checkpoint cannot invalidate a historical replay. A scenario
/// post lands in the scratch book only; a map with a pair removed is
/// FA-REF-135.
#[test]
fn a_scratch_replay_reproduces_the_book_and_scenario_posts_stay_in_it() {
    let producer = Capability::embedded(VId(1), &["read", "produce"]).unwrap();
    let book_id = Id128([0x5c; 16]);
    let (spec, usd) = spec(book_id);
    let mut book = Book::create_memory(
        BookKeys::for_development(0x5c),
        spec,
        Entropy::deterministic(0x5c),
    )
    .expect("create");
    let genesis = book_head(&book);
    let principal = VId(1);
    let day = DateDay::from_ymd(2026, 3, 15).unwrap();
    book.install_chart(
        &chart(usd),
        principal,
        day,
        b"chart",
        &fa_journal::Capability::embedded(principal, &["schema_change"]).unwrap(),
    )
    .expect("kernel")
    .expect("installs");
    let (_, periods) = book
        .create_periods(
            2026,
            VId(1),
            &Capability::embedded(VId(1), &["schema_change"]).unwrap(),
        )
        .expect("periods")
        .expect("admitted");
    let march = periods
        .iter()
        .find(|p| p.contains(day) && p.kind == PeriodKind::Normal)
        .unwrap()
        .code
        .clone();
    book.transition_period(
        &march,
        PeriodTransition::Open,
        principal,
        1,
        b"open",
        &Capability::embedded(principal, &["close"]).expect("close"),
    )
    .expect("kernel")
    .expect("opens");
    for key in [&b"rent-1"[..], b"rent-2"] {
        post_rent(&mut book, usd, principal, day, key, 150_000)
            .expect("kernel")
            .expect("admitted");
    }
    let historical_prefix = book_head(&book);
    // Maintained registers and source-bound report artifacts are not
    // accounting inputs to a scratch book.
    assert!(
        book.advance_registers(principal, &maintenance_capability(principal), &march)
            .expect("maintenance I/O")
            .expect("maintained")
            .wrote
    );
    let certificate = book
        .certify_trial_balance(&producer, crate::TrialBalanceSelection::AsOf(day), None)
        .unwrap()
        .unwrap()
        .certificate;
    let retained = book
        .retain_certificate(VId(1), &producer, &certificate)
        .unwrap()
        .unwrap();
    let checkpoint = book
        .checkpoint(
            principal,
            &Capability::embedded(principal, &["witness"]).unwrap(),
        )
        .unwrap()
        .unwrap();
    let source_head = book_head(&book);
    let root_vid = fa_journal::rows::book_root();
    let current_root = with_store!(&book.store, core => core.db.vertex(root_vid))
        .unwrap()
        .unwrap();
    assert_eq!(current_root.created_at, checkpoint.stored.recorded_at);
    assert!(current_root.created_at > historical_prefix);

    // The root's current version starts at the checkpoint, but its
    // original creating commit still admits this earlier monetary prefix.
    let replay_reader = Capability::embedded(principal, &["read"]).unwrap();
    let (historical, historical_map) = book
        .replay_into_scratch(
            &replay_reader,
            Some(historical_prefix),
            BookKeys::for_development(0x5e),
            Entropy::deterministic(0x5e),
        )
        .unwrap()
        .expect("checkpoint maintenance cannot move genesis");
    book.verify_replay(&replay_reader, &historical, &historical_map)
        .unwrap()
        .expect("the historical map still verifies after the checkpoint");
    assert_eq!(historical_map.source_prefix, historical_prefix);
    let first = historical_map.pairs.first().expect("the genesis pair");
    assert_eq!(first.source_seq, genesis);
    let genesis_marker = with_store!(&book.store, core => {
        core.db.delta_since(CommitSeq(0)).map(|mut history| {
            history
                .find(|batch| batch.commit_seq() == genesis)
                .expect("the authenticated genesis commit")
                .commit_marker_identity()
                .marker_oid
                .0
        })
    })
    .unwrap();
    assert_eq!(first.source_marker, genesis_marker);
    let original_root = with_store!(&book.store, core => core.db.vertex_at(root_vid, genesis))
        .unwrap()
        .unwrap();
    // The replayed root as of its own genesis: later replayed controls
    // may re-version the root (a row's created_at starts its current
    // version), so its birth is read from the creating commit.
    let replayed_genesis =
        with_store!(&historical.store, core => fa_journal::scratch::source_genesis(&core.db))
            .unwrap()
            .expect("the scratch book has a genesis");
    assert_eq!(replayed_genesis, first.scratch_seq);
    // The replayed root is the source root as of the replayed prefix: the
    // same birth, the same properties, and its current version created by
    // the scratch commit that replays the source version's commit.
    let source_root_at_prefix =
        with_store!(&book.store, core => core.db.vertex_at(root_vid, historical_prefix))
            .unwrap()
            .unwrap();
    let replayed_root = with_store!(&historical.store, core => core.db.vertex(root_vid))
        .unwrap()
        .unwrap();
    let mapped = historical_map
        .pairs
        .iter()
        .find(|pair| pair.source_seq == source_root_at_prefix.created_at)
        .expect("the root's version at the prefix is a replayed commit")
        .scratch_seq;
    assert_eq!(replayed_root.created_at, mapped);
    assert_eq!(replayed_root.birth_ordinal, original_root.birth_ordinal);
    assert_eq!(replayed_root.props, source_root_at_prefix.props);
    assert_eq!(
        historical
            .fold_period(&replay_reader, &march)
            .unwrap()
            .unwrap()
            .cells,
        book.fold_period(&replay_reader, &march)
            .unwrap()
            .unwrap()
            .cells
    );

    let before_genesis = book
        .replay_into_scratch(
            &replay_reader,
            Some(CommitSeq(0)),
            BookKeys::for_development(0x5c),
            Entropy::deterministic(0x5c),
        )
        .expect("kernel")
        .expect_err("a scratch Book requires its genesis");
    assert_eq!(
        (before_genesis.code, before_genesis.exit),
        (
            fa_journal::refusal::code::STRUCTURE,
            fa_journal::exit::USAGE
        )
    );
    assert_eq!(book_head(&book), source_head);

    let (mut scratch, map) = book
        .replay_into_scratch(
            &replay_reader,
            None,
            BookKeys::for_development(0x5d),
            Entropy::deterministic(0x5d),
        )
        .expect("kernel")
        .expect("replays");
    let verified = book
        .verify_replay(&replay_reader, &scratch, &map)
        .expect("kernel")
        .expect("verifies");
    assert_eq!(verified.pairs_checked, map.pairs.len());
    assert!(verified.entries_checked >= 2, "{verified:?}");
    assert_eq!(
        map.pairs, historical_map.pairs,
        "only maintenance followed the historical accounting prefix"
    );
    assert_eq!(
        map.translate(checkpoint.stored.recorded_at),
        historical_map.translate(historical_prefix),
        "a checkpoint translates to the preceding accounting commit"
    );
    assert!(
        !map.pairs
            .iter()
            .any(|pair| pair.source_seq == retained.recorded_at),
        "retaining a source-bound certificate is not a scratch accounting commit"
    );
    let read_cap = Capability::embedded(VId(1), &["read"]).unwrap();
    let refusal = scratch
        .read_certificate(&read_cap, &retained.digest)
        .unwrap()
        .unwrap_err();
    assert_eq!((refusal.code, refusal.exit), ("FA-REF-150", 8));
    assert_eq!(
        book.read_certificate(&read_cap, &retained.digest)
            .unwrap()
            .unwrap()
            .canonical_bytes()
            .unwrap(),
        certificate.canonical_bytes().unwrap(),
        "the source retains its original certificate"
    );
    assert_eq!(
        scratch
            .fold_period(&read_cap, &march)
            .unwrap()
            .unwrap()
            .cells,
        book.fold_period(&read_cap, &march).unwrap().unwrap().cells
    );
    let scratch_rows = scratch.purposes().query().with_restriction(|| {
            with_store!(&scratch.store, core => core.db.vertices_at(core.db.frontier().unwrap()))
        }).unwrap();
    assert!(
        scratch_rows.iter().all(|v| {
            !v.labels.contains(&fa_model::symbols::label::REGISTER_STATE)
                && !v
                    .labels
                    .contains(&fa_model::symbols::label::REGISTER_CHECKPOINT)
                && !v.labels.contains(&fa_model::symbols::label::CERTIFICATE)
        }),
        "no maintainer state, complete register checkpoint or source-bound certificate reaches the scratch book"
    );

    post_rent(&mut scratch, usd, principal, day, b"what-if", 150_000)
        .expect("kernel")
        .expect("a scenario post");
    assert_eq!(
        book_head(&book),
        source_head,
        "the source never sees a scenario"
    );
    assert_ne!(
        scratch
            .fold_period(&read_cap, &march)
            .unwrap()
            .unwrap()
            .cells,
        book.fold_period(&read_cap, &march).unwrap().unwrap().cells
    );
    // The map still describes the replayed prefix; a removed pair does not.
    assert!(
        book.verify_replay(&replay_reader, &scratch, &map)
            .unwrap()
            .is_ok()
    );
    let mut gap = map.clone();
    gap.pairs.remove(1);
    let refused = book
        .verify_replay(&replay_reader, &scratch, &gap)
        .unwrap()
        .unwrap_err();
    assert_eq!((refused.code, refused.exit), ("FA-REF-135", 8), "{refused}");
}

#[test]
fn memory_book_creates_installs_opens_posts_folds_and_refuses() {
    let book_id = Id128([3; 16]);
    let (spec, usd) = spec(book_id);
    let mut book = Book::create_memory(
        BookKeys::for_development(0x5a),
        spec,
        Entropy::deterministic(7),
    )
    .expect("create");
    let principal = VId(1);
    let day = DateDay::from_ymd(2026, 3, 15).unwrap();
    book.install_chart(
        &chart(usd),
        principal,
        day,
        b"chart",
        &fa_journal::Capability::embedded(principal, &["schema_change"]).unwrap(),
    )
    .expect("kernel")
    .expect("installs");
    let (_, periods) = book
        .create_periods(
            2026,
            VId(1),
            &Capability::embedded(VId(1), &["schema_change"]).unwrap(),
        )
        .expect("periods")
        .expect("admitted");
    let march = periods
        .iter()
        .find(|p| p.contains(day) && p.kind == PeriodKind::Normal)
        .unwrap()
        .code
        .clone();
    book.transition_period(
        &march,
        PeriodTransition::Open,
        principal,
        1,
        b"open",
        &Capability::embedded(principal, &["close"]).expect("close"),
    )
    .expect("kernel")
    .expect("opens");
    assert_eq!(
        book.periods(&Capability::embedded(principal, &["read"]).unwrap())
            .unwrap()
            .unwrap()
            .iter()
            .filter(|p| p.state == fa_time::PeriodState::Open)
            .count(),
        1
    );

    let posted = post_rent(&mut book, usd, principal, day, b"rent-2026-03", 150_000)
        .expect("kernel")
        .expect("admitted");
    let (entry, seq) = book
        .read_entry(
            &Capability::embedded(principal, &["read"]).unwrap(),
            posted.entry_ref().vid,
        )
        .unwrap()
        .unwrap()
        .expect("row");
    assert_eq!(entry.entry_digest, posted.entry_ref().entry_digest);
    assert_eq!(seq, posted.recorded_at());
    assert_eq!(
        entry
            .proposal
            .description
            .open(&book.context().seal_key, 1024)
            .unwrap(),
        "March rent"
    );

    let refusal = post_rent(&mut book, usd, principal, day, b"rent-bad", 149_999)
        .expect("kernel")
        .unwrap_err();
    assert_eq!(
        (refusal.code, refusal.exit),
        ("FA-REF-001", fa_journal::exit::REFUSAL)
    );

    let (fold, _) = book
        .materialize_registers(principal, &maintenance_capability(principal), &march)
        .unwrap()
        .unwrap();
    assert_eq!(fold.entries, 1);
    let reader = Capability::embedded(principal, &["read"]).unwrap();
    assert!(
        book.verify_registers(&reader, &march)
            .unwrap()
            .unwrap()
            .is_green()
    );
    let tb = book.trial_balance(&reader, &[march]).unwrap().unwrap();
    assert!(tb.is_balanced());
    assert_eq!(
        book.accounts(&reader)
            .unwrap()
            .unwrap()
            .iter()
            .map(|a| a.code.as_str())
            .collect::<Vec<_>>(),
        vec!["1000", "6000"]
    );
}

#[test]
fn attestations_through_the_facade_promote_an_upload_and_stand_in_for_a_document() {
    let book_id = Id128([0x47; 16]);
    let (spec, usd) = spec(book_id);
    let mut book = Book::create_memory(
        BookKeys::for_development(0x47),
        spec,
        Entropy::deterministic(0x47),
    )
    .expect("create");
    let (preparer, reviewer) = (VId(1), VId(2));
    let day = DateDay::from_ymd(2026, 3, 15).unwrap();
    book.install_chart(
        &chart(usd),
        preparer,
        day,
        b"chart",
        &fa_journal::Capability::embedded(preparer, &["schema_change"]).unwrap(),
    )
    .expect("kernel")
    .expect("installs");
    let (_, periods) = book
        .create_periods(
            2026,
            VId(1),
            &Capability::embedded(VId(1), &["schema_change"]).unwrap(),
        )
        .expect("periods")
        .expect("admitted");
    let march = periods
        .iter()
        .find(|p| p.contains(day) && p.kind == PeriodKind::Normal)
        .unwrap()
        .code
        .clone();
    book.transition_period(
        &march,
        PeriodTransition::Open,
        preparer,
        1,
        b"open",
        &Capability::embedded(preparer, &["close"]).expect("close"),
    )
    .expect("kernel")
    .expect("opens");
    let upload = fa_journal::Document {
        book_id,
        kind: 1,
        mime: "text/plain".into(),
        grade: 4,
        retrieved_by: preparer,
        bytes: b"INVOICE (an agent's upload, facade fixture)".to_vec(),
    };
    book.add_document(&upload)
        .expect("kernel")
        .expect("admitted");
    let rent = |book: &Book, key: &[u8], evidence: Vec<fa_model::EvidenceRef>| {
        let legs = vec![
            LegPayload::simple(
                Side::Debit,
                account_vid(book_id, "6000"),
                Amount::new(usd, 900),
            ),
            LegPayload::simple(
                Side::Credit,
                account_vid(book_id, "1000"),
                Amount::new(usd, 900),
            ),
        ];
        EntryPayload {
            schema_minor: 0,
            book_id,
            branch_id: Id128::TRUNK,
            class: EntryClass::ORIGINAL,
            effective_date: day,
            document_date: None,
            description: book.seal_text("rent").unwrap(),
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
            principal_ref: preparer,
            session_ref: None,
            evidence,
            supersession: Vec::new(),
            pending: None,
            external_ids: Vec::new(),
            extensions: Vec::new(),
            tags: Vec::new(),
        }
    };
    let request = |proposal: EntryPayload| PostRequest {
        proposal,
        approvals: Vec::new(),
        plan_certificate: None,
        capability: Capability::embedded(preparer, &["post"]).expect("post"),
    };
    let cites_upload = rent(&book, b"reviewed", vec![upload.evidence_ref(1)]);
    let refused = book
        .post(request(cites_upload.clone()))
        .unwrap()
        .unwrap_err();
    assert_eq!(refused.code, "FA-REF-086");
    let approver = Capability::embedded(reviewer, &["approve"]).expect("approve");
    let reviewed = book
        .record_review(&approver, &upload.oid(), Vec::new())
        .expect("kernel")
        .expect("recorded");
    assert!(!reviewed.already_recorded);
    assert!(book.post(request(cites_upload)).unwrap().is_ok());

    let undocumented = rent(&book, b"asserted", Vec::new());
    let poster = Capability::embedded(preparer, &["post"]).expect("post");
    let refused = book
        .record_manual_assertion(&poster, &undocumented, 999, "no invoice is issued")
        .expect("kernel")
        .unwrap_err();
    assert_eq!(refused.code, "FA-REF-112");
    book.record_manual_assertion(&poster, &undocumented, 1, "no invoice is issued")
        .expect("kernel")
        .expect("recorded");
    assert!(book.post(request(undocumented)).unwrap().is_ok());
}

pub(super) fn run_explain_balance_resolves_the_account_at_the_requested_sequence() {
    let book_id = Id128([4; 16]);
    let (spec, usd) = spec(book_id);
    let mut book = Book::create_memory(
        BookKeys::for_development(0x5b),
        spec,
        Entropy::deterministic(7),
    )
    .expect("create");
    let principal = VId(1);
    let day = DateDay::from_ymd(2026, 3, 15).unwrap();
    // Periods first: as known at `before_chart` no account exists.
    let (before_chart, periods) = book
        .create_periods(
            2026,
            VId(1),
            &Capability::embedded(VId(1), &["schema_change"]).unwrap(),
        )
        .expect("periods")
        .expect("admitted");
    let march = periods
        .iter()
        .find(|p| p.contains(day) && p.kind == PeriodKind::Normal)
        .unwrap()
        .code
        .clone();
    let installed = book
        .install_chart(
            &chart(usd),
            principal,
            day,
            b"chart",
            &fa_journal::Capability::embedded(principal, &["schema_change"]).unwrap(),
        )
        .expect("kernel")
        .expect("installs");
    book.transition_period(
        &march,
        PeriodTransition::Open,
        principal,
        1,
        b"open",
        &Capability::embedded(principal, &["close"]).expect("close"),
    )
    .expect("kernel")
    .expect("opens");
    post_rent(&mut book, usd, principal, day, b"rent", 150_000)
        .expect("kernel")
        .expect("admitted");
    let read_cap = Capability::embedded(VId(1), &["read"]).unwrap();
    let cash = account_vid(book_id, "1000");
    let refused = book
        .explain_balance(&read_cap, cash, &march, Some(before_chart))
        .unwrap_err();
    assert!(
        matches!(
            refused,
            BookError::Registers(fa_registers::RegisterError::Missing(_))
        ),
        "{refused}"
    );
    assert_eq!(refused.exit(), fa_journal::exit::REFUSAL);
    assert_eq!(
        refused.refusal().map(|r| r.code),
        Some(fa_journal::refusal::code::UNKNOWN_ACCOUNT)
    );
    let historical_items = book.open_items_report(&read_cap, Some(cash), Some(before_chart));
    assert!(matches!(
        historical_items,
        Err(BookError::Registers(fa_registers::RegisterError::Missing(
            _
        )))
    ));
    for selection in [
        crate::ReportSelection::ExplainBalance {
            account: cash,
            period: march.clone(),
        },
        crate::ReportSelection::OpenItems {
            account: Some(cash),
        },
    ] {
        assert!(matches!(
            book.certify_report(&read_cap, selection, Some(before_chart)),
            Err(BookError::Registers(fa_registers::RegisterError::Missing(
                _
            )))
        ));
    }
    let empty_items = book
        .open_items_report(&read_cap, Some(cash), Some(installed.recorded_at))
        .unwrap()
        .unwrap();
    assert_eq!(empty_items.accounts[&cash].name, "Cash");
    assert!(empty_items.items.is_empty());
    let then = book
        .explain_balance(&read_cap, cash, &march, Some(installed.recorded_at))
        .unwrap()
        .unwrap();
    assert_eq!(then.account_row.name, "Cash");
    assert!(then.contributions.is_empty() && then.cells.is_empty());
    let now = book
        .explain_balance(&read_cap, cash, &march, None)
        .unwrap()
        .unwrap();
    assert_eq!(now.contributions.len(), 1);
    assert_eq!(
        now.cells.iter().map(|c| c.credits).collect::<Vec<_>>(),
        vec![150_000]
    );
}

#[test]
fn a_document_past_the_inline_bound_lives_in_the_blob_store_and_every_read_verifies() {
    use std::io::{Read as _, Write as _};

    let dir = std::env::temp_dir().join(format!("fa-blobs-{}", std::process::id()));
    let keys = BookKeys::generate(&Entropy::deterministic(11)).unwrap();
    let (spec, _usd) = spec(Id128([0x48; 16]));
    let principal = VId(3);
    let document = |bytes: Vec<u8>| fa_journal::Document {
        book_id: spec.book_id,
        kind: 1,
        mime: "application/octet-stream".into(),
        grade: 3,
        retrieved_by: principal,
        bytes,
    };
    let big = document(vec![b'q'; 16 * 1024 * 1024 + 1]);
    let small = document(b"INVOICE (stays inline)".to_vec());
    let (oid, locator) = {
        let mut book =
            Book::create_dir(&dir, keys.clone(), spec.clone(), Entropy::deterministic(11))
                .expect("create_dir");
        let added = book.add_document(&big).expect("kernel").expect("admitted");
        let record = storage_record(&book, &added.oid);
        let locator = match record.storage {
            fa_journal::Storage::External { store, locator } => Some((store, locator)),
            fa_journal::Storage::Inline(_) => None,
        };
        let (store, locator) = locator.expect("routed to the blob store");
        assert_eq!(store, BOOK_BLOB_STORE);
        assert!(
            dir.join("blobs")
                .join(&locator[..2])
                .join(&locator)
                .exists()
        );
        let inline = book
            .add_document(&small)
            .expect("kernel")
            .expect("admitted");
        assert!(matches!(
            storage_record(&book, &inline.oid).storage,
            fa_journal::Storage::Inline(_)
        ));
        (added.oid, locator)
    };
    // Reopened, the document reads back byte-identically.
    let mut book = Book::open_dir(&dir, keys, Entropy::deterministic(12)).expect("open_dir");
    let reader = Capability::embedded(principal, &["read", "privileged"]).unwrap();
    assert_eq!(
        book.read_document_for(&reader, &oid).unwrap().unwrap(),
        fa_journal::DocumentRead::Full(big.clone())
    );
    // A byte changed on disk: refused (exit 8), never the changed bytes.
    let path = dir.join("blobs").join(&locator[..2]).join(&locator);
    // Corrupt only the first byte. A missing or shortened blob must not
    // satisfy the test for a same-length content mismatch.
    std::fs::OpenOptions::new()
        .write(true)
        .open(&path)
        .unwrap()
        .write_all(b"Q")
        .unwrap();
    {
        let mut blob = std::fs::File::open(&path).unwrap();
        assert_eq!(blob.metadata().unwrap().len(), 16 * 1024 * 1024 + 1);
        let mut prefix = [0; 2];
        blob.read_exact(&mut prefix).unwrap();
        assert_eq!(&prefix, b"Qq");
    }
    let r = book.read_document_for(&reader, &oid).unwrap().unwrap_err();
    assert_eq!((r.code, r.exit), ("FA-REF-085", 8), "{r}");
    // The blob moved away: refused (exit 5), never a silent null.
    std::fs::rename(&path, path.with_extension("moved")).unwrap();
    let r = book.read_document_for(&reader, &oid).unwrap().unwrap_err();
    assert_eq!((r.code, r.exit), ("FA-REF-116", 5), "{r}");
}

#[test]
fn a_legal_hold_through_the_facade_lifts_only_with_a_second_humans_approval() {
    let book_id = Id128([0x48; 16]);
    let (spec, _) = spec(book_id);
    let mut book = Book::create_memory(
        BookKeys::for_development(0x48),
        spec,
        Entropy::deterministic(0x48),
    )
    .expect("create");
    let (counsel, approver) = (VId(1), VId(2));
    let day = DateDay::from_ymd(2026, 3, 20).unwrap();
    let doc = |bytes: &[u8]| fa_journal::Document {
        book_id,
        kind: 1,
        mime: "text/plain".into(),
        grade: 3,
        retrieved_by: counsel,
        bytes: bytes.to_vec(),
    };
    let order = book
        .add_document(&doc(b"PRESERVATION ORDER (facade fixture)"))
        .expect("kernel")
        .expect("admitted");
    let ledger = book
        .add_document(&doc(b"GENERAL LEDGER EXPORT (facade fixture)"))
        .expect("kernel")
        .expect("admitted");
    let holder = Capability::embedded(counsel, &["hold"]).expect("hold");
    let placed = book
        .place_legal_hold(
            &holder,
            fa_journal::HoldReach::Subjects(vec![ledger.vid]),
            &order.oid,
            b"hold",
            day,
            "litigation hold",
        )
        .expect("kernel")
        .expect("placed");
    let reader = Capability::embedded(counsel, &["read"]).expect("read");
    assert_eq!(
        book.legal_holds_on(&reader, ledger.vid).unwrap().unwrap(),
        vec![placed.hold]
    );
    let plan = book
        .plan_legal_hold_release(&holder, placed.hold, counsel, day, b"release")
        .expect("kernel")
        .expect("planned");
    let digest = book.legal_hold_release_digest(&plan).unwrap();
    let r = book
        .release_legal_hold(&plan, &holder, &[])
        .expect("kernel")
        .unwrap_err();
    assert_eq!(r.code, "FA-REF-012", "{r}");
    let approval = book
        .approve_with_key(
            Capability::embedded(approver, &["approve"]).expect("approve"),
            digest,
        )
        .expect("kernel")
        .expect("approved")
        .approval();
    let released = book
        .release_legal_hold(&plan, &holder, &[approval])
        .expect("kernel")
        .expect("released");
    assert_eq!(
        book.legal_holds_on(&reader, ledger.vid).unwrap().unwrap(),
        Vec::<VId>::new()
    );
    assert_eq!(
        book.legal_hold(&reader, placed.hold)
            .unwrap()
            .unwrap()
            .expect("a hold")
            .released,
        Some((released.release, released.recorded_at))
    );
}

/// The receiver's fork (plan §15.6, fa-k07b): refused before anything is
/// written unless the capability holds receivership, hold and post; then a
/// book-scope hold through the appointment and the `receivership` scenario
/// forked there on the order. Repeating it is its recorded outcome, and a
/// book has one receivership.
#[test]
fn the_receivership_fork_needs_its_authority_and_is_one_per_book() {
    let book_id = Id128([0x4a; 16]);
    let (spec, _) = spec(book_id);
    let mut book = Book::create_memory(
        BookKeys::for_development(0x4a),
        spec,
        Entropy::deterministic(0x4a),
    )
    .expect("create");
    let receiver = VId(1);
    let day = DateDay::from_ymd(2026, 3, 20).unwrap();
    let doc = |bytes: &[u8]| fa_journal::Document {
        book_id,
        kind: 1,
        mime: "text/plain".into(),
        grade: 3,
        retrieved_by: receiver,
        bytes: bytes.to_vec(),
    };
    let ledger = book
        .add_document(&doc(b"GENERAL LEDGER EXPORT (pre-appointment)"))
        .expect("kernel")
        .expect("admitted");
    let order = book
        .add_document(&doc(b"ORDER APPOINTING RECEIVER (facade fixture)"))
        .expect("kernel")
        .expect("admitted");
    let appointment = book_head(&book);

    for (what, ops) in [
        ("without receivership", &["hold", "post"][..]),
        ("without hold", &["receivership", "post"][..]),
        ("without post", &["receivership", "hold"][..]),
    ] {
        let cap = Capability::embedded(receiver, ops).expect("capability");
        let r = book
            .fork_receivership(cap, order.oid, None, day, "receivership")
            .expect("kernel")
            .unwrap_err();
        assert_eq!((r.code, r.exit), ("FA-REF-011", 7), "{what}: {r}");
        assert_eq!(book_head(&book), appointment, "{what}: nothing written");
    }

    let cap = Capability::embedded(receiver, &["receivership", "hold", "post"]).expect("receiver");
    let forked = book
        .fork_receivership(cap.clone(), order.oid, None, day, "receivership")
        .expect("kernel")
        .expect("forked");
    assert_eq!(forked.appointment, appointment);
    assert_eq!(forked.hold.through, Some(appointment));
    assert!(!forked.hold.already_recorded && !forked.branch.already_recorded);
    let reader = Capability::embedded(receiver, &["read"]).expect("read");
    assert_eq!(
        book.legal_holds_on(&reader, ledger.vid).unwrap().unwrap(),
        vec![forked.hold.hold],
        "the pre-appointment document is held"
    );
    let post_only = Capability::embedded(receiver, &["post"]).expect("post");
    assert_eq!(
        book.scenario(&post_only, fa_journal::RECEIVERSHIP)
            .unwrap()
            .unwrap_err()
            .code,
        fa_journal::refusal::code::CAPABILITY,
        "scenario read requires read authority"
    );
    let branch = book
        .scenario(&reader, fa_journal::RECEIVERSHIP)
        .unwrap()
        .unwrap()
        .expect("the receivership branch");
    assert_eq!(branch.body.fork_at, appointment);
    assert_eq!(branch.assumptions, vec![order.oid]);

    // The same fork again, without --at or naming the appointment, is the
    // recorded outcome; another appointment is refused.
    for at in [None, Some(appointment)] {
        let again = book
            .fork_receivership(cap.clone(), order.oid, at, day, "receivership")
            .expect("kernel")
            .expect("recorded");
        assert!(again.hold.already_recorded && again.branch.already_recorded);
        assert_eq!(
            (again.appointment, again.hold.hold),
            (appointment, forked.hold.hold)
        );
    }
    let head = book_head(&book);
    let r = book
        .fork_receivership(
            cap,
            order.oid,
            Some(CommitSeq(appointment.0 - 1)),
            day,
            "receivership",
        )
        .expect("kernel")
        .unwrap_err();
    assert_eq!((r.code, r.exit), ("FA-REF-032", 6), "{r}");
    assert_eq!(book_head(&book), head, "nothing written");
}

/// A fork the `receivership` scenario's Open would refuse (another
/// principal already opened that name) is refused before the hold is
/// written: nothing is left behind.
#[test]
fn a_refused_receivership_fork_writes_no_hold() {
    let book_id = Id128([0x4b; 16]);
    let (spec, _) = spec(book_id);
    let mut book = Book::create_memory(
        BookKeys::for_development(0x4b),
        spec,
        Entropy::deterministic(0x4b),
    )
    .expect("create");
    let receiver = VId(1);
    let day = DateDay::from_ymd(2026, 3, 20).unwrap();
    let doc = |bytes: &[u8]| fa_journal::Document {
        book_id,
        kind: 1,
        mime: "text/plain".into(),
        grade: 3,
        retrieved_by: receiver,
        bytes: bytes.to_vec(),
    };
    let ledger = book
        .add_document(&doc(b"GENERAL LEDGER EXPORT (pre-appointment)"))
        .expect("kernel")
        .expect("admitted");
    let order = book
        .add_document(&doc(b"ORDER APPOINTING RECEIVER (refused fork)"))
        .expect("kernel")
        .expect("admitted");
    let other = Capability::embedded(VId(9), &["post"]).expect("post");
    book.open_scenario(
        other,
        fa_journal::RECEIVERSHIP,
        fa_journal::ScenarioFork::default(),
        day,
        "a scenario that took the name",
    )
    .expect("kernel")
    .expect("opened");
    let head = book_head(&book);
    let cap = Capability::embedded(receiver, &["receivership", "hold", "post"]).expect("receiver");
    let r = book
        .fork_receivership(cap, order.oid, None, day, "receivership")
        .expect("kernel")
        .unwrap_err();
    assert_eq!((r.code, r.exit), ("FA-REF-032", 6), "{r}");
    assert_eq!(book_head(&book), head, "nothing written");
    let reader = Capability::embedded(receiver, &["read"]).expect("read");
    assert!(
        book.legal_holds_on(&reader, ledger.vid)
            .unwrap()
            .unwrap()
            .is_empty(),
        "no hold"
    );
}

pub(super) fn run_a_bank_statement_through_the_facade_reads_redacted_until_privileged() {
    let book_id = Id128([0x49; 16]);
    let (spec, _) = spec(book_id);
    let mut book = Book::create_memory(
        BookKeys::for_development(0x49),
        spec,
        Entropy::deterministic(0x49),
    )
    .expect("create");
    let statement = fa_journal::Document {
        book_id,
        kind: 5,
        mime: "text/plain".into(),
        grade: 3,
        retrieved_by: VId(1),
        bytes: b"ACCOUNT 0012-3456-7890 (facade fixture)
"
        .repeat(200),
    };
    let added = book
        .add_document(&statement)
        .expect("kernel")
        .expect("admitted");
    let reader = Capability::embedded(VId(2), &["read"]).expect("read");
    let counsel = Capability::embedded(VId(1), &["read", "privileged"]).expect("privileged");
    assert_eq!(
        book.document_commitment(&added.oid).unwrap(),
        Some(statement.doc_commit())
    );
    assert_eq!(book.document_commitment(&Oid([0xee; 32])).unwrap(), None);
    let r = book
        .read_document_for(&reader, &added.oid)
        .expect("kernel")
        .unwrap_err();
    assert_eq!(r.code, "FA-REF-142", "{r}");
    book.derive_redacted_view(&counsel, &added.oid)
        .expect("kernel")
        .expect("derived");
    let read = book
        .read_document_for(&reader, &added.oid)
        .expect("kernel")
        .expect("a view");
    assert!(
        matches!(&read, fa_journal::DocumentRead::Redacted(v) if v.verify().is_ok()),
        "{read:?}"
    );
    assert_eq!(
        book.read_document_for(&counsel, &added.oid)
            .expect("kernel")
            .expect("the bytes"),
        fa_journal::DocumentRead::Full(statement)
    );
}

/// A bundle reads each cited document as the producing capability may
/// see it (plan §9.6, doctrine 8). A bank statement is governed by
/// redaction contract 1. Before its view is derived, a reader without
/// `privileged` produces nothing over it (142), and `produce` without
/// `read` is refused at the document (011). With the view, the reader's
/// stub-only bundle is byte for byte the privileged holder's (the view
/// proves the kind, length and chunk root the bytes give) and carries
/// none of the bytes, while inlining is refused (128). The privileged
/// holder inlines the bytes, and both bundles verify. Once revoked, the
/// reader is refused before the journal is read (023).
#[test]
fn a_bundle_inlines_a_governed_document_only_for_a_capability_that_reveals_it() {
    let book_id = Id128([0x4a; 16]);
    let (spec, usd) = spec(book_id);
    let mut book = Book::create_memory(
        BookKeys::for_development(0x4a),
        spec,
        Entropy::deterministic(0x4a),
    )
    .expect("create");
    let (counsel, reader) = (VId(1), VId(2));
    let day = DateDay::from_ymd(2026, 3, 15).unwrap();
    book.install_chart(
        &chart(usd),
        counsel,
        day,
        b"chart",
        &fa_journal::Capability::embedded(counsel, &["schema_change"]).unwrap(),
    )
    .expect("kernel")
    .expect("installs");
    let (_, periods) = book
        .create_periods(
            2026,
            VId(1),
            &Capability::embedded(VId(1), &["schema_change"]).unwrap(),
        )
        .expect("periods")
        .expect("admitted");
    let march = periods
        .iter()
        .find(|p| p.contains(day) && p.kind == PeriodKind::Normal)
        .unwrap()
        .code
        .clone();
    book.transition_period(
        &march,
        PeriodTransition::Open,
        counsel,
        1,
        b"open",
        &Capability::embedded(counsel, &["close"]).expect("close"),
    )
    .expect("kernel")
    .expect("opens");
    let statement = fa_journal::Document {
        book_id,
        kind: 5,
        mime: "text/plain".into(),
        grade: 3,
        retrieved_by: counsel,
        bytes: b"ACCOUNT 0012-3456-7890 (bundle fixture)\n".repeat(200),
    };
    post_rent_citing(
        &mut book,
        usd,
        counsel,
        day,
        b"rent",
        (150_000, 150_000),
        &statement,
    )
    .expect("kernel")
    .expect("admitted");
    let witness = Capability::embedded(counsel, &["witness"]).expect("witness");
    book.checkpoint(counsel, &witness).unwrap().unwrap();

    let produce = |book: &mut Book, who: VId, cap: &Capability, inline_documents: bool| {
        let request = fa_notary::BundleRequest {
            scope: fa_notary::BundleScope::Prefix,
            balances: Vec::new(),
            inline_documents,
        };
        book.produce_bundle(who, cap, None, &request)
            .expect("kernel")
            .map(|produced| produced.expect("the latest state"))
    };
    let revealing =
        Capability::embedded(counsel, &["produce", "read", "privileged"]).expect("privileged");
    let viewing = Capability::embedded(reader, &["produce", "read"]).expect("read");
    for inline in [true, false] {
        let r = produce(&mut book, reader, &viewing, inline).unwrap_err();
        assert_eq!((r.code, r.exit), ("FA-REF-142", 3), "{r}");
    }
    let unread = Capability::embedded(reader, &["produce"]).expect("produce");
    let r = produce(&mut book, reader, &unread, false).unwrap_err();
    assert_eq!((r.code, r.exit), ("FA-REF-011", 7), "{r}");

    book.derive_redacted_view(&revealing, &statement.oid())
        .expect("kernel")
        .expect("derived");
    let r = produce(&mut book, reader, &viewing, true).unwrap_err();
    assert_eq!((r.code, r.exit), ("FA-REF-128", 3), "{r}");
    let stubbed = produce(&mut book, reader, &viewing, false).expect("a stub-only bundle");
    let by_counsel = produce(&mut book, counsel, &revealing, false).expect("the same bundle");
    assert_eq!(
        stubbed.bundle, by_counsel.bundle,
        "the view proves the stub the bytes give"
    );
    let inlined = produce(&mut book, counsel, &revealing, true).expect("an inline bundle");
    let holds = |bytes: &[u8]| bytes.windows(22).any(|w| w == b"ACCOUNT 0012-3456-7890");
    assert!(holds(&inlined.bundle.bytes), "the statement is inlined");
    assert!(
        !holds(&stubbed.bundle.bytes),
        "a stub carries none of its bytes"
    );
    let key = book.checkpoint_public_key();
    for produced in [&stubbed, &inlined] {
        let report =
            fa_verify::verify_bundle(&produced.bundle.bytes, &[key], Some(&produced.receipt))
                .unwrap();
        assert!(report.verified(), "{:#?}", report.checks);
    }

    let req = fa_journal::RevocationRequest {
        capability: Capability::embedded(counsel, &["issue_capability"]).unwrap(),
        revoked: viewing.commitment().unwrap(),
        effective_date: DateDay::from_ymd(2026, 1, 1).unwrap(),
        idempotency_key: b"revoke-viewing".to_vec(),
        description: fa_model::Erasable::seal(
            &"revoke".to_string(),
            None,
            &book.context().seal_key,
            [0x4a; 32],
            [0x4a; 24],
        ),
    };
    let purposes = book.purposes();
    let ctx = book.context().clone();
    with_store!(&mut book.store, core => book.runtime.block_on(async {
        fa_journal::revoke_capability(&mut core.db, &purposes, &ctx, req).await
    }))
    .unwrap()
    .expect("revoked");
    let r = produce(&mut book, reader, &viewing, false).unwrap_err();
    assert_eq!((r.code, r.exit), ("FA-REF-023", 7), "{r}");
}

#[test]
fn public_document_commitment_does_not_decode_bytes_or_trust_a_rebound_digest() {
    use fa_model::symbols::{property, relation};
    use fgdb::WriteBatch;
    use fgdb_types::CanonicalScalar;

    let book_id = Id128([0x4b; 16]);
    let (spec, _) = spec(book_id);
    let mut book = Book::create_memory(
        BookKeys::for_development(0x4b),
        spec,
        Entropy::deterministic(0x4b),
    )
    .unwrap();
    let document = fa_journal::Document {
        book_id,
        kind: 5,
        mime: "text/plain".into(),
        grade: 3,
        retrieved_by: VId(1),
        bytes: b"privileged inline bytes".to_vec(),
    };
    let added = book.add_document(&document).unwrap().unwrap();
    assert_eq!(
        book.document_commitment(&added.oid).unwrap(),
        Some(document.doc_commit())
    );
    let ctx = book.purposes();
    let vid = fa_journal::evidence::document_vid(&added.oid);
    let mut batch = WriteBatch::new(relation::DERIVED_FROM);
    batch.set_vertex_property(
        vid,
        property::FA_PAYLOAD,
        Some(CanonicalScalar::bytes(vec![0xff]).unwrap()),
    );
    with_store!(&mut book.store, core => book.runtime.block_on(core.db.write(&ctx.commit(), batch))).unwrap();
    // The public mirror lookup neither fetches nor decodes a private
    // payload. Its result is not a byte-verification certificate.
    assert_eq!(
        book.document_commitment(&added.oid).unwrap(),
        Some(document.doc_commit())
    );
    let counsel = Capability::embedded(VId(1), &["read", "privileged"]).unwrap();
    let refusal = book
        .read_document_for(&counsel, &added.oid)
        .unwrap()
        .unwrap_err();
    assert_eq!(refusal.code, "FA-REF-085");
    let mut batch = WriteBatch::new(relation::DERIVED_FROM);
    batch.set_vertex_property(
        vid,
        property::FA_DIGEST,
        Some(CanonicalScalar::bytes(vec![0; 32]).unwrap()),
    );
    with_store!(&mut book.store, core => book.runtime.block_on(core.db.write(&ctx.commit(), batch))).unwrap();
    assert!(matches!(
        book.document_commitment(&added.oid),
        Err(BookError::Kernel(KernelError::Corrupt(_)))
    ));
}

#[test]
fn directory_book_persists_across_reopen() {
    let producer = Capability::embedded(VId(1), &["read", "produce"]).unwrap();
    let dir = std::env::temp_dir().join(format!("fa-book-{}", std::process::id()));
    let keys = BookKeys::generate(&Entropy::deterministic(9)).unwrap();
    let book_id = Id128([5; 16]);
    let (spec, usd) = spec(book_id);
    let principal = VId(2);
    let day = DateDay::from_ymd(2026, 3, 15).unwrap();
    let march;
    let entry_ref;
    let certified_report;
    let retained_certificate;
    {
        let mut book =
            Book::create_dir(&dir, keys.clone(), spec.clone(), Entropy::deterministic(7))
                .expect("create_dir");
        book.install_chart(
            &chart(usd),
            principal,
            day,
            b"chart",
            &fa_journal::Capability::embedded(principal, &["schema_change"]).unwrap(),
        )
        .expect("kernel")
        .expect("installs");
        let (_, periods) = book
            .create_periods(
                2026,
                VId(1),
                &Capability::embedded(VId(1), &["schema_change"]).unwrap(),
            )
            .expect("periods")
            .expect("admitted");
        march = periods
            .iter()
            .find(|p| p.contains(day) && p.kind == PeriodKind::Normal)
            .unwrap()
            .code
            .clone();
        book.transition_period(
            &march,
            PeriodTransition::Open,
            principal,
            1,
            b"open",
            &Capability::embedded(principal, &["close"]).expect("close"),
        )
        .expect("kernel")
        .expect("opens");
        let empty = book
            .advance_registers(principal, &maintenance_capability(principal), &march)
            .expect("maintenance I/O")
            .expect("initialize maintainer");
        assert!(empty.fold.cells.is_empty());
        entry_ref = post_rent(&mut book, usd, principal, day, b"rent", 150_000)
            .expect("kernel")
            .expect("admitted")
            .entry_ref();
        certified_report = book
            .certify_trial_balance(&producer, crate::TrialBalanceSelection::AsOf(day), None)
            .unwrap()
            .unwrap();
        retained_certificate = book
            .retain_certificate(VId(1), &producer, &certified_report.certificate)
            .unwrap()
            .unwrap();
    }
    // A wrong key does not open the store.
    assert!(
        Book::open_dir(
            &dir,
            BookKeys::for_development(1),
            Entropy::deterministic(7)
        )
        .is_err()
    );
    let mut book = Book::open_dir(&dir, keys, Entropy::deterministic(8)).expect("open_dir");
    assert_eq!(book.context().book_id, book_id);
    assert_eq!(book.context().calendar, spec.calendar);
    let read_cap = Capability::embedded(VId(1), &["read"]).unwrap();
    let certificate = book
        .read_certificate(&read_cap, &retained_certificate.digest)
        .unwrap()
        .expect("the retained certificate survived reopen");
    assert_eq!(certificate, certified_report.certificate);
    assert_eq!(
        book.replay_trial_balance(
            &Capability::embedded(VId(1), &["read"]).unwrap(),
            &certificate,
        )
        .unwrap()
        .unwrap(),
        certified_report.report
    );
    assert_eq!(
        book.retain_certificate(VId(1), &producer, &certificate)
            .unwrap()
            .unwrap(),
        retained_certificate
    );
    assert_eq!(book_head(&book), retained_certificate.recorded_at);
    let (entry, _) = book
        .read_entry(&read_cap, entry_ref.vid)
        .unwrap()
        .unwrap()
        .expect("the entry survived reopen");
    assert_eq!(entry.entry_digest, entry_ref.entry_digest);
    let advanced = book
        .advance_registers(principal, &maintenance_capability(principal), &march)
        .expect("maintenance I/O")
        .expect("advance after reopen");
    assert_eq!(advanced.entries_decoded, 1);
    assert_eq!(
        advanced.fold,
        book.fold_period(&read_cap, &march).unwrap().unwrap()
    );
    let reader = Capability::embedded(principal, &["read"]).unwrap();
    assert!(
        book.verify_registers(&reader, &march)
            .unwrap()
            .unwrap()
            .is_green()
    );
    assert!(
        !book
            .advance_registers(principal, &maintenance_capability(principal), &march)
            .unwrap()
            .unwrap()
            .wrote
    );
    let rebuilt = book
        .rebuild_registers(principal, &maintenance_capability(principal), &march)
        .expect("maintenance I/O")
        .expect("rebuild through facade");
    assert_eq!(rebuilt.fold, advanced.fold);
    assert!(
        book.verify_registers(&reader, &march)
            .unwrap()
            .unwrap()
            .is_green()
    );
    // The journal is still open for business, and the same key is still recorded.
    let again = post_rent(&mut book, usd, principal, day, b"rent", 150_000)
        .expect("kernel")
        .expect("recorded");
    assert!(matches!(again, Posted::AlreadyRecorded { .. }));
    assert!(
        book.trial_balance(
            &Capability::embedded(principal, &["read"]).unwrap(),
            &[march],
        )
        .unwrap()
        .unwrap()
        .is_balanced()
    );
}

/// VFS calls in order: the operation and every path argument it was given.
type Calls = Vec<(&'static str, Vec<PathBuf>)>;

/// Real `UnixVfs` I/O with every path argument recorded in call order and
/// no result special-cased (fa-40l (B), JadePeak 4047, CobaltGull 4048).
#[derive(Clone)]
struct RecordingVfs {
    inner: UnixVfs,
    calls: std::sync::Arc<std::sync::Mutex<Calls>>,
}

impl RecordingVfs {
    fn new() -> Self {
        Self {
            inner: UnixVfs::new(),
            calls: std::sync::Arc::default(),
        }
    }

    fn note(&self, op: &'static str, paths: &[&Path]) {
        self.calls
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push((op, paths.iter().map(|p| p.to_path_buf()).collect()));
    }

    /// Every call recorded since the last take, in order.
    fn take(&self) -> Calls {
        std::mem::take(&mut *self.calls.lock().expect("recorder lock"))
    }
}

impl Vfs for RecordingVfs {
    type File = <UnixVfs as Vfs>::File;

    fn open(
        &self,
        path: &Path,
        opts: &OpenOptions,
    ) -> impl std::future::Future<Output = std::io::Result<Self::File>> + Send {
        self.note("open", &[path]);
        self.inner.open(path, opts)
    }

    fn metadata(
        &self,
        path: &Path,
    ) -> impl std::future::Future<Output = std::io::Result<asupersync::fs::Metadata>> + Send {
        self.note("metadata", &[path]);
        self.inner.metadata(path)
    }

    fn symlink_metadata(
        &self,
        path: &Path,
    ) -> impl std::future::Future<Output = std::io::Result<asupersync::fs::Metadata>> + Send {
        self.note("symlink_metadata", &[path]);
        self.inner.symlink_metadata(path)
    }

    fn set_permissions(
        &self,
        path: &Path,
        perm: asupersync::fs::Permissions,
    ) -> impl std::future::Future<Output = std::io::Result<()>> + Send {
        self.note("set_permissions", &[path]);
        self.inner.set_permissions(path, perm)
    }

    fn create_dir(
        &self,
        path: &Path,
    ) -> impl std::future::Future<Output = std::io::Result<()>> + Send {
        self.note("create_dir", &[path]);
        self.inner.create_dir(path)
    }

    fn create_dir_all(
        &self,
        path: &Path,
    ) -> impl std::future::Future<Output = std::io::Result<()>> + Send {
        self.note("create_dir_all", &[path]);
        self.inner.create_dir_all(path)
    }

    fn remove_dir(
        &self,
        path: &Path,
    ) -> impl std::future::Future<Output = std::io::Result<()>> + Send {
        self.note("remove_dir", &[path]);
        self.inner.remove_dir(path)
    }

    fn remove_dir_all(
        &self,
        path: &Path,
    ) -> impl std::future::Future<Output = std::io::Result<()>> + Send {
        self.note("remove_dir_all", &[path]);
        self.inner.remove_dir_all(path)
    }

    fn read_dir(
        &self,
        path: &Path,
    ) -> impl std::future::Future<Output = std::io::Result<asupersync::fs::ReadDir>> + Send {
        self.note("read_dir", &[path]);
        self.inner.read_dir(path)
    }

    fn remove_file(
        &self,
        path: &Path,
    ) -> impl std::future::Future<Output = std::io::Result<()>> + Send {
        self.note("remove_file", &[path]);
        self.inner.remove_file(path)
    }

    fn rename(
        &self,
        from: &Path,
        to: &Path,
    ) -> impl std::future::Future<Output = std::io::Result<()>> + Send {
        self.note("rename", &[from, to]);
        self.inner.rename(from, to)
    }

    fn copy(
        &self,
        src: &Path,
        dst: &Path,
    ) -> impl std::future::Future<Output = std::io::Result<u64>> + Send {
        self.note("copy", &[src, dst]);
        self.inner.copy(src, dst)
    }

    fn hard_link(
        &self,
        original: &Path,
        link: &Path,
    ) -> impl std::future::Future<Output = std::io::Result<()>> + Send {
        self.note("hard_link", &[original, link]);
        self.inner.hard_link(original, link)
    }

    fn canonicalize(
        &self,
        path: &Path,
    ) -> impl std::future::Future<Output = std::io::Result<PathBuf>> + Send {
        self.note("canonicalize", &[path]);
        self.inner.canonicalize(path)
    }

    fn read_link(
        &self,
        path: &Path,
    ) -> impl std::future::Future<Output = std::io::Result<PathBuf>> + Send {
        self.note("read_link", &[path]);
        self.inner.read_link(path)
    }

    fn read(
        &self,
        path: &Path,
    ) -> impl std::future::Future<Output = std::io::Result<Vec<u8>>> + Send {
        self.note("read", &[path]);
        self.inner.read(path)
    }

    fn read_to_string(
        &self,
        path: &Path,
    ) -> impl std::future::Future<Output = std::io::Result<String>> + Send {
        self.note("read_to_string", &[path]);
        self.inner.read_to_string(path)
    }

    fn write(
        &self,
        path: &Path,
        contents: &[u8],
    ) -> impl std::future::Future<Output = std::io::Result<()>> + Send {
        self.note("write", &[path]);
        self.inner.write(path, contents)
    }
}

fn has_parent_dir(path: &Path) -> bool {
    path.components()
        .any(|c| matches!(c, std::path::Component::ParentDir))
}

/// The records before and including the `canonicalize` of `spelled`
/// (DurableDirectory's preflight on the caller's spelling), and the rest.
fn split_preflight(calls: Calls, spelled: &Path) -> (Calls, Calls) {
    let end = calls
        .iter()
        .position(|(op, paths)| *op == "canonicalize" && paths[..] == [spelled.to_path_buf()]);
    assert!(end.is_some(), "no canonicalize of {spelled:?}: {calls:?}");
    let mut preflight = calls;
    let rest = preflight.split_off(end.map_or(0, |i| i + 1));
    (preflight, rest)
}

/// fa-40l acceptance (B), scoped to the 4046 boundary: a book spelled
/// with a `..` component reaches the VFS with that spelling only in
/// `DurableDirectory`'s preflight (create, metadata, the ancestor fence
/// and `canonicalize`); every argument handed on afterwards — to
/// `Database`, to the blob store, and by every later operation and the
/// reopen — carries no `..` and lies on the canonical root's line. Real
/// `UnixVfs` refuses a `..` at rename, so the renames recorded below
/// passing is the same fact from the host's side. No claim that the
/// substrate tolerates `..`: this pins where it stops.
#[cfg(unix)]
#[test]
fn a_dotdot_book_spelling_stops_at_the_durable_directory_preflight() {
    let (runtime, root) = Book::runtime_and_root().unwrap();
    let cx = PurposeContexts::narrow_runtime_root(&root);
    let suffix = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let base = std::env::temp_dir().join(format!("fa-40l-dotdot-{}-{suffix}", std::process::id()));
    let caller = base.join("caller");
    std::fs::create_dir_all(&caller).unwrap();
    let spelled = caller.join("..").join("x");
    let caller_parent = caller.join("..");
    assert!(has_parent_dir(&spelled));
    let canonical = std::fs::canonicalize(&base).unwrap().join("x");
    let vfs = RecordingVfs::new();
    let keys = BookKeys::for_development(0x6b);
    let book_id = Id128([0x6b; 16]);
    let (spec, usd) = spec(book_id);
    let on_the_canonical_line = |p: &Path| p.starts_with(&canonical) || canonical.starts_with(p);
    runtime.block_on(async {
        let mut book = AsyncBook::create_with_vfs(
            &cx,
            vfs.clone(),
            &spelled,
            keys.clone(),
            spec,
            Entropy::deterministic(0x6b),
        )
        .await
        .expect("a `..` spelling creates the book");
        let (preflight, handed) = split_preflight(vfs.take(), &spelled);
        let dotdot = |calls: &Calls| -> Calls {
            calls
                .iter()
                .filter(|(_, paths)| paths.iter().any(|p| has_parent_dir(p)))
                .cloned()
                .collect()
        };
        assert_eq!(
            dotdot(&preflight),
            vec![
                ("create_dir_all", vec![spelled.clone()]),
                ("metadata", vec![spelled.clone()]),
                ("symlink_metadata", vec![spelled.clone()]),
                ("open", vec![spelled.clone()]),
                ("symlink_metadata", vec![caller_parent.clone()]),
                ("open", vec![caller_parent.clone()]),
                ("canonicalize", vec![spelled.clone()]),
            ],
            "the preflight's `..` records are exactly these: {preflight:?}"
        );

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
        let inline_bound = fa_registry::evidence_policy::EvidencePolicy::embedded()
            .unwrap()
            .max_document_bytes;
        let document = fa_journal::Document {
            book_id,
            kind: 1,
            mime: "application/octet-stream".into(),
            grade: 3,
            retrieved_by: principal,
            bytes: vec![0x62; usize::try_from(inline_bound).unwrap() + 1],
        };
        book.add_document(&cx, &document).await.unwrap().unwrap();
        let operated = vfs.take();
        drop(book);

        let reopened = AsyncBook::open_with_vfs(
            &cx,
            vfs.clone(),
            &spelled,
            keys,
            Entropy::deterministic(0x6c),
        )
        .await
        .expect("the same spelling reopens the book");
        assert_eq!(reopened.accounts(&cx).unwrap().len(), chart(usd).len());
        let (reopen_preflight, reopen_handed) = split_preflight(vfs.take(), &spelled);
        assert_eq!(
            dotdot(&reopen_preflight),
            vec![
                ("metadata", vec![spelled.clone()]),
                ("symlink_metadata", vec![spelled.clone()]),
                ("open", vec![spelled.clone()]),
                ("symlink_metadata", vec![caller_parent.clone()]),
                ("open", vec![caller_parent.clone()]),
                ("canonicalize", vec![spelled.clone()]),
            ],
            "reopen's preflight `..` records: {reopen_preflight:?}"
        );

        // Everything handed on after the preflight: no `..` anywhere,
        // and every path on the canonical root's line (the root, under
        // it, or one of its ancestors' fences).
        for (phase, calls) in [
            ("create", &handed),
            ("operations", &operated),
            ("reopen", &reopen_handed),
        ] {
            assert!(!calls.is_empty(), "{phase} recorded nothing");
            for (op, paths) in calls {
                for p in paths {
                    assert!(!has_parent_dir(p), "{phase}: {op} {p:?} carries `..`");
                    assert!(
                        on_the_canonical_line(p),
                        "{phase}: {op} {p:?} is off the canonical root {canonical:?}"
                    );
                }
            }
        }
        // Publication actually ran through the recorder: the external
        // document's bytes were renamed into the canonical blob store.
        let blobs = canonical.join("blobs");
        assert!(
            operated.iter().any(|(op, paths)| *op == "rename"
                && paths.last().is_some_and(|to| to.starts_with(&blobs))),
            "no blob publication rename under {blobs:?}: {operated:?}"
        );
    });
}
