use super::*;

const BOOK: Id128 = Id128([0x4f; 16]);
const PERIOD: &str = "FY2026-P01";

fn cell(account: u128, debits: i128, credits: i128, entries: u64) -> FunctionalCell {
    FunctionalCell {
        key: FunctionalCellKey {
            account: VId(account),
            unit_id: 1,
            period: PERIOD.into(),
            entity: Some("ALPHA".into()),
        },
        debits,
        credits,
        entry_count: entries,
    }
}

fn sample() -> Snapshot {
    let mut state = FunctionalState {
        fold: FunctionalFold {
            period: PERIOD.into(),
            base_unit: UnitId(1),
            known_at: CommitSeq(9),
            cells: vec![cell(1, 70, 10, 3), cell(2, 0, 60, 3)],
            pending: vec![cell(1, 9, 0, 1), cell(3, 0, 9, 1)],
            watermark: Some(CommitSeq(7)),
            entries: 3,
            fold_digest: [0; 32],
            excluded_quantity_units: BTreeMap::new(),
        },
        posted_legs_digest: [0x72; 32],
        pending_holds: BTreeMap::from([((CommitSeq(4), VId(88)), [0x34; 32])]),
    };
    refresh(&mut state).unwrap();
    Snapshot {
        book: BOOK,
        through: CommitSeq(9),
        spec_digest: [0x19; 32],
        previous: Some(CheckpointRef {
            through: CommitSeq(5),
            body_digest: [0x15; 32],
        }),
        state,
    }
}

#[test]
fn complete_functional_state_round_trips_entities_columns_and_continuation() {
    let snapshot = sample();
    let bytes = snapshot.encode().unwrap();
    assert_eq!(Snapshot::decode(&bytes, BOOK, PERIOD).unwrap(), snapshot);
    let reference = CheckpointRef {
        through: snapshot.through,
        body_digest: body_digest(&bytes),
    };
    assert_eq!(
        read_pointer(&pointer_bytes(reference).unwrap()).unwrap(),
        reference
    );
    assert_ne!(
        head_vid(BOOK, PERIOD),
        crate::maintainer::state_vid(BOOK, PERIOD)
    );
    assert_ne!(
        head_vid(BOOK, PERIOD),
        crate::checkpoint::head_vid(BOOK, PERIOD)
    );
    assert_ne!(
        checkpoint_vid(BOOK, PERIOD, reference),
        crate::checkpoint::vid(
            BOOK,
            PERIOD,
            crate::checkpoint::CheckpointRef {
                through: reference.through,
                body_digest: reference.body_digest,
            },
        )
    );
    let mut other_entity = snapshot.clone();
    other_entity.state.fold.cells[0].key.entity = Some("BETA".into());
    refresh(&mut other_entity.state).unwrap();
    assert_ne!(
        other_entity.state.fold.fold_digest,
        snapshot.state.fold.fold_digest
    );
    assert_ne!(
        body_digest(&other_entity.encode().unwrap()),
        reference.body_digest
    );
    let mut other_book_definition = snapshot.clone();
    other_book_definition.spec_digest[0] ^= 1;
    assert_ne!(
        body_digest(&other_book_definition.encode().unwrap()),
        reference.body_digest
    );
}

/// fa-r8zg.32: hours and shares have no value in the book's currency, so they
/// stay out of the cells. The snapshot has to say which ones, or a month read
/// from the cache would claim that nothing was left out.
#[test]
fn a_snapshot_keeps_the_quantity_units_it_left_out() {
    let plain = sample();
    let plain_bytes = plain.encode().unwrap();
    let mut snapshot = plain;
    snapshot.state.fold.excluded_quantity_units =
        BTreeMap::from([("HOUR".into(), 2), ("SHARE".into(), 1)]);
    let bytes = snapshot.encode().unwrap();
    assert_eq!(Snapshot::decode(&bytes, BOOK, PERIOD).unwrap(), snapshot);
    assert!(
        bytes.starts_with(&plain_bytes),
        "the list follows the body that a month without quantities has"
    );
    assert_ne!(body_digest(&bytes), body_digest(&plain_bytes));

    let encoded = |units: &[(&str, u64)]| {
        let mut writer = Writer::new();
        writer
            .fixed(&plain_bytes)
            .u8(QUANTITY_COLUMN)
            .list(units, |writer, (unit, legs)| {
                writer.str(unit).u64(*legs);
            });
        writer.finish().unwrap()
    };
    assert_eq!(encoded(&[("HOUR", 2), ("SHARE", 1)]), bytes);
    let invalid: [&[(&str, u64)]; 5] = [
        &[],
        &[("HOUR", 0)],
        &[("", 1)],
        &[("SHARE", 1), ("HOUR", 2)],
        &[("HOUR", 1), ("HOUR", 1)],
    ];
    for invalid in invalid {
        assert!(
            matches!(
                Snapshot::decode(&encoded(invalid), BOOK, PERIOD),
                Err(RegisterError::ProjectionDrift(_))
            ),
            "{invalid:?} was accepted"
        );
    }

    // A time sheet and nothing else: entries, but no money and so no cells.
    snapshot.state.fold.cells.clear();
    snapshot.state.fold.pending.clear();
    snapshot.state.pending_holds.clear();
    snapshot.state.posted_legs_digest = [0; 32];
    refresh(&mut snapshot.state).unwrap();
    let bytes = snapshot.encode().unwrap();
    assert_eq!(Snapshot::decode(&bytes, BOOK, PERIOD).unwrap(), snapshot);
    let mut money_without_cells = snapshot.clone();
    money_without_cells.state.posted_legs_digest = [0x72; 32];
    refresh(&mut money_without_cells.state).unwrap();
    assert!(money_without_cells.encode().is_err());
    let mut quantities_without_an_entry = snapshot;
    quantities_without_an_entry.state.fold.entries = 0;
    refresh(&mut quantities_without_an_entry.state).unwrap();
    assert!(quantities_without_an_entry.encode().is_err());
}

#[test]
fn codec_refuses_wrong_coordinates_and_resealed_invalid_continuation() {
    let snapshot = sample();
    let bytes = snapshot.encode().unwrap();
    assert!(Snapshot::decode(&bytes, Id128([0x50; 16]), PERIOD).is_err());
    assert!(Snapshot::decode(&bytes, BOOK, "FY2026-P02").is_err());
    let mut trailing = bytes.clone();
    trailing.push(0);
    assert!(Snapshot::decode(&trailing, BOOK, PERIOD).is_err());
    assert!(Snapshot::decode(&bytes[..bytes.len() - 1], BOOK, PERIOD).is_err());
    for alteration in 0..10 {
        let mut malformed = snapshot.clone();
        match alteration {
            0 => malformed.state.fold.cells.reverse(),
            1 => malformed.state.fold.cells[0].debits = -1,
            2 => malformed.state.fold.cells[0].entry_count = 4,
            3 => malformed.state.fold.cells[0].key.unit_id = 2,
            4 => malformed.state.fold.cells[0].key.entity = Some("E".repeat(33)),
            5 => malformed.state.fold.known_at = CommitSeq(10),
            6 => malformed.state.fold.watermark = Some(CommitSeq(10)),
            7 => malformed.state.pending_holds.clear(),
            8 => malformed.previous.as_mut().unwrap().through = CommitSeq(9),
            9 => malformed.state.fold.cells[1] = malformed.state.fold.cells[0].clone(),
            _ => unreachable!(),
        }
        refresh(&mut malformed.state).unwrap();
        assert!(
            malformed.encode().is_err(),
            "invalid state {alteration} was accepted"
        );
    }
    let mut wrong_digest = snapshot;
    wrong_digest.state.posted_legs_digest[0] ^= 1;
    assert!(wrong_digest.encode().is_err());
}

#[test]
fn functional_snapshot_bounds_precede_allocation_and_large_bodies_use_objects() {
    for count in [
        MAX_REGISTER_CHECKPOINT_CELLS,
        MAX_REGISTER_CHECKPOINT_CELLS + 1,
    ] {
        let bytes = u32::try_from(count).unwrap().to_le_bytes();
        assert!(read_cells(&mut Reader::new(&bytes), PERIOD, UnitId(1)).is_err());
    }
    assert!(Snapshot::decode(&vec![0; MAX_REGISTER_CHECKPOINT_BYTES + 1], BOOK, PERIOD).is_err());
    let mut snapshot = sample();
    snapshot.state.fold.cells = (1..=200).map(|account| cell(account, 1, 0, 1)).collect();
    snapshot.state.fold.entries = 1;
    snapshot.state.fold.pending.clear();
    snapshot.state.pending_holds.clear();
    refresh(&mut snapshot.state).unwrap();
    let bytes = snapshot.encode().unwrap();
    assert!(bytes.len() > object::CHUNK_BYTES);
    let stored = object::payload(ObjectKind::RegisterCheckpoint, &bytes).unwrap();
    assert!(stored.len() < object::CHUNK_BYTES);
    assert_eq!(Snapshot::decode(&bytes, BOOK, PERIOD).unwrap(), snapshot);
    // Exact cap (MAX_BATCH_ENTRIES): functional snapshot encodes and round-trips cleanly.
    snapshot.state.fold.pending = vec![cell(1, 1, 0, 1)];
    snapshot.state.pending_holds = (0..MAX_BATCH_ENTRIES)
        .map(|index| ((CommitSeq(4), VId(index as u128)), [1; 32]))
        .collect();
    refresh(&mut snapshot.state).unwrap();
    let at_cap_bytes = snapshot
        .encode()
        .expect("exact MAX_BATCH_ENTRIES holds must encode");
    assert_eq!(
        Snapshot::decode(&at_cap_bytes, BOOK, PERIOD).unwrap(),
        snapshot
    );

    // Cap + 1 (MAX_BATCH_ENTRIES + 1): encode returns typed PendingHoldLimit (FA-REF-198, exit 3),
    // never ProjectionDrift (exit 5), matching maintainer::encode (fa-7apf / fa-7mhm).
    snapshot
        .state
        .pending_holds
        .insert((CommitSeq(4), VId(MAX_BATCH_ENTRIES as u128)), [1; 32]);
    refresh(&mut snapshot.state).unwrap();
    assert!(
        matches!(
            snapshot.encode(),
            Err(RegisterError::PendingHoldLimit { ref period, count })
                if period == PERIOD && count == MAX_BATCH_ENTRIES + 1
        ),
        "exceeding MAX_BATCH_ENTRIES pending holds must return PendingHoldLimit, not ProjectionDrift"
    );

    // Planted negative control: a stored snapshot whose encoded hold count exceeds
    // MAX_BATCH_ENTRIES is corrupt storage and still decodes as ProjectionDrift.
    let mut forged = at_cap_bytes;
    let mut reader = Reader::new(&forged);
    reader.fixed::<{ FORMAT.len() }>("fmt").unwrap();
    reader.fixed::<16>("book").unwrap();
    reader.fixed::<16>("branch").unwrap();
    reader.str(MAX_PERIOD_REF_BYTES, "period").unwrap();
    reader.u32("base").unwrap();
    reader.fixed::<32>("spec").unwrap();
    reader.u64("through").unwrap();
    let _ = reader.opt("prev", read_reference).unwrap();
    let _ = reader.opt("watermark", |r| r.u64("wm")).unwrap();
    reader.u64("entries").unwrap();
    reader.fixed::<32>("fold_digest").unwrap();
    reader.fixed::<32>("posted_digest").unwrap();
    let pos = reader.offset();
    assert_eq!(
        u32::from_le_bytes(forged[pos..pos + 4].try_into().unwrap()) as usize,
        MAX_BATCH_ENTRIES,
        "offset must locate the exact encoded pending-hold count"
    );
    forged[pos..pos + 4]
        .copy_from_slice(&u32::try_from(MAX_BATCH_ENTRIES + 1).unwrap().to_le_bytes());
    assert!(matches!(
        Snapshot::decode(&forged, BOOK, PERIOD),
        Err(RegisterError::ProjectionDrift(_))
    ));
}

#[test]
fn entry_lag_detects_prefix_fragment_and_property_mutations_without_counting_fragments_as_lag() {
    let runtime = asupersync::runtime::RuntimeBuilder::new()
        .build()
        .expect("runtime");
    let root = runtime.request_cx_with_budget(asupersync::Budget::INFINITE);
    let ctx = PurposeContexts::narrow_runtime_root(&root);
    let keys = fgdb::DatabaseKeys::new(
        [0x61; 32],
        fgdb_types::ids::DatabaseSecurityNamespaceId([0x62; 32]),
        [0x63; 32],
    );
    let mut db = runtime
        .block_on(async { Database::open_memory(&ctx.commit(), keys).await })
        .expect("open memory db");

    let mut initial = WriteBatch::new(relation::IN_BOOK);
    initial.create_vertex(
        VId(10),
        vec![label::ENTRY],
        vec![
            (
                property::BOOK_ID,
                scalar_bytes("entry book", BOOK.0.to_vec()).unwrap(),
            ),
            (
                property::FA_PAYLOAD,
                scalar_bytes("entry payload", b"entry-1".to_vec()).unwrap(),
            ),
            (
                property::FA_DIGEST,
                scalar_bytes("entry digest", vec![1; 32]).unwrap(),
            ),
        ],
    );
    initial.create_vertex(
        VId(11),
        vec![label::ENTRY_FRAGMENT],
        vec![
            (
                property::BOOK_ID,
                scalar_bytes("fragment book", BOOK.0.to_vec()).unwrap(),
            ),
            (
                property::FA_PAYLOAD,
                scalar_bytes("fragment payload", b"chunk-0".to_vec()).unwrap(),
            ),
            (
                property::FA_DIGEST,
                scalar_bytes("fragment digest", vec![2; 32]).unwrap(),
            ),
        ],
    );
    let basis = runtime
        .block_on(db.write(&ctx.commit(), initial))
        .expect("commit prefix entry and fragment");

    let mut append = WriteBatch::new(relation::IN_BOOK);
    append.create_vertex(
        VId(20),
        vec![label::ENTRY],
        vec![
            (
                property::BOOK_ID,
                scalar_bytes("entry book", BOOK.0.to_vec()).unwrap(),
            ),
            (
                property::FA_PAYLOAD,
                scalar_bytes("entry payload", b"entry-2".to_vec()).unwrap(),
            ),
            (
                property::FA_DIGEST,
                scalar_bytes("entry digest", vec![3; 32]).unwrap(),
            ),
        ],
    );
    for frag in [VId(21), VId(22)] {
        append.create_vertex(
            frag,
            vec![label::ENTRY_FRAGMENT],
            vec![
                (
                    property::BOOK_ID,
                    scalar_bytes("fragment book", BOOK.0.to_vec()).unwrap(),
                ),
                (
                    property::FA_PAYLOAD,
                    scalar_bytes("fragment payload", b"new-chunk".to_vec()).unwrap(),
                ),
                (
                    property::FA_DIGEST,
                    scalar_bytes("fragment digest", vec![4; 32]).unwrap(),
                ),
            ],
        );
    }
    let after_append = runtime
        .block_on(db.write(&ctx.commit(), append))
        .expect("commit second fragmented entry");

    let (lag, findings) = entry_lag(
        &db,
        &ctx.query(),
        Some(basis),
        after_append,
        &mut LagReads::default(),
    )
    .unwrap();
    assert_eq!(
        lag, 1,
        "fragments of a new entry must not inflate entry lag"
    );
    assert!(findings.is_empty(), "clean suffix must report no drift");

    let (full_lag, full_findings) = entry_lag(
        &db,
        &ctx.query(),
        None,
        after_append,
        &mut LagReads::default(),
    )
    .unwrap();
    assert_eq!(full_lag, 2, "unindexed count must count only Entry roots");
    assert!(full_findings.is_empty());

    let mut tamper_fragment = WriteBatch::new(relation::IN_BOOK);
    tamper_fragment.set_vertex_property(
        VId(11),
        property::FA_PAYLOAD,
        Some(scalar_bytes("tampered fragment", b"chunk-X".to_vec()).unwrap()),
    );
    let after_fragment_tamper = runtime
        .block_on(db.write(&ctx.commit(), tamper_fragment))
        .expect("tamper prefix fragment");

    let (tamper_lag, tamper_findings) = entry_lag(
        &db,
        &ctx.query(),
        Some(basis),
        after_fragment_tamper,
        &mut LagReads::default(),
    )
    .unwrap();
    assert_eq!(tamper_lag, 1);
    assert!(
        tamper_findings.iter().any(|finding| finding.contains(
            "journal entry fragment 0000000000000000000000000000000b changed or disappeared"
        )),
        "fragment mutation after basis must be reported as drift: {tamper_findings:?}"
    );

    let mut tamper_entry_mirror = WriteBatch::new(relation::IN_BOOK);
    tamper_entry_mirror.set_vertex_property(
        VId(10),
        property::BOOK_ID,
        Some(scalar_bytes("wrong book", vec![0x99; 16]).unwrap()),
    );
    let after_entry_tamper = runtime
        .block_on(db.write(&ctx.commit(), tamper_entry_mirror))
        .expect("tamper prefix entry non-payload mirror");

    let (_, mirror_findings) = entry_lag(
        &db,
        &ctx.query(),
        Some(basis),
        after_entry_tamper,
        &mut LagReads::default(),
    )
    .unwrap();
    assert!(
        mirror_findings.iter().any(|finding| finding
            .contains("journal entry 0000000000000000000000000000000a changed or disappeared")),
        "non-payload mirror mutation after basis must be reported as drift: {mirror_findings:?}"
    );

    let mut delete_fragment = WriteBatch::new(relation::IN_BOOK);
    delete_fragment.delete_vertex(VId(11));
    let after_fragment_delete = runtime
        .block_on(db.write(&ctx.commit(), delete_fragment))
        .expect("delete prefix fragment");
    let (_, delete_findings) = entry_lag(
        &db,
        &ctx.query(),
        Some(basis),
        after_fragment_delete,
        &mut LagReads::default(),
    )
    .unwrap();
    assert!(
        delete_findings.iter().any(|finding| finding.contains(
            "journal entry fragment 0000000000000000000000000000000b changed or disappeared"
        )),
        "deleted prefix fragment must be reported as drift: {delete_findings:?}"
    );

    let (hist_lag, hist_findings) = entry_lag(
        &db,
        &ctx.query(),
        Some(basis),
        after_append,
        &mut LagReads::default(),
    )
    .unwrap();
    assert_eq!(hist_lag, 1);
    assert!(
        hist_findings.is_empty(),
        "historical snapshot prior to tamper must stay clean"
    );
}

#[test]
fn dual_labeled_entry_and_fragment_vertex_reports_both_findings_without_double_lag() {
    let runtime = asupersync::runtime::RuntimeBuilder::new()
        .build()
        .expect("runtime");
    let root = runtime.request_cx_with_budget(asupersync::Budget::INFINITE);
    let ctx = PurposeContexts::narrow_runtime_root(&root);
    let keys = fgdb::DatabaseKeys::new(
        [0x71; 32],
        fgdb_types::ids::DatabaseSecurityNamespaceId([0x72; 32]),
        [0x73; 32],
    );
    let mut db = runtime
        .block_on(async { Database::open_memory(&ctx.commit(), keys).await })
        .expect("open memory db");

    let mut initial = WriteBatch::new(relation::IN_BOOK);
    initial.create_vertex(
        VId(100),
        vec![label::ENTRY, label::ENTRY_FRAGMENT],
        vec![
            (
                property::BOOK_ID,
                scalar_bytes("book", BOOK.0.to_vec()).unwrap(),
            ),
            (
                property::FA_PAYLOAD,
                scalar_bytes("payload", b"dual-v1".to_vec()).unwrap(),
            ),
            (
                property::FA_DIGEST,
                scalar_bytes("digest", vec![7; 32]).unwrap(),
            ),
        ],
    );
    let basis = runtime
        .block_on(db.write(&ctx.commit(), initial))
        .expect("commit dual-labeled vertex");

    let mut append = WriteBatch::new(relation::IN_BOOK);
    append.create_vertex(
        VId(101),
        vec![label::ENTRY, label::ENTRY_FRAGMENT],
        vec![
            (
                property::BOOK_ID,
                scalar_bytes("book", BOOK.0.to_vec()).unwrap(),
            ),
            (
                property::FA_PAYLOAD,
                scalar_bytes("payload", b"dual-v2".to_vec()).unwrap(),
            ),
            (
                property::FA_DIGEST,
                scalar_bytes("digest", vec![8; 32]).unwrap(),
            ),
        ],
    );
    let after_append = runtime
        .block_on(db.write(&ctx.commit(), append))
        .expect("commit second dual-labeled vertex");

    let (lag, findings) = entry_lag(
        &db,
        &ctx.query(),
        Some(basis),
        after_append,
        &mut LagReads::default(),
    )
    .unwrap();
    assert_eq!(lag, 1, "dual-labeled suffix entry must count once in lag");
    assert!(
        findings.is_empty(),
        "clean dual-labeled suffix: {findings:?}"
    );

    let mut tamper = WriteBatch::new(relation::IN_BOOK);
    tamper.set_vertex_property(
        VId(100),
        property::FA_PAYLOAD,
        Some(scalar_bytes("tampered", b"dual-bad".to_vec()).unwrap()),
    );
    let after_tamper = runtime
        .block_on(db.write(&ctx.commit(), tamper))
        .expect("tamper dual-labeled vertex");

    let (tamper_lag, tamper_findings) = entry_lag(
        &db,
        &ctx.query(),
        Some(basis),
        after_tamper,
        &mut LagReads::default(),
    )
    .unwrap();
    assert_eq!(tamper_lag, 1);
    assert!(
        tamper_findings
            .iter()
            .any(|f| f
                .contains("journal entry 00000000000000000000000000000064 changed or disappeared")),
        "expected entry finding: {tamper_findings:?}"
    );
    assert!(
        tamper_findings.iter().any(|f| f.contains(
            "journal entry fragment 00000000000000000000000000000064 changed or disappeared"
        )),
        "expected entry fragment finding: {tamper_findings:?}"
    );
}
