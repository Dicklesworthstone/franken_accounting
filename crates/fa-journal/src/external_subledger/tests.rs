use super::*;

fn batch() -> ExternalSubledgerBatch {
    ExternalSubledgerBatch {
        book_id: Id128([1; 16]),
        feed: "ap-system".into(),
        batch_key: "2026-03-15.001".into(),
        effective_date: DateDay::from_ymd(2026, 3, 15).unwrap(),
        rows: vec![
            ExternalSubledgerDetail {
                source_digest: [1; 32],
                account: VId(10),
                side: Side::Debit,
                amount: Amount::new(UnitId(1), 40),
                dimensions: vec![],
            },
            ExternalSubledgerDetail {
                source_digest: [2; 32],
                account: VId(10),
                side: Side::Debit,
                amount: Amount::new(UnitId(1), 60),
                dimensions: vec![],
            },
            ExternalSubledgerDetail {
                source_digest: [3; 32],
                account: VId(20),
                side: Side::Credit,
                amount: Amount::new(UnitId(1), 100),
                dimensions: vec![],
            },
        ],
    }
}

#[test]
fn canonical_detail_round_trips_and_binds_coordinate_and_each_source_row() {
    let detail = batch();
    let bytes = detail.canonical_bytes().unwrap();
    assert_eq!(ExternalSubledgerBatch::decode(&bytes).unwrap(), detail);
    let evidence = detail.evidence().unwrap();
    assert_eq!(
        evidence.doc_commit,
        doc_commit(EXTERNAL_SUBLEDGER_DOCUMENT_KIND, &bytes)
    );
    let mut changed = detail.clone();
    changed.rows[0].source_digest = [0; 32];
    assert!(changed.canonical_bytes().is_err());
    let mut changed = detail.clone();
    changed.rows[1].source_digest = changed.rows[0].source_digest;
    assert!(changed.canonical_bytes().is_err());
    let mut changed = detail.clone();
    changed.effective_date.0 += 1;
    assert_ne!(changed.evidence().unwrap(), evidence);
    let mut changed = detail.clone();
    changed.rows[0].amount.mantissa += 1;
    assert_ne!(changed.evidence().unwrap(), evidence);
    let mut trailing = bytes;
    trailing.push(0);
    assert!(ExternalSubledgerBatch::decode(&trailing).is_err());
}

#[test]
fn gross_folding_preserves_opposing_sides_and_party_dimensions() {
    let mut detail = batch();
    detail.rows[1].side = Side::Credit;
    detail.rows[1].amount.mantissa = 40;
    detail.rows[2].dimensions = vec![(fa_model::PARTY_DIMENSION, VId(90))];
    let legs = detail.summary_legs().unwrap();
    assert_eq!(legs.len(), 3);
    assert_eq!(legs[0].amount.mantissa, 40);
    assert_eq!(legs[1].amount.mantissa, 40);
    assert_ne!(legs[0].side, legs[1].side);
    assert_eq!(
        legs[2].dimension_set,
        vec![(fa_model::PARTY_DIMENSION, VId(90))]
    );
    detail.rows.push(ExternalSubledgerDetail {
        source_digest: [4; 32],
        account: VId(20),
        side: Side::Credit,
        amount: Amount::new(UnitId(1), 25),
        dimensions: vec![(fa_model::PARTY_DIMENSION, VId(91))],
    });
    assert_eq!(detail.summary_legs().unwrap().len(), 4);
}

#[test]
fn gross_column_overflow_refuses_even_if_the_signed_net_would_fit() {
    let mut detail = batch();
    detail.rows[0].amount.mantissa = i128::MAX;
    detail.rows[1].amount.mantissa = 1;
    detail.rows[2].account = VId(10);
    detail.rows[2].amount.mantissa = i128::MAX;
    assert!(
        detail
            .summary_legs()
            .unwrap_err()
            .message
            .contains("overflows")
    );
}

#[test]
fn source_batch_identity_is_independent_of_contents_and_unambiguous() {
    let mut original = batch();
    let mut changed = original.clone();
    changed.rows[0].amount.mantissa += 1;
    assert_eq!(original.identity(), changed.identity());
    assert_ne!(original.evidence().unwrap(), changed.evidence().unwrap());
    original.feed = "ab".into();
    original.batch_key = "c".into();
    changed.feed = "a".into();
    changed.batch_key = "bc".into();
    assert_ne!(original.identity(), changed.identity());
    changed = original.clone();
    changed.book_id = Id128([2; 16]);
    assert_ne!(original.identity(), changed.identity());
}

#[test]
fn detail_fold_agrees_with_independent_limb_oracle_over_grouped_histories() {
    use fa_reference::external_subledger::{Column, Detail, summarize};
    for case in 0_u32..96 {
        let mut detail = batch();
        detail.rows.clear();
        for index in 0_u32..(2 + case % 80) {
            let mut source = [0; 32];
            source[28..].copy_from_slice(&(index + 1).to_be_bytes());
            detail.rows.push(ExternalSubledgerDetail {
                source_digest: source,
                account: VId(u128::from(10 + (index + case) % 4)),
                side: if index % 3 == 0 {
                    Side::Debit
                } else {
                    Side::Credit
                },
                amount: Amount::new(
                    UnitId(1 + index % 2),
                    if case % 11 == 0 {
                        i128::MAX
                    } else {
                        i128::from(1 + index * 37 + case)
                    },
                ),
                dimensions: if case % 2 == 0 {
                    vec![]
                } else {
                    vec![(2, VId(u128::from(90 + index % 2)))]
                },
            });
        }
        let input: Vec<_> = detail
            .rows
            .iter()
            .map(|row| Detail {
                source: row.source_digest,
                account: row.account.0,
                unit: row.amount.unit.0,
                credit: row.side == Side::Credit,
                amount: row.amount.mantissa,
                dimensions: row
                    .dimensions
                    .iter()
                    .map(|(kind, value)| (*kind, value.0))
                    .collect(),
            })
            .collect();
        let expected = summarize(&input);
        let actual = detail.summary_legs().map(|legs| {
            legs.into_iter()
                .map(|leg| Column {
                    account: leg.account_ref.0,
                    unit: leg.amount.unit.0,
                    dimensions: leg
                        .dimension_set
                        .into_iter()
                        .map(|(kind, value)| (kind, value.0))
                        .collect(),
                    credit: leg.side == Side::Credit,
                    amount: leg.amount.mantissa,
                })
                .collect::<Vec<_>>()
        });
        assert_eq!(actual.is_ok(), expected.is_ok(), "case {case}");
        if let (Ok(actual), Ok(expected)) = (actual, expected) {
            assert_eq!(actual, expected, "case {case}");
        }
    }
}

#[test]
fn identity_join_searches_large_selected_populations_without_a_second_index() {
    for count in [16_usize, 1_024, 100_000] {
        let rows: Vec<_> = (0..count)
            .map(|index| VertexRow {
                vid: VId(2 * index as u128 + 2),
                birth_ordinal: index as u64,
                created_at: CommitSeq(1),
                retired_at: None,
                labels: vec![],
                props: vec![],
            })
            .collect();
        let mut queries = vec![VId(0), VId(2), VId(2 * count as u128), VId(u128::MAX)];
        queries.extend((0..128).map(|index| VId((index * 7_919) % (2 * count as u128 + 3))));
        let mut work = ExternalSubledgerVerificationWork::default();
        let mut literal_comparisons = 0;
        for target in &queries {
            let expected = rows.iter().find(|row| {
                literal_comparisons += 1;
                row.vid == *target
            });
            assert_eq!(identity_row(&rows, *target, &mut work), expected);
        }
        assert!(
            work.identity_row_comparisons <= queries.len() * (count.ilog2() as usize + 2),
            "count={count}, work={work:?}"
        );
        if count == 100_000 {
            assert!(literal_comparisons > work.identity_row_comparisons * 1_000);
        }
        assert_eq!(work.review_edge_point_reads, 0);
    }
    let mut work = ExternalSubledgerVerificationWork::default();
    assert!(identity_row(&[], VId(1), &mut work).is_none());
    assert_eq!(work.identity_row_comparisons, 0);
}

#[test]
fn review_point_lookup_preserves_exact_identity_topology_and_properties() {
    use asupersync::Budget;
    use asupersync::runtime::RuntimeBuilder;
    use fgdb::DatabaseKeys;
    use fgdb_types::EId;
    use fgdb_types::context::PurposeContexts;
    use fgdb_types::ids::DatabaseSecurityNamespaceId;

    let runtime = RuntimeBuilder::new().build().unwrap();
    let root = runtime.request_cx_with_budget(Budget::INFINITE);
    let ctx = PurposeContexts::narrow_runtime_root(&root);
    let keys = DatabaseKeys::new(
        [0x5a; 32],
        DatabaseSecurityNamespaceId([0x5b; 32]),
        [0x5c; 32],
    );
    let mut db = runtime
        .block_on(Database::open_memory(&ctx.commit(), keys))
        .unwrap();
    for (index, case) in [
        "exact",
        "identity",
        "relation",
        "source",
        "destination",
        "properties",
    ]
    .into_iter()
    .enumerate()
    {
        let target = VId(10 * index as u128 + 1);
        let review = VId(target.0 + 1);
        let other = VId(target.0 + 2);
        let expected = edge_id(relation::REVIEWED_BY, target, review);
        let relation = if case == "relation" {
            relation::IN_BOOK
        } else {
            relation::REVIEWED_BY
        };
        let mut write = WriteBatch::new(relation);
        for vid in [target, review, other] {
            write.create_vertex(vid, vec![], vec![]);
        }
        write.add_edge(
            if case == "identity" {
                EId(expected.0 ^ 1)
            } else {
                expected
            },
            if case == "source" { other } else { target },
            if case == "destination" { other } else { review },
            if case == "properties" {
                vec![(property::CODE, CanonicalScalar::Int(1))]
            } else {
                vec![]
            },
        );
        let before = db.frontier().unwrap();
        runtime.block_on(db.write(&ctx.commit(), write)).unwrap();
        let at = db.frontier().unwrap();
        let mut work = ExternalSubledgerVerificationWork::default();
        assert!(!review_lineage_at(&db, target, review, before, &mut work).unwrap());
        let actual = review_lineage_at(&db, target, review, at, &mut work).unwrap();
        let literal = db.edges_at(at).unwrap().iter().any(|edge| {
            edge.entry.eid == expected
                && edge.entry.relation == relation::REVIEWED_BY
                && edge.entry.src == target
                && edge.entry.dst == review
                && edge.props.is_empty()
        });
        assert_eq!(actual, literal, "case={case}");
        assert_eq!(actual, case == "exact", "case={case}");
        assert_eq!(work.review_edge_point_reads, 2, "case={case}");
    }
}

#[test]
fn reconcile_unchanged_at_survives_document_custody_transfer_and_rejects_tampering() {
    use asupersync::Budget;
    use asupersync::runtime::RuntimeBuilder;
    use fa_model::entry::SCHEMA_MINOR;
    use fa_model::{Erasable, Oid, SealKey, SymbolTable};
    use fa_money::UnitRegistry;
    use fa_policy::Capability;
    use fa_time::FiscalCalendar;
    use fgdb::DatabaseKeys;
    use fgdb_types::context::PurposeContexts;
    use fgdb_types::ids::DatabaseSecurityNamespaceId;

    use crate::genesis::{AccountSpec, UnitPolicy};

    const PREPARER: VId = VId(71);
    const REVIEWER: VId = VId(72);
    const CUSTODIAN_B: VId = VId(73);

    let runtime = RuntimeBuilder::new().build().unwrap();
    let root = runtime.request_cx_with_budget(Budget::INFINITE);
    let ctx = PurposeContexts::narrow_runtime_root(&root);
    let keys = DatabaseKeys::new(
        [0x61; 32],
        DatabaseSecurityNamespaceId([0x62; 32]),
        [0x63; 32],
    );
    let mut db = runtime
        .block_on(Database::open_memory(&ctx.commit(), keys))
        .unwrap();

    let units = UnitRegistry::with_defaults();
    let usd = units.lookup("USD").unwrap();
    let calendar = FiscalCalendar::monthly("cal", 1, 1).unwrap();
    let symbols = SymbolTable::compiled();
    let spec = crate::genesis::BookSpec {
        book_id: Id128([0x64; 16]),
        name: "external-subledger-custody".into(),
        base_unit: usd,
        calendar: calendar.clone(),
        time_zone_policy: None,
        entities: Vec::new(),
        opening_date: None,
    };
    runtime
        .block_on(crate::genesis::create_book(
            &mut db, &ctx, &spec, &units, &symbols,
        ))
        .unwrap();
    let book = BookContext {
        book_id: spec.book_id,
        calendar,
        units,
        seal_key: SealKey([0x65; 32]),
        symbols,
    };
    let cap_prep = Capability::embedded(PREPARER, &["post", "schema_change", "close"]).unwrap();
    let cap_rev = Capability::embedded(REVIEWER, &["approve"]).unwrap();
    let day = DateDay::from_ymd(2026, 3, 15).unwrap();
    let seal = |text: &str, nonce: u8| {
        Erasable::seal(
            &text.to_string(),
            None,
            &book.seal_key,
            [nonce; 32],
            [nonce; 24],
        )
    };

    let cash_spec = AccountSpec {
        code: "1000".into(),
        name: "Cash".into(),
        account_type: 1,
        normal_balance: 0,
        is_leaf: true,
        unit_policy: UnitPolicy::Single(usd),
        parent_code: None,
        limit: None,
    };
    let rent_spec = AccountSpec {
        code: "6100".into(),
        name: "Rent".into(),
        account_type: 5,
        normal_balance: 0,
        is_leaf: true,
        unit_policy: UnitPolicy::Single(usd),
        parent_code: None,
        limit: None,
    };
    let cash = runtime
        .block_on(crate::chart::open_account(
            &mut db,
            &ctx,
            &book,
            &cash_spec,
            DateDay::from_ymd(2026, 1, 1).unwrap(),
            None,
            PREPARER,
            day,
            b"open-cash",
            seal("open cash", 1),
            &cap_prep,
        ))
        .unwrap()
        .unwrap()
        .account_vid;
    let rent = runtime
        .block_on(crate::chart::open_account(
            &mut db,
            &ctx,
            &book,
            &rent_spec,
            DateDay::from_ymd(2026, 1, 1).unwrap(),
            None,
            PREPARER,
            day,
            b"open-rent",
            seal("open rent", 2),
            &cap_prep,
        ))
        .unwrap()
        .unwrap()
        .account_vid;
    runtime
        .block_on(crate::period_creation::create_periods(
            &mut db,
            &ctx,
            &book,
            2026,
            PREPARER,
            seal("create 2026", 3),
            &cap_prep,
        ))
        .unwrap()
        .unwrap();
    runtime
        .block_on(crate::period::transition_period(
            &mut db,
            &ctx,
            &book,
            "FY2026-P03",
            fa_time::PeriodTransition::Open,
            PREPARER,
            1,
            b"open-p03",
            seal("open p03", 13),
            &cap_prep,
            &[],
        ))
        .unwrap()
        .unwrap();

    let detail = ExternalSubledgerBatch {
        book_id: book.book_id,
        feed: "external-ap".into(),
        batch_key: "custody-001".into(),
        effective_date: day,
        rows: vec![
            ExternalSubledgerDetail {
                source_digest: [1; 32],
                account: rent,
                side: Side::Debit,
                amount: Amount::new(usd, 5_000),
                dimensions: vec![],
            },
            ExternalSubledgerDetail {
                source_digest: [2; 32],
                account: cash,
                side: Side::Credit,
                amount: Amount::new(usd, 5_000),
                dimensions: vec![],
            },
        ],
    };
    let uploaded = runtime
        .block_on(crate::upload::upload_document(
            &mut db,
            &ctx,
            &book,
            &cap_prep,
            crate::upload::UploadRequest {
                kind: EXTERNAL_SUBLEDGER_DOCUMENT_KIND,
                mime: EXTERNAL_SUBLEDGER_MIME.into(),
                bytes: detail.canonical_bytes().unwrap(),
                asserted_grade: None,
            },
        ))
        .unwrap()
        .unwrap();
    let evidence = detail.evidence().unwrap();
    assert_eq!(uploaded.oid, evidence.document_oid);

    runtime
        .block_on(crate::attestation::record_review(
            &mut db,
            &ctx,
            &book,
            &cap_rev,
            None,
            REVIEWER,
            uploaded.oid,
            vec![],
        ))
        .unwrap()
        .unwrap();

    let template = EntryPayload {
        schema_minor: SCHEMA_MINOR,
        book_id: book.book_id,
        branch_id: Id128::TRUNK,
        class: EntryClass::ORIGINAL,
        effective_date: day,
        document_date: None,
        description: seal("post external subledger", 4),
        effective_period: None,
        legs: vec![],
        control: None,
        unit_totals: vec![],
        base_totals: None,
        idempotency_key: b"ext-custody-001".to_vec(),
        origin: EntryOrigin::Intent {
            intent_oid: Oid([0x66; 32]),
            intent_kind: 1,
        },
        principal_ref: PREPARER,
        session_ref: None,
        evidence: vec![evidence],
        supersession: vec![],
        pending: None,
        external_ids: vec![],
        tags: vec![],
        extensions: vec![],
    };
    let proposal = detail.proposal(template).unwrap();
    let posted = runtime
        .block_on(crate::post::post(
            &mut db,
            &ctx,
            &book,
            crate::post::PostRequest {
                proposal,
                approvals: vec![],
                capability: cap_prep.clone(),
                plan_certificate: None,
            },
        ))
        .unwrap()
        .unwrap();
    let target = posted.entry_ref();
    let posted_at = posted.recorded_at();
    let expected = reconcile_unchanged_at(&db, &book, target, posted_at)
        .unwrap()
        .unwrap();

    // Positive control: a legitimate custody transfer updates the Document
    // vertex's Tier-D `created_at` and increments `CUSTODY_LEN`, and
    // `reconcile_unchanged_at` MUST still succeed.
    let moved = runtime
        .block_on(crate::custody::transfer_custody(
            &mut db,
            &ctx,
            &book,
            &cap_prep,
            uploaded.oid,
            PREPARER,
            CUSTODIAN_B,
        ))
        .unwrap()
        .unwrap();
    let after_transfer = moved.recorded_at;
    let doc_vid = document_vid(&uploaded.oid);
    assert!(
        db.vertex_at(doc_vid, after_transfer)
            .unwrap()
            .unwrap()
            .created_at
            > posted_at
    );
    assert_eq!(
        reconcile_unchanged_at(&db, &book, target, after_transfer)
            .unwrap()
            .unwrap(),
        expected
    );

    // Negative control 1: injecting an unexpected property on the Document
    // vertex after publication MUST be rejected.
    let mut inject = WriteBatch::new(relation::IN_BOOK);
    inject.set_vertex_property(doc_vid, property::STATE, Some(CanonicalScalar::Int(99)));
    runtime.block_on(db.write(&ctx.commit(), inject)).unwrap();
    let after_inject = db.frontier().unwrap();
    assert!(
        reconcile_unchanged_at(&db, &book, target, after_inject)
            .unwrap()
            .unwrap_err()
            .message
            .contains("changed after publication")
    );

    // Negative control 2: reverting the stray property while regressing
    // `CUSTODY_LEN` back to 1 (despite a later `created_at`) MUST be rejected.
    let mut regress = WriteBatch::new(relation::IN_BOOK);
    regress.set_vertex_property(doc_vid, property::STATE, None);
    regress.set_vertex_property(
        doc_vid,
        property::CUSTODY_LEN,
        Some(CanonicalScalar::Int(1)),
    );
    runtime.block_on(db.write(&ctx.commit(), regress)).unwrap();
    let after_regress = db.frontier().unwrap();
    assert!(
        reconcile_unchanged_at(&db, &book, target, after_regress)
            .unwrap()
            .unwrap_err()
            .message
            .contains("changed after publication")
    );
}
