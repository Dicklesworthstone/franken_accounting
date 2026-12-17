use super::*;
use fa_money::allocation::{AllocationBracket, AllocationMethod, AllocationTarget};
use fa_money::{RoundingLaw, UnitId};

fn basis(total: i128, method: AllocationMethod, weights: &[u128]) -> AllocationPosting {
    AllocationPosting {
        target_cells: Vec::new(),
        source: VId(10),
        source_side: Side::Credit,
        dimensions: Vec::new(),
        request: AllocationRequest {
            total: Amount::new(UnitId(7), total),
            method,
            targets: weights
                .iter()
                .enumerate()
                .map(|(index, weight)| AllocationTarget {
                    id: 11 + index as u128,
                    basis: *weight,
                })
                .collect(),
        },
    }
}

#[test]
fn explicit_native_allocation_constructs_the_exact_source_and_target_vector() {
    let basis = basis(10_000, AllocationMethod::LargestRemainder, &[1; 3]);
    let outcome = basis.request.execute().unwrap();
    let legs = basis.legs(&outcome).unwrap();
    assert_eq!(
        legs.iter()
            .map(|leg| (leg.account_ref.0, side_tag(leg.side), leg.amount.mantissa))
            .collect::<Vec<_>>(),
        [(10, 1, 10_000), (11, 0, 3334), (12, 0, 3333), (13, 0, 3333)]
    );
    let totals = EntryPayload::fold_unit_totals(&legs).unwrap();
    assert_eq!(totals.len(), 1);
    assert_eq!((totals[0].debits, totals[0].credits), (10_000, 10_000));
    assert!(
        legs.iter()
            .all(|leg| leg.settles.is_empty() && leg.base_amount.is_none())
    );
}

#[test]
fn two_key_posting_binds_secondary_values_even_when_the_same_shares_result() {
    let basis = basis(
        10_000,
        AllocationMethod::ByUnitsThenValue {
            values: vec![10, 30, 20],
        },
        &[1; 3],
    );
    let outcome = basis.request.execute().unwrap();
    let legs = basis.legs(&outcome).unwrap();
    assert_eq!(
        legs.iter()
            .map(|leg| (leg.account_ref.0, side_tag(leg.side), leg.amount.mantissa))
            .collect::<Vec<_>>(),
        [(10, 1, 10_000), (11, 0, 3333), (12, 0, 3334), (13, 0, 3333)]
    );
    assert_eq!(
        AllocationPosting::decode_record(&basis.record_bytes().unwrap()).unwrap(),
        basis
    );
    let mut changed = basis.clone();
    let AllocationMethod::ByUnitsThenValue { values } = &mut changed.request.method else {
        unreachable!()
    };
    values[0] = 11;
    assert_eq!(
        outcome.shares(),
        changed.request.execute().unwrap().shares()
    );
    assert_ne!(
        basis.basis_digest().unwrap(),
        changed.basis_digest().unwrap()
    );
    assert_ne!(
        basis.driver_evidence(Id128([1; 16])).unwrap(),
        changed.driver_evidence(Id128([1; 16])).unwrap()
    );
    assert!(changed.legs(&outcome).is_err());
    let totals = EntryPayload::fold_unit_totals(&legs).unwrap();
    assert_eq!((totals[0].debits, totals[0].credits), (10_000, 10_000));
}

#[test]
fn two_key_allocations_match_independent_unbounded_arithmetic_over_ten_thousand_cases() {
    let mut seed = 0x8217_93a5_40ec_d6bfu64;
    for case in 0..10_000 {
        let mut next = || {
            seed = seed
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            seed
        };
        let count = 1 + (next() % 6) as usize;
        let quantities: Vec<u128> = (0..count).map(|_| u128::from(next() % 17)).collect();
        let values: Vec<u128> = (0..count).map(|_| u128::from(next() % 11)).collect();
        let total = i128::from(next() % 100_001) - 50_000;
        let actual = fa_money::allocation::by_units_then_value(
            Amount::new(UnitId(7), total),
            &quantities,
            &values,
        );
        let expected = fa_reference::reports::by_units_then_value(total, &quantities, &values);
        match (actual, expected) {
            (Ok(actual), Ok(expected)) => {
                assert_eq!(
                    actual
                        .iter()
                        .map(|amount| amount.mantissa)
                        .collect::<Vec<_>>(),
                    expected,
                    "case {case}"
                );
                assert_eq!(Amount::sum(UnitId(7), actual).unwrap().mantissa, total);
            }
            (Err(_), Err(_)) => assert!(quantities.iter().all(|quantity| *quantity == 0)),
            result => panic!("case {case}: {result:?}"),
        }
    }
    for total in [i128::MIN, -i128::MAX, 0, i128::MAX] {
        for quantities in [[u128::MAX, u128::MAX, 0], [1, u128::MAX, 1]] {
            let values = [u128::MAX, 1, u128::MAX];
            let actual = fa_money::allocation::by_units_then_value(
                Amount::new(UnitId(7), total),
                &quantities,
                &values,
            )
            .unwrap();
            assert_eq!(
                actual
                    .iter()
                    .map(|amount| amount.mantissa)
                    .collect::<Vec<_>>(),
                fa_reference::reports::by_units_then_value(total, &quantities, &values).unwrap()
            );
        }
    }
}

#[test]
fn tiered_posting_binds_each_marginal_band_and_conserves_the_native_legs() {
    let basis = basis(
        25_000,
        AllocationMethod::Tiered {
            brackets: vec![
                AllocationBracket {
                    upper_bound: 10_000,
                    weights: vec![9, 1],
                },
                AllocationBracket {
                    upper_bound: 20_000,
                    weights: vec![8, 2],
                },
                AllocationBracket {
                    upper_bound: u128::MAX,
                    weights: vec![7, 3],
                },
            ],
        },
        &[1, 1],
    );
    let outcome = basis.request.execute().unwrap();
    let legs = basis.legs(&outcome).unwrap();
    assert_eq!(
        legs.iter()
            .map(|leg| (leg.account_ref.0, side_tag(leg.side), leg.amount.mantissa))
            .collect::<Vec<_>>(),
        [(10, 1, 25_000), (11, 0, 20_500), (12, 0, 4_500)]
    );
    assert_eq!(
        AllocationPosting::decode_record(&basis.record_bytes().unwrap()).unwrap(),
        basis
    );
    let mut changed = basis.clone();
    let AllocationMethod::Tiered { brackets } = &mut changed.request.method else {
        unreachable!()
    };
    brackets[2].weights = vec![6, 4];
    assert_eq!(basis.law_digest(), changed.law_digest());
    assert_ne!(
        basis.basis_digest().unwrap(),
        changed.basis_digest().unwrap()
    );
    assert!(changed.legs(&outcome).is_err());
    let revised_legs = changed.legs(&changed.request.execute().unwrap()).unwrap();
    assert_eq!(
        revised_legs
            .iter()
            .map(|leg| leg.amount.mantissa)
            .collect::<Vec<_>>(),
        [25_000, 20_000, 5_000]
    );

    // The upper bound is part of the request even when all 25,000 units
    // still fall in the same bands and every computed share is identical.
    let mut capped = basis.clone();
    let AllocationMethod::Tiered { brackets } = &mut capped.request.method else {
        unreachable!()
    };
    brackets[2].upper_bound = 30_000;
    let capped_outcome = capped.request.execute().unwrap();
    assert_eq!(outcome.shares(), capped_outcome.shares());
    assert_eq!(capped.legs(&capped_outcome).unwrap(), legs);
    assert!(capped.legs(&outcome).is_err());
    let totals = EntryPayload::fold_unit_totals(&legs).unwrap();
    assert_eq!((totals[0].debits, totals[0].credits), (25_000, 25_000));
}

#[test]
fn zero_shares_stay_in_the_driver_without_zero_valued_postings() {
    let basis = basis(2, AllocationMethod::EqualSplitResidualFirst, &[1; 5]);
    let legs = basis.legs(&basis.request.execute().unwrap()).unwrap();
    assert_eq!(legs.len(), 2);
    assert_eq!(legs[1].account_ref, VId(11));
    assert!(legs.iter().all(|leg| leg.amount.mantissa > 0));
    let decoded = AllocationPosting::decode_record(&basis.record_bytes().unwrap()).unwrap();
    assert_eq!(decoded.request.targets.len(), 5);
    assert_eq!(decoded, basis);
}

#[test]
fn signed_rounding_corrections_change_side_not_the_total_or_the_recipient() {
    let mut basis = basis(
        1,
        AllocationMethod::ProRataResidualToNamed {
            rounding: RoundingLaw::Ceiling,
            recipient: 12,
        },
        &[1; 3],
    );
    for source_side in [Side::Debit, Side::Credit] {
        basis.source_side = source_side;
        let legs = basis.legs(&basis.request.execute().unwrap()).unwrap();
        assert_eq!(legs[0].side, source_side);
        assert_eq!(legs[1].side, opposite(source_side));
        assert_eq!(legs[2].side, source_side);
        assert_eq!(legs[2].account_ref, VId(12));
        assert_eq!(legs[3].side, opposite(source_side));
        assert!(
            legs.iter()
                .all(|leg| leg.amount == Amount::new(UnitId(7), 1))
        );
        let total = EntryPayload::fold_unit_totals(&legs).unwrap();
        assert_eq!((total[0].debits, total[0].credits), (2, 2));
    }
}

#[test]
fn driver_commitment_is_book_scoped_and_sensitive_to_every_basis_choice() {
    let basis = basis(10_000, AllocationMethod::LargestRemainder, &[1; 3]);
    let book = Id128([1; 16]);
    let expected = basis.driver_evidence(book).unwrap();
    assert_eq!(
        expected.doc_commit,
        doc_commit(21, &basis.basis_bytes().unwrap())
    );
    assert_eq!(expected.role, 1);
    let other = basis.driver_evidence(Id128([2; 16])).unwrap();
    assert_ne!(expected.document_oid, other.document_oid);
    assert_eq!(expected.doc_commit, other.doc_commit);
    let mut changed = basis.clone();
    changed.request.targets.swap(0, 1);
    assert_ne!(expected, changed.driver_evidence(book).unwrap());
    changed = basis.clone();
    changed.source_side = Side::Debit;
    assert_ne!(expected, changed.driver_evidence(book).unwrap());
    changed = basis.clone();
    changed.dimensions = vec![(1, VId(55))];
    assert_ne!(expected, changed.driver_evidence(book).unwrap());
    changed = basis.clone();
    changed.request.targets[0].basis = 2;
    assert_ne!(
        basis.basis_digest().unwrap(),
        changed.basis_digest().unwrap()
    );
    assert_eq!(basis.law_digest(), changed.law_digest());
    changed.request.method = AllocationMethod::Waterfall;
    assert_ne!(basis.law_digest(), changed.law_digest());
}

#[test]
fn record_roundtrips_and_rejects_every_truncation_and_digest_mutation() {
    let basis = basis(7, AllocationMethod::LargestRemainder, &[1, 0, 2]);
    let bytes = basis.record_bytes().unwrap();
    assert_eq!(AllocationPosting::decode_record(&bytes).unwrap(), basis);
    for cut in 0..bytes.len() {
        assert!(
            AllocationPosting::decode_record(&bytes[..cut]).is_err(),
            "cut {cut}"
        );
    }
    for index in bytes.len() - 64..bytes.len() {
        let mut changed = bytes.clone();
        changed[index] ^= 1;
        assert!(
            AllocationPosting::decode_record(&changed).is_err(),
            "digest byte {index}"
        );
    }
    let mut trailing = bytes;
    trailing.push(0);
    assert!(AllocationPosting::decode_record(&trailing).is_err());
}

#[test]
fn posting_scope_refuses_invalid_targets_dimensions_totals_and_versions() {
    let original = basis(7, AllocationMethod::LargestRemainder, &[1; 3]);
    for total in [0, -1, i128::MIN] {
        let mut bad = original.clone();
        bad.request.total.mantissa = total;
        assert!(bad.basis_bytes().is_err());
    }
    let mut bad = original.clone();
    bad.source = VId(11);
    assert!(bad.basis_bytes().is_err());
    let mut bad = original.clone();
    bad.request.targets[1].id = 11;
    assert!(bad.basis_bytes().is_err());
    for dimensions in [
        vec![(1, VId(1)), (1, VId(2))],
        vec![(2, VId(2)), (1, VId(1))],
    ] {
        let mut bad = original.clone();
        bad.dimensions = dimensions;
        assert!(bad.basis_bytes().is_err());
    }
    assert!(
        basis(
            7,
            AllocationMethod::LargestRemainder,
            &vec![1; MAX_POSTING_TARGETS + 1]
        )
        .basis_bytes()
        .is_err()
    );
    let mut bytes = original.basis_bytes().unwrap();
    bytes[15..17].copy_from_slice(&2u16.to_le_bytes());
    assert!(AllocationPosting::decode_basis(&bytes).is_err());
    let mut bytes = original.basis_bytes().unwrap();
    bytes[33] = 2;
    assert!(AllocationPosting::decode_basis(&bytes).is_err());
    assert!(AllocationPosting::decode_record(&vec![0; MAX_EXTENSION_BYTES + 1]).is_err());
}

#[test]
fn maximum_posting_basis_fits_the_existing_entry_extension_limit() {
    let mut basis = basis(
        i128::MAX,
        AllocationMethod::LargestRemainder,
        &vec![u128::MAX; MAX_POSTING_TARGETS],
    );
    basis.dimensions = (0..64).map(|id| (id, VId(u128::from(id) + 1))).collect();
    let encoded = basis.record_bytes().unwrap();
    assert!(encoded.len() < MAX_EXTENSION_BYTES);
    assert_eq!(AllocationPosting::decode_record(&encoded).unwrap(), basis);
    let legs = basis.legs(&basis.request.execute().unwrap()).unwrap();
    assert_eq!(legs.len(), MAX_POSTING_TARGETS + 1);
    assert!(legs.iter().all(|leg| leg.dimension_set == basis.dimensions));
    let total = EntryPayload::fold_unit_totals(&legs).unwrap();
    assert_eq!((total[0].debits, total[0].credits), (i128::MAX, i128::MAX));
}

#[test]
fn schema_registry_matches_the_live_posting_format() {
    let schema = fa_registry::toml::parse(include_str!(
        "../../../../registries/object_schemas/allocation.toml"
    ))
    .unwrap();
    let integer = |name| {
        schema
            .root
            .get(name)
            .and_then(fa_registry::toml::Value::as_int)
            .unwrap()
    };
    assert_eq!(
        integer("entry_extension_tag"),
        i128::from(ALLOCATION_EXTENSION)
    );
    assert_eq!(
        integer("entry_schema_minor"),
        i128::from(ALLOCATION_SCHEMA_MINOR)
    );
    // A writer seals only the minors it knows (fa-hoi5): the posting rides a
    // tag the entry model registers at that minor, never a newer minor's
    // unknown tag.
    assert!(integer("entry_schema_minor") <= i128::from(fa_model::entry::SCHEMA_MINOR));
    assert!(fa_model::entry::KNOWN_EXTENSION_TAGS.contains(&ALLOCATION_EXTENSION));
    assert_eq!(integer("max_targets"), MAX_POSTING_TARGETS as i128);
    assert_eq!(
        integer("document_kind"),
        i128::from(ALLOCATION_DOCUMENT_KIND)
    );
    assert_eq!(
        integer("evidence_role"),
        i128::from(ALLOCATION_EVIDENCE_ROLE)
    );
}

#[test]
fn canonical_driver_matches_an_independent_binary_layout_vector() {
    let basis = basis(10_000, AllocationMethod::LargestRemainder, &[1; 3]);
    let expected = concat!(
        "46412d414c4c4f432d42415349530001000a0000000000000000000000000000",
        "0001000000009100000046412d414c4c4f432d52455155455354000100000001",
        "0001000700000010270000000000000000000000000000030000000b00000000",
        "0000000000000000000000010000000000000000000000000000000c00000000",
        "0000000000000000000000010000000000000000000000000000000d00000000",
        "000000000000000000000001000000000000000000000000000000",
    );
    let bytes: Vec<u8> = expected
        .as_bytes()
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| u8::from_str_radix(core::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect();
    assert_eq!(basis.basis_bytes().unwrap(), bytes);
    assert_eq!(AllocationPosting::decode_basis(&bytes).unwrap(), basis);
}

#[test]
fn journal_turnover_overflow_is_refused_even_when_signed_allocation_conserves() {
    let basis = basis(
        i128::MAX,
        AllocationMethod::ProRataResidualToNamed {
            rounding: RoundingLaw::Ceiling,
            recipient: 11,
        },
        &[0, 1, 1],
    );
    let result = basis.request.execute().unwrap();
    assert_eq!(result.shares()[0].mantissa, -1);
    let legs = basis.legs(&result).unwrap();
    assert!(matches!(
        EntryPayload::fold_unit_totals(&legs),
        Err(fa_model::EntryError::Overflow)
    ));
    // proposal() uses this same checked fold before returning any EntryPayload.
}

#[test]
fn balance_source_contribution_cap_counts_after_dimension_filtering_and_preserves_corruption_checks()
 {
    use crate::rows::{scalar_bytes, scalar_text};
    use asupersync::Budget;
    use asupersync::runtime::RuntimeBuilder;
    use fa_model::symbols::{property, relation};
    use fa_model::{EntryOrigin, Erasable, Oid};
    use fa_time::{DateDay, PeriodKind, PeriodState};
    use fgdb::{MemVfs, WriteBatch};
    use fgdb_types::{CanonicalScalar, PurposeContexts};

    let runtime = RuntimeBuilder::current_thread().build().expect("runtime");
    let root_cx = runtime.request_cx_with_budget(Budget::INFINITE);
    let ctx = PurposeContexts::narrow_runtime_root(&root_cx);
    let vfs = MemVfs::new().expect("mem vfs");
    let keys = fgdb::DatabaseKeys::new(
        [0x61; 32],
        fgdb_types::ids::DatabaseSecurityNamespaceId([0x62; 32]),
        [0x63; 32],
    );
    let mut db = runtime
        .block_on(Database::create_with_vfs(
            &ctx.commit(),
            vfs.clone(),
            vfs.database_dir(),
            keys,
        ))
        .expect("create db");

    let units = fa_money::UnitRegistry::with_defaults();
    let usd = units.lookup("USD").expect("USD");
    let calendar = fa_time::FiscalCalendar::monthly("cal", 1, 1).expect("cal");
    let period_code = "FY2026-P01";
    let day = DateDay::from_ymd(2026, 1, 15).expect("day");
    let period_def = calendar
        .periods_for_year(2026)
        .expect("2026 periods")
        .into_iter()
        .find(|p| p.code == period_code)
        .expect("FY2026-P01");

    let book_id = Id128([0x64; 16]);
    let spec = crate::genesis::BookSpec {
        book_id,
        name: "Allocation Cap Test".into(),
        base_unit: usd,
        calendar: calendar.clone(),
        time_zone_policy: None,
        entities: Vec::new(),
        opening_date: None,
    };
    let symbols = fa_model::SymbolTable::compiled();
    runtime
        .block_on(crate::create_book(&mut db, &ctx, &spec, &units, &symbols))
        .expect("create book");
    let book = BookContext {
        book_id,
        calendar,
        units,
        seal_key: fa_model::SealKey([0x65; 32]),
        symbols,
    };

    let source_account = fa_model::account_vid(book_id, "5000");
    let offset_account = fa_model::account_vid(book_id, "1000");
    let pvid = period_vid(&book.calendar.id, period_code);
    {
        let mut batch = WriteBatch::new(relation::IN_BOOK);
        let mut p_props = vec![
            (
                property::CALENDAR_ID,
                scalar_text("period.calendar_id", &book.calendar.id).expect("cal"),
            ),
            (
                property::CODE,
                scalar_text("period.code", period_code).expect("code"),
            ),
            (
                property::FISCAL_YEAR,
                CanonicalScalar::Int(i64::from(period_def.fiscal_year)),
            ),
            (
                property::ORDINAL,
                CanonicalScalar::Int(i64::from(period_def.ordinal)),
            ),
            (
                property::PERIOD_KIND,
                CanonicalScalar::Int(crate::rows::kind_tag(PeriodKind::Normal)),
            ),
            (
                property::PERIOD_START,
                CanonicalScalar::Int(i64::from(period_def.start.0)),
            ),
            (
                property::PERIOD_END,
                CanonicalScalar::Int(i64::from(period_def.end.0)),
            ),
            (
                property::STATE,
                CanonicalScalar::Int(i64::from(PeriodState::Open.tag())),
            ),
        ];
        p_props.sort_by_key(|(k, _)| k.0);
        batch.create_vertex(pvid, vec![label::PERIOD], p_props);

        let mut a_props = vec![
            (
                property::CODE,
                scalar_text("account.code", "5000").expect("code"),
            ),
            (
                property::NAME,
                scalar_text("account.name", "Overhead").expect("name"),
            ),
            (property::ACCOUNT_TYPE, CanonicalScalar::Int(5)),
            (property::NORMAL_BALANCE, CanonicalScalar::Int(0)),
            (property::POSTING, CanonicalScalar::Int(1)),
            (
                property::UNIT_POLICY,
                CanonicalScalar::Int(crate::UnitPolicy::AnyCurrency.mirror()),
            ),
        ];
        a_props.sort_by_key(|(k, _)| k.0);
        batch.create_vertex(source_account, vec![label::ACCOUNT], a_props);
        runtime
            .block_on(db.write(&ctx.commit(), batch))
            .expect("create period and account");
    }

    let write_entry = |db: &mut Database<MemVfs>,
                       id_num: u128,
                       mantissa: i128,
                       dimensions: Vec<(u32, VId)>,
                       origin: EntryOrigin|
     -> CommitSeq {
        let legs = vec![
            LegPayload {
                account_ref: source_account,
                side: Side::Debit,
                amount: Amount::new(usd, mantissa),
                base_amount: None,
                dimension_set: dimensions.clone(),
                settles: Vec::new(),
                memo: None,
            },
            LegPayload {
                account_ref: offset_account,
                side: Side::Credit,
                amount: Amount::new(usd, mantissa),
                base_amount: None,
                dimension_set: dimensions,
                settles: Vec::new(),
                memo: None,
            },
        ];
        let unit_totals = EntryPayload::fold_unit_totals(&legs).expect("unit totals");
        let entry = EntryPayload {
            schema_minor: fa_model::entry::SCHEMA_MINOR,
            book_id: book.book_id,
            branch_id: Id128::TRUNK,
            class: EntryClass::ORIGINAL,
            effective_date: day,
            document_date: None,
            description: Erasable::seal(
                &format!("alloc-src-{id_num}"),
                None,
                &book.seal_key,
                [0x66; 32],
                [0x67; 24],
            ),
            effective_period: None,
            unit_totals,
            legs,
            control: None,
            base_totals: None,
            idempotency_key: format!("alloc-cap-{id_num}").into_bytes(),
            origin,
            principal_ref: VId(300),
            session_ref: None,
            evidence: Vec::new(),
            supersession: Vec::new(),
            pending: None,
            external_ids: Vec::new(),
            tags: Vec::new(),
            extensions: Vec::new(),
        }
        .seal(Vec::new(), None)
        .expect("seal entry");
        let mut batch = WriteBatch::new(relation::IN_BOOK);
        batch.create_vertex(
            VId(0xA100 + id_num),
            vec![label::ENTRY],
            vec![
                (
                    property::BOOK_ID,
                    scalar_bytes("entry.book", book.book_id.0.to_vec()).expect("book"),
                ),
                (
                    property::FA_PAYLOAD,
                    scalar_bytes("entry.payload", entry.encode().expect("encode"))
                        .expect("payload"),
                ),
            ],
        );
        runtime
            .block_on(db.write(&ctx.commit(), batch))
            .expect("commit entry")
    };

    let dim_target = vec![(1, VId(101))];
    let dim_other = vec![(1, VId(202))];
    let cap = 4usize;
    let cap_read = Capability::embedded(VId(300), &["read"]).expect("read cap");
    let intent_origin = || EntryOrigin::Intent {
        intent_oid: Oid([0x68; 32]),
        intent_kind: 1,
    };

    // 12 unselected-dimension legs (3x cap) + 3 selected legs (cap - 1).
    for i in 1..=12u128 {
        write_entry(&mut db, i, 50, dim_other.clone(), intent_origin());
    }
    for i in 13..=15u128 {
        write_entry(&mut db, i, 100, dim_target.clone(), intent_origin());
    }
    let at_below = db.frontier().expect("frontier below");
    let selector = BalanceSourceSelector {
        account: source_account,
        period: period_code,
        unit: usd,
        dimensions: &dim_target,
    };
    let below = observe_balance_source_with_cap(
        &db,
        &ctx.query(),
        &book,
        &cap_read,
        at_below,
        BalanceSourceSelector {
            account: selector.account,
            period: selector.period,
            unit: selector.unit,
            dimensions: selector.dimensions,
        },
        cap,
    )
    .expect("kernel ok")
    .expect("cap-1 selected with 3x cap unselected must succeed");
    let below_default = observe_balance_source(
        &db,
        &ctx.query(),
        &book,
        &cap_read,
        at_below,
        BalanceSourceSelector {
            account: selector.account,
            period: selector.period,
            unit: selector.unit,
            dimensions: selector.dimensions,
        },
    )
    .expect("kernel ok")
    .expect("default cap succeeds");
    assert_eq!(below.contributions, cap - 1);
    assert_eq!(below.debits, 300);
    assert_eq!(below.credits, 0);
    assert_eq!(below.digest, below_default.digest);

    // Exact cap (4 selected + 12 unselected = 16 total): admitted.
    let at_exact = write_entry(&mut db, 16, 100, dim_target.clone(), intent_origin());
    let exact = observe_balance_source_with_cap(
        &db,
        &ctx.query(),
        &book,
        &cap_read,
        at_exact,
        BalanceSourceSelector {
            account: selector.account,
            period: selector.period,
            unit: selector.unit,
            dimensions: selector.dimensions,
        },
        cap,
    )
    .expect("kernel ok")
    .expect("exact cap must succeed");
    let exact_default = observe_balance_source(
        &db,
        &ctx.query(),
        &book,
        &cap_read,
        at_exact,
        BalanceSourceSelector {
            account: selector.account,
            period: selector.period,
            unit: selector.unit,
            dimensions: selector.dimensions,
        },
    )
    .expect("kernel ok")
    .expect("default cap succeeds");
    assert_eq!(exact.contributions, cap);
    assert_eq!(exact.debits, 400);
    assert_eq!(exact.credits, 0);
    assert_eq!(exact.digest, exact_default.digest);

    // cap + 1 (5 selected): refused with typed FA-REF-100 (exit 2), never exit 5.
    let at_over = write_entry(&mut db, 17, 100, dim_target.clone(), intent_origin());
    let refusal = observe_balance_source_with_cap(
        &db,
        &ctx.query(),
        &book,
        &cap_read,
        at_over,
        BalanceSourceSelector {
            account: selector.account,
            period: selector.period,
            unit: selector.unit,
            dimensions: selector.dimensions,
        },
        cap,
    )
    .expect("kernel ok")
    .expect_err("cap+1 selected must refuse");
    assert_eq!(refusal.code, code::STRUCTURE);
    assert_eq!(refusal.exit, exit::USAGE);
    assert!(refusal.message.contains("contribution bound (4)"));
    assert!(refusal.fix.contains("MAX_BALANCE_ALLOCATION_CONTRIBUTIONS"));
    let over_default = observe_balance_source(
        &db,
        &ctx.query(),
        &book,
        &cap_read,
        at_over,
        BalanceSourceSelector {
            account: selector.account,
            period: selector.period,
            unit: selector.unit,
            dimensions: selector.dimensions,
        },
    )
    .expect("kernel ok")
    .expect("default cap admits 5");
    assert_eq!(over_default.contributions, cap + 1);
    assert_eq!(over_default.debits, 500);

    // Planted negative control: a visible migrated entry on an UNSELECTED
    // dimension whose MigrationRun lacks a later MigrationControl::FINALIZE
    // entry must still fail with KernelError::Corrupt rather than being
    // silently ignored by post-filter cap accounting.
    let run_body = crate::migration::RunBody {
        book_id: book.book_id,
        run_key: "alloc-unselected-mig".into(),
        source_system: "LegacyERP".into(),
        mode: crate::migration::RunMode::OpeningOnly,
        trial_balance: Oid([0x69; 32]),
        opening_date: day,
        lines: Vec::new(),
        periods: Vec::new(),
        detail_base: Vec::new(),
        sole_opening_source: false,
    };
    let run_vid = run_body.vid();
    {
        let mut batch = WriteBatch::new(relation::IN_BOOK);
        let mut props = vec![
            (
                property::BOOK_ID,
                scalar_bytes("run.book", book.book_id.0.to_vec()).expect("book"),
            ),
            (
                property::FA_PAYLOAD,
                scalar_bytes("run.payload", run_body.canonical_bytes().expect("body"))
                    .expect("payload"),
            ),
            (
                property::FA_DIGEST,
                scalar_bytes("run.digest", run_body.digest().expect("digest").to_vec())
                    .expect("digest"),
            ),
            (
                property::CODE,
                scalar_text("run.code", &run_body.run_key).expect("code"),
            ),
            (
                property::STATE,
                CanonicalScalar::Int(i64::from(crate::migration::RunState::Finalized.tag())),
            ),
        ];
        props.sort_by_key(|(k, _)| k.0);
        batch.create_vertex(run_vid, vec![label::MIGRATION_RUN], props);
        runtime
            .block_on(db.write(&ctx.commit(), batch))
            .expect("write finalized migration run without finalize control");
    }
    let at_corrupt = write_entry(
        &mut db,
        18,
        50,
        dim_other,
        EntryOrigin::Migration {
            run_ref: run_vid,
            source_system: "LegacyERP".into(),
            source_id: Erasable::seal(
                &"ALLOC-UNSELECTED-MIG-1".to_string(),
                None,
                &book.seal_key,
                [0x6A; 32],
                [0x6B; 24],
            ),
            source_recorded_at_ns: None,
            source_entered_by: None,
            source_approved_by: None,
            batch_oid: Oid([0x6C; 32]),
        },
    );
    let corrupt_err = observe_balance_source_with_cap(
        &db,
        &ctx.query(),
        &book,
        &cap_read,
        at_corrupt,
        selector,
        cap + 2,
    )
    .expect_err("corrupt unselected migrated leg without finalization must fail with Corrupt");
    assert!(
        matches!(
            &corrupt_err,
            KernelError::Corrupt(msg) if msg.contains("lacks a later finalization")
        ),
        "expected Corrupt(lacks a later finalization), got {corrupt_err:?}"
    );
}
