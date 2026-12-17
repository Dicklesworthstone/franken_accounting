use super::tests::Fixture;
use super::*;

#[test]
fn pipeline_refuses_unrepresentable_amounts_and_parameter_overflow() {
    let mut f = Fixture::new();
    let invoice = f.post(f.proposal("invoice", "2026-03-01", f.usd, "ar", "sales", 1));
    let fa_query::Selection::Native(native) = fa_query::rewrite("MATCH (l:Leg) CALL fa.open_amount(l) YIELD open, age_days RETURN open EFFECTIVE AT '2026-03-31'").unwrap().selection else { panic!("native"); };
    let procedure = native.open_amount().unwrap();
    let read_cap = fa_policy::Capability::embedded(fgdb_types::VId(1), &["read"]).unwrap();
    let mut items = f
        .book
        .open_items_as_of(&read_cap, None, DateDay::parse("2026-03-31").unwrap(), None)
        .unwrap()
        .unwrap()
        .items;
    let leg = fa_journal::rows::leg_vid(invoice.vid, 0);
    let item = items
        .iter_mut()
        .find(|item| item.entry == invoice.vid && item.ordinal == 0)
        .unwrap();
    item.open = i128::MAX;
    let rows = || vec![vec![GraphAggregateValue::Value(GraphValue::Vertex(leg))]];
    let refusal = parameters(f.book.context(), procedure, rows(), &items).unwrap_err();
    assert_eq!(refusal.code, code::QUERY_AMOUNT_LAW);

    let fa_query::Selection::Native(native) = fa_query::rewrite("MATCH (l:Leg) CALL fa.open_amount(l) YIELD open, age_days RETURN l.amount_bytes EFFECTIVE AT '2026-03-31'").unwrap().selection else { panic!("native"); };
    let row = vec![
        GraphAggregateValue::Value(GraphValue::Vertex(leg)),
        GraphAggregateValue::Value(GraphValue::Scalar(
            CanonicalScalar::bytes(vec![0x95; MAX_PARAMETER_BYTES]).unwrap(),
        )),
    ];
    let refusal = parameters(
        f.book.context(),
        native.open_amount().unwrap(),
        vec![row],
        &[],
    )
    .unwrap_err();
    assert_eq!(refusal.code, code::QUERY_PROFILE);
    assert!(refusal.message.contains("64 KiB"));
}

#[test]
fn lineage_parameters_have_a_distinct_domain_and_validate_native_source_shape() {
    let f = Fixture::new();
    let fa_query::Selection::Native(lineage) =
        fa_query::rewrite("MATCH (e:Entry) CALL fa.lineage_net(e) YIELD net_legs RETURN net_legs")
            .unwrap()
            .selection
    else {
        panic!("native lineage");
    };
    let fa_query::Selection::Native(open) = fa_query::rewrite(
        "MATCH (l:Leg) CALL fa.open_amount(l) YIELD open, age_days RETURN open EFFECTIVE AT '2026-03-31'",
    )
    .unwrap()
    .selection else {
        panic!("native open amount");
    };
    let parameters = GqlParameters::new();
    assert_ne!(
        Procedure::of(&lineage)
            .unwrap()
            .parameters_digest(&parameters),
        Procedure::of(&open).unwrap().parameters_digest(&parameters)
    );
    let procedure = lineage.lineage_net().unwrap();
    for rows in [
        vec![Vec::new()],
        vec![vec![GraphAggregateValue::Value(GraphValue::Scalar(
            CanonicalScalar::Null,
        ))]],
        vec![vec![
            GraphAggregateValue::Value(GraphValue::Vertex(VId(1))),
            GraphAggregateValue::Value(GraphValue::Vertex(VId(2))),
        ]],
    ] {
        let refusal = lineage_parameters(
            f.book.context(),
            procedure,
            rows,
            &[],
            &BTreeMap::new(),
            CommitSeq(1),
        )
        .unwrap_err();
        assert_eq!(refusal.code, code::QUERY_PROFILE);
    }
}

#[test]
fn lineage_refuses_oversized_vectors_and_complete_carried_parameters() {
    let f = Fixture::new();
    let positions = (0..1_000)
        .map(|i| fa_palimpsest::NetPosition {
            account_ref: VId(i),
            unit: f.usd,
            dimension_set: Vec::new(),
            debits: 1,
            credits: 0,
            net_debit: 1,
        })
        .collect::<Vec<_>>();
    let refusal = net_legs(f.book.context(), &positions).unwrap_err();
    assert_eq!(refusal.code, code::QUERY_PROFILE);
    assert!(refusal.message.contains("64 KiB"));

    let fa_query::Selection::Native(native) = fa_query::rewrite(
        "MATCH (e:Entry) CALL fa.lineage_net(e) YIELD net_legs RETURN e.entry_digest, net_legs",
    )
    .unwrap()
    .selection
    else {
        panic!("native lineage");
    };
    let row = vec![
        GraphAggregateValue::Value(GraphValue::Vertex(VId(1))),
        GraphAggregateValue::Value(GraphValue::Scalar(
            CanonicalScalar::bytes(vec![0x95; MAX_PARAMETER_BYTES]).unwrap(),
        )),
    ];
    let refusal = lineage_parameters(
        f.book.context(),
        native.lineage_net().unwrap(),
        vec![row],
        &[],
        &BTreeMap::new(),
        CommitSeq(1),
    )
    .unwrap_err();
    assert_eq!(refusal.code, code::QUERY_PROFILE);
    assert!(refusal.message.contains("64 KiB"));
}

#[test]
fn supersession_metadata_authenticates_edges_targets_and_parameter_domains() {
    use fa_model::symbols::relation;
    use fa_model::{EntryClass, EntryRef, Supersession, SupersessionKind};

    let f = Fixture::new();
    let fa_query::Selection::Native(native) = fa_query::rewrite(
        "MATCH (e:Entry)-[s:SUPERSEDES]->(t:Entry) CALL fa.lineage_net(t) YIELD net_legs RETURN s.kind, s.reason_code, net_legs",
    )
    .unwrap()
    .selection else {
        panic!("native metadata pipeline");
    };
    let procedure = native.lineage_net().unwrap();
    let metadata = &procedure.supersessions()[0];
    let target_vid = VId(101);
    let correction_vid = VId(102);
    let target = f
        .proposal("target", "2026-03-01", f.usd, "ar", "sales", 100)
        .seal(Vec::new(), None)
        .unwrap();
    let mut proposal = f.proposal("correction", "2026-03-02", f.usd, "sales", "ar", 100);
    proposal.class = EntryClass::REVERSAL;
    proposal.supersession = vec![Supersession {
        target: EntryRef {
            vid: target_vid,
            entry_digest: target.entry_digest,
        },
        kind: SupersessionKind::Reverses,
        reason_code: u16::MAX,
    }];
    let correction = proposal.seal(Vec::new(), None).unwrap();
    let entries = BTreeMap::from([(target_vid, &target), (correction_vid, &correction)]);
    let mut row = vec![
        GraphAggregateValue::Value(GraphValue::Scalar(CanonicalScalar::Null));
        procedure.input_columns()
    ];
    row[metadata.correction_column()] =
        GraphAggregateValue::Value(GraphValue::Vertex(correction_vid));
    row[metadata.target_column()] = GraphAggregateValue::Value(GraphValue::Vertex(target_vid));
    row[metadata.edge_column()] = GraphAggregateValue::Value(GraphValue::Edge(
        fa_journal::rows::edge_id(relation::SUPERSEDES, correction_vid, target_vid),
    ));
    let fields = supersession::fields(metadata, &row, &entries).unwrap();
    assert_eq!(fields[0].0.as_ref(), metadata.kind_parameter());
    assert_eq!(
        fields[0].1,
        GraphValue::Scalar(CanonicalScalar::ucs_basic_text("Reverses").unwrap())
    );
    assert_eq!(fields[1].0.as_ref(), metadata.reason_code_parameter());
    assert_eq!(
        fields[1].1,
        GraphValue::Scalar(CanonicalScalar::Int(i64::from(u16::MAX)))
    );
    for (column, wrong) in [
        (metadata.correction_column(), GraphValue::Vertex(VId(999))),
        (metadata.target_column(), GraphValue::Vertex(VId(999))),
        (metadata.edge_column(), GraphValue::Edge(EId(999))),
        (metadata.edge_column(), GraphValue::Vertex(correction_vid)),
    ] {
        let mut bad = row.clone();
        bad[column] = GraphAggregateValue::Value(wrong);
        assert_eq!(
            supersession::fields(metadata, &bad, &entries)
                .unwrap_err()
                .code,
            code::QUERY_PROFILE
        );
    }
    for fault in 0..4 {
        let mut corrupt = correction.clone();
        match fault {
            0 => corrupt.proposal.supersession.clear(),
            1 => corrupt.proposal.supersession[0].target.entry_digest[0] ^= 1,
            2 => corrupt.proposal.supersession[0].target.vid = VId(999),
            _ => {
                let duplicate = corrupt.proposal.supersession[0];
                corrupt.proposal.supersession.push(duplicate);
            }
        }
        let entries = BTreeMap::from([(target_vid, &target), (correction_vid, &corrupt)]);
        assert!(supersession::fields(metadata, &row, &entries).is_err());
    }
    let fa_query::Selection::Native(plain) = fa_query::rewrite(
        "MATCH (e:Entry)-[s:SUPERSEDES]->(t:Entry) CALL fa.lineage_net(t) YIELD net_legs RETURN net_legs",
    )
    .unwrap()
    .selection else {
        panic!("plain lineage pipeline");
    };
    assert_ne!(
        Procedure::of(&native)
            .unwrap()
            .parameters_digest(&GqlParameters::new()),
        Procedure::of(&plain)
            .unwrap()
            .parameters_digest(&GqlParameters::new())
    );
}
