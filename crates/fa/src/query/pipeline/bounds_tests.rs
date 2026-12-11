use super::tests::Fixture;
use super::*;

#[test]
fn pipeline_refuses_unrepresentable_amounts_and_parameter_overflow() {
    let mut f = Fixture::new();
    let invoice = f.post(f.proposal("invoice", "2026-03-01", f.usd, "ar", "sales", 1));
    let fa_query::Selection::Native(native) = fa_query::rewrite("MATCH (l:Leg) CALL fa.open_amount(l) YIELD open, age_days RETURN open EFFECTIVE AT '2026-03-31'").unwrap().selection else { panic!("native"); };
    let procedure = native.open_amount().unwrap();
    let mut items = f
        .book
        .open_items_as_of(None, DateDay::parse("2026-03-31").unwrap(), None)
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
        let refusal =
            lineage_parameters(f.book.context(), procedure, rows, &[], CommitSeq(1)).unwrap_err();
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
        CommitSeq(1),
    )
    .unwrap_err();
    assert_eq!(refusal.code, code::QUERY_PROFILE);
    assert!(refusal.message.contains("64 KiB"));
}
