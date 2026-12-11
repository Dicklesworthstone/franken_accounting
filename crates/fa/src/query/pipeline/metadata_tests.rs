//! Supersession metadata comes from authenticated Entry payloads, including
//! books whose native SUPERSEDES edges have no kind or reason properties.

use super::*;

fn reversal(
    f: &Fixture,
    original: &EntryPayload,
    target: EntryRef,
    key: &str,
    date: &str,
    reason: u16,
) -> EntryPayload {
    let mut proposal = original.clone();
    proposal.class = EntryClass::REVERSAL;
    proposal.effective_date = day(date);
    proposal.idempotency_key = key.as_bytes().to_vec();
    proposal.description = f.book.seal_text(key).unwrap();
    proposal.supersession = vec![Supersession {
        target,
        kind: SupersessionKind::Reverses,
        reason_code: reason,
    }];
    for leg in &mut proposal.legs {
        leg.side = match leg.side {
            Side::Debit => Side::Credit,
            Side::Credit => Side::Debit,
        };
    }
    proposal.unit_totals = EntryPayload::fold_unit_totals(&proposal.legs).unwrap();
    proposal
}

fn certify(f: &Fixture, statement: &str, at: CommitSeq) -> crate::query::CertifiedQuery {
    f.book
        .certify_query(
            PRINCIPAL,
            &cap(&["read", "produce"]),
            &format!("{statement} AS KNOWN AT {}", at.0),
        )
        .unwrap()
        .unwrap()
}

fn mixed_corrections() -> (Fixture, EntryRef, EntryRef, EntryRef, EntryRef) {
    let mut f = Fixture::new();
    let first = f.proposal(
        "metadata-invoice",
        "2026-03-01",
        f.usd,
        "ar",
        "sales",
        10_000,
    );
    let reversed = f.post(first.clone());
    let correction = f.post(reversal(
        &f,
        &first,
        reversed,
        "metadata-reversal",
        "2026-03-02",
        4,
    ));
    let reclassified = f.post(f.proposal(
        "metadata-second-invoice",
        "2026-03-03",
        f.usd,
        "ar",
        "sales",
        20_000,
    ));
    let mut proposal = f.proposal(
        "metadata-reclassification",
        "2026-03-04",
        f.usd,
        "cash",
        "ar",
        5_000,
    );
    proposal.class = EntryClass::RECLASSIFICATION;
    proposal.supersession = vec![Supersession {
        target: reclassified,
        kind: SupersessionKind::Reclassifies,
        reason_code: 2,
    }];
    let reclassification = f.post(proposal);
    (f, reversed, correction, reclassified, reclassification)
}

#[test]
fn lineage_metadata_filters_legacy_edges_and_replays_the_selected_prefix() {
    let mut f = Fixture::new();
    // The ordinary posting kernel still writes empty-property SUPERSEDES
    // edges. Neither name exists in the durable symbol table: success must
    // derive their values from the immutable supersession payload.
    let symbols = fa_model::symbols::SymbolTable::compiled();
    assert!(symbols.property("kind").is_none());
    assert!(symbols.property("reason_code").is_none());

    let original = f.proposal(
        "historical-metadata",
        "2026-03-01",
        f.usd,
        "ar",
        "sales",
        10_000,
    );
    let target = f.post(original.clone());
    let before = f.book.head().unwrap();
    let statement = "MATCH (e:Entry)-[s:SUPERSEDES {kind:'Reverses', reason_code:4}]->(t:Entry) CALL fa.lineage_net(t) YIELD net_legs RETURN t, e, s.kind AS kind, s.reason_code AS reason, net_legs AS positions FOR PERIOD 'FY2026-P03' EFFECTIVE AT '2026-03-31'";
    let empty = certify(&f, statement, before);
    assert!(empty.rows.rows.is_empty());

    f.book
        .transition_period(
            "FY2026-P04",
            PeriodTransition::Open,
            PRINCIPAL,
            1,
            b"open-april-metadata",
            &cap(&["close"]),
        )
        .unwrap()
        .unwrap();
    let reversed_proposal = reversal(
        &f,
        &original,
        target,
        "historical-metadata-reversal",
        "2026-04-01",
        4,
    );
    let reversed = f.post(reversed_proposal.clone());
    let at = f.book.head().unwrap();
    let issued = certify(&f, statement, at);
    assert_eq!(
        issued.rows.columns,
        ["t", "e", "kind", "reason", "positions"]
    );
    assert_eq!(issued.rows.rows.len(), 1);
    let row = &issued.rows.rows[0];
    assert_eq!(row[0], QueryCell::Vertex(target.vid));
    assert_eq!(row[1], QueryCell::Vertex(reversed.vid));
    assert_eq!(row[2], QueryCell::Text("Reverses".into()));
    assert_eq!(row[3], QueryCell::Int(4));
    let ar = lineage_position(&row[4], "ar", f.usd);
    assert_eq!(
        lineage_field(ar, "net"),
        &QueryCell::Text("0.00 USD".into())
    );
    assert_eq!(
        lineage_field(ar, "debits"),
        &QueryCell::Text("100.00 USD".into())
    );
    assert_eq!(
        lineage_field(ar, "credits"),
        &QueryCell::Text("100.00 USD".into())
    );
    assert_eq!(issued.certificate.format(), QUERY_CERTIFICATE_FORMAT_V2);
    assert_eq!(
        issued
            .certificate
            .pipeline_source()
            .unwrap()
            .plan
            .snapshot_seq,
        at
    );
    assert_eq!(issued.certificate.native().plan.snapshot_seq, at);

    // A later correction restores the same component. Its own target is in
    // April and is excluded by the March selector, while its accounting
    // effect belongs to the selected original's complete lineage.
    f.post(reversal(
        &f,
        &reversed_proposal,
        reversed,
        "historical-metadata-revival",
        "2026-04-02",
        1,
    ));
    let later = f.book.head().unwrap();
    let current = certify(&f, statement, later);
    assert_eq!(current.rows.rows.len(), 1);
    assert_eq!(
        lineage_field(
            lineage_position(&current.rows.rows[0][4], "ar", f.usd),
            "net"
        ),
        &QueryCell::Text("100.00 USD".into())
    );
    assert_eq!(certify(&f, statement, at), issued);
    assert_eq!(certify(&f, statement, before), empty);
    for original in [&empty, &issued] {
        let bytes = original.certificate.canonical_bytes().unwrap();
        let decoded = QueryCertificate::decode(&bytes).unwrap();
        assert_eq!(
            f.book
                .replay_query(PRINCIPAL, &cap(&["read"]), &decoded)
                .unwrap()
                .unwrap(),
            original.rows
        );
    }

    // Substitute a valid later parameter commitment and repair the outer
    // certificate digest. Replay must reconstruct the original historical
    // metadata and net positions instead of accepting the supplied hash.
    assert_ne!(
        issued.certificate.parameters_digest(),
        current.certificate.parameters_digest()
    );
    let certificate = &issued.certificate;
    let mut w = fa_model::Writer::new();
    w.bytes(QUERY_CERTIFICATE_FORMAT_V2)
        .bytes(&certificate.source_certificate().canonical_bytes().unwrap())
        .str(certificate.statement())
        .bytes(&certificate.pipeline_source().unwrap().canonical_bytes())
        .fixed(current.certificate.parameters_digest().unwrap())
        .bytes(&certificate.native().canonical_bytes())
        .bytes(certificate.output());
    let mut forged = w.finish().unwrap();
    let digest = fa_model::domain_digest(b"fa:query-certificate-digest:v2", &[&forged]);
    forged.extend_from_slice(&digest);
    let forged = QueryCertificate::decode(&forged).expect("repaired framing and outer digest");
    let refusal = f
        .book
        .replay_query(PRINCIPAL, &cap(&["read"]), &forged)
        .unwrap()
        .unwrap_err();
    assert_eq!(refusal.code, "FA-REF-150");
    assert_eq!(refusal.exit, fa_journal::exit::VERIFICATION);
    assert!(
        refusal
            .message
            .contains("regenerated lineage_net parameters"),
        "{refusal:?}"
    );
    assert_eq!(
        f.book.head().unwrap(),
        later,
        "query, certification and replay remain read-only"
    );
}

#[test]
fn lineage_metadata_preserves_kinds_reasons_carried_text_and_native_row_operations() {
    let (f, reversed, reversal, reclassified, reclassification) = mixed_corrections();
    let at = f.book.head().unwrap();
    let statement = "MATCH (e:Entry)-[s:SUPERSEDES]->(t:Entry)-[:IN_PERIOD]->(p:Period) CALL fa.lineage_net(t) YIELD net_legs WHERE s.reason_code >= 2 RETURN t AS target, e AS correction, s.kind AS kind, s.reason_code AS reason, p.code AS period, 's.kind:s.reason_code' AS literal, net_legs AS positions ORDER BY s.reason_code DESC";
    let issued = certify(&f, statement, at);
    assert_eq!(
        issued.rows.columns,
        [
            "target",
            "correction",
            "kind",
            "reason",
            "period",
            "literal",
            "positions"
        ]
    );
    assert_eq!(issued.rows.rows.len(), 2);
    for (row, target, correction, kind, reason, net) in [
        (
            &issued.rows.rows[0],
            reversed,
            reversal,
            "Reverses",
            4,
            "0.00 USD",
        ),
        (
            &issued.rows.rows[1],
            reclassified,
            reclassification,
            "Reclassifies",
            2,
            "150.00 USD",
        ),
    ] {
        assert_eq!(row[0], QueryCell::Vertex(target.vid));
        assert_eq!(row[1], QueryCell::Vertex(correction.vid));
        assert_eq!(row[2], QueryCell::Text(kind.into()));
        assert_eq!(row[3], QueryCell::Int(reason));
        assert_eq!(row[4], QueryCell::Text("FY2026-P03".into()));
        assert_eq!(row[5], QueryCell::Text("s.kind:s.reason_code".into()));
        assert_eq!(
            lineage_field(lineage_position(&row[6], "ar", f.usd), "net"),
            &QueryCell::Text(net.into())
        );
    }
    let page = f.lineage(&format!("{statement} SKIP 1 LIMIT 1"), at);
    assert_eq!(page.rows, vec![issued.rows.rows[1].clone()]);
    assert_eq!(
        f.book
            .replay_query(PRINCIPAL, &cap(&["read"]), &issued.certificate)
            .unwrap()
            .unwrap(),
        issued.rows
    );

    for pattern in [
        "s:SUPERSEDES {kind:'Restates'}",
        "s:SUPERSEDES {kind:'Reclassifies', reason_code:4}",
    ] {
        let query = format!(
            "MATCH (e:Entry)-[{pattern}]->(t:Entry) CALL fa.lineage_net(t) YIELD net_legs RETURN s.kind, s.reason_code, net_legs"
        );
        assert!(f.lineage(&query, at).rows.is_empty());
    }
    assert_eq!(f.book.head().unwrap(), at);
}

#[test]
fn lineage_metadata_binds_each_named_edge_to_its_own_entry_pair() {
    let (f, reversed, _, reclassified, _) = mixed_corrections();
    let at = f.book.head().unwrap();
    let statement = "MATCH (a:Entry)-[sa:SUPERSEDES]->(ta:Entry), (b:Entry)-[sb:SUPERSEDES]->(tb:Entry) CALL fa.lineage_net(ta) YIELD net_legs WHERE sa.reason_code = 4 AND sb.reason_code = 2 RETURN ta, tb, sa.kind AS first_kind, sb.kind AS second_kind, sa.reason_code AS first_reason, sb.reason_code AS second_reason, net_legs";
    let issued = certify(&f, statement, at);
    assert_eq!(issued.rows.rows.len(), 1);
    let row = &issued.rows.rows[0];
    assert_eq!(
        row[..6],
        [
            QueryCell::Vertex(reversed.vid),
            QueryCell::Vertex(reclassified.vid),
            QueryCell::Text("Reverses".into()),
            QueryCell::Text("Reclassifies".into()),
            QueryCell::Int(4),
            QueryCell::Int(2),
        ]
    );
    assert_eq!(
        lineage_field(lineage_position(&row[6], "ar", f.usd), "net"),
        &QueryCell::Text("0.00 USD".into())
    );
    assert_eq!(
        f.book
            .replay_query(PRINCIPAL, &cap(&["read"]), &issued.certificate)
            .unwrap()
            .unwrap(),
        issued.rows
    );
    assert_eq!(f.book.head().unwrap(), at);
}

#[test]
fn lineage_metadata_keeps_current_authority_and_known_at_caveats() {
    let (f, _, _, _, _) = mixed_corrections();
    let at = f.book.head().unwrap();
    let statement = "MATCH (e:Entry)-[s:SUPERSEDES {kind:'Reverses'}]->(t:Entry) CALL fa.lineage_net(t) YIELD net_legs RETURN s.kind, s.reason_code, net_legs";
    let issued = certify(&f, statement, at);
    let fa_query::Selection::Native(native) = fa_query::rewrite(statement).unwrap().selection
    else {
        panic!("native lineage metadata pipeline");
    };
    for capability in [
        cap(&["produce"]),
        cap(&["read", "produce"]).for_accounts(&["ar"]).unwrap(),
        cap(&["read", "produce"]).known_at_most(CommitSeq(at.0 - 1)),
    ] {
        let denied = f
            .book
            .query_native_for(PRINCIPAL, &capability, &native, at, None)
            .unwrap()
            .unwrap_err();
        assert_ne!(
            denied.code,
            code::QUERY_PROFILE,
            "authority must precede metadata derivation: {denied:?}"
        );
        let denied = f
            .book
            .replay_query(PRINCIPAL, &capability, &issued.certificate)
            .unwrap()
            .unwrap_err();
        assert_ne!(
            denied.code, "FA-REF-150",
            "replay must authorize before inspecting protected metadata: {denied:?}"
        );
    }
    let allowed = cap(&["read"]).known_at_most(at);
    let visible = f
        .book
        .query_native_for(PRINCIPAL, &allowed, &native, at, None)
        .unwrap()
        .unwrap();
    assert_eq!(visible.rows, issued.rows.rows);
    assert_eq!(visible.columns, issued.rows.columns);
    assert_eq!(visible.known_at, at);
    assert_eq!(
        f.book.head().unwrap(),
        at,
        "refused reads cannot publish an outcome"
    );
}

#[test]
fn lineage_metadata_before_call_preserves_complete_predicates_and_carried_properties() {
    let (f, _, _, reclassified, reclassification) = mixed_corrections();
    let at = f.book.head().unwrap();
    let source = "MATCH (e:Entry)-[s:SUPERSEDES]->(t:Entry)-[:IN_PERIOD]->(p:Period)";
    let predicate = "s.kind = 'Reverses' AND p.code = 'FY2026-P03' OR s.reason_code = 2";
    let returned = "RETURN t, e, s.kind AS kind, s.reason_code AS reason, p.code AS period, net_legs ORDER BY reason DESC";
    let before = format!(
        "{source} WHERE {predicate} CALL fa.lineage_net(t) YIELD net_legs WHERE s.kind = 'Reclassifies' {returned}"
    );
    let after = format!(
        "{source} CALL fa.lineage_net(t) YIELD net_legs WHERE ({predicate}) AND s.kind = 'Reclassifies' {returned}"
    );
    let issued = certify(&f, &before, at);
    let equivalent = certify(&f, &after, at);
    assert_eq!(issued.rows.columns, equivalent.rows.columns);
    assert_eq!(issued.rows.rows, equivalent.rows.rows);
    assert_eq!(issued.rows.rows.len(), 1);
    let row = &issued.rows.rows[0];
    assert_eq!(row[0], QueryCell::Vertex(reclassified.vid));
    assert_eq!(row[1], QueryCell::Vertex(reclassification.vid));
    assert_eq!(row[2], QueryCell::Text("Reclassifies".into()));
    assert_eq!(row[3], QueryCell::Int(2));
    assert_eq!(row[4], QueryCell::Text("FY2026-P03".into()));
    assert_eq!(
        lineage_field(lineage_position(&row[5], "ar", f.usd), "net"),
        &QueryCell::Text("150.00 USD".into())
    );
    assert_eq!(
        f.book
            .replay_query(PRINCIPAL, &cap(&["read"]), &issued.certificate)
            .unwrap()
            .unwrap(),
        issued.rows
    );

    // The first predicate contains OR; the second contains an ordinary
    // historical property. Moving complete predicates must retain both AND
    // boundaries, and inline metadata remains another independent condition.
    let multiple = "MATCH (e:Entry)-[s:SUPERSEDES {kind:'Reclassifies'}]->(t:Entry) WHERE s.reason_code = 4 OR s.reason_code = 2 MATCH (t)-[:IN_PERIOD]->(p:Period) WHERE p.code = 'FY2026-P03' AND s.reason_code = 2 CALL fa.lineage_net(t) YIELD net_legs RETURN t, e, s.kind AS kind, s.reason_code AS reason, p.code AS period, net_legs ORDER BY reason DESC";
    let multiple = certify(&f, multiple, at);
    assert_eq!(multiple.rows.rows, issued.rows.rows);
    assert_eq!(
        f.book
            .replay_query(PRINCIPAL, &cap(&["read"]), &multiple.certificate)
            .unwrap()
            .unwrap(),
        multiple.rows
    );
    assert_eq!(f.book.head().unwrap(), at);
}
