//! Independent fiscal-close commitments and hand-calculated carrying cohorts.
use super::*;

pub(super) fn chart() -> [(&'static str, u8); 4] {
    [("1000", 1), ("3000", 3), ("4000", 4), ("5000", 5)]
}

fn control(seq: u64, class: u16, day: i32, body: &[u8], key: &[u8]) -> Record {
    let mut w = prefix(class, day);
    w.count(0)
        .u8(1)
        .fixed(body)
        .count(0)
        .u8(0)
        .bytes(key)
        .u8(3)
        .u16(1)
        .fixed(&[0; 32])
        .u128(PRINCIPAL)
        .u8(0)
        .count(0)
        .count(0)
        .u8(0)
        .count(0)
        .count(0);
    finish(w, seq)
}

fn transition(seq: u64, from: u8, to: u8) -> Record {
    let mut body = Writer::default();
    body.u8(0)
        .bytes(b"cy")
        .bytes(b"FY1970-CLOSE")
        .u8(from)
        .u8(to)
        .u16(1)
        .u8(0);
    let original = control(seq, 16, 364, &body.buf, &seq.to_le_bytes());
    let mut header = prefix(16, 364);
    let len = header.buf.len();
    *header.buf.last_mut().unwrap() = 1;
    header
        .bytes(b"cy")
        .bytes(b"FY1970-CLOSE")
        .fixed(&original.bytes[len..original.len]);
    finish(header, seq)
}

fn route_body() -> Vec<u8> {
    let mut w = Writer::default();
    w.fixed(b"FA-CLOSING-ROUTES").u16(1).i32(0).count(2);
    let mut sources = [id("4000"), id("5000")];
    sources.sort();
    for source in sources {
        w.u128(source).u128(id("3000"));
    }
    w.buf
}

fn routes(seq: u64, key: &[u8]) -> Record {
    let mut body = Writer::default();
    body.u8(1).u16(12).bytes(&route_body());
    control(seq, 17, 0, &body.buf, key)
}

fn declarations() -> Vec<Record> {
    let mut chart_bytes = Writer::default();
    chart_bytes.count(chart().len());
    for (code, kind) in chart() {
        chart_bytes
            .bytes(code.as_bytes())
            .bytes(code.as_bytes())
            .u8(kind)
            .u8(u8::from(matches!(kind, 2..=4)))
            .u8(1)
            .fixed(&(-1i64).to_le_bytes())
            .u8(0);
    }
    let mut periods = Writer::default();
    periods
        .fixed(b"fa:period-creation:v1")
        .bytes(b"cy")
        .i32(1970)
        .count(3);
    for (code, start, end, ordinal, kind) in [
        ("P1", 0, 31, 1, 0),
        ("P2", 31, 59, 2, 0),
        ("FY1970-CLOSE", 364, 365, 3, 3),
    ] {
        periods
            .bytes(code.as_bytes())
            .i32(1970)
            .u16(ordinal)
            .u8(kind)
            .i32(start)
            .i32(end)
            .u8(0);
    }
    vec![
        schema_record(1, 1, &chart_bytes.buf),
        schema_record(2, 13, &periods.buf),
        transition(3, 0, 1),
        routes(4, b"closing-routes"),
    ]
}

/// Hand-encoded complete immutable unit table, independent of registry replay.
fn unit_table_digest() -> [u8; 32] {
    let rows = [
        ("USD", 2, 1, Some(840)),
        ("EUR", 2, 1, Some(978)),
        ("GBP", 2, 1, Some(826)),
        ("JPY", 0, 1, Some(392)),
        ("CHF", 2, 1, Some(756)),
        ("CAD", 2, 1, Some(124)),
        ("AUD", 2, 1, Some(36)),
        ("KWD", 3, 1, Some(414)),
        ("BTC", 8, 2, None),
        ("ETH", 18, 2, None),
        ("SHARE", 6, 3, None),
        ("HOUR", 2, 4, None),
        ("EACH", 0, 5, None),
    ];
    let mut table = Writer::default();
    table.count(rows.len());
    for (id, (code, scale, kind, iso)) in rows.into_iter().enumerate() {
        let mut definition = Writer::default();
        definition
            .fixed(b"FAU\0")
            .u16(1)
            .u16(0)
            .u32(id as u32)
            .bytes(code.as_bytes())
            .u16(0)
            .u8(scale)
            .u8(kind)
            .u8(u8::from(iso.is_some()));
        if let Some(iso) = iso {
            definition.u16(iso);
        }
        definition.u16(3);
        table.bytes(&definition.buf);
    }
    framed_hash(b"fa:unit-table:v1", &[&table.buf])
}

fn source_digest(
    version: u16,
    route: &Record,
    sources: &[(&Record, &[u64])],
    spec: &[u8],
) -> [u8; 32] {
    source_digest_in_state(version, route, sources, spec, 1)
}

fn source_digest_in_state(
    version: u16,
    route: &Record,
    sources: &[(&Record, &[u64])],
    spec: &[u8],
    state: u8,
) -> [u8; 32] {
    source_digest_with_funds(version, route, sources, spec, state, &[])
}

fn source_digest_with_funds(
    version: u16,
    route: &Record,
    sources: &[(&Record, &[u64])],
    spec: &[u8],
    state: u8,
    funds: &[&Record],
) -> [u8; 32] {
    let mut w = Writer::default();
    w.fixed(&BOOK)
        .i32(1970)
        .i32(0)
        .i32(364)
        .u8(state)
        .u128(handle(route).0)
        .fixed(&framed_hash(
            b"fa:closing-routes:v1",
            &[&BOOK, &route_body()],
        ));
    if matches!(version, 2..=5) {
        w.fixed(spec)
            .fixed(&unit_table_digest())
            .fixed(&valuation::law_oid(8));
    }
    if matches!(version, 3..=5) {
        w.fixed(b"fa:year-end-close-fund-controls:v1")
            .u64(funds.len() as u64);
        for fund in funds {
            w.u128(handle(fund).0)
                .u64(fund.envelope.commit_seq)
                .fixed(&fund.envelope.record_digest);
        }
    }
    let mut codes = ["4000", "5000"];
    codes.sort_by_key(|code| id(code));
    for source in codes {
        for code in [source, "3000"] {
            let (_, kind) = chart().into_iter().find(|(name, _)| *name == code).unwrap();
            w.u128(id(code))
                .bytes(code.as_bytes())
                .bytes(code.as_bytes())
                .u8(kind)
                .u8(u8::from(matches!(kind, 2..=4)))
                .u8(1)
                .u64(1)
                .u8(1)
                .bytes(&[]);
        }
    }
    // Explicit fixture contributions, never supplied by the implementation's
    // source-selection routine. Their order is (publication, actual entry VID).
    for (source, ordinals) in sources {
        for ordinal in *ordinals {
            w.u128(handle(source).0)
                .u64(source.envelope.commit_seq)
                .fixed(&source.envelope.record_digest)
                .u64(*ordinal);
        }
    }
    hash_parts(
        match version {
            5 => b"fa:year-end-close-source:v5",
            4 => b"fa:year-end-close-source:v4",
            3 => b"fa:year-end-close-source:v3",
            2 => b"fa:year-end-close-source:v2",
            _ => b"fa:year-end-close-source:v1",
        },
        &[&w.buf],
    )
}

fn case_member(record: Record, ordinal: u32, plan: u128, source: [u8; 32]) -> Record {
    let info = metadata::entry_info(&record.bytes[..record.len], &record.envelope).unwrap();
    let mut basis = info.year_end_close_basis.unwrap().to_vec();
    let end = basis.len();
    basis[end - 32..].copy_from_slice(&source);
    let mut member = Writer::default();
    member.u16(1).u32(ordinal).u128(plan);
    let mut w = Writer::default();
    w.fixed(&record.bytes[..record.len - basis.len() - 10])
        .count(2)
        .u16(12)
        .bytes(&basis)
        .u16(23)
        .bytes(&member.buf);
    finish(w, record.envelope.commit_seq)
}

fn case_post(seq: u64, ordinal: u32, plan: u128, member: u128, digest: [u8; 32]) -> Record {
    let case = framed_hash(b"fa:vid:case:v1", &[&BOOK, &ordinal.to_le_bytes()]);
    let mut case_id = [0; 16];
    case_id.copy_from_slice(&case[..16]);
    let mut body = Writer::default();
    body.u16(1).count(1).u128(plan).u128(member).fixed(&digest);
    let mut w = prefix(30, 364);
    w.buf[2..4].copy_from_slice(&1u16.to_le_bytes());
    w.count(0)
        .u8(1)
        .u8(3)
        .u128(u128::from_le_bytes(case_id))
        .u8(4)
        .u8(5)
        .count(1)
        .u8(0)
        .u128(member)
        .u16(0)
        .count(0)
        .u8(0)
        .bytes(&[19; 32])
        .u8(3)
        .u16(17)
        .fixed(&framed_hash(b"fa:case-posted:v1", &[&body.buf]))
        .u128(PRINCIPAL)
        .u8(0)
        .count(0)
        .count(0)
        .u8(0)
        .count(0)
        .count(0)
        .count(1)
        .u16(24)
        .bytes(&body.buf);
    let mut record = finish(w, seq);
    record.envelope.within_commit_ordinal = 1;
    record
}

fn locked_case_history() -> (Vec<Record>, Vec<RateFixture>) {
    let (mut records, rates) = history();
    records.push(entry(
        10,
        1,
        10,
        b"later-case-sale",
        &pair_to("1000", "4000", 50, 55),
        Some((1, &rates[0], None)),
        None,
        None,
    ));
    records.extend([
        transition(11, 1, 2),
        transition(12, 2, 3),
        transition(13, 3, 4),
    ]);
    let sources: &[(&Record, &[u64])] = &[
        (&records[5], &[1]),
        (&records[7], &[0]),
        (&records[8], &[0, 2]),
        (&records[9], &[1]),
    ];
    let source = source_digest_in_state(2, &records[3], sources, &book(&[]), 4);
    let closing = case_member(
        close(
            14,
            13,
            2,
            b"locked-reclose",
            &pair_to("4000", "3000", 50, 55),
            &records[3],
            sources,
            &book(&[]),
        ),
        1,
        44,
        source,
    );
    let post = case_post(
        14,
        1,
        44,
        handle(&closing).0,
        closing.envelope.record_digest,
    );
    records.extend([closing, post]);
    (records, rates)
}

#[test]
fn locked_case_reclose_preserves_carrying_totals_and_binds_its_atomic_post() {
    let (records, rates) = locked_case_history();
    let (report, output) = replay(&records, &rates).unwrap();
    assert_eq!(
        (
            net(&report, "1000"),
            net(&report, "3000"),
            net(&report, "4000")
        ),
        (45, -45, 0)
    );
    assert_eq!(report.entries, 5);
    assert_eq!(
        verify_packed(&records, 14, &rates, &output).unwrap().output,
        output
    );
}

#[test]
fn locked_case_close_rejects_missing_or_forged_post_and_monetary_siblings() {
    let (records, rates) = locked_case_history();
    let closing = &records[13];
    let id = handle(closing).0;
    let digest = closing.envelope.record_digest;
    let (_, output) = replay(&records, &rates).unwrap();
    let without_post = &records[..14];
    assert_eq!(
        replay(without_post, &rates).unwrap_err().predicate,
        "functional_closing"
    );
    // Removing both pieces of case evidence does not turn a Locked close
    // into an ordinary one, even when its source and balanced amounts match.
    let info = metadata::entry_info(&closing.bytes[..closing.len], &closing.envelope).unwrap();
    let basis = info.year_end_close_basis.unwrap();
    let membership = info.case_member.unwrap();
    let mut unclaimed = Writer::default();
    unclaimed
        .fixed(&closing.bytes[..closing.len - basis.len() - membership.len() - 16])
        .count(1)
        .u16(12)
        .bytes(basis);
    let mut ordinary = records[..13].to_vec();
    ordinary.push(finish(unclaimed, 14));
    assert_eq!(
        replay(&ordinary, &rates).unwrap_err().predicate,
        "functional_closing"
    );
    for forged in [
        case_post(14, 2, 44, id, digest),
        case_post(14, 1, 45, id, digest),
        case_post(14, 1, 44, id + 1, digest),
        case_post(14, 1, 44, id, [42; 32]),
        promotion(14, 2),
    ] {
        let mut bad = without_post.to_vec();
        bad.push(forged);
        assert!(verify_packed(&bad, 14, &rates, &output).is_err());
    }
    let mut extra = records.clone();
    let mut sibling = entry(
        14,
        1,
        10,
        b"unreviewed-sibling",
        &pair_to("1000", "4000", 50, 55),
        Some((1, &rates[0], None)),
        None,
        None,
    );
    sibling.envelope.within_commit_ordinal = 2;
    extra.push(sibling);
    assert_eq!(
        replay(&extra, &rates).unwrap_err().predicate,
        "functional_closing"
    );
}

fn pair_to(debit: &'static str, credit: &'static str, native: i128, base: i128) -> Vec<TestLeg> {
    [(debit, true), (credit, false)]
        .into_iter()
        .map(|(code, debit)| TestLeg {
            code,
            debit,
            unit: 1,
            native,
            base: Some(base),
            entity: None,
        })
        .collect()
}

fn carrying_legs() -> Vec<TestLeg> {
    // Reduced fractions are ordered as tuples: (6,5) precedes (11,10).
    let mut legs = pair_to("3000", "4000", 100, 120);
    legs.swap(0, 1);
    legs.extend(pair_to("4000", "3000", 100, 110));
    legs
}

#[allow(clippy::too_many_arguments)]
fn close(
    seq: u64,
    observed: u64,
    version: u16,
    key: &[u8],
    legs: &[TestLeg],
    route: &Record,
    sources: &[(&Record, &[u64])],
    spec: &[u8],
) -> Record {
    let mut basis = Writer::default();
    basis
        .fixed(b"FA-YEAR-CLOSE\0")
        .u16(version)
        .i32(1970)
        .bytes(b"FY1970-CLOSE")
        .i32(364)
        .u64(observed)
        .u128(handle(route).0)
        .fixed(&framed_hash(
            b"fa:closing-routes:v1",
            &[&BOOK, &route_body()],
        ))
        .fixed(&source_digest(version, route, sources, spec));
    let original = entry(seq, 8, 364, key, legs, None, None, None);
    let proposal = &original.bytes[..original.len];
    let mut r = crate::envelope::proposal_after_legs(proposal).unwrap();
    assert!(!r.present("control").unwrap());
    let n = r.count(4096, 36, "totals").unwrap();
    for _ in 0..n {
        r.fixed::<36>("total").unwrap();
    }
    let base_offset = proposal.len() - r.remaining();
    assert!(!r.present("base").unwrap());
    let mut header = prefix(8, 364);
    let header_len = header.buf.len();
    header.buf[2..4].copy_from_slice(&1u16.to_le_bytes());
    *header.buf.last_mut().unwrap() = 1;
    header
        .bytes(b"cy")
        .bytes(b"FY1970-CLOSE")
        .fixed(&proposal[header_len..base_offset]);
    header.u8(u8::from(matches!(version, 2..=5)));
    if matches!(version, 2..=5) {
        let gross = |debit| {
            legs.iter()
                .filter(|leg| leg.debit == debit)
                .map(|leg| leg.base.unwrap())
                .sum::<i128>()
        };
        header
            .u32(0)
            .i128(gross(true))
            .i128(gross(false))
            .fixed(&valuation::law_oid(8))
            .count(0)
            .u8(0);
    }
    header
        .fixed(&proposal[base_offset + 1..])
        .count(1)
        .u16(12)
        .bytes(&basis.buf);
    finish(header, seq)
}

pub(super) fn history() -> (Vec<Record>, Vec<RateFixture>) {
    let spec = book(&[]);
    let rates = vec![rate_fixture(11, 10, 1, 10), rate_fixture(6, 5, 1, 20)];
    let mut records = declarations();
    records.push(intake(&rates[0], 5));
    records.push(entry(
        6,
        1,
        10,
        b"sale",
        &pair_to("1000", "4000", 100, 110),
        Some((1, &rates[0], None)),
        None,
        None,
    ));
    records.push(intake(&rates[1], 7));
    records.push(entry(
        8,
        1,
        20,
        b"return",
        &pair_to("4000", "1000", 100, 120),
        Some((1, &rates[1], None)),
        None,
        None,
    ));
    let closing = close(
        9,
        8,
        2,
        b"carrying-close",
        &carrying_legs(),
        &records[3],
        &[(&records[5], &[1]), (&records[7], &[0])],
        &spec,
    );
    records.push(closing);
    (records, rates)
}

fn replay(
    records: &[Record],
    rates: &[RateFixture],
) -> Result<(VerifiedFunctionalTrialBalance, Vec<u8>), ReportError> {
    replay_fixture(
        records,
        Selection::AsOf(364),
        records
            .iter()
            .map(|record| record.envelope.commit_seq)
            .max()
            .unwrap(),
        &book(&[]),
        rates,
    )
}

fn verify_packed(
    records: &[Record],
    known: u64,
    rates: &[RateFixture],
    output: &[u8],
) -> Result<crate::report::VerifiedReport, ReportError> {
    let (bundle, signed, pin) = pack(
        records,
        &Selection::AsOf(364),
        known,
        &book(&[]),
        rates,
        output,
    );
    verify_report_with_inputs(
        &bundle,
        &[],
        Some(&signed.checkpoint),
        None,
        Some(&pin),
        None,
        |_, _| Ok(signed.clone()),
    )
}

fn net(report: &VerifiedFunctionalTrialBalance, code: &str) -> i128 {
    report
        .cells
        .iter()
        .filter(|cell| cell.account == id(code))
        .map(|cell| cell.debits - cell.credits)
        .sum()
}

fn mutate_basis(record: &Record, mutate: impl FnOnce(&mut [u8])) -> Record {
    let mut raw = record.bytes[..record.len].to_vec();
    let start = raw
        .windows(14)
        .position(|bytes| bytes == b"FA-YEAR-CLOSE\0")
        .unwrap();
    mutate(&mut raw[start..]);
    let mut w = Writer::default();
    w.fixed(&raw);
    finish(w, record.envelope.commit_seq)
}

fn fund_id(code: &str) -> u128 {
    let digest = framed_hash(
        b"fa:vid:dimension-value:v1",
        &[&BOOK, b"fund", code.as_bytes()],
    );
    u128::from_le_bytes(digest[..16].try_into().unwrap())
}

fn fund_declaration(seq: u64, code: &str, name: &str) -> Record {
    let mut declaration = Writer::default();
    declaration
        .fixed(b"fa:dimension-value:v1")
        .bytes(b"fund")
        .bytes(code.as_bytes())
        .bytes(name.as_bytes())
        .u8(0)
        .u8(0)
        .u8(0);
    let mut body = Writer::default();
    body.u8(1).u16(17).bytes(&declaration.buf);
    control(seq, 17, 0, &body.buf, format!("fund-{code}").as_bytes())
}

fn fund_close(seq: u64, code: &str) -> Record {
    let mut declaration = Writer::default();
    declaration
        .fixed(b"fa:dimension-close:v1")
        .bytes(b"fund")
        .bytes(code.as_bytes())
        .i32(30);
    let mut body = Writer::default();
    body.u8(1).u16(19).bytes(&declaration.buf);
    control(
        seq,
        17,
        0,
        &body.buf,
        format!("fund-close-{code}").as_bytes(),
    )
}

/// Hand-reencode only the dimensions, leaving monetary amounts and every
/// retained valuation claim unchanged; finish recomputes all outer hashes.
fn with_funds(record: &Record, funds: &[Option<u128>]) -> Record {
    let proposal = &record.bytes[..record.len];
    let mut r = Reader::new(proposal);
    r.fixed::<42>("header").unwrap();
    if r.present("document_date").unwrap() {
        r.i32("document_date").unwrap();
    }
    crate::envelope::skip_erasable(&mut r, "description").unwrap();
    if r.present("period").unwrap() {
        r.bytes(128, "calendar").unwrap();
        r.bytes(128, "period").unwrap();
    }
    assert_eq!(r.count(4096, 1, "legs").unwrap(), funds.len());
    let mut w = Writer::default();
    w.fixed(&proposal[..proposal.len() - r.remaining()]);
    for fund in funds {
        let start = proposal.len() - r.remaining();
        r.fixed::<37>("leg").unwrap();
        if r.present("base").unwrap() {
            r.fixed::<20>("base").unwrap();
        }
        w.fixed(&proposal[start..proposal.len() - r.remaining()]);
        let count = r.count(64, 20, "dimensions").unwrap();
        for _ in 0..count {
            r.fixed::<20>("dimension").unwrap();
        }
        w.count(usize::from(fund.is_some()));
        if let Some(fund) = fund {
            w.u32(7).u128(*fund);
        }
        let start = proposal.len() - r.remaining();
        assert!(!r.present("memo").unwrap());
        assert_eq!(r.count(0, 1, "applications").unwrap(), 0);
        w.fixed(&proposal[start..proposal.len() - r.remaining()]);
    }
    w.fixed(&proposal[proposal.len() - r.remaining()..]);
    finish(w, record.envelope.commit_seq)
}

fn fund_history() -> (Vec<Record>, Vec<RateFixture>) {
    let spec = book(&[]);
    let rates = vec![rate_fixture(11, 10, 1, 10), rate_fixture(6, 5, 1, 20)];
    let mut records = declarations();
    records.push(intake(&rates[0], 5));
    records.push(intake(&rates[1], 6));
    records.push(fund_declaration(7, "F1", "Restricted fund"));
    records.push(fund_declaration(8, "F2", "General fund"));
    records.push(with_funds(
        &entry(
            9,
            1,
            10,
            b"fund-sale",
            &pair_to("1000", "4000", 100, 110),
            Some((1, &rates[0], None)),
            None,
            None,
        ),
        &[Some(fund_id("F1")); 2],
    ));
    records.push(with_funds(
        &entry(
            10,
            1,
            20,
            b"fund-return",
            &pair_to("4000", "1000", 100, 120),
            Some((1, &rates[1], None)),
            None,
            None,
        ),
        &[Some(fund_id("F2")); 2],
    ));
    records.push(fund_close(11, "F1"));
    let sources = [(&records[8], &[1_u64][..]), (&records[9], &[0_u64][..])];
    let mut returned = pair_to("3000", "4000", 100, 120);
    returned.swap(0, 1);
    let mut by_fund = [
        (fund_id("F1"), pair_to("4000", "3000", 100, 110)),
        (fund_id("F2"), returned),
    ];
    by_fund.sort_by_key(|(fund, _)| *fund);
    let legs: Vec<_> = by_fund.iter().flat_map(|(_, legs)| legs.clone()).collect();
    let funds: Vec<_> = by_fund
        .iter()
        .flat_map(|(fund, _)| [Some(*fund); 2])
        .collect();
    let closing = close(
        12,
        11,
        3,
        b"fund-close",
        &legs,
        &records[3],
        &sources,
        &spec,
    );
    let digest = source_digest_with_funds(
        3,
        &records[3],
        &sources,
        &spec,
        1,
        &[&records[6], &records[7], &records[10]],
    );
    let closing = mutate_basis(&closing, |basis| {
        let end = basis.len();
        basis[end - 32..].copy_from_slice(&digest);
    });
    records.push(with_funds(&closing, &funds));
    (records, rates)
}

#[test]
fn fund_close_preserves_offsetting_values_and_closed_fund_in_complete_bundle() {
    let (records, rates) = fund_history();
    let (report, output) = replay(&records, &rates).unwrap();
    assert_eq!(
        (
            net(&report, "1000"),
            net(&report, "3000"),
            net(&report, "4000")
        ),
        (-10, 10, 0)
    );
    assert_eq!(
        verify_packed(&records, 12, &rates, &output).unwrap().output,
        output
    );

    // Equal monetary totals do not excuse losing, swapping or inventing a
    // fund identity. Every mutant has freshly encoded entry and bundle hashes.
    for replacement in [None, Some(fund_id("F1")), Some(fund_id("UNDECLARED"))] {
        let mut bad = records.clone();
        bad[11] = with_funds(&bad[11], &[replacement; 4]);
        assert_eq!(
            verify_packed(&bad, 12, &rates, &output)
                .unwrap_err()
                .predicate,
            "functional_closing"
        );
    }
    let mut altered = records.clone();
    altered[6] = fund_declaration(7, "F1", "Changed fund declaration");
    assert_eq!(
        verify_packed(&altered, 12, &rates, &output)
            .unwrap_err()
            .predicate,
        "functional_closing"
    );
    let mut old_version = records.clone();
    old_version[11] = mutate_basis(&old_version[11], |basis| {
        basis[14..16].copy_from_slice(&2_u16.to_le_bytes())
    });
    assert!(
        verify_packed(&old_version, 12, &rates, &output).is_err(),
        "v2 must retain its refusal of funds"
    );
}

#[test]
fn carrying_close_preserves_zero_native_nonzero_base_loss_in_complete_bundle() {
    let (records, rates) = history();
    let (report, output) = replay(&records, &rates).unwrap();
    assert_eq!(
        (
            net(&report, "1000"),
            net(&report, "3000"),
            net(&report, "4000")
        ),
        (-10, 10, 0)
    );
    assert_eq!(report.entries, 3);
    let verified = verify_packed(&records, 9, &rates, &output).unwrap();
    assert_eq!(verified.output, output);
    assert_eq!(verified.functional_trial_balance.unwrap(), report);
    assert!(
        replay(&records, &rates[..1]).is_err(),
        "original rates remain necessary even though law8 has none"
    );
}

/// The book judges an entry by its accounts' limits when it is posted. They
/// change nothing about what the close has to move.
#[test]
fn a_close_of_balance_limited_accounts_verifies_offline() {
    let (mut records, rates) = history();
    let mut limited = Writer::default();
    limited.count(chart().len());
    for (code, kind) in chart() {
        limited
            .bytes(code.as_bytes())
            .bytes(code.as_bytes())
            .u8(kind)
            .u8(u8::from(matches!(kind, 2..=4)))
            .u8(1)
            .fixed(&(-1i64).to_le_bytes())
            .u8(0);
    }
    limited.count(2);
    for code in ["3000", "4000"] {
        limited
            .bytes(code.as_bytes())
            .u8(1)
            .i128(-500)
            .u8(1)
            .i128(500);
    }
    records[0] = schema_record(1, 1, &limited.buf);
    let (report, output) = replay(&records, &rates).unwrap();
    assert_eq!((net(&report, "3000"), net(&report, "4000")), (10, 0));
    assert_eq!(
        verify_packed(&records, 9, &rates, &output).unwrap().output,
        output
    );
}

#[test]
fn repeated_close_and_later_backdate_preserve_historical_observation() {
    let (mut records, rates) = history();
    let (_, old_output) = replay(&records, &rates).unwrap();
    records.push(entry(
        10,
        1,
        10,
        b"later-sale",
        &pair_to("1000", "4000", 50, 55),
        Some((1, &rates[0], None)),
        None,
        None,
    ));
    let second = close(
        11,
        10,
        2,
        b"second-close",
        &pair_to("4000", "3000", 50, 55),
        &records[3],
        &[
            (&records[5], &[1]),
            (&records[7], &[0]),
            (&records[8], &[0, 2]),
            (&records[9], &[1]),
        ],
        &book(&[]),
    );
    records.push(second);
    let (report, output) = replay(&records, &rates).unwrap();
    assert_eq!(
        (
            net(&report, "1000"),
            net(&report, "3000"),
            net(&report, "4000")
        ),
        (45, -45, 0)
    );
    assert_eq!(
        verify_packed(&records, 11, &rates, &output).unwrap().output,
        output
    );
    assert_eq!(
        verify_packed(&records, 9, &rates, &old_output)
            .unwrap()
            .output,
        old_output
    );
}

#[test]
fn resealed_forged_source_route_observation_and_balanced_amounts_are_refused() {
    let (records, rates) = history();
    let (_, output) = replay(&records, &rates).unwrap();
    // Fiscal year, closing date, observation, route VID/digest and source digest.
    for offset in [16usize, 36, 40, 48, 64, 96] {
        let mut bad = records.clone();
        bad[8] = mutate_basis(&records[8], |raw| raw[offset] ^= 1);
        assert!(
            verify_packed(&bad, 9, &rates, &output).is_err(),
            "basis byte {offset}"
        );
    }
    let mut wrong = carrying_legs();
    wrong[0].base = Some(121);
    wrong[1].base = Some(121);
    let mut bad = records.clone();
    bad[8] = close(
        9,
        8,
        2,
        b"false-balanced-close",
        &wrong,
        &records[3],
        &[(&records[5], &[1]), (&records[7], &[0])],
        &book(&[]),
    );
    assert_eq!(
        verify_packed(&bad, 9, &rates, &output)
            .unwrap_err()
            .predicate,
        "functional_closing"
    );
    // The close is outside the selected activity, but its source law still matters.
    assert_eq!(
        replay_fixture(
            &bad,
            Selection::Activity(vec!["P1".into()]),
            9,
            &book(&[]),
            &rates
        )
        .unwrap_err()
        .predicate,
        "functional_closing"
    );
    // A supported version still requires its own source commitment; merely
    // relabeling a carrying v2 basis cannot turn it into a valid fund v3 or
    // money-only v5 basis. Version 6 is not defined.
    for (version, predicate) in [
        (3u16, "functional_closing"),
        (5, "functional_closing"),
        (6, "supported_report"),
    ] {
        bad[8] = mutate_basis(&records[8], |raw| {
            raw[14..16].copy_from_slice(&version.to_le_bytes())
        });
        assert_eq!(
            replay(&bad, &rates).unwrap_err().predicate,
            predicate,
            "closing version {version}"
        );
    }
}

#[test]
fn carrying_source_binds_complete_book_parameters_and_immutable_unit_definitions() {
    let (records, rates) = history();
    let (_, output) = replay(&records, &rates).unwrap();
    let mut spec = book(&[]);
    let name = b"Functional fixture";
    let start = spec
        .windows(name.len())
        .position(|value| value == name)
        .unwrap();
    spec[start] = b'N';
    let (bundle, signed, pin) = pack(&records, &Selection::AsOf(364), 9, &spec, &rates, &output);
    assert_eq!(
        verify_report_with_inputs(
            &bundle,
            &[],
            Some(&signed.checkpoint),
            None,
            Some(&pin),
            None,
            |_, _| Ok(signed.clone())
        )
        .unwrap_err()
        .predicate,
        "functional_closing"
    );

    let mut docs = registries();
    let unit_document = &mut docs.iter_mut().find(|(name, _)| name == "units").unwrap().1;
    let key = b"rounding_default";
    let value = unit_document
        .windows(key.len())
        .position(|bytes| bytes == key)
        .unwrap()
        + key.len();
    assert_eq!(unit_document[value], 2, "canonical integer value tag");
    assert_eq!(&unit_document[value + 1..value + 17], &3i128.to_le_bytes());
    unit_document[value + 1..value + 17].copy_from_slice(&4i128.to_le_bytes());
    let (bundle, signed, pin) = pack_with_registries(
        &records,
        &Selection::AsOf(364),
        9,
        &book(&[]),
        &rates,
        &output,
        &docs,
    );
    assert_eq!(
        verify_report_with_inputs(
            &bundle,
            &[],
            Some(&signed.checkpoint),
            None,
            Some(&pin),
            None,
            |_, _| Ok(signed.clone())
        )
        .unwrap_err()
        .predicate,
        "functional_closing",
        "matching identifiers and scales cannot substitute a changed immutable unit table"
    );
}

#[test]
fn close_revalidates_intervening_source_period_and_route_effects() {
    let (records, rates) = history();
    let mut closed_account = Writer::default();
    closed_account.bytes(b"4000").i32(364);
    for intervening in [
        entry(
            9,
            1,
            10,
            b"intervening-sale",
            &pair_to("1000", "4000", 50, 55),
            Some((1, &rates[0], None)),
            None,
            None,
        ),
        transition(9, 1, 2),
        routes(9, b"new-map"),
        schema_record(9, 3, &closed_account.buf),
    ] {
        let mut bad = records[..8].to_vec();
        bad.push(intervening);
        bad.push(close(
            10,
            8,
            2,
            b"stale-close",
            &carrying_legs(),
            &records[3],
            &[(&records[5], &[1]), (&records[7], &[0])],
            &book(&[]),
        ));
        assert_eq!(
            replay(&bad, &rates).unwrap_err().predicate,
            "functional_closing"
        );
    }
}

fn promotion(seq: u64, to: u8) -> Record {
    let draft = 123u128;
    let key = framed_hash(
        b"fa:draft-record-key:v1",
        &[&[2], &draft.to_le_bytes(), &[]],
    );
    let mut w = prefix(25, 364);
    w.buf[2..4].copy_from_slice(&1u16.to_le_bytes());
    w.count(0)
        .u8(1)
        .u8(3)
        .u128(draft)
        .u8(1)
        .u8(to)
        .count(1)
        .u8(0)
        .u128(456)
        .u16(0)
        .count(0)
        .u8(0)
        .bytes(&key)
        .u8(3)
        .u16(11)
        .fixed(&[7; 32])
        .u128(PRINCIPAL)
        .u8(0)
        .count(0)
        .count(0)
        .u8(0)
        .count(0)
        .count(0)
        .count(0);
    finish(w, seq)
}

#[test]
fn singleton_draft_promotion_is_allowed_but_source_changing_siblings_are_refused() {
    let (records, rates) = history();
    let (_, output) = replay(&records, &rates).unwrap();
    let mut good = records.clone();
    good.push(promotion(9, 2));
    good[9].envelope.within_commit_ordinal = 1;
    assert_eq!(
        verify_packed(&good, 9, &rates, &output).unwrap().output,
        output
    );
    for sibling in [
        entry(
            9,
            1,
            10,
            b"sibling-sale",
            &pair_to("1000", "4000", 50, 55),
            Some((1, &rates[0], None)),
            None,
            None,
        ),
        routes(9, b"sibling-map"),
        transition(9, 1, 2),
        promotion(9, 3),
    ] {
        let mut bad = records.clone();
        bad.push(sibling);
        bad[9].envelope.within_commit_ordinal = 1;
        assert_eq!(
            verify_packed(&bad, 9, &rates, &output)
                .unwrap_err()
                .predicate,
            "functional_closing"
        );
    }
}

fn native_pair(debit: &'static str, credit: &'static str, amount: i128) -> Vec<TestLeg> {
    pair_to(debit, credit, amount, amount)
        .into_iter()
        .map(|mut leg| {
            leg.unit = 0;
            leg.base = None;
            leg
        })
        .collect()
}

#[test]
fn prior_native_close_must_reproduce_before_it_can_feed_a_carrying_close() {
    let mut records = declarations();
    records.push(entry(
        5,
        1,
        10,
        b"native-sale",
        &native_pair("1000", "4000", 42),
        None,
        None,
        None,
    ));
    let old = close(
        6,
        5,
        1,
        b"native-close",
        &native_pair("4000", "3000", 42),
        &records[3],
        &[(&records[4], &[1])],
        &book(&[]),
    );
    records.push(old);
    let rate = rate_fixture(11, 10, 1, 10);
    records.push(intake(&rate, 7));
    records.push(entry(
        8,
        1,
        10,
        b"foreign-sale",
        &pair_to("1000", "4000", 100, 110),
        Some((1, &rate, None)),
        None,
        None,
    ));
    let latest = close(
        9,
        8,
        2,
        b"carrying-close",
        &pair_to("4000", "3000", 100, 110),
        &records[3],
        &[
            (&records[4], &[1]),
            (&records[5], &[0]),
            (&records[7], &[1]),
        ],
        &book(&[]),
    );
    records.push(latest);
    let rates = [rate];
    let (report, output) = replay(&records, &rates).unwrap();
    assert_eq!(
        (
            net(&report, "1000"),
            net(&report, "3000"),
            net(&report, "4000")
        ),
        (152, -152, 0)
    );
    verify_packed(&records, 9, &rates, &output).unwrap();
    records[5] = close(
        6,
        5,
        1,
        b"native-close",
        &native_pair("4000", "3000", 41),
        &records[3],
        &[(&records[4], &[1])],
        &book(&[]),
    );
    let mut forged = native_pair("4000", "3000", 1);
    for leg in &mut forged {
        leg.base = Some(leg.native);
    }
    forged.extend(pair_to("4000", "3000", 100, 110));
    records[8] = close(
        9,
        8,
        2,
        b"carrying-close",
        &forged,
        &records[3],
        &[
            (&records[4], &[1]),
            (&records[5], &[0]),
            (&records[7], &[1]),
        ],
        &book(&[]),
    );
    assert_eq!(
        verify_packed(&records, 9, &rates, &output)
            .unwrap_err()
            .predicate,
        "functional_closing",
        "recomputing the later commitment cannot launder a false earlier close"
    );
}

#[test]
fn migrated_nominal_sources_require_activation_before_the_close_observation() {
    let body = migration::body(0, false);
    let run = migration::run();
    let rate = rate_fixture(11, 10, 1, 10);
    let mut records = declarations();
    records.push(migration::control(5, 0, run, &body));
    records.push(intake(&rate, 6));
    records.push(entry_with_migration(
        7,
        12,
        10,
        b"migrated-sale",
        &pair_to("1000", "4000", 100, 110),
        Some((1, &rate, None)),
        None,
        None,
        Some(run),
    ));
    records.push(migration::control(8, 1, run, &body));
    records.push(close(
        9,
        8,
        2,
        b"migrated-close",
        &pair_to("4000", "3000", 100, 110),
        &records[3],
        &[(&records[6], &[1])],
        &book(&[]),
    ));
    let rates = [rate];
    let bodies = [(4, body.as_slice())];
    let (report, output) = replay_migration_fixture(
        &records,
        Selection::AsOf(364),
        9,
        &book(&[]),
        &rates,
        &bodies,
    )
    .unwrap();
    assert_eq!(
        (
            net(&report, "1000"),
            net(&report, "3000"),
            net(&report, "4000")
        ),
        (110, -110, 0)
    );
    let mut selector = Writer::default();
    selector.u8(8).u8(1).i32(364);
    let (bundle, signed, pin) = pack_profile_with_migrations(
        &records,
        9,
        &book(&[]),
        &rates,
        &output,
        CertificateProfile {
            format: FUNCTIONAL_CERTIFICATE_FORMAT,
            output_format: OUTPUT_FORMAT,
            selector: &selector.buf,
        },
        &registries(),
        &bodies,
    );
    assert_eq!(
        verify_report_with_inputs(
            &bundle,
            &[],
            Some(&signed.checkpoint),
            None,
            Some(&pin),
            None,
            |_, _| Ok(signed.clone())
        )
        .unwrap()
        .output,
        output
    );
    for terminal in [
        migration::control(8, 2, run, &body),
        migration::control(9, 1, run, &body),
        migration::control(10, 1, run, &body),
    ] {
        let mut bad = records.clone();
        bad[7] = terminal;
        bad.sort_by_key(|record| record.envelope.commit_seq);
        assert!(
            replay_migration_fixture(&bad, Selection::AsOf(364), 10, &book(&[]), &rates, &bodies)
                .is_err(),
            "abandoned, co-published and later activation cannot support the saved observation"
        );
    }
    let mut stale = records.clone();
    stale[8] = close(
        9,
        7,
        2,
        b"preactivation-review",
        &pair_to("4000", "3000", 100, 110),
        &records[3],
        &[(&records[6], &[1])],
        &book(&[]),
    );
    assert_eq!(
        replay_migration_fixture(&stale, Selection::AsOf(364), 9, &book(&[]), &rates, &bodies)
            .unwrap_err()
            .predicate,
        "functional_closing"
    );
}

fn with_dimensions(record: &Record, leg_dims: &[&[(u32, u128)]]) -> Record {
    let proposal = &record.bytes[..record.len];
    let mut r = Reader::new(proposal);
    r.fixed::<42>("header").unwrap();
    if r.present("document_date").unwrap() {
        r.i32("document_date").unwrap();
    }
    crate::envelope::skip_erasable(&mut r, "description").unwrap();
    if r.present("period").unwrap() {
        r.bytes(128, "calendar").unwrap();
        r.bytes(128, "period").unwrap();
    }
    assert_eq!(r.count(4096, 1, "legs").unwrap(), leg_dims.len());
    let mut w = Writer::default();
    w.fixed(&proposal[..proposal.len() - r.remaining()]);
    for dims in leg_dims {
        let start = proposal.len() - r.remaining();
        r.fixed::<37>("leg").unwrap();
        if r.present("base").unwrap() {
            r.fixed::<20>("base").unwrap();
        }
        w.fixed(&proposal[start..proposal.len() - r.remaining()]);
        let count = r.count(64, 20, "dimensions").unwrap();
        for _ in 0..count {
            r.fixed::<20>("dimension").unwrap();
        }
        w.count(dims.len());
        for &(dim_id, dim_val) in *dims {
            w.u32(dim_id).u128(dim_val);
        }
        let start = proposal.len() - r.remaining();
        assert!(!r.present("memo").unwrap());
        assert_eq!(r.count(0, 1, "applications").unwrap(), 0);
        w.fixed(&proposal[start..proposal.len() - r.remaining()]);
    }
    w.fixed(&proposal[proposal.len() - r.remaining()..]);
    finish(w, record.envelope.commit_seq)
}

fn party_dim(code: &str) -> (u32, u128) {
    (12, super::super::dimension::value_vid(&BOOK, "party", code))
}

fn cost_center_dim(code: &str) -> (u32, u128) {
    (
        2,
        super::super::dimension::value_vid(&BOOK, "cost_center", code),
    )
}

#[test]
fn v4_party_closing_verifies_party_and_fund_legs_while_prior_versions_refuse_party() {
    let spec = book(&[]);
    let rates = vec![rate_fixture(11, 10, 1, 10)];
    let mut records = declarations();
    records.push(intake(&rates[0], 5));
    records.push(fund_declaration(6, "F1", "General fund"));
    let f1 = (7, fund_id("F1"));
    let cc = cost_center_dim("CC10");
    let cust = party_dim("CUST-1");
    let vend = party_dim("VEND-1");

    // EUR sale on 4000 tagged with cost_center + fund + customer party.
    records.push(with_dimensions(
        &entry(
            7,
            1,
            10,
            b"party-eur-sale",
            &pair_to("1000", "4000", 100, 110),
            Some((1, &rates[0], None)),
            None,
            None,
        ),
        &[&[cc, f1, cust], &[cc, f1, cust]],
    ));
    // USD expense on 5000 tagged with vendor party and same fund (no rate needed).
    let mut exp_legs = pair_to("5000", "1000", 30, 30);
    for leg in &mut exp_legs {
        leg.unit = 0;
        leg.base = None;
    }
    records.push(with_dimensions(
        &entry(8, 1, 20, b"party-usd-expense", &exp_legs, None, None, None),
        &[&[f1, vend], &[f1, vend]],
    ));

    // Close v4: closes 4000 (EUR 100 / USD 110) and 5000 (USD 30 / USD 30) to
    // 3000 preserving fund F1 and carrying NO party and NO cost center.
    let mut exp_close = pair_to("3000", "5000", 30, 30);
    exp_close.swap(0, 1);
    for leg in &mut exp_close {
        leg.unit = 0;
    }
    let mut by_acct = [
        (id("4000"), pair_to("4000", "3000", 100, 110)),
        (id("5000"), exp_close),
    ];
    by_acct.sort_by_key(|(acct, _)| *acct);
    let close_legs: Vec<_> = by_acct.iter().flat_map(|(_, legs)| legs.clone()).collect();
    let sources = [(&records[6], &[1_u64][..]), (&records[7], &[0_u64][..])];
    let closing = close(
        9,
        8,
        4,
        b"v4-party-close",
        &close_legs,
        &records[3],
        &sources,
        &spec,
    );
    let digest = source_digest_with_funds(4, &records[3], &sources, &spec, 1, &[&records[5]]);
    let closing = mutate_basis(&closing, |basis| {
        let end = basis.len();
        basis[end - 32..].copy_from_slice(&digest);
    });
    let closing = with_dimensions(&closing, &[&[f1], &[f1], &[f1], &[f1]]);
    records.push(closing);

    let (report, output) = replay(&records, &rates).unwrap();
    assert_eq!(
        (
            net(&report, "1000"),
            net(&report, "3000"),
            net(&report, "4000"),
            net(&report, "5000"),
        ),
        (80, -80, 0, 0)
    );
    assert_eq!(
        verify_packed(&records, 9, &rates, &output).unwrap().output,
        output
    );

    // Prior versions (1, 2, 3) keep their refusal of party-tagged nominal legs.
    for prior in [1u16, 2, 3] {
        let mut prior_records = records.clone();
        prior_records[8] = mutate_basis(&prior_records[8], |basis| {
            basis[14..16].copy_from_slice(&prior.to_le_bytes());
        });
        assert!(
            verify_packed(&prior_records, 9, &rates, &output).is_err(),
            "v{prior} must continue rejecting party-tagged nominal sources"
        );
    }

    // Carrying a party onto a v4 closing leg must be rejected.
    let mut bad_leg = records.clone();
    bad_leg[8] = with_dimensions(&bad_leg[8], &[&[f1, cust], &[f1], &[f1], &[f1]]);
    assert_eq!(
        verify_packed(&bad_leg, 9, &rates, &output)
            .unwrap_err()
            .predicate,
        "functional_closing"
    );

    // Unknown future closing versions are refused by name (`supported_report`),
    // never misclassified as a source/leg mismatch.
    for unknown in [0u16, 6, 99] {
        let mut future = records.clone();
        future[8] = mutate_basis(&future[8], |basis| {
            basis[14..16].copy_from_slice(&unknown.to_le_bytes());
        });
        let err = verify_packed(&future, 9, &rates, &output).unwrap_err();
        assert_eq!(err.predicate, "supported_report");
        assert!(
            err.detail.contains(&format!("version {unknown}")),
            "expected version {unknown} in detail, got: {}",
            err.detail
        );
    }
}

/// fa-r8zg.32: shares on an expense account and a euro sale without a rate
/// that the same year takes back have no amount to close. Version 5 names them
/// in its source and moves nothing for them.
#[test]
fn v5_close_names_what_has_no_amount_and_closes_only_the_money() {
    const SHARE: u32 = 10;
    let spec = book(&[]);
    let (mut records, rates) = history();
    records.pop();
    let sale = without_value("1000", "4000", 30);
    records.push(entry(9, 1, 25, b"unvalued", &sale, None, None, None));
    let back = entry(
        10,
        4,
        26,
        b"unvalued-back",
        &taken_back(&sale),
        None,
        Some(&records[8]),
        None,
    );
    records.push(back);
    let mut shares = without_value("5000", "1000", 7);
    for leg in &mut shares {
        leg.unit = SHARE;
    }
    records.push(entry(11, 1, 27, b"shares", &shares, None, None, None));
    let closed = |records: &[Record], version, sources: &[(usize, u64)]| {
        let ordinals: Vec<[u64; 1]> = sources.iter().map(|(_, ordinal)| [*ordinal]).collect();
        let sources: Vec<(&Record, &[u64])> = sources
            .iter()
            .zip(&ordinals)
            .map(|((index, _), ordinal)| (&records[*index], ordinal.as_slice()))
            .collect();
        let observed = records.last().unwrap().envelope.commit_seq;
        let mut closed = records.to_vec();
        closed.push(close(
            observed + 1,
            observed,
            version,
            b"v5-close",
            &carrying_legs(),
            &records[3],
            &sources,
            &spec,
        ));
        closed
    };
    let money = [(5, 1), (7, 0)];
    let everything = [(5, 1), (7, 0), (8, 1), (9, 1), (10, 0)];

    let complete = closed(&records, 5, &everything);
    let (report, output) = replay(&complete, &rates).unwrap();
    assert_eq!(
        ["1000", "3000", "4000", "5000"].map(|code| net(&report, code)),
        [-10, 10, 0, 0]
    );
    assert_eq!(
        verify_packed(&complete, 12, &rates, &output)
            .unwrap()
            .output,
        output
    );

    // What the close left out has to be named, each leg of it.
    for named in [
        &money[..],
        &everything[..4],
        &[(5, 1), (7, 0), (10, 0)],
        &[(5, 1), (7, 0), (8, 1), (10, 0)],
    ] {
        let error = replay(&closed(&records, 5, named), &rates).unwrap_err();
        assert_eq!(error.predicate, "functional_closing", "{named:?}: {error}");
        assert!(
            error.detail.contains("complete fiscal-year source"),
            "{error}"
        );
    }
    // An earlier version never closed over either of them.
    let error = replay(&closed(&records, 4, &everything), &rates).unwrap_err();
    assert_eq!(error.predicate, "functional_valuation", "{error}");
    let mut only_shares = records[..8].to_vec();
    only_shares.push(entry(9, 1, 27, b"shares", &shares, None, None, None));
    let sources = [(5, 1), (7, 0), (8, 0)];
    let error = replay(&closed(&only_shares, 4, &sources), &rates).unwrap_err();
    assert_eq!(error.predicate, "functional_closing", "{error}");
    assert!(replay(&closed(&only_shares, 5, &sources), &rates).is_ok());

    // A sale that nothing takes back keeps the year open.
    let error = replay(&closed(&records[..9], 5, &everything[..3]), &rates).unwrap_err();
    assert_eq!(error.predicate, "functional_valuation", "{error}");
    assert!(error.detail.contains("without its value"), "{error}");
}
