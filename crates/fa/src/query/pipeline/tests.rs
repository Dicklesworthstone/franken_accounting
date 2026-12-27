use crate::foreign_money::ValuedAtPar;
use crate::query::{QUERY_CERTIFICATE_FORMAT_V2, QueryCell, QueryCertificate, QueryRows, code};
use crate::{Book, BookKeys, Entropy};
use fa_journal::{AccountSpec, BookSpec, Capability, Document, PostRequest, Refusal, UnitPolicy};
use fa_model::{
    EntryClass, EntryOrigin, EntryPayload, EntryRef, EvidenceRef, Id128, LegPayload, Oid, Pending,
    Settlement, Supersession, SupersessionKind, account_vid,
};
use fa_money::{Amount, Side, UnitId, UnitRegistry};
use fa_time::{DateDay, FiscalCalendar, PeriodTransition};
use fgdb_types::{CommitSeq, VId};

#[path = "checkpoint_tests.rs"]
mod checkpoint_tests;
#[path = "metadata_tests.rs"]
mod metadata_tests;

const BOOK: Id128 = Id128([0x95; 16]);
const PRINCIPAL: VId = VId(7);

fn day(text: &str) -> DateDay {
    DateDay::parse(text).unwrap()
}
fn cap(ops: &[&str]) -> Capability {
    Capability::embedded(PRINCIPAL, ops).unwrap()
}

fn book_head(book: &Book) -> CommitSeq {
    book.head(&cap(&["read"])).unwrap().unwrap()
}

pub(crate) struct Fixture {
    pub(crate) book: Book,
    chart_control: VId,
    march_control: VId,
    evidence: EvidenceRef,
    pub(crate) usd: UnitId,
    eur: UnitId,
}

impl Fixture {
    pub(crate) fn new() -> Self {
        Self::create(None)
    }

    fn in_directory(directory: &std::path::Path) -> Self {
        Self::create(Some(directory))
    }

    fn create(directory: Option<&std::path::Path>) -> Self {
        let units = UnitRegistry::embedded().unwrap();
        let usd = units.lookup("USD").unwrap();
        let eur = units.lookup("EUR").unwrap();
        let spec = BookSpec {
            book_id: BOOK,
            name: "Per-row native accounting".into(),
            base_unit: usd,
            calendar: FiscalCalendar::monthly("cal", 1, 1).unwrap(),
            time_zone_policy: None,
            entities: Vec::new(),
            opening_date: None,
        };
        let keys = BookKeys::for_development(0x95);
        let entropy = Entropy::deterministic(149);
        let mut book = match directory {
            Some(directory) => Book::create_dir(directory, keys, spec, entropy),
            None => Book::create_memory(keys, spec, entropy),
        }
        .unwrap();
        let chart = ["ar", "cash", "sales"]
            .into_iter()
            .map(|code| AccountSpec {
                code: code.into(),
                name: code.into(),
                account_type: if code == "sales" { 4 } else { 1 },
                normal_balance: u8::from(code == "sales"),
                is_leaf: true,
                unit_policy: UnitPolicy::AnyCurrency,
                parent_code: None,
                limit: None,
            })
            .collect::<Vec<_>>();
        let installed = book
            .install_chart(
                &chart,
                PRINCIPAL,
                day("2026-03-01"),
                b"chart",
                &cap(&["schema_change"]),
            )
            .unwrap()
            .unwrap();
        book.create_periods(2026, PRINCIPAL, &cap(&["schema_change"]))
            .unwrap()
            .unwrap();
        let opened = book
            .transition_period(
                "FY2026-P03",
                PeriodTransition::Open,
                PRINCIPAL,
                1,
                b"open",
                &cap(&["close"]),
            )
            .unwrap()
            .unwrap();
        let document = Document {
            book_id: BOOK,
            kind: 1,
            mime: "text/plain".into(),
            grade: 3,
            retrieved_by: PRINCIPAL,
            bytes: b"Per-row query invoice and remittance evidence".to_vec(),
        };
        book.add_document(&document).unwrap().unwrap();
        Self {
            book,
            chart_control: installed.control_entry,
            march_control: opened.control_entry,
            evidence: document.evidence_ref(1),
            usd,
            eur,
        }
    }

    pub(crate) fn proposal(
        &self,
        key: &str,
        date: &str,
        unit: UnitId,
        debit: &str,
        credit: &str,
        amount: i128,
    ) -> EntryPayload {
        let legs = vec![
            LegPayload::simple(
                Side::Debit,
                account_vid(BOOK, debit),
                Amount::new(unit, amount),
            ),
            LegPayload::simple(
                Side::Credit,
                account_vid(BOOK, credit),
                Amount::new(unit, amount),
            ),
        ];
        EntryPayload {
            schema_minor: fa_model::entry::SCHEMA_MINOR,
            book_id: BOOK,
            branch_id: Id128::TRUNK,
            class: EntryClass::ORIGINAL,
            effective_date: day(date),
            document_date: None,
            description: self.book.seal_text(key).unwrap(),
            effective_period: None,
            unit_totals: EntryPayload::fold_unit_totals(&legs).unwrap(),
            legs,
            control: None,
            base_totals: None,
            idempotency_key: key.as_bytes().to_vec(),
            origin: EntryOrigin::Intent {
                intent_oid: Oid([0x95; 32]),
                intent_kind: 1,
            },
            principal_ref: PRINCIPAL,
            session_ref: None,
            evidence: vec![self.evidence],
            supersession: Vec::new(),
            pending: None,
            external_ids: Vec::new(),
            extensions: Vec::new(),
            tags: Vec::new(),
        }
    }

    pub(crate) fn post(&mut self, proposal: EntryPayload) -> EntryRef {
        let proposal = self.book.at_par(proposal);
        self.book
            .post(PostRequest {
                proposal,
                approvals: Vec::new(),
                plan_certificate: None,
                capability: cap(&["post"]),
            })
            .unwrap()
            .unwrap()
            .entry_ref()
    }

    fn query(&self, tail: &str, cutoff: &str, seq: CommitSeq) -> Result<QueryRows, Refusal> {
        let text = format!(
            "MATCH (l:Leg)-[:POSTS_TO]->(a:Account {{code:'ar'}}), (l)-[:IN_UNIT]->(u:Unit) CALL fa.open_amount(l) YIELD open, age_days {tail} EFFECTIVE AT '{cutoff}' AS KNOWN AT {}",
            seq.0
        );
        let fa_query::Selection::Native(native) = fa_query::rewrite(&text).unwrap().selection
        else {
            panic!("native pipeline");
        };
        self.book
            .query_native(&cap(&["read"]), &native, seq, None)
            .unwrap()
    }

    fn lineage(&self, text: &str, seq: CommitSeq) -> QueryRows {
        let profiled = fa_query::rewrite(text).unwrap();
        let fa_query::Selection::Native(native) = profiled.selection else {
            panic!("native lineage pipeline");
        };
        self.book
            .query_native(&cap(&["read"]), &native, seq, profiled.period.as_deref())
            .unwrap()
            .unwrap()
    }
}

fn lineage_field<'a>(position: &'a QueryCell, name: &str) -> &'a QueryCell {
    let QueryCell::Map(fields) = position else {
        panic!("a lineage position is a map: {position:?}");
    };
    &fields.iter().find(|(key, _)| key == name).unwrap().1
}

fn lineage_position<'a>(net: &'a QueryCell, account: &str, unit: UnitId) -> &'a QueryCell {
    let QueryCell::List(positions) = net else {
        panic!("lineage positions are a list: {net:?}");
    };
    positions
        .iter()
        .find(|position| {
            lineage_field(position, "account") == &QueryCell::Vertex(account_vid(BOOK, account))
                && lineage_field(position, "unit_id") == &QueryCell::Int(i128::from(unit.0))
        })
        .unwrap()
}

// Compare multisets so an extra occurrence cannot replace a missing target.
// The expected identities come from the journal write receipts.
fn same_targets(rows: &[Vec<QueryCell>], expected: &[VId]) -> bool {
    let mut actual = Vec::new();
    for row in rows {
        let Some(QueryCell::Vertex(vid)) = row.first() else {
            return false;
        };
        actual.push(*vid);
    }
    actual.sort_unstable();
    let mut wanted = expected.to_vec();
    wanted.sort_unstable();
    actual == wanted
}

fn second_cell_for(rows: &QueryRows, target: VId) -> &QueryCell {
    &rows
        .rows
        .iter()
        .find(|row| row[0] == QueryCell::Vertex(target))
        .unwrap()[1]
}

#[test]
fn lineage_period_control_targets_match_the_independent_source_set() {
    let mut f = Fixture::new();
    let sale = f.post(f.proposal("first-day", "2026-03-01", f.usd, "ar", "sales", 910));
    let april = f
        .book
        .transition_period(
            "FY2026-P04",
            PeriodTransition::Open,
            PRINCIPAL,
            1,
            b"april-control",
            &cap(&["close"]),
        )
        .unwrap()
        .unwrap();
    let later = f.post(f.proposal("next-month", "2026-04-01", f.usd, "ar", "sales", 320));
    let at = book_head(&f.book);
    let reader = cap(&["read"]);
    for (vid, class, date) in [
        (f.chart_control, EntryClass::SCHEMA_CONTROL, "2026-03-01"),
        (f.march_control, EntryClass::PERIOD_CONTROL, "2026-03-01"),
        (sale.vid, EntryClass::ORIGINAL, "2026-03-01"),
        (
            april.control_entry,
            EntryClass::PERIOD_CONTROL,
            "2026-04-01",
        ),
        (later.vid, EntryClass::ORIGINAL, "2026-04-01"),
    ] {
        let (entry, seq) = f.book.read_entry(&reader, vid).unwrap().unwrap().unwrap();
        assert_eq!(entry.proposal.class, class);
        assert_eq!(entry.proposal.effective_date, day(date));
        assert!(seq <= at);
        if vid == f.chart_control {
            assert_eq!(entry.proposal.effective_period, None);
        }
    }
    // The chart shares the same date but has no IN_PERIOD relationship.
    let bare = f.lineage(
        "MATCH (e:Entry) RETURN e, e.class FOR PERIOD 'FY2026-P03'",
        at,
    );
    let expected = [f.march_control, sale.vid];
    assert!(same_targets(&bare.rows, &expected), "{bare:?}");
    assert_eq!(
        second_cell_for(&bare, f.march_control),
        &QueryCell::Int(i128::from(EntryClass::PERIOD_CONTROL.0))
    );
    assert_eq!(
        second_cell_for(&bare, sale.vid),
        &QueryCell::Int(i128::from(EntryClass::ORIGINAL.0))
    );
    let all = f.lineage("MATCH (e:Entry) CALL fa.lineage_net(e) YIELD net_legs RETURN e, net_legs FOR PERIOD 'FY2026-P03'", at);
    assert!(same_targets(&all.rows, &expected), "{all:?}");
    assert_eq!(
        second_cell_for(&all, f.march_control),
        &QueryCell::List(Vec::new())
    );
    let ar = lineage_position(second_cell_for(&all, sale.vid), "ar", f.usd);
    assert_eq!(
        lineage_field(ar, "net"),
        &QueryCell::Text("9.10 USD".into())
    );
    for (class, vid) in [
        (EntryClass::PERIOD_CONTROL, f.march_control),
        (EntryClass::ORIGINAL, sale.vid),
    ] {
        let single = f.lineage(&format!("MATCH (e:Entry) WHERE e.class = {} CALL fa.lineage_net(e) YIELD net_legs RETURN e, net_legs FOR PERIOD 'FY2026-P03'", class.0), at);
        assert_eq!(
            single.rows,
            [vec![
                QueryCell::Vertex(vid),
                second_cell_for(&all, vid).clone()
            ]]
        );
    }
    let mut missing = all.rows.clone();
    missing.retain(|row| row[0] != QueryCell::Vertex(f.march_control));
    assert!(!same_targets(&missing, &expected));
    let mut duplicate = all.rows.clone();
    duplicate.push(missing[0].clone());
    assert!(!same_targets(&duplicate, &expected));
    // The original row count alone would accept two copies of the sale.
    missing.push(missing[0].clone());
    assert!(!same_targets(&missing, &expected));
    assert_eq!(book_head(&f.book), at);
}

#[test]
fn lineage_pipeline_preserves_wide_exact_amounts_units_and_pending_exclusion() {
    let mut f = Fixture::new();
    // This admitted mantissa exceeds native decimal's exact range. Lineage
    // projects it without going through that lossy/narrow mirror.
    let wide = 10_i128.pow(28) + 123;
    let invoice = f.post(f.proposal("wide", "2026-03-01", f.usd, "ar", "sales", wide));
    let eur = f.post(f.proposal("euro", "2026-03-02", f.eur, "ar", "sales", 7));
    let mut pending = f.proposal("held", "2026-03-03", f.usd, "ar", "cash", 900);
    pending.class = EntryClass::PENDING;
    pending.pending = Some(Pending {
        timeout_ns: None,
        resolution_of: None,
        disposition: None,
    });
    let pending = f.post(pending);
    let at = book_head(&f.book);
    let rows = f.lineage(
        "MATCH (e:Entry) CALL fa.lineage_net(e) YIELD net_legs RETURN e AS entry, net_legs AS positions FOR PERIOD 'FY2026-P03'",
        at,
    );
    assert_eq!(rows.columns, ["entry", "positions"]);
    assert!(
        same_targets(
            &rows.rows,
            &[f.march_control, invoice.vid, eur.vid, pending.vid]
        ),
        "{rows:?}"
    );
    assert_eq!(
        second_cell_for(&rows, f.march_control),
        &QueryCell::List(Vec::new())
    );
    let positions = |entry: EntryRef| second_cell_for(&rows, entry.vid);
    let ar = lineage_position(positions(invoice), "ar", f.usd);
    assert_eq!(
        lineage_field(ar, "net"),
        &QueryCell::Text("100000000000000000000000001.23 USD".into())
    );
    assert_eq!(lineage_field(ar, "debits"), lineage_field(ar, "net"));
    assert_eq!(
        lineage_field(ar, "credits"),
        &QueryCell::Text("0.00 USD".into())
    );
    assert_eq!(
        lineage_field(ar, "dimensions"),
        &QueryCell::List(Vec::new())
    );
    let sales = lineage_position(positions(eur), "sales", f.eur);
    assert_eq!(
        lineage_field(sales, "net"),
        &QueryCell::Text("-0.07 EUR".into())
    );
    assert_eq!(positions(pending), &QueryCell::List(Vec::new()));
    assert_eq!(book_head(&f.book), at, "the pipeline is read-only");
}

#[test]
fn lineage_selectors_choose_the_target_without_cutting_later_corrections() {
    let mut f = Fixture::new();
    let original = f.proposal("original", "2026-03-01", f.usd, "ar", "sales", 10_000);
    let root = f.post(original.clone());
    let before = book_head(&f.book);
    let target_query = "MATCH (t:Entry) CALL fa.lineage_net(t) YIELD net_legs RETURN t, net_legs FOR PERIOD 'FY2026-P03' EFFECTIVE AT '2026-03-31'";
    let before_rows = f.lineage(target_query, before);
    assert!(
        same_targets(&before_rows.rows, &[f.march_control, root.vid]),
        "{before_rows:?}"
    );
    assert_eq!(
        second_cell_for(&before_rows, f.march_control),
        &QueryCell::List(Vec::new())
    );
    assert_eq!(
        lineage_field(
            lineage_position(second_cell_for(&before_rows, root.vid), "ar", f.usd),
            "net"
        ),
        &QueryCell::Text("100.00 USD".into())
    );
    f.book
        .transition_period(
            "FY2026-P04",
            PeriodTransition::Open,
            PRINCIPAL,
            1,
            b"open-april-lineage",
            &cap(&["close"]),
        )
        .unwrap()
        .unwrap();
    let mut reversal = original;
    reversal.class = EntryClass::REVERSAL;
    reversal.effective_date = day("2026-04-01");
    reversal.idempotency_key = b"lineage-reversal".to_vec();
    reversal.supersession = vec![Supersession {
        target: root,
        kind: SupersessionKind::Reverses,
        reason_code: 1,
    }];
    for leg in &mut reversal.legs {
        leg.side = match leg.side {
            Side::Debit => Side::Credit,
            Side::Credit => Side::Debit,
        };
    }
    reversal.unit_totals = EntryPayload::fold_unit_totals(&reversal.legs).unwrap();
    let reversal_ref = f.post(reversal.clone());
    let reversed = book_head(&f.book);
    // Both Entries are bound, but the selectors belong to the CALL target,
    // not the later-effective reversal selected through its lineage edge.
    let edge_query = "MATCH (e:Entry)-[:SUPERSEDES]->(t:Entry) CALL fa.lineage_net(t) YIELD net_legs RETURN t, e, net_legs FOR PERIOD 'FY2026-P03' EFFECTIVE AT '2026-03-31'";
    let rows = f.lineage(edge_query, reversed);
    assert_eq!(rows.rows.len(), 1);
    assert_eq!(rows.rows[0][0], QueryCell::Vertex(root.vid));
    assert_eq!(rows.rows[0][1], QueryCell::Vertex(reversal_ref.vid));
    let ar = lineage_position(&rows.rows[0][2], "ar", f.usd);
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
    assert_eq!(f.lineage(target_query, before), before_rows);

    reversal.effective_date = day("2026-04-02");
    reversal.idempotency_key = b"lineage-revival".to_vec();
    reversal.supersession[0].target = reversal_ref;
    for leg in &mut reversal.legs {
        leg.side = match leg.side {
            Side::Debit => Side::Credit,
            Side::Credit => Side::Debit,
        };
    }
    reversal.unit_totals = EntryPayload::fold_unit_totals(&reversal.legs).unwrap();
    f.post(reversal);
    let revived = book_head(&f.book);
    let after = f.lineage(edge_query, revived);
    assert_eq!(after.rows.len(), 1);
    assert_eq!(
        lineage_field(lineage_position(&after.rows[0][2], "ar", f.usd), "net"),
        &QueryCell::Text("100.00 USD".into())
    );
    assert_eq!(f.lineage(edge_query, reversed), rows);
    assert_eq!(book_head(&f.book), revived);
}

#[test]
fn lineage_certificate_replays_its_historical_fold_and_refuses_repaired_forgery() {
    let mut f = Fixture::new();
    let mut proposal = f.proposal(
        "lineage-original",
        "2026-03-01",
        f.usd,
        "ar",
        "sales",
        10_000,
    );
    let root = f.post(proposal.clone());
    let before = book_head(&f.book);
    let statement = |at: CommitSeq| {
        format!(
            "MATCH (e:Entry) WHERE e.class = {} CALL fa.lineage_net(e) YIELD net_legs RETURN e, net_legs AS positions AS KNOWN AT {}",
            EntryClass::ORIGINAL.0,
            at.0
        )
    };
    let certify = |f: &Fixture, at: CommitSeq| {
        f.book
            .certify_query(PRINCIPAL, &cap(&["read", "produce"]), &statement(at))
            .unwrap()
            .unwrap()
    };
    let certified = certify(&f, before);
    let certificate = &certified.certificate;
    assert_eq!(certified.rows.rows.len(), 1);
    assert_eq!(certified.rows.rows[0][0], QueryCell::Vertex(root.vid));
    assert_eq!(certificate.format(), QUERY_CERTIFICATE_FORMAT_V2);
    assert_eq!(certificate.known_at(), before);
    assert_eq!(certificate.native().plan.snapshot_seq, before);
    assert_eq!(
        certificate.pipeline_source().unwrap().plan.snapshot_seq,
        before
    );
    assert_ne!(
        certificate.native().statement,
        certificate.pipeline_source().unwrap().statement
    );
    let bytes = certificate.canonical_bytes().unwrap();
    assert_eq!(QueryCertificate::decode(&bytes).unwrap(), *certificate);
    assert_eq!(
        f.book
            .replay_query(PRINCIPAL, &cap(&["read"]), certificate)
            .unwrap()
            .unwrap(),
        certified.rows
    );
    assert_eq!(book_head(&f.book), before);

    proposal.class = EntryClass::REVERSAL;
    proposal.effective_date = DateDay::parse("2026-03-02").unwrap();
    proposal.idempotency_key = b"lineage-reversal".to_vec();
    proposal.supersession = vec![Supersession {
        target: root,
        kind: SupersessionKind::Reverses,
        reason_code: 1,
    }];
    for leg in &mut proposal.legs {
        leg.side = match leg.side {
            Side::Debit => Side::Credit,
            Side::Credit => Side::Debit,
        };
    }
    proposal.unit_totals = EntryPayload::fold_unit_totals(&proposal.legs).unwrap();
    f.post(proposal);
    let after = book_head(&f.book);
    assert_eq!(
        f.book
            .replay_query(PRINCIPAL, &cap(&["read"]), certificate)
            .unwrap()
            .unwrap(),
        certified.rows
    );
    assert_eq!(certify(&f, before).certificate, *certificate);
    let current = certify(&f, after);
    assert_ne!(current.rows.rows, certified.rows.rows);
    assert_ne!(
        current.certificate.parameters_digest(),
        certificate.parameters_digest()
    );

    // Rebuild a hostile v2 transcript through public accessors and repair
    // its outer hash. Valid framing must not replace the historical fold.
    let mut w = fa_model::Writer::new();
    w.bytes(QUERY_CERTIFICATE_FORMAT_V2)
        .bytes(&certificate.source_certificate().canonical_bytes().unwrap())
        .str(certificate.statement())
        .bytes(&certificate.pipeline_source().unwrap().canonical_bytes())
        .fixed(&[0x5a; 32])
        .bytes(&certificate.native().canonical_bytes())
        .bytes(certificate.output());
    let mut forged = w.finish().unwrap();
    let digest = fa_model::domain_digest(b"fa:query-certificate-digest:v2", &[&forged]);
    forged.extend_from_slice(&digest);
    let decoded = QueryCertificate::decode(&forged).expect("valid framing and repaired hash");
    let refusal = f
        .book
        .replay_query(PRINCIPAL, &cap(&["read"]), &decoded)
        .unwrap()
        .unwrap_err();
    assert_eq!(refusal.code, "FA-REF-150");
    assert_eq!(refusal.exit, fa_journal::exit::VERIFICATION);
    assert!(
        refusal.message.contains(
            "the regenerated lineage_net parameters differ from their certified commitment"
        ),
        "{refusal:?}"
    );
    assert_eq!(book_head(&f.book), after, "replay never publishes");
}

#[test]
fn native_pipeline_uses_historical_settlements_and_filters_after_the_fold() {
    let mut f = Fixture::new();
    let invoice = f.post(f.proposal("invoice", "2026-03-01", f.usd, "ar", "sales", 10_000));
    let original = book_head(&f.book);
    let mut receipt = f.proposal("receipt", "2026-03-10", f.usd, "cash", "ar", 4_000);
    receipt.legs[1].settles.push(Settlement {
        target: invoice,
        ordinal: 0,
        amount: Amount::new(f.usd, 4_000),
    });
    let receipt_ref = f.post(receipt.clone());
    let paid = book_head(&f.book);
    let tail = "WHERE age_days > 15 RETURN a.code AS account, open, age_days ORDER BY age_days DESC LIMIT 1";
    let paid_rows = f.query(tail, "2026-03-20", paid).unwrap();
    assert_eq!(paid_rows.columns, ["account", "open", "age_days"]);
    assert_eq!(
        paid_rows.rows,
        vec![vec![
            QueryCell::Text("ar".into()),
            QueryCell::Decimal("60".into()),
            QueryCell::Int(19)
        ]]
    );
    assert!(paid_rows.statement.contains("UNWIND $__fa_rows"));
    assert_eq!(
        f.query(tail, "2026-03-20", original).unwrap().rows[0][1],
        QueryCell::Decimal("100".into())
    );
    let earlier = f
        .query("RETURN open, age_days", "2026-03-05", paid)
        .unwrap();
    assert_eq!(
        earlier.rows,
        vec![vec![QueryCell::Decimal("100".into()), QueryCell::Int(4)]]
    );

    let mut pending = f.proposal("pending", "2026-03-02", f.usd, "ar", "cash", 9_000);
    pending.class = EntryClass::PENDING;
    pending.pending = Some(Pending {
        timeout_ns: None,
        resolution_of: None,
        disposition: None,
    });
    f.post(pending);
    let head = book_head(&f.book);
    assert_eq!(
        f.query(tail, "2026-03-20", head).unwrap().rows,
        paid_rows.rows
    );
    let all = f
        .query("RETURN open, age_days", "2026-03-20", head)
        .unwrap();
    assert_eq!(all.rows.len(), 3);
    assert!(all.rows.contains(&vec![QueryCell::Null, QueryCell::Null]));
    assert_eq!(
        f.query("RETURN u.code, SUM(open)", "2026-03-20", head)
            .unwrap_err()
            .code,
        code::QUERY_AMOUNT_LAW
    );
    assert_eq!(
        f.query(
            "WHERE open IS NOT NULL RETURN u.code, SUM(open)",
            "2026-03-20",
            head
        )
        .unwrap()
        .rows,
        vec![vec![
            QueryCell::Text("USD".into()),
            QueryCell::Decimal("60".into())
        ]]
    );

    // A later-recorded reversal does not change the earlier prefix. Its
    // effective date also cannot reopen the item before that civil cutoff.
    receipt.class = EntryClass::REVERSAL;
    receipt.effective_date = day("2026-03-22");
    receipt.idempotency_key = b"reverse-receipt".to_vec();
    receipt.description = f.book.seal_text("reverse receipt").unwrap();
    receipt.supersession = vec![Supersession {
        target: receipt_ref,
        kind: SupersessionKind::Reverses,
        reason_code: 1,
    }];
    for leg in &mut receipt.legs {
        leg.side = match leg.side {
            Side::Debit => Side::Credit,
            Side::Credit => Side::Debit,
        };
        leg.settles.clear();
    }
    receipt.unit_totals = EntryPayload::fold_unit_totals(&receipt.legs).unwrap();
    f.post(receipt);
    let later = book_head(&f.book);
    assert_eq!(
        f.query(tail, "2026-03-20", later).unwrap().rows,
        paid_rows.rows
    );
    assert_eq!(
        f.query(tail, "2026-03-31", later).unwrap().rows[0][1],
        QueryCell::Decimal("100".into())
    );
    assert_eq!(
        f.query(tail, "2026-03-20", paid)
            .unwrap()
            .canonical_bytes()
            .unwrap(),
        paid_rows.canonical_bytes().unwrap()
    );
    assert_eq!(book_head(&f.book), later, "queries never publish");
}

#[test]
fn native_pipeline_preserves_exact_units_and_refuses_unsupported_certification() {
    let mut f = Fixture::new();
    f.post(f.proposal("usd", "2026-03-01", f.usd, "ar", "sales", 123));
    f.post(f.proposal("eur", "2026-03-02", f.eur, "ar", "sales", 7));
    let at = book_head(&f.book);
    let rows = f
        .query(
            "RETURN u.code AS unit, SUM(open) AS total ORDER BY unit",
            "2026-03-31",
            at,
        )
        .unwrap();
    assert_eq!(
        rows.rows,
        vec![
            vec![
                QueryCell::Text("EUR".into()),
                QueryCell::Decimal("0.07".into())
            ],
            vec![
                QueryCell::Text("USD".into()),
                QueryCell::Decimal("1.23".into())
            ],
        ]
    );
    let statement = "MATCH (l:Leg) CALL fa.open_amount(l) YIELD open, age_days RETURN open EFFECTIVE AT '2026-03-31'";
    let certified = f
        .book
        .certify_query(PRINCIPAL, &cap(&["read", "produce"]), statement)
        .unwrap()
        .unwrap();
    assert_eq!(
        certified.certificate.format(),
        crate::query::QUERY_CERTIFICATE_FORMAT_V2
    );
    assert!(certified.certificate.pipeline_source().is_some());
    assert!(certified.certificate.parameters_digest().is_some());
    assert_eq!(
        f.book
            .replay_query(PRINCIPAL, &cap(&["read"]), &certified.certificate)
            .unwrap()
            .unwrap(),
        certified.rows
    );
    for branch in ["scenario:forecast", "draft:forecast"] {
        let refusal = f
            .book
            .certify_query(
                PRINCIPAL,
                &cap(&["read", "produce"]),
                &format!("{statement} AT BRANCH '{branch}'"),
            )
            .unwrap()
            .unwrap_err();
        assert_eq!(refusal.code, code::QUERY_PROFILE);
        assert!(refusal.message.contains("trunk"));
    }
    let denied = f
        .book
        .certify_query(PRINCIPAL, &cap(&["produce"]), statement)
        .unwrap()
        .unwrap_err();
    assert_ne!(
        denied.code,
        code::QUERY_PROFILE,
        "current read authority is checked first"
    );
    assert_eq!(book_head(&f.book), at);
}

#[test]
fn distinct_leg_amounts_include_wide_fallbacks_and_replay_the_exact_count() {
    let mut f = Fixture::new();
    let wide = 10_i128.pow(20);
    for (key, amount) in [
        ("small-first", 123),
        ("small-again", 123),
        ("wide-first", wide),
        ("wide-again", wide),
    ] {
        f.post(f.proposal(key, "2026-03-01", f.usd, "ar", "sales", amount));
    }
    f.post(f.proposal("eur-distinct", "2026-03-01", f.eur, "ar", "sales", 7));
    let head = book_head(&f.book);
    let reader = cap(&["read", "produce"]);
    let statement = "MATCH (l:Leg)-[:IN_UNIT]->(u:Unit) WHERE l.side = 0 RETURN u.code AS unit, COUNT(DISTINCT l.amount) AS amounts, COUNT(l.amount) AS mirrored, COUNT(*) AS legs ORDER BY amounts DESC, unit";
    let certified = f
        .book
        .certify_query(PRINCIPAL, &reader, statement)
        .unwrap()
        .unwrap();
    assert_eq!(
        certified.rows.rows,
        [
            vec![
                QueryCell::Text("USD".into()),
                QueryCell::Int(2),
                QueryCell::Int(2),
                QueryCell::Int(4),
            ],
            vec![
                QueryCell::Text("EUR".into()),
                QueryCell::Int(1),
                QueryCell::Int(1),
                QueryCell::Int(1),
            ],
        ]
    );
    assert_eq!(
        f.book
            .replay_query(PRINCIPAL, &reader, &certified.certificate)
            .unwrap()
            .unwrap(),
        certified.rows,
    );
    let pinned = f
        .book
        .certify_query(
            PRINCIPAL,
            &reader,
            &format!(
                "MATCH (l:Leg) WHERE l.unit_id = {} AND l.side = 0 RETURN COUNT(DISTINCT l.amount) AS amounts",
                f.usd.0
            ),
        )
        .unwrap()
        .unwrap();
    assert_eq!(pinned.rows.rows, [vec![QueryCell::Int(2)]]);
    let refusal = f
        .book
        .certify_query(
            PRINCIPAL,
            &reader,
            "MATCH (l:Leg) RETURN COUNT(DISTINCT l.amount)",
        )
        .unwrap()
        .unwrap_err();
    assert_eq!(refusal.code, code::QUERY_AMOUNT_LAW);
    assert_eq!(book_head(&f.book), head, "query counts never publish");
}

#[test]
fn native_amount_aggregates_require_a_direct_unit_witness() {
    let mut f = Fixture::new();
    f.post(f.proposal("usd-unit-witness", "2026-03-01", f.usd, "ar", "sales", 123));
    f.post(f.proposal("eur-unit-witness", "2026-03-02", f.eur, "ar", "sales", 7));
    let head = book_head(&f.book);
    let reader = cap(&["read", "produce"]);
    let expected = vec![
        vec![
            QueryCell::Text("EUR".into()),
            QueryCell::Decimal("0.07".into()),
        ],
        vec![
            QueryCell::Text("USD".into()),
            QueryCell::Decimal("1.23".into()),
        ],
    ];
    for relationship in ["-[:IN_UNIT]->", "-[:IN_UNIT*1..1]->", "-[:IN_UNIT]->{1}"] {
        let statement = format!(
            "MATCH (l:Leg){relationship}(u:Unit) WHERE l.side = 0 RETURN u.code AS unit, SUM(l.amount) AS total ORDER BY unit"
        );
        let certified = f
            .book
            .certify_query(PRINCIPAL, &reader, &statement)
            .unwrap()
            .unwrap();
        assert_eq!(certified.rows.rows, expected, "{relationship}");
        assert_eq!(
            f.book
                .replay_query(PRINCIPAL, &reader, &certified.certificate)
                .unwrap()
                .unwrap(),
            certified.rows,
            "{relationship}",
        );
    }
    // These are valid native WALK forms. The zero-hop occurrence returns
    // u=l, not a Unit; u.code is then NULL for both currencies. Aggregating
    // that group would report the meaningless combined amount 1.30.
    let fa_query::Selection::Native(raw) = fa_query::rewrite(
        "MATCH (l:Leg)-[:IN_UNIT*0]->(u) WHERE l.side = 0 RETURN u.code AS unit, l.amount AS amount",
    )
    .unwrap()
    .selection
    else {
        panic!("native zero-hop walk");
    };
    let raw = f
        .book
        .query_native(&cap(&["read"]), &raw, head, None)
        .unwrap()
        .unwrap();
    assert_eq!(raw.rows.len(), 2);
    assert!(raw.rows.iter().all(|row| row[0] == QueryCell::Null));
    assert!(
        raw.rows
            .contains(&vec![QueryCell::Null, QueryCell::Decimal("0.07".into()),])
    );
    assert!(
        raw.rows
            .contains(&vec![QueryCell::Null, QueryCell::Decimal("1.23".into()),])
    );
    for relationship in [
        "-[:IN_UNIT*0]->",
        "-[:IN_UNIT*0..1]->",
        "-[:IN_UNIT]->{0,1}",
    ] {
        let statement = format!(
            "MATCH (l:Leg){relationship}(u) WHERE l.side = 0 RETURN u.code AS unit, SUM(l.amount) AS total ORDER BY unit"
        );
        let refusal = f
            .book
            .certify_query(PRINCIPAL, &reader, &statement)
            .unwrap()
            .unwrap_err();
        assert_eq!(refusal.code, code::QUERY_AMOUNT_LAW, "{relationship}");
        assert!(refusal.message.contains("every unit"), "{refusal:?}");
    }
    assert_eq!(book_head(&f.book), head, "query checks never publish");
}

#[test]
fn historical_query_authority_binds_native_reads_certification_and_typed_replay() {
    let mut f = Fixture::new();
    f.post(f.proposal(
        "historical-invoice",
        "2026-03-01",
        f.usd,
        "ar",
        "sales",
        10_000,
    ));
    let pin = book_head(&f.book);
    let statement = format!(
        "MATCH (l:Leg) RETURN COUNT(*) AS legs AS KNOWN AT {}",
        pin.0
    );
    let fa_query::Selection::Native(native) = fa_query::rewrite(&statement).unwrap().selection
    else {
        panic!("native statement");
    };
    let reader = cap(&["read"]).known_at_most(pin);
    let producer = cap(&["read", "produce"]).known_at_most(pin);
    let original = f
        .book
        .query_native_for(PRINCIPAL, &reader, &native, pin, None)
        .unwrap()
        .unwrap();
    assert_eq!(original.rows, vec![vec![QueryCell::Int(2)]]);
    let certified = f
        .book
        .certify_query(PRINCIPAL, &producer, &statement)
        .unwrap()
        .unwrap();
    assert_eq!(certified.rows, original);
    let pipeline = format!(
        "MATCH (l:Leg)-[:POSTS_TO]->(a:Account {{code:'ar'}}) CALL fa.open_amount(l) YIELD open, age_days RETURN open, age_days EFFECTIVE AT '2026-03-20' AS KNOWN AT {}",
        pin.0
    );
    let certified_pipeline = f
        .book
        .certify_query(PRINCIPAL, &producer, &pipeline)
        .unwrap()
        .unwrap();
    assert!(certified_pipeline.certificate.pipeline_source().is_some());

    // The current graph now differs. Both certificate versions and a fresh
    // native query still read the selected old snapshot under current authority.
    f.post(f.proposal("later-invoice", "2026-03-02", f.usd, "ar", "sales", 4_000));
    let head = book_head(&f.book);
    assert_eq!(
        f.book
            .query_native(&cap(&["read"]), &native, head, None)
            .unwrap()
            .unwrap()
            .rows,
        vec![vec![QueryCell::Int(4)]]
    );
    assert_eq!(
        f.book
            .query_native_for(PRINCIPAL, &reader, &native, pin, None)
            .unwrap()
            .unwrap(),
        original
    );
    assert_eq!(
        f.book
            .certify_query(PRINCIPAL, &producer, &statement)
            .unwrap()
            .unwrap()
            .rows,
        original
    );
    for certified in [&certified, &certified_pipeline] {
        assert_eq!(
            f.book
                .replay_query(PRINCIPAL, &reader, &certified.certificate)
                .unwrap()
                .unwrap()
                .canonical_bytes()
                .unwrap(),
            certified.rows.canonical_bytes().unwrap()
        );
        assert_eq!(
            f.book
                .query_certificate_status(PRINCIPAL, &reader, &certified.certificate)
                .unwrap()
                .unwrap_err()
                .code,
            "FA-REF-011",
            "status observes HEAD even when replay itself is authorized"
        );
    }

    // No selector inferred from a predicate narrows the graph's reach. These
    // refusals precede even looking up the deliberately nonexistent period.
    let scopes = [
        producer.clone().known_at_most(CommitSeq(pin.0 - 1)),
        producer.clone().for_accounts(&["ar"]).unwrap(),
        producer.clone().for_periods(&["FY2026-P03"]).unwrap(),
        producer.clone().effective_through(day("2026-03-31")),
        producer
            .clone()
            .for_classes(&[EntryClass::ORIGINAL])
            .unwrap(),
        producer.clone().on_branch(Id128([0x96; 16])).unwrap(),
        producer.clone().for_books(&[Id128([0x96; 16])]).unwrap(),
    ];
    for scoped in scopes {
        assert_eq!(
            f.book
                .query_native_for(PRINCIPAL, &scoped, &native, pin, Some("missing-period"))
                .unwrap()
                .unwrap_err()
                .code,
            "FA-REF-011"
        );
        assert_eq!(
            f.book
                .certify_query(PRINCIPAL, &scoped, &statement)
                .unwrap()
                .unwrap_err()
                .code,
            "FA-REF-011"
        );
        assert_eq!(
            f.book
                .replay_query(PRINCIPAL, &scoped, &certified.certificate)
                .unwrap()
                .unwrap_err()
                .code,
            "FA-REF-011"
        );
    }
    assert_eq!(
        f.book
            .query_native_for(PRINCIPAL, &reader, &native, head, None)
            .unwrap()
            .unwrap_err()
            .code,
        "FA-REF-011"
    );
    for suffix in ["", " AS KNOWN AT HEAD", " AS CURRENTLY STATED"] {
        assert_eq!(
            f.book
                .certify_query(
                    PRINCIPAL,
                    &producer,
                    &format!("MATCH (l:Leg) RETURN COUNT(*) AS legs{suffix}"),
                )
                .unwrap()
                .unwrap_err()
                .code,
            "FA-REF-011"
        );
    }
    assert!(
        fa_query::rewrite("MATCH (l:Leg) FOR SYSTEM_TIME AS OF SEQ 999 RETURN l").is_err(),
        "Native cannot smuggle a second sequence past the authorized binding"
    );
    assert_eq!(
        book_head(&f.book),
        head,
        "read-only operations do not publish"
    );
}

#[test]
fn historical_query_authority_expires_and_revokes_at_the_current_head() {
    let mut f = Fixture::new();
    f.post(f.proposal(
        "original-invoice",
        "2026-03-01",
        f.usd,
        "ar",
        "sales",
        10_000,
    ));
    let pin = book_head(&f.book);
    let statement = format!(
        "MATCH (l:Leg) RETURN COUNT(*) AS legs AS KNOWN AT {}",
        pin.0
    );
    let fa_query::Selection::Native(native) = fa_query::rewrite(&statement).unwrap().selection
    else {
        panic!("native statement");
    };
    let pinned = cap(&["read", "produce"]).known_at_most(pin);
    let expiring = pinned.clone().expiring_at(CommitSeq(pin.0 + 1));
    let certified = f
        .book
        .certify_query(PRINCIPAL, &expiring, &statement)
        .unwrap()
        .unwrap();
    f.post(f.proposal("expiry-advances", "2026-03-02", f.usd, "ar", "sales", 100));
    f.book
        .revoke_capability(
            cap(&["issue_capability"]),
            pinned.commitment().unwrap(),
            day("2026-03-03"),
            b"withdraw-query-reader",
            "Withdraw historical query authority",
        )
        .unwrap()
        .unwrap();
    let head = book_head(&f.book);
    for (capability, expected) in [(&expiring, "FA-REF-014"), (&pinned, "FA-REF-023")] {
        assert_eq!(
            f.book
                .query_native_for(PRINCIPAL, capability, &native, pin, Some("missing-period"))
                .unwrap()
                .unwrap_err()
                .code,
            expected,
            "authority refusal wins over protected historical metadata"
        );
        assert_eq!(
            f.book
                .certify_query(PRINCIPAL, capability, &statement)
                .unwrap()
                .unwrap_err()
                .code,
            expected
        );
        assert_eq!(
            f.book
                .replay_query(PRINCIPAL, capability, &certified.certificate)
                .unwrap()
                .unwrap_err()
                .code,
            expected
        );
    }
    assert_eq!(book_head(&f.book), head);
}
