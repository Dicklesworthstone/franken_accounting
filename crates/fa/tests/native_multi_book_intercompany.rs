//! Native report-only cross-book pairs, exact source provenance and FX carry.
#![forbid(unsafe_code)]

use fa::consolidation::native_multi_book::{
    IntercompanyPairKind, NativeConsolidationMember, NativeConsolidationSelection,
    NativeConsolidationSource, NativeCurrentRateSelection, NativeGroupSelection,
    NativeIntercompanySelection, NativeMultiBookConsolidation,
};
use fa::{Book, BookKeys, Entropy};
use fa_journal::{
    AccountSpec, BookSpec, FxRateDocument, FxRatePurpose, FxRateTerms, PostRequest, UnitPolicy,
};
use fa_model::{
    AccountType, EntryClass, EntryOrigin, EntryPayload, EntryRef, EvidenceRef, Id128, LegPayload,
    Oid, OwnershipPct, RelationshipKind, RelationshipSpec, Supersession, SupersessionKind,
    account_vid, legal_entity_vid,
};
use fa_money::{Amount, RoundingLaw, Side, UnitId, UnitRegistry};
use fa_policy::Capability;
use fa_statements::Statement;
use fa_time::{DateDay, FiscalCalendar, PeriodTransition};
use fgdb_types::{CommitSeq, VId};

const PRINCIPAL: VId = VId(0x7654);
const JANUARY: &str = "FY2026-P01";
const FEBRUARY: &str = "FY2026-P02";
const DECEMBER: &str = "FY2026-P12";

fn day(month: u8, date: u8) -> DateDay {
    DateDay::from_ymd(2026, month, date).unwrap()
}

fn cap(operations: &[&str]) -> Capability {
    Capability::embedded(PRINCIPAL, operations).unwrap()
}

fn book_head(book: &Book) -> CommitSeq {
    book.head(&Capability::embedded(VId(1), &["read"]).unwrap())
        .unwrap()
        .unwrap()
}

struct Ledger {
    book: Book,
    unit: UnitId,
    evidence: EvidenceRef,
}

impl Ledger {
    fn new(seed: u8, currency: &str, entities: &[&str], chart: &[(&str, AccountType)]) -> Self {
        let unit = UnitRegistry::embedded().unwrap().lookup(currency).unwrap();
        let id = Id128([seed; 16]);
        let spec = BookSpec {
            book_id: id,
            name: format!("native FX fixture {seed}"),
            base_unit: unit,
            calendar: FiscalCalendar::monthly(&format!("calendar-{seed}"), 1, 1).unwrap(),
            time_zone_policy: None,
            entities: entities
                .iter()
                .map(|code| fa_journal::genesis::LegalEntitySpec {
                    code: (*code).into(),
                    name: (*code).into(),
                    functional_unit: unit,
                })
                .collect(),
            opening_date: None,
        };
        let mut book = Book::create_memory(
            BookKeys::for_development(seed),
            spec,
            Entropy::deterministic(u64::from(seed)),
        )
        .unwrap();
        let accounts: Vec<_> = chart
            .iter()
            .map(|(code, kind)| AccountSpec {
                code: (*code).into(),
                name: (*code).into(),
                account_type: kind.0,
                normal_balance: u8::from(matches!(
                    *kind,
                    AccountType::LIABILITY | AccountType::EQUITY | AccountType::REVENUE
                )),
                is_leaf: true,
                unit_policy: UnitPolicy::AnyCurrency,
                parent_code: None,
                limit: None,
            })
            .collect();
        book.install_chart(
            &accounts,
            PRINCIPAL,
            day(1, 1),
            b"chart",
            &cap(&["read", "schema_change"]),
        )
        .unwrap()
        .unwrap();
        book.create_periods(2026, PRINCIPAL, &cap(&["read", "schema_change"]))
            .unwrap()
            .unwrap();
        for period in [JANUARY, FEBRUARY] {
            book.transition_period(
                period,
                PeriodTransition::Open,
                PRINCIPAL,
                1,
                format!("open-{period}").as_bytes(),
                &cap(&["close"]),
            )
            .unwrap()
            .unwrap();
        }
        let document = book
            .upload_document(
                &cap(&["read", "post"]),
                fa_journal::UploadRequest {
                    kind: 21,
                    mime: "text/plain".into(),
                    bytes: b"fixture subscriptions and operating evidence".to_vec(),
                    asserted_grade: None,
                },
            )
            .unwrap()
            .unwrap();
        Self {
            book,
            unit,
            evidence: EvidenceRef {
                document_oid: document.oid,
                doc_commit: document.doc_commit,
                role: 1,
            },
        }
    }

    fn role(&mut self, account: &str, role: &str) {
        self.book
            .record_account_role(
                &fa::account_role::AccountRoleSpec {
                    account: account_vid(self.book.context().book_id, account),
                    role: role.into(),
                    assigned: true,
                },
                PRINCIPAL,
                format!("role-{account}-{role}").as_bytes(),
                &cap(&["read", "schema_change"]),
            )
            .unwrap()
            .unwrap();
    }

    fn proposal(
        &mut self,
        key: &str,
        at: DateDay,
        debit: &str,
        credit: &str,
        unit: UnitId,
        amount: i128,
    ) -> EntryPayload {
        let id = self.book.context().book_id;
        let legs = vec![
            LegPayload::simple(
                Side::Debit,
                account_vid(id, debit),
                Amount::new(unit, amount),
            ),
            LegPayload::simple(
                Side::Credit,
                account_vid(id, credit),
                Amount::new(unit, amount),
            ),
        ];
        EntryPayload {
            schema_minor: fa_model::entry::SCHEMA_MINOR,
            book_id: id,
            branch_id: Id128::TRUNK,
            class: EntryClass::ORIGINAL,
            effective_date: at,
            document_date: None,
            description: self.book.seal_text(key).unwrap(),
            effective_period: None,
            unit_totals: EntryPayload::fold_unit_totals(&legs).unwrap(),
            legs,
            control: None,
            base_totals: None,
            idempotency_key: key.as_bytes().to_vec(),
            origin: EntryOrigin::Intent {
                intent_oid: self.evidence.document_oid,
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

    fn commit(&mut self, proposal: EntryPayload) -> EntryRef {
        self.book
            .post(PostRequest {
                proposal,
                approvals: Vec::new(),
                capability: cap(&["read", "post"]),
                plan_certificate: None,
            })
            .unwrap()
            .unwrap()
            .entry_ref()
    }

    fn post(&mut self, key: &str, debit: &str, credit: &str, amount: i128) -> EntryRef {
        let proposal = self.proposal(key, day(1, 15), debit, credit, self.unit, amount);
        self.commit(proposal)
    }

    fn post_on(
        &mut self,
        key: &str,
        at: DateDay,
        debit: &str,
        credit: &str,
        amount: i128,
    ) -> EntryRef {
        let proposal = self.proposal(key, at, debit, credit, self.unit, amount);
        self.commit(proposal)
    }

    fn open_period(&mut self, period: &str) {
        self.book
            .transition_period(
                period,
                PeriodTransition::Open,
                PRINCIPAL,
                1,
                format!("open-{period}").as_bytes(),
                &cap(&["close"]),
            )
            .unwrap()
            .unwrap();
    }

    fn closing_routes(&mut self, retained: &str, key: &[u8]) {
        let id = self.book.context().book_id;
        let description = self
            .book
            .seal_text("Reviewed income closing routes")
            .unwrap();
        self.book
            .set_closing_routes(
                fa::ClosingRoutesRequest {
                    principal: PRINCIPAL,
                    effective_from: day(1, 1),
                    routes: [
                        (account_vid(id, "revenue"), account_vid(id, retained)),
                        (account_vid(id, "expense"), account_vid(id, retained)),
                    ]
                    .into(),
                    idempotency_key: key.to_vec(),
                    description,
                },
                &cap(&["read", "schema_change"]),
            )
            .unwrap()
            .unwrap();
    }

    fn configure_closing(&mut self, retained: &str) {
        self.role("retained", "retained_earnings");
        self.open_period("FY2026-CLOSE");
        self.closing_routes(retained, b"income-closing-routes");
    }

    fn close_income(&mut self, key: &str) -> EntryRef {
        let capability = cap(&["read", "post", "close"]);
        let prepared = self
            .book
            .prepare_year_end_close(
                &fa::YearEndCloseRequest {
                    fiscal_year: 2026,
                    closing_period: "FY2026-CLOSE".into(),
                },
                &capability,
            )
            .unwrap()
            .unwrap();
        let mut template = self.proposal(key, day(12, 31), "cash", "capital", self.unit, 0);
        template.class = EntryClass::CLOSING;
        template.effective_period = Some(fa_model::PeriodRef {
            calendar: self.book.context().calendar.id.clone(),
            code: "FY2026-CLOSE".into(),
        });
        template.legs.clear();
        template.unit_totals.clear();
        let intent = fa::PostIntent::new(prepared.proposal(template).unwrap(), Vec::new()).unwrap();
        let plan = self.book.plan(intent, &capability).unwrap().unwrap();
        self.book
            .commit_plan(plan, &capability)
            .unwrap()
            .unwrap()
            .entry_ref()
    }

    fn reverse(&mut self, key: &str, target: EntryRef, at: DateDay) {
        let (entry, _) = self
            .book
            .read_entry(&cap(&["read"]), target.vid)
            .unwrap()
            .unwrap()
            .unwrap();
        let mut proposal = entry.proposal;
        proposal.class = EntryClass::REVERSAL;
        proposal.effective_date = at;
        proposal.idempotency_key = key.as_bytes().to_vec();
        proposal.description = self.book.seal_text(key).unwrap();
        proposal.supersession = vec![Supersession {
            target,
            kind: SupersessionKind::Reverses,
            reason_code: 1,
        }];
        for leg in &mut proposal.legs {
            leg.side = leg.side.flipped();
            leg.settles.clear();
        }
        proposal.unit_totals = EntryPayload::fold_unit_totals(&proposal.legs).unwrap();
        self.commit(proposal);
    }

    fn rate(&mut self, num: u128, den: u128, at: DateDay, purpose: FxRatePurpose) -> Oid {
        let usd = self.book.context().units.lookup("USD").unwrap();
        self.rate_pair(usd, self.unit, num, den, at, purpose)
    }

    fn rate_pair(
        &mut self,
        base: UnitId,
        quote: UnitId,
        num: u128,
        den: u128,
        at: DateDay,
        purpose: FxRatePurpose,
    ) -> Oid {
        let rate = FxRateDocument::new(
            FxRateTerms {
                base_unit: base,
                quote_unit: quote,
                rate_num: num,
                rate_den: den,
                rounding: RoundingLaw::HalfEven,
            },
            at,
            1,
            purpose,
            "native-intercompany-fixture",
        )
        .unwrap();
        self.book
            .upload_fx_rate(&cap(&["read", "post"]), &rate)
            .unwrap()
            .unwrap()
            .oid
    }

    fn small_foreign(&mut self, key: &str, debit: &str, credit: &str) -> EntryRef {
        let foreign = self.book.context().units.lookup("CAD").unwrap();
        let rate = self.rate_pair(
            self.unit,
            foreign,
            1,
            3,
            day(1, 15),
            FxRatePurpose::SpotClose,
        );
        let proposal = self.proposal(key, day(1, 15), debit, credit, foreign, 3);
        let proposal = self
            .book
            .value_fx_proposal(
                &cap(&["read", "post"]),
                proposal,
                fa::FxLawId::SpotClose,
                &[rate],
            )
            .unwrap()
            .unwrap();
        assert!(
            proposal
                .legs
                .iter()
                .all(|leg| leg.base_amount.unwrap().mantissa == 1)
        );
        self.commit(proposal)
    }

    fn source(
        &mut self,
        period: &str,
        at: Option<CommitSeq>,
        selection: &NativeConsolidationSelection,
    ) -> NativeConsolidationSource {
        self.book
            .consolidation_source_selected(PRINCIPAL, &cap(&["read"]), period, at, selection)
            .unwrap()
            .unwrap()
    }

    fn refuses(&mut self, period: &str, selection: &NativeConsolidationSelection) -> String {
        self.book
            .consolidation_source_selected(PRINCIPAL, &cap(&["read"]), period, None, selection)
            .unwrap()
            .unwrap_err()
            .to_string()
    }
}

struct Fixture {
    group: Ledger,
    parent: Ledger,
    subsidiary: Ledger,
    translation: Option<NativeCurrentRateSelection>,
}

impl Fixture {
    fn new(currency: &str, marked: bool) -> Self {
        Self::new_in_month(currency, marked, 1)
    }

    fn new_in_month(currency: &str, marked: bool, month: u8) -> Self {
        let chart = [
            ("cash", AccountType::ASSET),
            ("investment", AccountType::ASSET),
            ("receivable", AccountType::ASSET),
            ("payable", AccountType::LIABILITY),
            ("capital", AccountType::EQUITY),
            ("retained", AccountType::EQUITY),
            ("cta", AccountType::EQUITY),
            ("revenue", AccountType::REVENUE),
            ("expense", AccountType::EXPENSE),
        ];
        let mut group = Ledger::new(121, "USD", &["P", "S"], &chart);
        group.role("investment", "investment_in_subsidiary");
        group.role("capital", "contributed_capital");
        let id = group.book.context().book_id;
        group
            .book
            .record_relationship(
                &RelationshipSpec {
                    from: legal_entity_vid(id, "P"),
                    to: legal_entity_vid(id, "S"),
                    kind: RelationshipKind::Owns {
                        pct: OwnershipPct::new(1, 1).unwrap(),
                    },
                    basis: "equity_voting".into(),
                    valid_from: day(1, 1),
                    valid_to: None,
                },
                PRINCIPAL,
                day(1, 1),
                b"ownership",
                &cap(&["read", "schema_change"]),
            )
            .unwrap()
            .unwrap();
        let mut parent = Ledger::new(122, "USD", &[], &chart);
        let mut subsidiary = Ledger::new(123, currency, &[], &chart);
        if month == 12 {
            for ledger in [&mut group, &mut parent, &mut subsidiary] {
                ledger.open_period(DECEMBER);
            }
        }
        if marked {
            parent.role("receivable", "intercompany");
            subsidiary.role("payable", "intercompany");
            group.role("receivable", "intercompany");
            group.role("payable", "intercompany");
        }
        parent.post_on("parent-capital", day(month, 15), "cash", "capital", 100_000);
        parent.post_on(
            "investment",
            day(month, 15),
            "investment",
            "cash",
            if currency == "USD" { 50_000 } else { 35_000 },
        );
        subsidiary.post_on(
            "subsidiary-capital",
            day(month, 15),
            "cash",
            "capital",
            50_000,
        );
        let translation = if currency == "USD" {
            None
        } else {
            subsidiary.role("capital", "contributed_capital");
            subsidiary.role("retained", "retained_earnings");
            let historical = subsidiary.rate(7, 10, day(month, 15), FxRatePurpose::SpotClose);
            let closing = subsidiary.rate(3, 4, day(month, 31), FxRatePurpose::PeriodClose);
            let average = subsidiary.rate(18, 25, day(month, 31), FxRatePurpose::PeriodAverage);
            Some(NativeCurrentRateSelection {
                reporting_unit: group.unit,
                cta_account: "cta".into(),
                closing_rate: closing,
                average_rate: average,
                historical_rates: vec![historical],
                opening: None,
            })
        };
        Self {
            group,
            parent,
            subsidiary,
            translation,
        }
    }

    fn pair(
        &self,
        key: &str,
        left: EntryRef,
        left_leg: u16,
        right: EntryRef,
        right_leg: u16,
    ) -> [NativeIntercompanySelection; 2] {
        [
            NativeIntercompanySelection {
                pair_key: key.into(),
                entry: left,
                leg_ordinal: left_leg,
                counterparty_book: self.subsidiary.book.context().book_id,
                counterparty_entry: right,
                counterparty_leg_ordinal: right_leg,
            },
            NativeIntercompanySelection {
                pair_key: key.into(),
                entry: right,
                leg_ordinal: right_leg,
                counterparty_book: self.parent.book.context().book_id,
                counterparty_entry: left,
                counterparty_leg_ordinal: left_leg,
            },
        ]
    }

    fn selections(
        &self,
        pairs: &[[NativeIntercompanySelection; 2]],
    ) -> [NativeConsolidationSelection; 2] {
        [
            NativeConsolidationSelection {
                intercompany: pairs.iter().map(|pair| pair[0].clone()).collect(),
                translation: None,
            },
            NativeConsolidationSelection {
                intercompany: pairs.iter().map(|pair| pair[1].clone()).collect(),
                translation: self.translation.clone(),
            },
        ]
    }

    fn members(
        &mut self,
        period: &str,
        selections: &[NativeConsolidationSelection; 2],
        prefixes: [Option<CommitSeq>; 2],
    ) -> Vec<NativeConsolidationMember> {
        // No member maps into the group CTA leaf: translation derives CTA, and
        // the engine refuses a mapped source balance there. The members' own
        // `cta` leaves carry no activity, so leaving them unmapped is exact.
        let mapping = || {
            [
                "cash",
                "investment",
                "receivable",
                "payable",
                "capital",
                "retained",
                "revenue",
                "expense",
            ]
            .into_iter()
            .map(|code| (code.into(), code.into()))
            .collect()
        };
        vec![
            NativeConsolidationMember {
                entity_code: "P".into(),
                source: self.parent.source(period, prefixes[0], &selections[0]),
                mapping_version: 1,
                account_mapping: mapping(),
            },
            NativeConsolidationMember {
                entity_code: "S".into(),
                source: self.subsidiary.source(period, prefixes[1], &selections[1]),
                mapping_version: 1,
                account_mapping: mapping(),
            },
        ]
    }

    fn run(
        &mut self,
        period: &str,
        members: &[NativeConsolidationMember],
    ) -> NativeMultiBookConsolidation {
        self.group
            .book
            .consolidate_member_books(PRINCIPAL, &cap(&["read"]), period, None, members)
            .unwrap()
            .unwrap()
    }

    fn refuses_group(&mut self, members: &[NativeConsolidationMember]) -> String {
        self.group
            .book
            .consolidate_member_books(PRINCIPAL, &cap(&["read"]), JANUARY, None, members)
            .unwrap()
            .unwrap_err()
            .to_string()
    }
}

fn value(statement: &Statement, code: &str) -> i128 {
    statement
        .lines
        .iter()
        .find(|line| line.code == code)
        .unwrap()
        .amounts[0]
}

#[test]
fn native_foreign_pairs_translate_stock_and_activity_at_their_registered_rates() {
    let mut fixture = Fixture::new("CAD", true);
    let parent_loan = fixture.parent.post("loan", "receivable", "cash", 15_000);
    let subsidiary_loan = fixture.subsidiary.post("loan", "cash", "payable", 20_000);
    let parent_fee = fixture.parent.post("fee", "cash", "revenue", 7_200);
    let subsidiary_fee = fixture.subsidiary.post("fee", "expense", "cash", 10_000);
    fixture
        .parent
        .post("external-sale", "cash", "revenue", 7_000);
    fixture
        .subsidiary
        .post("external-sale", "cash", "revenue", 10_000);
    fixture
        .subsidiary
        .post("external-cost", "expense", "cash", 4_000);
    let selections = fixture.selections(&[
        fixture.pair("loan", parent_loan, 0, subsidiary_loan, 1),
        fixture.pair("fee", parent_fee, 1, subsidiary_fee, 0),
    ]);
    let members = fixture.members(JANUARY, &selections, [None, None]);
    let heads = [
        book_head(&fixture.group.book),
        book_head(&fixture.parent.book),
        book_head(&fixture.subsidiary.book),
    ];
    let report = fixture.run(JANUARY, &members);
    assert_eq!(value(&report.group.run.balance_sheet, "assets"), 113_700);
    assert_eq!(
        value(&report.group.run.balance_sheet, "total_equity"),
        113_700
    );
    assert_eq!(value(&report.group.run.income_statement, "revenue"), 14_200);
    assert_eq!(value(&report.group.run.income_statement, "expense"), 2_880);
    assert_eq!(
        value(&report.group.run.income_statement, "net_income"),
        11_320
    );
    assert_eq!(
        report.translations[0]
            .result
            .statement
            .cta_schedule
            .ending_cumulative_cta_credit,
        2_380
    );
    assert_eq!(report.intercompany.len(), 2);
    let loan = report
        .intercompany
        .iter()
        .find(|pair| pair.pair_key == "loan")
        .unwrap();
    assert_eq!(loan.kind, IntercompanyPairKind::ReciprocalReceivablePayable);
    assert_eq!(loan.left.entry, parent_loan);
    assert_eq!(
        (loan.left.stock_net, loan.left.income_net),
        (15_000, 15_000)
    );
    assert_eq!(loan.right.entry, subsidiary_loan);
    assert_eq!(
        (loan.right.stock_net, loan.right.income_net),
        (-20_000, -20_000)
    );
    assert_eq!(loan.right.functional_unit, fixture.subsidiary.unit);
    let fee = report
        .intercompany
        .iter()
        .find(|pair| pair.pair_key == "fee")
        .unwrap();
    assert_eq!(fee.kind, IntercompanyPairKind::ReciprocalRevenueExpense);
    assert_eq!(fee.left.account_code, "revenue");
    assert_eq!((fee.left.stock_net, fee.right.stock_net), (-7_200, 10_000));
    assert!(
        report
            .group
            .run
            .eliminations
            .iter()
            .all(|entry| entry.is_balanced())
    );
    assert_eq!(
        heads,
        [
            book_head(&fixture.group.book),
            book_head(&fixture.parent.book),
            book_head(&fixture.subsidiary.book),
        ]
    );
    let mut reordered = selections.clone();
    for selection in &mut reordered {
        selection.intercompany.reverse();
    }
    let mut replay = fixture.members(JANUARY, &reordered, [Some(heads[1]), Some(heads[2])]);
    replay.reverse();
    assert_eq!(fixture.run(JANUARY, &replay), report);
}

#[test]
fn foreign_opening_carry_binds_historical_pair_associations_and_allows_unchanged_continuation() {
    let mut fixture = Fixture::new("CAD", false);
    let left = fixture.parent.post("loan", "receivable", "cash", 15_000);
    let right = fixture.subsidiary.post("loan", "cash", "payable", 20_000);
    let pair = fixture.pair("loan", left, 0, right, 1);
    let selections = fixture.selections(&[pair]);
    let members = fixture.members(JANUARY, &selections, [None, None]);
    let january = fixture.run(JANUARY, &members);
    assert_eq!(value(&january.group.run.balance_sheet, "assets"), 102_500);
    let carry = january
        .translation_carry(fixture.subsidiary.book.context().book_id)
        .unwrap();
    let closing = fixture
        .subsidiary
        .rate(3, 4, day(2, 28), FxRatePurpose::PeriodClose);
    let average = fixture
        .subsidiary
        .rate(3, 4, day(2, 28), FxRatePurpose::PeriodAverage);
    let mut february = selections.clone();
    let translation = february[1].translation.as_mut().unwrap();
    translation.closing_rate = closing;
    translation.average_rate = average;
    translation.opening = Some(carry);
    let mut renamed = february[1].clone();
    renamed.intercompany[0].pair_key = "same-amount-new-association".into();
    assert!(
        fixture
            .subsidiary
            .refuses(FEBRUARY, &renamed)
            .contains("intercompany attribution changed")
    );
    let mut omitted = february[1].clone();
    omitted.intercompany.clear();
    assert!(
        fixture
            .subsidiary
            .refuses(FEBRUARY, &omitted)
            .contains("intercompany attribution changed")
    );
    let mut different_peer = february[1].clone();
    different_peer.intercompany[0]
        .counterparty_entry
        .entry_digest[0] ^= 1;
    assert!(
        fixture
            .subsidiary
            .refuses(FEBRUARY, &different_peer)
            .contains("intercompany attribution changed")
    );
    let members = fixture.members(FEBRUARY, &february, [None, None]);
    let report = fixture.run(FEBRUARY, &members);
    assert_eq!(value(&report.group.run.balance_sheet, "assets"), 102_500);
    assert_eq!(value(&report.group.run.income_statement, "net_income"), 0);
    assert_eq!(report.intercompany[0].left.income_net, 0);
    assert_eq!(report.intercompany[0].right.income_net, 0);
    assert_eq!(
        report.translations[0]
            .result
            .statement
            .cta_schedule
            .ending_cumulative_cta_credit,
        2_500
    );
    assert!(
        report
            .translation_carry(fixture.subsidiary.book.context().book_id)
            .is_some()
    );
}

#[test]
fn prior_foreign_income_pairs_keep_their_historical_translation_in_retained_earnings() {
    let mut fixture = Fixture::new("CAD", false);
    let left = fixture.parent.post("fee", "cash", "revenue", 7_200);
    let right = fixture.subsidiary.post("fee", "expense", "cash", 10_000);
    fixture
        .parent
        .post("external-sale", "cash", "revenue", 7_000);
    fixture
        .subsidiary
        .post("external-sale", "cash", "revenue", 10_000);
    fixture
        .subsidiary
        .post("external-cost", "expense", "cash", 4_000);
    let selections = fixture.selections(&[fixture.pair("fee", left, 1, right, 0)]);
    let members = fixture.members(JANUARY, &selections, [None, None]);
    let mut january = fixture.run(JANUARY, &members);
    assert_eq!(value(&january.group.run.balance_sheet, "assets"), 113_700);
    assert_eq!(
        value(&january.group.run.income_statement, "net_income"),
        11_320
    );
    let original_carry = january
        .translation_carry(fixture.subsidiary.book.context().book_id)
        .unwrap();
    let pair_carry = &january.translations[0].result.intercompany_carry[0];
    assert_eq!(pair_carry.pair_key, "fee");
    assert_eq!(pair_carry.functional_net, 10_000);
    assert_eq!(pair_carry.reporting_net, 7_200);
    // Public report rows cannot be edited to manufacture the private native
    // predecessor. The carrying value must remain the January computation.
    january.translations[0].result.intercompany_carry[0].reporting_net = 99_999;
    assert_eq!(
        january
            .translation_carry(fixture.subsidiary.book.context().book_id)
            .unwrap(),
        original_carry,
    );

    let closing = fixture
        .subsidiary
        .rate(4, 5, day(2, 28), FxRatePurpose::PeriodClose);
    let average = fixture
        .subsidiary
        .rate(4, 5, day(2, 28), FxRatePurpose::PeriodAverage);
    let mut february = selections.clone();
    let translation = february[1].translation.as_mut().unwrap();
    translation.closing_rate = closing;
    translation.average_rate = average;
    translation.opening = Some(original_carry);
    let members = fixture.members(FEBRUARY, &february, [None, None]);
    let heads = [
        book_head(&fixture.group.book),
        book_head(&fixture.parent.book),
        book_head(&fixture.subsidiary.book),
    ];
    let report = fixture.run(FEBRUARY, &members);
    assert_eq!(value(&report.group.run.balance_sheet, "assets"), 116_000);
    assert_eq!(
        value(&report.group.run.balance_sheet, "total_equity"),
        116_000
    );
    assert_eq!(value(&report.group.run.income_statement, "revenue"), 0);
    assert_eq!(value(&report.group.run.income_statement, "expense"), 0);
    assert_eq!(value(&report.group.run.income_statement, "net_income"), 0);
    let translation = &report.translations[0].result;
    // Aggregate retained earnings is a loss of 2,880, yet the expense pair's
    // opening debit is 7,200. Gross attribution must survive that netting.
    assert_eq!(
        translation.statement.prior_retained_earnings_reporting,
        -2_880
    );
    assert_eq!(
        translation
            .statement
            .cta_schedule
            .ending_cumulative_cta_credit,
        4_680
    );
    assert_eq!(translation.intercompany_carry[0].functional_net, 10_000);
    assert_eq!(translation.intercompany_carry[0].reporting_net, 7_200);
    assert!(
        report
            .group
            .run
            .eliminations
            .iter()
            .all(|entry| entry.is_balanced())
    );
    assert_eq!(
        heads,
        [
            book_head(&fixture.group.book),
            book_head(&fixture.parent.book),
            book_head(&fixture.subsidiary.book),
        ],
    );
    let mut replay = fixture.members(FEBRUARY, &february, [Some(heads[1]), Some(heads[2])]);
    replay.reverse();
    assert_eq!(fixture.run(FEBRUARY, &replay), report);

    let mut reassociated = february[1].clone();
    reassociated.intercompany[0].pair_key = "same-fee-new-name".into();
    assert!(
        fixture
            .subsidiary
            .refuses(FEBRUARY, &reassociated)
            .contains("intercompany attribution changed")
    );
    let mut omitted = february[1].clone();
    omitted.intercompany.clear();
    assert!(
        fixture
            .subsidiary
            .refuses(FEBRUARY, &omitted)
            .contains("intercompany attribution changed")
    );
}

#[test]
fn later_reversal_preserves_opening_pair_carry_and_refuses_a_new_fx_mismatch() {
    let mut fixture = Fixture::new("CAD", false);
    let left = fixture.parent.post("fee", "cash", "revenue", 7_200);
    let right = fixture.subsidiary.post("fee", "expense", "cash", 10_000);
    let selections = fixture.selections(&[fixture.pair("fee", left, 1, right, 0)]);
    let members = fixture.members(JANUARY, &selections, [None, None]);
    let january = fixture.run(JANUARY, &members);
    fixture.parent.reverse("reverse-fee", left, day(2, 15));
    fixture.subsidiary.reverse("reverse-fee", right, day(2, 15));
    let closing = fixture
        .subsidiary
        .rate(4, 5, day(2, 28), FxRatePurpose::PeriodClose);
    let average = fixture
        .subsidiary
        .rate(18, 25, day(2, 28), FxRatePurpose::PeriodAverage);
    let mut february = selections.clone();
    let selected = february[1].translation.as_mut().unwrap();
    selected.closing_rate = closing;
    selected.average_rate = average;
    selected.opening = january.translation_carry(fixture.subsidiary.book.context().book_id);
    let members = fixture.members(FEBRUARY, &february, [None, None]);
    let report = fixture.run(FEBRUARY, &members);
    assert_eq!(value(&report.group.run.balance_sheet, "assets"), 105_000);
    assert_eq!(
        value(&report.group.run.balance_sheet, "total_equity"),
        105_000
    );
    assert_eq!(value(&report.group.run.income_statement, "net_income"), 0);
    let carry = &report.translations[0].result.intercompany_carry;
    assert_eq!(carry.len(), 1);
    assert_eq!(carry[0].pair_key, "fee");
    assert_eq!(carry[0].functional_net, 0);
    assert_eq!(carry[0].reporting_net, 0);
    assert_eq!(report.intercompany[0].right.stock_net, 0);
    assert_eq!(report.intercompany[0].right.income_net, -10_000);

    // The new interval's income still uses its own average. If that value
    // differs from the counterparty's reversal, the group must refuse.
    let changed_average = fixture
        .subsidiary
        .rate(4, 5, day(2, 28), FxRatePurpose::PeriodAverage);
    february[1].translation.as_mut().unwrap().average_rate = changed_average;
    let members = fixture.members(FEBRUARY, &february, [None, None]);
    let head = book_head(&fixture.group.book);
    let refusal = fixture
        .group
        .book
        .consolidate_member_books(PRINCIPAL, &cap(&["read"]), FEBRUARY, None, &members)
        .unwrap()
        .unwrap_err();
    assert!(refusal.to_string().contains("residual"), "{refusal}");
    assert_eq!(book_head(&fixture.group.book), head);
}

#[test]
fn gross_native_coverage_rejects_omitted_roots_even_when_the_account_nets_to_zero() {
    let mut fixture = Fixture::new("USD", false);
    let original = fixture
        .parent
        .book
        .consolidation_source(PRINCIPAL, &cap(&["read"]), JANUARY, None)
        .unwrap()
        .unwrap();
    let selected = fixture
        .parent
        .source(JANUARY, None, &NativeConsolidationSelection::default());
    assert_eq!(selected.source_digest(), original.source_digest());
    let left = fixture
        .parent
        .small_foreign("tiny-loan", "receivable", "cash");
    let right = fixture
        .subsidiary
        .small_foreign("tiny-loan", "cash", "payable");
    let selections = fixture.selections(&[fixture.pair("tiny", left, 0, right, 1)]);
    let unselected = fixture.selections(&[]);
    let incomplete = fixture.members(JANUARY, &unselected, [None, None]);
    fixture.group.role("receivable", "intercompany");
    assert!(
        fixture
            .refuses_group(&incomplete)
            .contains("group intercompany-role")
    );
    fixture.parent.role("receivable", "intercompany");
    assert!(
        fixture
            .parent
            .refuses(JANUARY, &unselected[0])
            .contains("unselected gross native")
    );
    let members = fixture.members(JANUARY, &selections, [None, None]);
    let report = fixture.run(JANUARY, &members);
    assert_eq!(value(&report.group.run.balance_sheet, "assets"), 100_000);
    assert_eq!(report.intercompany.len(), 1);
    assert_eq!(
        (
            report.intercompany[0].left.stock_net,
            report.intercompany[0].right.stock_net
        ),
        (1, -1)
    );
    let before = book_head(&fixture.parent.book);
    fixture
        .parent
        .small_foreign("another-root", "cash", "receivable");
    assert!(
        fixture
            .parent
            .refuses(JANUARY, &selections[0])
            .contains("unselected gross native")
    );
    let pinned = fixture.parent.source(JANUARY, Some(before), &selections[0]);
    assert_eq!(pinned.source_digest(), members[0].source.source_digest());
    let denied = fixture
        .parent
        .book
        .consolidation_source_selected(
            PRINCIPAL,
            &cap(&["post"]),
            "not-a-period",
            None,
            &NativeConsolidationSelection::default(),
        )
        .unwrap()
        .unwrap_err();
    assert_ne!(denied.code, fa::consolidation::CONSOLIDATION_REFUSED);
}

#[test]
fn equal_valued_repairing_changes_provenance_and_unknown_group_entities_refuse_normally() {
    let mut fixture = Fixture::new("USD", true);
    let p1 = fixture.parent.post("loan-1", "receivable", "cash", 10_000);
    let p2 = fixture.parent.post("loan-2", "receivable", "cash", 10_000);
    let s1 = fixture.subsidiary.post("loan-1", "cash", "payable", 10_000);
    let s2 = fixture.subsidiary.post("loan-2", "cash", "payable", 10_000);
    let original = fixture.selections(&[
        fixture.pair("first", p1, 0, s1, 1),
        fixture.pair("second", p2, 0, s2, 1),
    ]);
    let reassociated = fixture.selections(&[
        fixture.pair("first", p1, 0, s2, 1),
        fixture.pair("second", p2, 0, s1, 1),
    ]);
    let members = fixture.members(JANUARY, &original, [None, None]);
    let first = fixture.run(JANUARY, &members);
    let other_members = fixture.members(JANUARY, &reassociated, [None, None]);
    let second = fixture.run(JANUARY, &other_members);
    assert_eq!(first.group, second.group);
    assert_ne!(first.input_digest, second.input_digest);
    assert_ne!(first.run_digest, second.run_digest);
    assert_ne!(
        members[0].source.source_digest(),
        other_members[0].source.source_digest()
    );
    assert_ne!(
        first.intercompany[0].left.source_digest,
        second.intercompany[0].left.source_digest
    );
    let mut unknown = members.clone();
    unknown[1].entity_code = "not-a-group-entity".into();
    assert!(
        fixture
            .refuses_group(&unknown)
            .contains("unknown group entity")
    );
}

#[test]
fn intrinsic_closing_attributes_current_foreign_income_to_retained_equity_and_pins_history() {
    let mut fixture = Fixture::new_in_month("CAD", false, 12);
    fixture.parent.role("revenue", "intercompany_activity");
    fixture.subsidiary.role("expense", "intercompany_activity");
    let left = fixture
        .parent
        .post_on("closed-fee", day(12, 20), "cash", "revenue", 7_200);
    let right = fixture
        .subsidiary
        .post_on("closed-fee", day(12, 20), "expense", "cash", 10_000);
    let selections = fixture.selections(&[fixture.pair("closed-fee", left, 1, right, 0)]);
    fixture.parent.configure_closing("retained");
    fixture.subsidiary.configure_closing("retained");
    fixture.parent.close_income("parent-first-close");
    fixture.subsidiary.close_income("subsidiary-first-close");
    let heads = [
        book_head(&fixture.group.book),
        book_head(&fixture.parent.book),
        book_head(&fixture.subsidiary.book),
    ];
    let members = fixture.members(DECEMBER, &selections, [Some(heads[1]), Some(heads[2])]);
    let report = fixture.run(DECEMBER, &members);
    let mut export = members.clone();
    let producer = cap(&["read", "produce"]);
    for (i, ledger) in [&mut fixture.parent, &mut fixture.subsidiary]
        .into_iter()
        .enumerate()
    {
        export[i].source = ledger
            .book
            .consolidation_source_selected(
                PRINCIPAL,
                &producer,
                DECEMBER,
                Some(heads[i + 1]),
                &selections[i],
            )
            .unwrap()
            .unwrap();
    }
    let exported = fixture
        .group
        .book
        .consolidate_member_books_selected(
            PRINCIPAL,
            &producer,
            DECEMBER,
            Some(heads[0]),
            &export,
            &NativeGroupSelection {
                export_sources: true,
                ..NativeGroupSelection::default()
            },
        )
        .unwrap()
        .unwrap();
    assert_eq!(exported.group, report.group);
    let artifact = exported.translation_artifact.unwrap();
    let mut writer = fa_model::Writer::new();
    writer
        .fixed(b"fa:translated-multi-book-sources:v1")
        .bytes(&artifact.bytes)
        .bytes(&artifact.plan_bytes)
        .bytes(artifact.source_bytes.as_deref().unwrap());
    let mut file = writer.finish().unwrap();
    let verify = |bytes: &[u8]| {
        fa_verify::multi_book::verify_translated_multi_book_cocycle(bytes, &Default::default())
    };
    let verified = verify(&file).unwrap();
    assert!(verified.sources_checked);
    assert_eq!(verified.source_input_digest, artifact.source_input_digest.0);
    // The final field is the last fee's current Closing allocation.
    *file.last_mut().unwrap() ^= 1;
    assert_eq!(
        verify(&file).unwrap_err().predicate,
        "multi_book_input_digest"
    );
    // Redirect the final retained allocation to a nonexistent account,
    // then rebind the Closing digest. The identity check must still fail.
    *file.last_mut().unwrap() ^= 1;
    let end = file.len();
    file[end - 48..end - 32].fill(0);
    let mut cursor = end - artifact.source_bytes.as_ref().unwrap().len();
    for _ in 0..2 {
        let size = u32::from_le_bytes(file[cursor..cursor + 4].try_into().unwrap());
        cursor += 4 + size as usize;
    }
    let forged = fa_model::domain_digest(
        b"fa:multi-book-income-closing-source:v1",
        &[&file[cursor + 4..]],
    );
    let at = b"fa:translated-multi-book-sources:v1".len()
        + 4
        + fa_verify::multi_book::TRANSLATED_MULTI_BOOK_FORMAT.len();
    file[at..at + 32].copy_from_slice(&forged);
    let error = verify(&file).unwrap_err();
    assert_eq!(error.predicate, "multi_book_sources", "{error}");
    assert_eq!(error.coordinates.pair_id.as_deref(), Some("closed-fee"));
    assert_eq!(book_head(&fixture.group.book), heads[0]);
    assert_eq!(book_head(&fixture.parent.book), heads[1]);
    assert_eq!(book_head(&fixture.subsidiary.book), heads[2]);
    let fee = &report.intercompany[0];
    assert_eq!((fee.left.stock_net, fee.right.stock_net), (0, 0));
    assert_eq!(
        (fee.left.income_net, fee.right.income_net),
        (-7_200, 10_000)
    );
    let parent = fee.left.closing.as_ref().unwrap();
    let subsidiary = fee.right.closing.as_ref().unwrap();
    assert_eq!(
        (parent.closed_net, parent.current_closed_net),
        (-7_200, -7_200)
    );
    assert_eq!(
        (subsidiary.closed_net, subsidiary.current_closed_net),
        (10_000, 10_000)
    );
    assert_eq!(parent.retained_earnings_account, "retained");
    let retained = account_vid(fixture.group.book.context().book_id, "retained").0;
    let eliminated: Vec<_> = report
        .group
        .run
        .eliminations
        .iter()
        .filter(|entry| entry.code.contains("closed-fee"))
        .flat_map(|entry| &entry.legs)
        .collect();
    assert_eq!(eliminated.len(), 2);
    assert!(eliminated.iter().all(|leg| leg.account_id == retained));
    assert_eq!(value(&report.group.run.balance_sheet, "assets"), 102_200);
    assert_eq!(
        value(&report.group.run.balance_sheet, "total_equity"),
        102_200
    );
    assert_eq!(value(&report.group.run.balance_sheet, "balance_check"), 0);
    assert_eq!(value(&report.group.run.income_statement, "net_income"), 0);
    assert_eq!(
        report.translations[0]
            .result
            .statement
            .ending_retained_earnings_reporting,
        -7_200
    );
    assert_eq!(
        heads,
        [
            book_head(&fixture.group.book),
            book_head(&fixture.parent.book),
            book_head(&fixture.subsidiary.book)
        ]
    );

    // A later reclose cannot hide an unselected gross posting from a marked
    // account, or change the exact closing sources of an earlier report.
    fixture.parent.post_on(
        "unselected-after-close",
        day(12, 22),
        "cash",
        "revenue",
        100,
    );
    fixture.parent.close_income("parent-reclose-unselected");
    assert!(
        fixture
            .parent
            .refuses(DECEMBER, &selections[0])
            .contains("unselected gross native")
    );
    let replay = fixture.members(DECEMBER, &selections, [Some(heads[1]), Some(heads[2])]);
    assert_eq!(fixture.run(DECEMBER, &replay), report);
}

#[test]
fn intrinsic_closing_matches_a_closed_peer_with_an_unclosed_reporting_currency_peer() {
    let mut fixture = Fixture::new_in_month("USD", false, 12);
    let left = fixture
        .parent
        .post_on("mixed-fee", day(12, 20), "cash", "revenue", 500);
    let right = fixture
        .subsidiary
        .post_on("mixed-fee", day(12, 20), "expense", "cash", 500);
    let selections = fixture.selections(&[fixture.pair("mixed-fee", left, 1, right, 0)]);
    fixture.parent.configure_closing("retained");
    fixture.parent.close_income("only-parent-close");
    let members = fixture.members(DECEMBER, &selections, [None, None]);
    let report = fixture.run(DECEMBER, &members);
    assert_eq!(
        (
            report.intercompany[0].left.stock_net,
            report.intercompany[0].right.stock_net
        ),
        (0, 500)
    );
    assert!(report.intercompany[0].right.closing.is_none());
    let id = fixture.group.book.context().book_id;
    let accounts: std::collections::BTreeSet<_> = report
        .group
        .run
        .eliminations
        .iter()
        .filter(|entry| entry.code.contains("mixed-fee"))
        .flat_map(|entry| entry.legs.iter().map(|leg| leg.account_id))
        .collect();
    assert_eq!(
        accounts,
        [account_vid(id, "retained").0, account_vid(id, "expense").0].into()
    );
    assert_eq!(value(&report.group.run.balance_sheet, "assets"), 100_000);
    assert_eq!(value(&report.group.run.balance_sheet, "balance_check"), 0);
    assert_eq!(value(&report.group.run.income_statement, "net_income"), 0);
}

#[test]
fn intrinsic_closing_preserves_zero_total_stock_portions_after_economic_reversal_and_reclose() {
    let mut fixture = Fixture::new_in_month("USD", false, 12);
    let left = fixture
        .parent
        .post_on("reversed-closed-fee", day(12, 20), "cash", "revenue", 500);
    let right =
        fixture
            .subsidiary
            .post_on("reversed-closed-fee", day(12, 20), "expense", "cash", 500);
    let selections = fixture.selections(&[fixture.pair("reversed-closed-fee", left, 1, right, 0)]);
    fixture.parent.configure_closing("retained");
    fixture.subsidiary.configure_closing("retained");
    fixture.parent.close_income("parent-before-reversal");
    fixture
        .subsidiary
        .close_income("subsidiary-before-reversal");
    fixture
        .parent
        .reverse("parent-economic-reversal", left, day(12, 21));
    fixture
        .subsidiary
        .reverse("subsidiary-economic-reversal", right, day(12, 21));
    let members = fixture.members(DECEMBER, &selections, [None, None]);
    let reversed = fixture.run(DECEMBER, &members);
    let fee = &reversed.intercompany[0];
    assert_eq!((fee.left.stock_net, fee.right.stock_net), (500, -500));
    assert_eq!((fee.left.income_net, fee.right.income_net), (0, 0));
    assert_eq!(fee.left.closing.as_ref().unwrap().closed_net, -500);
    assert_eq!(fee.right.closing.as_ref().unwrap().closed_net, 500);
    let legs: Vec<_> = reversed
        .group
        .run
        .eliminations
        .iter()
        .filter(|entry| entry.code.contains("reversed-closed-fee"))
        .flat_map(|entry| &entry.legs)
        .collect();
    assert_eq!(
        legs.len(),
        4,
        "zero total economic stock retains both physical carrying portions"
    );
    assert_eq!(value(&reversed.group.run.balance_sheet, "balance_check"), 0);
    assert_eq!(
        value(&reversed.group.run.balance_sheet, "total_equity"),
        100_000
    );

    fixture.parent.close_income("parent-after-reversal");
    fixture.subsidiary.close_income("subsidiary-after-reversal");
    let members = fixture.members(DECEMBER, &selections, [None, None]);
    let reclosed = fixture.run(DECEMBER, &members);
    for endpoint in [
        &reclosed.intercompany[0].left,
        &reclosed.intercompany[0].right,
    ] {
        assert_eq!(endpoint.stock_net, 0);
        assert_eq!(endpoint.closing.as_ref().unwrap().closed_net, 0);
    }
    assert_eq!(
        value(&reclosed.group.run.balance_sheet, "total_equity"),
        100_000
    );
    assert_eq!(value(&reclosed.group.run.balance_sheet, "balance_check"), 0);
    assert_ne!(reclosed.input_digest, reversed.input_digest);
}

#[test]
fn intrinsic_closing_refuses_different_retained_routes_and_netted_gross_attribution() {
    let mut wrong = Fixture::new_in_month("USD", false, 12);
    let left = wrong
        .parent
        .post_on("wrong-route-fee", day(12, 20), "cash", "revenue", 500);
    let right = wrong
        .subsidiary
        .post_on("wrong-route-fee", day(12, 20), "expense", "cash", 500);
    let selected = wrong.selections(&[wrong.pair("wrong-route-fee", left, 1, right, 0)]);
    wrong.parent.configure_closing("capital");
    wrong.parent.close_income("wrong-equity-close");
    let before = book_head(&wrong.parent.book);
    assert!(
        wrong
            .parent
            .refuses(DECEMBER, &selected[0])
            .contains("original route map")
    );
    assert_eq!(book_head(&wrong.parent.book), before);

    let mut netted = Fixture::new_in_month("CAD", false, 12);
    let left = netted
        .parent
        .post_on("netted-fee", day(12, 20), "cash", "revenue", 7_200);
    let right = netted
        .subsidiary
        .post_on("netted-fee", day(12, 20), "expense", "cash", 10_000);
    netted
        .subsidiary
        .post_on("unrelated-refund", day(12, 21), "cash", "expense", 9_000);
    let selected = netted.selections(&[netted.pair("netted-fee", left, 1, right, 0)]);
    netted.parent.configure_closing("retained");
    netted.subsidiary.configure_closing("retained");
    netted.parent.close_income("parent-netted-close");
    netted.subsidiary.close_income("subsidiary-netted-close");
    let members = netted.members(DECEMBER, &selected, [None, None]);
    let before = book_head(&netted.group.book);
    let refusal = netted
        .group
        .book
        .consolidate_member_books(PRINCIPAL, &cap(&["read"]), DECEMBER, None, &members)
        .unwrap()
        .unwrap_err();
    assert!(refusal.to_string().contains("gross"), "{refusal}");
    assert_eq!(book_head(&netted.group.book), before);
}

#[test]
fn intrinsic_closing_carries_prior_foreign_pairs_and_their_later_economic_reversals() {
    let mut fixture = Fixture::new_in_month("CAD", false, 12);
    let left = fixture
        .parent
        .post_on("prior-closed-fee", day(12, 20), "cash", "revenue", 7_200);
    let right =
        fixture
            .subsidiary
            .post_on("prior-closed-fee", day(12, 20), "expense", "cash", 10_000);
    let mut selections = fixture.selections(&[fixture.pair("prior-closed-fee", left, 1, right, 0)]);
    fixture.parent.configure_closing("retained");
    fixture.subsidiary.configure_closing("retained");
    fixture.parent.close_income("parent-december-close");
    fixture.subsidiary.close_income("subsidiary-december-close");
    let members = fixture.members(DECEMBER, &selections, [None, None]);
    let december = fixture.run(DECEMBER, &members);
    let carry = december
        .translation_carry(fixture.subsidiary.book.context().book_id)
        .unwrap();
    for ledger in [
        &mut fixture.group,
        &mut fixture.parent,
        &mut fixture.subsidiary,
    ] {
        ledger
            .book
            .create_periods(2027, PRINCIPAL, &cap(&["read", "schema_change"]))
            .unwrap()
            .unwrap();
        ledger.open_period("FY2027-P01");
    }
    let through = DateDay::from_ymd(2027, 1, 31).unwrap();
    let closing = fixture
        .subsidiary
        .rate(4, 5, through, FxRatePurpose::PeriodClose);
    let average = fixture
        .subsidiary
        .rate(18, 25, through, FxRatePurpose::PeriodAverage);
    let selected = selections[1].translation.as_mut().unwrap();
    selected.opening = Some(carry);
    selected.closing_rate = closing;
    selected.average_rate = average;
    let members = fixture.members("FY2027-P01", &selections, [None, None]);
    let january = fixture.run("FY2027-P01", &members);
    assert_eq!(value(&january.group.run.balance_sheet, "assets"), 104_200);
    assert_eq!(value(&january.group.run.balance_sheet, "balance_check"), 0);
    assert_eq!(
        january.translations[0].result.intercompany_carry[0].reporting_net,
        7_200
    );
    assert_eq!(
        january.intercompany[0]
            .right
            .closing
            .as_ref()
            .unwrap()
            .current_closed_net,
        0
    );

    let reversed_on = DateDay::from_ymd(2027, 1, 20).unwrap();
    fixture
        .parent
        .reverse("parent-next-year-reversal", left, reversed_on);
    fixture
        .subsidiary
        .reverse("subsidiary-next-year-reversal", right, reversed_on);
    let members = fixture.members("FY2027-P01", &selections, [None, None]);
    let reversed = fixture.run("FY2027-P01", &members);
    assert_eq!(value(&reversed.group.run.balance_sheet, "assets"), 105_000);
    assert_eq!(value(&reversed.group.run.balance_sheet, "balance_check"), 0);
    assert_eq!(value(&reversed.group.run.income_statement, "net_income"), 0);
    let translated = &reversed.translations[0].result;
    assert_eq!(translated.intercompany_carry[0].functional_net, 0);
    assert_eq!(translated.intercompany_carry[0].reporting_net, 0);
    assert_eq!(translated.statement.ending_retained_earnings_reporting, 0);
    assert_eq!(
        translated
            .statement
            .cta_schedule
            .ending_cumulative_cta_credit,
        5_000
    );
    assert_eq!(
        (
            reversed.intercompany[0].left.stock_net,
            reversed.intercompany[0].right.stock_net
        ),
        (7_200, -10_000)
    );
    let legs: Vec<_> = reversed
        .group
        .run
        .eliminations
        .iter()
        .filter(|entry| entry.code.contains("prior-closed-fee"))
        .flat_map(|entry| &entry.legs)
        .collect();
    assert_eq!(legs.len(), 4);
}

#[test]
fn intrinsic_closing_refuses_mixed_foreign_current_income_without_mutation() {
    let mut fixture = Fixture::new_in_month("CAD", false, 12);
    let left = fixture
        .parent
        .post_on("mixed-current-fee", day(12, 20), "cash", "revenue", 7_200);
    let right =
        fixture
            .subsidiary
            .post_on("mixed-current-fee", day(12, 20), "expense", "cash", 10_000);
    let selections = fixture.selections(&[fixture.pair("mixed-current-fee", left, 1, right, 0)]);
    fixture.parent.configure_closing("retained");
    fixture.subsidiary.configure_closing("retained");
    fixture.parent.close_income("mixed-parent-close");
    fixture.subsidiary.close_income("mixed-subsidiary-close");
    fixture
        .parent
        .reverse("mixed-parent-reversal", left, day(12, 21));
    fixture
        .subsidiary
        .reverse("mixed-subsidiary-reversal", right, day(12, 21));
    let members = fixture.members(DECEMBER, &selections, [None, None]);
    let heads = [
        book_head(&fixture.group.book),
        book_head(&fixture.parent.book),
        book_head(&fixture.subsidiary.book),
    ];
    let refusal = fixture
        .group
        .book
        .consolidate_member_books(PRINCIPAL, &cap(&["read"]), DECEMBER, None, &members)
        .unwrap()
        .unwrap_err();
    assert!(
        refusal.to_string().contains("current") && refusal.to_string().contains("clos"),
        "{refusal}"
    );
    assert_eq!(
        heads,
        [
            book_head(&fixture.group.book),
            book_head(&fixture.parent.book),
            book_head(&fixture.subsidiary.book)
        ]
    );

    // The selected pair can remain entirely unclosed while an unrelated
    // current-period income population has already reached retained equity.
    // Empty per-pair Closing metadata must still preserve that whole-member fact.
    let mut unrelated = Fixture::new_in_month("CAD", false, 12);
    unrelated.subsidiary.post_on(
        "external-before-close",
        day(12, 19),
        "cash",
        "revenue",
        1_000,
    );
    unrelated.subsidiary.configure_closing("retained");
    unrelated.subsidiary.close_income("external-only-close");
    let left = unrelated.parent.post_on(
        "after-external-close",
        day(12, 20),
        "cash",
        "revenue",
        7_200,
    );
    let right = unrelated.subsidiary.post_on(
        "after-external-close",
        day(12, 20),
        "expense",
        "cash",
        10_000,
    );
    let selected =
        unrelated.selections(&[unrelated.pair("after-external-close", left, 1, right, 0)]);
    let members = unrelated.members(DECEMBER, &selected, [None, None]);
    let before = book_head(&unrelated.group.book);
    let refusal = unrelated
        .group
        .book
        .consolidate_member_books(PRINCIPAL, &cap(&["read"]), DECEMBER, None, &members)
        .unwrap()
        .unwrap_err();
    assert!(
        refusal.to_string().contains("current") && refusal.to_string().contains("clos"),
        "{refusal}"
    );
    assert_eq!(book_head(&unrelated.group.book), before);
}
