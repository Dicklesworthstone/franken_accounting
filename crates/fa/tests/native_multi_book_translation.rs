//! Native USD/CAD translation from retained rates and derived historical carry.
#![forbid(unsafe_code)]

use fa::consolidation::native_multi_book::{
    NativeConsolidationMember, NativeConsolidationSource, NativeCurrentRateSelection,
    NativeMultiBookConsolidation, NativeTranslationCarry,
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

    fn post(
        &mut self,
        key: &str,
        at: DateDay,
        debit: &str,
        credit: &str,
        amount: i128,
    ) -> EntryRef {
        let id = self.book.context().book_id;
        let legs = vec![
            LegPayload::simple(
                Side::Debit,
                account_vid(id, debit),
                Amount::new(self.unit, amount),
            ),
            LegPayload::simple(
                Side::Credit,
                account_vid(id, credit),
                Amount::new(self.unit, amount),
            ),
        ];
        let proposal = EntryPayload {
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
        };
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

    fn reverse(&mut self, target: EntryRef, key: &str, at: DateDay) {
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
        self.book
            .post(PostRequest {
                proposal,
                approvals: Vec::new(),
                capability: cap(&["read", "post"]),
                plan_certificate: None,
            })
            .unwrap()
            .unwrap();
    }

    fn rate(&mut self, num: u128, den: u128, at: DateDay, purpose: FxRatePurpose) -> Oid {
        let usd = self.book.context().units.lookup("USD").unwrap();
        let rate = FxRateDocument::new(
            FxRateTerms {
                base_unit: usd,
                quote_unit: self.unit,
                rate_num: num,
                rate_den: den,
                rounding: RoundingLaw::HalfEven,
            },
            at,
            1,
            purpose,
            "native-fixture-source",
        )
        .unwrap();
        self.book
            .upload_fx_rate(&cap(&["read", "post"]), &rate)
            .unwrap()
            .unwrap()
            .oid
    }

    fn translated_source(
        &mut self,
        period: &str,
        at: Option<CommitSeq>,
        selection: &NativeCurrentRateSelection,
    ) -> NativeConsolidationSource {
        self.book
            .consolidation_source_with_translation(
                PRINCIPAL,
                &cap(&["read"]),
                period,
                at,
                selection,
            )
            .unwrap()
            .unwrap()
    }

    fn refuses(
        &mut self,
        period: &str,
        at: Option<CommitSeq>,
        selection: &NativeCurrentRateSelection,
    ) -> String {
        self.book
            .consolidation_source_with_translation(
                PRINCIPAL,
                &cap(&["read"]),
                period,
                at,
                selection,
            )
            .unwrap()
            .unwrap_err()
            .to_string()
    }
}

struct Fixture {
    group: Ledger,
    parent: Ledger,
    subsidiary: Ledger,
    original_capital: EntryRef,
    january: NativeCurrentRateSelection,
}

impl Fixture {
    fn group(seed: u8) -> Ledger {
        let mut group = Ledger::new(
            seed,
            "USD",
            &["P", "S"],
            &[
                ("Cash", AccountType::ASSET),
                ("Investment", AccountType::ASSET),
                ("Capital", AccountType::EQUITY),
                ("Retained", AccountType::EQUITY),
                ("Dividends", AccountType::EQUITY),
                ("CTA", AccountType::EQUITY),
                ("NCI", AccountType::EQUITY),
                ("Sales", AccountType::REVENUE),
                ("Costs", AccountType::EXPENSE),
                ("NCIIncome", AccountType::EXPENSE),
            ],
        );
        for (account, role) in [
            ("Investment", "investment_in_subsidiary"),
            ("Capital", "contributed_capital"),
            ("NCI", "noncontrolling_interest"),
            ("NCIIncome", "noncontrolling_interest_income"),
        ] {
            group.role(account, role);
        }
        let id = group.book.context().book_id;
        group
            .book
            .record_relationship(
                &RelationshipSpec {
                    from: legal_entity_vid(id, "P"),
                    to: legal_entity_vid(id, "S"),
                    kind: RelationshipKind::Owns {
                        pct: OwnershipPct::new(4, 5).unwrap(),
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
        group
    }

    fn new() -> Self {
        let group = Self::group(111);
        let mut parent = Ledger::new(
            112,
            "USD",
            &[],
            &[
                ("bank", AccountType::ASSET),
                ("shares", AccountType::ASSET),
                ("owners", AccountType::EQUITY),
            ],
        );
        parent.post("capital", day(1, 1), "bank", "owners", 1_000_000);
        parent.post("investment", day(1, 1), "shares", "bank", 560_000);
        let mut subsidiary = Ledger::new(
            113,
            "CAD",
            &["CADCo"],
            &[
                ("101", AccountType::ASSET),
                ("301", AccountType::EQUITY),
                ("310", AccountType::EQUITY),
                ("399", AccountType::EQUITY),
                ("401", AccountType::REVENUE),
                ("501", AccountType::EXPENSE),
            ],
        );
        subsidiary.role("301", "contributed_capital");
        subsidiary.role("310", "retained_earnings");
        let original_capital = subsidiary.post("capital", day(1, 1), "101", "301", 1_000_000);
        subsidiary.post("sale", day(1, 15), "101", "401", 300_000);
        subsidiary.post("cost", day(1, 15), "501", "101", 100_000);
        let historical = subsidiary.rate(7, 10, day(1, 1), FxRatePurpose::SpotClose);
        let closing = subsidiary.rate(3, 4, day(1, 31), FxRatePurpose::PeriodClose);
        let average = subsidiary.rate(18, 25, day(1, 31), FxRatePurpose::PeriodAverage);
        let january = NativeCurrentRateSelection {
            reporting_unit: group.unit,
            cta_account: "CTA".into(),
            closing_rate: closing,
            average_rate: average,
            historical_rates: vec![historical],
            opening: None,
        };
        Self {
            group,
            parent,
            subsidiary,
            original_capital,
            january,
        }
    }

    fn january_dividend(&mut self) -> EntryRef {
        self.subsidiary.role("399", "dividends");
        let entry = self
            .subsidiary
            .post("january-dividend", day(1, 20), "399", "101", 100_000);
        let spot = self
            .subsidiary
            .rate(37, 50, day(1, 20), FxRatePurpose::SpotClose);
        self.january.historical_rates.push(spot);
        entry
    }

    fn heads(&self) -> [CommitSeq; 3] {
        [
            book_head(&self.group.book),
            book_head(&self.parent.book),
            book_head(&self.subsidiary.book),
        ]
    }

    fn members(
        &mut self,
        period: &str,
        selection: &NativeCurrentRateSelection,
        source_at: Option<CommitSeq>,
    ) -> Vec<NativeConsolidationMember> {
        vec![
            NativeConsolidationMember {
                entity_code: "P".into(),
                source: self
                    .parent
                    .book
                    .consolidation_source(PRINCIPAL, &cap(&["read"]), period, None)
                    .unwrap()
                    .unwrap(),
                mapping_version: 1,
                account_mapping: [
                    ("bank", "Cash"),
                    ("shares", "Investment"),
                    ("owners", "Capital"),
                ]
                .into_iter()
                .map(|(from, to)| (from.into(), to.into()))
                .collect(),
            },
            NativeConsolidationMember {
                entity_code: "S".into(),
                source: self
                    .subsidiary
                    .translated_source(period, source_at, selection),
                mapping_version: 2,
                account_mapping: [
                    ("101", "Cash"),
                    ("301", "Capital"),
                    ("310", "Retained"),
                    ("399", "Dividends"),
                    ("401", "Sales"),
                    ("501", "Costs"),
                ]
                .into_iter()
                .map(|(from, to)| (from.into(), to.into()))
                .collect(),
            },
        ]
    }

    fn run(
        &mut self,
        period: &str,
        selection: &NativeCurrentRateSelection,
    ) -> NativeMultiBookConsolidation {
        let members = self.members(period, selection, None);
        self.group
            .book
            .consolidate_member_books(PRINCIPAL, &cap(&["read"]), period, None, &members)
            .unwrap()
            .unwrap()
    }

    fn january(&mut self) -> NativeMultiBookConsolidation {
        self.run(JANUARY, &self.january.clone())
    }

    fn february(&mut self, opening: Option<NativeTranslationCarry>) -> NativeCurrentRateSelection {
        self.subsidiary
            .post("feb-sale", day(2, 15), "101", "401", 100_000);
        self.subsidiary
            .post("feb-cost", day(2, 15), "501", "101", 40_000);
        let closing = self
            .subsidiary
            .rate(4, 5, day(2, 28), FxRatePurpose::PeriodClose);
        let average = self
            .subsidiary
            .rate(39, 50, day(2, 28), FxRatePurpose::PeriodAverage);
        NativeCurrentRateSelection {
            closing_rate: closing,
            average_rate: average,
            opening,
            ..self.january.clone()
        }
    }

    fn foreign_id(&self) -> Id128 {
        self.subsidiary.book.context().book_id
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
fn retained_native_rates_produce_exact_usd_cad_cta_and_nci() {
    let mut fixture = Fixture::new();
    let heads = [
        book_head(&fixture.group.book),
        book_head(&fixture.parent.book),
        book_head(&fixture.subsidiary.book),
    ];
    let result = fixture.january();
    assert_eq!(value(&result.group.run.balance_sheet, "assets"), 1_340_000);
    assert_eq!(
        value(&result.group.run.balance_sheet, "total_equity"),
        1_340_000
    );
    assert_eq!(
        value(&result.group.run.income_statement, "net_income"),
        115_200
    );
    assert_eq!(
        result.group.run.equity_reconciliations[0].non_controlling_interest_equity,
        180_000
    );
    let translation = &result.translations[0];
    assert_eq!(translation.book_id, fixture.foreign_id());
    assert_eq!(
        translation.result.statement.translated_net_income_reporting,
        144_000
    );
    assert_eq!(
        translation
            .result
            .statement
            .cta_schedule
            .ending_cumulative_cta_credit,
        56_000
    );
    assert_eq!(
        translation
            .result
            .statement
            .cta_schedule
            .period_net_income_spread,
        6_000
    );
    assert_eq!(
        translation
            .result
            .statement
            .cta_schedule
            .equity_and_dividend_spread,
        50_000
    );
    assert!(
        result
            .group
            .run
            .eliminations
            .iter()
            .all(|entry| entry.is_balanced())
    );
    assert_eq!(result, fixture.january());
    assert_eq!(
        heads,
        [
            book_head(&fixture.group.book),
            book_head(&fixture.parent.book),
            book_head(&fixture.subsidiary.book)
        ]
    );

    let carry = result.translation_carry(fixture.foreign_id()).unwrap();
    let mut displayed = result;
    displayed.translations[0]
        .result
        .statement
        .ending_retained_earnings_reporting = 99;
    displayed.translations[0]
        .result
        .statement
        .cta_schedule
        .ending_cumulative_cta_credit = 88;
    displayed.run_digest = Oid([1; 32]);
    assert_eq!(
        displayed.translation_carry(fixture.foreign_id()),
        Some(carry)
    );
}

#[test]
fn native_input_commitment_binds_rate_selection_at_the_same_source_prefix() {
    let mut fixture = Fixture::new();
    let alternative_rate = fixture
        .subsidiary
        .rate(4, 5, day(1, 31), FxRatePurpose::PeriodClose);
    let ordinary = fixture.january();
    let alternative = NativeCurrentRateSelection {
        closing_rate: alternative_rate,
        ..fixture.january.clone()
    };
    let changed = fixture.run(JANUARY, &alternative);
    assert_eq!(ordinary.members, changed.members);
    assert_ne!(ordinary.input_digest, changed.input_digest);
    assert_ne!(ordinary.run_digest, changed.run_digest);
    assert_eq!(value(&changed.group.run.balance_sheet, "assets"), 1_400_000);
}

#[test]
fn native_predecessor_carries_reported_earnings_and_delta_cta_into_next_period() {
    let mut fixture = Fixture::new();
    let first = fixture.january();
    let selection = fixture.february(first.translation_carry(fixture.foreign_id()));
    let second = fixture.run(FEBRUARY, &selection);
    assert_eq!(value(&second.group.run.balance_sheet, "assets"), 1_448_000);
    assert_eq!(
        value(&second.group.run.income_statement, "net_income"),
        37_440
    );
    assert_eq!(
        second.group.run.equity_reconciliations[0].non_controlling_interest_equity,
        201_600
    );
    let result = &second.translations[0].result;
    assert_eq!(result.ending_retained_earnings_functional_credit, 260_000);
    assert_eq!(result.statement.prior_retained_earnings_reporting, 144_000);
    assert_eq!(result.statement.ending_retained_earnings_reporting, 190_800);
    let cta = &result.statement.cta_schedule;
    assert_eq!(cta.prior_cumulative_cta_credit, 56_000);
    assert_eq!(cta.opening_net_assets_retranslation, 60_000);
    assert_eq!(cta.period_net_income_spread, 1_200);
    assert_eq!(cta.equity_and_dividend_spread, 0);
    assert_eq!(cta.delta_cta_credit, 61_200);
    assert_eq!(cta.ending_cumulative_cta_credit, 117_200);
    let missing = NativeCurrentRateSelection {
        opening: None,
        ..selection.clone()
    };
    assert!(
        fixture
            .subsidiary
            .refuses(FEBRUARY, None, &missing)
            .contains("no prior gross posted activity")
    );
    assert!(
        fixture
            .subsidiary
            .refuses("FY2026-P03", None, &selection)
            .contains("immediately preceding period")
    );
}

fn assert_translation_movement(
    report: &NativeMultiBookConsolidation,
    previous: Option<&NativeMultiBookConsolidation>,
    expected: &[(&str, i128, i128)],
) {
    let journal = report.reporting_journal(previous).unwrap().unwrap();
    assert_eq!(
        journal.previous_run_digest(),
        previous.map(|run| run.run_digest)
    );
    assert_eq!(journal.run_digest(), report.run_digest);
    let [entry] = journal.entries() else {
        panic!("expected one translated member");
    };
    let entity = report.translations[0].result.entity_id;
    assert_eq!(entry.code, format!("TRANSLATE-{}", entity.to_hex()));
    assert_eq!(entry.unit_id, report.base_unit.0);
    assert!(entry.is_balanced());
    assert_eq!(entry.legs.len(), expected.len());
    assert!(
        entry
            .legs
            .windows(2)
            .all(|w| w[0].account_id < w[1].account_id)
    );
    for &(code, debit, credit) in expected {
        let account = account_vid(report.group.run.consolidation_book_id, code).0;
        let leg = entry
            .legs
            .iter()
            .find(|leg| leg.account_id == account)
            .unwrap();
        assert_eq!(leg.entity_id, entity);
        assert_eq!((leg.debits, leg.credits), (debit, credit), "{code}");
    }
}

#[test]
fn native_reporting_journal_carries_cta_and_prior_income_without_double_counting() {
    let mut fixture = Fixture::new();
    let first = fixture.january();
    assert_translation_movement(
        &first,
        None,
        &[
            ("Cash", 900_000, 0),
            ("Costs", 72_000, 0),
            ("Capital", 0, 700_000),
            ("Sales", 0, 216_000),
            ("CTA", 0, 56_000),
        ],
    );
    let (eliminations, first_journal) = first.movement_journals(None).unwrap().unwrap();
    assert_eq!(
        eliminations,
        first.elimination_journal(None).unwrap().unwrap()
    );
    assert_eq!(
        first_journal,
        fixture.january().reporting_journal(None).unwrap().unwrap()
    );
    let selection = fixture.february(first.translation_carry(fixture.foreign_id()));
    let second = fixture.run(FEBRUARY, &selection);
    let heads = fixture.heads();

    // The prior net earnings balance of 144,000 moves to retained earnings.
    // Only this month's net change in each nominal account is needed.
    assert_translation_movement(
        &second,
        Some(&first),
        &[
            ("Cash", 108_000, 0),
            ("Sales", 138_000, 0),
            ("Costs", 0, 40_800),
            ("Retained", 0, 144_000),
            ("CTA", 0, 61_200),
        ],
    );
    assert!(second.reporting_journal(None).unwrap().is_err());
    let unchanged = second.reporting_journal(Some(&second)).unwrap().unwrap();
    assert!(unchanged.entries().is_empty());
    assert_ne!(first_journal.digest(), unchanged.digest());
    assert_eq!(heads, fixture.heads());
}

#[test]
fn reporting_revision_differences_the_two_endings_and_authenticates_both_rate_sources() {
    let mut fixture = Fixture::new();
    let other_rate = fixture
        .subsidiary
        .rate(4, 5, day(1, 31), FxRatePurpose::PeriodClose);
    let first = fixture.january();
    let revised = fixture.run(
        JANUARY,
        &NativeCurrentRateSelection {
            closing_rate: other_rate,
            ..fixture.january.clone()
        },
    );
    // Only the closing rate changed. Historical capital and average-rate
    // income are identical, so the 0.05 movement affects only cash and CTA.
    assert_translation_movement(
        &revised,
        Some(&first),
        &[("Cash", 60_000, 0), ("CTA", 0, 60_000)],
    );
    let mut edited = revised.clone();
    edited.translations[0]
        .result
        .statement
        .cta_schedule
        .ending_cumulative_cta_credit = 1;
    assert!(edited.reporting_journal(Some(&first)).unwrap().is_err());
    let mut forged = first.clone();
    forged.translations[0].closing_rate = other_rate;
    assert!(revised.reporting_journal(Some(&forged)).unwrap().is_err());

    let selection = fixture.february(first.translation_carry(fixture.foreign_id()));
    let second = fixture.run(FEBRUARY, &selection);
    assert!(second.reporting_journal(Some(&revised)).unwrap().is_err());
}

#[test]
fn native_carry_requires_the_original_group_entity_and_nondecreasing_group_prefix() {
    let mut fixture = Fixture::new();
    let january = fixture.january();
    let selection = fixture.february(january.translation_carry(fixture.foreign_id()));
    let mut members = fixture.members(FEBRUARY, &selection, None);
    let read = cap(&["read"]);
    let mut other = Fixture::group(114);
    let refusal = other
        .book
        .consolidate_member_books(PRINCIPAL, &read, FEBRUARY, None, &members)
        .unwrap()
        .unwrap_err();
    assert!(
        refusal
            .message
            .contains("different consolidation book or legal entity")
    );

    let earlier = CommitSeq(january.group.known_at.0 - 1);
    let refusal = fixture
        .group
        .book
        .consolidate_member_books(PRINCIPAL, &read, FEBRUARY, Some(earlier), &members)
        .unwrap()
        .unwrap_err();
    assert!(refusal.message.contains("later consolidation book prefix"));

    members[0].entity_code = "S".into();
    members[1].entity_code = "P".into();
    let refusal = fixture
        .group
        .book
        .consolidate_member_books(PRINCIPAL, &read, FEBRUARY, None, &members)
        .unwrap()
        .unwrap_err();
    assert!(
        refusal
            .message
            .contains("different consolidation book or legal entity")
    );
}

#[test]
fn backdated_activity_requires_native_predecessor_replay_and_pinned_january_still_replays() {
    let mut fixture = Fixture::new();
    let january_at = book_head(&fixture.subsidiary.book);
    let first = fixture.january();
    let mut selection = fixture.february(first.translation_carry(fixture.foreign_id()));
    fixture
        .subsidiary
        .post("late-january-sale", day(1, 20), "101", "401", 10_000);
    assert!(
        fixture
            .subsidiary
            .refuses(FEBRUARY, None, &selection)
            .contains("posted opening history changed")
    );
    let members = fixture.members(JANUARY, &fixture.january.clone(), Some(january_at));
    let replay = fixture
        .group
        .book
        .consolidate_member_books(PRINCIPAL, &cap(&["read"]), JANUARY, None, &members)
        .unwrap()
        .unwrap();
    assert_eq!(replay, first);
    let restated = fixture.january();
    selection.opening = restated.translation_carry(fixture.foreign_id());
    let second = fixture.run(FEBRUARY, &selection);
    assert_eq!(
        second.translations[0]
            .result
            .statement
            .prior_retained_earnings_reporting,
        151_200
    );
}

#[test]
fn continuation_pins_historical_capital_rates_and_source_prefix() {
    let mut fixture = Fixture::new();
    let first = fixture.january();
    let old_prefix = first
        .translation_carry(fixture.foreign_id())
        .unwrap()
        .known_at();
    let mut selection = fixture.february(first.translation_carry(fixture.foreign_id()));
    let replacement = fixture
        .subsidiary
        .rate(3, 4, day(1, 1), FxRatePurpose::SpotClose);
    selection.historical_rates = vec![replacement];
    assert!(
        fixture
            .subsidiary
            .refuses(FEBRUARY, None, &selection)
            .contains("historical Rate basis for opening capital changed")
    );
    let earlier = CommitSeq(old_prefix.0.checked_sub(1).unwrap());
    assert!(
        fixture
            .subsidiary
            .refuses(FEBRUARY, Some(earlier), &selection)
            .contains("nonregressing prefix")
    );
}

#[test]
fn native_rate_selection_requires_historical_visibility_purpose_and_read_authority() {
    let mut fixture = Fixture::new();
    let at = book_head(&fixture.subsidiary.book);
    let later = fixture
        .subsidiary
        .rate(4, 5, day(1, 31), FxRatePurpose::PeriodClose);
    let future = NativeCurrentRateSelection {
        closing_rate: later,
        ..fixture.january.clone()
    };
    assert!(
        fixture
            .subsidiary
            .refuses(JANUARY, Some(at), &future)
            .contains("not retained at the selected member prefix")
    );

    let wrong = NativeCurrentRateSelection {
        closing_rate: fixture.january.average_rate,
        average_rate: fixture.january.closing_rate,
        ..fixture.january.clone()
    };
    assert!(
        fixture
            .subsidiary
            .refuses(JANUARY, None, &wrong)
            .contains("registered purposes")
    );
    let absent_history = NativeCurrentRateSelection {
        historical_rates: Vec::new(),
        ..fixture.january.clone()
    };
    assert!(
        fixture
            .subsidiary
            .refuses(JANUARY, None, &absent_history)
            .contains("missing historical SpotClose")
    );
    let denied = fixture
        .subsidiary
        .book
        .consolidation_source_with_translation(
            PRINCIPAL,
            &cap(&["post"]),
            "not-a-period",
            None,
            &future,
        )
        .unwrap()
        .unwrap_err();
    assert_ne!(denied.code, fa::consolidation::CONSOLIDATION_REFUSED);
}

#[test]
fn net_zero_direct_retained_activity_and_unclassified_equity_are_not_invented_openings() {
    let mut fixture = Fixture::new();
    fixture
        .subsidiary
        .post("direct-retained-out", day(1, 16), "310", "101", 100);
    fixture
        .subsidiary
        .post("direct-retained-in", day(1, 17), "101", "310", 100);
    assert!(
        fixture
            .subsidiary
            .refuses(JANUARY, None, &fixture.january)
            .contains("gross retained-earnings activity")
    );

    let mut fixture = Fixture::new();
    fixture
        .subsidiary
        .post("unclassified-equity", day(1, 16), "101", "399", 100);
    assert!(
        fixture
            .subsidiary
            .refuses(JANUARY, None, &fixture.january)
            .contains("without contributed_capital classification")
    );

    let mut fixture = Fixture::new();
    fixture.subsidiary.role("310", "contributed_capital");
    assert!(
        fixture
            .subsidiary
            .refuses(JANUARY, None, &fixture.january)
            .contains("must name distinct source accounts")
    );
}

#[test]
fn same_period_capital_reversals_keep_the_original_historical_rate_date() {
    let mut fixture = Fixture::new();
    let issuance = fixture
        .subsidiary
        .post("temporary-capital", day(1, 10), "101", "301", 200_000);
    fixture
        .subsidiary
        .reverse(issuance, "reverse-temporary-capital", day(1, 20));
    let historical = fixture
        .subsidiary
        .rate(4, 5, day(1, 10), FxRatePurpose::SpotClose);
    let mut selection = fixture.january.clone();
    selection.historical_rates.push(historical);
    let result = fixture.run(JANUARY, &selection);
    assert_eq!(
        result.translations[0]
            .result
            .statement
            .total_contributed_equity_reporting,
        700_000
    );
    assert_eq!(
        result.translations[0]
            .result
            .statement
            .cta_schedule
            .ending_cumulative_cta_credit,
        56_000
    );
    assert_eq!(value(&result.group.run.balance_sheet, "assets"), 1_340_000);
    // No January 20 rate was supplied. Both sides of the reversed issue use
    // the actual original January 10 historical basis.
    assert_eq!(result.translations[0].historical_rates.len(), 2);
}

#[test]
fn cross_period_capital_reversals_keep_historical_rates_and_attribute_current_cta() {
    let mut fixture = Fixture::new();
    let first = fixture.january();
    let selection = fixture.february(first.translation_carry(fixture.foreign_id()));
    fixture.subsidiary.reverse(
        fixture.original_capital,
        "reverse-prior-capital",
        day(2, 16),
    );
    // The parent must still recover its investment consistently with the
    // reversed subsidiary issuance. A translated source alone cannot waive
    // the investment/equity reconciliation.
    let members = fixture.members(FEBRUARY, &selection, None);
    let mismatch = fixture
        .group
        .book
        .consolidate_member_books(PRINCIPAL, &cap(&["read"]), FEBRUARY, None, &members)
        .unwrap()
        .unwrap_err()
        .to_string();
    assert!(
        mismatch.contains("FA-REF-194")
            && mismatch.contains("5600.00 USD")
            && mismatch.contains("0.00 USD")
            && mismatch.contains("contributed capital"),
        "{mismatch}"
    );
    fixture
        .parent
        .post("recover-investment", day(2, 16), "bank", "shares", 560_000);
    let heads = [
        book_head(&fixture.group.book),
        book_head(&fixture.parent.book),
        book_head(&fixture.subsidiary.book),
    ];
    let second = fixture.run(FEBRUARY, &selection);
    let translated = &second.translations[0].result.statement;
    assert_eq!(translated.total_contributed_equity_reporting, 0);
    assert_eq!(translated.translated_net_income_reporting, 46_800);
    assert_eq!(translated.ending_retained_earnings_reporting, 190_800);
    let cta = &translated.cta_schedule;
    assert_eq!(cta.prior_cumulative_cta_credit, 56_000);
    assert_eq!(cta.opening_net_assets_retranslation, 60_000);
    assert_eq!(cta.period_net_income_spread, 1_200);
    assert_eq!(cta.equity_and_dividend_spread, -100_000);
    assert_eq!(cta.delta_cta_credit, -38_800);
    assert_eq!(cta.ending_cumulative_cta_credit, 17_200);
    assert_eq!(value(&second.group.run.balance_sheet, "assets"), 1_208_000);
    assert_eq!(
        value(&second.group.run.balance_sheet, "total_equity"),
        1_208_000
    );
    assert_eq!(
        value(&second.group.run.income_statement, "net_income"),
        37_440
    );
    assert_eq!(
        second.group.run.equity_reconciliations[0].non_controlling_interest_equity,
        41_600
    );
    assert_eq!(value(&second.group.run.balance_sheet, "balance_check"), 0);
    // No February 16 SpotClose exists. The authentic January 1 quote values
    // both issuance and reversal; only the CTA movement period is different.
    assert_eq!(second.translations[0].historical_rates.len(), 1);
    assert_eq!(fixture.run(FEBRUARY, &selection), second);
    assert_eq!(
        heads,
        [
            book_head(&fixture.group.book),
            book_head(&fixture.parent.book),
            book_head(&fixture.subsidiary.book),
        ]
    );

    let missing = NativeCurrentRateSelection {
        opening: None,
        ..selection.clone()
    };
    assert!(
        fixture
            .subsidiary
            .refuses(FEBRUARY, None, &missing)
            .contains("no prior gross posted activity")
    );
    let replacement = fixture
        .subsidiary
        .rate(3, 4, day(1, 1), FxRatePurpose::SpotClose);
    let changed_rate = NativeCurrentRateSelection {
        historical_rates: vec![replacement],
        ..selection
    };
    assert!(
        fixture
            .subsidiary
            .refuses(FEBRUARY, None, &changed_rate)
            .contains("historical Rate basis for opening capital changed")
    );
}

#[test]
fn native_dividend_declarations_use_spot_rates_and_carry_without_retranslation() {
    let mut fixture = Fixture::new();
    fixture.january_dividend();
    let january_at = book_head(&fixture.subsidiary.book);
    let january_heads = fixture.heads();
    let first = fixture.january();
    let translated = &first.translations[0].result;
    assert_eq!(
        translated.ending_retained_earnings_functional_credit,
        100_000
    );
    assert_eq!(translated.statement.total_dividends_reporting, 74_000);
    assert_eq!(
        translated.statement.translated_net_income_reporting,
        144_000
    );
    assert_eq!(
        translated.statement.ending_retained_earnings_reporting,
        70_000
    );
    let cta = &translated.statement.cta_schedule;
    assert_eq!(cta.period_net_income_spread, 6_000);
    assert_eq!(cta.equity_and_dividend_spread, 49_000);
    assert_eq!(cta.ending_cumulative_cta_credit, 55_000);
    assert_eq!(value(&first.group.run.balance_sheet, "assets"), 1_265_000);
    assert_eq!(
        value(&first.group.run.balance_sheet, "total_equity"),
        1_265_000
    );
    assert_eq!(value(&first.group.run.balance_sheet, "balance_check"), 0);
    assert_eq!(
        value(&first.group.run.income_statement, "net_income"),
        115_200
    );
    assert_eq!(
        first.group.run.equity_reconciliations[0].non_controlling_interest_equity,
        165_000
    );
    assert_eq!(january_heads, fixture.heads());

    // Carry is authenticated native state, not the caller-editable rendering.
    let carry = first.translation_carry(fixture.foreign_id()).unwrap();
    let mut displayed = first.clone();
    displayed.translations[0]
        .result
        .statement
        .total_dividends_reporting = 1;
    displayed.translations[0]
        .result
        .statement
        .ending_retained_earnings_reporting = 2;
    assert_eq!(
        displayed.translation_carry(fixture.foreign_id()),
        Some(carry)
    );
    let selection = fixture.february(displayed.translation_carry(fixture.foreign_id()));
    let heads = fixture.heads();
    let second = fixture.run(FEBRUARY, &selection);
    let translated = &second.translations[0].result;
    assert_eq!(
        translated.ending_retained_earnings_functional_credit,
        160_000
    );
    assert_eq!(
        translated.statement.prior_retained_earnings_reporting,
        70_000
    );
    assert_eq!(translated.statement.translated_net_income_reporting, 46_800);
    assert_eq!(translated.statement.total_dividends_reporting, 0);
    assert_eq!(
        translated.statement.ending_retained_earnings_reporting,
        116_800
    );
    let cta = &translated.statement.cta_schedule;
    assert_eq!(cta.prior_cumulative_cta_credit, 55_000);
    assert_eq!(cta.opening_net_assets_retranslation, 55_000);
    assert_eq!(cta.period_net_income_spread, 1_200);
    assert_eq!(cta.equity_and_dividend_spread, 0);
    assert_eq!(cta.delta_cta_credit, 56_200);
    assert_eq!(cta.ending_cumulative_cta_credit, 111_200);
    assert_eq!(value(&second.group.run.balance_sheet, "assets"), 1_368_000);
    assert_eq!(
        value(&second.group.run.balance_sheet, "total_equity"),
        1_368_000
    );
    assert_eq!(value(&second.group.run.balance_sheet, "balance_check"), 0);
    assert_eq!(
        value(&second.group.run.income_statement, "net_income"),
        37_440
    );
    assert_eq!(
        second.group.run.equity_reconciliations[0].non_controlling_interest_equity,
        185_600
    );
    // The original dividend rate remains evidence even though its reduction
    // is now carried inside opening retained earnings.
    assert_eq!(second.translations[0].historical_rates.len(), 2);
    assert_eq!(fixture.run(FEBRUARY, &selection), second);
    let members = fixture.members(JANUARY, &fixture.january.clone(), Some(january_at));
    let replay = fixture
        .group
        .book
        .consolidate_member_books(PRINCIPAL, &cap(&["read"]), JANUARY, None, &members)
        .unwrap()
        .unwrap();
    assert_eq!(replay, first);
    assert_eq!(heads, fixture.heads());
}

#[test]
fn native_dividend_reversals_keep_the_declaration_rate_and_current_movement_cta() {
    let mut fixture = Fixture::new();
    let declaration = fixture.january_dividend();
    let first = fixture.january();
    let selection = fixture.february(first.translation_carry(fixture.foreign_id()));
    let before_reversal_at = book_head(&fixture.subsidiary.book);
    let before_reversal = fixture.run(FEBRUARY, &selection);
    fixture
        .subsidiary
        .reverse(declaration, "reverse-january-dividend", day(2, 16));
    let heads = fixture.heads();
    let second = fixture.run(FEBRUARY, &selection);
    let translated = &second.translations[0].result;
    assert_eq!(
        translated.ending_retained_earnings_functional_credit,
        260_000
    );
    assert_eq!(
        translated.statement.prior_retained_earnings_reporting,
        70_000
    );
    assert_eq!(translated.statement.total_dividends_reporting, -74_000);
    assert_eq!(translated.statement.translated_net_income_reporting, 46_800);
    assert_eq!(
        translated.statement.ending_retained_earnings_reporting,
        190_800
    );
    let cta = &translated.statement.cta_schedule;
    assert_eq!(cta.prior_cumulative_cta_credit, 55_000);
    assert_eq!(cta.opening_net_assets_retranslation, 55_000);
    assert_eq!(cta.period_net_income_spread, 1_200);
    assert_eq!(cta.equity_and_dividend_spread, 6_000);
    assert_eq!(cta.delta_cta_credit, 62_200);
    assert_eq!(cta.ending_cumulative_cta_credit, 117_200);
    assert_eq!(value(&second.group.run.balance_sheet, "assets"), 1_448_000);
    assert_eq!(
        value(&second.group.run.balance_sheet, "total_equity"),
        1_448_000
    );
    assert_eq!(value(&second.group.run.balance_sheet, "balance_check"), 0);
    assert_eq!(
        value(&second.group.run.income_statement, "net_income"),
        37_440
    );
    assert_eq!(
        second.group.run.equity_reconciliations[0].non_controlling_interest_equity,
        201_600
    );
    // There is no February 16 SpotClose. The original January 20 quote
    // values the reversal; the February movement contributes to current CTA.
    assert_eq!(second.translations[0].historical_rates.len(), 2);
    assert_ne!(second.input_digest, before_reversal.input_digest);
    assert_ne!(second.run_digest, before_reversal.run_digest);
    assert_eq!(fixture.run(FEBRUARY, &selection), second);
    let members = fixture.members(FEBRUARY, &selection, Some(before_reversal_at));
    let replay = fixture
        .group
        .book
        .consolidate_member_books(PRINCIPAL, &cap(&["read"]), FEBRUARY, None, &members)
        .unwrap()
        .unwrap();
    assert_eq!(replay, before_reversal);
    assert_eq!(heads, fixture.heads());
}

#[test]
fn native_dividend_translation_requires_classified_visible_historical_evidence() {
    let mut fixture = Fixture::new();
    fixture
        .subsidiary
        .post("unclassified-dividend", day(1, 20), "399", "101", 100_000);
    let heads = fixture.heads();
    assert!(
        fixture
            .subsidiary
            .refuses(JANUARY, None, &fixture.january)
            .contains("without contributed_capital classification")
    );
    assert_eq!(heads, fixture.heads());

    for account in ["301", "310"] {
        let mut fixture = Fixture::new();
        fixture.subsidiary.role(account, "dividends");
        let heads = fixture.heads();
        assert!(
            fixture
                .subsidiary
                .refuses(JANUARY, None, &fixture.january)
                .contains("must name distinct source accounts")
        );
        assert_eq!(heads, fixture.heads());
    }

    let mut fixture = Fixture::new();
    fixture.subsidiary.role("399", "dividends");
    fixture
        .subsidiary
        .post("dividend-before-rate", day(1, 20), "399", "101", 100_000);
    let before_spot = book_head(&fixture.subsidiary.book);
    let spot = fixture
        .subsidiary
        .rate(37, 50, day(1, 20), FxRatePurpose::SpotClose);
    let wrong_date = fixture
        .subsidiary
        .rate(37, 50, day(1, 21), FxRatePurpose::SpotClose);
    let wrong_purpose = fixture
        .subsidiary
        .rate(37, 50, day(1, 20), FxRatePurpose::PeriodAverage);
    let capital_spot = fixture.january.historical_rates[0];
    let selected = NativeCurrentRateSelection {
        historical_rates: vec![capital_spot, spot],
        ..fixture.january.clone()
    };
    let heads = fixture.heads();
    assert!(
        fixture
            .subsidiary
            .refuses(JANUARY, Some(before_spot), &selected)
            .contains("not retained at the selected member prefix")
    );
    for historical_rates in [vec![capital_spot], vec![capital_spot, wrong_date]] {
        let missing = NativeCurrentRateSelection {
            historical_rates,
            ..fixture.january.clone()
        };
        let refusal = fixture.subsidiary.refuses(JANUARY, None, &missing);
        assert!(
            refusal.contains("missing historical SpotClose Rate for dividend"),
            "{refusal}"
        );
    }
    let wrong = NativeCurrentRateSelection {
        historical_rates: vec![capital_spot, wrong_purpose],
        ..fixture.january.clone()
    };
    assert!(
        fixture
            .subsidiary
            .refuses(JANUARY, None, &wrong)
            .contains("SpotClose purpose")
    );
    let valid = fixture.run(JANUARY, &selected);
    assert_eq!(
        valid.translations[0]
            .result
            .statement
            .total_dividends_reporting,
        74_000
    );
    assert_eq!(heads, fixture.heads());
}

#[test]
fn native_dividend_carry_rejects_substituted_rates_and_backdated_gross_history() {
    let mut fixture = Fixture::new();
    fixture.january_dividend();
    let january_at = book_head(&fixture.subsidiary.book);
    let first = fixture.january();
    let selection = fixture.february(first.translation_carry(fixture.foreign_id()));
    // Identical economics do not authorize replacing the rate document
    // authenticated by the predecessor's dividend basis.
    let replacement = FxRateDocument::new(
        FxRateTerms {
            base_unit: fixture.group.unit,
            quote_unit: fixture.subsidiary.unit,
            rate_num: 37,
            rate_den: 50,
            rounding: RoundingLaw::HalfEven,
        },
        day(1, 20),
        1,
        FxRatePurpose::SpotClose,
        "replacement-dividend-source",
    )
    .unwrap();
    let replacement = fixture
        .subsidiary
        .book
        .upload_fx_rate(&cap(&["read", "post"]), &replacement)
        .unwrap()
        .unwrap()
        .oid;
    assert_ne!(replacement, fixture.january.historical_rates[1]);
    let changed = NativeCurrentRateSelection {
        historical_rates: vec![fixture.january.historical_rates[0], replacement],
        ..selection.clone()
    };
    let heads = fixture.heads();
    assert!(
        fixture
            .subsidiary
            .refuses(FEBRUARY, None, &changed)
            .contains("historical Rate basis for opening capital changed")
    );
    let valid = fixture.run(FEBRUARY, &selection);
    assert_eq!(
        valid.translations[0]
            .result
            .statement
            .prior_retained_earnings_reporting,
        70_000
    );
    assert_eq!(heads, fixture.heads());

    // A zero-net backdated pair preserves ending balances but still changes
    // the predecessor's authenticated gross opening population.
    fixture
        .subsidiary
        .post("late-dividend-out", day(1, 20), "399", "101", 1_000);
    fixture
        .subsidiary
        .post("late-dividend-back", day(1, 20), "101", "399", 1_000);
    let heads = fixture.heads();
    assert!(
        fixture
            .subsidiary
            .refuses(FEBRUARY, None, &selection)
            .contains("posted opening history changed")
    );
    let members = fixture.members(JANUARY, &fixture.january.clone(), Some(january_at));
    let replay = fixture
        .group
        .book
        .consolidate_member_books(PRINCIPAL, &cap(&["read"]), JANUARY, None, &members)
        .unwrap()
        .unwrap();
    assert_eq!(replay, first);
    assert_eq!(heads, fixture.heads());
}

#[test]
fn native_dividend_carry_binds_classification_even_when_gross_activity_nets_to_zero() {
    let mut fixture = Fixture::new();
    let declaration = fixture.january_dividend();
    fixture
        .subsidiary
        .reverse(declaration, "same-period-dividend-reversal", day(1, 21));
    let january_at = book_head(&fixture.subsidiary.book);
    let first = fixture.january();
    assert_eq!(
        first.translations[0]
            .result
            .statement
            .total_dividends_reporting,
        0
    );
    let selection = fixture.february(first.translation_carry(fixture.foreign_id()));
    let account = account_vid(fixture.foreign_id(), "399");
    fixture
        .subsidiary
        .book
        .record_account_role(
            &fa::account_role::AccountRoleSpec {
                account,
                role: "dividends".into(),
                assigned: false,
            },
            PRINCIPAL,
            b"unassign-dividend-role",
            &cap(&["read", "schema_change"]),
        )
        .unwrap()
        .unwrap();
    fixture.subsidiary.role("399", "contributed_capital");
    let heads = fixture.heads();
    let refusal = fixture.subsidiary.refuses(FEBRUARY, None, &selection);
    assert!(
        refusal.contains("historical Rate basis for opening capital changed"),
        "{refusal}"
    );
    let members = fixture.members(JANUARY, &fixture.january.clone(), Some(january_at));
    let replay = fixture
        .group
        .book
        .consolidate_member_books(PRINCIPAL, &cap(&["read"]), JANUARY, None, &members)
        .unwrap()
        .unwrap();
    assert_eq!(replay, first);
    assert_eq!(heads, fixture.heads());
}
