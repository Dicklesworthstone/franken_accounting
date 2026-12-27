//! End-to-end statement regressions through the public facade and its real
//! memory and directory books. Every monetary input is admitted by the posting kernel.

#[path = "statements/aging_bundle.rs"]
mod aging_bundle;
#[path = "statements/aging_reconciliation_bundle.rs"]
mod aging_reconciliation_bundle;
#[path = "statements/book_to_book.rs"]
mod book_to_book;
#[path = "statements/cash_flow_bundle.rs"]
mod cash_flow_bundle;
#[path = "statements/custom_statement_bundle.rs"]
mod custom_statement_bundle;
#[path = "statements/entry_storage.rs"]
mod entry_storage;
#[path = "statements/equity_bundle.rs"]
mod equity_bundle;
#[path = "statements/explanation_bundle.rs"]
mod explanation_bundle;
#[path = "statements/open_items_bundle.rs"]
mod open_items_bundle;
#[path = "statements/regulatory_bundle.rs"]
mod regulatory_bundle;
#[path = "statements/report_bundle.rs"]
mod report_bundle;
#[path = "statements/roll_forward_bundle.rs"]
mod roll_forward_bundle;
#[path = "statements/statement_diff_bundle.rs"]
mod statement_diff_bundle;

use std::path::Path;

use fa::{
    Book, BookKeys, CertificateStatus, Entropy, ReportCertificate, ReportOutput, Statement,
    StatementDefinition, StatementSelection,
};
use fa_journal::{AccountSpec, BookSpec, Capability, Document, PostRequest, Posted, UnitPolicy};
use fa_model::{
    AccountType, Disposition, EntryClass, EntryOrigin, EntryPayload, EvidenceRef, Id128,
    LegPayload, Oid, Pending, account_vid,
};
use fa_money::{Amount, Side, UnitId, UnitRegistry};
use fa_time::{DateDay, FiscalCalendar, PeriodTransition};
use fgdb_types::{CanonicalScalar, CommitSeq, VId};

#[path = "support/foreign_money.rs"]
mod foreign_money;
#[path = "support/signed_approval.rs"]
mod signed_approval;
use foreign_money::ValuedAtPar;
use signed_approval::ApproveWithKey;

const PRINCIPAL: VId = VId(1);
const DECEMBER: &str = "FY2025-P12";
const JANUARY: &str = "FY2026-P01";
const FEBRUARY: &str = "FY2026-P02";
const MARCH: &str = "FY2026-P03";

fn day(year: i32, month: u8, day: u8) -> DateDay {
    DateDay::from_ymd(year, month, day).unwrap()
}

fn book_head(book: &Book) -> CommitSeq {
    book.head(&fa_policy::Capability::embedded(VId(1), &["read"]).unwrap())
        .unwrap()
        .unwrap()
}

fn account(code: &str, name: &str, account_type: AccountType) -> AccountSpec {
    AccountSpec {
        code: code.into(),
        name: name.into(),
        account_type: account_type.0,
        normal_balance: u8::from(matches!(
            account_type,
            AccountType::LIABILITY | AccountType::EQUITY | AccountType::REVENUE
        )),
        is_leaf: true,
        unit_policy: UnitPolicy::AnyCurrency,
        parent_code: None,
        limit: None,
    }
}

struct Fixture {
    book: Book,
    usd: UnitId,
    jpy: UnitId,
    evidence: Vec<EvidenceRef>,
}

impl Fixture {
    fn new(seed: u8) -> Self {
        Self::at(seed, None)
    }

    fn at(seed: u8, directory: Option<&Path>) -> Self {
        Self::declaring(seed, directory, &[])
    }

    /// The same book declaring `companies`, each in the base currency.
    fn declaring(seed: u8, directory: Option<&Path>, companies: &[&str]) -> Self {
        let units = UnitRegistry::embedded().unwrap();
        let usd = units.lookup("USD").unwrap();
        let jpy = units.lookup("JPY").unwrap();
        let book_id = Id128([seed; 16]);
        let spec = BookSpec {
            book_id,
            name: "Statement integration fixture".into(),
            base_unit: usd,
            calendar: FiscalCalendar::monthly("statement-calendar", 1, 1).unwrap(),
            time_zone_policy: None,
            entities: companies
                .iter()
                .map(|code| fa_journal::LegalEntitySpec {
                    code: (*code).into(),
                    name: format!("{code} company"),
                    functional_unit: usd,
                })
                .collect(),
            opening_date: None,
        };
        let keys = BookKeys::for_development(seed);
        let entropy = Entropy::deterministic(u64::from(seed));
        let mut book = match directory {
            Some(directory) => Book::create_dir(directory, keys, spec, entropy),
            None => Book::create_memory(keys, spec, entropy),
        }
        .unwrap();
        book.install_chart(
            &[
                account("1000", "Cash", AccountType::ASSET),
                account("2000", "Borrowings", AccountType::LIABILITY),
                account("3000", "Capital", AccountType::EQUITY),
                account("4000", "Revenue", AccountType::REVENUE),
                account("6000", "Operating expense", AccountType::EXPENSE),
                account("6100", "Unused expense", AccountType::EXPENSE),
            ],
            PRINCIPAL,
            day(2025, 12, 1),
            b"statement-chart",
            &fa_journal::Capability::embedded(PRINCIPAL, &["schema_change"]).unwrap(),
        )
        .unwrap()
        .unwrap();
        let schema =
            fa_journal::Capability::embedded(fgdb_types::VId(1), &["schema_change"]).unwrap();
        book.create_periods(2025, schema.holder(), &schema)
            .unwrap()
            .unwrap();
        book.create_periods(2026, schema.holder(), &schema)
            .unwrap()
            .unwrap();
        let close = Capability::embedded(PRINCIPAL, &["close"]).unwrap();
        for period in [DECEMBER, JANUARY, FEBRUARY, MARCH] {
            book.transition_period(
                period,
                PeriodTransition::Open,
                PRINCIPAL,
                1,
                period.as_bytes(),
                &close,
            )
            .unwrap()
            .unwrap();
        }
        let source = Document {
            book_id,
            kind: 1,
            mime: "text/plain".into(),
            grade: 3,
            retrieved_by: PRINCIPAL,
            bytes: b"Source evidence for admitted statement integration postings".to_vec(),
        };
        book.add_document(&source).unwrap().unwrap();
        Self {
            book,
            usd,
            jpy,
            evidence: vec![source.evidence_ref(1)],
        }
    }

    fn legs(&self, unit: UnitId, accounts: (&str, &str), amount: i128) -> Vec<LegPayload> {
        let book_id = self.book.context().book_id;
        vec![
            LegPayload::simple(
                Side::Debit,
                account_vid(book_id, accounts.0),
                Amount::new(unit, amount),
            ),
            LegPayload::simple(
                Side::Credit,
                account_vid(book_id, accounts.1),
                Amount::new(unit, amount),
            ),
        ]
    }

    /// `legs` with every leg in company `code`.
    fn in_company(&self, code: &str, mut legs: Vec<LegPayload>) -> Vec<LegPayload> {
        let value = fa_model::entity_value_vid(self.book.context().book_id, code);
        for leg in &mut legs {
            leg.dimension_set = vec![(fa_model::LEGAL_ENTITY_DIMENSION, value)];
        }
        legs
    }

    /// Post `amount` USD from `accounts.1` to `accounts.0` in company `code`.
    fn company_transfer(
        &mut self,
        code: &str,
        date: DateDay,
        key: &[u8],
        accounts: (&str, &str),
        amount: i128,
    ) -> Posted {
        let legs = self.in_company(code, self.legs(self.usd, accounts, amount));
        let proposal = self.proposal(date, key, EntryClass::ORIGINAL, legs);
        self.commit(proposal)
    }

    /// Company `code`'s stock trial balance through January at `at`.
    fn company_tb(
        &self,
        code: &str,
        at: CommitSeq,
    ) -> Result<fa::dimension::DimensionTrialBalance, fa_journal::Refusal> {
        self.book
            .dimension_trial_balance(
                &fa::TrialBalanceSelection::Periods(vec![JANUARY.into()]),
                Some(at),
                "legal_entity",
                code,
                &Capability::embedded(PRINCIPAL, &["read"]).unwrap(),
            )
            .unwrap()
    }

    fn proposal(
        &self,
        date: DateDay,
        key: &[u8],
        class: EntryClass,
        legs: Vec<LegPayload>,
    ) -> EntryPayload {
        EntryPayload {
            schema_minor: 0,
            book_id: self.book.context().book_id,
            branch_id: Id128::TRUNK,
            class,
            effective_date: date,
            document_date: None,
            description: self.book.seal_text("Statement fixture posting").unwrap(),
            effective_period: None,
            unit_totals: EntryPayload::fold_unit_totals(&legs).unwrap(),
            legs,
            control: None,
            base_totals: None,
            idempotency_key: key.to_vec(),
            origin: EntryOrigin::Intent {
                intent_oid: Oid([0x53; 32]),
                intent_kind: 1,
            },
            principal_ref: PRINCIPAL,
            session_ref: None,
            evidence: self.evidence.clone(),
            supersession: Vec::new(),
            pending: None,
            external_ids: Vec::new(),
            extensions: Vec::new(),
            tags: Vec::new(),
        }
    }

    fn commit(&mut self, proposal: EntryPayload) -> Posted {
        let proposal = self.book.at_par(proposal);
        self.book
            .post(PostRequest {
                proposal,
                approvals: Vec::new(),
                plan_certificate: None,
                capability: Capability::embedded(PRINCIPAL, &["post"]).unwrap(),
            })
            .unwrap()
            .unwrap()
    }

    /// 50.00 EUR of revenue at 1.10, so 55.00 USD in the functional currency.
    fn euro_sale(&mut self, date: DateDay, key: &[u8]) -> UnitId {
        let eur = self.book.context().units.lookup("EUR").unwrap();
        let posting = Capability::embedded(PRINCIPAL, &["read", "post"]).unwrap();
        let rate = fa::FxRateDocument::new(
            fa::FxRateTerms {
                base_unit: self.usd,
                quote_unit: eur,
                rate_num: 11,
                rate_den: 10,
                rounding: fa_money::RoundingLaw::HalfEven,
            },
            date,
            1_767_571_200_000_000_000,
            fa::FxRatePurpose::SpotClose,
            "Closing rate of the sale's date",
        )
        .unwrap();
        let rate = self
            .book
            .upload_fx_rate(&posting, &rate)
            .unwrap()
            .unwrap()
            .oid;
        let proposal = self.proposal(
            date,
            key,
            EntryClass::ORIGINAL,
            self.legs(eur, ("1000", "4000"), 5_000),
        );
        let valued = self
            .book
            .value_fx_proposal(&posting, proposal, fa::FxLawId::SpotClose, &[rate])
            .unwrap()
            .unwrap();
        self.commit(valued);
        eur
    }

    fn transfer(
        &mut self,
        date: DateDay,
        key: &[u8],
        unit: UnitId,
        accounts: (&str, &str),
        amount: i128,
    ) -> Posted {
        let proposal = self.proposal(
            date,
            key,
            EntryClass::ORIGINAL,
            self.legs(unit, accounts, amount),
        );
        self.commit(proposal)
    }
}

/// The nonzero rows of a trial balance as (account, unit, debits, credits).
fn moved(tb: &fa_registers::TrialBalance) -> Vec<(String, u32, i128, i128)> {
    tb.rows
        .iter()
        .filter(|row| row.debits != 0 || row.credits != 0)
        .map(|row| (row.code.clone(), row.unit_id, row.debits, row.credits))
        .collect()
}

/// One company's trial balance folds exactly its own legs at each prefix and
/// balances, and the two companies' rows add up to the whole book's (fa-ci14).
#[test]
fn a_company_trial_balance_folds_only_its_own_legs_at_every_prefix() {
    let mut f = Fixture::declaring(0xC1, None, &["MAIN", "WEST"]);
    let usd = f.usd.0;
    f.company_transfer(
        "WEST",
        day(2026, 1, 5),
        b"west-sale",
        ("1000", "4000"),
        30_000,
    );
    f.company_transfer(
        "MAIN",
        day(2026, 1, 6),
        b"main-capital",
        ("1000", "3000"),
        100_000,
    );
    let first = book_head(&f.book);
    f.company_transfer(
        "WEST",
        day(2026, 1, 20),
        b"west-rent",
        ("6000", "1000"),
        12_000,
    );
    let second = book_head(&f.book);

    let west = f.company_tb("WEST", first).unwrap();
    assert_eq!(
        (
            west.dimension.as_str(),
            west.value.as_str(),
            west.values.clone()
        ),
        ("legal_entity", "WEST", vec!["WEST".to_string()])
    );
    assert_eq!(
        moved(&west.trial_balance),
        vec![
            ("1000".into(), usd, 30_000, 0),
            ("4000".into(), usd, 0, 30_000)
        ]
    );
    assert!(west.trial_balance.is_balanced());
    let west = f.company_tb("WEST", second).unwrap();
    assert_eq!(
        moved(&west.trial_balance),
        vec![
            ("1000".into(), usd, 30_000, 12_000),
            ("4000".into(), usd, 0, 30_000),
            ("6000".into(), usd, 12_000, 0)
        ]
    );
    assert!(west.trial_balance.is_balanced());
    for at in [first, second] {
        let main = f.company_tb("MAIN", at).unwrap();
        assert_eq!(
            moved(&main.trial_balance),
            vec![
                ("1000".into(), usd, 100_000, 0),
                ("3000".into(), usd, 0, 100_000)
            ]
        );
        assert!(main.trial_balance.is_balanced());
    }

    // The companies partition the book: their cells add up to its cells.
    let mut sum: std::collections::BTreeMap<(String, u32), (i128, i128)> = Default::default();
    for code in ["MAIN", "WEST"] {
        for (account, unit, debits, credits) in
            moved(&f.company_tb(code, second).unwrap().trial_balance)
        {
            let cell = sum.entry((account, unit)).or_default();
            cell.0 += debits;
            cell.1 += credits;
        }
    }
    let whole = f
        .book
        .trial_balance_at(
            &Capability::embedded(PRINCIPAL, &["read"]).unwrap(),
            &[JANUARY.to_string()],
            Some(second),
        )
        .unwrap()
        .unwrap();
    let whole: std::collections::BTreeMap<_, _> = moved(&whole)
        .into_iter()
        .map(|(account, unit, debits, credits)| ((account, unit), (debits, credits)))
        .collect();
    assert_eq!(sum, whole);
}

/// Where one company cannot be selected, the refusal says what folds instead.
#[test]
fn a_company_selection_names_what_folds_when_it_cannot_select() {
    let several = Fixture::declaring(0xC2, None, &["MAIN", "WEST"]);
    let refused = several
        .company_tb("EAST", book_head(&several.book))
        .unwrap_err();
    assert_eq!(
        (refused.code, refused.exit),
        ("FA-REF-100", 2),
        "{refused:?}"
    );
    assert!(refused.message.contains("MAIN, WEST"), "{refused:?}");

    let one = Fixture::declaring(0xC3, None, &["MAIN"]);
    let refused = one.company_tb("MAIN", book_head(&one.book)).unwrap_err();
    assert!(
        refused.message.contains("one company, `MAIN`"),
        "{refused:?}"
    );
    assert!(refused.fix.contains("leave out --dimension"), "{refused:?}");

    let none = Fixture::new(0xC4);
    let refused = none.company_tb("MAIN", book_head(&none.book)).unwrap_err();
    assert!(
        refused.message.contains("declares no companies"),
        "{refused:?}"
    );
    assert!(refused.fix.contains("leave out --dimension"), "{refused:?}");
}

fn selection(name: &str, current: &str, comparative: &str) -> StatementSelection {
    StatementSelection {
        definition: StatementDefinition::embedded(name).unwrap(),
        periods: vec![current.into()],
        comparative: vec![comparative.into()],
    }
}

fn amounts<'a>(statement: &'a Statement, line: &str, unit: UnitId) -> &'a [i128] {
    &statement
        .lines
        .iter()
        .find(|row| row.code == line && row.unit_id == unit.0)
        .unwrap_or_else(|| panic!("missing statement line `{line}` in unit {}", unit.0))
        .amounts
}

fn replay(book: &Book, certificate: &ReportCertificate) -> Statement {
    let output = book
        .replay_report(
            &Capability::embedded(PRINCIPAL, &["read"]).unwrap(),
            certificate,
        )
        .unwrap()
        .unwrap();
    assert_eq!(output.canonical_bytes().unwrap(), certificate.output);
    match output {
        ReportOutput::Statement(statement) => *statement,
        other => panic!("statement certificate selected another report: {other:?}"),
    }
}

#[test]
fn historical_stock_carries_prior_year_earnings_while_income_selects_period_activity() {
    let mut fixture = Fixture::new(0x91);
    let (usd, jpy) = (fixture.usd, fixture.jpy);
    for (key, accounts, amount) in [
        (b"dec-capital".as_slice(), ("1000", "3000"), 1_000),
        (b"dec-loan".as_slice(), ("1000", "2000"), 250),
        (b"dec-revenue".as_slice(), ("1000", "4000"), 400),
        (b"dec-expense".as_slice(), ("6000", "1000"), 100),
    ] {
        fixture.transfer(day(2025, 12, 15), key, usd, accounts, amount);
    }
    fixture.transfer(
        day(2025, 12, 15),
        b"jpy-capital",
        jpy,
        ("1000", "3000"),
        9_000,
    );
    for (key, unit, accounts, amount) in [
        (b"jan-revenue".as_slice(), usd, ("1000", "4000"), 200),
        (b"jan-expense".as_slice(), usd, ("6000", "1000"), 50),
        (b"jpy-revenue".as_slice(), jpy, ("1000", "4000"), 700),
        (b"jpy-expense".as_slice(), jpy, ("6000", "1000"), 300),
    ] {
        fixture.transfer(day(2026, 1, 15), key, unit, accounts, amount);
    }
    let at = book_head(&fixture.book);
    let read = Capability::embedded(PRINCIPAL, &["read"]).unwrap();
    let stock = fixture
        .book
        .statement(
            &read,
            selection("balance-sheet", JANUARY, DECEMBER),
            Some(at),
        )
        .unwrap()
        .unwrap();
    let income = fixture
        .book
        .statement(
            &read,
            selection("income-statement", JANUARY, DECEMBER),
            Some(at),
        )
        .unwrap()
        .unwrap();

    assert_eq!(stock.known_at, at.0);
    assert_eq!(income.known_at, at.0);
    assert_eq!(
        book_head(&fixture.book),
        at,
        "statement reads append nothing"
    );
    for statement in [&stock, &income] {
        assert_eq!(statement.columns.len(), 2);
        assert_eq!(statement.columns[0].label, "current");
        assert_eq!(statement.columns[1].label, "comparative");
        assert_eq!(statement.columns[0].periods, vec![JANUARY.to_string()]);
        assert_eq!(statement.columns[1].periods, vec![DECEMBER.to_string()]);
        assert_eq!(statement.columns[0].effective_through, day(2026, 1, 31));
        assert_eq!(statement.columns[1].effective_through, day(2025, 12, 31));
    }
    assert!(
        stock
            .columns
            .iter()
            .all(|column| column.effective_from.is_none())
    );
    assert_eq!(income.columns[0].effective_from, Some(day(2026, 1, 1)));
    assert_eq!(income.columns[1].effective_from, Some(day(2025, 12, 1)));
    assert_eq!(amounts(&stock, "assets", usd), [1_700, 1_550]);
    assert_eq!(amounts(&stock, "liabilities", usd), [250, 250]);
    assert_eq!(amounts(&stock, "equity", usd), [1_000, 1_000]);
    assert_eq!(amounts(&stock, "unclosed_earnings", usd), [450, 300]);
    assert_eq!(amounts(&stock, "total_equity", usd), [1_450, 1_300]);
    assert_eq!(amounts(&stock, "assets", jpy), [9_400, 9_000]);
    assert_eq!(amounts(&stock, "unclosed_earnings", jpy), [400, 0]);
    assert_eq!(amounts(&stock, "balance_check", usd), [0, 0]);
    assert_eq!(amounts(&stock, "balance_check", jpy), [0, 0]);
    assert_eq!(amounts(&income, "revenue", usd), [200, 400]);
    assert_eq!(amounts(&income, "expense", usd), [50, 100]);
    assert_eq!(amounts(&income, "net_income", usd), [150, 300]);
    assert_eq!(amounts(&income, "net_income", jpy), [400, 0]);
    let eur = fixture.book.context().units.lookup("EUR").unwrap();
    assert_eq!(amounts(&stock, "assets", eur), [0, 0]);
    assert_eq!(amounts(&income, "net_income", eur), [0, 0]);
}

#[test]
fn retained_comparatives_replay_after_later_and_backdated_postings() {
    let mut fixture = Fixture::new(0x92);
    let usd = fixture.usd;
    fixture.transfer(day(2026, 1, 15), b"jan-sale", usd, ("1000", "4000"), 300);
    fixture.transfer(day(2026, 2, 15), b"feb-sale", usd, ("1000", "4000"), 500);
    fixture.transfer(day(2026, 2, 15), b"feb-cost", usd, ("6000", "1000"), 40);
    let at = book_head(&fixture.book);
    let read = Capability::embedded(PRINCIPAL, &["read"]).unwrap();
    let mut saved = Vec::new();
    for name in ["balance-sheet", "income-statement"] {
        let chosen = selection(name, FEBRUARY, JANUARY);
        let before_read = book_head(&fixture.book);
        let certified = fixture
            .book
            .certify_statement(&read, chosen.clone(), Some(at))
            .unwrap()
            .unwrap();
        assert_eq!(certified.statement.known_at, at.0);
        assert_eq!(certified.certificate.known_at, at);
        assert_eq!(certified.certificate.selection, chosen.clone().into());
        assert_eq!(
            certified.certificate.output,
            certified.statement.canonical_bytes().unwrap()
        );
        assert_eq!(certified.certificate.output_format(), "fa:statement:v1");
        assert!(
            certified
                .certificate
                .inputs
                .iter()
                .all(|input| input.plan.snapshot_seq == at)
        );
        assert_eq!(
            fixture
                .book
                .certify_report(&read, chosen.clone().into(), Some(at))
                .unwrap()
                .unwrap()
                .certificate,
            certified.certificate
        );
        assert_eq!(
            fixture
                .book
                .statement(&read, chosen, Some(at))
                .unwrap()
                .unwrap(),
            certified.statement
        );
        let bytes = certified.certificate.canonical_bytes().unwrap();
        assert!(bytes.starts_with(fa::certificate::STATEMENT_CERTIFICATE_FORMAT));
        assert_eq!(
            ReportCertificate::decode(&bytes).unwrap(),
            certified.certificate
        );
        assert_eq!(
            replay(&fixture.book, &certified.certificate),
            certified.statement
        );
        assert_eq!(
            book_head(&fixture.book),
            before_read,
            "certification and replay are reads"
        );

        let retained = fixture
            .book
            .retain_certificate(
                PRINCIPAL,
                &Capability::embedded(PRINCIPAL, &["read", "produce"]).unwrap(),
                &certified.certificate,
            )
            .unwrap()
            .unwrap();
        let loaded = fixture
            .book
            .read_certificate(&read, &retained.digest)
            .unwrap()
            .unwrap();
        assert_eq!(loaded, certified.certificate);
        assert_eq!(
            fixture
                .book
                .retain_certificate(
                    PRINCIPAL,
                    &Capability::embedded(PRINCIPAL, &["read", "produce"]).unwrap(),
                    &loaded,
                )
                .unwrap()
                .unwrap(),
            retained
        );
        assert_eq!(book_head(&fixture.book), retained.recorded_at);
        saved.push((certified, bytes, retained));
    }
    fixture.transfer(
        day(2026, 3, 15),
        b"unrelated-march",
        usd,
        ("1000", "4000"),
        777,
    );
    for (certified, _, _) in &saved {
        assert!(matches!(
            fixture
                .book
                .certificate_status(&read, &certified.certificate)
                .unwrap()
                .unwrap(),
            CertificateStatus::Current { .. }
        ));
        assert_eq!(
            replay(&fixture.book, &certified.certificate),
            certified.statement
        );
    }

    let correction = fixture.transfer(
        day(2026, 1, 20),
        b"backdated-comparative",
        usd,
        ("1000", "4000"),
        25,
    );
    let head = book_head(&fixture.book);
    for (certified, original_bytes, retained) in saved {
        assert_eq!(
            fixture
                .book
                .certificate_status(&read, &certified.certificate)
                .unwrap()
                .unwrap(),
            CertificateStatus::SupersededBy {
                checked_at: head,
                later_entries: vec![correction.entry_ref().vid],
                cases: Vec::new(),
            }
        );
        let loaded = fixture
            .book
            .read_certificate(&read, &retained.digest)
            .unwrap()
            .unwrap();
        assert_eq!(loaded.canonical_bytes().unwrap(), original_bytes);
        assert_eq!(replay(&fixture.book, &loaded), certified.statement);
        let chosen = selection(&certified.statement.definition_name, FEBRUARY, JANUARY);
        assert_eq!(
            fixture
                .book
                .certify_statement(&read, chosen.clone(), Some(at))
                .unwrap()
                .unwrap()
                .certificate,
            loaded
        );
        let current = fixture
            .book
            .statement(&read, chosen, Some(head))
            .unwrap()
            .unwrap();
        if current.definition_name == "balance-sheet" {
            assert_eq!(amounts(&certified.statement, "assets", usd), [760, 300]);
            assert_eq!(amounts(&current, "assets", usd), [785, 325]);
        } else {
            assert_eq!(amounts(&certified.statement, "net_income", usd), [460, 300]);
            assert_eq!(amounts(&current, "net_income", usd), [460, 325]);
        }
    }
    assert_eq!(
        book_head(&fixture.book),
        head,
        "historical replay never republishes a report"
    );
}

#[test]
fn large_retained_certificate_survives_reopen_as_native_fragments_without_a_blob() {
    let seed = 0x96;
    let suffix = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let directory = std::env::temp_dir().join(format!(
        "fa-certificate-storage-{}-{suffix}",
        std::process::id()
    ));
    // Keep the book for failure diagnosis. The unique directory is created
    // exclusively; no pre-existing data is reused.
    std::fs::create_dir(&directory).unwrap();
    let mut fixture = Fixture::at(seed, Some(&directory));
    let usd = fixture.usd;
    fixture.transfer(day(2026, 1, 15), b"jan-sale", usd, ("1000", "4000"), 300);
    fixture.transfer(day(2026, 2, 15), b"feb-sale", usd, ("1000", "4000"), 500);
    fixture.transfer(day(2026, 2, 15), b"feb-cost", usd, ("6000", "1000"), 40);
    let read = Capability::embedded(PRINCIPAL, &["read"]).unwrap();
    let certified = fixture
        .book
        .certify_statement(&read, selection("balance-sheet", FEBRUARY, JANUARY), None)
        .unwrap()
        .unwrap();
    let certificate = certified.certificate;
    let canonical = certificate.canonical_bytes().unwrap();
    // Native rows store byte scalars as 8-byte memcomparable groups, about
    // 9/8 of the raw bytes. Compare the actual scalar encoding, not the raw
    // certificate length: this payload alone cannot fit in one row, even
    // before the row's other properties and metadata.
    let encoded_payload = CanonicalScalar::bytes(canonical.clone())
        .unwrap()
        .encode()
        .unwrap();
    assert!(
        encoded_payload.len() > 16 * 1024,
        "this regression must exceed one substrate row: {} encoded payload bytes",
        encoded_payload.len()
    );
    let retained = fixture
        .book
        .retain_certificate(
            PRINCIPAL,
            &Capability::embedded(PRINCIPAL, &["read", "produce"]).unwrap(),
            &certificate,
        )
        .unwrap()
        .unwrap();
    // c9b1c775 (fa-9ae, report_certificate_storage.toml): above one native
    // row, retention publishes a manifest plus ordered native fragments in ONE
    // transaction and never writes the legacy `fa:certificate-external:v1`
    // blob. Check the bytes on disk independently of the producer's helpers.
    let mut matching = Vec::new();
    for shard in std::fs::read_dir(directory.join("blobs")).unwrap() {
        let shard = shard.unwrap();
        if shard.file_type().unwrap().is_dir() {
            for item in std::fs::read_dir(shard.path()).unwrap() {
                let path = item.unwrap().path();
                if std::fs::read(&path).unwrap() == canonical {
                    matching.push(path);
                }
            }
        }
    }
    assert!(
        matching.is_empty(),
        "new retention writes native fragments, never a blob sidecar: {matching:?}"
    );
    drop(fixture);
    let mut book = Book::open_dir(
        &directory,
        BookKeys::for_development(seed),
        Entropy::deterministic(u64::from(seed)),
    )
    .unwrap();
    let head = book_head(&book);
    assert_eq!(head, retained.recorded_at);
    let loaded = book
        .read_certificate(&read, &retained.digest)
        .unwrap()
        .unwrap();
    assert_eq!(loaded, certificate);
    assert_eq!(loaded.canonical_bytes().unwrap(), canonical);
    assert_eq!(replay(&book, &loaded), certified.statement);
    assert_eq!(
        book.retain_certificate(
            PRINCIPAL,
            &Capability::embedded(PRINCIPAL, &["read", "produce"]).unwrap(),
            &loaded,
        )
        .unwrap()
        .unwrap(),
        retained
    );
    assert_eq!(
        book.retain_certificate(
            PRINCIPAL,
            &Capability::embedded(PRINCIPAL, &["read", "produce"]).unwrap(),
            &certificate,
        )
        .unwrap()
        .unwrap(),
        retained
    );
    assert_eq!(book_head(&book), head, "an exact retry publishes nothing");
    // Missing, rewritten, restored and late fragments (and the no-repair rule
    // for each) are exercised against real native rows in
    // crates/fa/src/certificate_store/tests.rs; the legacy external-blob read
    // path keeps its missing/changed-bytes coverage there too.
}

#[test]
fn reservations_do_not_change_statements_and_resolution_posts_use_their_own_period() {
    let mut fixture = Fixture::new(0x93);
    let usd = fixture.usd;
    fixture.transfer(day(2026, 1, 10), b"capital", usd, ("1000", "3000"), 1_000);
    fixture.transfer(day(2026, 1, 15), b"sale", usd, ("1000", "4000"), 300);
    let before = book_head(&fixture.book);
    let read_cap = fa_policy::Capability::embedded(VId(1), &["read"]).unwrap();
    let mut saved = Vec::new();
    for name in ["balance-sheet", "income-statement"] {
        saved.push(
            fixture
                .book
                .certify_statement(&read_cap, selection(name, FEBRUARY, JANUARY), Some(before))
                .unwrap()
                .unwrap(),
        );
    }
    let mut pending = fixture.proposal(
        day(2026, 1, 20),
        b"expense-reservation",
        EntryClass::PENDING,
        fixture.legs(usd, ("6000", "1000"), 200),
    );
    pending.pending = Some(Pending {
        timeout_ns: None,
        resolution_of: None,
        disposition: None,
    });
    let hold = fixture.commit(pending).entry_ref();
    let held_at = book_head(&fixture.book);
    assert_eq!(
        fixture
            .book
            .period_activity(&read_cap, &[JANUARY.into()], Some(held_at))
            .unwrap()
            .unwrap()
            .pending_unit_totals[&usd.0],
        (200, 200)
    );
    for certified in &saved {
        let current = fixture
            .book
            .statement(
                &read_cap,
                selection(&certified.statement.definition_name, FEBRUARY, JANUARY),
                Some(held_at),
            )
            .unwrap()
            .unwrap();
        assert_eq!(current.lines, certified.statement.lines);
        assert_eq!(current.mappings, certified.statement.mappings);
        assert!(matches!(
            fixture
                .book
                .certificate_status(&read_cap, &certified.certificate)
                .unwrap()
                .unwrap(),
            CertificateStatus::Current { .. }
        ));
    }

    let mut resolution = fixture.proposal(
        day(2026, 2, 5),
        b"expense-fulfilled",
        EntryClass::RESOLUTION,
        fixture.legs(usd, ("6000", "1000"), 75),
    );
    resolution.pending = Some(Pending {
        timeout_ns: None,
        resolution_of: Some(hold),
        disposition: Some(Disposition::Posts {
            source_ordinals: vec![0, 1],
        }),
    });
    let posted = fixture.commit(resolution);
    let head = book_head(&fixture.book);
    assert_eq!(
        fixture
            .book
            .period_activity(&read_cap, &[JANUARY.into()], Some(head))
            .unwrap()
            .unwrap()
            .pending_unit_totals[&usd.0],
        (0, 0)
    );
    assert_eq!(
        fixture
            .book
            .period_activity(&read_cap, &[JANUARY.into()], Some(held_at))
            .unwrap()
            .unwrap()
            .pending_unit_totals[&usd.0],
        (200, 200)
    );
    for certified in saved {
        assert_eq!(
            replay(&fixture.book, &certified.certificate),
            certified.statement
        );
        assert_eq!(
            fixture
                .book
                .certificate_status(&read_cap, &certified.certificate)
                .unwrap()
                .unwrap(),
            CertificateStatus::SupersededBy {
                checked_at: head,
                later_entries: vec![posted.entry_ref().vid],
                cases: Vec::new(),
            }
        );
        let current = fixture
            .book
            .statement(
                &read_cap,
                selection(&certified.statement.definition_name, FEBRUARY, JANUARY),
                Some(head),
            )
            .unwrap()
            .unwrap();
        if current.definition_name == "balance-sheet" {
            assert_eq!(amounts(&current, "assets", usd), [1_225, 1_300]);
            assert_eq!(amounts(&current, "unclosed_earnings", usd), [225, 300]);
            assert_eq!(amounts(&current, "balance_check", usd), [0, 0]);
        } else {
            assert_eq!(amounts(&current, "expense", usd), [75, 0]);
            assert_eq!(amounts(&current, "net_income", usd), [-75, 300]);
        }
    }
}

#[test]
fn historical_zero_leaf_mappings_survive_a_later_covered_chart_extension() {
    let mut fixture = Fixture::new(0x94);
    let usd = fixture.usd;
    fixture.transfer(day(2026, 1, 15), b"sale", usd, ("1000", "4000"), 120);
    fixture.transfer(day(2026, 1, 15), b"expense", usd, ("6000", "1000"), 20);
    let chosen = selection("income-statement", JANUARY, DECEMBER);
    let at = book_head(&fixture.book);
    let read_cap = Capability::embedded(PRINCIPAL, &["read"]).unwrap();
    let certified = fixture
        .book
        .certify_statement(&read_cap, chosen.clone(), Some(at))
        .unwrap()
        .unwrap();
    assert_eq!(
        certified
            .statement
            .mappings
            .iter()
            .map(|mapping| (
                mapping.account.code.as_str(),
                mapping.account.name.as_str(),
                mapping.line_code.as_str(),
            ))
            .collect::<Vec<_>>(),
        vec![
            ("4000", "Revenue", "revenue"),
            ("6000", "Operating expense", "expense"),
            ("6100", "Unused expense", "expense"),
        ]
    );
    let retained = fixture
        .book
        .retain_certificate(
            PRINCIPAL,
            &Capability::embedded(PRINCIPAL, &["read", "produce"]).unwrap(),
            &certified.certificate,
        )
        .unwrap()
        .unwrap();

    fixture
        .book
        .install_chart(
            &[account(
                "1200",
                "Unused additional asset",
                AccountType::ASSET,
            )],
            PRINCIPAL,
            day(2026, 1, 20),
            b"uncovered-chart-extension",
            &fa_journal::Capability::embedded(PRINCIPAL, &["schema_change"]).unwrap(),
        )
        .unwrap()
        .unwrap();
    assert!(matches!(
        fixture
            .book
            .certificate_status(&read_cap, &certified.certificate)
            .unwrap()
            .unwrap(),
        CertificateStatus::Current { .. }
    ));

    let added = fixture
        .book
        .install_chart(
            &[account("6200", "Later expense", AccountType::EXPENSE)],
            PRINCIPAL,
            day(2026, 1, 20),
            b"covered-chart-extension",
            &fa_journal::Capability::embedded(PRINCIPAL, &["schema_change"]).unwrap(),
        )
        .unwrap()
        .unwrap();
    let current = fixture
        .book
        .statement(&read_cap, chosen.clone(), Some(added.recorded_at))
        .unwrap()
        .unwrap();
    assert_eq!(
        current.lines, certified.statement.lines,
        "adding an unused leaf creates no monetary movement"
    );
    assert_eq!(
        current.definition_bytes,
        certified.statement.definition_bytes
    );
    assert_eq!(
        current.mappings.len(),
        certified.statement.mappings.len() + 1
    );
    let mapping = current
        .mappings
        .iter()
        .find(|mapping| mapping.account.code == "6200")
        .unwrap();
    assert_eq!(mapping.account.name, "Later expense");
    assert_eq!(mapping.line_code, "expense");
    assert_eq!(
        fixture
            .book
            .certificate_status(&read_cap, &certified.certificate)
            .unwrap()
            .unwrap(),
        CertificateStatus::SupersededBy {
            checked_at: added.recorded_at,
            later_entries: vec![added.control_entry],
            cases: Vec::new(),
        }
    );
    assert_eq!(
        fixture
            .book
            .statement(&read_cap, chosen.clone(), Some(at))
            .unwrap()
            .unwrap(),
        certified.statement
    );
    let loaded = fixture
        .book
        .read_certificate(&read_cap, &retained.digest)
        .unwrap()
        .unwrap();
    assert_eq!(loaded, certified.certificate);
    assert_eq!(replay(&fixture.book, &loaded), certified.statement);
    assert_eq!(
        fixture
            .book
            .certify_statement(&read_cap, chosen, Some(at))
            .unwrap()
            .unwrap()
            .certificate,
        loaded
    );
    assert_eq!(book_head(&fixture.book), added.recorded_at);
}

#[test]
fn invalid_plain_and_certified_selections_refuse_without_changing_the_book() {
    let mut fixture = Fixture::new(0x95);
    let usd = fixture.usd;
    fixture.transfer(day(2026, 1, 15), b"sale", usd, ("1000", "4000"), 120);
    let at = book_head(&fixture.book);
    let valid = selection("income-statement", JANUARY, DECEMBER);
    let read = Capability::embedded(PRINCIPAL, &["read"]).unwrap();
    let before = fixture
        .book
        .statement(&read, valid.clone(), Some(at))
        .unwrap()
        .unwrap();
    let mut empty = valid.clone();
    empty.periods.clear();
    let invalid = (fa::statements::STATEMENT_INVALID, fa_journal::exit::REFUSAL);
    let no_period = (
        fa_journal::refusal::code::PERIOD_UNKNOWN,
        fa_journal::exit::SAFETY,
    );
    for (chosen, known_at, expected) in [
        (
            selection("balance-sheet", "FY2099-P01", JANUARY),
            Some(at),
            no_period,
        ),
        (empty, Some(at), invalid),
        (
            valid.clone(),
            Some(CommitSeq(at.0.checked_add(1).unwrap())),
            invalid,
        ),
    ] {
        let plain = fixture
            .book
            .statement(&read, chosen.clone(), known_at)
            .unwrap()
            .unwrap_err();
        let certified = fixture
            .book
            .certify_statement(&read, chosen, known_at)
            .unwrap()
            .unwrap_err();
        for refusal in [plain, certified] {
            assert_eq!((refusal.code, refusal.exit), expected, "{refusal}");
        }
        assert_eq!(
            book_head(&fixture.book),
            at,
            "a rejected report appends nothing"
        );
    }
    assert_eq!(
        fixture.book.statement(&read, valid, None).unwrap().unwrap(),
        before
    );
}

/// fa-wrrw (plan §7.4, §12.5): a period's first `StatementIssuance` is what
/// `AS ORIGINALLY REPORTED` reads, at the known-at of the certificate it
/// issued; it takes `close` and one independent Human approval of the exact
/// plan, and a later issuance never moves the pin.
#[test]
fn the_first_statement_issuance_pins_as_originally_reported_to_its_certificate() {
    use fa_journal::refusal::code;
    use fa_journal::{IssuedTo, ReportedBasis};

    let mut fixture = Fixture::new(0x9a);
    let usd = fixture.usd;
    fixture.transfer(day(2026, 2, 10), b"feb-sale", usd, ("1000", "4000"), 500);
    let reader = Capability::embedded(PRINCIPAL, &["read"]).unwrap();
    assert_eq!(
        fixture
            .book
            .originally_reported(&reader, FEBRUARY)
            .unwrap()
            .unwrap_err()
            .code,
        code::NOT_ORIGINALLY_REPORTED,
        "neither issued nor locked: nothing was reported"
    );
    let chosen = StatementSelection {
        definition: StatementDefinition::embedded("income-statement").unwrap(),
        periods: vec![FEBRUARY.into()],
        comparative: Vec::new(),
    };
    let at = book_head(&fixture.book);
    let certified = fixture
        .book
        .certify_statement(&reader, chosen.clone(), Some(at))
        .unwrap()
        .unwrap();
    let retained = fixture
        .book
        .retain_certificate(
            PRINCIPAL,
            &Capability::embedded(PRINCIPAL, &["read", "produce"]).unwrap(),
            &certified.certificate,
        )
        .unwrap()
        .unwrap();
    // A February correction recorded after the issued certificate.
    fixture.transfer(day(2026, 2, 20), b"feb-late", usd, ("1000", "4000"), 25);

    let controller = Capability::embedded(PRINCIPAL, &["close", "read"]).unwrap();
    let reviewer = Capability::embedded(VId(2), &["approve"]).unwrap();
    let date = day(2026, 3, 5);
    let plan = fixture
        .book
        .plan_statement_issuance(
            &controller,
            &retained.digest,
            None,
            IssuedTo::Auditor,
            None,
            date,
            b"feb-auditor",
        )
        .unwrap()
        .unwrap();
    assert_eq!(plan.issuance.ordinal, 1);
    assert_eq!(plan.issuance.period, FEBRUARY);
    assert_eq!(plan.issuance.certified_at, at);
    assert_eq!(plan.issuance.certificate, retained.digest);
    assert_eq!(plan.issuance.definition_name, "income-statement");
    assert_eq!(
        fa_journal::IssuancePlan::decode(&plan.encode().unwrap()).unwrap(),
        plan
    );
    let digest = plan.proposal_digest(fixture.book.context()).unwrap();
    let planned_at = book_head(&fixture.book);

    // Authority and segregation of duties, each refused before a write.
    let no_close = Capability::embedded(PRINCIPAL, &["read", "post"]).unwrap();
    assert_eq!(
        fixture
            .book
            .plan_statement_issuance(
                &no_close,
                &retained.digest,
                None,
                IssuedTo::Auditor,
                None,
                date,
                b"feb-auditor",
            )
            .unwrap()
            .unwrap_err()
            .code,
        code::CAPABILITY
    );
    assert_eq!(
        fixture
            .book
            .issue_statements(&controller, plan.clone(), Vec::new())
            .unwrap()
            .unwrap_err()
            .code,
        code::APPROVALS,
        "an issuance needs one approval"
    );
    assert_eq!(
        book_head(&fixture.book),
        planned_at,
        "planning and refusals write nothing"
    );
    let own = fixture
        .book
        .approve_with_key(
            Capability::embedded(PRINCIPAL, &["approve"]).unwrap(),
            digest,
        )
        .unwrap()
        .unwrap()
        .approval();
    assert_eq!(
        fixture
            .book
            .issue_statements(&controller, plan.clone(), vec![own])
            .unwrap()
            .unwrap_err()
            .code,
        "FA-REF-008",
        "the planner cannot approve its own issuance"
    );
    let approved_at = book_head(&fixture.book);
    // A plan whose issuance its certificate does not state.
    let mut forged = plan.clone();
    forged.issuance.certified_at = CommitSeq(at.0 + 1);
    assert_eq!(
        fixture
            .book
            .issue_statements(&controller, forged, Vec::new())
            .unwrap()
            .unwrap_err()
            .code,
        code::NOT_ISSUABLE
    );
    // A period the certificate does not report.
    assert_eq!(
        fixture
            .book
            .plan_statement_issuance(
                &controller,
                &retained.digest,
                Some(MARCH),
                IssuedTo::Auditor,
                None,
                date,
                b"march",
            )
            .unwrap()
            .unwrap_err()
            .code,
        code::NOT_ISSUABLE
    );
    assert_eq!(
        book_head(&fixture.book),
        approved_at,
        "refusals write nothing"
    );

    let approval = fixture
        .book
        .approve_with_key(reviewer.clone(), digest)
        .unwrap()
        .unwrap()
        .approval();
    let issued = fixture
        .book
        .issue_statements(&controller, plan.clone(), vec![approval])
        .unwrap()
        .unwrap();
    assert!(!issued.already_recorded);
    assert_eq!(issued.record.issuance, plan.issuance);
    assert_eq!(issued.record.approvals, 1);
    assert_eq!(issued.record.principal, PRINCIPAL);
    let head = book_head(&fixture.book);
    assert_eq!(head, issued.record.recorded_at);
    // The same plan again returns the recorded issuance and writes nothing.
    let again = fixture
        .book
        .issue_statements(&controller, plan.clone(), vec![approval])
        .unwrap()
        .unwrap();
    assert!(again.already_recorded);
    assert_eq!(again.record, issued.record);
    assert_eq!(book_head(&fixture.book), head);

    // The recorded approval transcript is part of the successful intent.
    // Omitting it cannot turn a different request into a lost-ack retry.
    assert_eq!(
        fixture
            .book
            .issue_statements(&controller, plan.clone(), Vec::new())
            .unwrap()
            .unwrap_err()
            .code,
        code::IDEMPOTENCY_CONFLICT
    );
    assert_eq!(book_head(&fixture.book), head);

    // As originally reported is the issued certificate's coordinate, and the
    // statement there is the issued statement, byte for byte; as currently
    // stated differs by exactly the later correction.
    let reported = fixture
        .book
        .originally_reported(&controller, FEBRUARY)
        .unwrap()
        .unwrap();
    assert_eq!(reported.known_at, at);
    assert!(matches!(&reported.basis, ReportedBasis::Issuance(first) if **first == issued.record));
    let original = fixture
        .book
        .statement(&reader, chosen.clone(), Some(reported.known_at))
        .unwrap()
        .unwrap();
    assert_eq!(
        original.canonical_bytes().unwrap(),
        certified.certificate.output
    );
    let current = fixture
        .book
        .statement(&reader, chosen.clone(), None)
        .unwrap()
        .unwrap();
    assert_eq!(amounts(&original, "net_income", usd), [500]);
    assert_eq!(amounts(&current, "net_income", usd), [525]);

    // The restated statements issued to a lender are the period's second
    // issuance; the pin stays on the first.
    let restated = fixture
        .book
        .certify_statement(&reader, chosen, None)
        .unwrap()
        .unwrap();
    let restated = fixture
        .book
        .retain_certificate(
            PRINCIPAL,
            &Capability::embedded(PRINCIPAL, &["read", "produce"]).unwrap(),
            &restated.certificate,
        )
        .unwrap()
        .unwrap();
    let plan_for = |book: &Book, key: &[u8]| {
        book.plan_statement_issuance(
            &controller,
            &restated.digest,
            Some(FEBRUARY),
            IssuedTo::Lender,
            None,
            date,
            key,
        )
        .unwrap()
        .unwrap()
    };
    let second = plan_for(&fixture.book, b"feb-lender");
    let rival = plan_for(&fixture.book, b"feb-lender-rival");
    assert_eq!((second.issuance.ordinal, rival.issuance.ordinal), (2, 2));
    let mut commit = |plan: &fa_journal::IssuancePlan| {
        let digest = plan.proposal_digest(fixture.book.context()).unwrap();
        let approval = fixture
            .book
            .approve_with_key(reviewer.clone(), digest)
            .unwrap()
            .unwrap()
            .approval();
        fixture
            .book
            .issue_statements(&controller, plan.clone(), vec![approval])
            .unwrap()
    };
    assert_eq!(commit(&second).unwrap().record.issuance.ordinal, 2);
    let stale = commit(&rival).unwrap_err();
    assert_eq!(
        (stale.code, stale.exit),
        (code::CONFLICT, 6),
        "a plan for an ordinal another issuance took is stale"
    );
    let all = fixture
        .book
        .statement_issuances(&controller, Some(FEBRUARY))
        .unwrap()
        .unwrap();
    assert_eq!(
        all.iter()
            .map(|r| (r.issuance.ordinal, r.issuance.issued_to))
            .collect::<Vec<_>>(),
        [(1, IssuedTo::Auditor), (2, IssuedTo::Lender)]
    );
    assert_eq!(
        fixture
            .book
            .statement_issuances(&controller, None)
            .unwrap()
            .unwrap(),
        all
    );
    let no_read = Capability::embedded(PRINCIPAL, &["post"]).unwrap();
    assert_eq!(
        fixture
            .book
            .statement_issuances(&no_read, None)
            .unwrap()
            .unwrap_err()
            .exit,
        fa_journal::exit::SAFETY
    );
    assert_eq!(
        fixture
            .book
            .originally_reported(&controller, FEBRUARY)
            .unwrap()
            .unwrap()
            .known_at,
        at,
        "a later issuance never moves AS ORIGINALLY REPORTED"
    );
    assert_eq!(
        fixture
            .book
            .originally_reported(&no_read, FEBRUARY)
            .unwrap()
            .unwrap_err()
            .exit,
        fa_journal::exit::SAFETY
    );
    assert_eq!(
        fixture
            .book
            .issued_to(&no_read, FEBRUARY, IssuedTo::Auditor)
            .unwrap()
            .unwrap_err()
            .exit,
        fa_journal::exit::SAFETY
    );
}

/// fa-wrrw (plan §7.4): a restatement view never answers from a coordinate
/// nothing reported. A period with no issuance to an audience refuses `AS
/// ISSUED TO`; `AS REPORTED IN` names a retained trunk statement certificate
/// that reports the period in a current or comparative column, and refuses
/// any other certificate or period.
#[test]
fn a_restatement_view_never_answers_from_an_unreported_coordinate() {
    use fa_journal::IssuedTo;
    use fa_journal::refusal::code;

    let mut fixture = Fixture::new(0x9b);
    let usd = fixture.usd;
    fixture.transfer(day(2026, 1, 10), b"jan-sale", usd, ("1000", "4000"), 300);
    fixture.transfer(day(2026, 2, 10), b"feb-sale", usd, ("1000", "4000"), 500);
    let reader = Capability::embedded(PRINCIPAL, &["read"]).unwrap();
    assert_eq!(
        fixture
            .book
            .originally_reported(&reader, FEBRUARY)
            .unwrap()
            .unwrap_err()
            .code,
        code::NOT_ORIGINALLY_REPORTED
    );
    for audience in IssuedTo::ALL {
        assert_eq!(
            fixture
                .book
                .issued_to(&reader, FEBRUARY, audience)
                .unwrap()
                .unwrap_err()
                .code,
            code::NOT_ISSUED_TO,
            "{audience:?}"
        );
    }
    assert_eq!(
        fixture
            .book
            .issued_to(&reader, "FY2099-P01", IssuedTo::Auditor)
            .unwrap()
            .unwrap_err()
            .code,
        code::PERIOD_UNKNOWN
    );

    let chosen = selection("income-statement", FEBRUARY, JANUARY);
    let certified = fixture
        .book
        .certify_statement(&reader, chosen, None)
        .unwrap()
        .unwrap();
    let retained = fixture
        .book
        .retain_certificate(
            PRINCIPAL,
            &Capability::embedded(PRINCIPAL, &["read", "produce"]).unwrap(),
            &certified.certificate,
        )
        .unwrap()
        .unwrap();
    // A later posting moves HEAD but never the reported coordinate.
    fixture.transfer(day(2026, 2, 20), b"feb-late", usd, ("1000", "4000"), 25);
    for period in [FEBRUARY, JANUARY] {
        assert_eq!(
            fixture
                .book
                .reported_in(&reader, &retained.digest, period)
                .unwrap()
                .unwrap(),
            certified.certificate.known_at,
            "{period}: the current and the comparative column are both reported"
        );
    }
    assert_eq!(
        fixture
            .book
            .reported_in(&reader, &retained.digest, MARCH)
            .unwrap()
            .unwrap_err()
            .code,
        code::NOT_REPORTED_IN,
        "a period the certificate does not report"
    );
    let tb = fixture
        .book
        .certify_report(
            &reader,
            fa::TrialBalanceSelection::Periods(vec![FEBRUARY.into()]).into(),
            None,
        )
        .unwrap()
        .unwrap();
    let tb = fixture
        .book
        .retain_certificate(
            PRINCIPAL,
            &Capability::embedded(PRINCIPAL, &["read", "produce"]).unwrap(),
            &tb.certificate,
        )
        .unwrap()
        .unwrap();
    assert_eq!(
        fixture
            .book
            .reported_in(&reader, &tb.digest, FEBRUARY)
            .unwrap()
            .unwrap_err()
            .code,
        code::NOT_REPORTED_IN,
        "a trial balance certificate is not a statement certificate"
    );
    assert!(
        fixture
            .book
            .reported_in(&reader, &[0x5a; 32], FEBRUARY)
            .unwrap()
            .is_err(),
        "a certificate this book does not retain"
    );
    let no_read = Capability::embedded(PRINCIPAL, &["post"]).unwrap();
    assert_eq!(
        fixture
            .book
            .reported_in(&no_read, &retained.digest, FEBRUARY)
            .unwrap()
            .unwrap_err()
            .code,
        code::CAPABILITY,
        "the certificate is read only under read authority"
    );
}

#[test]
fn functional_income_preserves_actual_closing_source_reversals_and_closing_period_adjustments() {
    let mut fixture = Fixture::new(0xe7);
    let usd = fixture.usd;
    let book_id = fixture.book.context().book_id;
    let close_period = "FY2026-CLOSE";
    let december = "FY2026-P12";
    let date = day(2026, 12, 31);
    let read = Capability::embedded(PRINCIPAL, &["read", "produce"]).unwrap();
    let close = Capability::embedded(PRINCIPAL, &["read", "post", "close"]).unwrap();
    for period in [december, close_period] {
        fixture
            .book
            .transition_period(
                period,
                PeriodTransition::Open,
                PRINCIPAL,
                1,
                period.as_bytes(),
                &close,
            )
            .unwrap()
            .unwrap();
    }
    let routes = ["4000", "6000", "6100"]
        .into_iter()
        .map(|code| (account_vid(book_id, code), account_vid(book_id, "3000")))
        .collect();
    let description = fixture
        .book
        .seal_text("Reviewed nominal-to-equity closing map")
        .unwrap();
    fixture
        .book
        .set_closing_routes(
            fa::ClosingRoutesRequest {
                principal: PRINCIPAL,
                effective_from: day(2026, 1, 1),
                routes,
                idempotency_key: b"functional-statement-close-map".to_vec(),
                description,
            },
            &Capability::embedded(PRINCIPAL, &["read", "schema_change"]).unwrap(),
        )
        .unwrap()
        .unwrap();
    fixture.transfer(
        day(2026, 12, 30),
        b"functional-sale",
        usd,
        ("1000", "4000"),
        10_000,
    );
    let expense = fixture
        .transfer(
            day(2026, 12, 30),
            b"functional-expense",
            usd,
            ("6000", "1000"),
            2_000,
        )
        .entry_ref();
    let income_selection = StatementSelection {
        definition: StatementDefinition::embedded("income-statement").unwrap(),
        periods: vec![december.into(), close_period.into()],
        comparative: vec![december.into()],
    };
    let balance_selection = StatementSelection {
        definition: StatementDefinition::embedded("balance-sheet").unwrap(),
        periods: vec![close_period.into()],
        comparative: Vec::new(),
    };
    let before = fixture
        .book
        .functional_statement(PRINCIPAL, &read, income_selection.clone(), None)
        .unwrap()
        .unwrap();
    assert_eq!(amounts(&before, "net_income", usd), &[8_000, 8_000]);

    // Publish the kernel's intrinsic YearEndClose, rather than substituting
    // another entry class or planting precomputed journal rows.
    let workpaper = Document {
        book_id,
        kind: fa_registry::evidence_policy::EvidencePolicy::embedded()
            .unwrap()
            .kind_by_name("Workpaper")
            .unwrap()
            .tag,
        mime: "text/plain".into(),
        grade: 3,
        retrieved_by: PRINCIPAL,
        bytes: b"Reviewed year-end nominal balances and closing routes".to_vec(),
    };
    fixture.book.add_document(&workpaper).unwrap().unwrap();
    let prepared = fixture
        .book
        .prepare_year_end_close(
            &fa::YearEndCloseRequest {
                fiscal_year: 2026,
                closing_period: close_period.into(),
            },
            &close,
        )
        .unwrap()
        .unwrap();
    let mut template = fixture.proposal(
        date,
        b"functional-real-close",
        EntryClass::CLOSING,
        Vec::new(),
    );
    template.effective_period = Some(fa_model::PeriodRef {
        calendar: fixture.book.context().calendar.id.clone(),
        code: close_period.into(),
    });
    template.evidence = vec![workpaper.evidence_ref(1)];
    let closing = fixture
        .book
        .post(PostRequest {
            proposal: prepared.proposal(template).unwrap(),
            approvals: Vec::new(),
            plan_certificate: None,
            capability: close,
        })
        .unwrap()
        .unwrap()
        .entry_ref();
    let (original, _) = fixture
        .book
        .read_entry(&read, closing.vid)
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(original.proposal.class, EntryClass::CLOSING);
    assert!(!original.proposal.extensions.is_empty());
    let certified = fixture
        .book
        .certify_functional_statement(PRINCIPAL, &read, income_selection.clone(), None)
        .unwrap()
        .unwrap();
    assert_eq!(
        amounts(&certified.statement, "net_income", usd),
        &[8_000, 8_000]
    );
    let after_close = fixture
        .book
        .functional_statement(PRINCIPAL, &read, balance_selection.clone(), None)
        .unwrap()
        .unwrap();
    assert_eq!(amounts(&after_close, "equity", usd), &[8_000]);
    assert_eq!(amounts(&after_close, "unclosed_earnings", usd), &[0]);

    // Closing itself is not a reversible class. Reverse and restore an
    // underlying source in its lawful Normal period, retaining the genuine
    // Closing transfer while new unclosed earnings remain visible.
    let mut target = expense;
    for (key, income_total, unclosed) in [
        (b"undo-functional-source".as_slice(), 10_000, 2_000),
        (b"restore-functional-source".as_slice(), 8_000, 0),
    ] {
        let (source, _) = fixture
            .book
            .read_entry(&read, target.vid)
            .unwrap()
            .unwrap()
            .unwrap();
        let mut legs = source.proposal.legs.clone();
        for leg in &mut legs {
            leg.side = if leg.side == Side::Debit {
                Side::Credit
            } else {
                Side::Debit
            };
            leg.settles.clear();
        }
        let mut reversal = fixture.proposal(
            source.proposal.effective_date,
            key,
            EntryClass::REVERSAL,
            legs,
        );
        reversal.effective_period = source.proposal.effective_period.clone();
        reversal.supersession = vec![fa_model::Supersession {
            target,
            kind: fa_model::SupersessionKind::Reverses,
            reason_code: 1,
        }];
        target = fixture.commit(reversal).entry_ref();
        let income = fixture
            .book
            .functional_statement(PRINCIPAL, &read, income_selection.clone(), None)
            .unwrap()
            .unwrap();
        assert_eq!(
            amounts(&income, "net_income", usd),
            &[income_total, income_total]
        );
        let stock = fixture
            .book
            .functional_statement(PRINCIPAL, &read, balance_selection.clone(), None)
            .unwrap()
            .unwrap();
        assert_eq!(amounts(&stock, "equity", usd), &[8_000]);
        assert_eq!(amounts(&stock, "unclosed_earnings", usd), &[unclosed]);
        assert_eq!(amounts(&stock, "total_equity", usd), &[income_total]);
        assert_eq!(amounts(&stock, "balance_check", usd), &[0]);
        assert!(matches!(
            fixture
                .book
                .certificate_status(&read, &certified.certificate)
                .unwrap()
                .unwrap(),
            CertificateStatus::SupersededBy { later_entries, .. } if later_entries.contains(&target.vid)
        ));
        assert_eq!(
            fixture
                .book
                .replay_report(&read, &certified.certificate)
                .unwrap()
                .unwrap(),
            ReportOutput::FunctionalStatement(Box::new(certified.statement.clone()))
        );
    }

    // A Closing-kind period can contain ordinary operating adjustments.
    // Excluding the entire period would incorrectly erase this expense.
    let mut adjustment = fixture.proposal(
        date,
        b"ordinary-closing-period-expense",
        EntryClass::ADJUSTING,
        fixture.legs(usd, ("6000", "1000"), 500),
    );
    adjustment.effective_period = Some(fa_model::PeriodRef {
        calendar: fixture.book.context().calendar.id.clone(),
        code: close_period.into(),
    });
    let adjustment = fixture.commit(adjustment).entry_ref();
    let income = fixture
        .book
        .functional_statement(PRINCIPAL, &read, income_selection, None)
        .unwrap()
        .unwrap();
    assert_eq!(amounts(&income, "net_income", usd), &[7_500, 8_000]);
    let stock = fixture
        .book
        .functional_statement(PRINCIPAL, &read, balance_selection, None)
        .unwrap()
        .unwrap();
    assert_eq!(amounts(&stock, "assets", usd), &[7_500]);
    assert_eq!(amounts(&stock, "total_equity", usd), &[7_500]);
    assert_eq!(amounts(&stock, "balance_check", usd), &[0]);
    assert!(
        matches!(fixture.book.certificate_status(&read, &certified.certificate).unwrap().unwrap(),
        CertificateStatus::SupersededBy { later_entries, .. } if later_entries.contains(&adjustment.vid))
    );
    assert_eq!(
        fixture
            .book
            .replay_report(&read, &certified.certificate)
            .unwrap()
            .unwrap(),
        ReportOutput::FunctionalStatement(Box::new(certified.statement))
    );
}

#[test]
fn xbrl_activity_omits_foreign_pending_only_rows_and_requires_read_authority() {
    let mut fixture = Fixture::new(0xe8);
    let through = day(2026, 3, 31);
    fixture.transfer(
        day(2026, 3, 15),
        b"xbrl-posted-sale",
        fixture.usd,
        ("1000", "4000"),
        10_000,
    );
    let mut pending = fixture.proposal(
        day(2026, 3, 15),
        b"xbrl-pending-jpy",
        EntryClass::PENDING,
        fixture.legs(fixture.jpy, ("6000", "1000"), 7_000),
    );
    pending.pending = Some(Pending {
        timeout_ns: None,
        resolution_of: None,
        disposition: None,
    });
    fixture.commit(pending);
    let at = book_head(&fixture.book);
    let reader = Capability::embedded(PRINCIPAL, &["read"]).unwrap();
    let inputs = fixture
        .book
        .xbrl_report_inputs(through, Some(at), &reader)
        .unwrap()
        .unwrap();
    assert_eq!(inputs.known_at_seq, at.0);
    assert_eq!(
        inputs.income_balances,
        std::collections::BTreeMap::from([(("4000".into(), "USD".into()), -10_000),])
    );
    let read_cap = fa_policy::Capability::embedded(VId(1), &["read"]).unwrap();
    let journal = fixture
        .book
        .format_journal(&read_cap, through, Some(at))
        .unwrap()
        .unwrap();
    assert!(
        journal
            .entries
            .iter()
            .flat_map(|entry| &entry.legs)
            .all(|leg| leg.unit_code == "USD")
    );
    let xml =
        fa_formats::xbrl::write_format_journal_xbrl_xml_with_activity(&journal, &inputs).unwrap();
    let instance = fa_formats::xbrl::read_xbrl_instance_xml(&xml).unwrap();
    assert!(instance.facts.iter().all(|fact| fact.unit_code == "USD"));
    assert_eq!(
        instance
            .facts
            .iter()
            .find(|fact| fact.concept == "us-gaap:ProfitLoss")
            .unwrap()
            .mantissa,
        10_000
    );
    let denied = Capability::embedded(PRINCIPAL, &["post"]).unwrap();
    let refusal = fixture
        .book
        .xbrl_report_inputs(through, Some(at), &denied)
        .unwrap()
        .unwrap_err();
    assert_eq!(refusal.code, fa_journal::refusal::code::CAPABILITY);
}

#[test]
fn statement_and_trial_balance_certificates_across_add_unit_and_version_unit() {
    let mut fixture = Fixture::new(0x99);
    let usd = fixture.usd;
    fixture.transfer(day(2026, 1, 10), b"capital", usd, ("1000", "3000"), 1_000);
    fixture.transfer(day(2026, 1, 15), b"sale", usd, ("1000", "4000"), 300);
    // The unit versioned below already has a posting in its old precision.
    let eur_v0 = fixture.euro_sale(day(2026, 1, 20), b"eur-v0-sale");
    let before = book_head(&fixture.book);
    let read_cap = Capability::embedded(PRINCIPAL, &["read"]).unwrap();
    let produce_cap = Capability::embedded(PRINCIPAL, &["read", "produce"]).unwrap();
    let reconcile_cap = Capability::embedded(PRINCIPAL, &["read", "reconcile"]).unwrap();
    let witness_cap = Capability::embedded(PRINCIPAL, &["read", "produce", "witness"]).unwrap();
    let schema_cap = Capability::embedded(PRINCIPAL, &["read", "schema_change"]).unwrap();

    let bs_sel = selection("balance-sheet", FEBRUARY, JANUARY);
    let is_sel = selection("income-statement", FEBRUARY, JANUARY);
    let bs_cert = fixture
        .book
        .certify_statement(&read_cap, bs_sel.clone(), Some(before))
        .unwrap()
        .unwrap();
    let is_cert = fixture
        .book
        .certify_statement(&read_cap, is_sel.clone(), Some(before))
        .unwrap()
        .unwrap();
    let func_bs_cert = fixture
        .book
        .certify_functional_statement(PRINCIPAL, &produce_cap, bs_sel.clone(), Some(before))
        .unwrap()
        .unwrap();
    let tb_sel = fa::TrialBalanceSelection::AsOf(day(2026, 2, 28));
    let tb_cert = fixture
        .book
        .certify_report(&read_cap, tb_sel.into(), Some(before))
        .unwrap()
        .unwrap();

    assert_eq!(
        amounts(&bs_cert.statement, "assets", eur_v0),
        [5_000, 5_000]
    );
    assert_eq!(
        amounts(&func_bs_cert.statement, "assets", usd),
        [6_800, 6_800]
    );

    let bs_bytes_before = bs_cert.certificate.canonical_bytes().unwrap();
    let tb_bytes_before = tb_cert.certificate.canonical_bytes().unwrap();
    // Retain both a TrialBalance certificate and a native Statement certificate
    // before unit evolution so registry_epoch::stage runs on the pre-evolution
    // 17-unit table.
    let saved_bs_ref = fixture
        .book
        .retain_certificate(PRINCIPAL, &produce_cap, &bs_cert.certificate)
        .unwrap()
        .unwrap();
    let saved_tb_ref = fixture
        .book
        .retain_certificate(PRINCIPAL, &produce_cap, &tb_cert.certificate)
        .unwrap()
        .unwrap();
    let parent_before = fixture
        .book
        .replay_parent_trial_balance(&reconcile_cap, &tb_cert.certificate)
        .unwrap()
        .unwrap();
    let units_before_len = fixture.book.context().units.len();

    let added = fixture
        .book
        .add_unit(
            &fa::AddUnitRequest {
                code: "XAU".into(),
                scale: 6,
                kind: fa_money::UnitKind::Commodity,
                rounding_default: fa_money::RoundingLaw::HalfEven,
            },
            PRINCIPAL,
            b"stmt-cert-add-xau",
            None,
            &schema_cap,
        )
        .unwrap()
        .unwrap();
    assert!(!added.already_recorded);

    let versioned = fixture
        .book
        .version_unit(
            &fa::VersionUnitRequest {
                code: "EUR".into(),
                new_scale: 4,
                effective_from: day(2026, 4, 1),
                rounding_default: None,
                law: fa::ScaleConversionLaw::ExactPowerOfTen,
            },
            PRINCIPAL,
            b"stmt-cert-version-eur",
            None,
            &schema_cap,
        )
        .unwrap()
        .unwrap();
    assert!(!versioned.already_recorded);
    assert_eq!(fixture.book.context().units.len(), units_before_len + 2);

    // Retaining a pre-evolution certificate *after* add_unit + version_unit must
    // also stage its registry epoch against the historical unit table.
    let saved_is_after_ref = fixture
        .book
        .retain_certificate(PRINCIPAL, &produce_cap, &is_cert.certificate)
        .unwrap()
        .unwrap();
    assert_eq!(saved_is_after_ref.digest, is_cert.certificate.digest);

    // Read both pre-evolution saved certificates back: bytes and replay match
    // byte-for-byte after unit evolution.
    let loaded_bs = fixture
        .book
        .read_certificate(&read_cap, &saved_bs_ref.digest)
        .unwrap()
        .unwrap();
    assert_eq!(loaded_bs.canonical_bytes().unwrap(), bs_bytes_before);
    assert_eq!(replay(&fixture.book, &loaded_bs), bs_cert.statement);

    let loaded_tb = fixture
        .book
        .read_certificate(&read_cap, &saved_tb_ref.digest)
        .unwrap()
        .unwrap();
    assert_eq!(loaded_tb.canonical_bytes().unwrap(), tb_bytes_before);
    assert_eq!(
        fixture
            .book
            .replay_report(&read_cap, &loaded_tb)
            .unwrap()
            .unwrap(),
        tb_cert.report
    );
    assert_eq!(
        replay(&fixture.book, &is_cert.certificate),
        is_cert.statement
    );
    assert_eq!(
        fixture
            .book
            .replay_report(&read_cap, &func_bs_cert.certificate)
            .unwrap()
            .unwrap()
            .canonical_bytes()
            .unwrap(),
        func_bs_cert.certificate.output
    );

    // Direct historical statement reads and re-certification at `before` must
    // preserve the exact pre-evolution unit table (no leaked XAU or EUR@v1).
    assert_eq!(
        fixture
            .book
            .statement(&read_cap, bs_sel.clone(), Some(before))
            .unwrap()
            .unwrap(),
        bs_cert.statement
    );
    assert_eq!(
        fixture
            .book
            .certify_statement(&read_cap, bs_sel, Some(before))
            .unwrap()
            .unwrap()
            .certificate,
        loaded_bs
    );

    // Parent stock digest must stay invariant across later unit evolution. It
    // commits to every unit definition, so equality also proves that the
    // replay used the historical unit table at `known_at`, not HEAD's.
    let parent_after = fixture
        .book
        .replay_parent_trial_balance(&reconcile_cap, &loaded_tb)
        .unwrap()
        .unwrap();
    assert_eq!(parent_after.source_digest(), parent_before.source_digest());

    // Export an offline bundle for the pre-evolution saved statement under a
    // post-evolution checkpoint and verify it independently with fa-verify.
    fixture
        .book
        .checkpoint(PRINCIPAL, &witness_cap)
        .unwrap()
        .unwrap();
    let produced = fixture
        .book
        .produce_report_bundle(PRINCIPAL, &witness_cap, None, &loaded_bs)
        .unwrap()
        .unwrap()
        .unwrap();
    let verified = fa_verify::report::verify_report_expected(
        &produced.bundle.bytes,
        &[fixture.book.checkpoint_public_key()],
        None,
        Some(&produced.receipt),
        Some(&loaded_bs.digest),
    )
    .unwrap();
    assert_eq!(verified.output, bs_cert.certificate.output);
    assert_eq!(verified.known_at, before.0);

    // Status at HEAD: native statements emit zero-valued lines for every
    // registered book unit, so add_unit + version_unit supersede them (matching
    // install_chart); TrialBalance and FunctionalStatement remain Current.
    let head = book_head(&fixture.book);
    for (name, cert) in [
        ("balance-sheet", &loaded_bs),
        ("income-statement", &is_cert.certificate),
    ] {
        let status = fixture
            .book
            .certificate_status(&read_cap, cert)
            .unwrap()
            .unwrap();
        assert_eq!(
            status,
            CertificateStatus::SupersededBy {
                checked_at: head,
                later_entries: vec![added.control_entry, versioned.control_entry],
                cases: Vec::new(),
            },
            "{name}: expected SupersededBy([add_unit, version_unit])"
        );
    }
    for (name, cert) in [
        ("trial-balance", &loaded_tb),
        ("functional-balance-sheet", &func_bs_cert.certificate),
    ] {
        let status = fixture
            .book
            .certificate_status(&read_cap, cert)
            .unwrap()
            .unwrap();
        assert_eq!(
            status,
            CertificateStatus::Current { checked_at: head },
            "{name}: expected Current after add_unit + version_unit"
        );
    }
}

#[test]
fn post_evolution_trial_balance_and_statement_bundles_verify_offline_with_fa_verify() {
    let mut fixture = Fixture::new(0x9a);
    let usd = fixture.usd;
    fixture.transfer(day(2026, 1, 10), b"capital", usd, ("1000", "3000"), 1_000);
    fixture.transfer(day(2026, 2, 15), b"sale-v0", usd, ("1000", "4000"), 300);
    let eur_v0 = fixture.euro_sale(day(2026, 2, 16), b"eur-v0-sale");

    let read_cap = Capability::embedded(PRINCIPAL, &["read"]).unwrap();
    let produce_cap = Capability::embedded(PRINCIPAL, &["read", "produce"]).unwrap();
    let witness_cap = Capability::embedded(PRINCIPAL, &["read", "produce", "witness"]).unwrap();
    let schema_cap = Capability::embedded(PRINCIPAL, &["read", "schema_change"]).unwrap();

    let units_before = fixture.book.context().units.len();

    // Add a new currency (NZD), a custom single-sided unit (PTS), and a
    // precision version of EUR (scale 2 -> 4 effective 2026-03-01).
    let nzd = fixture
        .book
        .add_unit(
            &fa::AddUnitRequest {
                code: "NZD".into(),
                scale: 2,
                kind: fa_money::UnitKind::Currency { iso4217: 554 },
                rounding_default: fa_money::RoundingLaw::HalfEven,
            },
            PRINCIPAL,
            b"post-ev-add-nzd",
            None,
            &schema_cap,
        )
        .unwrap()
        .unwrap();
    let pts = fixture
        .book
        .add_unit(
            &fa::AddUnitRequest {
                code: "PTS".into(),
                scale: 2,
                kind: fa_money::UnitKind::Custom,
                rounding_default: fa_money::RoundingLaw::HalfEven,
            },
            PRINCIPAL,
            b"post-ev-add-pts",
            None,
            &schema_cap,
        )
        .unwrap()
        .unwrap();
    let eur_v1 = fixture
        .book
        .version_unit(
            &fa::VersionUnitRequest {
                code: "EUR".into(),
                new_scale: 4,
                effective_from: day(2026, 3, 1),
                rounding_default: None,
                law: fa::ScaleConversionLaw::ExactPowerOfTen,
            },
            PRINCIPAL,
            b"post-ev-ver-eur",
            None,
            &schema_cap,
        )
        .unwrap()
        .unwrap();
    assert_eq!(fixture.book.context().units.len(), units_before + 3);

    // Certify and retain a post-evolution functional statement BEFORE posting
    // foreign-currency entries so its 6-registry closure commits to the evolved
    // unit table (including currency NZD, custom PTS, and EUR@v1).
    let func_sel = selection("balance-sheet", FEBRUARY, JANUARY);
    let func_after = fixture
        .book
        .certify_functional_statement(PRINCIPAL, &produce_cap, func_sel, None)
        .unwrap()
        .unwrap();
    let saved_func = fixture
        .book
        .retain_certificate(PRINCIPAL, &produce_cap, &func_after.certificate)
        .unwrap()
        .unwrap();
    assert_eq!(saved_func.digest, func_after.certificate.digest);
    assert_eq!(
        amounts(&func_after.statement, "assets", usd),
        [6_800, 1_000]
    );

    // Post entries in both NZD (added currency) and EUR@v1 (post-cutover scale 4).
    fixture.transfer(
        day(2026, 3, 5),
        b"nzd-sale",
        nzd.spec.definition.id,
        ("1000", "4000"),
        25_000,
    );
    fixture.transfer(
        day(2026, 3, 10),
        b"eur-v1-sale",
        eur_v1.spec.definition.id,
        ("1000", "4000"),
        501_234,
    );

    let after = book_head(&fixture.book);
    let tb_after = fixture
        .book
        .certify_report(
            &read_cap,
            fa::TrialBalanceSelection::AsOf(day(2026, 3, 31)).into(),
            Some(after),
        )
        .unwrap()
        .unwrap();
    let bs_sel = selection("balance-sheet", MARCH, FEBRUARY);
    let bs_after = fixture
        .book
        .certify_statement(&read_cap, bs_sel, Some(after))
        .unwrap()
        .unwrap();

    // Retain both post-evolution certificates so RegistryEpoch archives the
    // rendered evolved units TOML, then verify reload + replay byte-for-byte.
    let saved_tb = fixture
        .book
        .retain_certificate(PRINCIPAL, &produce_cap, &tb_after.certificate)
        .unwrap()
        .unwrap();
    let saved_bs = fixture
        .book
        .retain_certificate(PRINCIPAL, &produce_cap, &bs_after.certificate)
        .unwrap()
        .unwrap();
    assert_eq!(
        fixture
            .book
            .read_certificate(&read_cap, &saved_tb.digest)
            .unwrap()
            .unwrap(),
        tb_after.certificate
    );
    assert_eq!(
        fixture
            .book
            .read_certificate(&read_cap, &saved_bs.digest)
            .unwrap()
            .unwrap(),
        bs_after.certificate
    );
    assert_eq!(
        replay(&fixture.book, &bs_after.certificate),
        bs_after.statement
    );

    // Checkpoint and export offline bundles for all three post-evolution
    // reports, then verify every one independently with standalone fa-verify.
    fixture
        .book
        .checkpoint(PRINCIPAL, &witness_cap)
        .unwrap()
        .unwrap();
    let pk = [fixture.book.checkpoint_public_key()];

    let tb_bundle = fixture
        .book
        .produce_report_bundle(PRINCIPAL, &witness_cap, None, &tb_after.certificate)
        .unwrap()
        .unwrap()
        .unwrap();
    let verified_tb = fa_verify::report::verify_report_expected(
        &tb_bundle.bundle.bytes,
        &pk,
        None,
        Some(&tb_bundle.receipt),
        Some(&tb_after.certificate.digest),
    )
    .unwrap();
    assert_eq!(verified_tb.output, tb_after.certificate.output);
    assert!(verified_tb.rows.iter().any(|r| r.unit == usd.0));
    assert!(
        verified_tb
            .rows
            .iter()
            .any(|r| r.unit == nzd.spec.definition.id.0 && r.debits == 25_000)
    );
    assert!(
        verified_tb
            .rows
            .iter()
            .any(|r| r.unit == eur_v1.spec.definition.id.0 && r.debits == 501_234)
    );
    // The euro sale from before the cutover keeps its own two-decimal row.
    assert!(
        verified_tb
            .rows
            .iter()
            .any(|r| r.unit == eur_v0.0 && r.debits == 5_000)
    );

    let bs_bundle = fixture
        .book
        .produce_report_bundle(PRINCIPAL, &witness_cap, None, &bs_after.certificate)
        .unwrap()
        .unwrap()
        .unwrap();
    let verified_bs = fa_verify::report::verify_report_expected(
        &bs_bundle.bundle.bytes,
        &pk,
        None,
        Some(&bs_bundle.receipt),
        Some(&bs_after.certificate.digest),
    )
    .unwrap();
    assert_eq!(verified_bs.output, bs_after.certificate.output);
    assert_eq!(verified_bs.unit_universe_source, "authenticated-registry");
    let stmt = verified_bs.statement.as_ref().unwrap();
    assert_eq!(stmt.units.len(), units_before + 3);
    assert!(stmt.units.contains(&nzd.spec.definition.id.0));
    assert!(stmt.units.contains(&pts.spec.definition.id.0));
    assert!(stmt.units.contains(&eur_v1.spec.definition.id.0));

    let func_bundle = fixture
        .book
        .produce_report_bundle(PRINCIPAL, &witness_cap, None, &func_after.certificate)
        .unwrap()
        .unwrap()
        .unwrap();
    let verified_func = fa_verify::report::verify_report_expected(
        &func_bundle.bundle.bytes,
        &pk,
        None,
        Some(&func_bundle.receipt),
        Some(&func_after.certificate.digest),
    )
    .unwrap();
    assert_eq!(verified_func.output, func_after.certificate.output);

    // Planted negative: tampering one byte in the post-evolution statement
    // bundle must fail offline verification.
    let mut tampered = bs_bundle.bundle.bytes.clone();
    let mid = tampered.len() / 2;
    tampered[mid] ^= 0x01;
    assert!(
        fa_verify::report::verify_report_expected(
            &tampered,
            &pk,
            None,
            Some(&bs_bundle.receipt),
            Some(&bs_after.certificate.digest),
        )
        .is_err()
    );
}

/// fa-r8zg.26 (#55488 / #55495): a book that records a dual-controlled
/// `AccountLimitChange` control (SchemaChange kind 33) replays prior statement
/// certificates (`crates/fa/src/certificate.rs`) and produces an offline
/// statement bundle verified by `fa-verify` (`crates/fa-verify/src/report/metadata.rs`).
#[test]
fn account_limit_change_kind_33_replays_prior_statement_and_verifies_offline_bundle() {
    use fa_journal::limit::{
        AccountLimitChangeRequest, AccountLimitChangeSpec, BalanceLimit, LimitScope,
        limit_change_digest, limit_change_proposal, record_account_limit_change,
    };

    let seed = 0x79;
    let suffix = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let directory = std::env::temp_dir().join(format!(
        "fa-account-limit-kind33-{}-{suffix}",
        std::process::id()
    ));
    std::fs::create_dir(&directory).unwrap();

    let units = UnitRegistry::embedded().unwrap();
    let usd = units.lookup("USD").unwrap();
    let book_id = Id128([seed; 16]);
    let spec = BookSpec {
        book_id,
        name: "Account Limit Kind 33 E2E".into(),
        base_unit: usd,
        calendar: FiscalCalendar::monthly("statement-calendar", 1, 1).unwrap(),
        time_zone_policy: None,
        entities: Vec::new(),
        opening_date: None,
    };
    let mut book = Book::create_dir(
        &directory,
        BookKeys::for_development(seed),
        spec,
        Entropy::deterministic(u64::from(seed)),
    )
    .unwrap();
    let mut cash_spec = account("1000", "Cash", AccountType::ASSET);
    cash_spec.unit_policy = UnitPolicy::Single(usd);
    let chart = [
        cash_spec,
        account("2000", "Borrowings", AccountType::LIABILITY),
        account("3000", "Capital", AccountType::EQUITY),
        account("4000", "Revenue", AccountType::REVENUE),
        account("6000", "Operating expense", AccountType::EXPENSE),
    ];
    let schema_cap = Capability::embedded(PRINCIPAL, &["schema_change"]).unwrap();
    book.install_chart(
        &chart,
        PRINCIPAL,
        day(2025, 12, 1),
        b"limit-k33-chart",
        &schema_cap,
    )
    .unwrap()
    .unwrap();
    book.create_periods(2025, PRINCIPAL, &schema_cap)
        .unwrap()
        .unwrap();
    book.create_periods(2026, PRINCIPAL, &schema_cap)
        .unwrap()
        .unwrap();
    let close_cap = Capability::embedded(PRINCIPAL, &["close"]).unwrap();
    for period in [DECEMBER, JANUARY, FEBRUARY] {
        book.transition_period(
            period,
            PeriodTransition::Open,
            PRINCIPAL,
            1,
            period.as_bytes(),
            &close_cap,
        )
        .unwrap()
        .unwrap();
    }
    let source = Document {
        book_id,
        kind: 1,
        mime: "text/plain".into(),
        grade: 3,
        retrieved_by: PRINCIPAL,
        bytes: b"Invoice supporting cash balance before limit change".to_vec(),
    };
    book.add_document(&source).unwrap().unwrap();
    let ev = source.evidence_ref(1);

    let legs = vec![
        LegPayload::simple(
            Side::Debit,
            account_vid(book_id, "1000"),
            Amount::new(usd, 10_000),
        ),
        LegPayload::simple(
            Side::Credit,
            account_vid(book_id, "4000"),
            Amount::new(usd, 10_000),
        ),
    ];
    let prop = EntryPayload {
        schema_minor: 0,
        book_id,
        branch_id: Id128::TRUNK,
        class: EntryClass::ORIGINAL,
        effective_date: day(2026, 1, 15),
        document_date: None,
        description: book.seal_text("Jan revenue").unwrap(),
        effective_period: None,
        unit_totals: EntryPayload::fold_unit_totals(&legs).unwrap(),
        legs,
        control: None,
        base_totals: None,
        idempotency_key: b"k33-jan-rev".to_vec(),
        origin: EntryOrigin::Intent {
            intent_oid: Oid([0x79; 32]),
            intent_kind: 1,
        },
        principal_ref: PRINCIPAL,
        session_ref: None,
        evidence: vec![ev],
        supersession: Vec::new(),
        pending: None,
        external_ids: Vec::new(),
        extensions: Vec::new(),
        tags: Vec::new(),
    };
    let post_cap = Capability::embedded(PRINCIPAL, &["post"]).unwrap();
    book.post(PostRequest {
        proposal: prop,
        approvals: Vec::new(),
        capability: post_cap,
        plan_certificate: None,
    })
    .unwrap()
    .unwrap();

    // 1. Certify balance sheet BEFORE the AccountLimitChange (kind 33).
    let read_cap = Capability::embedded(PRINCIPAL, &["read"]).unwrap();
    let bs_before = book
        .certify_statement(
            &read_cap,
            selection("balance-sheet", FEBRUARY, JANUARY),
            None,
        )
        .unwrap()
        .unwrap();
    let book_ctx = book.context().clone();
    let lim_spec = AccountLimitChangeSpec {
        account: account_vid(book_id, "1000"),
        old_limit: None,
        new_limit: Some(BalanceLimit {
            lower: Some(0),
            upper: Some(50_000),
            scope: LimitScope::Lifetime,
        }),
        effective_from_period: None,
        allow_existing_breach: false,
        reason: "Attach $500 cash cap under dual control".into(),
    };
    let desc = fa_model::Erasable::seal(
        &"Attach $500 cash cap".to_string(),
        None,
        &book_ctx.seal_key,
        [0x7a; 32],
        [0x7a; 24],
    );
    let lim_prop = limit_change_proposal(
        &book_ctx,
        &lim_spec,
        PRINCIPAL,
        b"k33-limit-change",
        vec![ev],
        desc.clone(),
    )
    .unwrap();
    let lim_digest = limit_change_digest(&lim_prop).unwrap();
    let approver_cap = Capability::embedded(VId(2), &["approve"]).unwrap();
    let appr = book
        .approve_with_key(approver_cap, lim_digest)
        .unwrap()
        .unwrap()
        .approval();
    drop(book);

    // 2. Commit a dual-controlled AccountLimitChange (SchemaChange kind 33) directly
    //    into the same book store.
    {
        let runtime = asupersync::runtime::RuntimeBuilder::new().build().unwrap();
        let root = runtime.request_cx_with_budget(asupersync::Budget::INFINITE);
        let ctx = fgdb_types::context::PurposeContexts::narrow_runtime_root(&root);
        let db_keys = fgdb::DatabaseKeys::new(
            [seed; 32],
            fgdb_types::ids::DatabaseSecurityNamespaceId([seed.wrapping_add(1); 32]),
            [seed.wrapping_add(2); 32],
        );
        let mut db = runtime
            .block_on(fgdb::Database::open_with_vfs(
                &ctx.commit(),
                asupersync::fs::UnixVfs::new(),
                directory.join("store"),
                db_keys,
            ))
            .unwrap();
        let author_cap =
            Capability::embedded(PRINCIPAL, &["read", "post", "schema_change"]).unwrap();
        runtime
            .block_on(record_account_limit_change(
                &mut db,
                &ctx,
                &book_ctx,
                AccountLimitChangeRequest {
                    spec: lim_spec,
                    principal: PRINCIPAL,
                    key: b"k33-limit-change",
                    description: desc,
                    evidence: vec![ev],
                    approvals: vec![appr],
                    capability: author_cap,
                },
            ))
            .unwrap()
            .unwrap();
    }

    // 3. Reopen Book: replay `bs_before` (proves `certificate.rs` recognizes kind 33),
    //    certify `bs_after`, checkpoint, produce its `.fab` bundle, and verify offline
    //    with `fa-verify` (proves `metadata.rs` recognizes kind 33)!
    let mut reopened = Book::open_dir(
        &directory,
        BookKeys::for_development(seed),
        Entropy::deterministic(u64::from(seed)),
    )
    .unwrap();
    assert_eq!(
        replay(&reopened, &bs_before.certificate),
        bs_before.statement
    );

    let bs_after = reopened
        .certify_statement(
            &read_cap,
            selection("balance-sheet", FEBRUARY, JANUARY),
            None,
        )
        .unwrap()
        .unwrap();
    assert_eq!(replay(&reopened, &bs_after.certificate), bs_after.statement);

    let witness_cap = Capability::embedded(PRINCIPAL, &["read", "produce", "witness"]).unwrap();
    reopened
        .checkpoint(PRINCIPAL, &witness_cap)
        .unwrap()
        .unwrap();
    let pk = [reopened.checkpoint_public_key()];
    let bs_bundle = reopened
        .produce_report_bundle(PRINCIPAL, &witness_cap, None, &bs_after.certificate)
        .unwrap()
        .unwrap()
        .unwrap();
    let verified = fa_verify::report::verify_report_expected(
        &bs_bundle.bundle.bytes,
        &pk,
        None,
        Some(&bs_bundle.receipt),
        Some(&bs_after.certificate.digest),
    )
    .expect("offline fa-verify must verify statement bundle containing AccountLimitChange kind 33");
    assert_eq!(verified.output, bs_after.certificate.output);
}
