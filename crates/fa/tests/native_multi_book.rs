//! Native books, independent recorded frontiers and explicit mapped charts.
#![forbid(unsafe_code)]

use fa::consolidation::native_multi_book::{
    NativeConsolidationMember, NativeConsolidationSource, NativeMultiBookConsolidation,
};
use fa::{Book, BookKeys, Entropy};
use fa_journal::{AccountSpec, BookSpec, PostRequest, UnitPolicy};
use fa_model::{
    AccountType, EntryClass, EntryOrigin, EntryPayload, EvidenceRef, Id128, LEGAL_ENTITY_DIMENSION,
    LegPayload, OwnershipPct, RelationshipKind, RelationshipSpec, account_vid, entity_value_vid,
    legal_entity_vid,
};
use fa_money::{Amount, Side, UnitId, UnitRegistry};
use fa_policy::Capability;
use fa_statements::Statement;
use fa_time::{DateDay, FiscalCalendar, PeriodTransition};
use fgdb_types::{CommitSeq, VId};

const PRINCIPAL: VId = VId(0x7654);
const PERIOD: &str = "FY2026-P01";

fn day(month: u8, day: u8) -> DateDay {
    DateDay::from_ymd(2026, month, day).unwrap()
}

fn capability(operations: &[&str]) -> Capability {
    Capability::embedded(PRINCIPAL, operations).unwrap()
}

struct Ledger {
    book: Book,
    unit: UnitId,
    evidence: EvidenceRef,
}

impl Ledger {
    fn new(seed: u8, currency: &str, entities: &[&str], chart: &[(&str, AccountType)]) -> Self {
        let unit = UnitRegistry::embedded().unwrap().lookup(currency).unwrap();
        let book_id = Id128([seed; 16]);
        let spec = BookSpec {
            book_id,
            name: format!("native consolidation fixture {seed}"),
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
                name: format!("{code} in book {seed}"),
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
        let schema = capability(&["read", "schema_change"]);
        book.install_chart(&accounts, PRINCIPAL, day(1, 1), b"chart", &schema)
            .unwrap()
            .unwrap();
        book.create_periods(2026, PRINCIPAL, &schema)
            .unwrap()
            .unwrap();
        for period in [PERIOD, "FY2026-P02"] {
            book.transition_period(
                period,
                PeriodTransition::Open,
                PRINCIPAL,
                1,
                format!("open-{period}").as_bytes(),
                &capability(&["close"]),
            )
            .unwrap()
            .unwrap();
        }
        let uploaded = book
            .upload_document(
                &capability(&["read", "post"]),
                fa_journal::UploadRequest {
                    kind: 21,
                    mime: "text/plain".into(),
                    bytes: b"fixture capital subscription and operating source".to_vec(),
                    asserted_grade: None,
                },
            )
            .unwrap()
            .unwrap();
        Self {
            book,
            unit,
            evidence: EvidenceRef {
                document_oid: uploaded.oid,
                doc_commit: uploaded.doc_commit,
                role: 1,
            },
        }
    }

    fn post(&mut self, key: &str, debit: &str, credit: &str, amount: i128, entity: Option<&str>) {
        let book_id = self.book.context().book_id;
        let legs: Vec<_> = [(Side::Debit, debit), (Side::Credit, credit)]
            .into_iter()
            .map(|(side, code)| {
                let mut leg = LegPayload::simple(
                    side,
                    account_vid(book_id, code),
                    Amount::new(self.unit, amount),
                );
                if let Some(entity) = entity {
                    leg.dimension_set =
                        vec![(LEGAL_ENTITY_DIMENSION, entity_value_vid(book_id, entity))];
                }
                leg
            })
            .collect();
        let proposal = EntryPayload {
            schema_minor: fa_model::entry::SCHEMA_MINOR,
            book_id,
            branch_id: Id128::TRUNK,
            class: EntryClass::ORIGINAL,
            effective_date: day(1, 15),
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
                capability: capability(&["read", "post"]),
                plan_certificate: None,
            })
            .unwrap()
            .unwrap();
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
                &capability(&["read", "schema_change"]),
            )
            .unwrap()
            .unwrap();
    }

    fn source(&mut self, period: &str, at: Option<CommitSeq>) -> NativeConsolidationSource {
        self.book
            .consolidation_source(PRINCIPAL, &capability(&["read"]), period, at)
            .unwrap()
            .unwrap()
    }
}

struct Fixture {
    group: Ledger,
    parent: Ledger,
    subsidiary: Ledger,
}

impl Fixture {
    fn new() -> Self {
        let mut group = Ledger::new(
            101,
            "USD",
            &["P", "S"],
            &[
                ("Cash", AccountType::ASSET),
                ("Investment", AccountType::ASSET),
                ("Capital", AccountType::EQUITY),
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
                &capability(&["read", "schema_change"]),
            )
            .unwrap()
            .unwrap();
        let mut parent = Ledger::new(
            102,
            "USD",
            &["ParentLocal"],
            &[
                ("bank", AccountType::ASSET),
                ("shares", AccountType::ASSET),
                ("owners", AccountType::EQUITY),
                ("unused-due-from", AccountType::ASSET),
            ],
        );
        parent.post("capital", "bank", "owners", 2_000_000, None);
        parent.post("investment", "shares", "bank", 800_000, None);
        let mut subsidiary = Ledger::new(
            103,
            "USD",
            &[],
            &[
                ("101", AccountType::ASSET),
                ("301", AccountType::EQUITY),
                ("401", AccountType::REVENUE),
                ("501", AccountType::EXPENSE),
            ],
        );
        subsidiary.post("capital", "101", "301", 1_000_000, None);
        subsidiary.post("sale", "101", "401", 100_000, None);
        subsidiary.post("cost", "501", "101", 20_000, None);
        Self {
            group,
            parent,
            subsidiary,
        }
    }

    fn members(&mut self) -> Vec<NativeConsolidationMember> {
        vec![
            NativeConsolidationMember {
                entity_code: "P".into(),
                source: self.parent.source(PERIOD, None),
                mapping_version: 7,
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
                source: self.subsidiary.source(PERIOD, None),
                mapping_version: 4,
                account_mapping: [
                    ("101", "Cash"),
                    ("301", "Capital"),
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
        members: &[NativeConsolidationMember],
        at: Option<CommitSeq>,
    ) -> NativeMultiBookConsolidation {
        self.group
            .book
            .consolidate_member_books(PRINCIPAL, &capability(&["read"]), PERIOD, at, members)
            .unwrap()
            .unwrap()
    }

    fn refuses(&mut self, members: &[NativeConsolidationMember]) -> String {
        self.group
            .book
            .consolidate_member_books(PRINCIPAL, &capability(&["read"]), PERIOD, None, members)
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
fn native_books_use_local_mappings_and_journaled_ownership_for_exact_nci() {
    let mut fixture = Fixture::new();
    let members = fixture.members();
    let before = [
        fixture.group.book.head().unwrap(),
        fixture.parent.book.head().unwrap(),
        fixture.subsidiary.book.head().unwrap(),
    ];
    let result = fixture.run(&members, None);
    assert_eq!(result.base_unit, fixture.group.unit);
    assert_eq!(value(&result.group.run.balance_sheet, "assets"), 2_280_000);
    assert_eq!(
        value(&result.group.run.balance_sheet, "total_equity"),
        2_280_000
    );
    assert_eq!(
        value(&result.group.run.income_statement, "net_income"),
        64_000
    );
    assert_eq!(
        result.group.run.equity_reconciliations[0].non_controlling_interest_equity,
        216_000
    );
    assert!(
        result
            .group
            .run
            .eliminations
            .iter()
            .all(|entry| entry.is_balanced())
    );
    assert_eq!(result.members.len(), 2);
    assert_ne!(
        result.members[0].snapshot.book_id,
        result.members[1].snapshot.book_id
    );
    assert_ne!(result.run_digest.0, result.group.run_digest);
    assert_eq!(
        before,
        [
            fixture.group.book.head().unwrap(),
            fixture.parent.book.head().unwrap(),
            fixture.subsidiary.book.head().unwrap(),
        ]
    );
    let mut reordered = members.clone();
    reordered.reverse();
    for member in &mut reordered {
        member.account_mapping.reverse();
    }
    assert_eq!(fixture.run(&reordered, None), result);
}

#[test]
fn pinned_member_and_group_prefixes_replay_after_late_source_activity() {
    let mut fixture = Fixture::new();
    let mut members = fixture.members();
    let group_at = fixture.group.book.head().unwrap();
    let source_at = members[1].source.known_at();
    let source_digest = members[1].source.source_digest();
    let original = fixture.run(&members, Some(group_at));
    fixture
        .subsidiary
        .post("late-sale", "101", "401", 25_000, None);
    members[1].source = fixture.subsidiary.source(PERIOD, Some(source_at));
    assert_eq!(members[1].source.source_digest(), source_digest);
    assert_eq!(fixture.run(&members, Some(group_at)), original);
    members[1].source = fixture.subsidiary.source(PERIOD, None);
    let revised = fixture.run(&members, Some(group_at));
    assert_eq!(value(&revised.group.run.balance_sheet, "assets"), 2_305_000);
    assert_eq!(
        value(&revised.group.run.income_statement, "net_income"),
        84_000
    );
    assert_ne!(revised.input_digest, original.input_digest);
    assert_ne!(revised.run_digest, original.run_digest);
    let current = revised.clone();
    members[1].mapping_version = 5;
    let remapped = fixture.run(&members, Some(group_at));
    assert_eq!(remapped.group, current.group);
    assert_ne!(remapped.run_digest, current.run_digest);
}

#[test]
fn native_multi_book_refuses_missing_duplicate_and_unmapped_populations() {
    let mut fixture = Fixture::new();
    let members = fixture.members();
    assert!(
        fixture
            .refuses(&members[..1])
            .contains("every declared group entity")
    );
    let mut duplicate = members.clone();
    duplicate[1].entity_code = "P".into();
    assert!(fixture.refuses(&duplicate).contains("more than once"));
    let mut unmapped = members.clone();
    unmapped[1]
        .account_mapping
        .retain(|(local, _)| local != "501");
    assert!(fixture.refuses(&unmapped).contains("unmapped account"));
    let mut wrong_kind = members.clone();
    wrong_kind[1].account_mapping[2].1 = "Cash".into();
    assert!(
        fixture
            .refuses(&wrong_kind)
            .contains("preserve its leaf account kind")
    );
    let mut bad_version = members.clone();
    bad_version[0].mapping_version = 0;
    assert!(
        fixture
            .refuses(&bad_version)
            .contains("nonzero mapping version")
    );
    let mut duplicate_mapping = members;
    duplicate_mapping[0]
        .account_mapping
        .push(("bank".into(), "Cash".into()));
    assert!(fixture.refuses(&duplicate_mapping).contains("unique"));
}

#[test]
fn native_multi_book_refuses_misaligned_periods_layers_and_foreign_currency() {
    let mut fixture = Fixture::new();
    let mut members = fixture.members();
    members[1].source = fixture.subsidiary.source("FY2026-P02", None);
    assert!(
        fixture
            .refuses(&members)
            .contains("aligned effective bounds")
    );
    fixture
        .subsidiary
        .book
        .anchor_adjustment_layer(
            &capability(&["read", "schema_change"]),
            fixture.parent.book.context().book_id,
            fixture.parent.book.head().unwrap(),
        )
        .unwrap()
        .unwrap();
    assert!(
        fixture
            .subsidiary
            .book
            .consolidation_source(PRINCIPAL, &capability(&["read"]), PERIOD, None)
            .unwrap()
            .unwrap_err()
            .to_string()
            .contains("adjustment-layer")
    );
    let mut foreign = Ledger::new(
        104,
        "CAD",
        &[],
        &[("101", AccountType::ASSET), ("301", AccountType::EQUITY)],
    );
    foreign.post("capital", "101", "301", 1_000_000, None);
    members[1].source = foreign.source(PERIOD, None);
    members[1].account_mapping = vec![
        ("101".into(), "Cash".into()),
        ("301".into(), "Capital".into()),
    ];
    assert!(
        fixture
            .refuses(&members)
            .contains("different functional currency")
    );
}

#[test]
fn native_source_requires_read_authority_before_resolving_period_or_amounts() {
    let mut fixture = Fixture::new();
    let before = fixture.parent.book.head().unwrap();
    let refusal = fixture
        .parent
        .book
        .consolidation_source(PRINCIPAL, &capability(&["post"]), "not-a-period", None)
        .unwrap()
        .unwrap_err();
    assert_ne!(refusal.code, fa::consolidation::CONSOLIDATION_REFUSED);
    assert_eq!(fixture.parent.book.head().unwrap(), before);
    let members = fixture.members();
    let refusal = fixture
        .group
        .book
        .consolidate_member_books(
            PRINCIPAL,
            &capability(&["post"]),
            "not-a-period",
            None,
            &members,
        )
        .unwrap()
        .unwrap_err();
    assert_ne!(refusal.code, fa::consolidation::CONSOLIDATION_REFUSED);
}

#[test]
fn native_multi_book_does_not_omit_intercompany_or_group_top_side_activity() {
    let mut fixture = Fixture::new();
    let members = fixture.members();
    fixture.parent.role("bank", "intercompany");
    assert!(
        fixture
            .parent
            .book
            .consolidation_source(PRINCIPAL, &capability(&["read"]), PERIOD, None)
            .unwrap()
            .unwrap_err()
            .to_string()
            .contains("intercompany-role")
    );
    let group_at = fixture.group.book.head().unwrap();
    fixture
        .group
        .post("top-side", "Cash", "Sales", 100, Some("P"));
    assert!(fixture.refuses(&members).contains("top-side"));
    assert_eq!(
        value(
            &fixture
                .run(&members, Some(group_at))
                .group
                .run
                .income_statement,
            "net_income"
        ),
        64_000
    );
}

#[test]
fn native_multi_entity_source_is_refused_instead_of_selecting_partial_membership() {
    let mut fixture = Fixture::new();
    assert!(
        fixture
            .group
            .book
            .consolidation_source(PRINCIPAL, &capability(&["read"]), PERIOD, None)
            .unwrap()
            .unwrap_err()
            .to_string()
            .contains("one legal entity")
    );
}

#[test]
fn an_unused_intercompany_role_does_not_prevent_complete_member_loading() {
    let mut fixture = Fixture::new();
    fixture.parent.role("unused-due-from", "intercompany");
    let members = fixture.members();
    assert_eq!(
        value(
            &fixture.run(&members, None).group.run.balance_sheet,
            "assets"
        ),
        2_280_000
    );
    fixture
        .parent
        .post("advance", "unused-due-from", "bank", 100, None);
    assert!(
        fixture
            .parent
            .book
            .consolidation_source(PRINCIPAL, &capability(&["read"]), PERIOD, None)
            .unwrap()
            .unwrap_err()
            .to_string()
            .contains("intercompany-role")
    );
}

#[test]
fn a_group_intercompany_role_cannot_reclassify_ordinary_member_activity_silently() {
    let mut fixture = Fixture::new();
    let members = fixture.members();
    let original = fixture.run(&members, None);
    let group_at = fixture.group.book.head().unwrap();
    fixture.group.role("Cash", "intercompany");
    assert!(
        fixture
            .refuses(&members)
            .contains("group intercompany-role")
    );
    assert_eq!(fixture.run(&members, Some(group_at)), original);
}
