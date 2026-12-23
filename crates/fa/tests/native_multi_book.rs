//! Native books, independent recorded frontiers and explicit mapped charts.
#![forbid(unsafe_code)]

use fa::consolidation::native_multi_book::{
    NativeConsolidationMember, NativeConsolidationSource, NativeGroupSelection,
    NativeMultiBookConsolidation, NativeOwnershipSelection,
};
use fa::{Book, BookKeys, Entropy};
use fa_journal::{AccountSpec, BookSpec, PostRequest, UnitPolicy};
use fa_model::{
    AccountType, EntryClass, EntryOrigin, EntryPayload, EntryRef, EvidenceRef, Id128,
    LEGAL_ENTITY_DIMENSION, LegPayload, OwnershipPct, RelationshipKind, RelationshipSpec,
    Supersession, SupersessionKind, account_vid, entity_value_vid, legal_entity_vid,
};
use fa_money::{Amount, Side, UnitId, UnitRegistry};
use fa_policy::Capability;
use fa_statements::Statement;
use fa_time::{DateDay, FiscalCalendar, PeriodTransition};
use fgdb_types::{CommitSeq, VId};

// `consolidated_suite` loads this file beside another that uses the fixture.
#[allow(clippy::duplicate_mod)]
#[path = "support/signed_approval.rs"]
mod signed_approval;
use signed_approval::ApproveWithKey;

const PRINCIPAL: VId = VId(0x7654);
const PERIOD: &str = "FY2026-P01";

fn day(month: u8, day: u8) -> DateDay {
    DateDay::from_ymd(2026, month, day).unwrap()
}

fn capability(operations: &[&str]) -> Capability {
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

    fn adjustment(
        &self,
        key: &str,
        debit: &str,
        credit: &str,
        amount: i128,
        entity: &str,
    ) -> EntryPayload {
        let book_id = self.book.context().book_id;
        let legs: Vec<_> = [(Side::Debit, debit), (Side::Credit, credit)]
            .into_iter()
            .map(|(side, code)| {
                let mut leg = LegPayload::simple(
                    side,
                    account_vid(book_id, code),
                    Amount::new(self.unit, amount),
                );
                leg.dimension_set =
                    vec![(LEGAL_ENTITY_DIMENSION, entity_value_vid(book_id, entity))];
                leg
            })
            .collect();
        EntryPayload {
            schema_minor: fa_model::entry::SCHEMA_MINOR,
            book_id,
            branch_id: Id128::TRUNK,
            class: EntryClass::ADJUSTING,
            effective_date: day(1, 20),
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

    fn post_adjustment(&mut self, proposal: EntryPayload, approved: bool) -> EntryRef {
        let approvals = if approved {
            vec![
                self.book
                    .approve_entry_with_key(
                        Capability::embedded(VId(PRINCIPAL.0 + 1), &["approve"]).unwrap(),
                        &proposal,
                    )
                    .unwrap()
                    .unwrap()
                    .approval(),
            ]
        } else {
            Vec::new()
        };
        self.book
            .post(PostRequest {
                proposal,
                approvals,
                capability: capability(&["read", "post"]),
                plan_certificate: None,
            })
            .unwrap()
            .unwrap()
            .entry_ref()
    }

    fn reverse_adjustment(&mut self, target: EntryRef, key: &str, approved: bool) -> EntryRef {
        let (entry, _) = self
            .book
            .read_entry(&capability(&["read"]), target.vid)
            .unwrap()
            .unwrap()
            .unwrap();
        let mut proposal = entry.proposal;
        proposal.class = EntryClass::REVERSAL;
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
        self.post_adjustment(proposal, approved)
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
        book_head(&fixture.group.book),
        book_head(&fixture.parent.book),
        book_head(&fixture.subsidiary.book),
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
            book_head(&fixture.group.book),
            book_head(&fixture.parent.book),
            book_head(&fixture.subsidiary.book),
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
    let group_at = book_head(&fixture.group.book);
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
fn elimination_workpaper_preserves_original_custody_and_requires_independent_review() {
    let mut fixture = Fixture::new();
    let mut members = fixture.members();
    let original = fixture.run(&members, None);
    let journal = original.elimination_journal(None).unwrap().unwrap();
    let read = capability(&["read"]);
    let preparer = capability(&["read", "post"]);
    let reviewer = Capability::embedded(VId(PRINCIPAL.0 + 1), &["approve"]).unwrap();
    let group = &mut fixture.group.book;
    let retained = group
        .retain_elimination_journal(&preparer, &journal)
        .unwrap()
        .unwrap();
    assert!(!retained.already_recorded);
    assert!(retained.recorded_at > journal.known_at());
    let fa_journal::DocumentRead::Full(document) = group
        .read_document_for(&read, &retained.oid)
        .unwrap()
        .unwrap()
    else {
        panic!("expected the complete original Workpaper");
    };
    assert_eq!(document.kind, 21);
    assert_eq!(document.retrieved_by, PRINCIPAL);
    assert_eq!(document.bytes, journal.canonical_bytes());
    assert!(
        group
            .verify_elimination_journal(&read, &journal, retained.oid)
            .unwrap()
            .unwrap_err()
            .to_string()
            .contains("independent Reviewed")
    );
    assert!(
        group
            .record_review(&capability(&["approve"]), &retained.oid, vec![])
            .unwrap()
            .is_err()
    );
    assert_eq!(book_head(group), retained.recorded_at);
    let review = group
        .record_review(&reviewer, &retained.oid, vec![])
        .unwrap()
        .unwrap();
    group
        .transfer_custody(&preparer, &retained.oid, VId(PRINCIPAL.0 + 2))
        .unwrap()
        .unwrap();
    let after = book_head(group);
    let retry = group
        .retain_elimination_journal(&preparer, &journal)
        .unwrap()
        .unwrap();
    assert!(retry.already_recorded);
    assert_eq!(retry.recorded_at, retained.recorded_at);
    assert_eq!(retry.oid, retained.oid);
    let verified = group
        .verify_elimination_journal(&read, &journal, retained.oid)
        .unwrap()
        .unwrap();
    assert_eq!(verified.reviewer, reviewer.holder());
    assert_eq!(verified.reviewed_at, review.recorded_at);
    assert_eq!(book_head(group), after);

    // The evidence leaves the monetary fold untouched. Replaying the numeric
    // prefix reproduces the complete journal even after member activity.
    assert_eq!(
        fixture.run(&members, None).group.run.eliminations,
        original.group.run.eliminations
    );
    fixture
        .subsidiary
        .post("late-sale", "101", "401", 25_000, None);
    let replay = fixture.run(&members, Some(journal.known_at()));
    assert_eq!(replay.elimination_journal(None).unwrap().unwrap(), journal);
    members[1].source = fixture.subsidiary.source(PERIOD, None);
    let revision = fixture.run(&members, Some(journal.known_at()));
    let restated = revision.elimination_journal(None).unwrap().unwrap();
    assert!(
        fixture
            .group
            .book
            .verify_elimination_journal(&read, &restated, retained.oid)
            .unwrap()
            .is_err()
    );

    // The 20% outside share of the late sale is 5,000. Carry capital once
    // and never add the income statement's parallel presentation to stock.
    let delta = revision
        .elimination_journal(Some(&original))
        .unwrap()
        .unwrap();
    assert_eq!(delta.previous_run_digest(), Some(original.run_digest));
    assert_eq!(delta.run_digest(), revision.run_digest);
    let [movement] = delta.entries() else {
        panic!("expected only a change to the NCI share of earnings");
    };
    assert_eq!(movement.legs.len(), 2);
    let id = fixture.group.book.context().book_id;
    for (account, dr, cr) in [("NCIIncome", 5_000, 0), ("NCI", 0, 5_000)] {
        let leg = movement
            .legs
            .iter()
            .find(|leg| leg.account_id == account_vid(id, account).0)
            .unwrap();
        assert_eq!((leg.debits, leg.credits), (dr, cr));
    }
    assert!(
        revision
            .elimination_journal(Some(&revision))
            .unwrap()
            .unwrap()
            .entries()
            .is_empty()
    );
    assert!(
        original
            .elimination_journal(Some(&revision))
            .unwrap()
            .is_err()
    );
}

#[test]
fn elimination_evidence_refuses_wrong_authority_book_and_preexisting_media_type() {
    let mut fixture = Fixture::new();
    let members = fixture.members();
    let journal = fixture
        .run(&members, None)
        .elimination_journal(None)
        .unwrap()
        .unwrap();
    let preparer = capability(&["read", "post"]);
    let parent_at = book_head(&fixture.parent.book);
    assert!(
        fixture
            .parent
            .book
            .retain_elimination_journal(&preparer, &journal)
            .unwrap()
            .is_err()
    );
    assert_eq!(book_head(&fixture.parent.book), parent_at);
    let group = &mut fixture.group.book;
    for denied in [
        capability(&["read"]),
        capability(&["post"]),
        preparer.clone().for_accounts(&["Cash"]).unwrap(),
    ] {
        let denied = group
            .retain_elimination_journal(&denied, &journal)
            .unwrap()
            .unwrap_err();
        assert_ne!(denied.code, fa::consolidation::CONSOLIDATION_REFUSED);
    }
    assert_eq!(book_head(group), journal.known_at());
    // OIDs include kind and bytes, but not MIME. A prior arbitrary upload
    // must not acquire journal metadata by retry, even when independently reviewed.
    let impostor = group
        .upload_document(
            &preparer,
            fa_journal::UploadRequest {
                kind: 21,
                mime: "application/octet-stream".into(),
                bytes: journal.canonical_bytes().to_vec(),
                asserted_grade: None,
            },
        )
        .unwrap()
        .unwrap();
    let reviewer = Capability::embedded(VId(PRINCIPAL.0 + 1), &["approve"]).unwrap();
    let review = group
        .record_review(&reviewer, &impostor.oid, vec![])
        .unwrap()
        .unwrap();
    assert!(
        group
            .retain_elimination_journal(&preparer, &journal)
            .unwrap()
            .is_err()
    );
    assert!(
        group
            .verify_elimination_journal(&preparer, &journal, impostor.oid)
            .unwrap()
            .is_err()
    );
    let scoped = preparer.for_periods(&[PERIOD]).unwrap();
    let denied = group
        .verify_elimination_journal(&scoped, &journal, impostor.oid)
        .unwrap()
        .unwrap_err();
    assert_ne!(denied.code, fa::consolidation::CONSOLIDATION_REFUSED);
    assert_eq!(book_head(group), review.recorded_at);
}

#[test]
fn elimination_journal_refuses_forged_native_inputs_and_binds_equal_amount_remappings() {
    let mut fixture = Fixture::new();
    let mut members = fixture.members();
    let original = fixture.run(&members, None);
    let mut forged = original.clone();
    forged.group.run.eliminations.clear();
    forged.group.run_digest = forged.group.run.digest().unwrap().0;
    assert!(forged.elimination_journal(None).unwrap().is_err());
    assert!(
        original
            .elimination_journal(Some(&forged))
            .unwrap()
            .is_err()
    );
    let mut forged = original.clone();
    forged.members[0].mapping.version += 1;
    assert!(forged.elimination_journal(None).unwrap().is_err());
    let mut forged = original.clone();
    forged.run_digest.0[0] ^= 1;
    assert!(forged.elimination_journal(None).unwrap().is_err());
    let mut forged = original.clone();
    forged.group.run.income_statement.lines[0].amounts[0] += 1;
    assert!(forged.elimination_journal(None).unwrap().is_err());
    members[0].mapping_version += 1;
    let remapped = fixture.run(&members, None);
    let prior = original.elimination_journal(None).unwrap().unwrap();
    let revised = remapped.elimination_journal(None).unwrap().unwrap();
    assert_eq!(prior.entries(), revised.entries());
    assert_ne!(prior.digest(), revised.digest());
    let change = remapped
        .elimination_journal(Some(&original))
        .unwrap()
        .unwrap();
    assert!(change.entries().is_empty());
    assert_ne!(change.digest(), revised.digest());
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
            book_head(&fixture.parent.book),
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
    let before = book_head(&fixture.parent.book);
    let refusal = fixture
        .parent
        .book
        .consolidation_source(PRINCIPAL, &capability(&["post"]), "not-a-period", None)
        .unwrap()
        .unwrap_err();
    assert_ne!(refusal.code, fa::consolidation::CONSOLIDATION_REFUSED);
    assert_eq!(book_head(&fixture.parent.book), before);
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
fn translation_export_requires_produce_before_observation_and_a_foreign_member() {
    let mut fixture = Fixture::new();
    let mut members = fixture.members();
    let group = &mut fixture.group.book;
    let at = book_head(group);
    let export = NativeGroupSelection {
        export_translation: true,
        ..NativeGroupSelection::default()
    };
    let producer = capability(&["read", "produce"]);
    for (member, ledger) in members
        .iter_mut()
        .zip([&mut fixture.parent, &mut fixture.subsidiary])
    {
        member.source = ledger
            .book
            .consolidation_source(PRINCIPAL, &producer, PERIOD, None)
            .unwrap()
            .unwrap();
    }
    let denied = group
        .consolidate_member_books_selected(
            PRINCIPAL,
            &capability(&["read"]),
            "not-a-period",
            None,
            &members,
            &export,
        )
        .unwrap()
        .unwrap_err();
    assert_eq!(denied.code, fa_journal::refusal::code::CAPABILITY);
    // A library caller can request the source packet independently of the
    // CLI export flag. Both paths must refuse before period lookup.
    let sources = NativeGroupSelection {
        export_sources: true,
        ..NativeGroupSelection::default()
    };
    let denied = group
        .consolidate_member_books_selected(
            PRINCIPAL,
            &capability(&["read"]),
            "not-a-period",
            None,
            &members,
            &sources,
        )
        .unwrap()
        .unwrap_err();
    assert_eq!(denied.code, fa_journal::refusal::code::CAPABILITY);
    let same_currency = group
        .consolidate_member_books_selected(
            PRINCIPAL,
            &capability(&["read", "produce"]),
            PERIOD,
            None,
            &members,
            &export,
        )
        .unwrap()
        .unwrap_err();
    assert_eq!(same_currency.code, fa::consolidation::CONSOLIDATION_REFUSED);
    members[1].source = fixture.subsidiary.source(PERIOD, None);
    for selection in [&export, &sources] {
        let missing = group
            .consolidate_member_books_selected(
                PRINCIPAL,
                &producer,
                "not-a-period",
                None,
                &members,
                selection,
            )
            .unwrap()
            .unwrap_err();
        assert_eq!(missing.code, fa_journal::refusal::code::CAPABILITY);
    }
    assert_eq!(book_head(group), at);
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
    let group_at = book_head(&fixture.group.book);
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
fn approved_group_adjustments_enter_before_nci_and_preserve_pinned_group_history() {
    let mut fixture = Fixture::new();
    let members = fixture.members();
    let original_at = book_head(&fixture.group.book);
    let original = fixture.run(&members, Some(original_at));
    assert!(original.group_adjustments.is_none());
    let proposal = fixture
        .group
        .adjustment("subsidiary-expense", "Costs", "Cash", 5_000, "S");
    let entry = fixture.group.post_adjustment(proposal, true);
    let adjusted_at = book_head(&fixture.group.book);
    let adjusted = fixture.run(&members, Some(adjusted_at));
    let source = adjusted.group_adjustments.as_ref().unwrap();
    assert_eq!(source.book_id, fixture.group.book.context().book_id);
    assert_eq!(source.known_at, adjusted_at.0);
    assert_eq!(source.period, PERIOD);
    assert_ne!(source.source_digest.0, [0; 32]);
    assert_eq!(
        value(&adjusted.group.run.balance_sheet, "assets"),
        2_275_000
    );
    assert_eq!(
        value(&adjusted.group.run.income_statement, "net_income"),
        60_000
    );
    assert_eq!(
        adjusted.group.run.equity_reconciliations[0].non_controlling_interest_equity,
        215_000
    );
    assert_ne!(adjusted.input_digest, original.input_digest);
    assert_eq!(fixture.run(&members, Some(original_at)), original);

    fixture
        .group
        .reverse_adjustment(entry, "reverse-subsidiary-expense", true);
    let restored = fixture.run(&members, None);
    assert_eq!(
        value(&restored.group.run.balance_sheet, "assets"),
        2_280_000
    );
    assert_eq!(
        value(&restored.group.run.income_statement, "net_income"),
        64_000
    );
    assert_eq!(
        restored.group.run.equity_reconciliations[0].non_controlling_interest_equity,
        216_000
    );
    assert!(restored.group_adjustments.is_some());
    assert_ne!(restored.input_digest, original.input_digest);
    assert_ne!(restored.group_adjustments, adjusted.group_adjustments);
    assert_eq!(fixture.run(&members, Some(adjusted_at)), adjusted);
}

#[test]
fn group_adjustments_require_independent_approval_even_after_net_zero_reversal() {
    let mut fixture = Fixture::new();
    let members = fixture.members();
    let proposal = fixture
        .group
        .adjustment("unapproved", "Costs", "Cash", 5_000, "S");
    let entry = fixture.group.post_adjustment(proposal, false);
    assert!(
        fixture
            .refuses(&members)
            .contains("independent Human approval")
    );
    fixture
        .group
        .reverse_adjustment(entry, "approved-negation", true);
    assert!(
        fixture
            .refuses(&members)
            .contains("independent Human approval")
    );
}

#[test]
fn an_unapproved_group_adjustment_reversal_cannot_change_a_reviewed_run() {
    let mut fixture = Fixture::new();
    let members = fixture.members();
    let proposal = fixture
        .group
        .adjustment("reviewed", "Costs", "Cash", 5_000, "S");
    let entry = fixture.group.post_adjustment(proposal, true);
    let approved_at = book_head(&fixture.group.book);
    let approved = fixture.run(&members, Some(approved_at));
    fixture
        .group
        .reverse_adjustment(entry, "unapproved-reversal", false);
    assert!(
        fixture
            .refuses(&members)
            .contains("independent Human approval")
    );
    assert_eq!(fixture.run(&members, Some(approved_at)), approved);
}

#[test]
fn group_adjustment_approval_cannot_authorize_a_changed_proposal() {
    let mut fixture = Fixture::new();
    let members = fixture.members();
    let proposal = fixture
        .group
        .adjustment("bound-review", "Costs", "Cash", 5_000, "S");
    let approval = fixture
        .group
        .book
        .approve_entry_with_key(
            Capability::embedded(VId(PRINCIPAL.0 + 1), &["approve"]).unwrap(),
            &proposal,
        )
        .unwrap()
        .unwrap()
        .approval();
    let mut changed = proposal.clone();
    for leg in &mut changed.legs {
        leg.amount.mantissa = 5_001;
    }
    changed.unit_totals = EntryPayload::fold_unit_totals(&changed.legs).unwrap();
    assert!(
        fixture
            .group
            .book
            .post(PostRequest {
                proposal: changed,
                approvals: vec![approval],
                capability: capability(&["read", "post"]),
                plan_certificate: None,
            })
            .unwrap()
            .is_err()
    );
    fixture
        .group
        .book
        .post(PostRequest {
            proposal,
            approvals: vec![approval],
            capability: capability(&["read", "post"]),
            plan_certificate: None,
        })
        .unwrap()
        .unwrap();
    assert_eq!(
        value(
            &fixture.run(&members, None).group.run.income_statement,
            "net_income"
        ),
        60_000
    );
}

#[test]
fn approved_group_adjustments_cannot_overwrite_derived_consolidation_accounts() {
    for (debit, credit) in [
        ("Investment", "Cash"),
        ("Cash", "Capital"),
        ("NCIIncome", "Cash"),
        ("Cash", "NCI"),
    ] {
        let mut fixture = Fixture::new();
        let members = fixture.members();
        let proposal = fixture
            .group
            .adjustment("reserved", debit, credit, 5_000, "S");
        fixture.group.post_adjustment(proposal, true);
        assert!(
            fixture
                .refuses(&members)
                .contains("source-bound consolidation derivations")
        );
    }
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
    let group_at = book_head(&fixture.group.book);
    fixture.group.role("Cash", "intercompany");
    assert!(
        fixture
            .refuses(&members)
            .contains("group intercompany-role")
    );
    assert_eq!(fixture.run(&members, Some(group_at)), original);
}

#[derive(Clone, Copy)]
enum OwnershipFixtureKind {
    Siblings,
    Tiered,
    EqualSiblings,
}

struct OwnershipFixture {
    group: Ledger,
    parent: Ledger,
    first: Ledger,
    second: Ledger,
    before_ownership: CommitSeq,
    first_ownership: CommitSeq,
}

fn record_ownership(group: &mut Ledger, parent: &str, subsidiary: &str, pct: OwnershipPct) {
    let id = group.book.context().book_id;
    group
        .book
        .record_relationship(
            &RelationshipSpec {
                from: legal_entity_vid(id, parent),
                to: legal_entity_vid(id, subsidiary),
                kind: RelationshipKind::Owns { pct },
                basis: "equity_voting".into(),
                valid_from: day(1, 1),
                valid_to: None,
            },
            PRINCIPAL,
            day(1, 1),
            format!("owns-{parent}-{subsidiary}").as_bytes(),
            &capability(&["read", "schema_change"]),
        )
        .unwrap()
        .unwrap();
}

impl OwnershipFixture {
    fn new(kind: OwnershipFixtureKind) -> Self {
        let tiered = matches!(kind, OwnershipFixtureKind::Tiered);
        let equal = matches!(kind, OwnershipFixtureKind::EqualSiblings);
        let mut group = Ledger::new(
            111,
            "USD",
            &["P", "S", "T"],
            &[
                ("Cash", AccountType::ASSET),
                ("InvestmentS", AccountType::ASSET),
                ("InvestmentT", AccountType::ASSET),
                ("Capital", AccountType::EQUITY),
                ("NCI", AccountType::EQUITY),
                ("Sales", AccountType::REVENUE),
                ("Costs", AccountType::EXPENSE),
                ("NCIIncome", AccountType::EXPENSE),
            ],
        );
        for (account, role) in [
            ("InvestmentS", "investment_in_subsidiary"),
            ("InvestmentT", "investment_in_subsidiary"),
            ("Capital", "contributed_capital"),
            ("NCI", "noncontrolling_interest"),
            ("NCIIncome", "noncontrolling_interest_income"),
        ] {
            group.role(account, role);
        }
        let before_ownership = book_head(&group.book);
        record_ownership(&mut group, "P", "S", OwnershipPct::new(4, 5).unwrap());
        let first_ownership = book_head(&group.book);
        record_ownership(
            &mut group,
            if tiered { "S" } else { "P" },
            "T",
            if equal {
                OwnershipPct::new(4, 5).unwrap()
            } else {
                OwnershipPct::new(3, 4).unwrap()
            },
        );
        let mut parent = Ledger::new(
            112,
            "USD",
            &[],
            &[
                ("bank", AccountType::ASSET),
                ("shares-s", AccountType::ASSET),
                ("shares-t", AccountType::ASSET),
                ("owners", AccountType::EQUITY),
            ],
        );
        parent.post("capital", "bank", "owners", 2_000_000, None);
        parent.post("investment-s", "shares-s", "bank", 800_000, None);
        if !tiered {
            parent.post(
                "investment-t",
                "shares-t",
                "bank",
                if equal { 800_000 } else { 300_000 },
                None,
            );
        }
        let chart = [
            ("101", AccountType::ASSET),
            ("shares-t", AccountType::ASSET),
            ("301", AccountType::EQUITY),
            ("401", AccountType::REVENUE),
            ("501", AccountType::EXPENSE),
        ];
        let mut first = Ledger::new(113, "USD", &[], &chart);
        first.post("capital", "101", "301", 1_000_000, None);
        first.post("sale", "101", "401", 100_000, None);
        first.post("cost", "501", "101", 20_000, None);
        if tiered {
            first.post("investment-t", "shares-t", "101", 300_000, None);
        }
        let mut second = Ledger::new(114, "USD", &[], &chart);
        second.post(
            "capital",
            "101",
            "301",
            if equal { 1_000_000 } else { 400_000 },
            None,
        );
        second.post("sale", "101", "401", 50_000, None);
        second.post("cost", "501", "101", 10_000, None);
        Self {
            group,
            parent,
            first,
            second,
            before_ownership,
            first_ownership,
        }
    }

    fn members(&mut self) -> Vec<NativeConsolidationMember> {
        let map = |pairs: &[(&str, &str)]| -> Vec<(String, String)> {
            pairs
                .iter()
                .map(|(local, group)| ((*local).into(), (*group).into()))
                .collect()
        };
        let subsidiary_mapping = map(&[
            ("101", "Cash"),
            ("shares-t", "InvestmentT"),
            ("301", "Capital"),
            ("401", "Sales"),
            ("501", "Costs"),
        ]);
        vec![
            NativeConsolidationMember {
                entity_code: "P".into(),
                source: self.parent.source(PERIOD, None),
                mapping_version: 1,
                account_mapping: map(&[
                    ("bank", "Cash"),
                    ("shares-s", "InvestmentS"),
                    ("shares-t", "InvestmentT"),
                    ("owners", "Capital"),
                ]),
            },
            NativeConsolidationMember {
                entity_code: "S".into(),
                source: self.first.source(PERIOD, None),
                mapping_version: 1,
                account_mapping: subsidiary_mapping.clone(),
            },
            NativeConsolidationMember {
                entity_code: "T".into(),
                source: self.second.source(PERIOD, None),
                mapping_version: 1,
                account_mapping: subsidiary_mapping,
            },
        ]
    }
}

fn ownership_selection(bindings: &[(&str, &str, &str)]) -> NativeGroupSelection {
    NativeGroupSelection {
        export_translation: false,
        export_sources: false,
        ownership: Some(
            bindings
                .iter()
                .map(
                    |(parent, subsidiary, investment)| NativeOwnershipSelection {
                        parent: (*parent).into(),
                        subsidiary: (*subsidiary).into(),
                        investment_account: (*investment).into(),
                    },
                )
                .collect(),
        ),
    }
}

fn selected_group(
    group: &mut Ledger,
    members: &[NativeConsolidationMember],
    at: Option<CommitSeq>,
    selection: &NativeGroupSelection,
) -> Result<NativeMultiBookConsolidation, fa_journal::Refusal> {
    group
        .book
        .consolidate_member_books_selected(
            PRINCIPAL,
            &capability(&["read"]),
            PERIOD,
            at,
            members,
            selection,
        )
        .unwrap()
}

#[test]
fn explicit_ownership_accounts_consolidate_siblings_and_preserve_canonical_order() {
    let mut fixture = OwnershipFixture::new(OwnershipFixtureKind::Siblings);
    let members = fixture.members();
    let at = book_head(&fixture.group.book);
    let automatic = selected_group(
        &mut fixture.group,
        &members,
        Some(at),
        &NativeGroupSelection::default(),
    )
    .unwrap_err();
    assert_eq!(automatic.code, fa::consolidation::CONSOLIDATION_REFUSED);
    let selection = ownership_selection(&[("P", "S", "InvestmentS"), ("P", "T", "InvestmentT")]);
    let result = selected_group(&mut fixture.group, &members, Some(at), &selection).unwrap();
    assert_eq!(value(&result.group.run.balance_sheet, "assets"), 2_420_000);
    assert_eq!(value(&result.group.run.balance_sheet, "balance_check"), 0);
    assert_eq!(
        value(&result.group.run.income_statement, "net_income"),
        94_000
    );
    let equity = &result.group.run.equity_reconciliations[0];
    assert_eq!(equity.non_controlling_interest_equity, 326_000);
    assert_eq!(equity.controlling_interest_equity, 2_094_000);
    assert_eq!(equity.consolidated_total_equity, 2_420_000);
    assert!(
        result
            .group
            .run
            .eliminations
            .iter()
            .all(|entry| entry.is_balanced())
    );
    assert_eq!(result.ownership.len(), 2);
    assert_eq!(result.ownership[0].parent, "P");
    assert_eq!(result.ownership[0].subsidiary, "S");
    assert_eq!(result.ownership[0].investment_account, "InvestmentS");
    assert_eq!(result.ownership[0].ownership_bps, 8_000);
    assert_eq!(result.ownership[1].subsidiary, "T");
    assert_eq!(result.ownership[1].investment_account, "InvestmentT");
    assert_eq!(result.ownership[1].ownership_bps, 7_500);
    let group_id = fixture.group.book.context().book_id;
    for (account, expected) in [("InvestmentS", 800_000), ("InvestmentT", 300_000)] {
        let credits: i128 = result
            .group
            .run
            .eliminations
            .iter()
            .flat_map(|entry| &entry.legs)
            .filter(|leg| leg.account_id == account_vid(group_id, account).0)
            .map(|leg| leg.credits)
            .sum();
        assert_eq!(credits, expected);
    }
    let mut reversed_members = members.clone();
    reversed_members.reverse();
    for member in &mut reversed_members {
        member.account_mapping.reverse();
    }
    let reversed_selection =
        ownership_selection(&[("P", "T", "InvestmentT"), ("P", "S", "InvestmentS")]);
    assert_eq!(
        selected_group(
            &mut fixture.group,
            &reversed_members,
            Some(at),
            &reversed_selection
        )
        .unwrap(),
        result
    );
    assert_eq!(book_head(&fixture.group.book), at);
}

#[test]
fn explicit_ownership_preserves_pooled_accounts_and_reuse_by_distinct_parents() {
    let mut siblings = OwnershipFixture::new(OwnershipFixtureKind::Siblings);
    let mut members = siblings.members();
    members[0]
        .account_mapping
        .iter_mut()
        .find(|(source, _)| source == "shares-t")
        .unwrap()
        .1 = "InvestmentS".into();
    let selection = ownership_selection(&[("P", "S", "InvestmentS"), ("P", "T", "InvestmentS")]);
    let pooled = selected_group(&mut siblings.group, &members, None, &selection).unwrap();
    let automatic = selected_group(
        &mut siblings.group,
        &members,
        None,
        &NativeGroupSelection::default(),
    )
    .unwrap();
    assert_eq!(pooled, automatic);
    assert_eq!(value(&pooled.group.run.balance_sheet, "assets"), 2_420_000);
    assert_eq!(
        pooled.group.run.equity_reconciliations[0].non_controlling_interest_equity,
        326_000
    );

    let mut tiered = OwnershipFixture::new(OwnershipFixtureKind::Tiered);
    let mut members = tiered.members();
    members[1]
        .account_mapping
        .iter_mut()
        .find(|(source, _)| source == "shares-t")
        .unwrap()
        .1 = "InvestmentS".into();
    let selection = ownership_selection(&[("P", "S", "InvestmentS"), ("S", "T", "InvestmentS")]);
    let result = selected_group(&mut tiered.group, &members, None, &selection).unwrap();
    assert_eq!(value(&result.group.run.balance_sheet, "assets"), 2_420_000);
    assert_eq!(value(&result.group.run.balance_sheet, "balance_check"), 0);
    // T's 40,000 earnings split 30,000/10,000. S's minority then receives
    // 20% of its own 80,000 plus that 30,000, without re-allocating T's capital.
    assert_eq!(
        value(&result.group.run.income_statement, "net_income"),
        88_000
    );
    assert_eq!(
        result.group.run.equity_reconciliations[0].non_controlling_interest_equity,
        332_000
    );
    assert_eq!(
        result.group.run.equity_reconciliations[0].controlling_interest_equity,
        2_088_000
    );
    assert_eq!(
        selected_group(
            &mut tiered.group,
            &members,
            None,
            &NativeGroupSelection::default()
        )
        .unwrap(),
        result
    );
}

#[test]
fn explicit_ownership_refuses_incomplete_duplicate_forged_and_mismatched_bindings() {
    let mut fixture = OwnershipFixture::new(OwnershipFixtureKind::Siblings);
    let members = fixture.members();
    let at = book_head(&fixture.group.book);
    for bindings in [
        vec![],
        vec![("P", "S", "InvestmentS")],
        vec![("P", "S", "InvestmentS"), ("P", "S", "InvestmentT")],
        vec![("P", "S", "InvestmentS"), ("S", "T", "InvestmentT")],
        vec![("P", "S", "InvestmentS"), ("T", "P", "InvestmentT")],
        vec![("P", "S", "InvestmentS"), ("Missing", "T", "InvestmentT")],
        vec![("P", "S", "Missing"), ("P", "T", "InvestmentT")],
        vec![("P", "S", "Cash"), ("P", "T", "InvestmentT")],
        vec![("P", "S", "Capital"), ("P", "T", "InvestmentT")],
        vec![("P", "S", "InvestmentT"), ("P", "T", "InvestmentS")],
    ] {
        let decision = selected_group(
            &mut fixture.group,
            &members,
            Some(at),
            &ownership_selection(&bindings),
        );
        assert!(
            decision.is_err(),
            "invalid ownership selections: {bindings:?}"
        );
        let refusal = decision.unwrap_err();
        assert_eq!(refusal.code, fa::consolidation::CONSOLIDATION_REFUSED);
        assert_eq!(book_head(&fixture.group.book), at);
    }
    let denied = fixture
        .group
        .book
        .consolidate_member_books_selected(
            PRINCIPAL,
            &capability(&["post"]),
            "not-a-period",
            None,
            &members,
            &ownership_selection(&[("Missing", "T", "Missing")]),
        )
        .unwrap()
        .unwrap_err();
    assert_ne!(denied.code, fa::consolidation::CONSOLIDATION_REFUSED);
    assert_eq!(book_head(&fixture.group.book), at);
}

#[test]
fn explicit_ownership_uses_the_selected_historical_edges_and_roles() {
    let mut fixture = OwnershipFixture::new(OwnershipFixtureKind::Siblings);
    let members = fixture.members();
    let complete = ownership_selection(&[("P", "S", "InvestmentS"), ("P", "T", "InvestmentT")]);
    let at = book_head(&fixture.group.book);
    let original = selected_group(&mut fixture.group, &members, Some(at), &complete).unwrap();
    assert!(
        selected_group(
            &mut fixture.group,
            &members,
            Some(fixture.first_ownership),
            &complete
        )
        .is_err()
    );
    let first_only = ownership_selection(&[("P", "S", "InvestmentS")]);
    let historical = selected_group(
        &mut fixture.group,
        &members,
        Some(fixture.first_ownership),
        &first_only,
    )
    .unwrap();
    // The later ownership edge is not visible: the parent's second investment
    // remains an asset and T's income is not allocated to a minority interest.
    assert_eq!(
        value(&historical.group.run.balance_sheet, "assets"),
        2_720_000
    );
    assert_eq!(
        value(&historical.group.run.income_statement, "net_income"),
        104_000
    );
    assert_eq!(historical.ownership.len(), 1);
    assert!(selected_group(&mut fixture.group, &members, Some(at), &first_only).is_err());
    let before_edges = selected_group(
        &mut fixture.group,
        &members,
        Some(fixture.before_ownership),
        &ownership_selection(&[]),
    )
    .unwrap();
    assert!(before_edges.ownership.is_empty());
    assert_eq!(
        value(&before_edges.group.run.balance_sheet, "assets"),
        3_520_000
    );
    assert!(
        selected_group(
            &mut fixture.group,
            &members,
            Some(at),
            &ownership_selection(&[])
        )
        .is_err()
    );
    fixture
        .group
        .book
        .record_account_role(
            &fa::account_role::AccountRoleSpec {
                account: account_vid(fixture.group.book.context().book_id, "InvestmentS"),
                role: "investment_in_subsidiary".into(),
                assigned: false,
            },
            PRINCIPAL,
            b"remove-investment-s",
            &capability(&["read", "schema_change"]),
        )
        .unwrap()
        .unwrap();
    assert!(selected_group(&mut fixture.group, &members, None, &complete).is_err());
    assert_eq!(
        selected_group(&mut fixture.group, &members, Some(at), &complete).unwrap(),
        original
    );
}

#[test]
fn ownership_choice_binds_the_input_even_when_carrying_amounts_are_equal() {
    let mut fixture = OwnershipFixture::new(OwnershipFixtureKind::EqualSiblings);
    let members = fixture.members();
    let at = book_head(&fixture.group.book);
    let direct = ownership_selection(&[("P", "S", "InvestmentS"), ("P", "T", "InvestmentT")]);
    let swapped = ownership_selection(&[("P", "S", "InvestmentT"), ("P", "T", "InvestmentS")]);
    let left = selected_group(&mut fixture.group, &members, Some(at), &direct).unwrap();
    let right = selected_group(&mut fixture.group, &members, Some(at), &swapped).unwrap();
    assert_eq!(left.members, right.members);
    assert_eq!(left.group.run.balance_sheet, right.group.run.balance_sheet);
    assert_eq!(
        left.group.run.income_statement,
        right.group.run.income_statement
    );
    assert_eq!(
        left.group.run.equity_reconciliations,
        right.group.run.equity_reconciliations
    );
    assert_ne!(left.ownership, right.ownership);
    assert_ne!(left.input_digest, right.input_digest);
    assert_ne!(left.run_digest, right.run_digest);
    assert_eq!(book_head(&fixture.group.book), at);
}

#[test]
fn statement_approval_binds_the_verified_workpaper_both_journals_and_review_commitment() {
    use fa::consolidation::native_multi_book::GroupCertificate;
    use fa_model::Oid;
    let mut fixture = Fixture::new();
    let members = fixture.members();
    let run = fixture.run(&members, None);
    let journal = run.elimination_journal(None).unwrap().unwrap();
    let reporting = run.reporting_journal(None).unwrap().unwrap();
    assert!(reporting.entries().is_empty());
    let changed_opening = run.reporting_journal(Some(&run)).unwrap().unwrap();
    let group = &mut fixture.group.book;
    let uploader = capability(&["read", "post"]);
    let producer = capability(&["read", "produce"]);
    let reviewer = Capability::embedded(VId(PRINCIPAL.0 + 1), &["approve"]).unwrap();
    let controller = Capability::embedded(VId(PRINCIPAL.0 + 2), &["approve"]).unwrap();
    let document = group
        .retain_elimination_journal(&uploader, &journal)
        .unwrap()
        .unwrap()
        .oid;
    let digest = Oid([22; 32]);
    assert!(
        group
            .certify_member_books(&producer, &journal, &reporting, document, digest, None)
            .unwrap()
            .is_err()
    );
    let review = group
        .record_review(&reviewer, &document, vec![])
        .unwrap()
        .unwrap();
    for denied in [
        capability(&["read"]),
        capability(&["produce"]),
        producer.clone().for_periods(&[PERIOD]).unwrap(),
    ] {
        assert!(
            group
                .certify_member_books(&denied, &journal, &reporting, document, digest, None)
                .unwrap()
                .is_err()
        );
    }
    assert!(
        group
            .certify_member_books(
                &producer,
                &journal,
                &changed_opening,
                document,
                digest,
                None
            )
            .unwrap()
            .is_err()
    );
    let plan = group
        .certify_member_books(&producer, &journal, &reporting, document, digest, None)
        .unwrap()
        .unwrap();
    assert_eq!(plan.review.reviewed_at, review.recorded_at);
    assert!(plan.certificate.is_none());
    assert_eq!(book_head(group), review.recorded_at);
    let own = group
        .approve_with_key(capability(&["approve"]), plan.proposal_digest.0)
        .unwrap()
        .unwrap()
        .approval();
    assert!(
        group
            .certify_member_books(
                &producer,
                &journal,
                &reporting,
                document,
                digest,
                Some(own.approval_vid)
            )
            .unwrap()
            .is_err()
    );
    let authorized = group
        .approve_with_key(controller.clone(), plan.proposal_digest.0)
        .unwrap()
        .unwrap();
    let approval = authorized.approval().approval_vid;
    let certificate = group
        .certify_member_books(
            &producer,
            &journal,
            &reporting,
            document,
            digest,
            Some(approval),
        )
        .unwrap()
        .unwrap()
        .certificate
        .unwrap();
    assert_eq!(certificate.approver, controller.holder());
    assert_eq!(certificate.approved_at, authorized.recorded_at());
    assert_eq!(
        GroupCertificate::approval_selector(certificate.canonical_bytes()),
        Some(approval)
    );
    assert_eq!(
        GroupCertificate::approval_selector(journal.canonical_bytes()),
        None
    );
    assert!(
        group
            .certify_member_books(
                &producer,
                &journal,
                &reporting,
                document,
                Oid([23; 32]),
                Some(approval)
            )
            .unwrap()
            .is_err()
    );
    assert_eq!(book_head(group), authorized.recorded_at());
    // Unrelated activity after approval cannot restamp the original selection.
    let later = group
        .approve_with_key(controller, [99; 32])
        .unwrap()
        .unwrap();
    let replayed = group
        .certify_member_books(
            &producer,
            &journal,
            &reporting,
            document,
            digest,
            Some(approval),
        )
        .unwrap()
        .unwrap();
    assert_eq!(replayed.certificate, Some(certificate));
    assert_eq!(book_head(group), later.recorded_at());
}
