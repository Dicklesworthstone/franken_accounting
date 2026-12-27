//! The actual native confirmation transaction: exact retained sources, unique
//! cash-leg claims, current authority, historical facts and first-committer wins.

use std::path::Path;

use asupersync::runtime::{Runtime, RuntimeBuilder};
use asupersync::{Budget, Cx};
use fa_journal::bank::{
    BankDecisionRef, BankMatchConfirmation, BankMatchDecision, BankMatchHistory,
    BankMatchPreparation, BankMatchRecorded, BankMatchRequest, BankUnmatch, BankUnmatchRecorded,
    BankUnmatchRequest, ExactBankMatch, admit_bank_match_history, bank_match_history,
    bank_match_vid, bank_matched_leg_vid, confirm_bank_match, prepare_bank_match, read_bank_match,
    read_bank_match_claims, unmatch_bank_match,
};
use fa_journal::blob::DurableDirectory;
use fa_journal::evidence::{Storage, document_record, fetch_document};
use fa_journal::import::{BankFormat, BankImportManifest, BankImportWitness};
use fa_journal::post::read_entry;
use fa_journal::rows::scalar_props;
use fa_journal::*;
use fa_model::symbols::{label, property, relation};
use fa_model::{
    ApprovalRef, EntryClass, EntryOrigin, EntryPayload, EntryRef, Erasable, Id128, IntakeSource,
    LegPayload, Oid, PeriodRef, SealKey, Supersession, SupersessionKind, SymbolTable, Writer,
    account_vid, domain_digest,
};
use fa_money::{Amount, Side, UnitId, UnitRegistry};
use fa_policy::bank_matching::LedgerLegClaimTracker;
use fa_policy::{BenefitInterval, Capability, DecisionCandidate, DecisionFeature, Op, Profile};
use fa_registry::evidence_policy::EvidencePolicy;
use fa_time::{DateDay, FiscalCalendar, PeriodKind, PeriodTransition};
use fgdb::{Database, DatabaseKeys, MemVfs, WriteBatch};
use fgdb_delta_types::DeltaRow;
use fgdb_types::context::PurposeContexts;
use fgdb_types::ids::DatabaseSecurityNamespaceId;
use fgdb_types::{CanonicalScalar, CommitSeq, VId};

#[path = "bank_matches/close_run.rs"]
mod close_run_tests;
#[path = "support/foreign_money.rs"]
mod foreign_money;
#[path = "bank_matches/outstanding.rs"]
mod outstanding_tests;
#[path = "bank_matches/reconciliation.rs"]
mod reconciliation_tests;
#[path = "bank_matches/selection.rs"]
mod selection_tests;
#[path = "support/signed_approval.rs"]
mod signed_approval;

const OWNER: VId = VId(7);
const CONFIRMER: VId = VId(8);
const LINE_DOMAIN: &[u8] = b"fa:bank-line-doc:v1";
const PROPOSAL_DOMAIN: &[u8] = b"fa:reconciliation-match:v1";

fn day() -> DateDay {
    DateDay::from_ymd(2026, 3, 15).unwrap()
}
fn cap(principal: VId) -> Capability {
    Capability::embedded(principal, &["read", "post", "reconcile", "privileged"]).unwrap()
}

struct Harness {
    runtime: Runtime,
    root: Cx,
    db: Database<MemVfs>,
    store: BlobStore<MemVfs>,
    book: BookContext,
    usd: UnitId,
    evidence: Document,
}

impl Harness {
    fn new() -> Self {
        Self::with_opening_date(None)
    }
    fn with_opening_date(opening_date: Option<DateDay>) -> Self {
        Self::with_time_policy(opening_date, None)
    }
    fn with_time_policy(
        opening_date: Option<DateDay>,
        time_zone_policy: Option<TimeZonePolicy>,
    ) -> Self {
        Self::with_currency_policy(opening_date, time_zone_policy, false)
    }
    fn with_currency_policy(
        opening_date: Option<DateDay>,
        time_zone_policy: Option<TimeZonePolicy>,
        multiple_currencies: bool,
    ) -> Self {
        let runtime = RuntimeBuilder::new().build().unwrap();
        let root = runtime.request_cx_with_budget(Budget::INFINITE);
        let cx = PurposeContexts::narrow_runtime_root(&root);
        let mut db = runtime
            .block_on(Database::open_memory(
                &cx.commit(),
                DatabaseKeys::new([101; 32], DatabaseSecurityNamespaceId([102; 32]), [103; 32]),
            ))
            .unwrap();
        let units = UnitRegistry::with_defaults();
        let usd = units.lookup("USD").unwrap();
        let calendar = FiscalCalendar::monthly("bank-confirm", 1, 1).unwrap();
        let symbols = SymbolTable::compiled();
        let book = BookContext {
            book_id: Id128([104; 16]),
            calendar: calendar.clone(),
            units: units.clone(),
            seal_key: SealKey([105; 32]),
            symbols: symbols.clone(),
        };
        let spec = BookSpec {
            book_id: book.book_id,
            name: "Native bank confirmations".into(),
            base_unit: usd,
            calendar,
            time_zone_policy,
            entities: Vec::new(),
            opening_date,
        };
        runtime
            .block_on(create_book(&mut db, &cx, &spec, &units, &symbols))
            .unwrap();
        let schema = Capability::embedded(OWNER, &["schema_change"]).unwrap();
        let chart = [
            AccountSpec {
                code: "1000".into(),
                name: "Cash".into(),
                account_type: 1,
                normal_balance: 0,
                is_leaf: true,
                unit_policy: if multiple_currencies {
                    UnitPolicy::AnyCurrency
                } else {
                    UnitPolicy::Single(usd)
                },
                parent_code: None,
                limit: None,
            },
            AccountSpec {
                code: "4000".into(),
                name: "Revenue".into(),
                account_type: 4,
                normal_balance: 1,
                is_leaf: true,
                unit_policy: if multiple_currencies {
                    UnitPolicy::AnyCurrency
                } else {
                    UnitPolicy::Single(usd)
                },
                parent_code: None,
                limit: None,
            },
        ];
        runtime
            .block_on(install_chart(
                &mut db,
                &cx,
                &book,
                &chart,
                OWNER,
                opening_date.map_or(day(), |_| DateDay::from_ymd(2026, 1, 1).unwrap()),
                b"chart",
                seal(&book, "chart"),
                &schema,
            ))
            .unwrap()
            .unwrap();
        let (_, periods) = runtime
            .block_on(create_periods(
                &mut db,
                &cx,
                &book,
                2026,
                OWNER,
                seal(&book, "periods"),
                &schema,
            ))
            .unwrap()
            .unwrap();
        let period = &periods
            .iter()
            .find(|period| period.kind == PeriodKind::Normal && period.contains(day()))
            .unwrap()
            .code;
        runtime
            .block_on(transition_period(
                &mut db,
                &cx,
                &book,
                period,
                PeriodTransition::Open,
                OWNER,
                1,
                b"open",
                seal(&book, "open"),
                &Capability::embedded(OWNER, &["close"]).unwrap(),
                &[],
            ))
            .unwrap()
            .unwrap();
        let evidence = Document {
            book_id: book.book_id,
            kind: 1,
            mime: "text/plain".into(),
            grade: 3,
            retrieved_by: OWNER,
            bytes: b"Original receipt for native bank confirmation tests".to_vec(),
        };
        runtime
            .block_on(add_document(&mut db, &cx, &book, &evidence))
            .unwrap()
            .unwrap();
        let blob_vfs = cx.commit().with_restriction(MemVfs::new).unwrap();
        let directory = runtime
            .block_on(DurableDirectory::create(
                &cx.commit(),
                blob_vfs,
                Path::new("blobs"),
            ))
            .unwrap();
        let store = BlobStore::open(1, directory).unwrap();
        Self {
            runtime,
            root,
            db,
            store,
            book,
            usd,
            evidence,
        }
    }
    fn cx(&self) -> PurposeContexts {
        PurposeContexts::narrow_runtime_root(&self.root)
    }
    fn head(&self) -> CommitSeq {
        self.db.frontier().unwrap()
    }
    /// The same movement of cash in euros, valued at the day's quote.
    fn in_euros(&mut self, mut proposal: EntryPayload) -> EntryPayload {
        let eur = self.book.units.lookup("EUR").unwrap();
        for leg in &mut proposal.legs {
            leg.amount.unit = eur;
        }
        proposal.unit_totals = EntryPayload::fold_unit_totals(&proposal.legs).unwrap();
        let cx = self.cx();
        self.runtime.block_on(foreign_money::at_par(
            &mut self.db,
            &cx,
            &self.book,
            proposal,
        ))
    }
    fn entry(&mut self, amounts: &[i128], reference: &str, key: &[u8]) -> EntryRef {
        let request = PostRequest {
            proposal: self.entry_payload(amounts, reference, key),
            approvals: Vec::new(),
            plan_certificate: None,
            capability: cap(OWNER),
        };
        let cx = self.cx();
        self.runtime
            .block_on(post(&mut self.db, &cx, &self.book, request))
            .unwrap()
            .unwrap()
            .entry_ref()
    }
    fn entry_payload(&self, amounts: &[i128], reference: &str, key: &[u8]) -> EntryPayload {
        let mut legs = Vec::new();
        for amount in amounts {
            let mut leg = LegPayload::simple(
                Side::Debit,
                account_vid(self.book.book_id, "1000"),
                Amount::new(self.usd, *amount),
            );
            leg.memo = Some(seal(&self.book, reference));
            legs.push(leg);
        }
        legs.push(LegPayload::simple(
            Side::Credit,
            account_vid(self.book.book_id, "4000"),
            Amount::new(self.usd, amounts.iter().sum()),
        ));
        EntryPayload {
            schema_minor: fa_model::entry::SCHEMA_MINOR,
            book_id: self.book.book_id,
            branch_id: Id128::TRUNK,
            class: EntryClass::ORIGINAL,
            effective_date: day(),
            document_date: None,
            description: seal(&self.book, "cash receipt"),
            effective_period: None,
            unit_totals: EntryPayload::fold_unit_totals(&legs).unwrap(),
            legs,
            control: None,
            base_totals: None,
            idempotency_key: key.to_vec(),
            origin: EntryOrigin::Intent {
                intent_oid: Oid([106; 32]),
                intent_kind: 1,
            },
            principal_ref: OWNER,
            session_ref: None,
            evidence: vec![self.evidence.evidence_ref(1)],
            supersession: Vec::new(),
            pending: None,
            external_ids: Vec::new(),
            extensions: Vec::new(),
            tags: Vec::new(),
        }
    }
    fn approve(&mut self, digest: [u8; 32]) -> Vec<ApprovalRef> {
        [VId(9), VId(10)]
            .into_iter()
            .map(|principal| {
                let request = ApprovalRequest {
                    capability: Capability::embedded(principal, &["approve"]).unwrap(),
                    approved_proposal_digest: digest,
                    role: 0,
                };
                let cx = self.cx();
                self.runtime
                    .block_on(signed_approval::approve(
                        &mut self.db,
                        &cx,
                        &self.book,
                        request,
                        None,
                    ))
                    .unwrap()
                    .unwrap()
                    .approval()
            })
            .collect()
    }
    fn imported(
        &mut self,
        reference: &str,
        cents: i128,
        key: &[u8],
    ) -> (BankImportWitness, Document) {
        let (witness, mut lines) = self.imported_lines(reference, &[cents], key);
        (witness, lines.remove(0))
    }
    fn imported_lines(
        &mut self,
        reference: &str,
        cents: &[i128],
        key: &[u8],
    ) -> (BankImportWitness, Vec<Document>) {
        self.imported_lines_at(reference, cents, key, day())
    }
    fn imported_lines_at(
        &mut self,
        reference: &str,
        cents: &[i128],
        key: &[u8],
        booking_date: DateDay,
    ) -> (BankImportWitness, Vec<Document>) {
        self.imported_lines_on(reference, cents, key, &vec![booking_date; cents.len()])
    }
    fn imported_lines_on(
        &mut self,
        reference: &str,
        cents: &[i128],
        key: &[u8],
        booking_dates: &[DateDay],
    ) -> (BankImportWitness, Vec<Document>) {
        assert_eq!(cents.len(), booking_dates.len());
        let statement_date = booking_dates.iter().copied().max().unwrap_or(day());
        let policy = EvidencePolicy::embedded().unwrap();
        let kind = |name| policy.kind_by_name(name).unwrap().tag;
        let source = Document {
            book_id: self.book.book_id,
            kind: kind("BankStatement"),
            mime: "text/csv".into(),
            grade: 3,
            retrieved_by: OWNER,
            bytes: format!(
                "Exact statement {}; amounts {cents:?}; reference {reference}",
                String::from_utf8_lossy(key)
            )
            .into_bytes(),
        };
        let mut lines = Vec::new();
        for (index, amount) in cents.iter().enumerate() {
            let booking_date = booking_dates[index];
            let mut w = Writer::new();
            w.bytes(LINE_DOMAIN)
                .fixed(&source.oid().0)
                .u64(1)
                .u32(u32::try_from(index + 1).unwrap())
                .i32(booking_date.0)
                .i32(booking_date.0)
                .u8(1)
                .u32(self.usd.0)
                .i128(*amount)
                .str("Bank customer")
                .str(reference);
            lines.push(Document {
                book_id: self.book.book_id,
                kind: kind("Other"),
                mime: fa_journal::import::bank::BANK_LINE_MIME.into(),
                grade: 3,
                retrieved_by: OWNER,
                bytes: w.finish().unwrap(),
            });
        }
        let manifest = BankImportManifest {
            book_id: self.book.book_id,
            account: account_vid(self.book.book_id, "1000"),
            format: BankFormat::Csv,
            statement_oid: source.oid(),
            statement_commit: source.doc_commit(),
            unit: self.usd,
            sequence_number: 1,
            statement_date,
            opening_balance: 0,
            closing_balance: cents.iter().sum(),
            line_oids: lines.iter().map(Document::oid).collect(),
            csv_layout: None,
            predecessor: None,
        };
        let document = Document {
            book_id: self.book.book_id,
            kind: kind("Workpaper"),
            mime: fa_journal::import::bank::BANK_MANIFEST_MIME.into(),
            grade: 3,
            retrieved_by: OWNER,
            bytes: manifest.canonical_bytes().unwrap(),
        };
        let mut documents = lines.clone();
        documents.extend([source, document.clone()]);
        let request = ImportRequest {
            principal: OWNER,
            source: IntakeSource::Upload { principal: OWNER },
            idempotency_key: key.to_vec(),
            effective_date: statement_date,
            description: seal(&self.book, "bank import"),
            documents,
        };
        let cx = self.cx();
        let receipt = self
            .runtime
            .block_on(fa_journal::import::import_run_in_store(
                &mut self.db,
                &cx,
                &self.book,
                &cap(OWNER),
                &self.store,
                request,
            ))
            .unwrap()
            .unwrap();
        let witness =
            BankImportWitness::capture(&self.db, self.book.book_id, &document, &receipt.receipt)
                .unwrap()
                .unwrap();
        (witness, lines)
    }
    fn request(
        &self,
        import: BankImportWitness,
        line: Document,
        entry_ref: EntryRef,
        leg_ordinal: u16,
    ) -> BankMatchRequest {
        self.request_as_candidate(import, line, entry_ref, leg_ordinal, u64::from(leg_ordinal))
    }
    fn request_as_candidate(
        &self,
        import: BankImportWitness,
        line: Document,
        entry_ref: EntryRef,
        leg_ordinal: u16,
        candidate_ordinal: u64,
    ) -> BankMatchRequest {
        let oid = Oid(domain_digest(LINE_DOMAIN, &[&line.bytes]));
        let decision_card = fa_policy::decide_bank_match(
            None,
            [0; 32],
            oid.0,
            vec![DecisionCandidate {
                action: "match_entry_ordinal".into(),
                parameter: i128::from(candidate_ordinal),
                analytic_score: 1_500_000_000 - i128::from(candidate_ordinal),
            }],
            vec![
                DecisionFeature {
                    name: format!("cand.{candidate_ordinal}.date_delta_days"),
                    value: 0,
                    advisory: false,
                },
                DecisionFeature {
                    name: format!("cand.{candidate_ordinal}.ref_exact"),
                    value: 1,
                    advisory: false,
                },
                DecisionFeature {
                    name: format!("cand.{candidate_ordinal}.cp_exact"),
                    value: 0,
                    advisory: false,
                },
            ],
            BenefitInterval {
                lower_bps: 0,
                upper_bps: 2_000,
            },
        );
        let mut request = BankMatchRequest {
            import,
            predecessors: Vec::new(),
            lines: vec![line.clone()],
            line,
            entry_ref,
            leg_ordinal,
            source_known_at: self.head(),
            date_window_days: 3,
            candidate_ordinal,
            proposer: OWNER,
            proposal_digest: [0; 32],
            decision_card,
        };
        rebind(&mut request);
        request
    }
    fn confirm(
        &mut self,
        capability: &Capability,
        request: BankMatchRequest,
    ) -> Result<fa_journal::bank::BankMatchRecorded, Refusal> {
        let cx = self.cx();
        self.runtime
            .block_on(confirm_bank_match(
                &mut self.db,
                &cx,
                &self.book,
                capability,
                request,
            ))
            .unwrap()
    }
    fn read(
        &mut self,
        vid: VId,
        at: Option<CommitSeq>,
    ) -> Result<Option<fa_journal::bank::BankMatchRecorded>, Refusal> {
        let cx = self.cx();
        self.runtime
            .block_on(read_bank_match(
                &mut self.db,
                &cx,
                &self.book,
                &cap(CONFIRMER),
                vid,
                at,
                None,
            ))
            .unwrap()
    }
    fn claims(
        &mut self,
        at: Option<CommitSeq>,
    ) -> Result<Vec<fa_journal::bank::BankMatchRecorded>, Refusal> {
        let cx = self.cx();
        self.runtime
            .block_on(read_bank_match_claims(
                &mut self.db,
                &cx,
                &self.book,
                &cap(CONFIRMER),
                at,
            ))
            .unwrap()
    }
    fn write(&mut self, batch: WriteBatch) {
        let cx = self.cx();
        self.runtime
            .block_on(self.db.write(&cx.commit(), batch))
            .unwrap();
    }
    fn reverse(&mut self, target: EntryRef) -> EntryRef {
        let (original, _) = read_entry(&self.db, target.vid).unwrap().unwrap();
        let mut proposal = original.proposal.clone();
        proposal.class = EntryClass::REVERSAL;
        proposal.idempotency_key = b"reverse-cash".to_vec();
        proposal.supersession = vec![Supersession {
            target,
            kind: SupersessionKind::Reverses,
            reason_code: 1,
        }];
        for leg in &mut proposal.legs {
            leg.side = if leg.side == Side::Debit {
                Side::Credit
            } else {
                Side::Debit
            };
            leg.settles.clear();
        }
        proposal.unit_totals = EntryPayload::fold_unit_totals(&proposal.legs).unwrap();
        let request = PostRequest {
            proposal,
            approvals: Vec::new(),
            plan_certificate: None,
            capability: cap(OWNER),
        };
        let cx = self.cx();
        self.runtime
            .block_on(post(&mut self.db, &cx, &self.book, request))
            .unwrap()
            .unwrap()
            .entry_ref()
    }
}

fn seal(book: &BookContext, text: &str) -> Erasable<String> {
    Erasable::seal(
        &text.to_string(),
        None,
        &book.seal_key,
        [107; 32],
        [108; 24],
    )
}

fn rebind(request: &mut BankMatchRequest) {
    let oid = Oid(domain_digest(LINE_DOMAIN, &[&request.line.bytes]));
    let card = request.decision_card.canonical_bytes().unwrap();
    let mut w = Writer::new();
    w.bytes(PROPOSAL_DOMAIN)
        .list(&[oid], |w, oid| {
            w.fixed(&oid.0);
        })
        .list(&[request.entry_ref], |w, entry| {
            w.u128(entry.vid.0).fixed(&entry.entry_digest);
        })
        .opt(Some(&request.candidate_ordinal), |w, ordinal| {
            w.u64(*ordinal);
        })
        .u8(0)
        .bytes(&card)
        .u128(request.proposer.0)
        .u8(0);
    request.proposal_digest = domain_digest(PROPOSAL_DOMAIN, &[&w.finish().unwrap()]);
}

#[test]
fn a_requires_dry_run_token_cannot_publish_an_unrehearsed_bank_confirmation() {
    let mut h = Harness::new();
    let entry = h.entry(&[10_000], "WIRE-17", b"cash");
    let (import, line) = h.imported(" wire-17 ", 10_000, b"statement");
    let request = h.request(import, line, entry, 0);
    let before = h.head();
    let ordinary = cap(CONFIRMER);
    let refused = h
        .confirm(&ordinary.clone().with_requires_dry_run(), request.clone())
        .unwrap_err();
    assert_eq!(
        (refused.code, refused.exit),
        (refusal::code::CAPABILITY, exit::SAFETY)
    );
    assert!(refused.message.contains("requires_dry_run"));
    assert_eq!(h.head(), before);
    let recorded = h.confirm(&ordinary, request).unwrap();
    assert_eq!(recorded.recorded_at.0, before.0 + 1);
    assert_eq!(exact(&recorded).entry_ref, entry);
    assert_eq!(recorded.confirmation.confirmed_by, CONFIRMER);
}

#[test]
fn native_confirmation_retains_the_original_fact_across_retries_and_historical_reads() {
    let mut h = Harness::new();
    let entry = h.entry(&[10_000], "WIRE-17", b"cash");
    let (import, line) = h.imported(" wire-17 ", 10_000, b"statement");
    let source = h.head();
    let request = h.request(import, line, entry, 0);
    let recorded = h.confirm(&cap(CONFIRMER), request.clone()).unwrap();
    assert!(!recorded.already_recorded);
    assert_eq!(recorded.recorded_at.0, source.0 + 1);
    assert_eq!(recorded.confirmation.confirmed_by, CONFIRMER);
    assert_eq!(recorded.confirmation.proposer, OWNER);
    assert_eq!(exact(&recorded).entry_ref, entry);
    assert_eq!(recorded.confirmation.source_known_at, source);
    let mut invalid_profile = recorded.confirmation.clone();
    invalid_profile.confirming_profile = Profile::System;
    assert!(
        fa_journal::bank::BankMatchConfirmation::decode(
            &invalid_profile.canonical_bytes().unwrap()
        )
        .is_err()
    );
    assert_eq!(
        recorded.match_vid,
        bank_match_vid(h.book.book_id, request.import.manifest().statement_oid, 1)
    );
    let publications: Vec<_> = h.db.delta_since(source).unwrap().collect();
    assert_eq!(publications.len(), 1, "one native publication");
    let mut vertices = 0;
    let mut matches = 0;
    let mut citations = 0;
    let mut memberships = 0;
    for coordinate in publications[0].coordinate_entries() {
        for row in &coordinate.rows {
            match row {
                DeltaRow::CreateVertex { .. } => vertices += 1,
                DeltaRow::CreateEdge { relation, .. } => match *relation {
                    relation::MATCHES => matches += 1,
                    relation::CITES => citations += 1,
                    relation::IN_BOOK => memberships += 1,
                    other => panic!("unexpected confirmation relation {other:?}"),
                },
                other => panic!("confirmation changed an existing native fact: {other:?}"),
            }
        }
    }
    assert_eq!(
        (vertices, matches, citations, memberships),
        (2, 1, 6, 2),
        "registered bank_match_confirmation effects: two vertices and nine edges"
    );
    let retry = h.confirm(&cap(VId(9)), request).unwrap();
    assert!(retry.already_recorded);
    assert_eq!(retry.confirmation, recorded.confirmation);
    assert_eq!(retry.match_digest, recorded.match_digest);
    assert_eq!(retry.recorded_at, recorded.recorded_at);
    assert_eq!(h.head(), recorded.recorded_at);
    assert_eq!(h.db.delta_since(recorded.recorded_at).unwrap().count(), 0);
    assert!(h.read(recorded.match_vid, Some(source)).unwrap().is_none());
    assert_eq!(h.read(recorded.match_vid, None).unwrap().unwrap(), recorded);
    assert_eq!(
        h.head(),
        recorded.recorded_at,
        "both reads are side effect free"
    );
}

#[test]
fn a_maximum_statement_confirms_with_a_compact_record_and_a_real_external_manifest() {
    let mut h = Harness::new();
    let entry = h.entry(&[10_000], "WIRE", b"cash");
    let amounts: Vec<_> = (0..fa_journal::import::bank::MAX_BANK_LINES)
        .map(|index| 10_000 + i128::try_from(index).unwrap())
        .collect();
    let (import, lines) = h.imported_lines("WIRE", &amounts, b"maximum-statement");
    assert_eq!(lines.len(), 1_022);
    let manifest = import.manifest().clone();
    let manifest_oid = import.manifest_oid();
    let manifest_bytes = manifest.canonical_bytes().unwrap();
    assert!(manifest_bytes.len() > 16 * 1_024);
    assert!(matches!(
        document_record(&h.db, &manifest_oid)
            .unwrap()
            .unwrap()
            .storage,
        Storage::External { .. }
    ));
    let retained = h
        .runtime
        .block_on(fetch_document(&h.db, &h.cx(), &h.store, &manifest_oid))
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(retained.bytes, manifest_bytes);
    let mut request = h.request(import, lines[0].clone(), entry, 0);
    request.lines = lines;
    let before = h.head();
    let recorded = h.confirm(&cap(CONFIRMER), request.clone()).unwrap();
    assert_eq!(recorded.recorded_at.0, before.0 + 1);
    assert!(recorded.confirmation.canonical_bytes().unwrap().len() < 1_024);
    let cx = h.cx();
    let read = h
        .runtime
        .block_on(read_bank_match(
            &mut h.db,
            &cx,
            &h.book,
            &cap(CONFIRMER),
            recorded.match_vid,
            None,
            Some(&manifest),
        ))
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(read, recorded);
    assert_eq!(
        h.claims(None).unwrap(),
        vec![recorded.clone()],
        "an external manifest cannot hide an immutable occupied cash leg"
    );
    assert!(h.confirm(&cap(VId(9)), request).unwrap().already_recorded);
    assert_eq!(h.head(), recorded.recorded_at);
    let lower = metadata_cap(VId(11));
    let history = h.history(&lower, None).unwrap();
    assert_eq!(history.active, vec![recorded.clone()]);
    let released = h.unmatch(&lower, decision_ref(&recorded)).unwrap();
    let history = h.history(&lower, None).unwrap();
    assert_eq!(history.confirmations, vec![recorded.clone()]);
    assert_eq!(history.unmatches, vec![released]);
    assert!(history.active.is_empty());
    assert_eq!(
        h.history(&lower, Some(recorded.recorded_at))
            .unwrap()
            .active,
        vec![recorded],
        "metadata history and correction need no external-manifest bytes or Privileged"
    );
}

#[test]
fn separate_actual_cash_legs_can_confirm_but_one_cash_leg_cannot_be_spent_twice() {
    let mut h = Harness::new();
    let entry = h.entry(&[10_000, 20_000], "WIRE", b"two-legs");
    let (first_import, first_line) = h.imported("WIRE", 10_000, b"first");
    let first = h.request(first_import, first_line, entry, 0);
    h.confirm(&cap(CONFIRMER), first).unwrap();
    let (second_import, second_line) = h.imported("WIRE", 20_000, b"second");
    let second = h.request(second_import, second_line, entry, 1);
    let matched_second = h.confirm(&cap(CONFIRMER), second).unwrap();
    assert_eq!(exact(&matched_second).leg_ordinal, 1);
    let (third_import, third_line) = h.imported("WIRE", 10_000, b"third");
    let third = h.request(third_import, third_line, entry, 0);
    let before = h.head();
    assert_eq!(
        h.confirm(&cap(CONFIRMER), third).unwrap_err().code,
        refusal::code::IDEMPOTENCY_CONFLICT
    );
    assert_eq!(h.head(), before);
}

/// What the exact law or a person takes of a cash leg no later match takes
/// again: one leg for one line, several legs for one deposit, and one leg that
/// the bank split over several lines.
#[test]
fn a_leg_or_part_of_a_leg_is_matched_only_once_across_all_three_shapes() {
    use selection_tests::leg;

    fn assert_taken(h: &Harness, before: CommitSeq, refused: &Refusal, message: &str) {
        assert_eq!(
            (refused.code, refused.exit),
            (refusal::code::IDEMPOTENCY_CONFLICT, exit::CONFLICT),
            "{}",
            refused.message
        );
        assert!(refused.message.contains(message), "{}", refused.message);
        assert_eq!(h.head(), before, "a refused match records nothing");
    }
    let occupied = "already has an active confirmation";
    let mut h = Harness::new();
    let receipts = h.entry(&[10_000, 4_000], "WIRE", b"receipts");
    let other = h.entry(&[6_000], "COUNTER", b"counter-sales");
    let invoice = h.entry(&[9_000], "INVOICE", b"invoice");

    // The exact law takes a whole leg for one line.
    let (exact_import, exact_line) = h.imported("WIRE", 10_000, b"one-to-one");
    let request = h.request(exact_import.clone(), exact_line.clone(), receipts, 0);
    let one_to_one = h.confirm(&cap(CONFIRMER), request).unwrap();
    let (import, line) = h.imported("CARD 4411", 10_000, b"same-leg");
    let before = h.head();
    let refused = h
        .propose(&cap(OWNER), &import, &[line], &[leg(receipts, 0, None)])
        .unwrap_err();
    assert_taken(&h, before, &refused, "leave 0.00 USD of it");
    let deposit = [leg(receipts, 1, None), leg(other, 0, None)];
    let refused = h
        .propose(&cap(OWNER), &exact_import, &[exact_line], &deposit)
        .unwrap_err();
    assert_taken(&h, before, &refused, occupied);

    // A person takes several legs for one deposit.
    let (import, line) = h.imported("DEPOSIT 7", 10_000, b"batch");
    let batch = h.select(&import, &[line], &deposit);
    assert_eq!(batch.len(), 1);
    let (import, line) = h.imported("WIRE", 4_000, b"exact-after-batch");
    let before = h.head();
    let request = h.request(import, line, receipts, 1);
    let refused = h.confirm(&cap(CONFIRMER), request).unwrap_err();
    assert_taken(&h, before, &refused, occupied);

    // The bank split one payment, and part of the leg is left.
    let (import, lines) = h.imported_lines("PART", &[5_000, 3_000], b"split");
    let split = h.select(&import, &lines, &[leg(invoice, 0, Some(8_000))]);
    assert_eq!(split.len(), 2);
    assert_eq!(split[0].recorded_at, split[1].recorded_at);
    let (import, line) = h.imported("INVOICE", 9_000, b"exact-after-split");
    let before = h.head();
    let request = h.request(import, line, invoice, 0);
    let refused = h.confirm(&cap(CONFIRMER), request).unwrap_err();
    assert_taken(&h, before, &refused, occupied);

    let (import, rest) = h.imported_lines("REST", &[2_000, 1_000, 1_000], b"rest");
    let before = h.head();
    let refused = h
        .propose(
            &cap(OWNER),
            &import,
            &rest[..1],
            &[leg(invoice, 0, Some(2_000))],
        )
        .unwrap_err();
    assert_taken(
        &h,
        before,
        &refused,
        "leave 10.00 USD of it, not the selected 20.00 USD",
    );
    // Two proposals may wait for the same rest, and only one is confirmed.
    let part = [leg(invoice, 0, Some(1_000))];
    let first = h.propose(&cap(OWNER), &import, &rest[1..2], &part).unwrap();
    let second = h.propose(&cap(OWNER), &import, &rest[2..], &part).unwrap();
    let last = h
        .confirm_proposal(&cap(CONFIRMER), &import, &rest[1..2], first.proposal.entry)
        .unwrap();
    let before = h.head();
    let refused = h
        .confirm_proposal(&cap(CONFIRMER), &import, &rest[2..], second.proposal.entry)
        .unwrap_err();
    assert_taken(&h, before, &refused, "leave 0.00 USD of it");

    let mut taken = std::collections::BTreeMap::new();
    let active = h.claims(None).unwrap();
    for leg in active
        .iter()
        .flat_map(|matched| matched.confirmation.legs())
    {
        let amounts: &mut Vec<_> = taken
            .entry((leg.entry_ref.vid, leg.leg_ordinal))
            .or_default();
        amounts.push(leg.part.map(|part| part.taken));
    }
    for amounts in taken.values_mut() {
        amounts.sort_unstable();
    }
    let expected = std::collections::BTreeMap::from([
        ((receipts.vid, 0), vec![None]),
        ((receipts.vid, 1), vec![Some(4_000)]),
        ((other.vid, 0), vec![Some(6_000)]),
        (
            (invoice.vid, 0),
            vec![Some(1_000), Some(3_000), Some(5_000)],
        ),
    ]);
    assert_eq!(taken, expected);
    let recorded = [&one_to_one, &batch[0], &split[0], &split[1], &last[0]];
    assert_eq!(active.len(), recorded.len());
    assert!(recorded.iter().all(|matched| active.contains(matched)));

    // The law counts claims by itself, from the retained documents alone. It
    // admits what the kernel confirmed and refuses what the kernel refused.
    let mut law = LedgerLegClaimTracker::default();
    for matched in [&batch[0], &split[0], &last[0]] {
        let selected = matched.confirmation.selected().unwrap();
        law.apply(&h.stated(selected.proposal_document)).unwrap();
    }
    assert_eq!(law.remaining_leg_mantissa(invoice, 0, 9_000), 0);
    law.apply(&h.stated(second.proposal.document)).unwrap_err();
}

#[test]
fn batch_source_verification_binds_each_confirmation_to_its_prefix_and_own_manifest() {
    let mut h = Harness::new();
    let entry = h.entry(&[10_000, 20_000], "WIRE", b"two-legs");
    let (import, line) = h.imported("WIRE", 10_000, b"first");
    let first_manifest = import.manifest().clone();
    let first = h.request(import, line, entry, 0);
    let first = h.confirm(&cap(CONFIRMER), first).unwrap();
    let (import, line) = h.imported("WIRE", 20_000, b"second");
    let second_manifest = import.manifest().clone();
    let second = h.request(import, line, entry, 1);
    let second = h.confirm(&cap(CONFIRMER), second).unwrap();
    let head = h.head();
    let cx = PurposeContexts::narrow_runtime_root(&h.root);
    let mut verify = |at, requests: &[(&BankMatchRecorded, &BankImportManifest)]| {
        h.runtime
            .block_on(fa_journal::bank::verify_bank_match_sources(
                &mut h.db,
                &cx,
                &h.book,
                &cap(CONFIRMER),
                at,
                requests,
            ))
            .unwrap()
    };
    let both = [(&first, &first_manifest), (&second, &second_manifest)];
    verify(head, &both).unwrap();
    verify(first.recorded_at, &both[..1]).unwrap();
    assert_eq!(
        verify(first.recorded_at, &both).unwrap_err().code,
        refusal::code::BANK_MATCH_DRIFT
    );
    assert_eq!(
        verify(
            head,
            &[(&first, &first_manifest), (&second, &first_manifest)]
        )
        .unwrap_err()
        .code,
        refusal::code::IDEMPOTENCY_CONFLICT
    );
    let mut altered = second.clone();
    altered.confirmation.proposer = VId(123);
    assert_eq!(
        verify(head, &[(&altered, &second_manifest)])
            .unwrap_err()
            .code,
        refusal::code::BANK_MATCH_DRIFT
    );
    assert_eq!(h.head(), head);
}

#[test]
fn available_claims_reindex_actual_legs_and_preserve_saved_legacy_proposals() {
    for legacy_index in [false, true] {
        let mut h = Harness::new();
        let entry = h.entry(&[10_000, 20_000, 30_000], "WIRE", b"three-cash-legs");
        let (import, line) = h.imported("WIRE", 10_000, b"first-statement");
        let first = h.request(import, line, entry, 0);
        let unconfirmed_at = h.head();
        assert!(h.claims(None).unwrap().is_empty());
        let first_recorded = h.confirm(&cap(CONFIRMER), first.clone()).unwrap();
        let (import, line) = h.imported("WIRE", 20_000, b"second-statement");
        // Available index 1 now names actual leg 2. A saved raw index 1
        // still names actual leg 1, and must never silently select leg 2.
        let index = if legacy_index { 1 } else { 0 };
        let second = h.request_as_candidate(import, line, entry, 1, index);
        assert_eq!(h.claims(None).unwrap(), vec![first_recorded.clone()]);
        assert!(h.claims(Some(unconfirmed_at)).unwrap().is_empty());
        let recorded = h.confirm(&cap(CONFIRMER), second).unwrap();
        assert_eq!(exact(&recorded).entry_ref, entry);
        assert_eq!(exact(&recorded).leg_ordinal, 1);
        assert_eq!(exact(&recorded).candidate_ordinal, index);
        assert_eq!(
            h.claims(None).unwrap(),
            vec![first_recorded.clone(), recorded.clone()]
        );
        assert_eq!(
            h.claims(Some(first_recorded.recorded_at)).unwrap(),
            vec![first_recorded.clone()]
        );
        let before_retry = h.head();
        let retry = h.confirm(&cap(VId(9)), first).unwrap();
        assert!(retry.already_recorded);
        assert_eq!(retry.confirmation, first_recorded.confirmation);
        assert_eq!(h.head(), before_retry);
    }
}

#[test]
fn resumed_selection_excludes_both_confirmed_lines_and_cash_legs_at_its_own_prefix() {
    let mut h = Harness::new();
    let first_entry = h.entry(&[10_000], "WIRE", b"first-day");
    let later = DateDay::from_ymd(2026, 3, 17).unwrap();
    let mut proposal = h.entry_payload(&[10_000], "WIRE", b"second-day");
    proposal.effective_date = later;
    let cx = h.cx();
    let second_entry = h
        .runtime
        .block_on(post(
            &mut h.db,
            &cx,
            &h.book,
            PostRequest {
                proposal,
                approvals: Vec::new(),
                plan_certificate: None,
                capability: cap(OWNER),
            },
        ))
        .unwrap()
        .unwrap()
        .entry_ref();
    let (import, lines) =
        h.imported_lines_on("WIRE", &[10_000, 10_000], b"two-days", &[day(), later]);
    let mut first = h.request(import.clone(), lines[0].clone(), first_entry, 0);
    first.lines = lines.clone();
    first.date_window_days = 0;
    let original_prefix = h.head();
    h.confirm(&cap(CONFIRMER), first).unwrap();

    // At the old prefix a wider search is still ambiguous. A later
    // confirmation must not be applied retroactively to that proposal.
    let mut historical =
        h.request_as_candidate(import.clone(), lines[1].clone(), second_entry, 0, 1);
    historical.lines = lines.clone();
    historical.source_known_at = original_prefix;
    let before = h.head();
    assert_eq!(
        h.confirm(&cap(CONFIRMER), historical).unwrap_err().code,
        refusal::code::BANK_MATCH
    );
    assert_eq!(h.head(), before);

    // At the new prefix only line 2 and its cash leg remain available.
    // Without either exclusion, this wider window is still ambiguous.
    let mut second = h.request_as_candidate(import, lines[1].clone(), second_entry, 0, 0);
    second.lines = lines;
    let recorded = h.confirm(&cap(CONFIRMER), second).unwrap();
    assert_eq!(recorded.confirmation.line_ordinal, 2);
    assert_eq!(exact(&recorded).entry_ref, second_entry);
    assert_eq!(exact(&recorded).leg_ordinal, 0);
    assert_eq!(h.claims(None).unwrap().len(), 2);
}

#[test]
fn hidden_claim_births_never_make_a_remaining_proposal_appear_available() {
    for remove in [false, true] {
        let mut h = Harness::new();
        let entry = h.entry(&[10_000, 20_000], "WIRE", b"cash");
        let (import, line) = h.imported("WIRE", 10_000, b"first");
        let first = h.request(import, line, entry, 0);
        let recorded = h.confirm(&cap(CONFIRMER), first).unwrap();
        let claim = bank_matched_leg_vid(h.book.book_id, entry.vid, 0);
        let mut damage = WriteBatch::new(relation::CITES);
        if remove {
            damage.delete_vertex(recorded.match_vid);
            damage.delete_vertex(claim);
        } else {
            damage.set_vertex_label(recorded.match_vid, label::BANK_MATCH, false);
            damage.set_vertex_label(claim, label::BANK_MATCHED_LEG, false);
        }
        h.write(damage);
        assert_eq!(
            h.claims(None).unwrap_err().code,
            refusal::code::BANK_MATCH_DRIFT
        );
        assert_eq!(
            h.claims(Some(recorded.recorded_at)).unwrap(),
            vec![recorded]
        );
        let (import, line) = h.imported("WIRE", 20_000, b"remaining");
        let remaining = h.request(import, line, entry, 1);
        let before = h.head();
        assert_eq!(
            h.confirm(&cap(CONFIRMER), remaining).unwrap_err().code,
            refusal::code::BANK_MATCH_DRIFT
        );
        assert_eq!(h.head(), before);
    }
}

#[test]
fn exact_native_eligibility_rejects_wrong_amount_reference_direction_ordinal_and_coordinate() {
    let mut h = Harness::new();
    let entry = h.entry(&[10_000], "WIRE", b"cash");
    let (import, line) = h.imported("WIRE", 10_001, b"bad-amount");
    let amount = h.request(import, line, entry, 0);
    let (import, line) = h.imported("OTHER", 10_000, b"bad-reference");
    let reference = h.request(import, line, entry, 0);
    let (import, line) = h.imported("WIRE", 10_000, b"correct");
    let valid = h.request(import, line, entry, 0);
    let mut missing_leg = valid.clone();
    missing_leg.leg_ordinal = 200;
    let mut non_cash = valid.clone();
    non_cash.leg_ordinal = 1;
    let mut future = valid.clone();
    future.source_known_at = CommitSeq(h.head().0 + 1);
    let mut digest = valid.clone();
    digest.proposal_digest[0] ^= 1;
    let before = h.head();
    for request in [amount, reference, missing_leg, non_cash, future, digest] {
        assert_eq!(
            h.confirm(&cap(CONFIRMER), request).unwrap_err().code,
            refusal::code::BANK_MATCH
        );
        assert_eq!(h.head(), before);
    }
    h.confirm(&cap(CONFIRMER), valid).unwrap();
}

#[test]
fn concurrent_preparations_cannot_confirm_the_same_cash_leg_for_two_statements() {
    let mut h = Harness::new();
    let entry = h.entry(&[10_000], "WIRE", b"cash");
    let (first_import, first_line) = h.imported("WIRE", 10_000, b"first");
    let (second_import, second_line) = h.imported("WIRE", 10_000, b"second");
    let first = h.request(first_import, first_line, entry, 0);
    let second = h.request(second_import, second_line, entry, 0);
    let cx = h.cx();
    let BankMatchPreparation::Ready(first) =
        prepare_bank_match(&mut h.db, &cx, &h.book, &cap(CONFIRMER), first)
            .unwrap()
            .unwrap()
    else {
        panic!("fresh first confirmation");
    };
    let BankMatchPreparation::Ready(second) =
        prepare_bank_match(&mut h.db, &cx, &h.book, &cap(CONFIRMER), second)
            .unwrap()
            .unwrap()
    else {
        panic!("fresh second confirmation");
    };
    let first = h
        .runtime
        .block_on(first.commit(&mut h.db, &cx))
        .unwrap()
        .unwrap();
    let failure = h
        .runtime
        .block_on(second.commit(&mut h.db, &cx))
        .unwrap()
        .unwrap_err();
    assert_eq!(failure.code, refusal::code::CONFLICT);
    assert_eq!(h.head(), first.recorded_at);
}

#[test]
fn prepared_bank_confirmation_rechecks_expiry_at_publication() {
    // An independent document moves the frontier without changing any source,
    // policy, revocation or claim witness. The same preparation remains valid
    // one frontier before expiry and must refuse at the exact expiry frontier.
    for remaining_frontiers in [1_u64, 2] {
        let mut h = Harness::new();
        let entry = h.entry(&[10_000], "WIRE", b"cash");
        let (import, line) = h.imported("WIRE", 10_000, b"statement");
        let request = h.request(import, line, entry, 0);
        let source = h.head();
        let expires_at = CommitSeq(source.0 + remaining_frontiers);
        let capability = cap(CONFIRMER).expiring_at(expires_at);
        let match_vid = bank_match_vid(h.book.book_id, request.import.manifest().statement_oid, 1);
        let claim_vid = bank_matched_leg_vid(h.book.book_id, entry.vid, 0);
        let cx = h.cx();
        let BankMatchPreparation::Ready(prepared) =
            prepare_bank_match(&mut h.db, &cx, &h.book, &capability, request.clone())
                .unwrap()
                .unwrap()
        else {
            panic!("fresh confirmation must prepare before expiry");
        };
        assert_eq!(h.head(), source, "preparation publishes nothing");
        let unrelated = Document {
            bytes: b"Unrelated evidence retained after bank-match preparation".to_vec(),
            ..h.evidence.clone()
        };
        h.runtime
            .block_on(add_document(&mut h.db, &cx, &h.book, &unrelated))
            .unwrap()
            .unwrap();
        let before = h.head();
        assert_eq!(before, CommitSeq(source.0 + 1));
        let result = h.runtime.block_on(prepared.commit(&mut h.db, &cx)).unwrap();
        if remaining_frontiers == 1 {
            assert_eq!(before, expires_at);
            let refused = result.unwrap_err();
            assert_eq!(
                (refused.code, refused.exit),
                (fa_policy::denial::code::EXPIRED, refusal::exit::SAFETY)
            );
            assert_eq!(h.head(), before);
            assert!(h.db.vertex(match_vid).unwrap().is_none());
            assert!(h.db.vertex(claim_vid).unwrap().is_none());
            assert_eq!(h.db.delta_since(before).unwrap().count(), 0);
            // An expired preparation did not consume either claim. A fresh
            // admission under current authority can still confirm the request.
            let recorded = h.confirm(&cap(CONFIRMER), request).unwrap();
            assert_eq!(recorded.match_vid, match_vid);
            assert_eq!(recorded.recorded_at, CommitSeq(before.0 + 1));
        } else {
            assert_eq!(CommitSeq(before.0 + 1), expires_at);
            let recorded = result.unwrap();
            assert_eq!(recorded.recorded_at, CommitSeq(before.0 + 1));
            assert_eq!(recorded.match_vid, match_vid);
            assert_eq!(exact(&recorded).entry_ref, entry);
            assert_eq!(recorded.confirmation.source_known_at, source);
            assert_eq!(
                recorded.confirmation.capability_commitment,
                capability.commitment().unwrap()
            );
            assert!(h.db.vertex(claim_vid).unwrap().is_some());
            assert_eq!(h.read(match_vid, None).unwrap(), Some(recorded));
        }
    }
}

#[test]
fn prepared_bank_confirmation_preserves_its_revocation_witness() {
    let mut h = Harness::new();
    let entry = h.entry(&[10_000], "WIRE", b"cash");
    let (import, line) = h.imported("WIRE", 10_000, b"statement");
    let request = h.request(import, line, entry, 0);
    let match_vid = bank_match_vid(h.book.book_id, request.import.manifest().statement_oid, 1);
    let claim_vid = bank_matched_leg_vid(h.book.book_id, entry.vid, 0);
    let capability = cap(CONFIRMER);
    let cx = h.cx();
    let BankMatchPreparation::Ready(prepared) =
        prepare_bank_match(&mut h.db, &cx, &h.book, &capability, request.clone())
            .unwrap()
            .unwrap()
    else {
        panic!("fresh confirmation must prepare before revocation");
    };
    let revocation = RevocationRequest {
        capability: Capability::embedded(OWNER, &["issue_capability"]).unwrap(),
        revoked: capability.commitment().unwrap(),
        effective_date: day(),
        idempotency_key: b"revoke-prepared-bank-confirmer".to_vec(),
        description: seal(&h.book, "revoke prepared bank confirmer"),
    };
    h.runtime
        .block_on(revoke_capability(&mut h.db, &cx, &h.book, revocation))
        .unwrap()
        .unwrap();
    let before = h.head();
    let refused = h
        .runtime
        .block_on(prepared.commit(&mut h.db, &cx))
        .unwrap()
        .unwrap_err();
    assert_eq!(
        (refused.code, refused.exit),
        (refusal::code::CONFLICT, refusal::exit::CONFLICT)
    );
    assert_eq!(h.head(), before);
    assert!(h.db.vertex(match_vid).unwrap().is_none());
    assert!(h.db.vertex(claim_vid).unwrap().is_none());
    assert_eq!(h.db.delta_since(before).unwrap().count(), 0);
    let refused = h.confirm(&capability, request).unwrap_err();
    assert_eq!(
        (refused.code, refused.exit),
        (fa_policy::denial::code::REVOKED, refusal::exit::SAFETY)
    );
    assert_eq!(h.head(), before);
}

#[test]
fn confirmation_and_claim_damage_fail_closed_without_rewriting_earlier_facts() {
    for attack in 0..4 {
        let mut h = Harness::new();
        let entry = h.entry(&[10_000], "WIRE", b"cash");
        let (import, line) = h.imported("WIRE", 10_000, b"statement");
        let request = h.request(import, line, entry, 0);
        let recorded = h.confirm(&cap(CONFIRMER), request.clone()).unwrap();
        let claim = bank_matched_leg_vid(h.book.book_id, entry.vid, 0);
        let mut damage = WriteBatch::new(relation::CITES);
        match attack {
            0 => {
                damage.delete_vertex(recorded.match_vid);
            }
            1 => {
                damage.set_vertex_label(recorded.match_vid, label::BANK_MATCH, false);
            }
            2 => {
                damage.delete_vertex(claim);
            }
            _ => {
                damage.set_vertex_property(
                    recorded.match_vid,
                    property::FA_DIGEST,
                    Some(CanonicalScalar::bytes(vec![0; 32]).unwrap()),
                );
            }
        }
        h.write(damage);
        let before = h.head();
        assert_eq!(
            h.read(recorded.match_vid, None).unwrap_err().code,
            refusal::code::BANK_MATCH_DRIFT
        );
        assert_eq!(
            h.read(recorded.match_vid, Some(recorded.recorded_at))
                .unwrap()
                .unwrap(),
            recorded
        );
        assert_eq!(h.head(), before);
        assert!(h.confirm(&cap(CONFIRMER), request).is_err());
        assert_eq!(h.head(), before);
    }
}

#[test]
fn a_confirmed_migration_leg_requires_its_run_at_the_selected_prefix() {
    for remove_run in [false, true] {
        // The opening period is natively born Locked before this book's
        // March go-live; the migration follows its real approved lifecycle.
        let mut h = Harness::with_opening_date(Some(DateDay::from_ymd(2026, 3, 1).unwrap()));
        let opening = DateDay::from_ymd(2026, 1, 1).unwrap();
        let evidence = Document {
            book_id: h.book.book_id,
            kind: EvidencePolicy::embedded()
                .unwrap()
                .kind_by_name("Spreadsheet")
                .unwrap()
                .tag,
            mime: "text/csv".into(),
            grade: 3,
            retrieved_by: OWNER,
            bytes: b"account,unit,mantissa\n1000,USD,30000\n4000,USD,-30000\n".to_vec(),
        };
        let cx = h.cx();
        h.runtime
            .block_on(add_document(&mut h.db, &cx, &h.book, &evidence))
            .unwrap()
            .unwrap();
        let body = RunBody {
            book_id: h.book.book_id,
            run_key: "bank-opening".into(),
            source_system: "legacy-bank".into(),
            mode: RunMode::OpeningOnly,
            trial_balance: evidence.oid(),
            opening_date: opening,
            lines: vec![
                TrialBalanceLine {
                    account_code: "1000".into(),
                    unit: h.usd,
                    mantissa: 30_000,
                },
                TrialBalanceLine {
                    account_code: "4000".into(),
                    unit: h.usd,
                    mantissa: -30_000,
                },
            ],
            periods: Vec::new(),
            detail_base: Vec::new(),
            sole_opening_source: false,
        };
        let migration_cap = Capability::embedded(OWNER, &["post", "migrate"]).unwrap();
        let open = RunControlRequest {
            proposal: open_proposal(
                &h.book,
                OWNER,
                &body,
                vec![evidence.evidence_ref(1)],
                b"open-bank-migration",
                seal(&h.book, "open bank migration"),
            )
            .unwrap(),
            capability: migration_cap.clone(),
            approvals: Vec::new(),
        };
        h.runtime
            .block_on(open_run(&mut h.db, &cx, &h.book, &body, open))
            .unwrap()
            .unwrap();
        let mut proposal = h.entry_payload(&[10_000, 20_000], "WIRE", b"migrated-cash");
        proposal.class = EntryClass::MIGRATION;
        proposal.effective_date = opening;
        proposal.effective_period = Some(PeriodRef {
            calendar: h.book.calendar.id.clone(),
            code: "FY2026-OPEN".into(),
        });
        proposal.origin = EntryOrigin::Migration {
            run_ref: body.vid(),
            source_system: body.source_system.clone(),
            source_id: seal(&h.book, "legacy cash opening"),
            source_recorded_at_ns: None,
            source_entered_by: None,
            source_approved_by: None,
            batch_oid: evidence.oid(),
        };
        proposal.evidence = vec![evidence.evidence_ref(1)];
        let approvals = h.approve(proposal.proposal_digest().unwrap());
        let request = PostRequest {
            proposal,
            approvals,
            plan_certificate: None,
            capability: migration_cap.clone(),
        };
        let entry = h
            .runtime
            .block_on(post(&mut h.db, &cx, &h.book, request))
            .unwrap()
            .unwrap()
            .entry_ref();
        let proposal = plan_run_transition(
            &h.db,
            &h.book,
            body.vid(),
            fa_journal::migration::kind::FINALIZE,
            OWNER,
            b"finalize-bank-migration",
            seal(&h.book, "finalize bank migration"),
        )
        .unwrap()
        .unwrap();
        let approvals = h.approve(proposal.proposal_digest().unwrap());
        h.runtime
            .block_on(transition_run(
                &mut h.db,
                &cx,
                &h.book,
                RunControlRequest {
                    proposal,
                    capability: migration_cap,
                    approvals,
                },
            ))
            .unwrap()
            .unwrap();
        let (import, lines) =
            h.imported_lines_at("WIRE", &[10_000, 20_000], b"opening-statement", opening);
        let mut first = h.request(import.clone(), lines[0].clone(), entry, 0);
        first.lines = lines.clone();
        let mut second = h.request(import, lines[1].clone(), entry, 1);
        second.lines = lines;
        let recorded = h.confirm(&cap(CONFIRMER), first.clone()).unwrap();
        let BankMatchPreparation::Ready(prepared) =
            prepare_bank_match(&mut h.db, &cx, &h.book, &cap(CONFIRMER), second)
                .unwrap()
                .unwrap()
        else {
            panic!("the distinct migrated cash leg is still available");
        };
        assert_eq!(h.read(recorded.match_vid, None).unwrap().unwrap(), recorded);
        let mut damage = WriteBatch::new(relation::IN_MIGRATION_RUN);
        if remove_run {
            damage.delete_vertex(body.vid());
        } else {
            damage.set_vertex_property(
                body.vid(),
                property::STATE,
                Some(RunState::Abandoned.scalar()),
            );
        }
        h.write(damage);
        let damaged_at = h.head();
        assert_eq!(
            h.read(recorded.match_vid, None).unwrap_err().code,
            refusal::code::BANK_MATCH_DRIFT
        );
        assert_eq!(
            h.confirm(&cap(CONFIRMER), first).unwrap_err().code,
            refusal::code::BANK_MATCH_DRIFT
        );
        assert_eq!(
            h.read(recorded.match_vid, Some(recorded.recorded_at))
                .unwrap()
                .unwrap(),
            recorded,
            "a later damaged run cannot rewrite the valid original confirmation"
        );
        assert_eq!(
            h.runtime
                .block_on(prepared.commit(&mut h.db, &cx))
                .unwrap()
                .unwrap_err()
                .code,
            refusal::code::CONFLICT,
            "publication must retain the migration-run visibility witness"
        );
        assert_eq!(h.head(), damaged_at);
    }
}

#[test]
fn current_authority_and_privileged_source_admission_win_over_requested_history() {
    let mut h = Harness::new();
    let entry = h.entry(&[10_000], "WIRE", b"cash");
    let (import, line) = h.imported("WIRE", 10_000, b"statement");
    let valid = h.request(import, line, entry, 0);
    let before = h.head();
    let lower = Capability::embedded(CONFIRMER, &["read", "reconcile"]).unwrap();
    let refusal = h.confirm(&lower, valid.clone()).unwrap_err();
    assert_eq!(refusal.code, fa_journal::refusal::code::CAPABILITY);
    assert_eq!(refusal.exit, fa_journal::refusal::exit::SAFETY);
    let cx = h.cx();
    let refusal = h
        .runtime
        .block_on(read_bank_match_claims(
            &mut h.db,
            &cx,
            &h.book,
            &lower,
            Some(CommitSeq(u64::MAX)),
        ))
        .unwrap()
        .unwrap_err();
    assert_eq!(refusal.code, fa_journal::refusal::code::CAPABILITY);
    let system = Capability::new(
        CONFIRMER,
        Profile::System,
        &[Op::Read, Op::Reconcile, Op::Privileged],
        OWNER,
    )
    .unwrap();
    let refused = h.confirm(&system, valid.clone()).unwrap_err();
    assert_eq!(refused.code, fa_policy::denial::code::SOD);
    assert_eq!(refused.exit, refusal::exit::SAFETY);
    assert!(
        refused.message.contains("System-profile capability"),
        "{refused:?}"
    );
    assert_eq!(refused.cite, "sod_policy.toml#bank_match_confirmer");
    assert!(refused.fix.contains("Human"), "{refused:?}");
    let expired = cap(CONFIRMER).expiring_at(before);
    let mut malformed = valid;
    malformed.line.bytes = b"invalid source".to_vec();
    malformed.source_known_at = CommitSeq(0);
    assert!(
        h.confirm(&expired, malformed)
            .unwrap_err()
            .message
            .contains("expir")
    );
    assert_eq!(h.head(), before);
}

#[test]
fn native_selection_rejects_synthetic_cards_over_ambiguous_or_incomplete_source_sets() {
    let mut h = Harness::new();
    let entry = h.entry(&[10_000, 10_000], "WIRE", b"ambiguous-cash");
    let (import, line) = h.imported("WIRE", 10_000, b"single-line");
    // The public caller supplies a perfectly replayable card mentioning just
    // candidate 0. The native historical universe still contains two legs.
    let request = h.request(import, line, entry, 0);
    let before = h.head();
    assert_eq!(
        h.confirm(&cap(CONFIRMER), request).unwrap_err().code,
        refusal::code::BANK_MATCH
    );
    assert_eq!(h.head(), before);

    let mut h = Harness::new();
    let entry = h.entry(&[10_000], "WIRE", b"cash");
    let (import, lines) = h.imported_lines("WIRE", &[10_000, 10_000], b"competing-lines");
    let mut request = h.request(import, lines[0].clone(), entry, 0);
    let before = h.head();
    assert_eq!(
        h.confirm(&cap(CONFIRMER), request.clone())
            .unwrap_err()
            .code,
        refusal::code::BANK_MATCH,
        "omitting the second retained line cannot manufacture uniqueness"
    );
    request.lines = lines;
    assert_eq!(
        h.confirm(&cap(CONFIRMER), request).unwrap_err().code,
        refusal::code::BANK_MATCH,
        "including both lines exposes the competing claim on one cash leg"
    );
    assert_eq!(h.head(), before);

    let mut h = Harness::new();
    let entry = h.entry(&[10_000, 20_000], "WIRE", b"distinct-cash");
    let (import, line) = h.imported("WIRE", 10_000, b"statement");
    let mut request = h.request(import, line, entry, 0);
    request.candidate_ordinal = 1;
    rebind(&mut request);
    let before = h.head();
    assert_eq!(
        h.confirm(&cap(CONFIRMER), request).unwrap_err().code,
        refusal::code::BANK_MATCH,
        "a syntactically valid proposal cannot relabel the actual candidate coordinate"
    );
    assert_eq!(h.head(), before);
}

#[test]
fn deleting_a_later_native_reversal_cannot_revive_an_old_cash_proposal() {
    let mut h = Harness::new();
    let entry = h.entry(&[10_000], "WIRE", b"cash");
    let (import, line) = h.imported("WIRE", 10_000, b"statement");
    let request = h.request(import, line, entry, 0);
    let reversed = h.reverse(entry);
    assert_eq!(reversed.vid, fa_journal::rows::reversal_vid(entry.vid));
    assert_eq!(
        h.confirm(&cap(CONFIRMER), request.clone())
            .unwrap_err()
            .code,
        refusal::code::BANK_MATCH
    );
    let mut damage = WriteBatch::new(relation::CITES);
    damage.delete_vertex(reversed.vid);
    h.write(damage);
    let before = h.head();
    assert_eq!(
        h.confirm(&cap(CONFIRMER), request).unwrap_err().code,
        refusal::code::BANK_MATCH_DRIFT
    );
    assert_eq!(h.head(), before);
}

impl Harness {
    fn history(
        &mut self,
        capability: &Capability,
        at: Option<CommitSeq>,
    ) -> Result<BankMatchHistory, Refusal> {
        let cx = self.cx();
        self.runtime
            .block_on(bank_match_history(
                &mut self.db,
                &cx,
                &self.book,
                capability,
                at,
                None,
            ))
            .unwrap()
    }

    fn unmatch(
        &mut self,
        capability: &Capability,
        target: BankDecisionRef,
    ) -> Result<BankUnmatchRecorded, Refusal> {
        let cx = self.cx();
        self.runtime
            .block_on(unmatch_bank_match(
                &mut self.db,
                &cx,
                &self.book,
                capability,
                BankUnmatchRequest {
                    target,
                    reason: "matched to the wrong receipt".into(),
                },
            ))
            .unwrap()
    }
}

/// What only the exact law records.
fn exact(recorded: &BankMatchRecorded) -> &ExactBankMatch {
    recorded.confirmation.exact().unwrap()
}

/// The claim vertex of the one leg an exact match takes.
fn leg_claim(confirmation: &BankMatchConfirmation) -> VId {
    let claims = confirmation.leg_claim_vids();
    assert_eq!(claims.len(), 1);
    claims[0]
}

/// How often the line, and the one leg, were claimed before.
fn generations(recorded: &BankMatchRecorded) -> (u64, u64) {
    let legs = recorded.confirmation.legs();
    assert_eq!(legs.len(), 1);
    (recorded.confirmation.line_generation(), legs[0].generation)
}

fn decision_ref(recorded: &BankMatchRecorded) -> BankDecisionRef {
    BankDecisionRef {
        vid: recorded.match_vid,
        digest: recorded.match_digest,
    }
}

fn release_ref(recorded: &BankUnmatchRecorded) -> BankDecisionRef {
    BankDecisionRef {
        vid: recorded.unmatch_vid,
        digest: recorded.unmatch_digest,
    }
}

fn metadata_cap(principal: VId) -> Capability {
    Capability::embedded(principal, &["read", "reconcile"]).unwrap()
}

#[test]
fn a_requires_dry_run_token_cannot_publish_an_unrehearsed_bank_unmatch() {
    let mut h = Harness::new();
    let entry = h.entry(&[10_000], "WIRE", b"cash");
    let (import, line) = h.imported("WIRE", 10_000, b"statement");
    let request = h.request(import, line, entry, 0);
    let original = h.confirm(&cap(CONFIRMER), request).unwrap();
    let row = h.db.vertex(original.match_vid).unwrap();
    let before = h.head();
    let ordinary = metadata_cap(CONFIRMER);
    let refusal = h
        .unmatch(
            &ordinary.clone().with_requires_dry_run(),
            decision_ref(&original),
        )
        .unwrap_err();
    assert_eq!(
        (refusal.code, refusal.exit),
        (refusal::code::CAPABILITY, exit::SAFETY)
    );
    assert!(refusal.message.contains("requires_dry_run"));
    assert_eq!(h.head(), before);
    assert_eq!(h.db.vertex(original.match_vid).unwrap(), row);
    let corrected = h.unmatch(&ordinary, decision_ref(&original)).unwrap();
    assert_eq!(corrected.recorded_at.0, before.0 + 1);
    assert_eq!(h.db.vertex(original.match_vid).unwrap(), row);
}

#[test]
fn agent_operator_may_read_bank_history_but_cannot_record_a_human_correction() {
    let mut h = Harness::new();
    let entry = h.entry(&[10_000], "WIRE", b"cash");
    let (import, line) = h.imported("WIRE", 10_000, b"statement");
    let request = h.request(import, line, entry, 0);
    let confirmed = h.confirm(&cap(CONFIRMER), request).unwrap();
    let human = metadata_cap(VId(9));
    let agent = human
        .clone()
        .with_operator_kind(fa_policy::OperatorKind::Agent)
        .unwrap();
    assert_eq!(agent.profile(), Profile::Human);
    assert_eq!(agent.sod_profile(), Profile::Agent);
    let before = h.head();
    for target in [
        decision_ref(&confirmed),
        BankDecisionRef {
            vid: VId(0),
            digest: [0; 32],
        },
    ] {
        let refused = h.unmatch(&agent, target).unwrap_err();
        assert_eq!(
            (refused.code, refused.exit),
            (fa_policy::denial::code::SOD, refusal::exit::SAFETY)
        );
        assert!(
            refused.message.contains("Agent-profile capability"),
            "{refused}"
        );
        assert_eq!(refused.cite, "sod_policy.toml#bank_match_corrector");
        assert_eq!(h.head(), before);
    }
    let history = h.history(&agent, None).unwrap();
    assert_eq!(history.active, vec![confirmed.clone()]);
    assert!(history.unmatches.is_empty());
    assert_eq!(h.head(), before);

    let corrected = h.unmatch(&human, decision_ref(&confirmed)).unwrap();
    assert_eq!(corrected.unmatch.unmatched_by, human.holder());
    assert_eq!(corrected.unmatch.unmatching_profile, Profile::Human);
    assert_eq!(corrected.recorded_at, CommitSeq(before.0 + 1));
    let after = h.head();
    let refused = h.unmatch(&agent, decision_ref(&confirmed)).unwrap_err();
    assert_eq!(refused.code, fa_policy::denial::code::SOD);
    assert_eq!(h.head(), after, "a retry still requires a human operator");
    let history = h.history(&agent, None).unwrap();
    assert!(history.active.is_empty());
    assert_eq!(history.confirmations, vec![confirmed]);
    assert_eq!(history.unmatches, vec![corrected]);
    assert_eq!(h.head(), after);
}

#[test]
fn explicit_unmatch_preserves_original_facts_and_reconfirms_with_immutable_generations() {
    let mut h = Harness::new();
    let entry = h.entry(&[10_000], "WIRE", b"cash");
    let (import, line) = h.imported("WIRE", 10_000, b"statement");
    let request = h.request(import, line, entry, 0);
    let first = h.confirm(&cap(CONFIRMER), request.clone()).unwrap();
    let original_match = h.db.vertex(first.match_vid).unwrap().unwrap();
    let original_claim =
        h.db.vertex(leg_claim(&first.confirmation))
            .unwrap()
            .unwrap();

    let released = h
        .unmatch(&metadata_cap(VId(9)), decision_ref(&first))
        .unwrap();
    assert_eq!(released.recorded_at.0, first.recorded_at.0 + 1);
    assert_eq!(released.unmatch.unmatched_by, VId(9));
    assert_eq!(released.unmatch.unmatching_profile, Profile::Human);
    assert_eq!(
        released.unmatch.reason.as_deref(),
        Some("matched to the wrong receipt")
    );
    // The published v1.0 record had no reason and stays readable byte for byte.
    let mut published = released.unmatch.clone();
    published.reason = None;
    assert_eq!(published.canonical_bytes().unwrap().len(), 140);
    for release in [&released.unmatch, &published] {
        assert_eq!(
            &BankUnmatch::decode(&release.canonical_bytes().unwrap()).unwrap(),
            release
        );
    }
    let publications: Vec<_> = h.db.delta_since(first.recorded_at).unwrap().collect();
    assert_eq!(publications.len(), 1);
    let mut vertices = 0;
    let mut edges = Vec::new();
    for coordinate in publications[0].coordinate_entries() {
        for row in &coordinate.rows {
            match row {
                DeltaRow::CreateVertex { labels, .. } => {
                    vertices += 1;
                    assert_eq!(labels.as_slice(), [label::BANK_UNMATCH]);
                }
                DeltaRow::CreateEdge { relation, .. } => edges.push(*relation),
                other => panic!("Unmatch changed an earlier native fact: {other:?}"),
            }
        }
    }
    edges.sort();
    let mut expected = vec![relation::SUPERSEDES, relation::CITES, relation::IN_BOOK];
    expected.sort();
    assert_eq!((vertices, edges), (1, expected));
    assert!(
        h.history(&metadata_cap(OWNER), None)
            .unwrap()
            .active
            .is_empty()
    );
    assert_eq!(
        h.history(&metadata_cap(OWNER), Some(first.recorded_at))
            .unwrap()
            .active,
        vec![first.clone()]
    );

    let mut fresh = request.clone();
    fresh.source_known_at = h.head();
    let second = h.confirm(&cap(CONFIRMER), fresh).unwrap();
    assert_eq!(generations(&second), (1, 1));
    let lineage = exact(&second).lineage.as_ref().unwrap();
    assert_eq!(lineage.previous_line_unmatch, Some(release_ref(&released)));
    assert_eq!(lineage.previous_leg_unmatch, Some(release_ref(&released)));
    assert_ne!(first.match_vid, second.match_vid);
    assert_ne!(
        leg_claim(&first.confirmation),
        leg_claim(&second.confirmation)
    );
    assert_eq!(
        h.db.vertex(first.match_vid).unwrap().unwrap(),
        original_match
    );
    assert_eq!(
        h.db.vertex(leg_claim(&first.confirmation))
            .unwrap()
            .unwrap(),
        original_claim
    );
    assert_eq!(h.read(first.match_vid, None).unwrap().unwrap(), first);
    assert_eq!(h.read(second.match_vid, None).unwrap().unwrap(), second);
    let state = h.history(&metadata_cap(OWNER), None).unwrap();
    assert_eq!(state.confirmations, vec![first.clone(), second.clone()]);
    assert_eq!(state.unmatches, vec![released.clone()]);
    assert_eq!(state.active, vec![second.clone()]);

    let before = h.head();
    let retry = h.confirm(&cap(VId(10)), request).unwrap();
    assert!(retry.already_recorded);
    assert_eq!(retry.match_vid, first.match_vid);
    assert_eq!(retry.confirmation, first.confirmation);
    assert_eq!(retry.recorded_at, first.recorded_at);
    let retry = h
        .unmatch(&metadata_cap(VId(10)), decision_ref(&first))
        .unwrap();
    assert!(retry.already_recorded);
    assert_eq!(retry.unmatch, released.unmatch);
    assert_eq!(retry.recorded_at, released.recorded_at);
    assert_eq!(h.head(), before);
    assert_eq!(
        h.history(&metadata_cap(OWNER), None).unwrap().active,
        vec![second]
    );
}

#[test]
fn line_and_cash_generations_advance_independently_across_statement_reassignment() {
    let mut h = Harness::new();
    let entry = h.entry(&[10_000], "WIRE", b"cash");
    let (a_import, a_line) = h.imported("WIRE", 10_000, b"a");
    let (b_import, b_line) = h.imported("WIRE", 10_000, b"b");
    let a_request = h.request(a_import, a_line, entry, 0);
    let a = h.confirm(&cap(CONFIRMER), a_request.clone()).unwrap();
    let released_a = h.unmatch(&metadata_cap(OWNER), decision_ref(&a)).unwrap();
    let b_request = h.request(b_import, b_line, entry, 0);
    let b = h.confirm(&cap(CONFIRMER), b_request).unwrap();
    assert_eq!(generations(&b), (0, 1));
    let lineage = exact(&b).lineage.as_ref().unwrap();
    assert_eq!(lineage.previous_line_unmatch, None);
    assert_eq!(lineage.previous_leg_unmatch, Some(release_ref(&released_a)));
    let released_b = h.unmatch(&metadata_cap(OWNER), decision_ref(&b)).unwrap();
    let mut request = a_request;
    request.source_known_at = h.head();
    let a_again = h.confirm(&cap(CONFIRMER), request).unwrap();
    assert_eq!(generations(&a_again), (1, 2));
    let lineage = exact(&a_again).lineage.as_ref().unwrap();
    assert_eq!(
        lineage.previous_line_unmatch,
        Some(release_ref(&released_a))
    );
    assert_eq!(lineage.previous_leg_unmatch, Some(release_ref(&released_b)));
    let latest =
        h.db.delta_since(released_b.recorded_at)
            .unwrap()
            .next()
            .unwrap();
    let mut edges = 0;
    for coordinate in latest.coordinate_entries() {
        for row in &coordinate.rows {
            if matches!(row, DeltaRow::CreateEdge { .. }) {
                edges += 1;
            }
        }
    }
    assert_eq!(
        edges, 11,
        "both distinct preceding releases have strong CITES"
    );
    let state = h.history(&metadata_cap(OWNER), None).unwrap();
    assert_eq!(state.confirmations.len(), 3);
    assert_eq!(state.unmatches.len(), 2);
    assert_eq!(state.active, vec![a_again]);
}

#[test]
fn released_cash_still_has_one_atomic_next_claim_under_competing_preparations() {
    let mut h = Harness::new();
    let entry = h.entry(&[10_000], "WIRE", b"cash");
    let (a_import, a_line) = h.imported("WIRE", 10_000, b"a");
    let (b_import, b_line) = h.imported("WIRE", 10_000, b"b");
    let mut a_request = h.request(a_import, a_line, entry, 0);
    let first = h.confirm(&cap(CONFIRMER), a_request.clone()).unwrap();
    h.unmatch(&metadata_cap(OWNER), decision_ref(&first))
        .unwrap();
    a_request.source_known_at = h.head();
    let b_request = h.request(b_import, b_line, entry, 0);
    let cx = h.cx();
    let BankMatchPreparation::Ready(a) =
        prepare_bank_match(&mut h.db, &cx, &h.book, &cap(CONFIRMER), a_request)
            .unwrap()
            .unwrap()
    else {
        panic!("released line should prepare its next generation")
    };
    let BankMatchPreparation::Ready(b) =
        prepare_bank_match(&mut h.db, &cx, &h.book, &cap(CONFIRMER), b_request)
            .unwrap()
            .unwrap()
    else {
        panic!("new line should prepare against the released cash")
    };
    let winner = h
        .runtime
        .block_on(b.commit(&mut h.db, &cx))
        .unwrap()
        .unwrap();
    let refused = h
        .runtime
        .block_on(a.commit(&mut h.db, &cx))
        .unwrap()
        .unwrap_err();
    assert_eq!(refused.code, refusal::code::CONFLICT);
    assert_eq!(h.head(), winner.recorded_at);
    let history = h.history(&metadata_cap(OWNER), None).unwrap();
    assert_eq!(
        history.confirmations.len(),
        2,
        "the loser publishes neither line nor cash claim"
    );
    assert_eq!(history.active, vec![winner]);
}

#[test]
fn correction_requires_exact_target_and_fresh_review_but_old_requests_remain_retries() {
    let mut h = Harness::new();
    let entry = h.entry(&[10_000], "WIRE", b"cash");
    let (import, line) = h.imported("WIRE", 10_000, b"statement");
    let request = h.request(import, line, entry, 0);
    let first = h.confirm(&cap(CONFIRMER), request.clone()).unwrap();
    let mut wrong = decision_ref(&first);
    wrong.digest[0] ^= 1;
    let before = h.head();
    assert_eq!(
        h.unmatch(&metadata_cap(OWNER), wrong).unwrap_err().code,
        refusal::code::BANK_MATCH
    );
    let system = Capability::new(
        CONFIRMER,
        Profile::System,
        &[Op::Read, Op::Reconcile],
        OWNER,
    )
    .unwrap();
    let refused = h.unmatch(&system, decision_ref(&first)).unwrap_err();
    assert_eq!(refused.code, fa_policy::denial::code::SOD);
    assert_eq!(refused.exit, refusal::exit::SAFETY);
    assert!(
        refused.message.contains("System-profile capability"),
        "{refused:?}"
    );
    assert_eq!(refused.cite, "sod_policy.toml#bank_match_corrector");
    assert!(refused.fix.contains("Human"), "{refused:?}");
    assert_eq!(h.head(), before);
    h.unmatch(&metadata_cap(OWNER), decision_ref(&first))
        .unwrap();
    let mut stale = request.clone();
    stale.proposer = VId(11);
    rebind(&mut stale);
    let before = h.head();
    assert_eq!(
        h.confirm(&cap(CONFIRMER), stale).unwrap_err().code,
        refusal::code::BANK_MATCH
    );
    assert_eq!(h.head(), before);
    assert!(
        h.confirm(&cap(CONFIRMER), request)
            .unwrap()
            .already_recorded
    );
    assert!(
        h.history(&metadata_cap(OWNER), None)
            .unwrap()
            .active
            .is_empty()
    );
    assert_eq!(h.head(), before);
}

#[test]
fn deleted_relabelled_rewritten_or_restored_corrections_cannot_change_claim_history() {
    for attack in 0..4 {
        let mut h = Harness::new();
        let entry = h.entry(&[10_000], "WIRE", b"cash");
        let (import, line) = h.imported("WIRE", 10_000, b"statement");
        let request = h.request(import, line, entry, 0);
        let first = h.confirm(&cap(CONFIRMER), request.clone()).unwrap();
        let released = h
            .unmatch(&metadata_cap(OWNER), decision_ref(&first))
            .unwrap();
        let mut fresh = request.clone();
        fresh.source_known_at = h.head();
        let original = h.db.vertex(released.unmatch_vid).unwrap().unwrap();
        let mut damage = WriteBatch::new(relation::SUPERSEDES);
        match attack {
            0 => {
                damage.delete_vertex(released.unmatch_vid);
            }
            1 => {
                damage.set_vertex_label(released.unmatch_vid, label::BANK_UNMATCH, false);
            }
            _ => {
                let mut forged = released.unmatch.clone();
                forged.unmatched_by = VId(99);
                damage.set_vertex_property(
                    released.unmatch_vid,
                    property::FA_PAYLOAD,
                    Some(CanonicalScalar::bytes(forged.canonical_bytes().unwrap()).unwrap()),
                );
                damage.set_vertex_property(
                    released.unmatch_vid,
                    property::FA_DIGEST,
                    Some(CanonicalScalar::bytes(forged.digest().unwrap().to_vec()).unwrap()),
                );
            }
        }
        h.write(damage);
        if attack == 3 {
            let mut restore = WriteBatch::new(relation::SUPERSEDES);
            for (key, value) in scalar_props(&original.props).unwrap() {
                restore.set_vertex_property(released.unmatch_vid, key, Some(value));
            }
            h.write(restore);
        }
        let damaged_at = h.head();
        let prior = h
            .history(&metadata_cap(OWNER), Some(released.recorded_at))
            .unwrap();
        assert!(prior.active.is_empty());
        assert_eq!(prior.unmatches, vec![released.clone()]);
        assert_eq!(
            h.history(&metadata_cap(OWNER), None).unwrap_err().code,
            refusal::code::BANK_MATCH_DRIFT
        );
        assert_eq!(
            h.unmatch(&metadata_cap(OWNER), decision_ref(&first))
                .unwrap_err()
                .code,
            refusal::code::BANK_MATCH_DRIFT,
            "even an exact correction retry authenticates complete immutable births"
        );
        assert_eq!(
            h.confirm(&cap(CONFIRMER), fresh).unwrap_err().code,
            refusal::code::BANK_MATCH_DRIFT
        );
        assert_eq!(
            h.confirm(&cap(CONFIRMER), request).unwrap_err().code,
            refusal::code::BANK_MATCH_DRIFT
        );
        assert_eq!(h.head(), damaged_at);
    }
}

#[test]
fn metadata_history_honors_pinned_read_scope_and_current_revocation_without_privileged() {
    let mut h = Harness::new();
    let entry = h.entry(&[10_000], "WIRE", b"cash");
    let (import, line) = h.imported("WIRE", 10_000, b"statement");
    let request = h.request(import, line, entry, 0);
    let first = h.confirm(&cap(CONFIRMER), request).unwrap();
    let pinned = metadata_cap(VId(9)).known_at_most(first.recorded_at);
    assert_eq!(
        admit_bank_match_history(&h.db, &h.book, &pinned, Some(first.recorded_at))
            .unwrap()
            .unwrap(),
        first.recorded_at
    );
    assert!(
        admit_bank_match_history(&h.db, &h.book, &pinned, None)
            .unwrap()
            .is_err()
    );
    assert_eq!(
        h.history(&pinned, Some(first.recorded_at)).unwrap().active,
        vec![first.clone()]
    );
    h.unmatch(&metadata_cap(OWNER), decision_ref(&first))
        .unwrap();
    assert!(h.history(&pinned, None).is_err());
    assert!(h.unmatch(&pinned, decision_ref(&first)).is_err());
    assert_eq!(
        h.history(&pinned, Some(first.recorded_at)).unwrap().active,
        vec![first.clone()]
    );
    let cx = h.cx();
    let revocation = RevocationRequest {
        capability: Capability::embedded(OWNER, &["issue_capability"]).unwrap(),
        revoked: pinned.commitment().unwrap(),
        effective_date: day(),
        idempotency_key: b"revoke-bank-metadata-reader".to_vec(),
        description: seal(&h.book, "revoke bank metadata reader"),
    };
    h.runtime
        .block_on(revoke_capability(&mut h.db, &cx, &h.book, revocation))
        .unwrap()
        .unwrap();
    let before = h.head();
    let refusal = h.history(&pinned, Some(first.recorded_at)).unwrap_err();
    assert!(refusal.message.contains("revoked"));
    assert_eq!(refusal.exit, refusal::exit::SAFETY);
    assert_eq!(h.head(), before);
}

fn candidate_at(request: &mut BankMatchRequest, ordinal: u64) {
    let line = Oid(domain_digest(LINE_DOMAIN, &[&request.line.bytes]));
    request.candidate_ordinal = ordinal;
    request.decision_card = fa_policy::decide_bank_match(
        None,
        [0; 32],
        line.0,
        vec![DecisionCandidate {
            action: "match_entry_ordinal".into(),
            parameter: i128::from(ordinal),
            analytic_score: 1_500_000_000 - i128::from(ordinal),
        }],
        vec![
            DecisionFeature {
                name: format!("cand.{ordinal}.date_delta_days"),
                value: 0,
                advisory: false,
            },
            DecisionFeature {
                name: format!("cand.{ordinal}.ref_exact"),
                value: 1,
                advisory: false,
            },
            DecisionFeature {
                name: format!("cand.{ordinal}.cp_exact"),
                value: 0,
                advisory: false,
            },
        ],
        BenefitInterval {
            lower_bps: 0,
            upper_bps: 2_000,
        },
    );
    rebind(request);
}

#[test]
fn prior_active_claims_filter_eligibility_without_changing_native_candidate_ordinals() {
    let mut h = Harness::new();
    let old_cash = h.entry(&[10_000], "WIRE", b"old-cash");
    let (import, line) = h.imported("WIRE", 10_000, b"old-statement");
    let mut old_request = h.request(import, line, old_cash, 0);
    let old = h.confirm(&cap(CONFIRMER), old_request.clone()).unwrap();

    // This second, otherwise identical cash leg appears only after the first
    // was independently confirmed. Its full-universe coordinate is still one.
    let new_cash = h.entry(&[10_000], "WIRE", b"new-cash");
    let (import, line) = h.imported("WIRE", 10_000, b"new-statement");
    let mut new_request = h.request(import, line, new_cash, 0);
    candidate_at(&mut new_request, 1);
    let new = h.confirm(&cap(CONFIRMER), new_request).unwrap();
    assert_eq!(exact(&new).candidate_ordinal, 1);
    assert_eq!(exact(&new).leg_ordinal, 0);
    h.unmatch(&metadata_cap(OWNER), decision_ref(&old)).unwrap();
    old_request.source_known_at = h.head();
    let old_again = h.confirm(&cap(CONFIRMER), old_request).unwrap();
    assert_eq!(exact(&old_again).candidate_ordinal, 0);
    let history = h.history(&metadata_cap(OWNER), None).unwrap();
    assert_eq!(history.active, vec![new, old_again]);
}

#[test]
fn published_v1_zero_generation_graphs_remain_readable_correctable_and_reconfirmable() {
    // This fixture publishes the original v1.0 graph shape, including the old
    // line-to-leg MATCHES identity. Its first publication is deliberately not
    // made by the new v1.1 writer: compatibility must exercise an older fact.
    use fa_journal::evidence::document_vid;
    use fa_journal::rows::{book_root, edge_id, leg_vid, scalar_bytes, scalar_text};

    let mut h = Harness::new();
    let entry = h.entry(&[10_000], "WIRE", b"legacy-cash");
    let (import, line) = h.imported("WIRE", 10_000, b"legacy-statement");
    let mut request = h.request(import, line, entry, 0);
    let manifest = request.import.manifest();
    let capability = cap(CONFIRMER);
    let legacy = BankMatchConfirmation {
        book_id: h.book.book_id,
        manifest_oid: request.import.manifest_oid(),
        manifest_commit: request.import.predecessor().manifest_commit,
        statement_oid: manifest.statement_oid,
        statement_commit: manifest.statement_commit,
        import_run: request.import.receipt().run,
        import_receipt_hash: request.import.receipt().receipt_hash,
        import_recorded_at: request.import.receipt().recorded_at,
        account: manifest.account,
        line_document_oid: request.line.oid(),
        bank_line_oid: Oid(domain_digest(LINE_DOMAIN, &[&request.line.bytes])),
        line_ordinal: 1,
        source_known_at: request.source_known_at,
        proposer: request.proposer,
        proposal_digest: request.proposal_digest,
        decision: BankMatchDecision::Exact(Box::new(ExactBankMatch {
            entry_ref: entry,
            leg_ordinal: 0,
            date_window_days: request.date_window_days,
            candidate_ordinal: request.candidate_ordinal,
            decision_card: request.decision_card.clone(),
            lineage: None,
        })),
        confirmed_by: CONFIRMER,
        confirming_profile: Profile::Human,
        capability_commitment: capability.commitment().unwrap(),
        security_policy_epoch: fa_journal::policy::security_policy_epoch(&h.db).unwrap(),
    };
    let bytes = legacy.canonical_bytes().unwrap();
    assert_eq!(&bytes[..17], b"FA-BANK-MATCH\x01\0\0\0");
    assert_eq!(BankMatchConfirmation::decode(&bytes).unwrap(), legacy);
    let vid = bank_match_vid(h.book.book_id, legacy.statement_oid, 1);
    let claim = bank_matched_leg_vid(h.book.book_id, entry.vid, 0);
    assert_eq!((legacy.vid(), leg_claim(&legacy)), (vid, claim));
    let digest = legacy.digest().unwrap();
    let mut props = vec![
        (property::FA_PAYLOAD, scalar_bytes("legacy", bytes).unwrap()),
        (
            property::FA_DIGEST,
            scalar_bytes("legacy", digest.to_vec()).unwrap(),
        ),
        (
            property::BOOK_ID,
            scalar_bytes("legacy", h.book.book_id.0.to_vec()).unwrap(),
        ),
        (
            property::CODE,
            scalar_text("legacy", "pinned-exact-one-to-one").unwrap(),
        ),
    ];
    props.sort_by_key(|(key, _)| key.0);
    let mut wire = Writer::new();
    wire.u16(1)
        .fixed(&h.book.book_id.0)
        .u128(vid.0)
        .fixed(&digest)
        .u128(entry.vid.0)
        .fixed(&entry.entry_digest)
        .u16(0);
    let mut claim_props = vec![
        (
            property::FA_PAYLOAD,
            scalar_bytes("legacy", wire.finish().unwrap()).unwrap(),
        ),
        (
            property::FA_DIGEST,
            scalar_bytes("legacy", digest.to_vec()).unwrap(),
        ),
        (
            property::BOOK_ID,
            scalar_bytes("legacy", h.book.book_id.0.to_vec()).unwrap(),
        ),
    ];
    claim_props.sort_by_key(|(key, _)| key.0);
    let mut edge_props = vec![
        (
            property::FA_DIGEST,
            scalar_bytes("legacy", digest.to_vec()).unwrap(),
        ),
        (
            property::CODE,
            scalar_text("legacy", "pinned-exact-one-to-one").unwrap(),
        ),
    ];
    edge_props.sort_by_key(|(key, _)| key.0);
    let src = document_vid(&legacy.line_document_oid);
    let dst = leg_vid(entry.vid, 0);
    let old_edge = edge_id(relation::MATCHES, src, dst);
    let cx = h.cx();
    let mut txn = h.db.begin(&cx.txn()).unwrap();
    let mut matches = WriteBatch::new(relation::MATCHES);
    matches.create_vertex(vid, vec![label::BANK_MATCH], props);
    matches.create_vertex(claim, vec![label::BANK_MATCHED_LEG], claim_props);
    matches.add_edge(old_edge, src, dst, edge_props);
    let mut citations = WriteBatch::new(relation::CITES);
    for target in [
        document_vid(&legacy.manifest_oid),
        document_vid(&legacy.statement_oid),
        document_vid(&legacy.line_document_oid),
        legacy.import_run,
        entry.vid,
    ] {
        citations.add_edge(edge_id(relation::CITES, vid, target), vid, target, vec![]);
    }
    citations.add_edge(edge_id(relation::CITES, claim, vid), claim, vid, vec![]);
    let mut membership = WriteBatch::new(relation::IN_BOOK);
    for source in [vid, claim] {
        membership.add_edge(
            edge_id(relation::IN_BOOK, source, book_root()),
            source,
            book_root(),
            vec![],
        );
    }
    txn.write_ordered(&mut h.db, vec![matches, citations, membership])
        .unwrap();
    let recorded_at = h
        .runtime
        .block_on(txn.commit(&mut h.db, &cx.commit()))
        .unwrap();
    let recorded = BankMatchRecorded {
        match_vid: vid,
        match_digest: digest,
        recorded_at,
        already_recorded: false,
        confirmation: legacy,
    };
    assert_eq!(h.read(vid, None).unwrap().unwrap(), recorded);
    assert_eq!(
        h.history(&metadata_cap(OWNER), None).unwrap().active,
        vec![recorded.clone()]
    );
    let original_edge = h.db.edge_at(old_edge, recorded_at).unwrap().unwrap();
    let retry = h.confirm(&cap(VId(9)), request.clone()).unwrap();
    assert!(retry.already_recorded);
    assert_eq!(retry.confirmation, recorded.confirmation);
    h.unmatch(&metadata_cap(OWNER), decision_ref(&recorded))
        .unwrap();
    request.source_known_at = h.head();
    let new = h.confirm(&cap(CONFIRMER), request).unwrap();
    assert_eq!(generations(&new), (1, 1));
    assert_eq!(
        h.db.edge_at(old_edge, h.head()).unwrap().unwrap(),
        original_edge
    );
    assert_eq!(h.read(vid, None).unwrap().unwrap(), recorded);
    assert_eq!(
        h.history(&metadata_cap(OWNER), None).unwrap().active,
        vec![new]
    );
}

#[path = "bank_matches/reconciliation_guard.rs"]
mod reconciliation_guard;

#[path = "bank_matches/reconciliation_replay.rs"]
mod reconciliation_replay;
