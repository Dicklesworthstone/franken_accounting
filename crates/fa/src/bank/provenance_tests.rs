//! Durable provenance tests use the public bank wire and the real import transaction.

use super::*;
use std::path::Path;

use asupersync::runtime::{Runtime, RuntimeBuilder};
use asupersync::{Budget, Cx};
use fa_journal::import::{ImportPreparation, document_sources, encode_derivation};
use fa_journal::{AccountSpec, BookSpec};
use fa_model::{Id128, account_vid};
use fa_money::{Amount, UnitRegistry};
use fa_time::FiscalCalendar;
use fgdb::MemVfs;

use crate::{BookKeys, Entropy};

#[test]
fn required_rehearsal_refuses_bank_publication_before_current_authority() {
    fn invoke(h: &mut Harness, capability: &Capability, surface: &str, at: CommitSeq) -> Refusal {
        let cx = h.cx();
        let manifest_oid = Oid([0xee; 32]);
        match surface {
            "confirmation" => h
                .runtime
                .block_on(h.book.confirm_bank_statement_match(
                    &cx,
                    capability,
                    BankConfirmationRequest {
                        manifest_oid,
                        line_ordinal: 0,
                        proposal_digest: [0xdd; 32],
                        source_known_at: at,
                        date_window_days: 3,
                        proposer: PRINCIPAL,
                    },
                ))
                .unwrap()
                .unwrap_err(),
            "exact close" => h
                .runtime
                .block_on(h.book.reconcile_bank_statement(
                    &cx,
                    capability,
                    BankReconciliationRequest {
                        manifest_oid,
                        evaluated_known_at: at,
                    },
                ))
                .unwrap()
                .unwrap_err(),
            "outstanding close" => h
                .runtime
                .block_on(h.book.reconcile_bank_statement_with_outstanding(
                    &cx,
                    capability,
                    BankReconciliationRequest {
                        manifest_oid,
                        evaluated_known_at: at,
                    },
                    vec![BankOutstandingLeg {
                        entry_ref: fa_model::EntryRef {
                            vid: VId(0x1234),
                            entry_digest: [0xcc; 32],
                        },
                        leg_ordinal: 0,
                    }],
                ))
                .unwrap()
                .unwrap_err(),
            _ => unreachable!("named bank publication surface"),
        }
    }

    let mut h = Harness::new(164);
    let before = h.head();
    let ordinary = privileged_cap(PRINCIPAL);
    // Expiry needs the real recorded admission point. Its separate control
    // proves these entry points reach current-authority observation without
    // the rehearsal caveat; that caveat must refuse first, even for an expired
    // token or a manifest and cash leg that do not exist.
    let expired = ordinary.clone().expiring_at(before);
    for surface in ["confirmation", "exact close", "outstanding close"] {
        for capability in [
            ordinary.clone().with_requires_dry_run(),
            expired.clone().with_requires_dry_run(),
        ] {
            let refusal = invoke(&mut h, &capability, surface, before);
            assert_eq!(
                (refusal.code, refusal.exit),
                ("FA-REF-011", 7),
                "{surface}: {refusal}"
            );
            assert!(
                refusal.message.contains("requires_dry_run"),
                "{surface}: {refusal}"
            );
            assert_eq!(h.head(), before, "{surface} published despite its refusal");
        }
        let refusal = invoke(&mut h, &expired, surface, before);
        assert_eq!(
            (refusal.code, refusal.exit),
            ("FA-REF-014", 7),
            "{surface}: {refusal}"
        );
        assert_eq!(h.head(), before);
    }
}

#[test]
fn required_rehearsal_keeps_bank_matching_preparation_available() {
    let mut h = Harness::new(165);
    let imported = h.import(PRINCIPAL);
    let at = h.head();
    let cx = h.cx();
    let capability = privileged_cap(PRINCIPAL).with_requires_dry_run();
    let matched = h
        .runtime
        .block_on(h.book.match_bank_statement(
            &cx,
            &capability,
            BankMatchRequest {
                manifest_oid: imported.manifest_oid,
                known_at: Some(at),
                date_window_days: 3,
            },
        ))
        .unwrap()
        .unwrap();
    assert_eq!(matched.manifest, imported.manifest);
    assert_eq!(matched.verified_predecessors, 0);
}

#[test]
fn bank_continuity_replays_original_receipts_after_legitimate_document_custody_transfers() {
    let mut h = Harness::new(132);
    let cx = h.cx();
    let imported = h.import(PRINCIPAL);
    let context = h.book.context().clone();
    let original_receipt = imported.receipt.receipt.clone();
    for document in imported.manifest.closure(imported.manifest_oid) {
        h.runtime
            .block_on(fa_journal::transfer_custody(
                &mut h.book.db,
                &cx,
                &context,
                &cap(PRINCIPAL),
                document,
                PRINCIPAL,
                VId(719),
            ))
            .unwrap()
            .unwrap();
    }
    let document_row = h
        .book
        .db
        .vertex(fa_journal::evidence::document_vid(
            &imported.manifest.statement_oid,
        ))
        .unwrap()
        .unwrap();
    assert!(document_row.created_at > original_receipt.recorded_at);
    let before = h.head();
    let verified = captured_import(&mut h, &imported);
    assert_eq!(verified.receipt(), &original_receipt);
    let matched = h
        .runtime
        .block_on(h.book.match_bank_statement(
            &cx,
            &privileged_cap(PRINCIPAL),
            BankMatchRequest {
                manifest_oid: imported.manifest_oid,
                known_at: Some(before),
                date_window_days: 3,
            },
        ))
        .unwrap()
        .unwrap();
    assert_eq!(matched.manifest, imported.manifest);
    assert_eq!(matched.verified_predecessors, 0);
    assert_eq!(h.head(), before);

    let linked = import_selected(&mut h, NEXT_CSV, Some(imported.manifest_oid))
        .unwrap()
        .unwrap();
    assert_eq!(linked.verified_predecessors, 1);
    let previous = linked.manifest.predecessor.unwrap();
    assert_eq!(previous.receipt_hash, original_receipt.receipt_hash);
    assert_eq!(previous.recorded_at, original_receipt.recorded_at);
    assert_eq!(h.head().0, before.0 + 1);
}

const PRINCIPAL: VId = VId(717);
const PATH: &str = "bank-provenance-book";
const CSV: &str = "sequence_number,instrument_id,currency,statement_date,opening_balance,closing_balance,booking_date,value_date,side,amount,counterparty,reference\n1,BANK-OPER-01,USD,2026-03-31,1000.00,1450.00,2026-03-05,2026-03-05,CRDT,600.00,Acme Customer,WIRE-IN-1\n1,BANK-OPER-01,USD,2026-03-31,1000.00,1450.00,2026-03-10,2026-03-10,DBIT,150.00,Cloud Vendor,ACH-OUT-1\n";

fn day() -> DateDay {
    DateDay::from_ymd(2026, 3, 31).unwrap()
}

fn cap(principal: VId) -> Capability {
    Capability::embedded(principal, &["read", "post", "reconcile"]).unwrap()
}

struct Harness {
    runtime: Runtime,
    root: Cx,
    book: AsyncBook<MemVfs>,
    vfs: MemVfs,
    keys: BookKeys,
}

impl Harness {
    fn new(seed: u8) -> Self {
        let runtime = RuntimeBuilder::new().build().unwrap();
        let root = runtime.request_cx_with_budget(Budget::INFINITE);
        let cx = PurposeContexts::narrow_runtime_root(&root);
        let units = UnitRegistry::embedded().unwrap();
        let unit = units.lookup("USD").unwrap();
        let vfs = cx.commit().with_restriction(MemVfs::new).unwrap();
        let keys = BookKeys::for_development(seed);
        let mut book = runtime
            .block_on(AsyncBook::create_with_vfs(
                &cx,
                vfs.clone(),
                Path::new(PATH),
                keys.clone(),
                BookSpec {
                    book_id: Id128([seed; 16]),
                    name: "Bank provenance".into(),
                    base_unit: unit,
                    calendar: FiscalCalendar::monthly("bank", 1, 0).unwrap(),
                    time_zone_policy: None,
                    entities: Vec::new(),
                    opening_date: None,
                },
                Entropy::deterministic(u64::from(seed)),
            ))
            .unwrap();
        runtime
            .block_on(book.install_chart(
                &cx,
                &[AccountSpec {
                    code: "1000".into(),
                    name: "Cash".into(),
                    account_type: AccountType::ASSET.0,
                    normal_balance: 0,
                    is_leaf: true,
                    unit_policy: UnitPolicy::Single(unit),
                    parent_code: None,
                    limit: None,
                }],
                PRINCIPAL,
                day(),
                b"chart",
                &Capability::embedded(PRINCIPAL, &["schema_change"]).unwrap(),
            ))
            .unwrap()
            .unwrap();
        Self {
            runtime,
            root,
            book,
            vfs,
            keys,
        }
    }

    fn cx(&self) -> PurposeContexts {
        PurposeContexts::narrow_runtime_root(&self.root)
    }

    fn head(&self) -> CommitSeq {
        self.book.head(&self.cx()).unwrap()
    }

    fn import(&mut self, principal: VId) -> BankImportRecorded {
        let cx = self.cx();
        let account = account_vid(self.book.context().book_id, "1000");
        self.runtime
            .block_on(self.book.import_bank_statement(
                &cx,
                &cap(principal),
                BankImportRequest {
                    account,
                    format: BankFormat::Csv,
                    bytes: CSV.as_bytes().to_vec(),
                    previous_manifest: None,
                    expected_manifest: None,
                },
            ))
            .unwrap()
            .unwrap()
    }

    fn document(&self, kind: &str, bytes: Vec<u8>) -> Document {
        let policy = EvidencePolicy::embedded().unwrap();
        Document {
            book_id: self.book.context().book_id,
            kind: policy_kind(&policy, kind).unwrap(),
            mime: "application/octet-stream".into(),
            grade: fa_journal::upload::upload_grade(&policy, Profile::Agent).unwrap(),
            retrieved_by: PRINCIPAL,
            bytes,
        }
    }

    fn line(&self, statement_oid: Oid) -> Document {
        let line = BankStatementLine {
            statement_oid,
            statement_seq: 1,
            line_ordinal: 0,
            booking_date: day(),
            value_date: day(),
            side: Side::Credit,
            amount: Amount::new(self.book.context().units.lookup("USD").unwrap(), 50),
            counterparty: "Customer".into(),
            reference: "reference".into(),
        };
        let mut document = self.document("Other", line.canonical_bytes().unwrap());
        document.mime = LINE_MIME.into();
        document
    }

    fn prepare(
        &mut self,
        key: &[u8],
        documents: Vec<Document>,
    ) -> Box<fa_journal::import::PreparedImport> {
        let cx = self.cx();
        let request = fa_journal::ImportRequest {
            principal: PRINCIPAL,
            source: IntakeSource::Upload {
                principal: PRINCIPAL,
            },
            idempotency_key: key.to_vec(),
            effective_date: day(),
            description: self.book.seal_text(&cx, "provenance transaction").unwrap(),
            documents,
        };
        let context = self.book.context().clone();
        let preparation = self
            .runtime
            .block_on(fa_journal::import::prepare_import_in_store(
                &mut self.book.db,
                &cx,
                &context,
                &cap(PRINCIPAL),
                &self.book.blobs,
                request,
            ))
            .unwrap()
            .unwrap();
        match preparation {
            ImportPreparation::Ready(prepared) => prepared,
            ImportPreparation::AlreadyRecorded(_) => panic!("fresh transaction expected"),
        }
    }
}

#[test]
fn bank_import_projects_native_sources_in_one_counted_publication() {
    let mut h = Harness::new(121);
    let before = h.head();
    let vertices_before = h.book.db.vertices_at(before).unwrap().len();
    let edges_before = h.book.db.edges_at(before).unwrap().len();
    let imported = h.import(PRINCIPAL);
    let after = h.head();
    let costs = fa_registry::g0::OperationCosts::embedded().unwrap();
    let operation = costs.class("bank_statement_import").unwrap();
    assert_eq!(after.0 - before.0, u64::from(operation.today_transactions));
    assert_eq!(after.0, before.0 + 1);
    assert_eq!(imported.receipt.receipt.document_count, 4);
    assert_eq!(
        h.book.db.vertices_at(after).unwrap().len() - vertices_before,
        10,
        "four documents and receipts, one ImportControl, and its atomic outcome claim"
    );
    assert_eq!(h.book.db.edges_at(after).unwrap().len() - edges_before, 13);

    let edges = h.book.db.edges_at(after).unwrap();
    let derived: Vec<_> = edges
        .iter()
        .filter(|edge| edge.entry.relation == fa_model::symbols::relation::DERIVED_FROM)
        .collect();
    assert_eq!(derived.len(), 5);
    for line in &imported.manifest.line_oids {
        assert!(derived.iter().any(|edge| {
            edge.entry.src == fa_journal::evidence::document_vid(line)
                && edge.entry.dst
                    == fa_journal::evidence::document_vid(&imported.manifest.statement_oid)
        }));
    }
    for parent in imported
        .manifest
        .line_oids
        .iter()
        .chain(std::iter::once(&imported.manifest.statement_oid))
    {
        assert!(derived.iter().any(|edge| {
            edge.entry.src == fa_journal::evidence::document_vid(&imported.manifest_oid)
                && edge.entry.dst == fa_journal::evidence::document_vid(parent)
        }));
    }
    let same = h.import(VId(718));
    assert!(same.receipt.already_recorded);
    assert_eq!(same.receipt.receipt, imported.receipt.receipt);
    assert_eq!(h.head(), after);

    let cx = h.cx();
    drop(h.book);
    h.book = h
        .runtime
        .block_on(AsyncBook::open_with_vfs(
            &cx,
            h.vfs.clone(),
            Path::new(PATH),
            h.keys.clone(),
            Entropy::deterministic(122),
        ))
        .unwrap();
    let match_capability =
        Capability::embedded(PRINCIPAL, &["read", "reconcile", "privileged"]).unwrap();
    let replay = h
        .runtime
        .block_on(h.book.match_bank_statement(
            &cx,
            &match_capability,
            BankMatchRequest {
                manifest_oid: imported.manifest_oid,
                known_at: Some(after),
                date_window_days: 3,
            },
        ))
        .unwrap()
        .unwrap();
    assert_eq!(replay.manifest, imported.manifest);
    assert_eq!(replay.lines.len(), 2);
    assert_eq!(h.head(), after, "replaying native sources stays read-only");
}

#[test]
fn bank_import_dedup_refuses_a_deleted_modern_outcome_claim() {
    for linked in [false, true] {
        let mut h = Harness::new(if linked { 167 } else { 166 });
        let previous = linked.then(|| h.import(PRINCIPAL).manifest_oid);
        let raw = if linked { NEXT_CSV } else { CSV };
        let imported = import_selected(&mut h, raw, previous).unwrap().unwrap();
        let recorded_at = h.head();
        let same = import_selected(&mut h, raw, previous).unwrap().unwrap();
        assert!(same.receipt.already_recorded);
        assert_eq!(same.receipt.receipt, imported.receipt.receipt);
        assert_eq!(h.head(), recorded_at);

        let run = imported.receipt.receipt.run;
        let row = h.book.db.vertex(run).unwrap().unwrap();
        let entry = fa_model::Entry::decode(
            &fa_journal::rows::bytes(
                &row,
                fa_model::symbols::property::FA_PAYLOAD,
                "bank ImportControl payload",
            )
            .unwrap(),
        )
        .unwrap();
        let claim = fa_model::intent_outcome_vid(
            entry.proposal.book_id,
            &entry.proposal.principal_ref.0.to_le_bytes(),
            &entry.proposal.idempotency_key,
        );
        let original_claim = h.book.db.vertex(claim).unwrap().unwrap();
        assert_eq!(row.created_at, recorded_at);
        assert_eq!(original_claim.created_at, recorded_at);
        if linked {
            let binding = fa_journal::import::read_bank_statement_link_with_manifest(
                &h.book.db,
                h.book.context().book_id,
                &imported.manifest,
            )
            .unwrap()
            .unwrap()
            .unwrap();
            assert_eq!(binding.receipt, imported.receipt.receipt);
        }

        // Removing a modern claim must never turn the surviving receipt into
        // a claim-free legacy retry anchor, including the native-link shortcut.
        let cx = h.cx();
        let mut change = fgdb::WriteBatch::new(fa_model::symbols::relation::IN_BOOK);
        change.delete_vertex(claim);
        h.runtime
            .block_on(h.book.db.write(&cx.commit(), change))
            .unwrap();
        let after_tamper = h.head();
        assert_eq!(after_tamper.0, recorded_at.0 + 1);
        let vertices = h.book.db.vertices_at(after_tamper).unwrap().len();
        let edges = h.book.db.edges_at(after_tamper).unwrap().len();
        assert!(matches!(
            fa_journal::import::read_run(&h.book.db, run),
            Err(KernelError::Corrupt(message))
                if message.contains("original control or atomic outcome claim")
        ));
        for principal in [PRINCIPAL, VId(718)] {
            let error = h
                .runtime
                .block_on(h.book.import_bank_statement(
                    &cx,
                    &privileged_cap(principal),
                    BankImportRequest {
                        account: imported.manifest.account,
                        format: BankFormat::Csv,
                        bytes: raw.as_bytes().to_vec(),
                        previous_manifest: previous,
                        expected_manifest: None,
                    },
                ))
                .unwrap_err();
            assert!(
                matches!(&error, BookError::Kernel(KernelError::Corrupt(message))
                    if message.contains("original control or atomic outcome claim")),
                "linked={linked}, principal={principal:?}: {error}"
            );
            assert_eq!(h.head(), after_tamper);
        }
        if linked {
            let refusal = fa_journal::import::read_bank_statement_link_with_manifest(
                &h.book.db,
                h.book.context().book_id,
                &imported.manifest,
            )
            .unwrap()
            .unwrap_err();
            assert_eq!((refusal.code, refusal.exit), (code::DOCUMENT_DRIFT, 8));
        }
        assert_eq!(h.head(), after_tamper);
        assert_eq!(h.book.db.vertices_at(after_tamper).unwrap().len(), vertices);
        assert_eq!(h.book.db.edges_at(after_tamper).unwrap().len(), edges);
        assert!(h.book.db.vertex(claim).unwrap().is_none());
        assert_eq!(h.book.db.vertex(run).unwrap().unwrap(), row);
        let historical = h.book.db.vertex_at(claim, recorded_at).unwrap().unwrap();
        assert_eq!(historical.created_at, original_claim.created_at);
        assert_eq!(historical.labels, original_claim.labels);
        assert_eq!(
            historical.props, original_claim.props,
            "the original atomic claim remains historical evidence"
        );
    }
}

#[test]
fn unsupported_or_forged_sources_abort_every_import_graph_effect() {
    let mut h = Harness::new(123);
    let cx = h.cx();
    let source = h.document("BankStatement", b"source".to_vec());
    let mut trailing = h.line(source.oid());
    trailing.bytes.push(0);
    let invalid = [
        h.line(Oid([255; 32])),
        h.document(
            "Other",
            b"ordinary bytes do not declare provenance".to_vec(),
        ),
        trailing,
    ];
    for (index, child) in invalid.into_iter().enumerate() {
        let head = h.head();
        let vertices = h.book.db.vertices_at(head).unwrap().len();
        let prepared = h.prepare(
            &[u8::try_from(index).unwrap()],
            vec![source.clone(), child.clone()],
        );
        let refusal = prepared
            .with_document_derivations(&mut h.book.db, &cx, std::slice::from_ref(&child))
            .unwrap()
            .unwrap_err();
        assert_eq!(refusal.code, code::DOCUMENT_INTAKE);
        assert_eq!(h.head(), head);
        assert_eq!(h.book.db.vertices_at(head).unwrap().len(), vertices);
        assert!(
            fa_journal::document_record(&h.book.db, &child.oid())
                .unwrap()
                .is_none()
        );
    }
}

#[test]
fn existing_native_documents_cannot_gain_unrecorded_source_edges() {
    let mut h = Harness::new(124);
    let cx = h.cx();
    let source = h.document("BankStatement", b"held source".to_vec());
    let child = h.line(source.oid());
    for document in [&source, &child] {
        h.runtime
            .block_on(h.book.add_document(&cx, document))
            .unwrap()
            .unwrap();
    }
    let head = h.head();
    let prepared = h.prepare(b"held-source", vec![source, child.clone()]);
    let refusal = prepared
        .with_document_derivations(&mut h.book.db, &cx, &[child])
        .unwrap()
        .unwrap_err();
    assert_eq!(refusal.code, code::DOCUMENT_INTAKE);
    assert_eq!(h.head(), head);
    assert!(
        h.book
            .db
            .edges_at(head)
            .unwrap()
            .iter()
            .all(|edge| { edge.entry.relation != fa_model::symbols::relation::DERIVED_FROM })
    );
}

#[test]
fn native_source_reader_preserves_kind_version_book_and_complete_wire_checks() {
    let h = Harness::new(125);
    let source = h.document("BankStatement", b"bank source".to_vec());
    let child = h.line(source.oid());
    assert_eq!(document_sources(&child).unwrap(), [source.oid()]);
    let mut wrong_kind = child.clone();
    wrong_kind.kind = policy_kind(&EvidencePolicy::embedded().unwrap(), "Invoice").unwrap();
    assert!(document_sources(&wrong_kind).is_err());
    for end in 0..child.bytes.len() {
        let mut truncated = child.clone();
        truncated.bytes.truncate(end);
        assert!(document_sources(&truncated).is_err());
    }
    let manifest = BankImportManifest {
        book_id: h.book.context().book_id,
        account: account_vid(h.book.context().book_id, "1000"),
        format: BankFormat::Csv,
        statement_oid: source.oid(),
        statement_commit: source.doc_commit(),
        unit: h.book.context().units.lookup("USD").unwrap(),
        sequence_number: 1,
        statement_date: day(),
        opening_balance: 0,
        closing_balance: 50,
        line_oids: vec![child.oid()],
        csv_layout: None,
        predecessor: None,
    };
    let mut document = h.document("Workpaper", manifest.canonical_bytes().unwrap());
    let mut expected = vec![source.oid(), child.oid()];
    expected.sort();
    assert_eq!(document_sources(&document).unwrap(), expected);
    document.bytes[14] = 2;
    assert!(document_sources(&document).is_err());
    document.bytes = manifest.canonical_bytes().unwrap();
    document.book_id = Id128([126; 16]);
    assert!(document_sources(&document).is_err());
}

#[test]
fn generic_content_bound_sources_share_the_same_atomic_publication_path() {
    let mut h = Harness::new(127);
    let cx = h.cx();
    let source = h.document("Other", b"original evidence".to_vec());
    let child = h.document(
        "Workpaper",
        encode_derivation(&[source.oid()], b"derived evidence").unwrap(),
    );
    let head = h.head();
    let prepared = h.prepare(b"generic", vec![source, child.clone()]);
    let prepared = prepared
        .with_document_derivations(&mut h.book.db, &cx, &[child])
        .unwrap()
        .unwrap();
    let recorded = h
        .runtime
        .block_on(prepared.commit(&mut h.book.db, &cx))
        .unwrap()
        .unwrap();
    assert!(!recorded.already_recorded);
    assert_eq!(h.head().0, head.0 + 1);
    assert_eq!(
        h.book
            .db
            .edges_at(h.head())
            .unwrap()
            .iter()
            .filter(|edge| { edge.entry.relation == fa_model::symbols::relation::DERIVED_FROM })
            .count(),
        1
    );
}

fn privileged_cap(principal: VId) -> Capability {
    Capability::embedded(principal, &["read", "post", "reconcile", "privileged"]).unwrap()
}

fn import_selected(
    h: &mut Harness,
    raw: &str,
    previous_manifest: Option<Oid>,
) -> Outcome<BankImportRecorded> {
    let cx = h.cx();
    let account = account_vid(h.book.context().book_id, "1000");
    h.runtime.block_on(h.book.import_bank_statement(
        &cx,
        &privileged_cap(PRINCIPAL),
        BankImportRequest {
            account,
            format: BankFormat::Csv,
            bytes: raw.as_bytes().to_vec(),
            previous_manifest,
            expected_manifest: None,
        },
    ))
}

fn captured_import(h: &mut Harness, recorded: &BankImportRecorded) -> BankImportWitness {
    let cx = h.cx();
    let known_at = h.head();
    h.runtime
        .block_on(h.book.load_bank_import(
            &cx,
            &privileged_cap(PRINCIPAL),
            recorded.manifest_oid,
            known_at,
        ))
        .unwrap()
        .unwrap()
        .witness
}

const NEXT_CSV: &str = "sequence_number,instrument_id,currency,statement_date,opening_balance,closing_balance,booking_date,value_date,side,amount,counterparty,reference\n2,BANK-OPER-01,USD,2026-04-30,1450.00,1475.00,2026-04-05,2026-04-05,CRDT,25.00,Customer,NEXT\n";

fn linked_documents(
    h: &Harness,
    previous: &BankImportWitness,
) -> (BankImportManifest, Vec<Document>, Vec<Document>) {
    let extract = parsed(BankFormat::Csv, NEXT_CSV.as_bytes(), None).unwrap();
    let mut source = h.document("BankStatement", NEXT_CSV.as_bytes().to_vec());
    source.mime = BankFormat::Csv.mime().into();
    let mut lines = Vec::new();
    for line in bank_lines(&extract, source.oid()) {
        let mut document = h.document("Other", line.canonical_bytes().unwrap());
        document.mime = LINE_MIME.into();
        lines.push(document);
    }
    let manifest = BankImportManifest {
        book_id: h.book.context().book_id,
        account: account_vid(h.book.context().book_id, "1000"),
        format: BankFormat::Csv,
        statement_oid: source.oid(),
        statement_commit: source.doc_commit(),
        unit: h.book.context().units.lookup("USD").unwrap(),
        sequence_number: extract.sequence_number,
        statement_date: extract.statement_date,
        opening_balance: extract.opening_balance,
        closing_balance: extract.closing_balance,
        line_oids: lines.iter().map(Document::oid).collect(),
        csv_layout: None,
        predecessor: Some(previous.predecessor()),
    };
    let mut manifest_document = h.document("Workpaper", manifest.canonical_bytes().unwrap());
    manifest_document.mime = MANIFEST_MIME.into();
    let mut derivations = lines.clone();
    derivations.push(manifest_document.clone());
    lines.extend([source, manifest_document]);
    (manifest, lines, derivations)
}

fn prepare_linked(
    h: &mut Harness,
    key: &[u8],
    previous: &BankImportWitness,
) -> (BankImportManifest, Box<fa_journal::import::PreparedImport>) {
    let cx = h.cx();
    let (manifest, documents, derivations) = linked_documents(h, previous);
    let mut prepared = h.prepare(key, documents);
    prepared
        .witness_bank_import(&h.book.db, previous)
        .unwrap()
        .unwrap();
    assert!(
        prepared
            .bind_bank_statement(&mut h.book.db, &manifest, Some(previous))
            .unwrap()
            .unwrap()
            .is_none()
    );
    let prepared = prepared
        .with_document_derivations(&mut h.book.db, &cx, &derivations)
        .unwrap()
        .unwrap();
    (manifest, prepared)
}

#[test]
fn bank_predecessor_guard_serializes_conflicting_links_even_when_source_documents_are_held() {
    let mut h = Harness::new(128);
    let cx = h.cx();
    let left = import_selected(&mut h, CSV, None).unwrap().unwrap();
    let right = import_selected(
        &mut h,
        &CSV.replace("WIRE-IN-1", "WIRE-IN-ALTERNATIVE"),
        None,
    )
    .unwrap()
    .unwrap();
    // Both imports below reuse the already-held current source and lines.
    // Their new manifests and native run identities are distinct, so the
    // deterministic BankStatementLink is the contested publication point.
    let unlinked = import_selected(&mut h, NEXT_CSV, None).unwrap().unwrap();
    let left_witness = captured_import(&mut h, &left);
    let right_witness = captured_import(&mut h, &right);
    let before = h.head();
    let (left_manifest, prepared_left) = prepare_linked(&mut h, b"link-left", &left_witness);
    let (right_manifest, prepared_right) = prepare_linked(&mut h, b"link-right", &right_witness);
    assert_ne!(
        left_manifest.document_oid().unwrap(),
        right_manifest.document_oid().unwrap()
    );
    assert_eq!(left_manifest.statement_oid, unlinked.manifest.statement_oid);
    assert_eq!(left_manifest.statement_oid, right_manifest.statement_oid);
    let refused_run = prepared_right.run();

    let recorded = h
        .runtime
        .block_on(prepared_left.commit(&mut h.book.db, &cx))
        .unwrap()
        .unwrap();
    assert_eq!(h.head().0, before.0 + 1);
    let committed_at = h.head();
    let refusal = h
        .runtime
        .block_on(prepared_right.commit(&mut h.book.db, &cx))
        .unwrap()
        .unwrap_err();
    assert_eq!(refusal.code, code::CONFLICT);
    assert_eq!(h.head(), committed_at);
    assert!(
        fa_journal::import::read_run(&h.book.db, refused_run)
            .unwrap()
            .is_none()
    );
    assert!(
        fa_journal::document_record(&h.book.db, &right_manifest.document_oid().unwrap(),)
            .unwrap()
            .is_none()
    );

    let native = fa_journal::import::read_bank_statement_link(
        &h.book.db,
        h.book.context().book_id,
        left_manifest.account,
        left_manifest.statement_oid,
    )
    .unwrap()
    .unwrap()
    .unwrap();
    assert_eq!(native.manifest, left_manifest);
    assert_eq!(native.receipt, recorded.receipt);
    assert_eq!(native.receipt.recorded_at, committed_at);
    let guard = fa_journal::import::bank_statement_link_vid(
        h.book.context().book_id,
        left_manifest.account,
        left_manifest.statement_oid,
    );
    let edges = h.book.db.edges_at(committed_at).unwrap();
    let targets: BTreeSet<_> = edges
        .iter()
        .filter(|edge| {
            edge.entry.src == guard
                && edge.entry.relation == fa_model::symbols::relation::DERIVED_FROM
        })
        .map(|edge| edge.entry.dst)
        .collect();
    assert_eq!(
        targets,
        BTreeSet::from([
            recorded.receipt.run,
            fa_journal::evidence::document_vid(&native.manifest_oid),
            left.receipt.receipt.run,
            fa_journal::evidence::document_vid(&left.manifest_oid),
        ])
    );

    // The facade recognizes the helper's original native receipt even though
    // a native caller chose another run key; it cannot replace the first link.
    let repeated = import_selected(&mut h, NEXT_CSV, Some(left.manifest_oid))
        .unwrap()
        .unwrap();
    assert!(repeated.receipt.already_recorded);
    assert_eq!(repeated.receipt.receipt, recorded.receipt);
    assert_eq!(h.head(), committed_at);
    let refused = import_selected(&mut h, NEXT_CSV, Some(right.manifest_oid))
        .unwrap()
        .unwrap_err();
    assert_eq!(refused.code, code::IDEMPOTENCY_CONFLICT);
    assert_eq!(h.head(), committed_at);
}

#[test]
fn bank_predecessor_witness_refuses_document_changes_before_and_after_preparation() {
    for changed_after_preparation in [false, true] {
        let mut h = Harness::new(if changed_after_preparation { 129 } else { 130 });
        let cx = h.cx();
        let imported = h.import(PRINCIPAL);
        let witness = captured_import(&mut h, &imported);
        let (manifest, documents, derivations) = linked_documents(&h, &witness);
        let document_oids: Vec<_> = documents.iter().map(Document::oid).collect();
        let prepared_before_change = if changed_after_preparation {
            let mut prepared = h.prepare(b"predecessor-drift", documents.clone());
            prepared
                .witness_bank_import(&h.book.db, &witness)
                .unwrap()
                .unwrap();
            assert!(
                prepared
                    .bind_bank_statement(&mut h.book.db, &manifest, Some(&witness))
                    .unwrap()
                    .unwrap()
                    .is_none()
            );
            Some(
                prepared
                    .with_document_derivations(&mut h.book.db, &cx, &derivations)
                    .unwrap()
                    .unwrap(),
            )
        } else {
            None
        };
        // A raw native client changes the retained source mirror. The exact
        // bytes/metadata interpreted above can no longer justify publication.
        let mut change = fgdb::WriteBatch::new(fa_model::symbols::relation::DERIVED_FROM);
        change.set_vertex_property(
            fa_journal::evidence::document_vid(&imported.manifest.statement_oid),
            fa_model::symbols::property::FA_DIGEST,
            Some(fa_journal::rows::scalar_bytes("_fa_digest", vec![0xE1; 32]).unwrap()),
        );
        h.runtime
            .block_on(h.book.db.write(&cx.commit(), change))
            .unwrap();
        let changed_at = h.head();
        let mut prepared = match prepared_before_change {
            Some(prepared) => prepared,
            None => h.prepare(b"predecessor-drift", documents),
        };
        let run = prepared.run();
        let refusal = if changed_after_preparation {
            h.runtime
                .block_on(prepared.commit(&mut h.book.db, &cx))
                .unwrap()
                .unwrap_err()
        } else {
            let refusal = prepared
                .witness_bank_import(&h.book.db, &witness)
                .unwrap()
                .unwrap_err();
            prepared.abort();
            refusal
        };
        assert_eq!(refusal.code, code::CONFLICT);
        assert_eq!(h.head(), changed_at);
        assert!(
            fa_journal::import::read_run(&h.book.db, run)
                .unwrap()
                .is_none()
        );
        for oid in document_oids {
            assert!(
                fa_journal::document_record(&h.book.db, &oid)
                    .unwrap()
                    .is_none()
            );
        }
        assert!(
            h.book
                .db
                .vertex(fa_journal::import::bank_statement_link_vid(
                    h.book.context().book_id,
                    manifest.account,
                    manifest.statement_oid,
                ))
                .unwrap()
                .is_none()
        );
    }
}

#[test]
fn a_caller_cannot_substitute_an_asserted_predecessor_receipt_for_the_native_witness() {
    let mut h = Harness::new(131);
    let imported = h.import(PRINCIPAL);
    let witness = captured_import(&mut h, &imported);
    let (mut manifest, mut documents, _) = linked_documents(&h, &witness);
    manifest.predecessor.as_mut().unwrap().receipt_hash[0] ^= 1;
    let mut forged = h.document("Workpaper", manifest.canonical_bytes().unwrap());
    forged.mime = MANIFEST_MIME.into();
    *documents.last_mut().unwrap() = forged;
    let before = h.head();
    let mut prepared = h.prepare(b"forged-predecessor-receipt", documents);
    let run = prepared.run();
    let refusal = prepared
        .bind_bank_statement(&mut h.book.db, &manifest, Some(&witness))
        .unwrap()
        .unwrap_err();
    assert_eq!(refusal.code, code::DOCUMENT_DRIFT);
    prepared.abort();
    assert_eq!(h.head(), before);
    assert!(
        fa_journal::import::read_run(&h.book.db, run)
            .unwrap()
            .is_none()
    );
    assert!(
        fa_journal::document_record(&h.book.db, &manifest.document_oid().unwrap(),)
            .unwrap()
            .is_none()
    );
}

mod correction_tests;

fn custom_csv_layout() -> BankCsvLayout {
    BankCsvLayout {
        name: "bank-download-v1".into(),
        headers: vec!["Date".into(), "Reference".into(), "Amount".into()],
        delimiter: b';',
        decimal_separator: b',',
        date_format: BankCsvDateFormat::DayMonthYear,
        booking_date: "Date".into(),
        value_date: None,
        counterparty: None,
        reference: Some("Reference".into()),
        amounts: BankCsvAmounts::Signed {
            column: "Amount".into(),
            positive_is_credit: true,
        },
        instrument_id: "BANK-OPER-01".into(),
        sequence_number: 1,
        currency: "USD".into(),
        statement_date: day(),
        opening_balance: "1000,00".into(),
        closing_balance: "1450,00".into(),
    }
}

const CUSTOM_CSV: &str =
    "Date;Reference;Amount\n05/03/2026;WIRE-IN-1;600,00\n10/03/2026;ACH-OUT-1;-150,00\n";

fn import_custom(
    h: &mut Harness,
    principal: VId,
    source: &str,
    layout: BankCsvLayout,
) -> Outcome<BankImportRecorded> {
    let cx = h.cx();
    let account = account_vid(h.book.context().book_id, "1000");
    h.runtime.block_on(h.book.import_bank_statement_with_layout(
        &cx,
        &cap(principal),
        BankImportRequest {
            account,
            format: BankFormat::Csv,
            bytes: source.as_bytes().to_vec(),
            previous_manifest: None,
            expected_manifest: None,
        },
        layout,
    ))
}

#[test]
fn declared_csv_import_retains_original_bytes_mapping_and_receipt_after_reopen() {
    let mut h = Harness::new(141);
    let before = h.head();
    let expected_source = h.document("BankStatement", CUSTOM_CSV.as_bytes().to_vec());
    let recorded = import_custom(&mut h, PRINCIPAL, CUSTOM_CSV, custom_csv_layout())
        .unwrap()
        .unwrap();
    assert_eq!(h.head().0, before.0 + 1);
    assert_eq!(recorded.manifest.statement_oid, expected_source.oid());
    assert_eq!(
        recorded.manifest.statement_commit,
        expected_source.doc_commit()
    );
    assert_eq!(recorded.manifest.csv_layout, Some(custom_csv_layout()));
    assert!(recorded.manifest.predecessor.is_none());
    assert_eq!(recorded.verified_predecessors, 0);
    let bytes = recorded.manifest.canonical_bytes().unwrap();
    assert_eq!(&bytes[14..18], &[3, 0, 0, 0]);
    assert_eq!(
        BankImportManifest::decode(&bytes).unwrap(),
        recorded.manifest
    );
    for length in 0..bytes.len() {
        assert!(BankImportManifest::decode(&bytes[..length]).is_err());
    }
    let mut wrong_parser = recorded.manifest.clone();
    wrong_parser.format = BankFormat::Camt053;
    assert!(BankImportManifest::decode(&wrong_parser.canonical_bytes().unwrap()).is_err());
    let mut wrong_metadata = recorded.manifest.clone();
    wrong_metadata.sequence_number += 1;
    assert!(BankImportManifest::decode(&wrong_metadata.canonical_bytes().unwrap()).is_err());

    let after = h.head();
    let retry = import_custom(&mut h, VId(718), CUSTOM_CSV, custom_csv_layout())
        .unwrap()
        .unwrap();
    assert!(retry.receipt.already_recorded);
    assert_eq!(retry.receipt.receipt, recorded.receipt.receipt);
    assert_eq!(h.head(), after);

    let mut changed = custom_csv_layout();
    changed.reference = Some("Date".into());
    let refusal = import_custom(&mut h, VId(718), CUSTOM_CSV, changed)
        .unwrap()
        .unwrap_err();
    assert_eq!(refusal.code, code::IDEMPOTENCY_CONFLICT);
    assert_eq!(h.head(), after);

    let cx = h.cx();
    drop(h.book);
    h.book = h
        .runtime
        .block_on(AsyncBook::open_with_vfs(
            &cx,
            h.vfs.clone(),
            Path::new(PATH),
            h.keys.clone(),
            Entropy::deterministic(142),
        ))
        .unwrap();
    let replay = h
        .runtime
        .block_on(h.book.load_bank_import(
            &cx,
            &privileged_cap(PRINCIPAL),
            recorded.manifest_oid,
            after,
        ))
        .unwrap()
        .unwrap();
    assert_eq!(replay.manifest, recorded.manifest);
    assert_eq!(replay.lines.len(), 2);
    assert_eq!(replay.lines[0].reference, "WIRE-IN-1");
    assert_eq!(replay.lines[0].amount.mantissa, 60_000);
    assert_eq!(replay.lines[1].side, Side::Debit);
    assert_eq!(replay.witness.receipt(), &recorded.receipt.receipt);
    let retry = import_custom(&mut h, PRINCIPAL, CUSTOM_CSV, custom_csv_layout())
        .unwrap()
        .unwrap();
    assert_eq!(retry.receipt.receipt, recorded.receipt.receipt);
    assert_eq!(h.head(), after);
}

#[test]
fn maximum_csv_imports_keep_external_manifests_and_fixed_size_native_bindings() {
    use fa_journal::evidence::{Storage, document_record};
    use fa_journal::import::bank::{BANK_STATEMENT_LINK_PAYLOAD_BYTES, MAX_BANK_LINES};
    use fa_journal::import::{read_bank_statement_link, read_bank_statement_link_with_manifest};

    let mut h = Harness::new(144);
    let mut layout = custom_csv_layout();
    layout.opening_balance = "0,00".into();
    layout.closing_balance = format!("{},{:02}", MAX_BANK_LINES / 100, MAX_BANK_LINES % 100);
    let mut source = String::from("Date;Reference;Amount\n");
    for ordinal in 0..MAX_BANK_LINES {
        source.push_str(&format!("05/03/2026;ROW-{ordinal};0,01\n"));
    }
    let before = h.head();
    let imported = import_custom(&mut h, PRINCIPAL, &source, layout.clone())
        .unwrap()
        .unwrap();
    assert_eq!(h.head().0, before.0 + 1);
    assert_eq!(imported.manifest.line_oids.len(), MAX_BANK_LINES);
    assert!(imported.manifest.canonical_bytes().unwrap().len() > 16 * 1024);
    assert!(matches!(
        document_record(&h.book.db, &imported.manifest_oid)
            .unwrap()
            .unwrap()
            .storage,
        Storage::External { .. }
    ));
    let row = h
        .book
        .db
        .vertex(fa_journal::import::bank_statement_link_vid(
            imported.manifest.book_id,
            imported.manifest.account,
            imported.manifest.statement_oid,
        ))
        .unwrap()
        .unwrap();
    let Some(fgdb_types::CanonicalScalar::Bytes(bytes)) =
        fa_journal::rows::prop(&row, fa_model::symbols::property::FA_PAYLOAD)
    else {
        panic!("native binding payload");
    };
    assert_eq!(bytes.len(), BANK_STATEMENT_LINK_PAYLOAD_BYTES);
    assert_eq!(bytes.len(), 192);
    assert_eq!(&bytes.as_slice()[12..16], &[2, 0, 0, 0]);
    assert_eq!(
        read_bank_statement_link(
            &h.book.db,
            imported.manifest.book_id,
            imported.manifest.account,
            imported.manifest.statement_oid,
        )
        .unwrap()
        .unwrap_err()
        .code,
        code::BLOB_MISSING,
        "the raw synchronous reader cannot silently skip an external manifest"
    );
    let resolved = read_bank_statement_link_with_manifest(
        &h.book.db,
        imported.manifest.book_id,
        &imported.manifest,
    )
    .unwrap()
    .unwrap()
    .unwrap();
    assert_eq!(resolved.manifest, imported.manifest);
    assert_eq!(resolved.receipt, imported.receipt.receipt);

    let after = h.head();
    let mut changed = layout.clone();
    changed.reference = Some("Date".into());
    assert_eq!(
        import_custom(&mut h, VId(718), &source, changed)
            .unwrap()
            .unwrap_err()
            .code,
        code::IDEMPOTENCY_CONFLICT,
        "a competing mapping against an external manifest is an explicit conflict"
    );
    assert_eq!(h.head(), after);
    let cx = h.cx();
    drop(h.book);
    h.book = h
        .runtime
        .block_on(AsyncBook::open_with_vfs(
            &cx,
            h.vfs.clone(),
            Path::new(PATH),
            h.keys.clone(),
            Entropy::deterministic(145),
        ))
        .unwrap();
    let replay = h
        .runtime
        .block_on(h.book.load_bank_import(
            &cx,
            &privileged_cap(PRINCIPAL),
            imported.manifest_oid,
            after,
        ))
        .unwrap()
        .unwrap();
    assert_eq!(replay.lines.len(), MAX_BANK_LINES);
    assert_eq!(replay.witness.receipt(), &imported.receipt.receipt);
    let repeated = import_custom(&mut h, VId(718), &source, layout)
        .unwrap()
        .unwrap();
    assert_eq!(repeated.receipt.receipt, imported.receipt.receipt);
    assert!(repeated.receipt.already_recorded);
    assert_eq!(h.head(), after);

    // A maximum canonical CSV linked to that declared import produces an
    // external v2 manifest; its native binding is still fixed-size v2.
    let mut next = String::from(
        "sequence_number,instrument_id,currency,statement_date,opening_balance,closing_balance,booking_date,value_date,side,amount,counterparty,reference\n",
    );
    let opening = format!("{}.{:02}", MAX_BANK_LINES / 100, MAX_BANK_LINES % 100);
    let closing = format!(
        "{}.{:02}",
        2 * MAX_BANK_LINES / 100,
        2 * MAX_BANK_LINES % 100
    );
    for ordinal in 0..MAX_BANK_LINES {
        next.push_str(&format!(
            "2,BANK-OPER-01,USD,2026-04-30,{opening},{closing},2026-04-05,2026-04-05,CRDT,0.01,Customer,NEXT-{ordinal}\n"
        ));
    }
    let linked = import_selected(&mut h, &next, Some(imported.manifest_oid))
        .unwrap()
        .unwrap();
    assert_eq!(linked.manifest.line_oids.len(), MAX_BANK_LINES);
    assert_eq!(
        &linked.manifest.canonical_bytes().unwrap()[14..18],
        &[2, 0, 0, 0]
    );
    assert!(matches!(
        document_record(&h.book.db, &linked.manifest_oid)
            .unwrap()
            .unwrap()
            .storage,
        Storage::External { .. }
    ));
    assert_eq!(
        read_bank_statement_link_with_manifest(
            &h.book.db,
            linked.manifest.book_id,
            &linked.manifest,
        )
        .unwrap()
        .unwrap()
        .unwrap()
        .receipt,
        linked.receipt.receipt
    );
    assert_eq!(
        captured_import(&mut h, &linked).receipt(),
        &linked.receipt.receipt
    );
}

#[test]
fn compact_binding_authenticates_stored_state_before_reporting_a_mapping_conflict() {
    for (index, target) in ["manifest", "binding", "run"].into_iter().enumerate() {
        let mut h = Harness::new(146 + u8::try_from(index).unwrap());
        let imported = import_custom(&mut h, PRINCIPAL, CUSTOM_CSV, custom_csv_layout())
            .unwrap()
            .unwrap();
        let vid = match target {
            "manifest" => fa_journal::evidence::document_vid(&imported.manifest_oid),
            "binding" => fa_journal::import::bank_statement_link_vid(
                imported.manifest.book_id,
                imported.manifest.account,
                imported.manifest.statement_oid,
            ),
            "run" => imported.receipt.receipt.run,
            _ => unreachable!(),
        };
        let mut change = fgdb::WriteBatch::new(fa_model::symbols::relation::DERIVED_FROM);
        change.set_vertex_property(
            vid,
            fa_model::symbols::property::FA_DIGEST,
            Some(fa_journal::rows::scalar_bytes("_fa_digest", vec![0xE2; 32]).unwrap()),
        );
        let cx = h.cx();
        h.runtime
            .block_on(h.book.db.write(&cx.commit(), change))
            .unwrap();
        let before = h.head();
        let mut different = imported.manifest;
        different.csv_layout.as_mut().unwrap().name = "different-layout".into();
        let refusal = fa_journal::import::read_bank_statement_link_with_manifest(
            &h.book.db,
            different.book_id,
            &different,
        )
        .unwrap()
        .unwrap_err();
        assert_eq!(refusal.code, code::DOCUMENT_DRIFT, "tampered {target}");
        assert_eq!(h.head(), before);
    }
}

#[test]
fn malformed_declared_csv_never_publishes_partial_imports() {
    let mut h = Harness::new(143);
    for source in [
        CUSTOM_CSV.replace("Date;Reference", "Reference;Date"),
        CUSTOM_CSV.replace("600,00", "600,001"),
        CUSTOM_CSV.replace("05/03/2026", "31/02/2026"),
        CUSTOM_CSV.replace("-150,00", "150,00"),
        CUSTOM_CSV.replace("600,00", "600,00;extra"),
    ] {
        let before = h.head();
        let vertices = h.book.db.vertices_at(before).unwrap().len();
        let refusal = import_custom(&mut h, PRINCIPAL, &source, custom_csv_layout())
            .unwrap()
            .unwrap_err();
        assert_eq!(refusal.code, code::DOCUMENT_INTAKE);
        assert_eq!(h.head(), before);
        assert_eq!(h.book.db.vertices_at(before).unwrap().len(), vertices);
    }
}

#[test]
fn retained_ofx_revision_replays_after_reopen_and_cannot_admit_a_new_import() {
    let mut h = Harness::new(176);
    let cx = h.cx();
    let account = account_vid(h.book.context().book_id, "1000");
    let xml = "<OFX><EXTENSION><CURDEF>USD</CURDEF><ACCTID>CASH</ACCTID><OPENBAL>0.00</OPENBAL><LEDGERBAL><BALAMT>0.00</BALAMT><DTASOF>2026-03-31</DTASOF></LEDGERBAL></EXTENSION></OFX>";
    let request = |bytes: &str| BankImportRequest {
        account,
        format: BankFormat::Ofx,
        bytes: bytes.as_bytes().to_vec(),
        previous_manifest: None,
        expected_manifest: None,
    };
    assert!(
        h.runtime
            .block_on(
                h.book
                    .import_bank_statement(&cx, &cap(PRINCIPAL), request(xml))
            )
            .unwrap()
            .is_err()
    );

    // Construct the bytes and native receipt a revision-1 writer published.
    let mut source = h.document("BankStatement", xml.as_bytes().to_vec());
    source.mime = BankFormat::Ofx.mime().into();
    let policy = EvidencePolicy::embedded().unwrap();
    source.grade = fa_journal::upload::upload_grade(&policy, cap(PRINCIPAL).sod_profile()).unwrap();
    let manifest = BankImportManifest {
        book_id: h.book.context().book_id,
        account,
        format: BankFormat::OfxRevisionOne,
        statement_oid: source.oid(),
        statement_commit: source.doc_commit(),
        unit: h.book.context().units.lookup("USD").unwrap(),
        sequence_number: 1,
        statement_date: day(),
        opening_balance: 0,
        closing_balance: 0,
        line_oids: Vec::new(),
        csv_layout: None,
        predecessor: None,
    };
    let raw = manifest.canonical_bytes().unwrap();
    assert_eq!(&raw[50..53], &[4, 1, 0]);
    assert_eq!(BankImportManifest::decode(&raw).unwrap(), manifest);
    let mut paper = h.document("Workpaper", raw);
    paper.mime = MANIFEST_MIME.into();
    let oid = paper.oid();
    let mut prepared = h.prepare(b"old-ofx", vec![source, paper.clone()]);
    assert!(
        prepared
            .bind_bank_statement(&mut h.book.db, &manifest, None)
            .unwrap()
            .unwrap()
            .is_none()
    );
    let prepared = prepared
        .with_document_derivations(&mut h.book.db, &cx, &[paper])
        .unwrap()
        .unwrap();
    let recorded = h
        .runtime
        .block_on(prepared.commit(&mut h.book.db, &cx))
        .unwrap()
        .unwrap();
    let at = h.head();
    drop(h.book);
    h.book = h
        .runtime
        .block_on(AsyncBook::open_with_vfs(
            &cx,
            h.vfs.clone(),
            Path::new(PATH),
            h.keys.clone(),
            Entropy::deterministic(177),
        ))
        .unwrap();

    let mut pinned = request(xml);
    pinned.expected_manifest = Some(manifest.statement_oid);
    let mismatch = h
        .runtime
        .block_on(
            h.book
                .import_bank_statement(&cx, &cap(PRINCIPAL), pinned.clone()),
        )
        .unwrap()
        .unwrap_err();
    assert_eq!(
        (mismatch.code, mismatch.exit),
        (code::IDEMPOTENCY_CONFLICT, exit::CONFLICT)
    );
    assert_eq!(h.head(), at);
    pinned.expected_manifest = Some(oid);
    let exact = h
        .runtime
        .block_on(h.book.import_bank_statement(&cx, &cap(PRINCIPAL), pinned))
        .unwrap()
        .unwrap();
    assert!(exact.receipt.already_recorded);
    assert_eq!(exact.receipt.receipt, recorded.receipt);
    assert_eq!(h.head(), at);
    let retry = h
        .runtime
        .block_on(
            h.book
                .import_bank_statement(&cx, &cap(PRINCIPAL), request(xml)),
        )
        .unwrap()
        .unwrap();
    assert_eq!(retry.manifest_oid, oid);
    assert_eq!(retry.receipt.receipt, recorded.receipt);
    assert!(retry.receipt.already_recorded);
    let replay = h
        .runtime
        .block_on(h.book.match_bank_statement(
            &cx,
            &privileged_cap(PRINCIPAL),
            BankMatchRequest {
                manifest_oid: oid,
                known_at: Some(at),
                date_window_days: 3,
            },
        ))
        .unwrap()
        .unwrap();
    assert_eq!(replay.manifest, manifest);
    assert_eq!(h.head(), at);

    let direct = xml.replace("<EXTENSION>", "").replace("</EXTENSION>", "");
    let fresh = h
        .runtime
        .block_on(
            h.book
                .import_bank_statement(&cx, &cap(PRINCIPAL), request(&direct)),
        )
        .unwrap()
        .unwrap();
    assert_eq!(
        &fresh.manifest.canonical_bytes().unwrap()[50..53],
        &[4, 2, 0]
    );
    assert_eq!(fresh.manifest.format, BankFormat::Ofx);
}
