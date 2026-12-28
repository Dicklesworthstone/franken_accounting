//! Notary evidence-bundle scope verification, bundle limits, document binding,
//! litigation production packages, and supplemented production tests
//! (split from `tests/notary.rs`).

use std::collections::BTreeSet;

#[path = "notary/harness.rs"]
mod harness;
#[allow(unused_imports)]
use harness::*;

/// A bundle of each scope verifies predicate by predicate with nothing but
/// fa-verify and the book's key, with its production receipt; the same
/// request against the same checkpoint is the same bytes; each scope is
/// reported under its own completeness label (named entries as
/// `membership_only`, never complete); and fa-verify's evidence decoder
/// agrees with the model's on every leaf of the prefix, control entries
/// included.
#[test]
fn bundles_of_every_scope_verify_predicate_by_predicate_and_reproduce_byte_for_byte() {
    let (h, c, [rent_3, utilities, _hold, rent_20]) = bundle_book();
    let pk = h.signer.public_key();
    let at = h.db.frontier().unwrap();
    let account = |account: VId, from: u8, to: u8| {
        BundleScope::Index(ScopeRequest::Account {
            account,
            from: day(from),
            to: day(to),
        })
    };
    let cases = [
        (
            BundleRequest {
                scope: BundleScope::Prefix,
                balances: vec![
                    balance(h.cash, h.usd, None),
                    balance(h.rent, h.usd, Some(day(10))),
                ],
                inline_documents: true,
            },
            "seq_range_complete",
        ),
        (
            BundleRequest {
                scope: account(h.rent, 1, 31),
                balances: vec![balance(h.rent, h.usd, None)],
                inline_documents: false,
            },
            "scope_index_complete",
        ),
        (
            BundleRequest {
                scope: account(h.rent, 4, 19),
                balances: Vec::new(),
                inline_documents: true,
            },
            "scope_index_complete",
        ),
        (
            BundleRequest {
                scope: BundleScope::Entries(vec![rent_20, utilities, rent_3, utilities]),
                balances: Vec::new(),
                inline_documents: true,
            },
            "membership_only",
        ),
    ];
    let mut entries = Vec::new();
    for (request, label) in &cases {
        let bundle = h.bundle(&c.stored, request).expect("produced");
        assert_eq!(h.bundle(&c.stored, request).unwrap(), bundle, "{label}");
        let receipt = h.receipt(&bundle, at);
        assert_eq!(h.receipt(&bundle, at), receipt, "Ed25519 is deterministic");
        let report =
            fa_verify::verify_bundle(&bundle.bytes, &[pk], Some(&receipt)).expect("readable");
        assert!(report.verified(), "{label}: {:#?}", not_passed(&report));
        assert_eq!(report.digest, bundle.digest);
        assert_eq!(report.manifest.checkpoint_oid, c.checkpoint.oid.0);
        let completeness = report
            .checks
            .iter()
            .find(|k| matches!(k.check, "completeness"))
            .unwrap();
        assert_eq!(completeness.scope, *label);
        assert_eq!(
            completeness
                .subject
                .contains("premise: the scope index as signed by"),
            *label == "scope_index_complete",
            "{}",
            completeness.subject
        );
        let facts = report.receipt.clone().expect("the receipt verified");
        assert_eq!(
            (facts.producer_principal, facts.produced_at_seq),
            (PRINCIPAL.0, at.0)
        );
        assert_eq!(facts.capability_commitment, [0xcc; 32]);
        assert_eq!(facts.time_evidence_oid, None);
        let count = |name: &str| report.checks.iter().filter(|k| k.check == name).count() as u64;
        assert_eq!(count("record"), report.summary.entries);
        assert_eq!(count("closure"), report.summary.entries);
        assert_eq!(count("public_commitment"), report.summary.documents);
        assert_eq!(count("recomputation"), request.balances.len() as u64);
        let inline = if request.inline_documents {
            report.summary.documents
        } else {
            0
        };
        assert_eq!(report.summary.inline, inline);
        entries.push(report.summary.entries);
    }
    let journal = Journal::read(
        &h.db,
        &h.book,
        Some(c.stored.state.through_seq),
        c.stored.state.evidence_after,
    )
    .unwrap()
    .unwrap();
    // Every entry leaf (the two documents' import receipts are leaves the
    // completeness proof binds, not bundle entries); rent's two; none of
    // rent's between the 4th and the 19th; three distinct named entries.
    let entry_leaves = journal
        .leaves
        .iter()
        .filter(|l| l.envelope.is_entry())
        .count() as u64;
    assert_eq!(entry_leaves + 2, c.stored.state.leaf_count);
    assert_eq!(entries[0], entry_leaves);
    assert_eq!(entries[1..], [2, 0, 3]);

    let mut controls = 0;
    let mut two_documents = 0;
    for leaf in journal.leaves.iter().filter(|l| l.envelope.is_entry()) {
        let entry = fa_model::Entry::decode(&leaf.payload).unwrap();
        controls += usize::from(entry.proposal.control.is_some());
        let mut model: Vec<[u8; 32]> = entry
            .proposal
            .evidence
            .iter()
            .map(|e| e.doc_commit)
            .collect();
        model.sort_unstable();
        model.dedup();
        two_documents += usize::from(model.len() == 2);
        assert_eq!(
            fa_verify::envelope::cited_documents(&leaf.payload[..leaf.proposal_len]).unwrap(),
            model
        );
    }
    assert!(controls >= 2, "the chart install and the period opening");
    assert_eq!(two_documents, 3, "utilities, the hold, and the later rent");
}

/// An import run's control record (fa-txf part A, control tag 13) decodes
/// in fa-verify exactly: the decoder differential holds on its leaf (it
/// cites no document), and a prefix bundle over a book holding one
/// verifies predicate by predicate.
#[test]
fn an_import_run_control_record_decodes_in_fa_verify() {
    let mut h = harness();
    h.post(h.rent, 1_000, b"r1");
    let req = ImportRequest {
        principal: PRINCIPAL,
        source: fa_model::IntakeSource::Connector {
            name: "fa-import".into(),
            version: "1".into(),
        },
        idempotency_key: b"import".to_vec(),
        effective_date: DateDay::from_ymd(2026, 3, 15).unwrap(),
        description: seal_text(&h, "import"),
        documents: vec![Document {
            book_id: h.book.book_id,
            kind: 1,
            mime: "text/plain".into(),
            grade: 3,
            retrieved_by: PRINCIPAL,
            bytes: b"INVOICE (imported)".to_vec(),
        }],
    };
    let ctx = h.ctx();
    let cap = Capability::embedded(PRINCIPAL, &["post"]).unwrap();
    let (db, book) = (&mut h.db, &h.book);
    let recorded = h
        .runtime
        .block_on(async move { import_run(db, &ctx, book, &cap, req).await })
        .expect("kernel")
        .expect("imported");
    let stored = h.checkpoint();
    let journal = Journal::read(
        &h.db,
        &h.book,
        Some(stored.state.through_seq),
        stored.state.evidence_after,
    )
    .unwrap()
    .unwrap();
    let leaf = journal
        .leaves
        .iter()
        .find(|l| l.vid == recorded.receipt.run)
        .expect("the run's control entry is a leaf");
    assert_eq!(leaf.envelope.class, EntryClass::IMPORT_CONTROL);
    assert_eq!(
        fa_verify::envelope::cited_documents(&leaf.payload[..leaf.proposal_len]).unwrap(),
        Vec::<[u8; 32]>::new()
    );
    let bundle = h
        .bundle(
            &stored,
            &BundleRequest {
                scope: BundleScope::Prefix,
                balances: Vec::new(),
                inline_documents: true,
            },
        )
        .expect("produced");
    let report = fa_verify::verify_bundle(&bundle.bytes, &[h.signer.public_key()], None).unwrap();
    assert!(report.verified(), "{:#?}", report.checks);
}

#[test]
fn bundle_limits_refuse_too_many_balances_and_oversized_inline_documents_while_admitting_stubs() {
    let (h, c, _) = bundle_book();
    let (journal, checkpoint) = bundle_basis(&h.db, &h.ctx(), &h.book, &c.stored, &h.signer)
        .unwrap()
        .unwrap();

    // 1. More than MAX_BUNDLE_BALANCES (4096) balance claims are refused
    // cleanly with FA-REF-129 in both cited_documents and assemble.
    let too_many_balances = BundleRequest {
        scope: BundleScope::Prefix,
        balances: vec![balance(h.cash, h.usd, None); fa_notary::MAX_BUNDLE_BALANCES + 1],
        inline_documents: false,
    };
    let cited_err = fa_notary::bundle::cited_documents(&journal, &too_many_balances)
        .unwrap()
        .unwrap_err();
    assert_eq!(cited_err.code, code::BUNDLE_LIMIT);
    assert_eq!(cited_err.exit, exit::REFUSAL);
    let assemble_err = fa_notary::bundle::assemble(
        &journal,
        &checkpoint,
        &too_many_balances,
        &std::collections::BTreeMap::new(),
    )
    .unwrap()
    .unwrap_err();
    assert_eq!(assemble_err.code, code::BUNDLE_LIMIT);
    assert_eq!(assemble_err.exit, exit::REFUSAL);

    // 2. An entry citing a document over MAX_INLINE_DOCUMENT_BYTES (16 MiB)
    // is refused with FA-REF-129 when inline_documents is true, and succeeds
    // as a stub-only .fab bundle when inline_documents is false.
    let oversized_doc = Document {
        book_id: h.book.book_id,
        kind: 1,
        mime: "application/octet-stream".into(),
        grade: 3,
        retrieved_by: PRINCIPAL,
        bytes: vec![0xab; fa_notary::MAX_INLINE_DOCUMENT_BYTES + 1],
    };
    let doc_oid = oversized_doc.oid();
    let legs = vec![
        LegPayload::simple(Side::Debit, h.rent, Amount::new(h.usd, 500)),
        LegPayload::simple(Side::Credit, h.cash, Amount::new(h.usd, 500)),
    ];
    let proposal = EntryPayload {
        schema_minor: fa_model::entry::SCHEMA_MINOR,
        book_id: h.book.book_id,
        branch_id: Id128::TRUNK,
        class: EntryClass::ORIGINAL,
        effective_date: DateDay::from_ymd(2026, 3, 21).unwrap(),
        document_date: None,
        description: Erasable::seal(
            &"oversized evidence".to_string(),
            None,
            &h.book.seal_key,
            [1; 32],
            [2; 24],
        ),
        effective_period: None,
        unit_totals: EntryPayload::fold_unit_totals(&legs).unwrap(),
        legs,
        control: None,
        base_totals: None,
        idempotency_key: b"oversized-doc".to_vec(),
        origin: EntryOrigin::Intent {
            intent_oid: Oid([1; 32]),
            intent_kind: 1,
        },
        principal_ref: PRINCIPAL,
        session_ref: None,
        evidence: vec![oversized_doc.evidence_ref(1)],
        supersession: Vec::new(),
        pending: None,
        external_ids: Vec::new(),
        extensions: Vec::new(),
        tags: Vec::new(),
    };
    let entry = proposal.seal(Vec::new(), None).unwrap();
    let synthetic = Journal::from_records(
        h.book.book_id,
        CommitSeq(10),
        vec![(VId(999), entry, CommitSeq(5))],
    )
    .unwrap();
    let state = AccumulatorState::of_journal(&synthetic, None);
    let state_oid = state_oid(&state.canonical_bytes().unwrap());
    let body = fa_notary::checkpoint::CheckpointBody {
        statement: synthetic.statement(),
        state_oid,
        scope_index_root: [0; 32],
        substrate_chain_commitment: [0; 32],
        witness_policy_oid: None,
        time_evidence_oid: None,
        totals_index_root: None,
    };
    let signed = fa_notary::TransparencyCheckpoint::sign(body, &[&h.signer]).unwrap();
    let signed_bytes = signed.canonical_bytes().unwrap();
    let stored_cp = fa_notary::StoredCheckpoint {
        oid: fa_notary::checkpoint::checkpoint_oid(&signed_bytes),
        vid: checkpoint_vid(&state_oid),
        checkpoint: signed,
        bytes: signed_bytes,
    };
    let mut docs = std::collections::BTreeMap::new();
    docs.insert(doc_oid, DocumentRead::Full(oversized_doc));

    let inline_err = fa_notary::bundle::assemble(
        &synthetic,
        &stored_cp,
        &BundleRequest {
            scope: BundleScope::Prefix,
            balances: Vec::new(),
            inline_documents: true,
        },
        &docs,
    )
    .unwrap()
    .unwrap_err();
    assert_eq!(inline_err.code, code::BUNDLE_LIMIT);
    assert_eq!(inline_err.exit, exit::REFUSAL);

    let stub_only = fa_notary::bundle::assemble(
        &synthetic,
        &stored_cp,
        &BundleRequest {
            scope: BundleScope::Prefix,
            balances: Vec::new(),
            inline_documents: false,
        },
        &docs,
    )
    .unwrap()
    .expect("stub-only bundle succeeds on >16 MiB document");
    let report =
        fa_verify::verify_bundle(&stub_only.bytes, &[h.signer.public_key()], None).unwrap();
    assert!(report.verified(), "{:#?}", not_passed(&report));
    assert_eq!(report.summary.documents, 1);
    assert_eq!(report.summary.inline, 0);
}

#[test]
fn bundle_document_reads_must_reproduce_the_journal_citation() {
    let mut h = harness();
    h.post(h.rent, 25_000, b"bundle-document-binding");
    let cp = h.checkpointed();
    let (journal, stored_cp) = bundle_basis(&h.db, &h.ctx(), &h.book, &cp.stored, &h.signer)
        .unwrap()
        .unwrap();
    let oid = h.evidence[0].document_oid;
    let doc = read_document(&h.db, &oid)
        .unwrap()
        .unwrap()
        .expect("the journal citation refers to the recorded fixture document");
    let view = RedactedView::derive(&doc, 1, &[(0, 10)]);
    let assemble = |read, inline_documents| {
        fa_notary::bundle::assemble(
            &journal,
            &stored_cp,
            &BundleRequest {
                scope: BundleScope::Prefix,
                balances: Vec::new(),
                inline_documents,
            },
            &std::collections::BTreeMap::from([(oid, read)]),
        )
    };

    for (read, inline) in [
        (DocumentRead::Full(doc.clone()), false),
        (DocumentRead::Full(doc.clone()), true),
        (DocumentRead::Redacted(view.clone()), false),
    ] {
        let bundle = assemble(read, inline).unwrap().unwrap();
        let report =
            fa_verify::verify_bundle(&bundle.bytes, &[h.signer.public_key()], None).unwrap();
        assert!(report.verified(), "{:#?}", not_passed(&report));
        assert_eq!(report.summary.inline, u64::from(inline));
    }

    let mut altered_bytes = doc.clone();
    altered_bytes.bytes[0] ^= 1;
    let mut foreign_book = doc;
    foreign_book.book_id.0[0] ^= 1;
    let mut wrong_original = view.clone();
    wrong_original.original.0[0] ^= 1;
    let mut altered_header = view;
    altered_header.kind ^= 1;
    for (read, inline) in [
        (DocumentRead::Full(altered_bytes.clone()), false),
        (DocumentRead::Full(altered_bytes), true),
        (DocumentRead::Full(foreign_book), true),
        (DocumentRead::Redacted(wrong_original), false),
        (DocumentRead::Redacted(altered_header), false),
    ] {
        assert!(matches!(
            assemble(read, inline),
            Err(KernelError::Corrupt(message)) if message.contains("does not match the bundle's book and commitment")
        ));
    }
}

#[test]
fn litigation_production_multi_matter_bates_privilege_and_fre902_end_to_end() {
    use fa_notary::{
        BatesAssignment, ConfidentialityDesignation, LoadFileFormat, PrivilegeMetadata,
        PrivilegeTreatment, assemble_matter_package, bates_assignments_from_produced,
    };

    let mut h = harness();
    h.post(h.rent, 25_000, b"lit-e1");
    let cp = h.checkpointed();
    let (journal, stored_cp) = bundle_basis(&h.db, &h.ctx(), &h.book, &cp.stored, &h.signer)
        .unwrap()
        .unwrap();

    let request = BundleRequest {
        scope: BundleScope::Prefix,
        balances: vec![BalanceRequest {
            account: h.rent,
            unit: h.usd.0,
            effective_through: None,
        }],
        inline_documents: false,
    };

    let doc_oid = h.evidence[0].document_oid;
    let original_commit = h.evidence[0].doc_commit;
    let source_doc = Document {
        book_id: h.book.book_id,
        kind: 1,
        mime: "text/plain".into(),
        grade: 3,
        retrieved_by: PRINCIPAL,
        bytes: b"INVOICE (notary fixture source document)".to_vec(),
    };
    let full_doc = Document {
        book_id: h.book.book_id,
        kind: 1,
        mime: "application/pdf".into(),
        grade: 3,
        retrieved_by: PRINCIPAL,
        bytes: vec![b'x'; 8192],
    };
    let view = RedactedView::derive(&source_doc, 1, &[(0, 10)]);
    let mut reads = std::collections::BTreeMap::new();
    reads.insert(doc_oid, DocumentRead::Redacted(view));

    // Producing the same scope twice against the same checkpoint yields byte-identical .fab bundles.
    let bundle_1 = fa_notary::bundle::assemble(&journal, &stored_cp, &request, &reads)
        .unwrap()
        .unwrap();
    let bundle_2 = fa_notary::bundle::assemble(&journal, &stored_cp, &request, &reads)
        .unwrap()
        .unwrap();
    assert_eq!(bundle_1.bytes, bundle_2.bytes);
    assert_eq!(bundle_1.digest, bundle_2.digest);

    let receipt = ProductionReceipt::sign(
        ReceiptBody {
            bundle_digest: bundle_1.digest,
            producer_principal: PRINCIPAL,
            produced_at_seq: CommitSeq(20),
            capability_commitment: [0x44; 32],
            time_evidence_oid: None,
        },
        &h.signer,
    )
    .unwrap();
    let receipt_bytes = receipt.canonical_bytes().unwrap();
    let verify_report = fa_verify::verify_bundle(
        &bundle_1.bytes,
        &[h.signer.public_key()],
        Some(&receipt_bytes),
    )
    .unwrap();
    assert!(
        verify_report.verified(),
        "{:#?}",
        not_passed(&verify_report)
    );

    let withheld_oid = full_doc.oid();
    let mut privilege_meta = std::collections::BTreeMap::new();
    privilege_meta.insert(
        doc_oid,
        PrivilegeMetadata {
            document_oid: doc_oid,
            doc_commit: original_commit,
            date: DateDay::from_ymd(2026, 3, 15).unwrap(),
            author: "Accounts Payable".into(),
            recipients: vec!["Tax Counsel".into()],
            description: "Vendor invoice with privileged tax advice annotation".into(),
            basis: "Attorney-Client Privilege".into(),
        },
    );
    privilege_meta.insert(
        withheld_oid,
        PrivilegeMetadata {
            document_oid: withheld_oid,
            doc_commit: full_doc.doc_commit(),
            date: DateDay::from_ymd(2026, 3, 18).unwrap(),
            author: "Outside Counsel".into(),
            recipients: vec!["Audit Committee".into()],
            description: "Litigation exposure memorandum".into(),
            basis: "Work-Product Doctrine".into(),
        },
    );

    let produce_cap = Capability::embedded(PRINCIPAL, &["produce"]).expect("produce");
    let day = DateDay::from_ymd(2026, 3, 20).unwrap();
    let req_for = |key: &[u8]| ProductionRequest {
        capability: produce_cap.clone(),
        effective_date: day,
        description: Erasable::seal(
            &"production".to_string(),
            None,
            &h.book.seal_key,
            [3; 32],
            [4; 24],
        ),
        idempotency_key: key.to_vec(),
    };

    let ctx = h.ctx();
    let (produced_sec, produced_civ, marked) = h.runtime.block_on(async {
        open_production(
            &mut h.db,
            &ctx,
            &h.book,
            ProductionProfile {
                book_id: h.book.book_id,
                matter: "MATTER-SEC".into(),
                bates_prefix: "ACME-SEC".into(),
                first_bates: 1,
                load_file_format: LoadFileFormat::Both.tag(),
                protective_order: None,
            },
            req_for(b"open-sec"),
        )
        .await
        .unwrap()
        .unwrap();
        open_production(
            &mut h.db,
            &ctx,
            &h.book,
            ProductionProfile {
                book_id: h.book.book_id,
                matter: "MATTER-CIVIL".into(),
                bates_prefix: "ACME-CIV".into(),
                first_bates: 100,
                load_file_format: LoadFileFormat::EdrmXml.tag(),
                protective_order: None,
            },
            req_for(b"open-civ"),
        )
        .await
        .unwrap()
        .unwrap();
        let produced_sec = produce(
            &mut h.db,
            &ctx,
            &h.book,
            "MATTER-SEC",
            vec![ProducedDocument {
                document: doc_oid,
                pages: Some(4),
                designation: Some(ConfidentialityDesignation::Confidential.tag()),
            }],
            req_for(b"produce-sec"),
        )
        .await
        .unwrap()
        .unwrap();
        let produced_civ = produce(
            &mut h.db,
            &ctx,
            &h.book,
            "MATTER-CIVIL",
            vec![ProducedDocument {
                document: doc_oid,
                pages: Some(4),
                designation: None,
            }],
            req_for(b"produce-civ"),
        )
        .await
        .unwrap()
        .unwrap();
        let marked = mark_exhibit(
            &mut h.db,
            &ctx,
            &h.book,
            &produce_cap,
            None,
            "MATTER-SEC",
            doc_oid,
            "PX-001",
        )
        .await
        .unwrap()
        .unwrap();
        (produced_sec, produced_civ, marked)
    });

    let pkg_sec = assemble_matter_package(
        "MATTER-SEC",
        bundle_1.clone(),
        &stored_cp,
        receipt.clone(),
        &h.signer.public_key(),
        &reads,
        bates_assignments_from_produced(&produced_sec).unwrap(),
        &[withheld_oid],
        &privilege_meta,
    )
    .unwrap();

    let pkg_civ = assemble_matter_package(
        "MATTER-CIVIL",
        bundle_2,
        &stored_cp,
        receipt,
        &h.signer.public_key(),
        &reads,
        bates_assignments_from_produced(&produced_civ).unwrap(),
        &[withheld_oid],
        &privilege_meta,
    )
    .unwrap();

    // Document produced in two matters carries both journaled Bates ranges without mutating doc_commit.
    let doc_bates: Vec<BatesAssignment> = document_ranges(&h.db, &h.book, &doc_oid)
        .unwrap()
        .iter()
        .map(|(p, r)| BatesAssignment::from_journaled(p, &r.range).unwrap())
        .collect();
    assert_eq!(doc_bates.len(), 2);
    assert_eq!(
        doc_bates[0].range_label(),
        "ACME-CIV-00000100..=ACME-CIV-00000103"
    );
    assert_eq!(
        doc_bates[1].range_label(),
        "ACME-SEC-00000001..=ACME-SEC-00000004"
    );
    assert_eq!(doc_bates[0].doc_commit, original_commit);
    assert_eq!(doc_bates[1].doc_commit, original_commit);

    // Exhibit mark is journaled as an attestation on the matter's ProductionView.
    let sec_view = read_production(&h.db, &h.book, "MATTER-SEC")
        .unwrap()
        .unwrap();
    assert_eq!(sec_view.exhibits.len(), 1);
    assert_eq!(sec_view.exhibits[0].attestation, marked.attestation);
    assert_eq!(sec_view.exhibits[0].document, doc_oid);
    assert_eq!(sec_view.exhibits[0].label, "PX-001");
    assert_eq!(sec_view.exhibits[0].signed_digest, marked.signed_digest);

    // Privilege log contains both the redacted-in-part document and the withheld-in-full document.
    assert_eq!(pkg_sec.privilege_log.rows.len(), 2);
    assert!(
        pkg_sec
            .privilege_log
            .rows
            .iter()
            .any(|r| r.document_oid == doc_oid
                && matches!(r.treatment, PrivilegeTreatment::RedactedInPart { .. }))
    );
    assert!(pkg_sec.privilege_log.rows.iter().any(
        |r| r.document_oid == withheld_oid && r.treatment == PrivilegeTreatment::WithheldInFull
    ));

    // FRE 902(13)/(14) package states technical predicates and matches bundle_digest.
    assert_eq!(pkg_sec.fre902.matter_id, "MATTER-SEC");
    assert_eq!(pkg_civ.fre902.matter_id, "MATTER-CIVIL");
    assert!(
        pkg_sec
            .fre902
            .declaration_template_md
            .contains(&pkg_sec.fre902.bundle_digest_hex)
    );
    assert!(
        pkg_sec
            .fre902
            .declaration_template_md
            .contains("ACME-SEC-00000001..=ACME-SEC-00000004")
    );
}

fn utc_day_ns(year: i32, month: u8, day_of_month: u8) -> u64 {
    let d = DateDay::from_ymd(year, month, day_of_month).unwrap();
    u64::try_from(d.0).unwrap() * 86_400_000_000_000
}

fn post_as(
    h: &mut Harness,
    principal: VId,
    expense: VId,
    cents: i128,
    key: &[u8],
    date: DateDay,
    evidence: Vec<EvidenceRef>,
) -> (VId, EntryPayload) {
    let legs = vec![
        LegPayload::simple(Side::Debit, expense, Amount::new(h.usd, cents)),
        LegPayload::simple(Side::Credit, h.cash, Amount::new(h.usd, cents)),
    ];
    let proposal = EntryPayload {
        schema_minor: fa_model::entry::SCHEMA_MINOR,
        book_id: h.book.book_id,
        branch_id: Id128::TRUNK,
        class: EntryClass::ORIGINAL,
        effective_date: date,
        document_date: None,
        description: seal_text(h, "business record entry"),
        effective_period: None,
        unit_totals: EntryPayload::fold_unit_totals(&legs).unwrap(),
        legs,
        control: None,
        base_totals: None,
        idempotency_key: key.to_vec(),
        origin: EntryOrigin::Intent {
            intent_oid: Oid([1; 32]),
            intent_kind: 1,
        },
        principal_ref: principal,
        session_ref: Some(VId(9901)),
        evidence,
        supersession: Vec::new(),
        pending: None,
        external_ids: Vec::new(),
        extensions: Vec::new(),
        tags: Vec::new(),
    };
    let req = PostRequest {
        proposal: proposal.clone(),
        approvals: Vec::new(),
        plan_certificate: None,
        capability: Capability::embedded(principal, &["post"]).expect("post"),
    };
    let ctx = h.ctx();
    let db = &mut h.db;
    let book = &h.book;
    let vid = h
        .runtime
        .block_on(async move { post(db, &ctx, book, req).await })
        .expect("kernel")
        .expect("admitted")
        .entry_ref()
        .vid;
    (vid, proposal)
}

#[test]
fn the_902_11_template_lists_facts_and_leaves_the_statements_unsigned() {
    let mut h = harness();
    let alice = fa_policy::PrincipalRecord::new(
        h.book.book_id,
        fa_policy::PrincipalKind::Human,
        "alice-controller",
        None,
        None,
        None,
        0,
    );
    let alice_id = alice.principal;
    {
        let ctx = h.ctx();
        let req = principal::PrincipalRegistrationRequest {
            capability: Capability::embedded(PRINCIPAL, &["issue_capability"]).unwrap(),
            record: alice,
            effective_date: DateDay::from_ymd(2026, 3, 1).unwrap(),
            idempotency_key: b"reg-alice".to_vec(),
            description: seal_text(&h, "register alice"),
        };
        let (db, book) = (&mut h.db, &h.book);
        h.runtime
            .block_on(async move { principal::register_principal(db, &ctx, book, req).await })
            .expect("kernel")
            .expect("registered");
    }

    // Import a document so the journal carries a real custody receipt for it.
    let imported_doc = Document {
        book_id: h.book.book_id,
        kind: 1,
        mime: "text/plain".into(),
        grade: 3,
        retrieved_by: alice_id,
        bytes: b"VENDOR INVOICE 902(11) SOURCE".to_vec(),
    };
    let imported_oid = imported_doc.oid();
    let imported_ref = EvidenceRef {
        document_oid: imported_oid,
        doc_commit: imported_doc.doc_commit(),
        role: 1,
    };
    {
        let ctx = h.ctx();
        let cap = Capability::embedded(alice_id, &["post"]).unwrap();
        let req = ImportRequest {
            principal: alice_id,
            source: fa_model::IntakeSource::Connector {
                name: "fa-import".into(),
                version: "1".into(),
            },
            idempotency_key: b"imp-90211".to_vec(),
            effective_date: DateDay::from_ymd(2026, 3, 15).unwrap(),
            description: seal_text(&h, "import vendor invoice"),
            documents: vec![imported_doc],
        };
        let (db, book) = (&mut h.db, &h.book);
        h.runtime
            .block_on(async move { import_run(db, &ctx, book, &cap, req).await })
            .expect("kernel")
            .expect("imported");
    }

    let rent = h.rent;
    let utilities = h.utilities;
    let evidence = h.evidence.clone();
    let withheld = BTreeSet::from([evidence[0].document_oid]);
    let (timely_vid, _) = post_as(
        &mut h,
        alice_id,
        rent,
        25_000,
        b"timely-90211",
        DateDay::from_ymd(2026, 3, 15).unwrap(),
        vec![imported_ref],
    );
    let (privileged_vid, _) = post_as(
        &mut h,
        alice_id,
        utilities,
        9_900,
        b"priv-90211",
        DateDay::from_ymd(2026, 3, 15).unwrap(),
        evidence,
    );
    h.tick(utc_day_ns(2026, 3, 15), true);

    let c = h.checkpointed();
    let journal = Journal::read(
        &h.db,
        &h.book,
        Some(c.stored.state.through_seq),
        c.stored.state.evidence_after,
    )
    .unwrap()
    .unwrap();
    let (bundle, cert) = certified(&h, &journal, &c.checkpoint, BundleScope::Prefix, &withheld);
    assert_eq!(
        certification_failures(&h, &bundle, &cert.template_md),
        Vec::<&str>::new()
    );

    assert_eq!(cert.counts.total_entries, 2);
    assert_eq!(cert.counts.disclosed_entries, 1);
    assert_eq!(cert.counts.privileged_withheld_entries, 1);
    assert_eq!(cert.counts.delay_within_1_day, 1);
    assert_eq!(cert.counts.no_clock_evidence, 0);
    assert_eq!(cert.counts.principal_person, 1);
    assert_eq!(cert.counts.principal_unknown_kind, 0);
    assert_eq!(cert.counts.custody_receipt_count, 1);
    assert!(cert.weak_items.is_empty());

    // Lists all three Rule 803(6) statements unsigned and leaves counsel review open.
    assert!(cert.template_md.contains("Rule 803(6)(A)"));
    assert!(
        cert.template_md
            .contains("by, or from information transmitted by, someone with knowledge")
    );
    assert!(cert.template_md.contains("Rule 803(6)(B)"));
    assert!(cert.template_md.contains("Rule 803(6)(C)"));
    assert!(cert.template_md.contains("UNSIGNED"));
    assert!(
        cert.template_md
            .contains("[NAME AND TITLE OF RECORDS CUSTODIAN]")
    );
    assert!(cert.template_md.contains("wording not reviewed by counsel"));
    assert!(cert.template_md.contains("states recorded facts only"));
    assert!(cert.template_md.contains("902(12)"));
    assert!(cert.template_md.contains("State business-records rules"));
    assert!(cert.template_md.contains("reasonable written notice"));
    assert!(cert.template_md.contains(&format!("{:032x}", timely_vid.0)));
    assert!(cert.template_md.contains("HumanUpload"));
    assert!(cert.template_md.contains("ImportReceipt"));
    assert!(cert.template_md.contains("(person)"));
    // Privileged entry is withheld completely from the schedule.
    assert!(
        !cert
            .template_md
            .contains(&format!("{:032x}", privileged_vid.0))
    );

    // Counts canonical codec round-trips and detects any tampered count.
    let encoded_counts = cert.counts.encode().unwrap();
    assert_eq!(
        fa_notary::Fre90211Counts::decode(&encoded_counts).unwrap(),
        cert.counts
    );
    let mut tampered = cert.counts;
    tampered.delay_within_1_day += 1;
    assert!(!cert.counts.diff(&tampered).is_empty());
}

/// A checkpoint the book's key signs over `journal`, as the notary would.
fn signed_over(h: &Harness, journal: &Journal) -> fa_notary::StoredCheckpoint {
    let state = AccumulatorState::of_journal(journal, None);
    let state_oid = state_oid(&state.canonical_bytes().unwrap());
    let checkpoint = fa_notary::TransparencyCheckpoint::sign(
        fa_notary::checkpoint::CheckpointBody {
            statement: journal.statement(),
            state_oid,
            scope_index_root: fa_notary::ScopeIndex::of(journal).root(),
            substrate_chain_commitment: [0x5a; 32],
            witness_policy_oid: None,
            time_evidence_oid: None,
            totals_index_root: None,
        },
        &[&h.signer],
    )
    .unwrap();
    let bytes = checkpoint.canonical_bytes().unwrap();
    fa_notary::StoredCheckpoint {
        oid: fa_notary::checkpoint::checkpoint_oid(&bytes),
        vid: checkpoint_vid(&state_oid),
        checkpoint,
        bytes,
    }
}

/// A bundle of `scope` that carries its recording facts (format 1.6), and
/// the FRE 902(11) certification made with it.
fn certified(
    h: &Harness,
    journal: &Journal,
    checkpoint: &fa_notary::StoredCheckpoint,
    scope: BundleScope,
    withheld: &BTreeSet<Oid>,
) -> (fa_notary::Bundle, fa_notary::Fre90211Certification) {
    certified_with_closures(h, journal, checkpoint, scope, None, withheld)
}

/// [`certified`], with each entry's provenance closure when `closures`.
fn certified_with_closures(
    h: &Harness,
    journal: &Journal,
    checkpoint: &fa_notary::StoredCheckpoint,
    scope: BundleScope,
    closures: Option<&std::collections::BTreeMap<VId, evidence::ProvenanceClosure>>,
    withheld: &BTreeSet<Oid>,
) -> (fa_notary::Bundle, fa_notary::Fre90211Certification) {
    let request = BundleRequest {
        scope,
        balances: Vec::new(),
        inline_documents: false,
    };
    let mut reads = std::collections::BTreeMap::new();
    for oid in fa_notary::bundle::cited_documents(journal, &request)
        .unwrap()
        .unwrap()
    {
        let document = read_document(&h.db, &oid)
            .unwrap()
            .unwrap()
            .expect("a cited document is held");
        reads.insert(oid, DocumentRead::Full(document));
    }
    let bundle = fa_notary::bundle::assemble_with_provenance_proofs(
        journal,
        checkpoint,
        &request,
        &reads,
        &std::collections::BTreeMap::new(),
        &std::collections::BTreeMap::new(),
        closures,
        &std::collections::BTreeMap::new(),
        &std::collections::BTreeMap::new(),
        Some(withheld),
    )
    .expect("kernel")
    .expect("bundle");
    let receipt = ProductionReceipt::sign(
        ReceiptBody {
            bundle_digest: bundle.digest,
            producer_principal: PRINCIPAL,
            produced_at_seq: CommitSeq(journal.through_seq.0 + 1),
            capability_commitment: [0x33; 32],
            time_evidence_oid: None,
        },
        &h.signer,
    )
    .unwrap();
    let entries = fa_notary::bundle::in_scope_entry_vids(journal, &request)
        .unwrap()
        .unwrap()
        .into_iter()
        .collect();
    let certification = fa_notary::Fre90211Certification::generate(
        "MATTER-90211",
        journal,
        Some(&entries),
        &bundle,
        checkpoint,
        &receipt,
        &reads,
        withheld,
        None,
    )
    .expect("902(11) certification");
    (bundle, certification)
}

/// The checks of the certification `text` against `bundle` that did not
/// pass, for an outsider who holds only the two and the book's key.
fn certification_failures(
    h: &Harness,
    bundle: &fa_notary::Bundle,
    text: &str,
) -> Vec<&'static str> {
    let report =
        fa_verify::verify_bundle(&bundle.bytes, &[h.signer.public_key()], None).expect("readable");
    assert!(report.verified(), "{:#?}", not_passed(&report));
    let facts = report.recording.as_ref().expect("a 1.6 bundle's facts");
    fa_verify::production::verify_fre_902_11_certification(
        text,
        &report.manifest,
        &report.digest,
        facts,
    )
    .into_iter()
    .filter(|check| check.grade != fa_verify::Grade::Pass)
    .map(|check| check.check)
    .collect()
}

#[test]
fn late_agent_made_asserted_and_migrated_entries_are_listed() {
    let mut h = harness();
    let person = fa_policy::PrincipalRecord::new(
        h.book.book_id,
        fa_policy::PrincipalKind::Human,
        "pat-preparer",
        None,
        None,
        None,
        0,
    );
    let person_id = person.principal;
    let agent = fa_policy::PrincipalRecord::new(
        h.book.book_id,
        fa_policy::PrincipalKind::Agent,
        "bookkeeper-bot",
        Some("fa-agent".into()),
        Some("claude-sonnet".into()),
        None,
        0,
    );
    let agent_id = agent.principal;
    for (rec, key) in [(person, b"reg-person".as_slice()), (agent, b"reg-agent")] {
        let ctx = h.ctx();
        let req = principal::PrincipalRegistrationRequest {
            capability: Capability::embedded(PRINCIPAL, &["issue_capability"]).unwrap(),
            record: rec,
            effective_date: DateDay::from_ymd(2026, 3, 1).unwrap(),
            idempotency_key: key.to_vec(),
            description: seal_text(&h, "register principal"),
        };
        let (db, book) = (&mut h.db, &h.book);
        h.runtime
            .block_on(async move { principal::register_principal(db, &ctx, book, req).await })
            .expect("kernel")
            .expect("registered");
    }

    let rent = h.rent;
    let utilities = h.utilities;
    let evidence = h.evidence.clone();
    // 1. Timely entry (effective Mar 15, bounded by Mar 15 tick -> 0d).
    let (timely_vid, _) = post_as(
        &mut h,
        person_id,
        rent,
        10_000,
        b"w-timely",
        DateDay::from_ymd(2026, 3, 15).unwrap(),
        evidence.clone(),
    );
    h.tick(utc_day_ns(2026, 3, 15), true);

    // 2. Late entry (effective Mar 1, bounded by May 1 tick -> 61d > 30d).
    let (late_vid, _) = post_as(
        &mut h,
        person_id,
        utilities,
        4_000,
        b"w-late",
        DateDay::from_ymd(2026, 3, 1).unwrap(),
        evidence,
    );

    // 3. ManualAssertion entry (no source document; ManagementEstimate reason code 4).
    let ma_legs = vec![
        LegPayload::simple(Side::Debit, h.rent, Amount::new(h.usd, 3_500)),
        LegPayload::simple(Side::Credit, h.cash, Amount::new(h.usd, 3_500)),
    ];
    let ma_proposal = EntryPayload {
        schema_minor: fa_model::entry::SCHEMA_MINOR,
        book_id: h.book.book_id,
        branch_id: Id128::TRUNK,
        class: EntryClass::ORIGINAL,
        effective_date: DateDay::from_ymd(2026, 3, 20).unwrap(),
        document_date: None,
        description: seal_text(&h, "accrual by manual assertion"),
        effective_period: None,
        unit_totals: EntryPayload::fold_unit_totals(&ma_legs).unwrap(),
        legs: ma_legs,
        control: None,
        base_totals: None,
        idempotency_key: b"w-manual-assert".to_vec(),
        origin: EntryOrigin::Intent {
            intent_oid: Oid([2; 32]),
            intent_kind: 1,
        },
        principal_ref: person_id,
        session_ref: None,
        evidence: Vec::new(),
        supersession: Vec::new(),
        pending: None,
        external_ids: Vec::new(),
        extensions: Vec::new(),
        tags: Vec::new(),
    };
    let asserted_vid = {
        let ctx = h.ctx();
        let cap = Capability::embedded(person_id, &["post"]).unwrap();
        let stmt = seal_text(&h, "no vendor invoice issued; management estimate");
        let (db, book) = (&mut h.db, &h.book);
        h.runtime.block_on(async {
            attestation::record_manual_assertion(db, &ctx, book, &cap, None, &ma_proposal, 4, stmt)
                .await
                .expect("kernel")
                .expect("attested");
            post(
                db,
                &ctx,
                book,
                PostRequest {
                    proposal: ma_proposal.clone(),
                    approvals: Vec::new(),
                    plan_certificate: None,
                    capability: cap,
                },
            )
            .await
            .expect("kernel")
            .expect("posted")
            .entry_ref()
            .vid
        })
    };
    h.tick(utc_day_ns(2026, 5, 1), true);

    let c = h.checkpointed();
    let base_journal = Journal::read(
        &h.db,
        &h.book,
        Some(c.stored.state.through_seq),
        c.stored.state.evidence_after,
    )
    .unwrap()
    .unwrap();

    // 4 & 5. Append an agent-authored entry and a migrated entry with claimed
    // original timestamp into a combined journal prefix for 902(11) analysis.
    let mut records: Vec<(VId, fa_notary::Record, CommitSeq)> = base_journal
        .leaves
        .iter()
        .map(|l| (l.vid, l.record().unwrap(), l.envelope.commit_seq))
        .collect();
    let next_seq = c.stored.state.through_seq.0 + 1;
    let agent_vid = fa_model::entry_vid(h.book.book_id, &agent_id.0.to_le_bytes(), b"w-agent");
    let agent_legs = vec![
        LegPayload::simple(Side::Debit, h.rent, Amount::new(h.usd, 2_200)),
        LegPayload::simple(Side::Credit, h.cash, Amount::new(h.usd, 2_200)),
    ];
    let agent_entry = EntryPayload {
        schema_minor: fa_model::entry::SCHEMA_MINOR,
        book_id: h.book.book_id,
        branch_id: Id128::TRUNK,
        class: EntryClass::ORIGINAL,
        effective_date: DateDay::from_ymd(2026, 5, 1).unwrap(),
        document_date: None,
        description: seal_text(&h, "agent-drafted promoted entry"),
        effective_period: None,
        unit_totals: EntryPayload::fold_unit_totals(&agent_legs).unwrap(),
        legs: agent_legs,
        control: None,
        base_totals: None,
        idempotency_key: b"w-agent".to_vec(),
        origin: EntryOrigin::Intent {
            intent_oid: Oid([3; 32]),
            intent_kind: 1,
        },
        principal_ref: agent_id,
        session_ref: None,
        evidence: h.evidence.clone(),
        supersession: Vec::new(),
        pending: None,
        external_ids: Vec::new(),
        extensions: Vec::new(),
        tags: Vec::new(),
    }
    .seal(Vec::new(), None)
    .unwrap();
    records.push((
        agent_vid,
        fa_notary::Record::Entry(Box::new(agent_entry)),
        CommitSeq(next_seq),
    ));

    let migrated_vid = fa_model::migration_entry_vid(h.book.book_id, VId(777), b"w-migrated");
    let mig_legs = vec![
        LegPayload::simple(Side::Debit, h.utilities, Amount::new(h.usd, 8_800)),
        LegPayload::simple(Side::Credit, h.cash, Amount::new(h.usd, 8_800)),
    ];
    let migrated_entry = EntryPayload {
        schema_minor: fa_model::entry::SCHEMA_MINOR,
        book_id: h.book.book_id,
        branch_id: Id128::TRUNK,
        class: EntryClass::MIGRATION,
        effective_date: DateDay::from_ymd(2026, 5, 1).unwrap(),
        document_date: None,
        description: seal_text(&h, "migrated opening balance"),
        effective_period: None,
        unit_totals: EntryPayload::fold_unit_totals(&mig_legs).unwrap(),
        legs: mig_legs,
        control: None,
        base_totals: None,
        idempotency_key: b"w-migrated".to_vec(),
        origin: EntryOrigin::Migration {
            run_ref: VId(777),
            source_system: "legacy-erp".into(),
            source_id: seal_text(&h, "ERP-001"),
            source_recorded_at_ns: Some(1_700_000_000_000_000_000),
            source_entered_by: None,
            source_approved_by: None,
            batch_oid: Oid([9; 32]),
        },
        principal_ref: person_id,
        session_ref: None,
        evidence: Vec::new(),
        supersession: Vec::new(),
        pending: None,
        external_ids: Vec::new(),
        extensions: Vec::new(),
        tags: Vec::new(),
    }
    .seal(Vec::new(), None)
    .unwrap();
    records.push((
        migrated_vid,
        fa_notary::Record::Entry(Box::new(migrated_entry)),
        CommitSeq(next_seq + 1),
    ));

    let combined = Journal::from_records_with_evidence(
        h.book.book_id,
        CommitSeq(next_seq + 1),
        c.stored.state.evidence_after,
        records,
    )
    .unwrap();
    let checkpoint = signed_over(&h, &combined);
    let (bundle, cert) = certified(
        &h,
        &combined,
        &checkpoint,
        BundleScope::Prefix,
        &BTreeSet::new(),
    );

    assert_eq!(cert.counts.total_entries, 5);
    assert_eq!(cert.counts.delay_within_1_day, 1);
    assert!(cert.counts.weak_late_entries >= 1);
    assert_eq!(cert.counts.weak_agent_made_entries, 1);
    assert_eq!(cert.counts.weak_manual_assertion_entries, 1);
    assert_eq!(cert.counts.weak_migrated_entries, 1);

    // Timely entry has no weak reason; each of the four weak items is listed.
    assert!(cert.weak_items.iter().all(|w| w.entry_vid != timely_vid));
    assert!(cert.weak_items.iter().any(|w| {
        w.entry_vid == late_vid
            && w.reasons
                .iter()
                .any(|r| matches!(r, fa_notary::WeakItemReason::LateRecording { delay_days } if *delay_days > 30))
    }));
    assert!(cert.weak_items.iter().any(|w| {
        w.entry_vid == agent_vid
            && w.reasons
                .iter()
                .any(|r| matches!(r, fa_notary::WeakItemReason::AgentMade))
    }));
    assert!(cert.weak_items.iter().any(|w| {
        w.entry_vid == asserted_vid
            && w.reasons.iter().any(|r| {
                matches!(
                    r,
                    fa_notary::WeakItemReason::ManualAssertion { reason_code: 4 }
                )
            })
    }));
    assert!(cert.weak_items.iter().any(|w| {
        w.entry_vid == migrated_vid
            && w.reasons
                .iter()
                .any(|r| matches!(r, fa_notary::WeakItemReason::Migrated { source_system, .. } if source_system == "legacy-erp"))
    }));
    assert!(cert.template_md.contains("recorded late"));
    assert!(cert.template_md.contains("entered by an agent principal"));
    assert!(cert.template_md.contains("ManualAssertion"));
    assert!(cert.template_md.contains("legacy-erp"));
    assert!(cert.template_md.contains("claimed only"));

    // The bundle carries the records behind each of these facts, so an
    // outsider recomputes them; one changed count does not pass.
    assert!(cert.template_md.contains("Recomputable Offline"));
    assert_eq!(
        certification_failures(&h, &bundle, &cert.template_md),
        Vec::<&str>::new()
    );
    let altered = cert.template_md.replace(
        "| Weak items: agent-made | 1 |",
        "| Weak items: agent-made | 0 |",
    );
    assert_ne!(altered, cert.template_md);
    assert_eq!(
        certification_failures(&h, &bundle, &altered),
        ["certification_counts"]
    );
}

/// A document reaches the book through `source`, received by `clerk`.
fn import(h: &mut Harness, clerk: VId, source: fa_model::IntakeSource, text: &str) -> EvidenceRef {
    let document = Document {
        book_id: h.book.book_id,
        kind: 1,
        mime: "text/plain".into(),
        grade: 3,
        retrieved_by: clerk,
        bytes: text.as_bytes().to_vec(),
    };
    let citation = document.evidence_ref(1);
    let ctx = h.ctx();
    let cap = Capability::embedded(clerk, &["post"]).unwrap();
    let req = ImportRequest {
        principal: clerk,
        source,
        idempotency_key: text.as_bytes().to_vec(),
        effective_date: DateDay::from_ymd(2026, 3, 15).unwrap(),
        description: seal_text(h, "import"),
        documents: vec![document],
    };
    let (db, book) = (&mut h.db, &h.book);
    h.runtime
        .block_on(async move { import_run(db, &ctx, book, &cap, req).await })
        .expect("kernel")
        .expect("imported");
    citation
}

/// An invoice that reached the book by e-mail and that `clerk` then handed to
/// [`PRINCIPAL`].
fn handed_over_invoice(h: &mut Harness, clerk: VId) -> EvidenceRef {
    let invoice = import(
        h,
        clerk,
        fa_model::IntakeSource::Email {
            message_id: "<invoice-17@vendor.example>".into(),
        },
        "INVOICE 17",
    );
    let ctx = h.ctx();
    let cap = Capability::embedded(clerk, &["post"]).unwrap();
    let (db, book) = (&mut h.db, &h.book);
    h.runtime
        .block_on(async move {
            transfer_custody(db, &ctx, book, &cap, invoice.document_oid, clerk, PRINCIPAL).await
        })
        .expect("kernel")
        .expect("handed over");
    invoice
}

#[test]
fn a_902_11_bundle_carries_no_custody_of_a_withheld_document() {
    let mut h = harness();
    let clerk = VId(0xC1E2);
    let invoice = handed_over_invoice(&mut h, clerk);
    let memo = import(
        &mut h,
        clerk,
        fa_model::IntakeSource::Email {
            message_id: "memo-to-counsel@firm.example".into(),
        },
        "MEMO TO COUNSEL",
    );
    let day = DateDay::from_ymd(2026, 3, 15).unwrap();
    let (rent, utilities) = (h.rent, h.utilities);
    let (invoice_vid, _) = post_as(
        &mut h,
        clerk,
        rent,
        1_700,
        b"cites-invoice",
        day,
        vec![invoice],
    );
    let (memo_vid, _) = post_as(
        &mut h,
        clerk,
        utilities,
        900,
        b"cites-memo",
        day,
        vec![memo],
    );
    h.tick(utc_day_ns(2026, 3, 16), true);

    let c = h.checkpointed();
    let (journal, checkpoint) = bundle_basis(&h.db, &h.ctx(), &h.book, &c.stored, &h.signer)
        .expect("kernel")
        .expect("the prefix reads");
    let withheld = BTreeSet::from([memo.document_oid]);
    // The two entries alone: a whole prefix also holds each import run's own
    // control entry, which names its source and is not about one document.
    let both = BundleScope::Entries(vec![invoice_vid, memo_vid]);
    let (bundle, cert) = certified(&h, &journal, &checkpoint, both.clone(), &withheld);
    assert_eq!(cert.counts.privileged_withheld_entries, 1);
    // The receipt and the hand-over of the invoice.
    assert_eq!(cert.counts.custody_receipt_count, 2);
    assert_eq!(
        certification_failures(&h, &bundle, &cert.template_md),
        Vec::<&str>::new()
    );

    let holds = |bytes: &[u8], text: &str| bytes.windows(text.len()).any(|w| w == text.as_bytes());
    assert!(holds(&bundle.bytes, "invoice-17@vendor.example"));
    assert!(!holds(&bundle.bytes, "memo-to-counsel@firm.example"));
    // A message id comes in angle brackets, which open no element on the page.
    assert!(cert.template_md.contains("&lt;invoice-17@vendor.example>"));
    assert!(!cert.template_md.contains("<invoice"));
    assert!(!cert.template_md.contains("memo-to-counsel@firm.example"));
    assert!(!cert.template_md.contains(&format!("{:032x}", memo_vid.0)));
    // With nothing withheld, the message is there to be found.
    let (open, _) = certified(&h, &journal, &checkpoint, both, &BTreeSet::new());
    assert!(holds(&open.bytes, "memo-to-counsel@firm.example"));

    // Naming a document no entry cites withholds nothing.
    let hidden = cert.template_md.replace(
        &fa_verify::blake3::hex(&memo.document_oid.0),
        &fa_verify::blake3::hex(&[0x11; 32]),
    );
    assert_ne!(hidden, cert.template_md);
    assert!(certification_failures(&h, &bundle, &hidden).contains(&"certification_withheld"));

    // The bundle itself says what is withheld: no other document can take the
    // memo's place, neither one that nothing cites nor one whose custody it
    // carries. The memo's id stands last where the bundle withholds it.
    let withheld_at = bundle
        .bytes
        .windows(32)
        .rposition(|w| w == memo.document_oid.0)
        .expect("the withheld document");
    for (other, why) in [
        ([0x11; 32], "none of its accounting entries cites it"),
        (invoice.document_oid.0, "carries its custody events"),
    ] {
        let mut forged = bundle.bytes.clone();
        forged[withheld_at..withheld_at + 32].copy_from_slice(&other);
        let report =
            fa_verify::verify_bundle(&forged, &[h.signer.public_key()], None).expect("reads");
        let failed = not_passed(&report);
        assert_eq!(names(&failed), ["recording_records"]);
        assert!(failed[0].2.contains(why), "{failed:?}");
        assert!(report.recording.is_none());
    }

    // A changed custody record is no longer the leaf the checkpoint covers,
    // and then no certification is judged against it.
    let mut forged = bundle.bytes.clone();
    let at = forged
        .windows(10)
        .position(|w| w == b"invoice-17")
        .expect("the message identity");
    forged[at + 9] = b'8';
    let report = fa_verify::verify_bundle(&forged, &[h.signer.public_key()], None).expect("reads");
    assert_eq!(names(&not_passed(&report)), ["recording_records"]);
    assert!(report.recording.is_none());
}

/// A book checkpointed before the accumulator covered evidence records: its
/// later states leave out the records of its entries-only history, and a
/// hand-over without the receipt it follows cannot be checked.
#[test]
fn a_902_11_certification_states_no_custody_whose_receipt_the_prefix_lacks() {
    let mut h = harness();
    let clerk = VId(0xC1E2);
    let invoice = handed_over_invoice(&mut h, clerk);
    let day = DateDay::from_ymd(2026, 3, 15).unwrap();
    let rent = h.rent;
    let (vid, _) = post_as(
        &mut h,
        clerk,
        rent,
        1_700,
        b"cites-invoice",
        day,
        vec![invoice],
    );
    h.tick(utc_day_ns(2026, 3, 16), true);
    let c = h.checkpointed();
    let (journal, checkpoint) = bundle_basis(&h.db, &h.ctx(), &h.book, &c.stored, &h.signer)
        .expect("kernel")
        .expect("the prefix reads");
    let entry = BundleScope::Entries(vec![vid]);
    let (bundle, cert) = certified(&h, &journal, &checkpoint, entry.clone(), &BTreeSet::new());
    assert_eq!(cert.counts.custody_receipt_count, 2);
    assert_eq!(
        certification_failures(&h, &bundle, &cert.template_md),
        Vec::<&str>::new()
    );

    let records: Vec<(VId, fa_notary::Record, CommitSeq)> = journal
        .leaves
        .iter()
        .map(|l| (l.vid, l.record().unwrap(), l.envelope.commit_seq))
        .collect();
    let received = records
        .iter()
        .find_map(|(_, record, seq)| match record {
            fa_notary::Record::Custody(event)
                if event.document_oid == invoice.document_oid && event.index == 0 =>
            {
                Some(*seq)
            }
            _ => None,
        })
        .expect("the receipt");
    let upgraded = Journal::from_records_with_evidence(
        h.book.book_id,
        journal.through_seq,
        Some(received),
        records
            .into_iter()
            .filter(|(_, record, seq)| {
                matches!(record, fa_notary::Record::Entry(_)) || *seq > received
            })
            .collect(),
    )
    .unwrap();
    let checkpoint = signed_over(&h, &upgraded);
    let (bundle, cert) = certified(&h, &upgraded, &checkpoint, entry, &BTreeSet::new());
    assert_eq!(cert.counts.custody_receipt_count, 0);
    assert!(!cert.template_md.contains("invoice-17@vendor.example"));
    assert!(!cert.template_md.contains("CustodyTransfer"));
    assert_eq!(
        certification_failures(&h, &bundle, &cert.template_md),
        Vec::<&str>::new()
    );
}

#[test]
fn a_902_11_bundle_can_also_carry_provenance_closures() {
    let mut h = harness();
    let vid = h.post_on(h.rent, 15_000, b"closed-over", 10, EntryClass::ORIGINAL);
    h.tick(utc_day_ns(2026, 3, 11), true);
    let c = h.checkpointed();
    let (journal, checkpoint) = bundle_basis(&h.db, &h.ctx(), &h.book, &c.stored, &h.signer)
        .expect("kernel")
        .expect("the prefix reads");
    let closure = evidence::provenance_closure_at(&h.db, &h.book, vid, journal.through_seq)
        .expect("kernel")
        .expect("the entry's closure");
    let closures = std::collections::BTreeMap::from([(vid, closure)]);
    let (bundle, cert) = certified_with_closures(
        &h,
        &journal,
        &checkpoint,
        BundleScope::Entries(vec![vid]),
        Some(&closures),
        &BTreeSet::new(),
    );
    assert!(bundle.carries_recording_facts());
    assert_eq!(
        certification_failures(&h, &bundle, &cert.template_md),
        Vec::<&str>::new()
    );
    let report =
        fa_verify::verify_bundle(&bundle.bytes, &[h.signer.public_key()], None).expect("reads");
    assert_eq!(
        report.summary.closures.as_ref().map(|c| c.entries),
        Some(1),
        "{:#?}",
        report.checks
    );
}

#[test]
fn entries_without_clock_evidence_or_a_registered_principal_are_counted_as_unknown() {
    // The one clock record is not corroborated by its source's monotonic
    // clock, so it dates nothing, and no principal is registered.
    let mut h = harness();
    h.post_on(h.rent, 15_000, b"unclocked-1", 10, EntryClass::ORIGINAL);
    h.post_on(h.utilities, 8_000, b"unclocked-2", 20, EntryClass::ORIGINAL);
    h.tick(utc_day_ns(2026, 3, 21), false);

    let c = h.checkpointed();
    let journal = Journal::read(
        &h.db,
        &h.book,
        Some(c.stored.state.through_seq),
        c.stored.state.evidence_after,
    )
    .unwrap()
    .unwrap();
    let (bundle, cert) = certified(
        &h,
        &journal,
        &c.checkpoint,
        BundleScope::Prefix,
        &BTreeSet::new(),
    );
    assert_eq!(
        certification_failures(&h, &bundle, &cert.template_md),
        Vec::<&str>::new()
    );

    assert_eq!(cert.counts.total_entries, 2);
    assert_eq!(cert.counts.disclosed_entries, 2);
    assert_eq!(cert.counts.no_clock_evidence, 2);
    assert_eq!(cert.counts.delay_within_1_day, 0);
    assert_eq!(cert.counts.delay_2_to_7_days, 0);
    assert_eq!(cert.counts.delay_8_to_30_days, 0);
    assert_eq!(cert.counts.delay_over_30_days, 0);
    assert_eq!(cert.counts.principal_unknown_kind, 2);
    assert_eq!(cert.counts.principal_person, 0);
    assert_eq!(cert.counts.principal_system, 0);
    assert_eq!(cert.counts.principal_agent, 0);
    assert!(cert.entries.iter().all(|e| e.delay_days.is_none()));
    assert!(
        cert.entries
            .iter()
            .all(|e| e.principal_kind == fa_notary::RecordedPrincipalKind::Unknown)
    );
    assert!(cert.template_md.contains("unknown kind"));
    assert!(cert.template_md.contains("no clock evidence"));
}

/// No page is written that `fa-verify` could not judge: not for a bundle
/// without the records, and not with text that could hide the facts.
#[test]
fn a_902_11_certification_nobody_could_check_is_refused() {
    let mut h = harness();
    h.post_on(h.rent, 15_000, b"refused-page", 10, EntryClass::ORIGINAL);
    let c = h.checkpointed();
    let (journal, checkpoint) = bundle_basis(&h.db, &h.ctx(), &h.book, &c.stored, &h.signer)
        .expect("kernel")
        .expect("the prefix reads");
    let plain = h
        .bundle(
            &c.stored,
            &BundleRequest {
                scope: BundleScope::Prefix,
                balances: Vec::new(),
                inline_documents: false,
            },
        )
        .expect("bundle");
    let (recorded, _) = certified(
        &h,
        &journal,
        &checkpoint,
        BundleScope::Prefix,
        &BTreeSet::new(),
    );
    assert!(!plain.carries_recording_facts() && recorded.carries_recording_facts());

    let page = |matter: &str, reviewer: &str, bundle: &fa_notary::Bundle| {
        let receipt = ProductionReceipt::sign(
            ReceiptBody {
                bundle_digest: bundle.digest,
                producer_principal: PRINCIPAL,
                produced_at_seq: h.db.frontier().unwrap(),
                capability_commitment: [0x66; 32],
                time_evidence_oid: None,
            },
            &h.signer,
        )
        .unwrap();
        fa_notary::Fre90211Certification::generate(
            matter,
            &journal,
            None,
            bundle,
            &checkpoint,
            &receipt,
            &std::collections::BTreeMap::new(),
            &BTreeSet::new(),
            Some(fa_notary::CounselReview {
                reviewer: reviewer.to_string(),
                reviewed_on: DateDay::from_ymd(2026, 3, 20).unwrap(),
            }),
        )
        .map(|_| ())
    };
    let refused = |field| Err(fa_notary::ProductionError::InvalidField(field));
    assert_eq!(page("M-1", "R. Alvarez", &recorded), Ok(()));
    assert_eq!(
        page("M-1", "R. Alvarez", &plain),
        refused("bundle without the records an FRE 902(11) certification rests on")
    );
    assert_eq!(
        page("M-1 <!--", "R. Alvarez", &recorded),
        refused("matter_id")
    );
    assert_eq!(
        page("M-1", "<details>", &recorded),
        refused("counsel_review.reviewer")
    );
}

#[path = "notary/supplemented_production.rs"]
mod supplemented_production;
