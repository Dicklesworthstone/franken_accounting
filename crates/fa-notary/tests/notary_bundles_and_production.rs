//! Notary evidence-bundle scope verification, bundle limits, document binding,
//! litigation production packages, and supplemented production tests
//! (split from `tests/notary.rs`).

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

#[path = "notary/supplemented_production.rs"]
mod supplemented_production;
