//! End-to-end invariant tests for `FA-INV-05.by-reference-downgrade` (plan §9.2,
//! §13.6): an attested `ByReferenceOnly` external evidence policy downgrades
//! dependent certificates to `VerifiableIfArtifactsSupplied`, while unattested
//! by-reference intake, unauthorized policy weakening, and forged `Full` grades
//! or tampered dependency lists are refused.
#![forbid(unsafe_code)]

use fa::certificate::code::CERTIFICATE_INVALID;
use fa::report_artifact::ReportArtifact;
use fa::statements::StatementSelection;
use fa::{
    Book, BookKeys, Capability, CompletenessGrade, DOWNGRADED_CERTIFICATE_FORMAT, Entropy,
    ExternalDocumentReference, ExternalEvidenceDependency, ExternalEvidenceMode,
    ExternalEvidencePolicyActivationRequest, ExternalEvidencePolicyRecord, Op, Profile,
    ReportCertificate, ReportSelection, TrialBalanceSelection,
};
use fa_journal::refusal::{code, exit};
use fa_journal::{AccountSpec, BookSpec, Document, PostRequest, UnitPolicy};
use fa_model::{
    AccountType, EntryClass, EntryOrigin, EntryPayload, Erasable, EvidenceRef, Id128, LegPayload,
    Oid, account_vid,
};
use fa_money::{Amount, Side, UnitId, UnitRegistry};
use fa_registry::evidence_policy::EvidencePolicy;
use fa_statements::StatementDefinition;
use fa_time::{DateDay, FiscalCalendar, PeriodTransition};
use fgdb_crypto::Hasher;
use fgdb_types::VId;

#[path = "support/signed_approval.rs"]
mod signed_approval;
use signed_approval::ApproveWithKey;

const PREPARER: VId = VId(10);
const APPROVER_A: VId = VId(20);
const APPROVER_B: VId = VId(30);
const OUTSIDER: VId = VId(40);
const AGENT: VId = VId(50);

const STORE_BOOK_BLOBS: u16 = 1;

fn book_head(book: &Book) -> fgdb_types::CommitSeq {
    book.head(&Capability::embedded(VId(1), &["read"]).unwrap())
        .unwrap()
        .unwrap()
}

fn evidence_policy() -> EvidencePolicy {
    EvidencePolicy::embedded().expect("embedded evidence policy")
}

fn invoice_kind() -> u8 {
    evidence_policy().kind_by_name("Invoice").unwrap().tag
}

fn resolution_kind() -> u8 {
    evidence_policy().kind_by_name("Memo").unwrap().tag
}

fn human_upload_grade() -> u8 {
    evidence_policy().grade_by_name("HumanUpload").unwrap().tag
}

fn primary_role() -> u8 {
    evidence_policy().role_by_name("Source").unwrap().tag
}

fn human_cap(holder: VId, ops: &[Op]) -> Capability {
    Capability::new(holder, Profile::Human, ops, PREPARER).unwrap()
}

fn full_human(holder: VId) -> Capability {
    human_cap(
        holder,
        &[
            Op::Read,
            Op::Post,
            Op::Approve,
            Op::Produce,
            Op::SchemaChange,
            Op::RuleChange,
            Op::Close,
            Op::IssueCapability,
        ],
    )
}

fn book_fixture(seed: u8) -> (Book, UnitId, Oid) {
    let units = UnitRegistry::with_defaults();
    let usd = units.lookup("USD").unwrap();
    let spec = BookSpec {
        book_id: Id128([seed; 16]),
        name: format!("ByReferenceDowngrade-{seed}"),
        base_unit: usd,
        calendar: FiscalCalendar::monthly("cal", 1, 1).unwrap(),
        time_zone_policy: None,
        entities: Vec::new(),
        opening_date: None,
    };
    let mut book = Book::create_memory(
        BookKeys::for_development(seed),
        spec,
        Entropy::deterministic(seed as u64),
    )
    .expect("create memory book");
    let owner = full_human(PREPARER);
    let chart = vec![
        AccountSpec {
            code: "1000".into(),
            name: "Cash".into(),
            account_type: AccountType::ASSET.0,
            normal_balance: 0,
            is_leaf: true,
            unit_policy: UnitPolicy::Single(usd),
            parent_code: None,
            limit: None,
        },
        AccountSpec {
            code: "4000".into(),
            name: "Revenue".into(),
            account_type: AccountType::REVENUE.0,
            normal_balance: 1,
            is_leaf: true,
            unit_policy: UnitPolicy::Single(usd),
            parent_code: None,
            limit: None,
        },
    ];
    book.install_chart(
        &chart,
        PREPARER,
        DateDay::from_ymd(2026, 1, 1).unwrap(),
        b"chart-init",
        &owner,
    )
    .unwrap()
    .expect("install chart");
    book.create_periods(2026, PREPARER, &owner)
        .unwrap()
        .expect("create FY2026");
    for (p, key) in [
        ("FY2026-P01", b"open-p01".as_slice()),
        ("FY2026-P02", b"open-p02".as_slice()),
        ("FY2026-P03", b"open-p03".as_slice()),
    ] {
        book.transition_period(p, PeriodTransition::Open, PREPARER, 1, key, &owner)
            .unwrap()
            .expect("open period");
    }
    let authority = Document {
        book_id: book.context().book_id,
        kind: resolution_kind(),
        mime: "text/plain".into(),
        grade: human_upload_grade(),
        retrieved_by: PREPARER,
        bytes: b"Board resolution authorizing external archival evidence references".to_vec(),
    };
    let auth_oid = book
        .add_document(&authority)
        .unwrap()
        .expect("add authority doc")
        .oid;
    (book, usd, auth_oid)
}

fn post_revenue(
    book: &mut Book,
    usd: UnitId,
    day: DateDay,
    amount: i128,
    evidence: Vec<EvidenceRef>,
    key: &[u8],
) {
    let cash = account_vid(book.context().book_id, "1000");
    let rev = account_vid(book.context().book_id, "4000");
    let seal = |text: &str, tag: u8| {
        Erasable::seal(
            &text.to_string(),
            None,
            &book.context().seal_key,
            [tag; 32],
            [tag; 24],
        )
    };
    let legs = vec![
        LegPayload {
            account_ref: cash,
            side: Side::Debit,
            amount: Amount::new(usd, amount),
            base_amount: None,
            dimension_set: Vec::new(),
            settles: Vec::new(),
            memo: None,
        },
        LegPayload {
            account_ref: rev,
            side: Side::Credit,
            amount: Amount::new(usd, amount),
            base_amount: None,
            dimension_set: Vec::new(),
            settles: Vec::new(),
            memo: None,
        },
    ];
    let unit_totals = EntryPayload::fold_unit_totals(&legs).unwrap();
    let proposal = EntryPayload {
        schema_minor: fa_model::entry::EXTENSIONS_MINOR,
        book_id: book.context().book_id,
        branch_id: Id128::TRUNK,
        class: EntryClass::ORIGINAL,
        effective_date: day,
        document_date: Some(day),
        description: seal(&format!("revenue {}", String::from_utf8_lossy(key)), 3),
        effective_period: None,
        legs,
        control: None,
        unit_totals,
        base_totals: None,
        idempotency_key: key.to_vec(),
        origin: EntryOrigin::Intent {
            intent_oid: Oid([0x11; 32]),
            intent_kind: 1,
        },
        principal_ref: PREPARER,
        session_ref: None,
        evidence,
        supersession: Vec::new(),
        pending: None,
        external_ids: Vec::new(),
        extensions: Vec::new(),
        tags: Vec::new(),
    };
    book.post(PostRequest {
        proposal,
        capability: full_human(PREPARER),
        approvals: Vec::new(),
        plan_certificate: None,
    })
    .unwrap()
    .expect("post revenue");
}

fn activate_policy(
    book: &mut Book,
    mode: ExternalEvidenceMode,
    accepted_by: VId,
    authority_document: Oid,
    generation: u32,
    key: &[u8],
) -> fa::ExternalEvidencePolicyActivated {
    let record = ExternalEvidencePolicyRecord::new(
        book.context().book_id,
        mode,
        accepted_by,
        authority_document,
        format!("Attested policy generation {generation}: {}", mode.as_str()),
        generation,
    );
    let proposal = book
        .prepare_external_evidence_policy_activation(
            &full_human(PREPARER),
            PREPARER,
            &record,
            DateDay::from_ymd(2026, 2, 1).unwrap(),
            key,
            "activate external evidence policy",
        )
        .expect("prepare activation")
        .expect("rule-change capability admitted");
    let digest = proposal.proposal_digest().unwrap();
    let app_a = book
        .approve_with_key(full_human(APPROVER_A), digest)
        .unwrap()
        .expect("approver A")
        .approval();
    let app_b = book
        .approve_with_key(full_human(APPROVER_B), digest)
        .unwrap()
        .expect("approver B")
        .approval();
    book.activate_external_evidence_policy(ExternalEvidencePolicyActivationRequest {
        record,
        proposal,
        capability: full_human(PREPARER),
        approvals: vec![app_a, app_b],
    })
    .unwrap()
    .expect("activate external evidence policy")
}

fn reseal_digest(cert: &mut ReportCertificate) {
    let bytes = cert.canonical_bytes().unwrap();
    let domain: &[u8] = if cert.completeness_grade.is_full() {
        fa::certificate::CERTIFICATE_FORMAT
    } else {
        DOWNGRADED_CERTIFICATE_FORMAT
    };
    let mut h = Hasher::new();
    h.update(domain);
    h.update(&bytes[..bytes.len() - 32]);
    cert.digest = h.finalize().0;
}

#[test]
fn attested_by_reference_policy_downgrades_dependent_certificates_and_preserves_inline_only_full() {
    let (mut book, usd, auth_oid) = book_fixture(0x51);
    let read_cap = full_human(PREPARER);
    assert!(
        book.external_evidence_policy(&read_cap)
            .unwrap()
            .unwrap()
            .is_none()
    );

    // 1. Default RetainCanonicalBytes book: inline doc AND standard retained
    // external blob (> 12 KiB) both produce CompletenessGrade::Full (v1 bytes).
    let inline_p01 = Document {
        book_id: book.context().book_id,
        kind: invoice_kind(),
        mime: "text/plain".into(),
        grade: human_upload_grade(),
        retrieved_by: PREPARER,
        bytes: b"Invoice P01 inline".to_vec(),
    };
    book.add_document(&inline_p01).unwrap().unwrap();
    let external_p01_bytes = vec![0xAB; 20 * 1024];
    let external_p01 = Document {
        book_id: book.context().book_id,
        kind: invoice_kind(),
        mime: "application/octet-stream".into(),
        grade: human_upload_grade(),
        retrieved_by: PREPARER,
        bytes: external_p01_bytes,
    };
    let ext_p01_added = book.add_document(&external_p01).unwrap().unwrap();
    post_revenue(
        &mut book,
        usd,
        DateDay::from_ymd(2026, 1, 10).unwrap(),
        1_000,
        vec![inline_p01.evidence_ref(primary_role())],
        b"p01-inline",
    );
    post_revenue(
        &mut book,
        usd,
        DateDay::from_ymd(2026, 1, 20).unwrap(),
        2_000,
        vec![external_p01.evidence_ref(primary_role())],
        b"p01-ext",
    );

    let tb_p01_before = book
        .certify_trial_balance(
            &read_cap,
            TrialBalanceSelection::Periods(vec!["FY2026-P01".into()]),
            None,
        )
        .unwrap()
        .expect("certify P01 before ByReferenceOnly");
    assert_eq!(
        tb_p01_before.certificate.completeness_grade,
        CompletenessGrade::Full
    );
    let tb_p01_before_bytes = tb_p01_before.certificate.canonical_bytes().unwrap();
    assert!(
        tb_p01_before_bytes.starts_with(fa::certificate::CERTIFICATE_FORMAT),
        "Full trial balance must retain v1 wire format"
    );
    book.replay_trial_balance(&read_cap, &tb_p01_before.certificate)
        .unwrap()
        .expect("replay pre-activation Full TB");

    // 2. Activate attested ByReferenceOnly under dual Human control.
    let gen0 = activate_policy(
        &mut book,
        ExternalEvidenceMode::ByReferenceOnly,
        APPROVER_A,
        auth_oid,
        0,
        b"eep-gen-0",
    );
    assert_eq!(gen0.mode, ExternalEvidenceMode::ByReferenceOnly);
    assert_eq!(gen0.generation, 0);
    assert_eq!(gen0.accepted_by, APPROVER_A);
    assert!(!gen0.already_recorded);

    // Exact retry returns the recorded activation without rewriting.
    let active = book
        .external_evidence_policy(&read_cap)
        .unwrap()
        .unwrap()
        .expect("active ByReferenceOnly policy");
    assert_eq!(active.control_entry, gen0.control_entry);
    assert_eq!(active.policy_digest, gen0.policy_digest);
    assert_eq!(active.record.accepted_by, APPROVER_A);

    // 3. Record a by-reference external document (zero bytes written to BlobStore)
    // and post an entry in FY2026-P02 citing it.
    let by_ref_doc = Document {
        book_id: book.context().book_id,
        kind: invoice_kind(),
        mime: "application/pdf".into(),
        grade: human_upload_grade(),
        retrieved_by: PREPARER,
        bytes: vec![0xCD; 24 * 1024],
    };
    let by_ref = ExternalDocumentReference::from_document(&by_ref_doc, STORE_BOOK_BLOBS);
    let by_ref_added = book
        .add_document_by_reference(&by_ref)
        .unwrap()
        .expect("admit by-reference doc under active ByReferenceOnly");
    assert_eq!(by_ref_added.oid, by_ref.oid());
    post_revenue(
        &mut book,
        usd,
        DateDay::from_ymd(2026, 2, 15).unwrap(),
        5_000,
        vec![by_ref.evidence_ref(primary_role())],
        b"p02-byref",
    );

    // 4. Dependent certificates downgrade to VerifiableIfArtifactsSupplied (v16),
    // survive canonical encode/decode, ReportArtifact decode, retention & replay!
    let tb_p02 = book
        .certify_trial_balance(
            &read_cap,
            TrialBalanceSelection::Activity(vec!["FY2026-P02".into()]),
            None,
        )
        .unwrap()
        .expect("certify P02 activity");
    let expected_dep = ExternalEvidenceDependency {
        document_oid: by_ref.oid(),
        doc_commit: by_ref.doc_commit,
        store: STORE_BOOK_BLOBS,
    };
    assert_eq!(
        tb_p02.certificate.completeness_grade,
        CompletenessGrade::VerifiableIfArtifactsSupplied {
            policy_control: gen0.control_entry,
            policy_digest: gen0.policy_digest,
            accepted_by: APPROVER_A,
            external_documents: vec![expected_dep.clone()],
        }
    );
    let wire_v16 = tb_p02.certificate.canonical_bytes().unwrap();
    assert!(wire_v16.starts_with(DOWNGRADED_CERTIFICATE_FORMAT));
    let decoded = ReportCertificate::decode(&wire_v16).expect("decode v16 certificate");
    assert_eq!(decoded, tb_p02.certificate);
    let artifact = ReportArtifact::decode(&wire_v16).expect("ReportArtifact decodes v16");
    assert_eq!(artifact.digest(), &tb_p02.certificate.digest);
    book.retain_certificate(PREPARER, &read_cap, &tb_p02.certificate)
        .unwrap()
        .expect("retain v16 certificate");
    let loaded = book
        .read_certificate(&read_cap, &tb_p02.certificate.digest)
        .unwrap()
        .expect("read retained v16 certificate");
    assert_eq!(loaded, tb_p02.certificate);
    book.replay_trial_balance(&read_cap, &loaded)
        .unwrap()
        .expect("replay downgraded v16 trial balance");

    // 4b. Independent offline verification (`fa-verify`): export a signed
    // portable report bundle carrying the v16 downgraded trial balance and
    // verify it offline against the journal prefix's authenticated PolicyControl.
    let witness_cap = Capability::embedded(PREPARER, &["witness", "produce", "read"])
        .expect("witness+produce+read cap");
    book.checkpoint(PREPARER, &witness_cap)
        .unwrap()
        .expect("checkpoint after ByReferenceOnly activation");
    let produced_v16 = book
        .produce_report_bundle(PREPARER, &witness_cap, None, &tb_p02.certificate)
        .unwrap()
        .expect("produce v16 report bundle")
        .expect("checkpoint covers v16 certificate");
    let verified_v16 = fa_verify::report::verify_report_expected(
        &produced_v16.bundle.bytes,
        &[book.checkpoint_public_key()],
        None,
        Some(&produced_v16.receipt),
        Some(&tb_p02.certificate.digest),
    )
    .expect("standalone fa-verify verifies downgraded v16 report bundle");
    assert_eq!(verified_v16.output, tb_p02.certificate.output);
    assert_eq!(verified_v16.known_at, tb_p02.certificate.known_at.0);

    // Pre-activation Full v1 report ALSO verifies offline against the post-activation prefix.
    let produced_v1 = book
        .produce_report_bundle(PREPARER, &witness_cap, None, &tb_p01_before.certificate)
        .unwrap()
        .expect("produce pre-activation v1 report bundle")
        .expect("checkpoint covers v1 certificate");
    let verified_v1 = fa_verify::report::verify_report_expected(
        &produced_v1.bundle.bytes,
        &[book.checkpoint_public_key()],
        None,
        Some(&produced_v1.receipt),
        Some(&tb_p01_before.certificate.digest),
    )
    .expect("standalone fa-verify verifies pre-activation Full v1 report bundle");
    assert_eq!(verified_v1.output, tb_p01_before.certificate.output);

    // 5. Financial statement covering FY2026-P02 ALSO downgrades & replays.
    let stmt_sel = StatementSelection {
        definition: StatementDefinition::embedded("income-statement").unwrap(),
        periods: vec!["FY2026-P02".into()],
        comparative: Vec::new(),
    };
    let certified_stmt = book
        .certify_report(&read_cap, ReportSelection::from(stmt_sel), None)
        .unwrap()
        .expect("certify P02 income statement");
    assert_eq!(
        certified_stmt.certificate.completeness_grade,
        CompletenessGrade::VerifiableIfArtifactsSupplied {
            policy_control: gen0.control_entry,
            policy_digest: gen0.policy_digest,
            accepted_by: APPROVER_A,
            external_documents: vec![expected_dep.clone()],
        }
    );
    let stmt_wire = certified_stmt.certificate.canonical_bytes().unwrap();
    assert!(stmt_wire.starts_with(DOWNGRADED_CERTIFICATE_FORMAT));
    assert_eq!(
        ReportCertificate::decode(&stmt_wire).unwrap(),
        certified_stmt.certificate
    );
    book.replay_report(&read_cap, &certified_stmt.certificate)
        .unwrap()
        .expect("replay downgraded v16 statement");

    // 6. P01 certified AFTER ByReferenceOnly is active ALSO downgrades for its external doc.
    let tb_p01_after = book
        .certify_trial_balance(
            &read_cap,
            TrialBalanceSelection::Periods(vec!["FY2026-P01".into()]),
            None,
        )
        .unwrap()
        .expect("certify P01 while ByReferenceOnly active");
    assert_eq!(
        tb_p01_after.certificate.completeness_grade,
        CompletenessGrade::VerifiableIfArtifactsSupplied {
            policy_control: gen0.control_entry,
            policy_digest: gen0.policy_digest,
            accepted_by: APPROVER_A,
            external_documents: vec![ExternalEvidenceDependency {
                document_oid: ext_p01_added.oid,
                doc_commit: ext_p01_added.doc_commit,
                store: STORE_BOOK_BLOBS,
            }],
        }
    );

    // 7. Inline-only period (FY2026-P03) stays CompletenessGrade::Full even while
    // ByReferenceOnly is active, because zero external documents enter its closure.
    let inline_p03 = Document {
        book_id: book.context().book_id,
        kind: invoice_kind(),
        mime: "text/plain".into(),
        grade: human_upload_grade(),
        retrieved_by: PREPARER,
        bytes: b"Invoice P03 inline only".to_vec(),
    };
    book.add_document(&inline_p03).unwrap().unwrap();
    post_revenue(
        &mut book,
        usd,
        DateDay::from_ymd(2026, 3, 5).unwrap(),
        3_000,
        vec![inline_p03.evidence_ref(primary_role())],
        b"p03-inline-only",
    );
    let tb_p03 = book
        .certify_trial_balance(
            &read_cap,
            TrialBalanceSelection::Activity(vec!["FY2026-P03".into()]),
            None,
        )
        .unwrap()
        .expect("certify inline-only P03");
    assert_eq!(
        tb_p03.certificate.completeness_grade,
        CompletenessGrade::Full
    );
    assert!(
        tb_p03
            .certificate
            .canonical_bytes()
            .unwrap()
            .starts_with(fa::certificate::CERTIFICATE_FORMAT)
    );

    // 8. Restoring RetainCanonicalBytes (generation 1) never retroactively
    // upgrades a certificate depending on a doc admitted under ByReferenceOnly,
    // while pre-activation Full certificates still replay cleanly.
    let gen1 = activate_policy(
        &mut book,
        ExternalEvidenceMode::RetainCanonicalBytes,
        APPROVER_B,
        auth_oid,
        1,
        b"eep-gen-1",
    );
    assert_eq!(gen1.mode, ExternalEvidenceMode::RetainCanonicalBytes);
    let tb_p02_after_restore = book
        .certify_trial_balance(
            &read_cap,
            TrialBalanceSelection::Activity(vec!["FY2026-P02".into()]),
            None,
        )
        .unwrap()
        .expect("certify P02 after restoring RetainCanonicalBytes");
    assert_eq!(
        tb_p02_after_restore.certificate.completeness_grade,
        CompletenessGrade::VerifiableIfArtifactsSupplied {
            policy_control: gen0.control_entry,
            policy_digest: gen0.policy_digest,
            accepted_by: APPROVER_A,
            external_documents: vec![expected_dep],
        }
    );
    book.replay_trial_balance(&read_cap, &tb_p01_before.certificate)
        .unwrap()
        .expect("pre-activation Full certificate still replays after policy transitions");
}

#[test]
fn unattested_by_reference_intake_and_policy_weakening_are_refused() {
    let (mut book, _usd, auth_oid) = book_fixture(0x52);

    // Negative 1: by-reference intake is refused on default RetainCanonicalBytes book.
    let by_ref_doc = Document {
        book_id: book.context().book_id,
        kind: invoice_kind(),
        mime: "application/pdf".into(),
        grade: human_upload_grade(),
        retrieved_by: PREPARER,
        bytes: vec![0xEF; 20 * 1024],
    };
    let by_ref = ExternalDocumentReference::from_document(&by_ref_doc, STORE_BOOK_BLOBS);
    let before = book_head(&book);
    let refused = book
        .add_document_by_reference(&by_ref)
        .unwrap()
        .unwrap_err();
    assert_eq!(
        (refused.code, refused.exit),
        (code::BY_REFERENCE_POLICY_REQUIRED, exit::REFUSAL)
    );
    assert_eq!(book_head(&book), before);

    // Helper to build a candidate ByReferenceOnly proposal.
    let make_req = |book: &Book,
                    mode: ExternalEvidenceMode,
                    accepted_by: VId,
                    authority: Oid,
                    preparer: VId,
                    key: &[u8]| {
        let record = ExternalEvidencePolicyRecord::new(
            book.context().book_id,
            mode,
            accepted_by,
            authority,
            "Attempted weakening",
            0,
        );
        let proposal = book
            .prepare_external_evidence_policy_activation(
                &full_human(PREPARER),
                preparer,
                &record,
                DateDay::from_ymd(2026, 2, 1).unwrap(),
                key,
                "attempted weakening",
            )
            .unwrap()
            .unwrap();
        (record, proposal)
    };

    // Negative 2: Agent-profile capability cannot mint RuleChange, prepare an activation,
    // OR activate ByReferenceOnly.
    assert!(Capability::new(AGENT, Profile::Agent, &[Op::RuleChange], PREPARER).is_err());
    let (rec_agent, prop_agent) = make_req(
        &book,
        ExternalEvidenceMode::ByReferenceOnly,
        AGENT,
        auth_oid,
        AGENT,
        b"neg-agent",
    );
    let agent_cap =
        Capability::new(AGENT, Profile::Agent, &[Op::Read, Op::Post], PREPARER).unwrap();
    let prep_refusal = book
        .prepare_external_evidence_policy_activation(
            &agent_cap,
            AGENT,
            &rec_agent,
            DateDay::from_ymd(2026, 2, 1).unwrap(),
            b"neg-agent-prep",
            "agent prepare attempt",
        )
        .unwrap()
        .unwrap_err();
    assert_eq!(prep_refusal.exit, exit::SAFETY);
    let before = book_head(&book);
    let err = book
        .activate_external_evidence_policy(ExternalEvidencePolicyActivationRequest {
            record: rec_agent,
            proposal: prop_agent,
            capability: agent_cap,
            approvals: Vec::new(),
        })
        .unwrap()
        .unwrap_err();
    assert_eq!(err.exit, exit::SAFETY);
    assert_eq!(book_head(&book), before);

    // Negative 3: Single approval (missing dual control) is refused.
    let (rec_one, prop_one) = make_req(
        &book,
        ExternalEvidenceMode::ByReferenceOnly,
        APPROVER_A,
        auth_oid,
        PREPARER,
        b"neg-one-app",
    );
    let digest_one = prop_one.proposal_digest().unwrap();
    let app_a = book
        .approve_with_key(full_human(APPROVER_A), digest_one)
        .unwrap()
        .unwrap()
        .approval();
    let before = book_head(&book);
    let err = book
        .activate_external_evidence_policy(ExternalEvidencePolicyActivationRequest {
            record: rec_one,
            proposal: prop_one,
            capability: full_human(PREPARER),
            approvals: vec![app_a],
        })
        .unwrap()
        .unwrap_err();
    assert_eq!((err.code, err.exit), (code::APPROVALS, exit::SAFETY));
    assert_eq!(book_head(&book), before);

    // Negative 4: `accepted_by` who neither prepared nor approved is refused.
    let (rec_outsider, prop_outsider) = make_req(
        &book,
        ExternalEvidenceMode::ByReferenceOnly,
        OUTSIDER,
        auth_oid,
        PREPARER,
        b"neg-outsider",
    );
    let digest_out = prop_outsider.proposal_digest().unwrap();
    let a1 = book
        .approve_with_key(full_human(APPROVER_A), digest_out)
        .unwrap()
        .unwrap()
        .approval();
    let a2 = book
        .approve_with_key(full_human(APPROVER_B), digest_out)
        .unwrap()
        .unwrap()
        .approval();
    let before = book_head(&book);
    let err = book
        .activate_external_evidence_policy(ExternalEvidencePolicyActivationRequest {
            record: rec_outsider,
            proposal: prop_outsider,
            capability: full_human(PREPARER),
            approvals: vec![a1, a2],
        })
        .unwrap()
        .unwrap_err();
    assert_eq!((err.code, err.exit), (code::STRUCTURE, exit::USAGE));
    assert_eq!(book_head(&book), before);

    // Negative 5: Unknown authority document is refused.
    let (rec_missing_doc, prop_missing_doc) = make_req(
        &book,
        ExternalEvidenceMode::ByReferenceOnly,
        APPROVER_A,
        Oid([0x99; 32]),
        PREPARER,
        b"neg-missing-doc",
    );
    let digest_md = prop_missing_doc.proposal_digest().unwrap();
    let m1 = book
        .approve_with_key(full_human(APPROVER_A), digest_md)
        .unwrap()
        .unwrap()
        .approval();
    let m2 = book
        .approve_with_key(full_human(APPROVER_B), digest_md)
        .unwrap()
        .unwrap()
        .approval();
    let before = book_head(&book);
    let err = book
        .activate_external_evidence_policy(ExternalEvidencePolicyActivationRequest {
            record: rec_missing_doc,
            proposal: prop_missing_doc,
            capability: full_human(PREPARER),
            approvals: vec![m1, m2],
        })
        .unwrap()
        .unwrap_err();
    assert_eq!(
        (err.code, err.exit),
        (code::EVIDENCE_UNKNOWN, exit::REFUSAL)
    );
    assert_eq!(book_head(&book), before);

    // Negative 6: Redundant generation-0 RetainCanonicalBytes transition is refused.
    let (rec_noop, prop_noop) = make_req(
        &book,
        ExternalEvidenceMode::RetainCanonicalBytes,
        APPROVER_A,
        auth_oid,
        PREPARER,
        b"neg-noop",
    );
    let digest_noop = prop_noop.proposal_digest().unwrap();
    let n1 = book
        .approve_with_key(full_human(APPROVER_A), digest_noop)
        .unwrap()
        .unwrap()
        .approval();
    let n2 = book
        .approve_with_key(full_human(APPROVER_B), digest_noop)
        .unwrap()
        .unwrap()
        .approval();
    let before = book_head(&book);
    let err = book
        .activate_external_evidence_policy(ExternalEvidencePolicyActivationRequest {
            record: rec_noop,
            proposal: prop_noop,
            capability: full_human(PREPARER),
            approvals: vec![n1, n2],
        })
        .unwrap()
        .unwrap_err();
    assert_eq!((err.code, err.exit), (code::STRUCTURE, exit::USAGE));
    assert_eq!(book_head(&book), before);
}

#[test]
fn forged_full_grade_or_tampered_dependency_list_on_downgraded_certificate_is_refused() {
    let (mut book, usd, auth_oid) = book_fixture(0x53);
    let gen0 = activate_policy(
        &mut book,
        ExternalEvidenceMode::ByReferenceOnly,
        APPROVER_A,
        auth_oid,
        0,
        b"eep-forge-0",
    );

    // Post two entries in FY2026-P02 citing two distinct by-reference external docs.
    let doc1 = Document {
        book_id: book.context().book_id,
        kind: invoice_kind(),
        mime: "application/pdf".into(),
        grade: human_upload_grade(),
        retrieved_by: PREPARER,
        bytes: vec![0x11; 20 * 1024],
    };
    let doc2 = Document {
        book_id: book.context().book_id,
        kind: invoice_kind(),
        mime: "application/pdf".into(),
        grade: human_upload_grade(),
        retrieved_by: PREPARER,
        bytes: vec![0x22; 20 * 1024],
    };
    let ref1 = ExternalDocumentReference::from_document(&doc1, STORE_BOOK_BLOBS);
    let ref2 = ExternalDocumentReference::from_document(&doc2, STORE_BOOK_BLOBS);
    book.add_document_by_reference(&ref1).unwrap().unwrap();
    book.add_document_by_reference(&ref2).unwrap().unwrap();
    post_revenue(
        &mut book,
        usd,
        DateDay::from_ymd(2026, 2, 10).unwrap(),
        4_000,
        vec![ref1.evidence_ref(primary_role())],
        b"p02-ref1",
    );
    post_revenue(
        &mut book,
        usd,
        DateDay::from_ymd(2026, 2, 12).unwrap(),
        6_000,
        vec![ref2.evidence_ref(primary_role())],
        b"p02-ref2",
    );

    let read_cap = full_human(PREPARER);
    let genuine = book
        .certify_trial_balance(
            &read_cap,
            TrialBalanceSelection::Activity(vec!["FY2026-P02".into()]),
            None,
        )
        .unwrap()
        .expect("genuine downgraded TB")
        .certificate;
    assert!(matches!(
        &genuine.completeness_grade,
        CompletenessGrade::VerifiableIfArtifactsSupplied {
            external_documents, ..
        } if external_documents.len() == 2
    ));

    // Attack A: Strip the downgrade back to CompletenessGrade::Full and recompute
    // a syntactically valid v1 digest. Decode succeeds, replay MUST refuse!
    let mut forged_full = genuine.clone();
    forged_full.completeness_grade = CompletenessGrade::Full;
    reseal_digest(&mut forged_full);
    let forged_full_bytes = forged_full.canonical_bytes().unwrap();
    assert!(forged_full_bytes.starts_with(fa::certificate::CERTIFICATE_FORMAT));
    let decoded_forged_full = ReportCertificate::decode(&forged_full_bytes)
        .expect("forged v1 is syntactically self-consistent");
    let err = book
        .replay_report(&read_cap, &decoded_forged_full)
        .unwrap()
        .unwrap_err();
    assert_eq!(
        (err.code, err.exit),
        (CERTIFICATE_INVALID, exit::VERIFICATION)
    );
    assert!(
        err.message.contains("completeness grade"),
        "expected completeness grade mismatch refusal, got: {err}"
    );

    // Attack B: Tamper with `accepted_by` attribution on the v16 certificate.
    let mut forged_acceptor = genuine.clone();
    if let CompletenessGrade::VerifiableIfArtifactsSupplied { accepted_by, .. } =
        &mut forged_acceptor.completeness_grade
    {
        *accepted_by = OUTSIDER;
    }
    reseal_digest(&mut forged_acceptor);
    let err = book
        .replay_report(&read_cap, &forged_acceptor)
        .unwrap()
        .unwrap_err();
    assert_eq!(
        (err.code, err.exit),
        (CERTIFICATE_INVALID, exit::VERIFICATION)
    );

    // Attack C: Omit one of the two external documents from `external_documents`.
    let mut forged_omit = genuine.clone();
    if let CompletenessGrade::VerifiableIfArtifactsSupplied {
        external_documents, ..
    } = &mut forged_omit.completeness_grade
    {
        external_documents.pop();
    }
    reseal_digest(&mut forged_omit);
    let err = book
        .replay_report(&read_cap, &forged_omit)
        .unwrap()
        .unwrap_err();
    assert_eq!(
        (err.code, err.exit),
        (CERTIFICATE_INVALID, exit::VERIFICATION)
    );

    // Attack D: Spurious downgrade on an inline-only Full certificate is refused.
    let inline_p03 = Document {
        book_id: book.context().book_id,
        kind: invoice_kind(),
        mime: "text/plain".into(),
        grade: human_upload_grade(),
        retrieved_by: PREPARER,
        bytes: b"Inline P03".to_vec(),
    };
    book.add_document(&inline_p03).unwrap().unwrap();
    post_revenue(
        &mut book,
        usd,
        DateDay::from_ymd(2026, 3, 2).unwrap(),
        1_500,
        vec![inline_p03.evidence_ref(primary_role())],
        b"p03-inline",
    );
    let mut spurious_downgrade = book
        .certify_trial_balance(
            &read_cap,
            TrialBalanceSelection::Activity(vec!["FY2026-P03".into()]),
            None,
        )
        .unwrap()
        .expect("genuine Full P03")
        .certificate;
    assert_eq!(
        spurious_downgrade.completeness_grade,
        CompletenessGrade::Full
    );
    spurious_downgrade.completeness_grade = CompletenessGrade::VerifiableIfArtifactsSupplied {
        policy_control: gen0.control_entry,
        policy_digest: gen0.policy_digest,
        accepted_by: APPROVER_A,
        external_documents: vec![ExternalEvidenceDependency {
            document_oid: ref1.oid(),
            doc_commit: ref1.doc_commit,
            store: STORE_BOOK_BLOBS,
        }],
    };
    reseal_digest(&mut spurious_downgrade);
    let err = book
        .replay_report(&read_cap, &spurious_downgrade)
        .unwrap()
        .unwrap_err();
    assert_eq!(
        (err.code, err.exit),
        (CERTIFICATE_INVALID, exit::VERIFICATION)
    );
}
