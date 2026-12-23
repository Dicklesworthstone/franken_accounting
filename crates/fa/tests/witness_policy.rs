//! End-to-end invariant and offline-verifier differential tests for journaled
//! `WitnessPolicy` and `TrustAnchorSet` with rotation (plan §13.5;
//! `FA-INV-14.witnessed`; `FA-THR-05`; bead `fa-qtfd`).
#![forbid(unsafe_code)]

use fa::{
    Book, BookKeys, Capability, Entropy, Op, Profile, ProofKind, ProofRequest, ReportCertificate,
    SigningKey, TrialBalanceSelection, WitnessAnchor, WitnessPolicyRecord, WitnessRequest,
    signer_key_id,
};
use fa_journal::refusal::{code, exit};
use fa_journal::{AccountSpec, BookSpec, Document, PostRequest, UnitPolicy};
use fa_model::{
    AccountType, ApprovalRef, EntryClass, EntryOrigin, EntryPayload, Erasable, EvidenceRef, Id128,
    LegPayload, Oid, account_vid,
};
use fa_money::{Amount, Side, UnitId, UnitRegistry};
use fa_policy::denial::code as policy_code;
use fa_registry::evidence_policy::EvidencePolicy;
use fa_time::{DateDay, FiscalCalendar, PeriodTransition};
use fa_verify::checkpoint::witness::recorded::verify_recorded_checkpoint_advance;
use fa_verify::checkpoint::witness::{
    AdvanceStatus, RecipientRotationWindow, RecipientWitnessPolicy, RotationError, WitnessError,
    decode_witness_policy_record, verify_checkpoint_advance, verify_checkpoint_rotation,
    verify_witnessed_checkpoint,
};
use fgdb_types::{CommitSeq, VId};

#[path = "support/signed_approval.rs"]
mod signed_approval;
use signed_approval::ApproveWithKey;

const PREPARER: VId = VId(10);
const APPROVER_A: VId = VId(20);
const APPROVER_B: VId = VId(30);
const AGENT: VId = VId(50);

fn book_head(book: &Book) -> CommitSeq {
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
            Op::Witness,
            Op::Verify,
            Op::IssueCapability,
        ],
    )
}

fn witness_key(seed: u8) -> SigningKey {
    SigningKey::from_seed(&[seed; 32])
}

fn seal(book: &Book, text: &str, tag: u8) -> Erasable<String> {
    Erasable::seal(
        &text.to_string(),
        None,
        &book.context().seal_key,
        [tag; 32],
        [tag; 24],
    )
}

fn book_fixture(seed: u8) -> (Book, UnitId, (Oid, [u8; 32])) {
    let units = UnitRegistry::with_defaults();
    let usd = units.lookup("USD").unwrap();
    let spec = BookSpec {
        book_id: Id128([seed; 16]),
        name: format!("WitnessPolicy-{seed}"),
        base_unit: usd,
        calendar: FiscalCalendar::monthly("cal", 1, 1).unwrap(),
        time_zone_policy: None,
        entities: Vec::new(),
        opening_date: None,
    };
    let mut book = Book::create_memory(
        BookKeys::for_development(seed),
        spec,
        Entropy::deterministic(u64::from(seed)),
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
        DateDay::from_ymd(2025, 1, 1).unwrap(),
        b"chart-v1",
        &owner,
    )
    .unwrap()
    .unwrap();
    book.create_periods(2026, PREPARER, &owner)
        .unwrap()
        .unwrap();
    book.transition_period(
        "FY2026-P03",
        PeriodTransition::Open,
        PREPARER,
        1,
        b"open-2026-03",
        &owner,
    )
    .unwrap()
    .unwrap();
    let doc = Document {
        book_id: book.context().book_id,
        kind: invoice_kind(),
        mime: "text/plain".into(),
        bytes: b"Invoice #1001 for witness policy tests".to_vec(),
        grade: human_upload_grade(),
        retrieved_by: PREPARER,
    };
    let added = book.add_document(&doc).unwrap().unwrap();
    (book, usd, (added.oid, added.doc_commit))
}

fn post_revenue(
    book: &mut Book,
    usd: UnitId,
    doc: (Oid, [u8; 32]),
    key: &[u8],
    cents: i128,
) -> CommitSeq {
    let book_id = book.context().book_id;
    let cash = account_vid(book_id, "1000");
    let rev = account_vid(book_id, "4000");
    let day = DateDay::from_ymd(2026, 3, 15).unwrap();
    let legs = vec![
        LegPayload::simple(Side::Debit, cash, Amount::new(usd, cents)),
        LegPayload::simple(Side::Credit, rev, Amount::new(usd, cents)),
    ];
    let unit_totals = EntryPayload::fold_unit_totals(&legs).unwrap();
    let proposal = EntryPayload {
        schema_minor: fa_model::entry::EXTENSIONS_MINOR,
        book_id,
        branch_id: Id128::TRUNK,
        class: EntryClass::ORIGINAL,
        effective_date: day,
        document_date: Some(day),
        description: seal(book, &format!("sale {}", String::from_utf8_lossy(key)), 3),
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
        evidence: vec![EvidenceRef {
            document_oid: doc.0,
            doc_commit: doc.1,
            role: primary_role(),
        }],
        supersession: Vec::new(),
        pending: None,
        external_ids: Vec::new(),
        extensions: Vec::new(),
        tags: Vec::new(),
    };
    let posted = book
        .post(PostRequest {
            proposal,
            capability: full_human(PREPARER),
            approvals: Vec::new(),
            plan_certificate: None,
        })
        .unwrap()
        .unwrap();
    posted.recorded_at()
}

fn dual_approve(book: &mut Book, digest: [u8; 32]) -> Vec<ApprovalRef> {
    let app_a = book
        .approve_with_key(full_human(APPROVER_A), digest)
        .unwrap()
        .unwrap()
        .approval();
    let app_b = book
        .approve_with_key(full_human(APPROVER_B), digest)
        .unwrap()
        .unwrap()
        .approval();
    vec![app_a, app_b]
}

#[test]
fn journaled_witness_policy_governs_checkpoints_enforces_sod_and_verifies_offline() {
    let (mut book, usd, doc) = book_fixture(0x31);
    let book_id = book.context().book_id;
    let owner = full_human(PREPARER);
    let publisher_pk = book.checkpoint_public_key();
    let date = DateDay::from_ymd(2026, 3, 16).unwrap();

    // 1. Pre-policy checkpoint keeps witness_policy_oid == None (backwards compatibility).
    post_revenue(&mut book, usd, doc, b"sale-1", 10_000);
    let cp0 = book.checkpoint(PREPARER, &owner).unwrap().unwrap();
    assert_eq!(cp0.checkpoint.checkpoint.body.witness_policy_oid, None);
    assert!(
        book.current_witness_policy(&owner)
            .unwrap()
            .unwrap()
            .is_none()
    );

    let w1 = witness_key(0xA1);
    let w2 = witness_key(0xA2);
    let w3 = witness_key(0xA3);
    let w4_unlisted = witness_key(0xA4);

    // 2. Planted negative admission controls (head must stay unchanged on every refusal).
    let head_before = book_head(&book);

    // 2a. Small-order / invalid Ed25519 key refused before commit.
    let small_order = [
        1u8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0,
    ];
    let bad_key_rec = WitnessPolicyRecord::new(
        book_id,
        0,
        None,
        1,
        vec![WitnessAnchor::new(small_order, "small-order")],
        None,
        "Must fail key admission",
    );
    let bad_key_prop = book
        .prepare_witness_policy(
            &owner,
            PREPARER,
            &bad_key_rec,
            date,
            b"wp-bad-key",
            seal(&book, "Bad key", 11),
        )
        .unwrap()
        .unwrap();
    let refusal = book
        .activate_witness_policy(owner.clone(), bad_key_rec, bad_key_prop, Vec::new())
        .unwrap()
        .unwrap_err();
    assert_eq!(refusal.code, code::STRUCTURE);
    assert_eq!(refusal.exit, exit::USAGE);

    // 2b. Reusing the book's own checkpoint publisher key as a witness is refused.
    let self_witness_rec = WitnessPolicyRecord::new(
        book_id,
        0,
        None,
        1,
        vec![WitnessAnchor::new(publisher_pk, "book-publisher")],
        None,
        "Book holder cannot be its own witness",
    );
    let self_witness_prop = book
        .prepare_witness_policy(
            &owner,
            PREPARER,
            &self_witness_rec,
            date,
            b"wp-self-key",
            seal(&book, "Self witness", 12),
        )
        .unwrap()
        .unwrap();
    let refusal = book
        .activate_witness_policy(
            owner.clone(),
            self_witness_rec,
            self_witness_prop,
            Vec::new(),
        )
        .unwrap()
        .unwrap_err();
    assert_eq!(refusal.code, code::STRUCTURE);
    assert_eq!(refusal.exit, exit::USAGE);

    // 2c. Agent capability cannot activate a WitnessPolicy (Doctrine 8 / safety refusal).
    let gen0_rec = WitnessPolicyRecord::new(
        book_id,
        0,
        None,
        2,
        vec![
            WitnessAnchor::new(w1.public_key(), "cpa-firm-a"),
            WitnessAnchor::new(w2.public_key(), "cpa-firm-b"),
            WitnessAnchor::new(w3.public_key(), "notary-hsm-c"),
        ],
        None,
        "Initial 2-of-3 external transparency witness quorum",
    );
    let agent_cap = Capability::new(AGENT, Profile::Agent, &[Op::Read, Op::Post], PREPARER)
        .expect("valid agent cap");
    // Doctrine 8: preparing a witness policy without Op::RuleChange is refused before building.
    let prep_refusal = book
        .prepare_witness_policy(
            &agent_cap,
            AGENT,
            &gen0_rec,
            date,
            b"wp-agent-prep",
            seal(&book, "Agent prepare attempt", 13),
        )
        .unwrap()
        .unwrap_err();
    assert_eq!(prep_refusal.exit, exit::SAFETY);
    let agent_prop = book
        .prepare_witness_policy(
            &owner,
            AGENT,
            &gen0_rec,
            date,
            b"wp-agent",
            seal(&book, "Agent attempt", 13),
        )
        .unwrap()
        .unwrap();
    let refusal = book
        .activate_witness_policy(agent_cap, gen0_rec.clone(), agent_prop, Vec::new())
        .unwrap()
        .unwrap_err();
    assert_eq!(refusal.exit, exit::SAFETY);

    assert_eq!(
        book_head(&book),
        head_before,
        "refused policy attempts must not move frontier"
    );

    // 2d. Single approver and self-approval are refused by policy-activate dual-control SoD.
    let gen0_prop = book
        .prepare_witness_policy(
            &owner,
            PREPARER,
            &gen0_rec,
            date,
            b"wp-gen0",
            seal(&book, "Activate witness policy gen 0", 14),
        )
        .unwrap()
        .unwrap();
    let gen0_prop_digest = gen0_prop.proposal_digest().unwrap();
    let self_app = book
        .approve_with_key(full_human(PREPARER), gen0_prop_digest)
        .unwrap()
        .unwrap()
        .approval();
    let app_a = book
        .approve_with_key(full_human(APPROVER_A), gen0_prop_digest)
        .unwrap()
        .unwrap()
        .approval();

    // Only 1 approval -> refused FA-REF-012 (APPROVALS).
    let refusal = book
        .activate_witness_policy(
            owner.clone(),
            gen0_rec.clone(),
            gen0_prop.clone(),
            vec![app_a],
        )
        .unwrap()
        .unwrap_err();
    assert_eq!(refusal.code, policy_code::APPROVALS);
    assert_eq!(refusal.exit, exit::SAFETY);

    // Self-approval + 1 distinct approver -> refused FA-REF-008.
    let refusal = book
        .activate_witness_policy(
            owner.clone(),
            gen0_rec.clone(),
            gen0_prop.clone(),
            vec![self_app, app_a],
        )
        .unwrap()
        .unwrap_err();
    assert_eq!(refusal.code, policy_code::SOD);
    assert_eq!(refusal.exit, exit::SAFETY);

    // 3. Activate gen-0 with 2 independent Human approvers + verify exact idempotent retry.
    let app_b = book
        .approve_with_key(full_human(APPROVER_B), gen0_prop_digest)
        .unwrap()
        .unwrap()
        .approval();
    let approvals = vec![app_a, app_b];
    let activated = book
        .activate_witness_policy(
            owner.clone(),
            gen0_rec.clone(),
            gen0_prop.clone(),
            approvals.clone(),
        )
        .unwrap()
        .unwrap();
    assert!(!activated.already_recorded);
    assert_eq!(activated.generation, 0);
    assert_eq!(activated.quorum, 2);
    assert_eq!(activated.anchor_count, 3);
    let head_after_gen0 = book_head(&book);

    // Exact idempotent retry returns already_recorded without moving frontier.
    let retry = book
        .activate_witness_policy(owner.clone(), gen0_rec, gen0_prop, approvals)
        .unwrap()
        .unwrap();
    assert!(retry.already_recorded);
    assert_eq!(retry.policy_digest, activated.policy_digest);
    assert_eq!(retry.recorded_at, activated.recorded_at);
    assert_eq!(book_head(&book), head_after_gen0);

    // Reusing the same idempotency key for a different gen-0 policy refuses (conflict).
    let conflicting_rec = WitnessPolicyRecord::new(
        book_id,
        0,
        None,
        1,
        vec![WitnessAnchor::new(w1.public_key(), "cpa-firm-a")],
        None,
        "Different policy on spent key",
    );
    let conflicting_prop = book
        .prepare_witness_policy(
            &owner,
            PREPARER,
            &conflicting_rec,
            date,
            b"wp-gen0",
            seal(&book, "Conflict", 15),
        )
        .unwrap()
        .unwrap();
    let conflict_approvals = dual_approve(&mut book, conflicting_prop.proposal_digest().unwrap());
    let refusal = book
        .activate_witness_policy(
            owner.clone(),
            conflicting_rec,
            conflicting_prop,
            conflict_approvals,
        )
        .unwrap()
        .unwrap_err();
    assert_eq!(refusal.code, code::IDEMPOTENCY_CONFLICT);
    assert_eq!(refusal.exit, exit::CONFLICT);

    // 4. New checkpoint automatically binds witness_policy_oid and verifies cleanly in-book.
    let cp1 = book.checkpoint(PREPARER, &owner).unwrap().unwrap();
    assert_eq!(
        cp1.checkpoint.checkpoint.body.witness_policy_oid,
        Some(Oid(activated.policy_digest))
    );
    let acc_verify = book.verify_accumulator(&owner).unwrap().unwrap();
    assert!(acc_verify.is_green(), "{acc_verify:?}");

    // 5. Unauthorized witness key (W4) is refused by book.witness_checkpoint without signing.
    let refusal = book
        .witness_checkpoint(
            PREPARER,
            &owner,
            &w4_unlisted,
            WitnessRequest {
                state: Some(cp1.stored.oid),
                ..WitnessRequest::default()
            },
        )
        .unwrap()
        .unwrap_err();
    assert_eq!(refusal.code, code::CAPABILITY);
    assert_eq!(refusal.exit, exit::SAFETY);

    // 6. Witness W1 signs cp1 -> standalone fa-verify decodes the canonical policy record
    //    and refuses 1-of-2 as below quorum; adding W2 passes standalone verification!
    let (recipient_policy, decoded_policy) = RecipientWitnessPolicy::from_policy_record(
        &activated.canonical_bytes,
        book_id.0,
        Id128::TRUNK.0,
        publisher_pk,
        Some(activated.policy_digest),
    )
    .expect("standalone fa-verify decodes canonical WitnessPolicyRecord");
    assert_eq!(decoded_policy.policy_oid, activated.policy_digest);
    assert_eq!(decoded_policy.quorum, 2);
    assert_eq!(decoded_policy.anchors.len(), 3);

    let cp1_w1 = book
        .witness_checkpoint(
            PREPARER,
            &owner,
            &w1,
            WitnessRequest {
                state: Some(cp1.stored.oid),
                ..WitnessRequest::default()
            },
        )
        .unwrap()
        .unwrap();
    assert_eq!(
        verify_witnessed_checkpoint(&cp1_w1.cosigned, &recipient_policy),
        Err(WitnessError::Quorum {
            required: 2,
            verified: 1
        })
    );

    let cp1_w1_w2 = book
        .witness_checkpoint(
            PREPARER,
            &owner,
            &w2,
            WitnessRequest {
                state: Some(cp1.stored.oid),
                onto: Some(&cp1_w1.cosigned),
                previous: None,
            },
        )
        .unwrap()
        .unwrap();
    let pin1 = verify_witnessed_checkpoint(&cp1_w1_w2.cosigned, &recipient_policy)
        .expect("2-of-3 real witnessed checkpoint verifies offline");
    assert_eq!(pin1.witnesses().len(), 2);
    assert_eq!(
        pin1.signed_checkpoint().witness_policy_oid,
        Some(activated.policy_digest)
    );

    // 7. Post another entry -> checkpoint cp2 -> W1 & W2 extend -> standalone
    //    verify_checkpoint_advance AND verify_recorded_checkpoint_advance BOTH pass!
    post_revenue(&mut book, usd, doc, b"sale-2", 25_000);
    let cp2 = book.checkpoint(PREPARER, &owner).unwrap().unwrap();
    assert_eq!(
        cp2.checkpoint.checkpoint.body.witness_policy_oid,
        Some(Oid(activated.policy_digest))
    );
    let cp2_w1 = book
        .witness_checkpoint(
            PREPARER,
            &owner,
            &w1,
            WitnessRequest {
                state: Some(cp2.stored.oid),
                previous: Some(&cp1_w1_w2.cosigned),
                onto: None,
            },
        )
        .unwrap()
        .unwrap();
    let cp2_w1_w2 = book
        .witness_checkpoint(
            PREPARER,
            &owner,
            &w2,
            WitnessRequest {
                state: Some(cp2.stored.oid),
                previous: Some(&cp1_w1_w2.cosigned),
                onto: Some(&cp2_w1.cosigned),
            },
        )
        .unwrap()
        .unwrap();
    let consistency = book
        .export_proof(
            PREPARER,
            &owner,
            ProofRequest {
                kind: ProofKind::Consistency {
                    next_state: cp2.stored.oid,
                },
                state: Some(cp1.stored.oid),
            },
        )
        .unwrap()
        .unwrap();
    let advance = verify_checkpoint_advance(&pin1, &cp2_w1_w2.cosigned, &consistency.bytes)
        .expect("real book consistency advance verifies offline");
    assert_eq!(advance.status(), AdvanceStatus::Advanced);

    let prefix = book
        .export_proof(
            PREPARER,
            &owner,
            ProofRequest {
                kind: ProofKind::PrefixWithRecords,
                state: Some(cp2.stored.oid),
            },
        )
        .unwrap()
        .unwrap();
    let recorded_adv = verify_recorded_checkpoint_advance(
        &pin1,
        &cp2_w1_w2.cosigned,
        &consistency.bytes,
        &prefix.bytes,
    )
    .expect("real book recorded-boundary advance verifies offline");
    assert_eq!(recorded_adv.status(), AdvanceStatus::Advanced);
}

#[test]
fn witness_policy_rotation_verifies_dual_quorum_handoff_and_offline_report_bundles() {
    let (mut book, usd, doc) = book_fixture(0x47);
    let book_id = book.context().book_id;
    let owner = full_human(PREPARER);
    let publisher_pk = book.checkpoint_public_key();
    let date = DateDay::from_ymd(2026, 3, 18).unwrap();

    let w1 = witness_key(0xB1);
    let w2 = witness_key(0xB2);
    let w3 = witness_key(0xB3);
    let w4 = witness_key(0xB4);
    let w5_unlisted = witness_key(0xB5);

    // 1. Activate gen-0 ([W1, W2, W3], 2-of-3) and establish verified pin1 on cp1.
    post_revenue(&mut book, usd, doc, b"rot-sale-1", 50_000);
    let gen0_rec = WitnessPolicyRecord::new(
        book_id,
        0,
        None,
        2,
        vec![
            WitnessAnchor::new(w1.public_key(), "retiring-w1"),
            WitnessAnchor::new(w2.public_key(), "shared-w2"),
            WitnessAnchor::new(w3.public_key(), "shared-w3"),
        ],
        None,
        "Gen-0 2-of-3 witness quorum",
    );
    let gen0_prop = book
        .prepare_witness_policy(
            &owner,
            PREPARER,
            &gen0_rec,
            date,
            b"rot-wp-0",
            seal(&book, "Gen-0 witness policy", 21),
        )
        .unwrap()
        .unwrap();
    let gen0_approvals = dual_approve(&mut book, gen0_prop.proposal_digest().unwrap());
    let gen0 = book
        .activate_witness_policy(owner.clone(), gen0_rec, gen0_prop, gen0_approvals)
        .unwrap()
        .unwrap();
    let seq_gen0 = gen0.recorded_at;

    let cp1 = book.checkpoint(PREPARER, &owner).unwrap().unwrap();
    let cp1_w1 = book
        .witness_checkpoint(
            PREPARER,
            &owner,
            &w1,
            WitnessRequest {
                state: Some(cp1.stored.oid),
                ..WitnessRequest::default()
            },
        )
        .unwrap()
        .unwrap();
    let cp1_signed = book
        .witness_checkpoint(
            PREPARER,
            &owner,
            &w2,
            WitnessRequest {
                state: Some(cp1.stored.oid),
                onto: Some(&cp1_w1.cosigned),
                previous: None,
            },
        )
        .unwrap()
        .unwrap();
    let (policy0, _) = RecipientWitnessPolicy::from_policy_record(
        &gen0.canonical_bytes,
        book_id.0,
        Id128::TRUNK.0,
        publisher_pk,
        Some(gen0.policy_digest),
    )
    .unwrap();
    let pin1 = verify_witnessed_checkpoint(&cp1_signed.cosigned, &policy0)
        .expect("cp1 verifies under gen-0 policy");

    // 2. Planted negative rotation controls: wrong predecessor OID refuses cleanly.
    let bad_prev_rec = WitnessPolicyRecord::new(
        book_id,
        1,
        Some(Oid([0xFF; 32])),
        2,
        vec![
            WitnessAnchor::new(w2.public_key(), "shared-w2"),
            WitnessAnchor::new(w3.public_key(), "shared-w3"),
            WitnessAnchor::new(w4.public_key(), "incoming-w4"),
        ],
        None,
        "Wrong predecessor digest",
    );
    let bad_prev_prop = book
        .prepare_witness_policy(
            &owner,
            PREPARER,
            &bad_prev_rec,
            date,
            b"rot-wp-bad-prev",
            seal(&book, "Bad predecessor", 22),
        )
        .unwrap()
        .unwrap();
    let bad_prev_approvals = dual_approve(&mut book, bad_prev_prop.proposal_digest().unwrap());
    let refusal = book
        .activate_witness_policy(
            owner.clone(),
            bad_prev_rec,
            bad_prev_prop,
            bad_prev_approvals,
        )
        .unwrap()
        .unwrap_err();
    assert_eq!(refusal.code, code::STRUCTURE);

    // 3. Activate gen-1 rotation ([W2, W3, W4], 2-of-3) with overlap window covering cp2.
    let frontier_before_rot = book_head(&book);
    let overlap_until = CommitSeq(frontier_before_rot.0 + 4);
    let gen1_rec = WitnessPolicyRecord::new(
        book_id,
        1,
        Some(Oid(gen0.policy_digest)),
        2,
        vec![
            WitnessAnchor::new(w2.public_key(), "shared-w2"),
            WitnessAnchor::new(w3.public_key(), "shared-w3"),
            WitnessAnchor::new(w4.public_key(), "incoming-w4"),
        ],
        Some(overlap_until),
        "Rotate out W1, admit W4 with dual-quorum overlap",
    );
    let gen1_prop = book
        .prepare_witness_policy(
            &owner,
            PREPARER,
            &gen1_rec,
            date,
            b"rot-wp-1",
            seal(&book, "Gen-1 witness policy rotation", 23),
        )
        .unwrap()
        .unwrap();
    let gen1_approvals = dual_approve(&mut book, gen1_prop.proposal_digest().unwrap());
    let gen1 = book
        .activate_witness_policy(owner.clone(), gen1_rec, gen1_prop, gen1_approvals)
        .unwrap()
        .unwrap();
    assert_eq!(gen1.generation, 1);

    // 4. Bitemporal reads & Doctrine-8 known_at_most enforcement.
    let at_gen0 = book
        .witness_policy_at(&owner, seq_gen0)
        .unwrap()
        .unwrap()
        .expect("gen-0 present at seq_gen0");
    assert_eq!(at_gen0.record.generation, 0);
    assert_eq!(at_gen0.policy_digest, gen0.policy_digest);

    let at_head = book
        .current_witness_policy(&owner)
        .unwrap()
        .unwrap()
        .expect("gen-1 active at head");
    assert_eq!(at_head.record.generation, 1);
    assert_eq!(at_head.policy_digest, gen1.policy_digest);

    let history = book
        .witness_policy_history_at(&owner, book_head(&book))
        .unwrap()
        .unwrap();
    assert_eq!(history.len(), 2);
    assert_eq!(history[0].policy_digest, gen0.policy_digest);
    assert_eq!(history[1].policy_digest, gen1.policy_digest);

    // Beyond-head refused FA-REF-103.
    let future = CommitSeq(book_head(&book).0 + 100);
    let refusal = book.witness_policy_at(&owner, future).unwrap().unwrap_err();
    assert_eq!(refusal.code, code::COORDINATE);
    assert_eq!(refusal.exit, exit::REFUSAL);

    // Pinned auditor capability at seq_gen0 can read at seq_gen0 and is refused at HEAD (Doctrine 8).
    let pinned_cap = human_cap(APPROVER_A, &[Op::Read]).known_at_most(seq_gen0);
    let pinned_gen0 = book
        .witness_policy_at(&pinned_cap, seq_gen0)
        .unwrap()
        .unwrap()
        .expect("pinned reader sees gen-0");
    assert_eq!(pinned_gen0.record.generation, 0);
    let head_denied = book
        .current_witness_policy(&pinned_cap)
        .unwrap()
        .unwrap_err();
    assert_eq!(head_denied.exit, exit::SAFETY);

    // 5. Create cp2 inside the overlap window:
    //    - binds gen1.policy_digest;
    //    - retiring W1 (via overlap) + shared W2 + incoming W4 all cosign;
    //    - unauthorized W5 is refused;
    //    - standalone fa-verify verify_checkpoint_rotation verifies BOTH quorums!
    let cp2 = book.checkpoint(PREPARER, &owner).unwrap().unwrap();
    assert_eq!(
        cp2.checkpoint.checkpoint.body.witness_policy_oid,
        Some(Oid(gen1.policy_digest))
    );
    assert!(cp2.stored.state.through_seq <= overlap_until);

    let refusal = book
        .witness_checkpoint(
            PREPARER,
            &owner,
            &w5_unlisted,
            WitnessRequest {
                state: Some(cp2.stored.oid),
                ..WitnessRequest::default()
            },
        )
        .unwrap()
        .unwrap_err();
    assert_eq!(refusal.code, code::CAPABILITY);

    let cp2_w1 = book
        .witness_checkpoint(
            PREPARER,
            &owner,
            &w1,
            WitnessRequest {
                state: Some(cp2.stored.oid),
                previous: Some(&cp1_signed.cosigned),
                onto: None,
            },
        )
        .unwrap()
        .unwrap();
    let cp2_w1_w2 = book
        .witness_checkpoint(
            PREPARER,
            &owner,
            &w2,
            WitnessRequest {
                state: Some(cp2.stored.oid),
                previous: Some(&cp1_signed.cosigned),
                onto: Some(&cp2_w1.cosigned),
            },
        )
        .unwrap()
        .unwrap();
    let cp2_dual_quorum = book
        .witness_checkpoint(
            PREPARER,
            &owner,
            &w4,
            WitnessRequest {
                state: Some(cp2.stored.oid),
                previous: None,
                onto: Some(&cp2_w1_w2.cosigned),
            },
        )
        .unwrap()
        .unwrap();

    let (policy1, decoded1) = RecipientWitnessPolicy::from_policy_record(
        &gen1.canonical_bytes,
        book_id.0,
        Id128::TRUNK.0,
        publisher_pk,
        Some(gen1.policy_digest),
    )
    .unwrap();
    assert_eq!(decoded1.previous_policy_oid, Some(gen0.policy_digest));
    assert_eq!(decoded1.overlap_through_seq, Some(overlap_until.0));

    let consistency_1_to_2 = book
        .export_proof(
            PREPARER,
            &owner,
            ProofRequest {
                kind: ProofKind::Consistency {
                    next_state: cp2.stored.oid,
                },
                state: Some(cp1.stored.oid),
            },
        )
        .unwrap()
        .unwrap();

    // Outside-window rotation must be rejected.
    let bad_window = RecipientRotationWindow::new(overlap_until.0 + 1, overlap_until.0 + 10)
        .expect("valid window");
    assert_eq!(
        verify_checkpoint_rotation(
            &pin1,
            &cp2_dual_quorum.cosigned,
            &consistency_1_to_2.bytes,
            &policy1,
            bad_window,
        ),
        Err(RotationError::OutsideWindow)
    );

    // Inside-window rotation verifies BOTH retiring [W1, W2] and incoming [W2, W4] quorums!
    let valid_window =
        RecipientRotationWindow::new(cp1.stored.state.through_seq.0, overlap_until.0 + 1)
            .expect("valid rotation window");
    let rotated = verify_checkpoint_rotation(
        &pin1,
        &cp2_dual_quorum.cosigned,
        &consistency_1_to_2.bytes,
        &policy1,
        valid_window,
    )
    .expect("dual-quorum rotation verifies offline against real book artifacts");
    assert_eq!(rotated.retiring_witnesses().len(), 2);
    assert_eq!(rotated.checkpoint().witnesses().len(), 2);
    assert!(rotated.not_judged_signers().is_empty());

    // 6. After advancing strictly past overlap_through_seq, retiring W1 is refused!
    for i in 0..5u8 {
        post_revenue(
            &mut book,
            usd,
            doc,
            format!("post-overlap-{i}").as_bytes(),
            1_000,
        );
    }
    let cp3 = book.checkpoint(PREPARER, &owner).unwrap().unwrap();
    assert!(cp3.stored.state.through_seq > overlap_until);
    let refusal = book
        .witness_checkpoint(
            PREPARER,
            &owner,
            &w1,
            WitnessRequest {
                state: Some(cp3.stored.oid),
                ..WitnessRequest::default()
            },
        )
        .unwrap()
        .unwrap_err();
    assert_eq!(refusal.code, code::CAPABILITY);
    assert_eq!(refusal.exit, exit::SAFETY);

    // Incoming witnesses W2 and W4 continue extending the rotated pin cleanly.
    let cp3_w2 = book
        .witness_checkpoint(
            PREPARER,
            &owner,
            &w2,
            WitnessRequest {
                state: Some(cp3.stored.oid),
                previous: Some(&cp2_dual_quorum.cosigned),
                onto: None,
            },
        )
        .unwrap()
        .unwrap();
    let cp3_w2_w4 = book
        .witness_checkpoint(
            PREPARER,
            &owner,
            &w4,
            WitnessRequest {
                state: Some(cp3.stored.oid),
                previous: Some(&cp2_dual_quorum.cosigned),
                onto: Some(&cp3_w2.cosigned),
            },
        )
        .unwrap()
        .unwrap();
    let consistency_2_to_3 = book
        .export_proof(
            PREPARER,
            &owner,
            ProofRequest {
                kind: ProofKind::Consistency {
                    next_state: cp3.stored.oid,
                },
                state: Some(cp2.stored.oid),
            },
        )
        .unwrap()
        .unwrap();
    let pin2 = rotated.into_checkpoint();
    let post_rot_adv =
        verify_checkpoint_advance(&pin2, &cp3_w2_w4.cosigned, &consistency_2_to_3.bytes)
            .expect("post-rotation advance under gen-1 verifies offline");
    assert_eq!(post_rot_adv.status(), AdvanceStatus::Advanced);

    // 7. Offline report bundle verification still passes cleanly over a book containing
    //    SCHEMA_CHANGE_WITNESS_POLICY (kind 31) control entries!
    let cert_tb = book
        .certify_trial_balance(
            &owner,
            TrialBalanceSelection::Activity(vec!["FY2026-P03".into()]),
            None,
        )
        .unwrap()
        .unwrap();
    let _cp_report = book.checkpoint(PREPARER, &owner).unwrap().unwrap();
    let produced = book
        .produce_report_bundle(PREPARER, &owner, None, &cert_tb.certificate)
        .unwrap()
        .unwrap()
        .expect("checkpoint covers trial balance certificate");
    let verified = fa_verify::report::verify_report_expected(
        &produced.bundle.bytes,
        &[publisher_pk],
        None,
        Some(&produced.receipt),
        Some(&cert_tb.certificate.digest),
    )
    .expect("offline fa-verify accepts certified report over book with WitnessPolicy controls");
    assert_eq!(verified.output, cert_tb.certificate.output);
    assert_eq!(verified.known_at, cert_tb.certificate.known_at.0);
    let _ = ReportCertificate::decode(&cert_tb.certificate.canonical_bytes().unwrap()).unwrap();
}

#[test]
fn standalone_policy_record_decoder_agrees_with_producer_and_rejects_tampering() {
    let book_id = Id128([0x55; 16]);
    let pub_key = witness_key(0x01).public_key();
    let w1 = witness_key(0x02).public_key();
    let w2 = witness_key(0x03).public_key();

    let rec = WitnessPolicyRecord::new(
        book_id,
        0,
        None,
        2,
        vec![
            WitnessAnchor::new(w2, "witness-two"),
            WitnessAnchor::new(w1, "witness-one"),
        ],
        None,
        "Differential codec check",
    );
    let bytes = rec.canonical_bytes().unwrap();
    let producer_digest = rec.policy_digest().unwrap();

    // Positive: standalone fa-verify produces the exact same policy_oid and key IDs.
    let decoded = decode_witness_policy_record(&bytes).unwrap();
    assert_eq!(decoded.policy_oid, producer_digest);
    assert_eq!(decoded.anchors.len(), 2);
    assert_eq!(
        decoded.anchors[0].key_id,
        signer_key_id(&decoded.anchors[0].public_key)
    );

    // Planted negative 1: wrong pinned policy OID refused.
    let mut wrong_oid = producer_digest;
    wrong_oid[0] ^= 0xFF;
    assert_eq!(
        RecipientWitnessPolicy::from_policy_record(
            &bytes,
            book_id.0,
            Id128::TRUNK.0,
            pub_key,
            Some(wrong_oid),
        ),
        Err(WitnessError::PolicyIdentity)
    );

    // Planted negative 2: wrong book ID refused.
    assert_eq!(
        RecipientWitnessPolicy::from_policy_record(
            &bytes,
            [0x66; 16],
            Id128::TRUNK.0,
            pub_key,
            Some(producer_digest),
        ),
        Err(WitnessError::Coordinate)
    );

    // Planted negative 3: publisher overlapping with a witness anchor refused.
    assert!(matches!(
        RecipientWitnessPolicy::from_policy_record(
            &bytes,
            book_id.0,
            Id128::TRUNK.0,
            w1,
            Some(producer_digest),
        ),
        Err(WitnessError::Policy(_))
    ));

    // Planted negative 4: single-bit tamper in justification breaks pinned OID.
    let mut tampered = bytes.clone();
    let last = tampered.len() - 1;
    tampered[last] ^= 0x01;
    assert_eq!(
        RecipientWitnessPolicy::from_policy_record(
            &tampered,
            book_id.0,
            Id128::TRUNK.0,
            pub_key,
            Some(producer_digest),
        ),
        Err(WitnessError::PolicyIdentity)
    );

    // Planted negative 5: trailing byte rejected as decode error.
    let mut trailed = bytes;
    trailed.push(0x00);
    assert!(matches!(
        decode_witness_policy_record(&trailed),
        Err(WitnessError::Verification(_))
    ));
}

#[test]
fn doctrine_8_gates_ebh_calibration_and_detailed_procedure_reads() {
    let (book, _usd, _doc) = book_fixture(0x55);
    let read_cap = human_cap(PREPARER, &[Op::Read]);
    let post_only = human_cap(PREPARER, &[Op::Post]);
    let scoped_read = Capability::new(PREPARER, Profile::Human, &[Op::Read], PREPARER)
        .unwrap()
        .for_accounts(&["1000"])
        .unwrap();

    let hypotheses = [fa::EbhFindingInput {
        procedure_id: "jet.round_amounts".into(),
        finding_key: "entry-1".into(),
        e_value_scaled: 20 * fa::E_VALUE_SCALE,
    }];
    let card = book
        .calibrate_findings_ebh(&read_cap, &hypotheses, 1_000, None)
        .expect("book read ok")
        .expect("whole-book read capability admitted for e-BH calibration");
    assert_eq!(card.ebh_rejection_count, 1);

    for denied_cap in [&post_only, &scoped_read] {
        let refusal = book
            .calibrate_findings_ebh(denied_cap, &hypotheses, 1_000, None)
            .expect("book read ok")
            .expect_err("unauthorized or account-scoped cap must be refused before observation");
        assert_eq!(refusal.exit, exit::SAFETY, "{refusal}");
    }

    let proc_built = fa_lantern::catalog::build(
        "jet.round_amounts",
        fa_lantern::Params::defaults("jet.round_amounts").expect("defaults"),
        fa_lantern::catalog::Inputs::default(),
    )
    .expect("build jet.round_amounts");
    let (_run, _detail) = book
        .run_procedure_detailed(&read_cap, proc_built.as_ref(), None, None, None)
        .expect("book read ok")
        .expect("whole-book read capability admitted for detailed procedure");

    for denied_cap in [&post_only, &scoped_read] {
        let refusal = book
            .run_procedure_detailed(denied_cap, proc_built.as_ref(), None, None, None)
            .expect("book read ok")
            .expect_err("unauthorized or account-scoped cap must be refused before procedure read");
        assert_eq!(refusal.exit, exit::SAFETY, "{refusal}");
    }
}
