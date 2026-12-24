//! An approval's admitted scope follows its actual proposal through native
//! consumption, including signed records retained by an earlier writer.

use super::signed_approval::{FixtureVerifier, fixture_signature};
use super::*;
use fa_journal::principal_key::{
    PrincipalKeyRequest, PrincipalKeyRetirementRequest, SCHEMA_CHANGE_PRINCIPAL_KEY,
    SCHEMA_CHANGE_PRINCIPAL_KEY_RETIREMENT, principal_key_retirement_vid, principal_key_vid,
    read_principal_keys, register_principal_key, retire_principal_key,
};
use fa_journal::refusal::code;
use fa_journal::rows::{prop, scalar_props};
use fa_policy::principal_key::{
    PrincipalKeyRetirement, SCHEME_ED25519, approval_message, key_id, retirement_message,
};
use fa_policy::{Approval, PrincipalKey, PrincipalSignature};

fn scoped_approver(holder: VId, class: EntryClass, salt: u8) -> Capability {
    Capability::new(holder, Profile::Human, &[Op::Approve], PREPARER)
        .unwrap()
        .for_classes(&[class])
        .unwrap()
        .holder_bound(possession_digest(&[salt; 32]))
}

fn issue_approver(h: &mut Harness, capability: &Capability, key: &[u8]) {
    h.issue(
        &human(PREPARER, &["issue_capability", "approve"]),
        capability,
        key,
    )
    .unwrap();
}

fn approve_payload(
    h: &mut Harness,
    capability: Capability,
    proposal: &EntryPayload,
) -> Result<Approved, Refusal> {
    let ctx = h.ctx();
    let req = ApprovalRequest {
        approved_proposal_digest: proposal.proposal_digest().unwrap(),
        capability,
        role: 0,
    };
    h.runtime
        .block_on(signed_approval::approve(
            &mut h.db,
            &ctx,
            &h.book,
            req,
            Some(proposal),
        ))
        .unwrap()
}

fn assert_classes(refusal: &Refusal) {
    assert_eq!(
        (refusal.code, refusal.exit),
        (code::CAPABILITY, exit::SAFETY)
    );
    assert!(refusal.message.contains("classes"), "{refusal}");
}

fn payload_approver(holder: VId, salt: u8) -> Capability {
    Capability::new(holder, Profile::Human, &[Op::Approve], PREPARER)
        .unwrap()
        .holder_bound(possession_digest(&[salt; 32]))
}

#[test]
fn departmental_approval_posts_a_closed_adjustment_and_survives_later_revocation() {
    let mut h = harness();
    h.close_march();
    let capability = payload_approver(ALICE, 201)
        .for_classes(&[EntryClass::ADJUSTING])
        .unwrap()
        .for_accounts(&["1000", "6000"])
        .unwrap()
        .for_periods(&["FY2026-P03"])
        .unwrap()
        .effective_through(DateDay::from_ymd(2026, 3, 31).unwrap())
        .on_branch(Id128::TRUNK)
        .unwrap()
        .with_ceiling(h.usd, 500)
        .unwrap();
    issue_approver(&mut h, &capability, b"departmental-adjuster");
    let proposal = h.proposal(
        PREPARER,
        500,
        b"departmental-adjustment",
        EntryClass::ADJUSTING,
    );
    let before = h.db.frontier().unwrap();
    fa_journal::policy::admit_approval(&h.db, &h.book, &capability, Some(&proposal))
        .unwrap()
        .unwrap();
    assert_eq!(h.db.frontier().unwrap(), before);
    assert!(
        h.approve_with(capability.clone(), proposal.proposal_digest().unwrap())
            .is_err(),
        "an opaque digest cannot establish the departmental scope"
    );
    let approved = approve_payload(&mut h, capability.clone(), &proposal).unwrap();
    let recorded_at = h.db.frontier().unwrap();
    let retry = approve_payload(&mut h, capability.clone(), &proposal).unwrap();
    assert!(matches!(retry, Approved::AlreadyRecorded { .. }));
    assert_eq!(retry.approval(), approved.approval());
    assert_eq!(h.db.frontier().unwrap(), recorded_at);

    let mut changed = proposal.clone();
    changed.idempotency_key = b"changed-departmental-adjustment".to_vec();
    let refusal = h
        .post(
            changed,
            human(PREPARER, &["post", "post_closed"]),
            vec![approved.approval()],
        )
        .unwrap_err();
    assert!(refusal.message.contains("digest"), "{refusal}");
    assert_eq!(h.db.frontier().unwrap(), recorded_at);

    h.revoke(
        &human(PREPARER, &["issue_capability"]),
        &capability,
        b"revoke-departmental-approver",
    )
    .unwrap();
    let before = h.db.frontier().unwrap();
    let refused = approve_payload(&mut h, capability, &proposal).unwrap_err();
    assert!(refused.message.contains("revoked"), "{refused}");
    assert_eq!(h.db.frontier().unwrap(), before);
    assert!(matches!(
        h.post(
            proposal,
            human(PREPARER, &["post", "post_closed"]),
            vec![approved.approval()],
        )
        .unwrap(),
        Posted::Committed { .. }
    ));
}

#[test]
fn scoped_approval_requires_every_leg_to_be_in_the_account_subtree() {
    let mut h = harness();
    let (travel, meals) = h.install_subtree();
    let day = DateDay::from_ymd(2026, 3, 15).unwrap();
    let capability = payload_approver(ALICE, 202)
        .for_accounts(&["6100"])
        .unwrap();
    issue_approver(&mut h, &capability, b"subtree-approver");
    let outside = h.between(travel, h.cash, 500, b"outside-approval-subtree", day);
    let before = h.db.frontier().unwrap();
    let refused = approve_payload(&mut h, capability.clone(), &outside).unwrap_err();
    assert_eq!(refused.code, code::CAPABILITY);
    assert!(refused.message.contains("accounts"), "{refused}");
    assert_eq!(h.db.frontier().unwrap(), before);
    let inside = h.between(travel, meals, 500, b"inside-approval-subtree", day);
    let approved = approve_payload(&mut h, capability, &inside).unwrap();
    h.post(
        inside,
        human(PREPARER, &["post"]),
        vec![approved.approval()],
    )
    .unwrap();
}

#[test]
fn scoped_approval_enforces_period_date_amount_branch_and_recorded_bounds() {
    let mut h = harness();
    let proposal = h.proposal(PREPARER, 500, b"bounded-approval", EntryClass::ORIGINAL);
    let base = payload_approver(ALICE, 203);
    let cases = [
        (
            base.clone().for_periods(&["FY2026-P04"]).unwrap(),
            "periods",
        ),
        (
            base.clone()
                .effective_through(DateDay::from_ymd(2026, 3, 14).unwrap()),
            "effective",
        ),
        (base.clone().with_ceiling(h.usd, 499).unwrap(), "ceiling"),
        (
            base.clone().with_ceiling(UnitId(h.usd.0 + 1), 500).unwrap(),
            "none for USD",
        ),
        (base.clone().known_at_most(CommitSeq(0)), "known_at"),
        (base.clone().on_branch(Id128([203; 16])).unwrap(), "branch"),
    ];
    for (index, (capability, caveat)) in cases.into_iter().enumerate() {
        issue_approver(
            &mut h,
            &capability,
            format!("bounded-approver-{index}").as_bytes(),
        );
        let before = h.db.frontier().unwrap();
        let rows = h.db.vertices().unwrap();
        let refused = approve_payload(&mut h, capability, &proposal).unwrap_err();
        assert!(refused.message.contains(caveat), "{caveat}: {refused}");
        assert_eq!(h.db.frontier().unwrap(), before);
        assert_eq!(h.db.vertices().unwrap(), rows);
    }
    issue_approver(&mut h, &base, b"coordinate-approver");
    let before = h.db.frontier().unwrap();
    for foreign_book in [true, false] {
        let mut foreign = proposal.clone();
        if foreign_book {
            foreign.book_id = Id128([204; 16]);
        } else {
            foreign.branch_id = Id128([204; 16]);
        }
        let refused = approve_payload(&mut h, base.clone(), &foreign).unwrap_err();
        assert_eq!(refused.code, code::COORDINATE);
    }
    assert_eq!(h.db.frontier().unwrap(), before);
}

#[test]
fn scoped_approval_refuses_unretained_authority_and_nonlocal_payloads() {
    let mut h = harness();
    let ordinary = h.proposal(PREPARER, 500, b"scoped-effects", EntryClass::ORIGINAL);
    for capability in [
        human(ALICE, &["approve"])
            .for_accounts(&["1000", "6000"])
            .unwrap(),
        human(ALICE, &["approve"]).with_ceiling(h.usd, 500).unwrap(),
    ] {
        let before = h.db.frontier().unwrap();
        let refused = approve_payload(&mut h, capability, &ordinary).unwrap_err();
        assert!(refused.message.contains("retained issuance"), "{refused}");
        assert_eq!(h.db.frontier().unwrap(), before);
    }
    let capability = payload_approver(ALICE, 204)
        .for_accounts(&["1000", "6000"])
        .unwrap();
    issue_approver(&mut h, &capability, b"local-effects-approver");
    let mut settling = ordinary.clone();
    settling.legs[0].settles.push(Settlement {
        target: NOWHERE,
        ordinal: 0,
        amount: Amount::new(h.usd, 500),
    });
    let adjusting = h.proposal(PREPARER, 500, b"scheduled-approval", EntryClass::ADJUSTING);
    let scheduled =
        fa_journal::schedule::with_auto_reverse(adjusting, DateDay::from_ymd(2026, 4, 1).unwrap());
    let pending = h.hold(
        ordinary.legs.clone(),
        b"pending-approval",
        ordinary.effective_date,
    );
    let control = h.period_proposal(
        PeriodState::Open,
        PeriodState::SoftClosed,
        b"control-approval",
    );
    let before = h.db.frontier().unwrap();
    let rows = h.db.vertices().unwrap();
    for proposal in [settling, scheduled, pending, control] {
        let refused = approve_payload(&mut h, capability.clone(), &proposal).unwrap_err();
        assert_eq!(refused.code, code::CAPABILITY);
        assert!(refused.message.contains("complete ordinary"), "{refused}");
    }
    assert_eq!(h.db.frontier().unwrap(), before);
    assert_eq!(h.db.vertices().unwrap(), rows);
}

#[test]
fn issued_scoped_approval_requires_the_matching_payload_and_posts_with_it() {
    let mut h = harness();
    let capability = scoped_approver(ALICE, EntryClass::ORIGINAL, 171);
    issue_approver(&mut h, &capability, b"approve-original-issued");
    let proposal = h.proposal(PREPARER, 500, b"approved-original", EntryClass::ORIGINAL);
    let wrong = h.proposal(PREPARER, 500, b"outside-class", EntryClass::ADJUSTING);
    let before = h.db.frontier().unwrap();
    let rows = h.db.vertices().unwrap();

    let refused = approve_payload(&mut h, capability.clone(), &wrong).unwrap_err();
    assert_classes(&refused);
    // Even a digest of the matching class supplies no evidence of that class.
    let refused = h
        .approve_with(capability.clone(), proposal.proposal_digest().unwrap())
        .unwrap_err();
    assert_classes(&refused);
    assert_eq!(h.db.frontier().unwrap(), before);
    assert_eq!(h.db.vertices().unwrap(), rows);

    let approved = approve_payload(&mut h, capability.clone(), &proposal).unwrap();
    assert!(matches!(approved, Approved::Recorded { .. }));
    assert_eq!(
        approved.approval().approved_digest,
        proposal.proposal_digest().unwrap()
    );
    let approved_at = h.db.frontier().unwrap();
    let retry = approve_payload(&mut h, capability, &proposal).unwrap();
    assert!(matches!(retry, Approved::AlreadyRecorded { .. }));
    assert_eq!(retry.approval(), approved.approval());
    assert_eq!(h.db.frontier().unwrap(), approved_at);
    h.post(
        proposal,
        human(PREPARER, &["post"]),
        vec![approved.approval()],
    )
    .expect("the matching scoped approval is consumed by the native posting path");
}

#[test]
fn unissued_scoped_approval_refuses_but_an_embedded_approval_remains_usable() {
    let mut h = harness();
    let proposal = h.proposal(PREPARER, 500, b"embedded-approval", EntryClass::ORIGINAL);
    // No possession caveat: this is the otherwise-valid embedded authority
    // path whose class body would disappear after retaining only a digest.
    let scoped = human(ALICE, &["approve"])
        .for_classes(&[EntryClass::ORIGINAL])
        .unwrap();
    assert!(
        read_issued(&h.db, &h.book, &scoped.commitment().unwrap())
            .unwrap()
            .is_none()
    );
    let before = h.db.frontier().unwrap();
    let rows = h.db.vertices().unwrap();
    assert_classes(&approve_payload(&mut h, scoped, &proposal).unwrap_err());
    assert_eq!(h.db.frontier().unwrap(), before);
    assert_eq!(h.db.vertices().unwrap(), rows);

    let embedded = human(ALICE, &["approve"]);
    assert!(
        read_issued(&h.db, &h.book, &embedded.commitment().unwrap())
            .unwrap()
            .is_none()
    );
    // A signed record of the digest alone, under unissued and unscoped
    // authority, is the exact retry of the payload API's record, and the
    // normal consumer honors it.
    let by_digest = h
        .approve_with(embedded.clone(), proposal.proposal_digest().unwrap())
        .unwrap();
    let retry = approve_payload(&mut h, embedded, &proposal).unwrap();
    assert!(matches!(retry, Approved::AlreadyRecorded { .. }));
    assert_eq!(retry.approval(), by_digest.approval());
    h.post(
        proposal,
        human(PREPARER, &["post"]),
        vec![by_digest.approval()],
    )
    .expect("an embedded approval needs no retained issuance");
}

#[test]
fn payload_bound_approval_cannot_bypass_the_requires_dry_run_caveat() {
    let mut h = harness();
    let capability = scoped_approver(ALICE, EntryClass::ORIGINAL, 172).with_requires_dry_run();
    issue_approver(&mut h, &capability, b"rehearsal-approver-issued");
    let proposal = h.proposal(PREPARER, 500, b"rehearsal-approval", EntryClass::ORIGINAL);
    let before = h.db.frontier().unwrap();
    let rows = h.db.vertices().unwrap();
    let refusal = approve_payload(&mut h, capability, &proposal).unwrap_err();
    assert_eq!(
        (refusal.code, refusal.exit),
        (code::CAPABILITY, exit::SAFETY)
    );
    assert!(refusal.message.contains("requires_dry_run"), "{refusal}");
    assert_eq!(h.db.frontier().unwrap(), before);
    assert_eq!(h.db.vertices().unwrap(), rows);
}

fn fixture_key_request(h: &Harness, principal: VId, public_key: [u8; 32]) -> PrincipalKeyRequest {
    let chain = read_principal_keys(&h.db, &h.book, principal).unwrap();
    let generation = u32::try_from(chain.len()).unwrap();
    let mut key = PrincipalKey {
        book_id: h.book.book_id,
        principal,
        generation,
        public_key,
        possession: [0; 64],
        endorsement: None,
    };
    let message = key.message();
    key.possession = fixture_signature(&public_key, &message);
    key.endorsement = chain
        .last()
        .map(|previous| fixture_signature(&previous.key.public_key, &message));
    PrincipalKeyRequest {
        capability: human(principal, &["approve"]),
        key,
        effective_date: DateDay::from_ymd(2026, 3, 1).unwrap(),
        idempotency_key: format!("key-{}-{generation}", principal.0).into_bytes(),
        description: h.period_description(),
        verifier: &FixtureVerifier,
    }
}

/// Register through the native key protocol; the fixture verifier checks
/// possession and rotation endorsement as well as approval messages.
pub(super) fn register_fixture_key(h: &mut Harness, principal: VId, public_key: [u8; 32]) -> u32 {
    let ctx = h.ctx();
    let request = fixture_key_request(h, principal, public_key);
    let generation = request.key.generation;
    let registered = h
        .runtime
        .block_on(register_principal_key(&mut h.db, &ctx, &h.book, request))
        .unwrap()
        .unwrap();
    assert_eq!(registered.generation, generation);
    generation
}

/// Give `principal` the key `holder` has now, as a book written before
/// registration refused it may hold it (fa-gf54): the control is written
/// past registration, so that approval alone must judge the two.
pub(super) fn import_shared_key(h: &mut Harness, holder: VId, principal: VId) -> u32 {
    let held = read_principal_keys(&h.db, &h.book, holder)
        .unwrap()
        .pop()
        .expect("registered fixture key");
    let (mut entry, _) = read_entry(&h.db, held.control_entry).unwrap().unwrap();
    let request = fixture_key_request(h, principal, held.key.public_key);
    let generation = request.key.generation;
    entry.proposal.principal_ref = principal;
    entry.proposal.idempotency_key = request.idempotency_key;
    entry.proposal.control = Some(ControlPayload::SchemaChange {
        kind: SCHEMA_CHANGE_PRINCIPAL_KEY,
        canonical_bytes: request.key.canonical_bytes().unwrap(),
    });
    let planted = entry.proposal.seal(Vec::new(), None).unwrap();
    let mut batch = WriteBatch::new(relation::IN_BOOK);
    batch.create_vertex(
        principal_key_vid(h.book.book_id, principal, generation),
        vec![label::ENTRY],
        fa_model::entry_mirrors(&planted).unwrap(),
    );
    let ctx = h.ctx();
    h.runtime
        .block_on(h.db.write(&ctx.commit(), batch))
        .unwrap();
    generation
}

/// [`register_fixture_key`] for a key that registration must refuse without
/// writing anything.
pub(super) fn refuse_fixture_key(h: &mut Harness, principal: VId, public_key: [u8; 32]) -> Refusal {
    let request = fixture_key_request(h, principal, public_key);
    refuse_key_request(h, request)
}

fn refuse_key_request(h: &mut Harness, request: PrincipalKeyRequest) -> Refusal {
    let ctx = h.ctx();
    let before = h.db.frontier().unwrap();
    let refused = h
        .runtime
        .block_on(register_principal_key(&mut h.db, &ctx, &h.book, request))
        .unwrap()
        .expect_err("the key must be refused");
    assert_eq!(
        (refused.code, refused.exit),
        (code::PRINCIPAL_KEY, exit::USAGE)
    );
    assert_eq!(h.db.frontier().unwrap(), before);
    refused
}

fn signature_for(
    h: &Harness,
    capability: &Capability,
    proposal: &EntryPayload,
) -> PrincipalSignature {
    let chain = read_principal_keys(&h.db, &h.book, capability.holder()).unwrap();
    let current = &chain.last().expect("registered fixture key").key;
    let approval = Approval::by(
        capability,
        Op::Approve,
        h.book.book_id,
        proposal.proposal_digest().unwrap(),
        security_policy_epoch(&h.db).unwrap(),
        0,
    )
    .unwrap()
    .unwrap();
    PrincipalSignature {
        scheme: SCHEME_ED25519,
        generation: current.generation,
        key_id: current.key_id(),
        bytes: fixture_signature(
            &current.public_key,
            &approval_message(&approval.digest().unwrap()),
        ),
    }
}

fn record_fixture_signature(
    h: &mut Harness,
    capability: Capability,
    proposal: &EntryPayload,
    signature: PrincipalSignature,
) -> Result<Approved, Refusal> {
    let ctx = h.ctx();
    h.runtime
        .block_on(fa_journal::policy::record_signed_approval_for(
            &mut h.db,
            &ctx,
            &h.book,
            capability,
            proposal,
            0,
            Some(fa_journal::policy::SignedBy {
                signature,
                verifier: &FixtureVerifier,
            }),
        ))
        .unwrap()
}

fn signed_approval(h: &mut Harness, principal: VId, proposal: &EntryPayload) -> ApprovalRef {
    let capability = human(principal, &["approve"]);
    let signature = signature_for(h, &capability, proposal);
    record_fixture_signature(h, capability, proposal, signature)
        .unwrap()
        .approval()
}

/// Write the record an earlier version kept for a principal with no key: the
/// approval body alone, no signature. No current path records one.
pub(super) fn import_unsigned_approval(
    h: &mut Harness,
    principal: VId,
    digest: [u8; 32],
) -> ApprovalRef {
    let epoch = security_policy_epoch(&h.db).unwrap();
    let body = approval_body(h, principal, digest);
    import_approval_record(h, &body, None, epoch)
}

/// Write an approval of `digest` signed with `public_key` as `generation` of
/// `principal`'s chain, skipping the recording checks, so that consumption
/// alone must judge which key the principal held.
pub(super) fn import_approval_signed_as(
    h: &mut Harness,
    principal: VId,
    digest: [u8; 32],
    generation: u32,
    public_key: [u8; 32],
) -> ApprovalRef {
    let epoch = security_policy_epoch(&h.db).unwrap();
    let body = approval_body(h, principal, digest);
    let signature = PrincipalSignature {
        scheme: SCHEME_ED25519,
        generation,
        key_id: key_id(&public_key),
        bytes: fixture_signature(&public_key, &approval_message(&body.digest().unwrap())),
    };
    import_approval_record(h, &body, Some(&signature), epoch)
}

fn approval_body(h: &Harness, principal: VId, digest: [u8; 32]) -> Approval {
    Approval::by(
        &human(principal, &["approve"]),
        Op::Approve,
        h.book.book_id,
        digest,
        security_policy_epoch(&h.db).unwrap(),
        0,
    )
    .unwrap()
    .unwrap()
}

fn import_approval_record(
    h: &mut Harness,
    approval: &Approval,
    signature: Option<&PrincipalSignature>,
    epoch: u64,
) -> ApprovalRef {
    let digest = approval.approved_proposal_digest;
    let vid = approval_vid(h.book.book_id, approval.principal, &digest, epoch);
    let mut props = vec![
        (
            property::FA_PAYLOAD,
            CanonicalScalar::bytes(approval.record_bytes(signature).unwrap()).unwrap(),
        ),
        (
            property::FA_DIGEST,
            CanonicalScalar::bytes(approval.digest().unwrap().to_vec()).unwrap(),
        ),
    ];
    props.sort_by_key(|(key, _)| key.0);
    let mut batch = WriteBatch::new(relation::IN_BOOK);
    batch.create_vertex(vid, vec![label::APPROVAL], props);
    let ctx = h.ctx();
    h.runtime
        .block_on(h.db.write(&ctx.commit(), batch))
        .unwrap();
    ApprovalRef {
        approval_vid: vid,
        approved_digest: digest,
    }
}

fn import_signed_approval(
    h: &mut Harness,
    capability: &Capability,
    proposal: &EntryPayload,
) -> ApprovalRef {
    import_signed_approval_as(h, capability, proposal, |_| {})
}

fn import_signed_approval_as(
    h: &mut Harness,
    capability: &Capability,
    proposal: &EntryPayload,
    alter: impl FnOnce(&mut Approval),
) -> ApprovalRef {
    let digest = proposal.proposal_digest().unwrap();
    let epoch = security_policy_epoch(&h.db).unwrap();
    let mut approval = Approval::by(capability, Op::Approve, h.book.book_id, digest, epoch, 0)
        .unwrap()
        .unwrap();
    alter(&mut approval);
    let principal = approval.principal;
    let mut public_key = [173; 32];
    public_key[..16].copy_from_slice(&principal.0.to_le_bytes());
    let generation = register_fixture_key(h, principal, public_key);
    let approval_digest = approval.digest().unwrap();
    let signature = PrincipalSignature {
        scheme: SCHEME_ED25519,
        generation,
        key_id: key_id(&public_key),
        bytes: fixture_signature(&public_key, &approval_message(&approval_digest)),
    };
    signature
        .check(&approval_digest, generation, &public_key, &FixtureVerifier)
        .unwrap();
    let bytes = approval.record_bytes(Some(&signature)).unwrap();
    assert_eq!(
        Approval::decode_record(&bytes).unwrap(),
        (approval.clone(), Some(signature))
    );
    import_approval_record(h, &approval, Some(&signature), epoch)
}

#[test]
fn legacy_signed_approvals_cannot_cross_classes_at_posting_or_control_consumption() {
    for target in [EntryClass::ORIGINAL, EntryClass::PERIOD_CONTROL] {
        let mut h = harness();
        let wrong_cap = scoped_approver(ALICE, EntryClass::ADJUSTING, 174);
        let matching_cap = scoped_approver(BOB, target, 175);
        issue_approver(&mut h, &wrong_cap, b"legacy-wrong-class-issued");
        issue_approver(&mut h, &matching_cap, b"legacy-matching-class-issued");
        let key = b"legacy-signed-target";
        let proposal = if target == EntryClass::ORIGINAL {
            h.proposal(PREPARER, 500, key, target)
        } else {
            h.period_proposal(PeriodState::Open, PeriodState::SoftClosed, key)
        };
        // Reproduce the prior writer's signed envelopes without using the
        // fixed creation path: otherwise its refusal would mask a consumer bug.
        let wrong = import_signed_approval(&mut h, &wrong_cap, &proposal);
        let matching = import_signed_approval(&mut h, &matching_cap, &proposal);
        let before = h.db.frontier().unwrap();
        let rows = h.db.vertices().unwrap();
        let refusal = if target == EntryClass::ORIGINAL {
            h.post(proposal.clone(), human(PREPARER, &["post"]), vec![wrong])
                .unwrap_err()
        } else {
            h.transition_with(PeriodTransition::SoftClose, key, &period_cap(), &[wrong])
                .unwrap_err()
        };
        assert_classes(&refusal);
        assert_eq!(h.db.frontier().unwrap(), before);
        assert_eq!(h.db.vertices().unwrap(), rows);
        assert_eq!(h.march_state(), PeriodState::Open);

        // The signed format remains consumable under its retained matching
        // authority; the refused attempt consumed neither state nor key.
        if target == EntryClass::ORIGINAL {
            h.post(proposal, human(PREPARER, &["post"]), vec![matching])
                .unwrap();
        } else {
            h.transition_with(PeriodTransition::SoftClose, key, &period_cap(), &[matching])
                .unwrap();
            assert_eq!(h.march_state(), PeriodState::SoftClosed);
        }
        assert_eq!(h.db.frontier().unwrap().0, before.0 + 1);
    }
}

#[test]
fn retained_signed_approvals_recheck_the_actual_payload_scope_at_consumption() {
    for caveat in ["accounts", "periods", "effective", "amount"] {
        let mut h = harness();
        let base = payload_approver(ALICE, 205);
        let capability = match caveat {
            "accounts" => base.for_accounts(&["6000"]).unwrap(),
            "periods" => base.for_periods(&["FY2026-P04"]).unwrap(),
            "effective" => base.effective_through(DateDay::from_ymd(2026, 3, 14).unwrap()),
            "amount" => base.with_ceiling(h.usd, 499).unwrap(),
            _ => unreachable!(),
        };
        issue_approver(&mut h, &capability, b"legacy-scoped-approver");
        let proposal = h.proposal(PREPARER, 500, b"legacy-scoped-target", EntryClass::ORIGINAL);
        // Bypass today's recording admission: a well-formed historical
        // signature still cannot authorize work outside its retained grant.
        let approval = import_signed_approval(&mut h, &capability, &proposal);
        let before = h.db.frontier().unwrap();
        let rows = h.db.vertices().unwrap();
        let refused = h
            .post(proposal, human(PREPARER, &["post"]), vec![approval])
            .unwrap_err();
        if caveat == "amount" {
            assert_eq!(refused.code, fa_policy::denial::code::CEILING);
        } else {
            assert_eq!(refused.code, code::CAPABILITY);
            assert!(refused.message.contains(caveat), "{refused}");
        }
        assert_eq!(h.db.frontier().unwrap(), before);
        assert_eq!(h.db.vertices().unwrap(), rows);
    }
}

#[test]
fn retained_approval_cannot_claim_another_holder_profile_or_operation() {
    // Wire-level defense in depth: neither Agent nor System can ever decode as
    // holding `approve`, even before retained-capability matching runs.
    for forbidden_profile in [Profile::Agent, Profile::System] {
        let h = harness();
        let capability = payload_approver(ALICE, 208);
        let proposal = h.proposal(
            PREPARER,
            500,
            b"forbidden-wire-profile",
            EntryClass::ORIGINAL,
        );
        let digest = proposal.proposal_digest().unwrap();
        let mut forged = Approval::by(&capability, Op::Approve, h.book.book_id, digest, 0, 0)
            .unwrap()
            .unwrap();
        forged.profile = forbidden_profile;
        let bytes = forged.record_bytes(None).unwrap();
        let err = Approval::decode_record(&bytes).unwrap_err();
        assert_eq!(err.what, "approval.op");
    }

    for mismatch in ["holder", "profile", "operation"] {
        let mut h = harness();
        let capability = payload_approver(ALICE, 208)
            .with_ceiling(h.usd, 500)
            .unwrap();
        issue_approver(&mut h, &capability, b"retained-identity-approver");
        let proposal = h.proposal(
            PREPARER,
            500,
            b"retained-identity-target",
            EntryClass::ORIGINAL,
        );
        let approval =
            import_signed_approval_as(&mut h, &capability, &proposal, |approval| match mismatch {
                "holder" => approval.principal = BOB,
                "profile" => {
                    approval.profile = Profile::Agent;
                    approval.op = Op::Read;
                }
                "operation" => approval.op = Op::Read,
                _ => unreachable!(),
            });
        let before = h.db.frontier().unwrap();
        let rows = h.db.vertices().unwrap();
        let refused = h
            .post(proposal, human(PREPARER, &["post"]), vec![approval])
            .unwrap_err();
        assert_eq!(refused.code, code::CAPABILITY);
        assert!(refused.message.contains("retained capability"), "{refused}");
        assert_eq!(h.db.frontier().unwrap(), before);
        assert_eq!(h.db.vertices().unwrap(), rows);
    }
}

#[test]
fn removing_retained_issuance_cannot_erase_an_approvals_scope() {
    let mut h = harness();
    let capability = payload_approver(ALICE, 209)
        .for_accounts(&["6000"])
        .unwrap();
    issue_approver(&mut h, &capability, b"removed-approval-issuance");
    let proposal = h.proposal(
        PREPARER,
        500,
        b"removed-issuance-target",
        EntryClass::ORIGINAL,
    );
    let approval = import_signed_approval(&mut h, &capability, &proposal);
    let issued =
        fa_journal::policy::issuance_vid(h.book.book_id, &capability.commitment().unwrap());
    let mut damage = WriteBatch::new(relation::IN_BOOK);
    damage.delete_vertex(issued);
    let ctx = h.ctx();
    h.runtime
        .block_on(h.db.write(&ctx.commit(), damage))
        .unwrap();
    assert!(h.db.vertex(issued).unwrap().is_none());
    let before = h.db.frontier().unwrap();
    let rows = h.db.vertices().unwrap();
    let refused = h
        .post(proposal, human(PREPARER, &["post"]), vec![approval])
        .unwrap_err();
    assert_eq!(refused.code, code::CAPABILITY);
    assert!(
        refused.message.contains("issuance has disappeared"),
        "{refused}"
    );
    assert_eq!(h.db.frontier().unwrap(), before);
    assert_eq!(h.db.vertices().unwrap(), rows);
}

#[test]
fn later_chart_growth_or_issuance_cannot_retroactively_authorize_an_approval() {
    let mut h = harness();
    let capability = payload_approver(ALICE, 206)
        .for_accounts(&["6100"])
        .unwrap();
    issue_approver(&mut h, &capability, b"historical-subtree-approver");
    let proposal = h.between(
        account_vid(h.book.book_id, "6110"),
        account_vid(h.book.book_id, "6120"),
        500,
        b"approval-before-chart-growth",
        DateDay::from_ymd(2026, 3, 15).unwrap(),
    );
    let approval = import_signed_approval(&mut h, &capability, &proposal);
    h.install_subtree();
    let before = h.db.frontier().unwrap();
    let refused = h
        .post(proposal, human(PREPARER, &["post"]), vec![approval])
        .unwrap_err();
    assert!(refused.message.contains("accounts"), "{refused}");
    assert_eq!(h.db.frontier().unwrap(), before);

    let late = payload_approver(BOB, 207).with_ceiling(h.usd, 500).unwrap();
    let proposal = h.proposal(
        PREPARER,
        500,
        b"approval-before-issuance",
        EntryClass::ORIGINAL,
    );
    let approval = import_signed_approval(&mut h, &late, &proposal);
    issue_approver(&mut h, &late, b"late-approval-issuance");
    let before = h.db.frontier().unwrap();
    let refused = h
        .post(proposal, human(PREPARER, &["post"]), vec![approval])
        .unwrap_err();
    assert!(
        refused.message.contains("present when it was approved"),
        "{refused}"
    );
    assert_eq!(h.db.frontier().unwrap(), before);
}

#[test]
fn signed_dual_control_counts_keys_instead_of_aliases_or_generations() {
    for rotate_alias in [false, true] {
        let mut h = harness();
        let shared = [181; 32];
        register_fixture_key(&mut h, ALICE, shared);
        if rotate_alias {
            register_fixture_key(&mut h, BOB, [182; 32]);
        }
        let bob_generation = import_shared_key(&mut h, ALICE, BOB);
        assert_eq!(bob_generation, u32::from(rotate_alias));
        register_fixture_key(&mut h, CAROL, [183; 32]);
        let proposal = h.activation(PREPARER, b"signed-dual-control");
        let alice = signed_approval(&mut h, ALICE, &proposal);
        let bob = signed_approval(&mut h, BOB, &proposal);
        let carol = signed_approval(&mut h, CAROL, &proposal);
        let before = h.db.frontier().unwrap();
        let rows = h.db.vertices().unwrap();

        let refused = h
            .activate(proposal.clone(), controller(), vec![alice, bob])
            .unwrap_err();
        assert_eq!((refused.code, refused.exit), ("FA-REF-008", exit::SAFETY));
        assert_eq!(refused.cite, "sod_policy.toml#policy-activate");
        assert!(refused.message.contains("same signing key"), "{refused}");
        assert!(refused.fix.contains("independent principal"), "{refused}");
        assert_eq!(h.db.frontier().unwrap(), before);
        assert_eq!(h.db.vertices().unwrap(), rows);
        assert_eq!(security_policy_epoch(&h.db).unwrap(), 0);

        // The refused alias consumed neither the proposal nor its key.
        // Two independently registered keys satisfy the exact same policy.
        let done = h
            .activate(proposal, controller(), vec![alice, carol])
            .unwrap();
        assert_eq!((done.from_epoch, done.to_epoch), (0, 1));
        assert_eq!(h.db.frontier().unwrap().0, before.0 + 1);
    }
}

/// Registration is where a shared key stops (fa-gf54): a key another
/// principal holds or held is refused, whoever proves to hold it, and a
/// caller who proves nothing learns nothing.
#[test]
fn a_key_another_principal_ever_registered_cannot_be_registered_again() {
    let mut h = harness();
    let (old, current) = ([210; 32], [211; 32]);
    register_fixture_key(&mut h, ALICE, old);
    register_fixture_key(&mut h, ALICE, current);
    for taken in [old, current] {
        let refused = refuse_fixture_key(&mut h, BOB, taken);
        assert!(refused.message.contains("another principal"), "{refused}");
        // Without --as, the new key would go to whoever runs the command.
        for part in ["fa principal key new --out", "--as <principal>"] {
            assert!(refused.fix.contains(part), "{refused}");
        }
    }

    // Without the possession proof the answer is about the proof alone.
    let mut unproved = fixture_key_request(&h, BOB, old);
    unproved.key.possession = [0; 64];
    let refused = refuse_key_request(&mut h, unproved);
    assert!(!refused.message.contains("another principal"), "{refused}");

    // BOB's own key registers, and neither chain is disturbed after it.
    assert_eq!(register_fixture_key(&mut h, BOB, [212; 32]), 0);
    let refused = refuse_fixture_key(&mut h, BOB, old);
    assert!(refused.message.contains("another principal"), "{refused}");
    assert_eq!(register_fixture_key(&mut h, BOB, [213; 32]), 1);
    assert_eq!(register_fixture_key(&mut h, ALICE, [214; 32]), 2);

    // A key its owner retired stays its owner's.
    let last = read_principal_keys(&h.db, &h.book, ALICE)
        .unwrap()
        .pop()
        .unwrap();
    let request = PrincipalKeyRetirementRequest {
        capability: human(ALICE, &["approve"]),
        retirement: signed_retirement(&last.key),
        effective_date: DateDay::from_ymd(2026, 3, 1).unwrap(),
        idempotency_key: b"retire-then-take-over".to_vec(),
        description: h.period_description(),
        verifier: &FixtureVerifier,
    };
    let ctx = h.ctx();
    h.runtime
        .block_on(retire_principal_key(&mut h.db, &ctx, &h.book, request))
        .unwrap()
        .unwrap();
    let refused = refuse_fixture_key(&mut h, BOB, [214; 32]);
    assert!(refused.message.contains("another principal"), "{refused}");
}

/// A book written before registration refused shared keys may hold a pair
/// that rotation made look independent. The signatures use different keys;
/// the chains have one in common, and that key could have endorsed the rest
/// of both.
#[test]
fn a_rotation_does_not_turn_one_signer_into_two() {
    let mut h = harness();
    register_fixture_key(&mut h, ALICE, [220; 32]);
    assert_eq!(import_shared_key(&mut h, ALICE, BOB), 0);
    register_fixture_key(&mut h, ALICE, [221; 32]);
    for key in [[222; 32], [223; 32], [224; 32]] {
        register_fixture_key(&mut h, CAROL, key);
    }
    let proposal = h.activation(PREPARER, b"rotated-dual-control");
    let alice = signed_approval(&mut h, ALICE, &proposal);
    let bob = signed_approval(&mut h, BOB, &proposal);
    let carol = signed_approval(&mut h, CAROL, &proposal);
    // BOB rotates as well, so that neither current key is the shared one.
    for rotate_bob in [false, true] {
        if rotate_bob {
            register_fixture_key(&mut h, BOB, [225; 32]);
        }
        let before = h.db.frontier().unwrap();
        for cited in [vec![alice, bob], vec![bob, alice]] {
            let refused = h
                .activate(proposal.clone(), controller(), cited)
                .unwrap_err();
            assert_eq!((refused.code, refused.exit), ("FA-REF-008", exit::SAFETY));
            assert!(refused.message.contains("same signing key"), "{refused}");
            assert!(refused.message.contains("before a rotation"), "{refused}");
        }
        assert_eq!(h.db.frontier().unwrap(), before);
    }
    // CAROL rotated twice and shares nothing: a second signer.
    let done = h
        .activate(proposal, controller(), vec![alice, carol])
        .unwrap();
    assert_eq!((done.from_epoch, done.to_epoch), (0, 1));
}

/// The preparer's side of the same rule: the approver signs with a key the
/// preparer never had, but once held the preparer's.
#[test]
fn an_approver_who_ever_held_the_preparers_key_is_not_independent() {
    let mut h = harness();
    h.close_march();
    register_fixture_key(&mut h, ALICE, [230; 32]);
    import_shared_key(&mut h, ALICE, PREPARER);
    register_fixture_key(&mut h, ALICE, [231; 32]);
    register_fixture_key(&mut h, BOB, [232; 32]);
    let proposal = h.proposal(
        PREPARER,
        500,
        b"rotated-self-approval",
        EntryClass::ADJUSTING,
    );
    let alice = signed_approval(&mut h, ALICE, &proposal);
    let bob = signed_approval(&mut h, BOB, &proposal);
    let before = h.db.frontier().unwrap();
    let capability = human(PREPARER, &["post", "post_closed"]);
    let refused = h
        .post(proposal.clone(), capability.clone(), vec![alice])
        .unwrap_err();
    assert_eq!((refused.code, refused.exit), ("FA-REF-008", exit::SAFETY));
    assert!(refused.message.contains("same signing key"), "{refused}");
    assert_eq!(h.db.frontier().unwrap(), before);
    assert!(matches!(
        h.post(proposal, capability, vec![bob]).unwrap(),
        Posted::Committed { .. }
    ));
}

#[test]
fn a_preparer_key_cannot_approve_under_an_alias_even_after_rotation() {
    let mut h = harness();
    h.close_march();
    register_fixture_key(&mut h, PREPARER, [184; 32]);
    import_shared_key(&mut h, PREPARER, ALICE);
    register_fixture_key(&mut h, BOB, [185; 32]);
    let proposal = h.proposal(
        PREPARER,
        500,
        b"signed-self-approval",
        EntryClass::ADJUSTING,
    );
    let alias = signed_approval(&mut h, ALICE, &proposal);
    let independent = signed_approval(&mut h, BOB, &proposal);
    // Key rotation cannot undo evidence that the preparer held this key.
    register_fixture_key(&mut h, PREPARER, [186; 32]);
    let before = h.db.frontier().unwrap();
    let rows = h.db.vertices().unwrap();
    let capability = human(PREPARER, &["post", "post_closed"]);
    let refused = h
        .post(proposal.clone(), capability.clone(), vec![alias])
        .unwrap_err();
    assert_eq!((refused.code, refused.exit), ("FA-REF-008", exit::SAFETY));
    assert_eq!(refused.cite, "sod_policy.toml#adjusting-closed");
    assert!(refused.message.contains("same signing key"), "{refused}");
    assert_eq!(h.db.frontier().unwrap(), before);
    assert_eq!(h.db.vertices().unwrap(), rows);
    assert!(matches!(
        h.post(proposal, capability, vec![independent]).unwrap(),
        Posted::Committed { .. }
    ));
}

#[test]
fn approval_consumption_uses_the_key_at_recording_and_refuses_legacy_unsigned() {
    let mut h = harness();
    let proposal = h.proposal(PREPARER, 500, b"historical-signers", EntryClass::ORIGINAL);
    // An earlier version recorded this before its principal had any key.
    let legacy = import_unsigned_approval(&mut h, ALICE, proposal.proposal_digest().unwrap());
    register_fixture_key(&mut h, ALICE, [187; 32]);
    register_fixture_key(&mut h, BOB, [188; 32]);
    let signed = signed_approval(&mut h, BOB, &proposal);
    register_fixture_key(&mut h, BOB, [189; 32]);
    let before = h.db.frontier().unwrap();
    let rows = h.db.vertices().unwrap();
    // A key registered afterwards does not sign what came before it.
    for cited in [vec![legacy], vec![legacy, signed], vec![signed, legacy]] {
        let refused = h
            .post(proposal.clone(), human(PREPARER, &["post"]), cited)
            .unwrap_err();
        assert_eq!(
            (refused.code, refused.exit),
            (code::APPROVAL_SIGNATURE, exit::SAFETY)
        );
        assert!(refused.message.contains("is unsigned"), "{refused}");
        assert_eq!(h.db.frontier().unwrap(), before);
        assert_eq!(h.db.vertices().unwrap(), rows);
    }
    // Rotation does not undo a signature by the key valid at recording.
    h.post(proposal, human(PREPARER, &["post"]), vec![signed])
        .unwrap();
    assert_eq!(h.db.frontier().unwrap().0, before.0 + 1);
}

#[test]
fn original_approval_and_key_records_remain_usable_after_durable_reopen() {
    let mut h = harness();
    let ctx = h.ctx();
    let keys = DatabaseKeys::new([197; 32], DatabaseSecurityNamespaceId([198; 32]), [199; 32]);
    let vfs = ctx.commit().with_restriction(MemVfs::new).unwrap();
    h.db = h
        .runtime
        .block_on(Database::create_with_vfs(
            &ctx.commit(),
            vfs.clone(),
            vfs.database_dir(),
            keys.clone(),
        ))
        .unwrap();
    let spec = BookSpec {
        book_id: h.book.book_id,
        name: "Durable approval authority".into(),
        base_unit: h.usd,
        calendar: h.book.calendar.clone(),
        time_zone_policy: None,
        entities: Vec::new(),
        opening_date: None,
    };
    h.runtime
        .block_on(create_book(
            &mut h.db,
            &ctx,
            &spec,
            &h.book.units,
            &h.book.symbols,
        ))
        .unwrap();
    register_fixture_key(&mut h, ALICE, [200; 32]);
    let original_chain = read_principal_keys(&h.db, &h.book, ALICE).unwrap();
    let proposal = h.activation(PREPARER, b"durable-approved-policy");
    let capability = human(ALICE, &["approve"]);
    let signature = signature_for(&h, &capability, &proposal);
    let approved =
        record_fixture_signature(&mut h, capability.clone(), &proposal, signature).unwrap();
    let independent = h
        .approve(BOB, proposal.proposal_digest().unwrap())
        .unwrap()
        .approval();
    let empty = h
        .runtime
        .block_on(Database::open_memory(&ctx.commit(), keys.clone()))
        .unwrap();
    drop(std::mem::replace(&mut h.db, empty));
    h.db = h
        .runtime
        .block_on(Database::open_with_vfs(
            &ctx.commit(),
            vfs.clone(),
            vfs.database_dir(),
            keys,
        ))
        .unwrap();
    assert!(matches!(
        h.db.delta_since(CommitSeq(0)),
        Err(fgdb::ReadError::DeltaCursorRetired { .. })
    ));
    let head = h.db.frontier().unwrap();
    let rows = h.db.vertices().unwrap();
    assert_eq!(
        read_principal_keys(&h.db, &h.book, ALICE).unwrap(),
        original_chain
    );
    assert!(
        fa_journal::policy::approval_records(&h.db, &[approved.approval().approval_vid])
            .unwrap()
            .contains_key(&approved.approval().approval_vid)
    );
    let retry = record_fixture_signature(&mut h, capability, &proposal, signature).unwrap();
    assert!(matches!(retry, Approved::AlreadyRecorded { .. }));
    assert_eq!(retry.recorded_at(), approved.recorded_at());
    assert_eq!(h.db.frontier().unwrap(), head);
    assert_eq!(h.db.vertices().unwrap(), rows);
    // Point-history checks must not require materializing the delta window.
    assert!(matches!(
        h.db.delta_since(CommitSeq(0)),
        Err(fgdb::ReadError::DeltaCursorRetired { .. })
    ));
    register_fixture_key(&mut h, ALICE, [201; 32]);
    h.activate(
        proposal,
        human(PREPARER, &["rule_change"]),
        vec![approved.approval(), independent],
    )
    .expect("an original approval survives reopen and a subsequent key rotation");
}

#[test]
fn a_changed_approval_signature_is_refused_before_recording() {
    let mut h = harness();
    register_fixture_key(&mut h, ALICE, [190; 32]);
    let proposal = h.proposal(PREPARER, 500, b"tampered-signature", EntryClass::ORIGINAL);
    let capability = human(ALICE, &["approve"]);
    let good = signature_for(&h, &capability, &proposal);
    let mut changed = good;
    changed.bytes[0] ^= 1;
    let before = h.db.frontier().unwrap();
    let rows = h.db.vertices().unwrap();
    let refused =
        record_fixture_signature(&mut h, capability.clone(), &proposal, changed).unwrap_err();
    assert_eq!(
        (refused.code, refused.exit),
        (code::APPROVAL_SIGNATURE, exit::SAFETY)
    );
    assert!(refused.message.contains("signature"), "{refused}");
    assert_eq!(h.db.frontier().unwrap(), before);
    assert_eq!(h.db.vertices().unwrap(), rows);
    let approved = record_fixture_signature(&mut h, capability, &proposal, good)
        .unwrap()
        .approval();
    h.post(proposal, human(PREPARER, &["post"]), vec![approved])
        .unwrap();
}

#[test]
fn retained_approval_signature_metadata_must_match_its_recorded_key() {
    for field in [
        "scheme",
        "generation",
        "key",
        "signature",
        "body",
        "unsigned",
    ] {
        let mut h = harness();
        register_fixture_key(&mut h, ALICE, [191; 32]);
        let proposal = h.proposal(PREPARER, 500, field.as_bytes(), EntryClass::ORIGINAL);
        let approval = signed_approval(&mut h, ALICE, &proposal);
        let row = h.db.vertex(approval.approval_vid).unwrap().unwrap();
        let Some(CanonicalScalar::Bytes(bytes)) = prop(&row, property::FA_PAYLOAD) else {
            panic!("fixture approval payload");
        };
        let (mut body, mut signature) = Approval::decode_record(bytes.as_slice()).unwrap();
        let changed = signature
            .as_mut()
            .expect("the fixture recorded a signature");
        match field {
            "scheme" => changed.scheme = 99,
            "generation" => {
                // A later real key makes the rewritten generation valid
                // at the new version start, but not at this approval's birth.
                register_fixture_key(&mut h, ALICE, [192; 32]);
                changed.generation = 1;
                changed.key_id = key_id(&[192; 32]);
                changed.bytes =
                    fixture_signature(&[192; 32], &approval_message(&body.digest().unwrap()));
            }
            "key" => changed.key_id = key_id(&[193; 32]),
            "signature" => changed.bytes[0] ^= 1,
            "body" => body.role = 1,
            "unsigned" => signature = None,
            _ => unreachable!(),
        }
        let rewritten = body.record_bytes(signature.as_ref()).unwrap();
        let mut corruption = WriteBatch::new(relation::IN_BOOK);
        corruption.set_vertex_property(
            approval.approval_vid,
            property::FA_PAYLOAD,
            Some(CanonicalScalar::bytes(rewritten).unwrap()),
        );
        // Keep the body mirror coherent too: the guard must detect a
        // rewritten record, not merely a stale digest property.
        corruption.set_vertex_property(
            approval.approval_vid,
            property::FA_DIGEST,
            Some(CanonicalScalar::bytes(body.digest().unwrap().to_vec()).unwrap()),
        );
        let ctx = h.ctx();
        h.runtime
            .block_on(h.db.write(&ctx.commit(), corruption))
            .unwrap();
        assert!(
            h.db.vertex(approval.approval_vid)
                .unwrap()
                .unwrap()
                .created_at
                > row.created_at,
            "the native version start advances on {field} rewrite"
        );
        let before = h.db.frontier().unwrap();
        let rows = h.db.vertices().unwrap();
        let refused = h
            .post(proposal, human(PREPARER, &["post"]), vec![approval])
            .unwrap_err();
        assert_eq!(
            (refused.code, refused.exit),
            (code::APPROVAL_SIGNATURE, exit::SAFETY),
            "{field}: {refused}"
        );
        assert_eq!(h.db.frontier().unwrap(), before, "{field}");
        assert_eq!(h.db.vertices().unwrap(), rows, "{field}");
    }
}

#[test]
fn restoring_approval_bytes_does_not_restore_admitted_authority_or_retry_identity() {
    for signed in [false, true] {
        let mut h = harness();
        let proposal = h.proposal(PREPARER, 500, b"restored-approval", EntryClass::ORIGINAL);
        let capability = human(ALICE, &["approve"]);
        let approval = if signed {
            register_fixture_key(&mut h, ALICE, [194; 32]);
            signed_approval(&mut h, ALICE, &proposal)
        } else {
            // A record an earlier version kept, before ALICE had a key.
            let digest = proposal.proposal_digest().unwrap();
            let approval = import_unsigned_approval(&mut h, ALICE, digest);
            register_fixture_key(&mut h, ALICE, [194; 32]);
            approval
        };
        let signature = signature_for(&h, &capability, &proposal);
        let original = h.db.vertex(approval.approval_vid).unwrap().unwrap();
        let Some(CanonicalScalar::Bytes(bytes)) = prop(&original, property::FA_PAYLOAD) else {
            panic!("fixture approval payload");
        };
        let (mut body, retained_signature) = Approval::decode_record(bytes.as_slice()).unwrap();
        body.role = 1;
        let mut changed = WriteBatch::new(relation::IN_BOOK);
        changed.set_vertex_property(
            approval.approval_vid,
            property::FA_PAYLOAD,
            Some(
                CanonicalScalar::bytes(body.record_bytes(retained_signature.as_ref()).unwrap())
                    .unwrap(),
            ),
        );
        let ctx = h.ctx();
        h.runtime
            .block_on(h.db.write(&ctx.commit(), changed))
            .unwrap();
        let mut restore = WriteBatch::new(relation::IN_BOOK);
        for (key, value) in scalar_props(&original.props).unwrap() {
            restore.set_vertex_property(approval.approval_vid, key, Some(value));
        }
        h.runtime
            .block_on(h.db.write(&ctx.commit(), restore))
            .unwrap();
        let restored = h.db.vertex(approval.approval_vid).unwrap().unwrap();
        assert_eq!(restored.props, original.props);
        assert!(restored.created_at > original.created_at);
        assert!(
            h.db.vertex_at(approval.approval_vid, CommitSeq(restored.created_at.0 - 1))
                .unwrap()
                .is_some()
        );
        let before = h.db.frontier().unwrap();
        let rows = h.db.vertices().unwrap();

        let retry = record_fixture_signature(&mut h, capability, &proposal, signature).unwrap_err();
        assert_eq!(
            (retry.code, retry.exit),
            (code::APPROVAL_SIGNATURE, exit::SAFETY)
        );
        assert!(retry.message.contains("immutable creation"), "{retry}");
        let refused = h
            .post(proposal, human(PREPARER, &["post"]), vec![approval])
            .unwrap_err();
        assert_eq!(
            (refused.code, refused.exit),
            (code::APPROVAL_SIGNATURE, exit::SAFETY)
        );
        assert!(matches!(
            fa_journal::policy::approval_records(&h.db, &[approval.approval_vid]),
            Err(KernelError::Corrupt(message)) if message.contains("immutable creation")
        ));
        assert_eq!(h.db.frontier().unwrap(), before);
        assert_eq!(h.db.vertices().unwrap(), rows);
    }
}

#[test]
fn rewritten_or_restored_key_records_cannot_authorize_new_signatures() {
    for field in ["public_key", "possession"] {
        let mut h = harness();
        register_fixture_key(&mut h, ALICE, [195; 32]);
        let key_vid = principal_key_vid(h.book.book_id, ALICE, 0);
        let original = h.db.vertex(key_vid).unwrap().unwrap();
        let (entry, _) = read_entry(&h.db, key_vid).unwrap().unwrap();
        let mut key = fa_journal::principal_key::key_of(&entry.proposal).unwrap();
        match field {
            "public_key" => {
                key.public_key = [196; 32];
                key.possession = fixture_signature(&key.public_key, &key.message());
            }
            "possession" => key.possession[0] ^= 1,
            _ => unreachable!(),
        }
        let mut payload = entry.proposal.clone();
        payload.control = Some(ControlPayload::SchemaChange {
            kind: fa_journal::principal_key::SCHEMA_CHANGE_PRINCIPAL_KEY,
            canonical_bytes: key.canonical_bytes().unwrap(),
        });
        payload.origin = EntryOrigin::Control {
            control_kind: fa_model::ControlKind::PRINCIPAL_KEY,
            spec_body_digest: key.key_id(),
        };
        let forged = payload
            .seal(entry.approvals, entry.plan_certificate)
            .unwrap();
        let forged_props = fa_model::entry_mirrors(&forged).unwrap();
        let proposal = h.proposal(PREPARER, 500, field.as_bytes(), EntryClass::ORIGINAL);
        let capability = human(ALICE, &["approve"]);
        let body = Approval::by(
            &capability,
            Op::Approve,
            h.book.book_id,
            proposal.proposal_digest().unwrap(),
            security_policy_epoch(&h.db).unwrap(),
            0,
        )
        .unwrap()
        .unwrap();
        let signature = PrincipalSignature {
            scheme: SCHEME_ED25519,
            generation: 0,
            key_id: key.key_id(),
            bytes: fixture_signature(&key.public_key, &approval_message(&body.digest().unwrap())),
        };
        let ctx = h.ctx();
        for (state, props) in [
            ("rewritten", forged_props),
            ("restored", scalar_props(&original.props).unwrap()),
        ] {
            let mut corruption = WriteBatch::new(relation::IN_BOOK);
            for (property, value) in props {
                corruption.set_vertex_property(key_vid, property, Some(value));
            }
            h.runtime
                .block_on(h.db.write(&ctx.commit(), corruption))
                .unwrap();
            let current = h.db.vertex(key_vid).unwrap().unwrap();
            assert!(current.created_at > original.created_at);
            if state == "restored" {
                assert_eq!(current.props, original.props);
            }
            let before = h.db.frontier().unwrap();
            let rows = h.db.vertices().unwrap();
            assert!(
                matches!(
                    read_principal_keys(&h.db, &h.book, ALICE),
                    Err(KernelError::Corrupt(message)) if message.contains("immutable creation")
                ),
                "{field} {state}"
            );
            let result = h
                .runtime
                .block_on(fa_journal::policy::record_signed_approval_for(
                    &mut h.db,
                    &ctx,
                    &h.book,
                    capability.clone(),
                    &proposal,
                    0,
                    Some(fa_journal::policy::SignedBy {
                        signature,
                        verifier: &FixtureVerifier,
                    }),
                ));
            assert!(
                matches!(
                    result,
                    Err(KernelError::Corrupt(message)) if message.contains("immutable creation")
                ),
                "{field} {state}"
            );
            assert_eq!(h.db.frontier().unwrap(), before);
            assert_eq!(h.db.vertices().unwrap(), rows);
        }
    }
}

fn signed_retirement(key: &PrincipalKey) -> PrincipalKeyRetirement {
    let key_id = key.key_id();
    PrincipalKeyRetirement {
        book_id: key.book_id,
        principal: key.principal,
        generation: key.generation,
        key_id,
        signature: fixture_signature(
            &key.public_key,
            &retirement_message(key.book_id, key.principal, key.generation, &key_id),
        ),
    }
}

#[test]
fn retiring_the_active_key_keeps_prior_approvals_and_refuses_new_signing() {
    let mut h = harness();
    register_fixture_key(&mut h, ALICE, [197; 32]);
    let before_cut = h.proposal(PREPARER, 500, b"approved-before-cut", EntryClass::ORIGINAL);
    let prior_approval = signed_approval(&mut h, ALICE, &before_cut);
    let keys = read_principal_keys(&h.db, &h.book, ALICE).unwrap();
    let active = &keys.last().unwrap().key;
    let capability = human(ALICE, &["approve"]);
    let request = PrincipalKeyRetirementRequest {
        capability: capability.clone(),
        retirement: signed_retirement(active),
        effective_date: DateDay::from_ymd(2026, 3, 1).unwrap(),
        idempotency_key: b"retire-current-fixture-key".to_vec(),
        description: h.period_description(),
        verifier: &FixtureVerifier,
    };
    let ctx = h.ctx();
    let retire = |h: &mut Harness, request| {
        h.runtime
            .block_on(retire_principal_key(&mut h.db, &ctx, &h.book, request))
            .unwrap()
    };
    let original_head = h.db.frontier().unwrap();
    let mut forged = request.clone();
    forged.retirement.signature[0] ^= 1;
    assert_eq!(
        retire(&mut h, forged).unwrap_err().code,
        code::PRINCIPAL_KEY
    );
    assert_eq!(h.db.frontier().unwrap(), original_head);

    let retired = retire(&mut h, request.clone()).unwrap();
    assert!(!retired.already_recorded);
    assert_eq!(retired.key_id, active.key_id());
    assert!(retired.recorded_at > original_head);
    let retry = retire(&mut h, request).unwrap();
    assert!(retry.already_recorded);
    assert_eq!(retry.control_entry, retired.control_entry);
    assert_eq!(retry.recorded_at, retired.recorded_at);
    assert_eq!(h.db.frontier().unwrap(), retired.recorded_at);
    assert_eq!(read_principal_keys(&h.db, &h.book, ALICE).unwrap(), keys);

    h.post(before_cut, human(PREPARER, &["post"]), vec![prior_approval])
        .expect("an approval recorded before retirement remains valid");

    let after_cut = h.proposal(PREPARER, 500, b"approval-after-cut", EntryClass::ORIGINAL);
    let signature = signature_for(&h, &capability, &after_cut);
    let before_refusals = h.db.frontier().unwrap();
    let signed = record_fixture_signature(&mut h, capability.clone(), &after_cut, signature)
        .expect_err("a retired key cannot sign new approvals");
    let unsigned = approve_payload(&mut h, capability.clone(), &after_cut)
        .expect_err("retirement does not create an unkeyed principal");
    for refusal in [signed, unsigned] {
        assert_eq!(refusal.code, code::APPROVAL_SIGNATURE);
        assert!(refusal.message.contains("retired"));
    }
    let document = h.evidence[0].document_oid;
    let attestation = h
        .review(capability, document)
        .expect_err("a retired principal cannot attest");
    assert_eq!(attestation.code, code::ATTESTATION_SIGNATURE);
    assert!(attestation.message.contains("retired"));

    let rotation = fixture_key_request(&h, ALICE, [198; 32]);
    let refusal = h
        .runtime
        .block_on(register_principal_key(&mut h.db, &ctx, &h.book, rotation))
        .unwrap()
        .expect_err("an endorsement by the retired key cannot rotate it");
    assert_eq!(refusal.code, code::PRINCIPAL_KEY);
    assert!(refusal.message.contains("retired"));
    assert_eq!(h.db.frontier().unwrap(), before_refusals);
}

#[test]
fn a_signed_retirement_without_its_atomic_outcome_blocks_approval() {
    let mut h = harness();
    register_fixture_key(&mut h, ALICE, [197; 32]);
    let book_id = h.book.book_id;
    let key_vid = principal_key_vid(book_id, ALICE, 0);
    let (mut entry, _) = read_entry(&h.db, key_vid).unwrap().unwrap();
    let key = fa_journal::principal_key::key_of(&entry.proposal).unwrap();
    let retirement = signed_retirement(&key);
    retirement.check(&key, &FixtureVerifier).unwrap();
    entry.proposal.idempotency_key = b"retirement-without-outcome".to_vec();
    entry.proposal.control = Some(ControlPayload::SchemaChange {
        kind: SCHEMA_CHANGE_PRINCIPAL_KEY_RETIREMENT,
        canonical_bytes: retirement.canonical_bytes().unwrap(),
    });
    let planted = entry.proposal.seal(Vec::new(), None).unwrap();
    let mut batch = WriteBatch::new(relation::IN_BOOK);
    batch.create_vertex(
        principal_key_retirement_vid(book_id, ALICE, key.generation),
        vec![label::ENTRY],
        fa_model::entry_mirrors(&planted).unwrap(),
    );
    let ctx = h.ctx();
    h.runtime
        .block_on(h.db.write(&ctx.commit(), batch))
        .unwrap();

    let before = h.db.frontier().unwrap();
    let proposal = h.proposal(PREPARER, 500, b"after-orphan-cut", EntryClass::ORIGINAL);
    let capability = human(ALICE, &["approve"]);
    let signature = signature_for(&h, &capability, &proposal);
    let result = h
        .runtime
        .block_on(fa_journal::policy::record_signed_approval_for(
            &mut h.db,
            &ctx,
            &h.book,
            capability,
            &proposal,
            0,
            Some(fa_journal::policy::SignedBy {
                signature,
                verifier: &FixtureVerifier,
            }),
        ));
    assert!(matches!(
        result,
        Err(KernelError::Corrupt(message)) if message.contains("not the authentic retirement")
    ));
    assert_eq!(h.db.frontier().unwrap(), before);
}
