use super::*;

fn approver() -> Capability {
    Capability::embedded(VId(8), &["read", "approve"]).unwrap()
}

#[test]
fn distinct_read_and_approve_authority_can_complete_the_review_workflow_without_post() {
    let (mut h, review) = fixture();
    let cx = h.cx();
    h.runtime
        .block_on(h.book.hold_key_of(&cx, approver().holder()));
    let digest = review.digest().unwrap();
    let at = h.head();
    let approval = h
        .runtime
        .block_on(
            h.book
                .approve_settlement_review(&cx, &review, digest, &approver()),
        )
        .unwrap()
        .unwrap();
    assert!(approval.recorded_at() > at);
    assert_eq!(
        approval.approval().approved_digest,
        review.proposal().proposal_digest().unwrap()
    );
    assert_ne!(approval.approval().approved_digest, digest);
    let approved_at = h.head();
    let retry = h
        .runtime
        .block_on(
            h.book
                .approve_settlement_review(&cx, &review, digest, &approver()),
        )
        .unwrap()
        .unwrap();
    assert!(matches!(
        retry,
        fa_journal::Approved::AlreadyRecorded { .. }
    ));
    assert_eq!(retry.approval(), approval.approval());
    assert_eq!(retry.recorded_at(), approval.recorded_at());
    assert_eq!(h.head(), approved_at);
    let plan = h
        .runtime
        .block_on(
            h.book
                .plan_settlement_review(&cx, &review, vec![approval.approval()], &cap()),
        )
        .unwrap()
        .unwrap();
    assert_eq!(plan.post_plan().proposal(), review.proposal());
    assert_eq!(h.head(), approved_at);
    h.runtime
        .block_on(h.book.commit_settlement_plan(&cx, plan, &cap()))
        .unwrap()
        .unwrap();
    assert!(h.book.verify_open_items(&cx).unwrap().is_green());
}

#[test]
fn approving_a_saved_review_requires_its_independently_retained_digest_and_current_authority() {
    let (mut h, review) = fixture();
    let cx = h.cx();
    let at = h.head();
    let digest = review.digest().unwrap();
    let mut wrong = digest;
    wrong[0] ^= 1;
    let refusal = h
        .runtime
        .block_on(
            h.book
                .approve_settlement_review(&cx, &review, wrong, &approver()),
        )
        .unwrap()
        .unwrap_err();
    assert_eq!(refusal.code, fa_journal::refusal::code::PLAN_INVALIDATED);
    let denied = [
        Capability::embedded(PRINCIPAL, &["read", "approve"]).unwrap(),
        Capability::embedded(VId(8), &["approve"]).unwrap(),
        Capability::embedded(VId(8), &["read", "post"]).unwrap(),
        approver().expiring_at(at),
        approver().for_books(&[Id128([0x99; 16])]).unwrap(),
        approver().with_ceiling(h.usd, 129).unwrap(),
    ];
    for authority in &denied {
        let refused = h
            .runtime
            .block_on(
                h.book
                    .approve_settlement_review(&cx, &review, digest, authority),
            )
            .unwrap()
            .expect_err("this authority may not approve");
        assert_ne!(
            refused.code,
            fa_journal::refusal::code::APPROVAL_SIGNATURE,
            "{refused}"
        );
        assert_eq!(h.head(), at, "no approval may be recorded on refusal");
    }
}

#[test]
fn stale_capacity_cannot_be_approved_even_when_the_reviewed_payment_still_fits() {
    let mut h = Harness::new();
    let invoice = h.invoice("invoice", "2026-03-10", 1000);
    let review = h
        .prepare("reviewed", 60, &[invoice])
        .export_review()
        .unwrap();
    let other = h.prepare("other", 10, &[invoice]);
    let cx = h.cx();
    let plan = h
        .runtime
        .block_on(
            h.book
                .plan_prepared_settlement(&cx, other, Vec::new(), &cap()),
        )
        .unwrap()
        .unwrap();
    h.runtime
        .block_on(h.book.commit_settlement_plan(&cx, plan, &cap()))
        .unwrap()
        .unwrap();
    let at = h.head();
    let refusal = h
        .runtime
        .block_on(h.book.approve_settlement_review(
            &cx,
            &review,
            review.digest().unwrap(),
            &approver(),
        ))
        .unwrap()
        .unwrap_err();
    assert_eq!(refusal.code, fa_journal::refusal::code::PLAN_INVALIDATED);
    assert_eq!(h.head(), at);
    assert_eq!(h.open(invoice), 990);
}

#[test]
fn internally_valid_but_false_target_handles_and_dimensions_do_not_receive_approvals() {
    let (mut h, review) = fixture();
    let mut cases = Vec::new();
    let mut changed = review.clone();
    let mut proposal = review.proposal().clone();
    proposal.legs[1].settles[0].target.entry_digest[0] ^= 1;
    changed.intent = PostIntent::new(proposal, Vec::new()).unwrap();
    cases.push(changed);
    let mut changed = review.clone();
    let mut proposal = review.proposal().clone();
    proposal.legs[1].dimension_set = vec![(1, VId(99))];
    changed.intent = PostIntent::new(proposal, Vec::new()).unwrap();
    cases.push(changed);
    let cx = h.cx();
    let at = h.head();
    for changed in cases {
        let decoded = SettlementReview::decode(&changed.canonical_bytes().unwrap()).unwrap();
        // Even a caller who intentionally names the changed artifact must not
        // get an approval for false current target observations.
        let refused = h
            .runtime
            .block_on(h.book.approve_settlement_review(
                &cx,
                &decoded,
                decoded.digest().unwrap(),
                &approver(),
            ))
            .unwrap()
            .expect_err("false target observations are not approved");
        assert_ne!(
            refused.code,
            fa_journal::refusal::code::APPROVAL_SIGNATURE,
            "{refused}"
        );
        assert_eq!(h.head(), at);
    }
}

#[test]
fn a_rule_derived_intent_cannot_enter_or_authorize_the_settlement_review_profile() {
    let (mut h, review) = fixture();
    let original = review.canonical_bytes().unwrap();
    let original_intent_len = review.intent.canonical_bytes().unwrap().len();
    let mut proposal = review.proposal().clone();
    proposal.origin = EntryOrigin::Rule {
        rule_version_oid: Oid([4; 32]),
        event_ref: VId(5),
        inputs_digest: [6; 32],
    };
    let intent = PostIntent::rule_derived(proposal, Vec::new()).unwrap();
    let intent_bytes = intent.canonical_bytes().unwrap();
    assert_eq!(PostIntent::decode(&intent_bytes).unwrap(), intent);

    // The v1 review has 35 fixed bytes before its length-prefixed intent.
    // Replace only that nested request, retaining every valid allocation
    // and source handle. A globally valid new verb must not widen this profile.
    let mut encoded = original[..35].to_vec();
    encoded.extend_from_slice(&u32::try_from(intent_bytes.len()).unwrap().to_le_bytes());
    encoded.extend_from_slice(&intent_bytes);
    encoded.extend_from_slice(&original[39 + original_intent_len..]);
    assert!(matches!(
        SettlementReview::decode(&encoded),
        Err(SettlementReviewError::Invalid(
            "a review is an unapproved Intent-origin Original or Adjusting request"
        ))
    ));
    let mut changed = review;
    changed.intent = intent;
    assert!(changed.canonical_bytes().is_err());

    // Even a correctly named hostile container and a distinct authorized
    // approver must not publish an approval through the old review operation.
    let digest = fa_model::domain_digest(b"fa:settlement-review:v1", &[&encoded]);
    let cx = h.cx();
    let at = h.head();
    let refusal = h
        .runtime
        .block_on(
            h.book
                .approve_settlement_review(&cx, &changed, digest, &approver()),
        )
        .unwrap()
        .unwrap_err();
    assert_eq!(refusal.code, fa_journal::refusal::code::STRUCTURE);
    assert_eq!(refusal.exit, exit::USAGE);
    assert!(refusal.message.contains("Intent-origin"));
    assert_eq!(
        h.head(),
        at,
        "unsupported review origins cannot record approvals"
    );
}

#[test]
fn detached_settlement_rechecks_open_amounts_between_signing_and_recording() {
    let mut h = Harness::new();
    let invoice = h.invoice("signed-invoice", "2026-03-10", 1000);
    let cx = h.cx();
    let reviewer = approver();
    let key = fa_notary::SigningKey::from_seed(&[81; 32]);
    h.runtime
        .block_on(h.book.register_principal_key(
            &cx,
            reviewer.clone(),
            &key,
            None,
            day("2026-03-10"),
            b"settlement-reviewer-key",
            "Settlement review signing key",
        ))
        .unwrap()
        .unwrap();
    let review = h
        .prepare("signed-payment", 60, &[invoice])
        .export_review()
        .unwrap();
    let digest = review.digest().unwrap();
    let at = h.head();
    let request = h
        .runtime
        .block_on(
            h.book
                .prepare_settlement_approval_signature(&cx, &review, digest, &reviewer),
        )
        .unwrap()
        .unwrap();
    assert_eq!(
        request.approval.approved_proposal_digest,
        review.proposal().proposal_digest().unwrap()
    );
    assert_eq!(request.public_key, key.public_key());
    assert_eq!(h.head(), at);
    let sign = |request: &crate::book::ApprovalSigningRequest| fa_policy::PrincipalSignature {
        scheme: fa_policy::principal_key::SCHEME_ED25519,
        generation: request.generation,
        key_id: request.key_id,
        bytes: key.sign(&fa_policy::principal_key::approval_message(
            &request.approval.digest().unwrap(),
        )),
    };
    let other = h.prepare("intervening-payment", 10, &[invoice]);
    let plan = h
        .runtime
        .block_on(
            h.book
                .plan_prepared_settlement(&cx, other, Vec::new(), &cap()),
        )
        .unwrap()
        .unwrap();
    h.runtime
        .block_on(h.book.commit_settlement_plan(&cx, plan, &cap()))
        .unwrap()
        .unwrap();
    let at = h.head();
    let refusal = h
        .runtime
        .block_on(h.book.approve_settlement_detached(
            &cx,
            &review,
            digest,
            &reviewer,
            sign(&request),
        ))
        .unwrap()
        .unwrap_err();
    assert_eq!(refusal.code, fa_journal::refusal::code::PLAN_INVALIDATED);
    assert_eq!(h.head(), at);
    assert_eq!(h.open(invoice), 990);

    let fresh = h
        .prepare("fresh-payment", 60, &[invoice])
        .export_review()
        .unwrap();
    let digest = fresh.digest().unwrap();
    let request = h
        .runtime
        .block_on(
            h.book
                .prepare_settlement_approval_signature(&cx, &fresh, digest, &reviewer),
        )
        .unwrap()
        .unwrap();
    let approved = h
        .runtime
        .block_on(h.book.approve_settlement_detached(
            &cx,
            &fresh,
            digest,
            &reviewer,
            sign(&request),
        ))
        .unwrap()
        .unwrap();
    assert_eq!(
        approved.approval().approved_digest,
        fresh.proposal().proposal_digest().unwrap()
    );
    let at = h.head();
    let retry = h
        .runtime
        .block_on(h.book.approve_settlement_detached(
            &cx,
            &fresh,
            digest,
            &reviewer,
            sign(&request),
        ))
        .unwrap()
        .unwrap();
    assert_eq!(approved.approval(), retry.approval());
    assert_eq!(h.head(), at);
    let plan = h
        .runtime
        .block_on(
            h.book
                .plan_settlement_review(&cx, &fresh, vec![approved.approval()], &cap()),
        )
        .unwrap()
        .unwrap();
    h.runtime
        .block_on(h.book.commit_settlement_plan(&cx, plan, &cap()))
        .unwrap()
        .unwrap();
    assert_eq!(h.open(invoice), 930);
}
