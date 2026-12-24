//! Payload-bound approval wrappers preserve scope and real principal signatures.

use super::*;
use fa_journal::refusal::code;
use fa_policy::{Approval, Op, Profile, possession_digest};

fn book_head(book: &Book) -> fgdb_types::CommitSeq {
    let cap = fa_policy::Capability::embedded(fgdb_types::VId(1), &["read"]).unwrap();
    book.head(&cap).unwrap().unwrap()
}

fn retained_signed_approval(
    book: &Book,
    approved: &fa_journal::Approved,
    capability: &Capability,
    proposal: &EntryPayload,
    generation: u32,
    public_key: &[u8; 32],
) {
    let vid = approved.approval().approval_vid;
    let query = book.purposes().query();
    query.checkpoint().unwrap();
    let records = query.with_restriction(
        || with_store!(&book.store, core => fa_journal::policy::approval_records(&core.db, &[vid])),
    );
    let records = records.unwrap();
    let (approval, signature) = Approval::decode_record(records.get(&vid).unwrap()).unwrap();
    assert_eq!(approval.principal, capability.holder());
    assert_eq!(
        approval.capability_commitment,
        capability.commitment().unwrap()
    );
    assert_eq!(
        approval.approved_proposal_digest,
        proposal.proposal_digest().unwrap()
    );
    let signature = signature.expect("the façade retained its real Ed25519 signature");
    signature
        .check(
            &approval.digest().unwrap(),
            generation,
            public_key,
            &PRINCIPAL_SIGNATURES,
        )
        .unwrap();
}

#[test]
fn payload_approvals_use_real_registered_keys_and_preserve_class_scope() {
    let (mut book, _, day, source) = certified_fixture();
    let principal = VId(201);
    let key = fa_notary::SigningKey::from_seed(&[201; 32]);
    let public_key = key.public_key();
    let unrestricted = Capability::embedded(principal, &["approve"]).unwrap();
    book.register_principal_key(
        unrestricted,
        &key,
        None,
        day,
        b"scoped-approval-key",
        "Register the scoped approver's signing key",
    )
    .unwrap()
    .unwrap();
    let capability = Capability::new(principal, Profile::Human, &[Op::Approve], VId(1))
        .unwrap()
        .holder_bound(possession_digest(&[202; 32]))
        .for_classes(&[EntryClass::ORIGINAL])
        .unwrap();
    book.issue_capability(
        Capability::embedded(VId(1), &["issue_capability", "approve"]).unwrap(),
        capability.clone(),
        day,
        b"scoped-approver",
        "Approve Original entries only",
    )
    .unwrap()
    .unwrap();
    let mut proposal = book
        .read_entry(&Capability::embedded(VId(1), &["read"]).unwrap(), source)
        .unwrap()
        .unwrap()
        .unwrap()
        .0
        .proposal;
    proposal.idempotency_key = b"explicit-signed-scoped-post".to_vec();
    let mut wrong_class = proposal.clone();
    wrong_class.class = EntryClass::ADJUSTING;
    wrong_class.idempotency_key = b"outside-signed-scope".to_vec();
    let unrelated_key = fa_notary::SigningKey::from_seed(&[203; 32]);
    let before = book_head(&book);

    // Wrong-class admission must win even when the supplied signing key is
    // also wrong; an opaque digest supplies no class at all.
    let refused = book
        .approve_entry_signed(capability.clone(), &wrong_class, &unrelated_key)
        .unwrap()
        .unwrap_err();
    assert_eq!(refused.code, code::CAPABILITY);
    assert!(refused.message.contains("classes"), "{refused}");
    let refused = book
        .approve_signed(
            capability.clone(),
            proposal.proposal_digest().unwrap(),
            &key,
        )
        .unwrap()
        .unwrap_err();
    assert!(refused.message.contains("classes"), "{refused}");
    let refused = book
        .approve_entry_signed(
            Capability::embedded(principal, &["read"]).unwrap(),
            &proposal,
            &unrelated_key,
        )
        .unwrap()
        .unwrap_err();
    assert_eq!(refused.code, code::CAPABILITY);
    assert!(refused.message.contains("approve"), "{refused}");
    let refused = book
        .approve_entry_signed(
            capability.clone().with_requires_dry_run(),
            &proposal,
            &unrelated_key,
        )
        .unwrap()
        .unwrap_err();
    assert!(refused.message.contains("requires_dry_run"), "{refused}");
    assert_eq!(book_head(&book), before);

    let approved = book
        .approve_entry_signed(capability.clone(), &proposal, &key)
        .unwrap()
        .unwrap();
    retained_signed_approval(&book, &approved, &capability, &proposal, 0, &public_key);
    let approved_at = book_head(&book);
    let retry = book
        .approve_entry_signed(capability.clone(), &proposal, &key)
        .unwrap()
        .unwrap();
    assert!(matches!(
        retry,
        fa_journal::Approved::AlreadyRecorded { .. }
    ));
    assert_eq!(retry.approval(), approved.approval());
    assert_eq!(book_head(&book), approved_at);
    book.post(PostRequest {
        proposal: proposal.clone(),
        approvals: vec![approved.approval()],
        plan_certificate: None,
        capability: Capability::embedded(proposal.principal_ref, &["post"]).unwrap(),
    })
    .unwrap()
    .unwrap();

    // Configured signing takes the same route. A refusal must restore the
    // handle's key so the next admitted payload remains signed.
    book.sign_with_principal_key(key);
    let before = book_head(&book);
    let refused = book
        .approve_entry(capability.clone(), &wrong_class)
        .unwrap()
        .unwrap_err();
    assert!(refused.message.contains("classes"), "{refused}");
    assert_eq!(book_head(&book), before);
    proposal.idempotency_key = b"configured-signed-scoped-post".to_vec();
    let approved = book
        .approve_entry(capability.clone(), &proposal)
        .unwrap()
        .unwrap();
    retained_signed_approval(&book, &approved, &capability, &proposal, 0, &public_key);
    book.post(PostRequest {
        capability: Capability::embedded(proposal.principal_ref, &["post"]).unwrap(),
        proposal,
        approvals: vec![approved.approval()],
        plan_certificate: None,
    })
    .unwrap()
    .unwrap();
}

#[test]
fn scoped_entry_preflight_and_signed_approval_share_complete_payload_admission() {
    let (mut book, usd, day, source) = certified_fixture();
    let principal = VId(220);
    let key = fa_notary::SigningKey::from_seed(&[220; 32]);
    let unrelated_key = fa_notary::SigningKey::from_seed(&[221; 32]);
    book.register_principal_key(
        Capability::embedded(principal, &["approve"]).unwrap(),
        &key,
        None,
        day,
        b"departmental-signing-key",
        "Register the departmental approver's key",
    )
    .unwrap()
    .unwrap();
    let capability = Capability::new(principal, Profile::Human, &[Op::Approve], VId(1))
        .unwrap()
        .holder_bound(possession_digest(&[220; 32]))
        .for_classes(&[EntryClass::ORIGINAL])
        .unwrap()
        .for_accounts(&["1000", "6000"])
        .unwrap()
        .for_periods(&["FY2026-P03"])
        .unwrap()
        .effective_through(DateDay::from_ymd(2026, 3, 31).unwrap())
        .with_ceiling(usd, 150_000)
        .unwrap();
    book.issue_capability(
        Capability::embedded(VId(1), &["issue_capability", "approve"]).unwrap(),
        capability.clone(),
        day,
        b"departmental-approval-authority",
        "Approve bounded March rent and cash postings",
    )
    .unwrap()
    .unwrap();
    let mut proposal = book
        .read_entry(&Capability::embedded(VId(1), &["read"]).unwrap(), source)
        .unwrap()
        .unwrap()
        .unwrap()
        .0
        .proposal;
    proposal.idempotency_key = b"departmental-signed-post".to_vec();
    let before = book_head(&book);
    book.admit_entry_approval(&capability, &proposal)
        .unwrap()
        .unwrap();
    assert_eq!(book_head(&book), before);

    let mut excessive = proposal.clone();
    for leg in &mut excessive.legs {
        leg.amount.mantissa += 1;
    }
    excessive.unit_totals = EntryPayload::fold_unit_totals(&excessive.legs).unwrap();
    let preflight = book
        .admit_entry_approval(&capability, &excessive)
        .unwrap()
        .unwrap_err();
    let signed = book
        .approve_entry_signed(capability.clone(), &excessive, &unrelated_key)
        .unwrap()
        .unwrap_err();
    assert_eq!(preflight.code, fa_policy::denial::code::CEILING);
    assert_eq!(
        signed, preflight,
        "scope is decided before signing-key validation"
    );

    let mut outside = proposal.clone();
    outside.legs[0].account_ref = fa_model::account_vid(outside.book_id, "9999");
    let refused = book
        .approve_entry_signed(capability.clone(), &outside, &unrelated_key)
        .unwrap()
        .unwrap_err();
    assert!(refused.message.contains("accounts"), "{refused}");
    let mut foreign = proposal.clone();
    foreign.book_id = Id128([221; 16]);
    let preflight = book
        .admit_entry_approval(&capability, &foreign)
        .unwrap()
        .unwrap_err();
    let signed = book
        .approve_entry_signed(capability.clone(), &foreign, &unrelated_key)
        .unwrap()
        .unwrap_err();
    assert_eq!(preflight.code, code::COORDINATE);
    assert_eq!(signed.code, preflight.code);
    assert_eq!(book_head(&book), before);

    let public = book
        .prepare_entry_approval_signature(&capability, &proposal)
        .unwrap()
        .unwrap();
    assert_eq!(
        public.approval.approved_proposal_digest,
        proposal.proposal_digest().unwrap()
    );
    assert_eq!(book_head(&book), before);
    assert!(
        book.prepare_approval_signature(&capability, public.approval.approved_proposal_digest)
            .unwrap()
            .is_err()
    );
    let signature = detached_signature(&public, &key);
    for wrong_target in [&outside, &excessive, &foreign] {
        assert!(
            book.prepare_entry_approval_signature(&capability, wrong_target)
                .unwrap()
                .is_err()
        );
        assert!(
            book.approve_entry_detached(capability.clone(), wrong_target, signature)
                .unwrap()
                .is_err()
        );
    }
    let mut substituted = proposal.clone();
    substituted.idempotency_key = b"different-review".to_vec();
    assert!(
        book.approve_entry_detached(capability.clone(), &substituted, signature)
            .unwrap()
            .is_err()
    );
    assert_eq!(book_head(&book), before);
    let remote = book
        .approve_entry_detached(capability.clone(), &proposal, signature)
        .unwrap()
        .unwrap();
    let approved = book
        .approve_entry_signed(capability.clone(), &proposal, &key)
        .unwrap()
        .unwrap();
    assert_eq!(remote.approval(), approved.approval());
    assert_eq!(remote.recorded_at(), approved.recorded_at());
    retained_signed_approval(
        &book,
        &approved,
        &capability,
        &proposal,
        0,
        &key.public_key(),
    );
    assert!(matches!(
        book.post(PostRequest {
            capability: Capability::embedded(proposal.principal_ref, &["post"]).unwrap(),
            proposal,
            approvals: vec![approved.approval()],
            plan_certificate: None,
        })
        .unwrap()
        .unwrap(),
        Posted::Committed { .. }
    ));
}

/// Give `principal` the key `holder` registered, as the next generation of
/// its chain (`endorse` signs a rotation), the way a book written before
/// registration refused a shared key holds it (fa-gf54). The possession
/// proof and endorsement are real.
fn plant_shared_key(
    book: &mut Book,
    holder: VId,
    principal: VId,
    key: &fa_notary::SigningKey,
    endorse: Option<&fa_notary::SigningKey>,
) {
    use fa_journal::principal_key::{SCHEMA_CHANGE_PRINCIPAL_KEY, principal_key_vid};

    let book_id = book.context().book_id;
    let registered = principal_key_vid(book_id, holder, 0);
    let (mut entry, _) =
        with_store!(&book.store, core => fa_journal::post::read_entry(&core.db, registered))
            .unwrap()
            .expect("the holder's registration");
    let generation = u32::from(endorse.is_some());
    let mut shared = fa_policy::PrincipalKey {
        book_id,
        principal,
        generation,
        public_key: key.public_key(),
        possession: [0; 64],
        endorsement: None,
    };
    let message = shared.message();
    shared.possession = key.sign(&message);
    shared.endorsement = endorse.map(|current| current.sign(&message));
    entry.proposal.principal_ref = principal;
    entry.proposal.idempotency_key = format!("planted-{}", principal.0).into_bytes();
    entry.proposal.control = Some(fa_model::ControlPayload::SchemaChange {
        kind: SCHEMA_CHANGE_PRINCIPAL_KEY,
        canonical_bytes: shared.canonical_bytes().unwrap(),
    });
    let planted = entry.proposal.seal(Vec::new(), None).unwrap();
    let mut batch = fgdb::WriteBatch::new(fa_model::symbols::relation::IN_BOOK);
    batch.create_vertex(
        principal_key_vid(book_id, principal, generation),
        vec![fa_model::symbols::label::ENTRY],
        fa_model::entry_mirrors(&planted).unwrap(),
    );
    let purposes = book.purposes();
    with_store!(&mut book.store, core => book.runtime.block_on(core.db.write(&purposes.commit(), batch)))
        .unwrap();
}

#[test]
fn independently_valid_ed25519_signatures_do_not_make_a_shared_key_independent() {
    for rotate_alias in [false, true] {
        let (mut book, _, day, source) = certified_fixture();
        let alice = VId(211);
        let bob = VId(212);
        let carol = VId(213);
        let shared = fa_notary::SigningKey::from_seed(&[211; 32]);
        let previous = fa_notary::SigningKey::from_seed(&[212; 32]);
        let independent = fa_notary::SigningKey::from_seed(&[213; 32]);
        let mut registered = vec![(alice, &shared), (carol, &independent)];
        if rotate_alias {
            registered.push((bob, &previous));
        }
        for (principal, key) in registered {
            book.register_principal_key(
                Capability::embedded(principal, &["approve"]).unwrap(),
                key,
                None,
                day,
                format!("signer-key-{}", principal.0).as_bytes(),
                "Register the approval's signing key",
            )
            .unwrap()
            .unwrap();
        }
        // Registration refuses BOB the key ALICE has, as a first key and as
        // a rotation. A book from before that rule may hold it anyway.
        let endorse = rotate_alias.then_some(&previous);
        let before = book_head(&book);
        let refused = book
            .register_principal_key(
                Capability::embedded(bob, &["approve"]).unwrap(),
                &shared,
                endorse,
                day,
                b"alias-takes-the-shared-key",
                "Register the shared signing key under a second name",
            )
            .unwrap()
            .unwrap_err();
        assert_eq!((refused.code, refused.exit), (code::PRINCIPAL_KEY, 2));
        assert!(refused.message.contains("another principal"), "{refused}");
        assert_eq!(book_head(&book), before);
        plant_shared_key(&mut book, alice, bob, &shared, endorse);
        let mut proposal = book
            .read_entry(&Capability::embedded(VId(1), &["read"]).unwrap(), source)
            .unwrap()
            .unwrap()
            .unwrap()
            .0
            .proposal;
        proposal.idempotency_key = b"independent-ed25519-approvals".to_vec();
        let mut approvals = Vec::new();
        for (principal, key, generation) in [
            (alice, &shared, 0),
            (bob, &shared, u32::from(rotate_alias)),
            (carol, &independent, 0),
        ] {
            let capability = Capability::embedded(principal, &["approve"]).unwrap();
            let approved = book
                .approve_entry_signed(capability.clone(), &proposal, key)
                .unwrap()
                .unwrap();
            // Each signature verifies over its own principal's approval
            // body. The shared-key failure is not an invalid-signature test.
            retained_signed_approval(
                &book,
                &approved,
                &capability,
                &proposal,
                generation,
                &key.public_key(),
            );
            approvals.push(approved.approval());
        }
        let before = book_head(&book);
        let capability = Capability::embedded(proposal.principal_ref, &["post"]).unwrap();
        let refused = book
            .post(PostRequest {
                proposal: proposal.clone(),
                approvals: vec![approvals[0], approvals[1]],
                plan_certificate: None,
                capability: capability.clone(),
            })
            .unwrap()
            .unwrap_err();
        assert_eq!((refused.code, refused.exit), ("FA-REF-008", 7));
        assert!(refused.message.contains("same signing key"), "{refused}");
        assert_eq!(book_head(&book), before);

        let posted = book
            .post(PostRequest {
                proposal,
                approvals: vec![approvals[0], approvals[2]],
                plan_certificate: None,
                capability,
            })
            .unwrap()
            .unwrap();
        assert!(matches!(posted, Posted::Committed { .. }));
        assert_eq!(book_head(&book).0, before.0 + 1);
    }
}

fn detached_signature(
    request: &ApprovalSigningRequest,
    key: &fa_notary::SigningKey,
) -> fa_policy::PrincipalSignature {
    fa_policy::PrincipalSignature {
        scheme: fa_policy::principal_key::SCHEME_ED25519,
        generation: request.generation,
        key_id: request.key_id,
        bytes: key.sign(&fa_policy::principal_key::approval_message(
            &request.approval.digest().unwrap(),
        )),
    }
}

#[test]
fn detached_approval_preparation_is_read_only_and_commit_preserves_the_exact_signature() {
    let (mut book, _, day, source) = certified_fixture();
    let principal = VId(230);
    let key = fa_notary::SigningKey::from_seed(&[230; 32]);
    let capability = Capability::embedded(principal, &["approve"]).unwrap();
    book.register_principal_key(
        capability.clone(),
        &key,
        None,
        day,
        b"detached-approval-key",
        "Register the external approval signer's key",
    )
    .unwrap()
    .unwrap();
    let proposal = book
        .read_entry(&Capability::embedded(VId(1), &["read"]).unwrap(), source)
        .unwrap()
        .unwrap()
        .unwrap()
        .0
        .proposal;
    let digest = proposal.proposal_digest().unwrap();
    let before = book_head(&book);
    let request = book
        .prepare_approval_signature(&capability, digest)
        .unwrap()
        .unwrap();
    assert_eq!(book_head(&book), before);
    assert_eq!(request.approval.book_id, proposal.book_id);
    assert_eq!(request.approval.principal, principal);
    assert_eq!(request.approval.profile, Profile::Human);
    assert_eq!(request.approval.op, Op::Approve);
    assert_eq!(request.approval.role, 0);
    assert_eq!(request.approval.approved_proposal_digest, digest);
    assert_eq!(
        request.approval.capability_commitment,
        capability.commitment().unwrap()
    );
    assert_eq!(request.approval.effects_digest, None);
    assert_eq!(request.approval.target_coordinate, None);
    assert_eq!(request.generation, 0);
    assert_eq!(request.public_key, key.public_key());
    assert_eq!(
        request.key_id,
        fa_policy::principal_key::key_id(&key.public_key())
    );

    // Only these public signature bytes return to the book. Recording still
    // constructs and authenticates the approval inside its native transaction.
    let signature = detached_signature(&request, &key);
    let approved = book
        .approve_detached(capability.clone(), digest, signature)
        .unwrap()
        .unwrap();
    retained_signed_approval(
        &book,
        &approved,
        &capability,
        &proposal,
        0,
        &key.public_key(),
    );
    let query = book.purposes().query();
    query.checkpoint().unwrap();
    let records = query
        .with_restriction(|| {
            with_store!(&book.store, core =>
                fa_journal::policy::approval_records(&core.db, &[approved.approval().approval_vid])
            )
        })
        .unwrap();
    let (retained, retained_signature) =
        Approval::decode_record(records.get(&approved.approval().approval_vid).unwrap()).unwrap();
    assert_eq!(retained, request.approval);
    assert_eq!(retained_signature, Some(signature));
    let recorded_at = book_head(&book);
    assert_eq!(recorded_at.0, before.0 + 1);
    let retry = book
        .approve_detached(capability.clone(), digest, signature)
        .unwrap()
        .unwrap();
    assert_eq!(retry.approval(), approved.approval());
    assert!(matches!(
        retry,
        fa_journal::Approved::AlreadyRecorded { .. }
    ));
    assert_eq!(book_head(&book), recorded_at);

    // The public-signature route must not leave a signing credential installed
    // on a resident handle for a later request.
    let refused = book.approve(capability, [231; 32]).unwrap().unwrap_err();
    assert_eq!(refused.code, code::APPROVAL_SIGNATURE);
    assert_eq!(book_head(&book), recorded_at);
}

#[test]
fn detached_approval_refuses_unadmitted_or_substituted_transcripts_without_writing() {
    let (mut book, _, day, source) = certified_fixture();
    let principal = VId(232);
    let key = fa_notary::SigningKey::from_seed(&[232; 32]);
    let other_key = fa_notary::SigningKey::from_seed(&[233; 32]);
    let capability = Capability::embedded(principal, &["approve"]).unwrap();
    let digest = book
        .read_entry(&Capability::embedded(VId(1), &["read"]).unwrap(), source)
        .unwrap()
        .unwrap()
        .unwrap()
        .0
        .proposal
        .proposal_digest()
        .unwrap();
    let before = book_head(&book);
    let unkeyed = book
        .prepare_approval_signature(&capability, digest)
        .unwrap()
        .unwrap_err();
    assert_eq!(unkeyed.code, code::APPROVAL_SIGNATURE);
    let unauthorized = book
        .prepare_approval_signature(&Capability::embedded(principal, &["read"]).unwrap(), digest)
        .unwrap()
        .unwrap_err();
    assert_eq!(unauthorized.code, code::CAPABILITY);
    assert_eq!(book_head(&book), before);
    book.register_principal_key(
        capability.clone(),
        &key,
        None,
        day,
        b"detached-approval-admission-key",
        "Register the detached approver",
    )
    .unwrap()
    .unwrap();
    let before = book_head(&book);
    let scoped = capability
        .clone()
        .for_classes(&[EntryClass::ORIGINAL])
        .unwrap();
    let refused = book
        .prepare_approval_signature(&scoped, digest)
        .unwrap()
        .unwrap_err();
    assert_eq!(refused.code, code::CAPABILITY);
    assert!(refused.message.contains("classes"), "{refused}");
    let request = book
        .prepare_approval_signature(&capability, digest)
        .unwrap()
        .unwrap();
    let signature = detached_signature(&request, &key);

    let mut changed_digest = digest;
    changed_digest[0] ^= 1;
    let refused = book
        .approve_detached(capability.clone(), changed_digest, signature)
        .unwrap()
        .unwrap_err();
    assert_eq!(refused.code, code::APPROVAL_SIGNATURE);
    let refused = book
        .approve_detached(
            Capability::embedded(principal, &["approve", "read"]).unwrap(),
            digest,
            signature,
        )
        .unwrap()
        .unwrap_err();
    assert_eq!(refused.code, code::APPROVAL_SIGNATURE);
    let refused = book
        .approve_detached(
            capability.clone(),
            digest,
            detached_signature(&request, &other_key),
        )
        .unwrap()
        .unwrap_err();
    assert_eq!(refused.code, code::APPROVAL_SIGNATURE);
    let mut wrong_epoch = request.clone();
    wrong_epoch.approval.security_policy_epoch += 1;
    let refused = book
        .approve_detached(capability, digest, detached_signature(&wrong_epoch, &key))
        .unwrap()
        .unwrap_err();
    assert_eq!(refused.code, code::APPROVAL_SIGNATURE);
    assert_eq!(book_head(&book), before);
}

#[test]
fn detached_approval_rechecks_key_rotation_and_revocation_between_calls() {
    for rotate in [false, true] {
        let (mut book, _, day, source) = certified_fixture();
        let principal = VId(234);
        let key = fa_notary::SigningKey::from_seed(&[234; 32]);
        let next_key = fa_notary::SigningKey::from_seed(&[235; 32]);
        let owner = Capability::embedded(principal, &["approve"]).unwrap();
        book.register_principal_key(
            owner.clone(),
            &key,
            None,
            day,
            b"detached-changing-key",
            "Register the detached approver's initial key",
        )
        .unwrap()
        .unwrap();
        let capability = Capability::new(principal, Profile::Human, &[Op::Approve], VId(1))
            .unwrap()
            .holder_bound(possession_digest(&[234; 32]));
        book.issue_capability(
            Capability::embedded(VId(1), &["issue_capability", "approve"]).unwrap(),
            capability.clone(),
            day,
            b"detached-changing-authority",
            "Issue the detached approver's authority",
        )
        .unwrap()
        .unwrap();
        let proposal = book
            .read_entry(&Capability::embedded(VId(1), &["read"]).unwrap(), source)
            .unwrap()
            .unwrap()
            .unwrap()
            .0
            .proposal;
        let digest = proposal.proposal_digest().unwrap();
        let request = book
            .prepare_approval_signature(&capability, digest)
            .unwrap()
            .unwrap();
        let signature = detached_signature(&request, &key);
        if rotate {
            book.register_principal_key(
                owner,
                &next_key,
                Some(&key),
                day,
                b"rotate-before-detached-commit",
                "Rotate while the client holds a signature request",
            )
            .unwrap()
            .unwrap();
        } else {
            book.revoke_capability(
                Capability::embedded(VId(1), &["issue_capability"]).unwrap(),
                capability.commitment().unwrap(),
                day,
                b"revoke-before-detached-commit",
                "Revoke while the client holds a signature request",
            )
            .unwrap()
            .unwrap();
        }
        let before = book_head(&book);
        let refused = book
            .approve_detached(capability.clone(), digest, signature)
            .unwrap()
            .unwrap_err();
        assert_eq!(
            refused.code,
            if rotate {
                code::APPROVAL_SIGNATURE
            } else {
                "FA-REF-023"
            }
        );
        assert_eq!(book_head(&book), before);
        let refreshed = book
            .prepare_approval_signature(&capability, digest)
            .unwrap();
        if rotate {
            let refreshed = refreshed.unwrap();
            assert_eq!(refreshed.generation, 1);
            assert_eq!(refreshed.public_key, next_key.public_key());
            assert_eq!(book_head(&book), before);
            let approved = book
                .approve_detached(
                    capability.clone(),
                    digest,
                    detached_signature(&refreshed, &next_key),
                )
                .unwrap()
                .unwrap();
            retained_signed_approval(
                &book,
                &approved,
                &capability,
                &proposal,
                1,
                &next_key.public_key(),
            );
        } else {
            assert_eq!(refreshed.unwrap_err().code, "FA-REF-023");
            assert_eq!(book_head(&book), before);
        }
    }
}
